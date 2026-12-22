//! The store API slice both engines implement, and the code they share:
//! the data model, the op log encoding, `prepare` and `apply`.
//!
//! A writer submission is a batch of [`Intent`]s. Inside the engine's
//! transaction each intent is resolved by [`prepare`] against the store
//! (message id, UID, `seq`), becoming a deterministic [`Op`], which
//! [`apply`] executes and which is appended to the op log in the same
//! transaction (AD-5, NFR-15). Replay feeds logged ops to [`apply`] alone.
//! Index rows are derived (AD-17): the caller computes them before the
//! submission, replay rebuilds them with [`crate::workload::Corpus::body_text`].
//!
//! The engines implement [`Tx`] (the storage primitives `prepare` and
//! `apply` use) and [`Store`] (the transaction, the reads and the checks).

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u64,
    /// Where the body lives outside the engine (AD-4); in the spike, the
    /// generator coordinates the body is rebuilt from.
    pub blob: u64,
    pub size: u32,
    pub received: i64,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub msgid: String,
    pub keywords: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mailbox {
    pub id: u32,
    pub name: String,
    pub uidnext: u32,
    pub highestmodseq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    pub mailbox: u32,
    pub uid: u32,
    pub message: u64,
    pub modseq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Meta {
    pub last_seq: u64,
    pub next_message: u64,
    pub next_mailbox: u32,
}

impl Meta {
    pub fn empty() -> Self {
        Meta {
            last_seq: 0,
            next_message: 1,
            next_mailbox: 1,
        }
    }
}

/// What a caller submits; [`prepare`] resolves it inside the writer.
#[derive(Clone, Debug)]
pub enum Intent {
    CreateMailbox {
        name: String,
    },
    /// `message.id` is ignored (assigned by `prepare`); `text` is the body
    /// text the derived index rows are built from.
    Append {
        mailbox: u32,
        message: Message,
        text: String,
    },
    SetKeywords {
        message: u64,
        keywords: u32,
    },
    Copy {
        message: u64,
        mailbox: u32,
    },
    /// Removes the membership of `mailbox` with the smallest UID at or
    /// after `uid`, if any (an EXPUNGE of a message the caller saw).
    RemoveFrom {
        mailbox: u32,
        uid: u32,
    },
}

/// A resolved, deterministic operation: what the op log holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    CreateMailbox {
        seq: u64,
        id: u32,
        name: String,
    },
    Append {
        seq: u64,
        mailbox: u32,
        uid: u32,
        message: Message,
    },
    SetKeywords {
        seq: u64,
        message: u64,
        keywords: u32,
    },
    AddMembership {
        seq: u64,
        message: u64,
        mailbox: u32,
        uid: u32,
    },
    RemoveMembership {
        seq: u64,
        mailbox: u32,
        uid: u32,
    },
}

#[derive(Debug)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StoreError {
    pub fn new(context: &str, error: impl fmt::Display) -> Self {
        StoreError(format!("{context}: {error}"))
    }
}

pub type R<T> = Result<T, StoreError>;

/// The text of one message as the full-text index sees it.
pub struct IndexDoc<'a> {
    pub id: u64,
    pub subject: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub body: &'a str,
}

const OP_FORMAT: u8 = 1;

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }
    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn i64(&mut self, value: i64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }
    fn str(&mut self, value: &str) {
        let len = u16::try_from(value.len()).expect("op strings fit in u16");
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(value.as_bytes());
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, len: usize) -> R<&[u8]> {
        if self.0.len() < len {
            return Err(StoreError("op truncated".into()));
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn i64(&mut self) -> R<i64> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn str(&mut self) -> R<String> {
        let len = u16::from_be_bytes(self.take(2)?.try_into().expect("2")) as usize;
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| StoreError("op string".into()))
    }
}

impl Op {
    pub fn seq(&self) -> u64 {
        match self {
            Op::CreateMailbox { seq, .. }
            | Op::Append { seq, .. }
            | Op::SetKeywords { seq, .. }
            | Op::AddMembership { seq, .. }
            | Op::RemoveMembership { seq, .. } => *seq,
        }
    }

    /// Format byte, variant byte, `seq`, then the fields, big-endian,
    /// strings with a u16 length.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Writer(Vec::with_capacity(64));
        out.u8(OP_FORMAT);
        match self {
            Op::CreateMailbox { seq, id, name } => {
                out.u8(1);
                out.u64(*seq);
                out.u32(*id);
                out.str(name);
            }
            Op::Append {
                seq,
                mailbox,
                uid,
                message,
            } => {
                out.u8(2);
                out.u64(*seq);
                out.u32(*mailbox);
                out.u32(*uid);
                out.u64(message.id);
                out.u64(message.blob);
                out.u32(message.size);
                out.i64(message.received);
                out.str(&message.from);
                out.str(&message.to);
                out.str(&message.subject);
                out.str(&message.msgid);
                out.u32(message.keywords);
            }
            Op::SetKeywords {
                seq,
                message,
                keywords,
            } => {
                out.u8(3);
                out.u64(*seq);
                out.u64(*message);
                out.u32(*keywords);
            }
            Op::AddMembership {
                seq,
                message,
                mailbox,
                uid,
            } => {
                out.u8(4);
                out.u64(*seq);
                out.u64(*message);
                out.u32(*mailbox);
                out.u32(*uid);
            }
            Op::RemoveMembership { seq, mailbox, uid } => {
                out.u8(5);
                out.u64(*seq);
                out.u32(*mailbox);
                out.u32(*uid);
            }
        }
        out.0
    }

    pub fn decode(bytes: &[u8]) -> R<Op> {
        let mut input = Reader(bytes);
        let format = input.u8()?;
        if format != OP_FORMAT {
            return Err(StoreError(format!("unknown op format {format}")));
        }
        let variant = input.u8()?;
        let seq = input.u64()?;
        let op = match variant {
            1 => Op::CreateMailbox {
                seq,
                id: input.u32()?,
                name: input.str()?,
            },
            2 => Op::Append {
                seq,
                mailbox: input.u32()?,
                uid: input.u32()?,
                message: Message {
                    id: input.u64()?,
                    blob: input.u64()?,
                    size: input.u32()?,
                    received: input.i64()?,
                    from: input.str()?,
                    to: input.str()?,
                    subject: input.str()?,
                    msgid: input.str()?,
                    keywords: input.u32()?,
                },
            },
            3 => Op::SetKeywords {
                seq,
                message: input.u64()?,
                keywords: input.u32()?,
            },
            4 => Op::AddMembership {
                seq,
                message: input.u64()?,
                mailbox: input.u32()?,
                uid: input.u32()?,
            },
            5 => Op::RemoveMembership {
                seq,
                mailbox: input.u32()?,
                uid: input.u32()?,
            },
            other => return Err(StoreError(format!("unknown op variant {other}"))),
        };
        if !input.0.is_empty() {
            return Err(StoreError("trailing bytes after op".into()));
        }
        Ok(op)
    }
}

/// The storage primitives `prepare` and `apply` run on, inside one engine
/// transaction.
pub trait Tx {
    fn mailbox(&mut self, id: u32) -> R<Option<Mailbox>>;
    fn put_mailbox(&mut self, mailbox: &Mailbox) -> R<()>;
    fn message(&mut self, id: u64) -> R<Option<Message>>;
    fn put_message(&mut self, message: &Message) -> R<()>;
    fn membership(&mut self, mailbox: u32, uid: u32) -> R<Option<Membership>>;
    /// The membership of `mailbox` with the smallest UID at or after `uid`.
    fn membership_from(&mut self, mailbox: u32, uid: u32) -> R<Option<Membership>>;
    /// (mailbox, uid) of every membership of `message`.
    fn memberships_of(&mut self, message: u64) -> R<Vec<(u32, u32)>>;
    /// Inserts or replaces a membership; `previous` is the row it replaces.
    fn put_membership(&mut self, membership: &Membership, previous: Option<&Membership>) -> R<()>;
    fn remove_membership(&mut self, membership: &Membership) -> R<()>;
    fn put_vanished(&mut self, mailbox: u32, uid: u32, modseq: u64) -> R<()>;
    fn log(&mut self, seq: u64, op: &[u8]) -> R<()>;
    fn index(&mut self, doc: &IndexDoc<'_>) -> R<()>;
}

/// Resolves `intent` against the store; `None` when it has nothing to do.
pub fn prepare(intent: &Intent, meta: &Meta, tx: &mut dyn Tx) -> R<Option<Op>> {
    let seq = meta.last_seq + 1;
    Ok(match intent {
        Intent::CreateMailbox { name } => Some(Op::CreateMailbox {
            seq,
            id: meta.next_mailbox,
            name: name.clone(),
        }),
        Intent::Append {
            mailbox, message, ..
        } => {
            let Some(target) = tx.mailbox(*mailbox)? else {
                return Err(StoreError(format!("append to unknown mailbox {mailbox}")));
            };
            let mut message = message.clone();
            message.id = meta.next_message;
            Some(Op::Append {
                seq,
                mailbox: *mailbox,
                uid: target.uidnext,
                message,
            })
        }
        Intent::SetKeywords { message, keywords } => {
            tx.message(*message)?.map(|_| Op::SetKeywords {
                seq,
                message: *message,
                keywords: *keywords,
            })
        }
        Intent::Copy { message, mailbox } => match (tx.message(*message)?, tx.mailbox(*mailbox)?) {
            (Some(_), Some(target)) => Some(Op::AddMembership {
                seq,
                message: *message,
                mailbox: *mailbox,
                uid: target.uidnext,
            }),
            _ => None,
        },
        Intent::RemoveFrom { mailbox, uid } => {
            tx.membership_from(*mailbox, *uid)?
                .map(|found| Op::RemoveMembership {
                    seq,
                    mailbox: *mailbox,
                    uid: found.uid,
                })
        }
    })
}

fn touch_mailbox(tx: &mut dyn Tx, id: u32, seq: u64, uid: Option<u32>) -> R<()> {
    let mut mailbox = tx
        .mailbox(id)?
        .ok_or_else(|| StoreError(format!("unknown mailbox {id}")))?;
    mailbox.highestmodseq = seq;
    if let Some(uid) = uid {
        mailbox.uidnext = mailbox.uidnext.max(uid + 1);
    }
    tx.put_mailbox(&mailbox)
}

/// Executes `op`, logs it, and advances `meta`. `text` is the body text of
/// an `Append`, for its derived index rows.
pub fn apply(op: &Op, text: Option<&str>, meta: &mut Meta, tx: &mut dyn Tx) -> R<()> {
    let seq = op.seq();
    if seq <= meta.last_seq {
        return Err(StoreError(format!(
            "op seq {seq} not after {}",
            meta.last_seq
        )));
    }
    match op {
        Op::CreateMailbox { id, name, .. } => {
            tx.put_mailbox(&Mailbox {
                id: *id,
                name: name.clone(),
                uidnext: 1,
                highestmodseq: seq,
            })?;
            meta.next_mailbox = meta.next_mailbox.max(id + 1);
        }
        Op::Append {
            mailbox,
            uid,
            message,
            ..
        } => {
            tx.put_message(message)?;
            tx.put_membership(
                &Membership {
                    mailbox: *mailbox,
                    uid: *uid,
                    message: message.id,
                    modseq: seq,
                },
                None,
            )?;
            touch_mailbox(tx, *mailbox, seq, Some(*uid))?;
            meta.next_message = meta.next_message.max(message.id + 1);
            let body = text.ok_or_else(|| StoreError("append without its text".into()))?;
            tx.index(&IndexDoc {
                id: message.id,
                subject: &message.subject,
                from: &message.from,
                to: &message.to,
                body,
            })?;
        }
        Op::SetKeywords {
            message, keywords, ..
        } => {
            let mut row = tx
                .message(*message)?
                .ok_or_else(|| StoreError(format!("unknown message {message}")))?;
            row.keywords = *keywords;
            tx.put_message(&row)?;
            for (mailbox, uid) in tx.memberships_of(*message)? {
                let previous = tx
                    .membership(mailbox, uid)?
                    .ok_or_else(|| StoreError("membership index out of step".into()))?;
                let mut updated = previous.clone();
                updated.modseq = seq;
                tx.put_membership(&updated, Some(&previous))?;
                touch_mailbox(tx, mailbox, seq, None)?;
            }
        }
        Op::AddMembership {
            message,
            mailbox,
            uid,
            ..
        } => {
            tx.put_membership(
                &Membership {
                    mailbox: *mailbox,
                    uid: *uid,
                    message: *message,
                    modseq: seq,
                },
                None,
            )?;
            touch_mailbox(tx, *mailbox, seq, Some(*uid))?;
        }
        Op::RemoveMembership { mailbox, uid, .. } => {
            let found = tx
                .membership(*mailbox, *uid)?
                .ok_or_else(|| StoreError(format!("no membership {mailbox}/{uid}")))?;
            tx.remove_membership(&found)?;
            tx.put_vanished(*mailbox, *uid, seq)?;
            touch_mailbox(tx, *mailbox, seq, None)?;
        }
    }
    tx.log(seq, &op.encode())?;
    meta.last_seq = seq;
    Ok(())
}

/// Prepares and applies a batch; returns the ops and whether one appended.
pub fn run_batch(intents: &[Intent], meta: &mut Meta, tx: &mut dyn Tx) -> R<bool> {
    let mut appended = false;
    for intent in intents {
        if let Some(op) = prepare(intent, meta, tx)? {
            let text = match intent {
                Intent::Append { text, .. } => Some(text.as_str()),
                _ => None,
            };
            appended |= matches!(op, Op::Append { .. });
            apply(&op, text, meta, tx)?;
        }
    }
    Ok(appended)
}

/// Applies logged ops (replay), rebuilding derived index rows.
pub fn run_replay(
    ops: &[Op],
    corpus: &crate::workload::Corpus,
    meta: &mut Meta,
    tx: &mut dyn Tx,
) -> R<bool> {
    let mut appended = false;
    for op in ops {
        let text = match op {
            Op::Append { message, .. } => {
                appended = true;
                Some(corpus.body_text(message.blob))
            }
            _ => None,
        };
        apply(op, text.as_deref(), meta, tx)?;
    }
    Ok(appended)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListRow {
    pub uid: u32,
    pub message: u64,
    pub modseq: u64,
    pub keywords: u32,
    pub size: u32,
    pub received: i64,
    pub subject: String,
    pub from: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// (uid, modseq, keywords) of memberships changed after the given seq.
    pub changed: Vec<(u32, u64, u32)>,
    /// UIDs removed after the given seq.
    pub vanished: Vec<u32>,
}

#[derive(Clone, Debug)]
pub enum Query {
    Word(String),
    And(String, String),
    Phrase(String, String),
    /// A token of the From header and a word anywhere.
    FromAnd {
        from: String,
        word: String,
    },
}

impl Query {
    pub fn kind(&self) -> &'static str {
        match self {
            Query::Word(_) => "fts_word",
            Query::And(..) => "fts_and",
            Query::Phrase(..) => "fts_phrase",
            Query::FromAnd { .. } => "fts_from_and_word",
        }
    }
}

/// Everything op-logged, in key order, hashed: two stores with equal
/// dumps hold the same logical state. Derived rows are compared through
/// search results, separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dump {
    pub meta: Meta,
    pub mailboxes: u64,
    pub messages: u64,
    pub memberships: u64,
    pub vanished: u64,
    pub oplog: u64,
    pub hash: u64,
}

pub struct Fnv(u64);

impl Fnv {
    pub fn new() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 ^= bytes.len() as u64;
    }

    pub fn u64(&mut self, value: u64) {
        self.bytes(&value.to_be_bytes());
    }

    pub fn finish(&self) -> u64 {
        self.0
    }
}

/// Builds a [`Dump`] from rows the engine streams in key order.
pub struct DumpBuilder {
    hash: Fnv,
    counts: [u64; 5],
}

impl DumpBuilder {
    pub fn new() -> Self {
        DumpBuilder {
            hash: Fnv::new(),
            counts: [0; 5],
        }
    }

    pub fn mailbox(&mut self, mailbox: &Mailbox) {
        self.counts[0] += 1;
        self.hash.bytes(b"mailbox");
        self.hash.u64(u64::from(mailbox.id));
        self.hash.bytes(mailbox.name.as_bytes());
        self.hash.u64(u64::from(mailbox.uidnext));
        self.hash.u64(mailbox.highestmodseq);
    }

    pub fn message(&mut self, message: &Message) {
        self.counts[1] += 1;
        self.hash.bytes(b"message");
        self.hash.u64(message.id);
        self.hash.u64(message.blob);
        self.hash.u64(u64::from(message.size));
        self.hash.u64(message.received as u64);
        self.hash.bytes(message.from.as_bytes());
        self.hash.bytes(message.to.as_bytes());
        self.hash.bytes(message.subject.as_bytes());
        self.hash.bytes(message.msgid.as_bytes());
        self.hash.u64(u64::from(message.keywords));
    }

    pub fn membership(&mut self, membership: &Membership) {
        self.counts[2] += 1;
        self.hash.bytes(b"membership");
        self.hash.u64(u64::from(membership.mailbox));
        self.hash.u64(u64::from(membership.uid));
        self.hash.u64(membership.message);
        self.hash.u64(membership.modseq);
    }

    pub fn vanished(&mut self, mailbox: u32, modseq: u64, uid: u32) {
        self.counts[3] += 1;
        self.hash.bytes(b"vanished");
        self.hash.u64(u64::from(mailbox));
        self.hash.u64(modseq);
        self.hash.u64(u64::from(uid));
    }

    pub fn oplog(&mut self, seq: u64, op: &[u8]) {
        self.counts[4] += 1;
        self.hash.bytes(b"op");
        self.hash.u64(seq);
        self.hash.bytes(op);
    }

    pub fn finish(mut self, meta: Meta) -> Dump {
        self.hash.u64(meta.last_seq);
        self.hash.u64(meta.next_message);
        self.hash.u64(u64::from(meta.next_mailbox));
        Dump {
            meta,
            mailboxes: self.counts[0],
            messages: self.counts[1],
            memberships: self.counts[2],
            vanished: self.counts[3],
            oplog: self.counts[4],
            hash: self.hash.finish(),
        }
    }
}

/// Result of an engine's integrity check after a crash.
#[derive(Clone, Debug)]
pub struct Integrity {
    pub ok: bool,
    pub detail: String,
    pub messages: u64,
    pub index_docs: u64,
    pub appends_logged: u64,
}

/// One account store, on either engine.
pub trait Store {
    /// Applies a batch atomically; returns the last `seq`. Returns only
    /// once the batch is durable and searchable (the acknowledgement).
    fn submit(&mut self, intents: &[Intent]) -> R<u64>;
    /// Applies logged ops onto this store (replay).
    fn replay(&mut self, ops: &[Op]) -> R<u64>;
    fn meta(&mut self) -> R<Meta>;
    fn mailbox(&mut self, id: u32) -> R<Option<Mailbox>>;
    /// Memberships of `mailbox` with `low <= uid <= high`, with message
    /// metadata (FETCH FLAGS, RFC822.SIZE, INTERNALDATE, part of ENVELOPE).
    fn list(&mut self, mailbox: u32, low: u32, high: u32) -> R<Vec<ListRow>>;
    /// Incremental resync of `mailbox` from `since` (QRESYNC).
    fn changes(&mut self, mailbox: u32, since: u64) -> R<Changes>;
    /// Matching message ids, ascending.
    fn search(&mut self, query: &Query) -> R<Vec<u64>>;
    /// Ops with `seq > after`, at most `limit`.
    fn oplog(&mut self, after: u64, limit: usize) -> R<Vec<Op>>;
    fn dump(&mut self) -> R<Dump>;
    fn integrity(&mut self) -> R<Integrity>;
    /// Drops write-side handles, as an account idle for 5 minutes does.
    fn close_writer(&mut self);
    /// Opens write-side handles, as the first write after idle does.
    fn open_writer(&mut self) -> R<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_message() -> Message {
        Message {
            id: 42,
            blob: 7,
            size: 1234,
            received: -5,
            from: "a@b".into(),
            to: "c@d".into(),
            subject: "hello".into(),
            msgid: "<x@y>".into(),
            keywords: 3,
        }
    }

    #[test]
    fn every_op_variant_round_trips() {
        let ops = [
            Op::CreateMailbox {
                seq: 1,
                id: 2,
                name: "INBOX".into(),
            },
            Op::Append {
                seq: 2,
                mailbox: 1,
                uid: 9,
                message: sample_message(),
            },
            Op::SetKeywords {
                seq: 3,
                message: 42,
                keywords: 5,
            },
            Op::AddMembership {
                seq: 4,
                message: 42,
                mailbox: 3,
                uid: 1,
            },
            Op::RemoveMembership {
                seq: 5,
                mailbox: 3,
                uid: 1,
            },
        ];
        for op in ops {
            assert_eq!(Op::decode(&op.encode()).unwrap(), op);
        }
    }

    #[test]
    fn the_encoding_is_fixed() {
        let op = Op::SetKeywords {
            seq: 0x0102,
            message: 3,
            keywords: 4,
        };
        assert_eq!(
            op.encode(),
            [
                1, 3, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 4
            ]
        );
    }

    #[test]
    fn truncated_or_extended_ops_are_refused() {
        let bytes = Op::RemoveMembership {
            seq: 1,
            mailbox: 2,
            uid: 3,
        }
        .encode();
        assert!(Op::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Op::decode(&longer).is_err());
    }
}
