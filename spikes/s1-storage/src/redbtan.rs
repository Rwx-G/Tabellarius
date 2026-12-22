//! The store slice on redb + tantivy, both encrypted (`enc_redb`,
//! `enc_tantivy`).
//!
//! Metadata, memberships, their secondary indexes and the op log live in
//! one redb file (`account.redb`); the full-text index in a tantivy index
//! (`index/`) with one document per message (`id` fast field, four text
//! fields with positions, nothing stored). The two engines cannot share a
//! transaction, so the order is: redb commit (op log and metadata durable),
//! then tantivy commit whose payload is the last `seq` it indexes; only
//! then is the submission acknowledged. A crash between the two leaves the
//! index behind the op log, and every writer start catches the index up
//! from the op log (index rows are derived, AD-17), so the acknowledged
//! state is always both durable and searchable.

use std::path::Path;

use redb::{
    Builder, Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition, WriteTransaction,
};
use tantivy::collector::{Collector, SegmentCollector};
use tantivy::columnar::Column;
use tantivy::query::{BooleanQuery, Occur, PhraseQuery, Query as TantivyQuery, TermQuery};
use tantivy::schema::{FAST, Field, INDEXED, IndexRecordOption, Schema, TEXT};
use tantivy::{
    DocId, Index, IndexReader, IndexSettings, IndexWriter, ReloadPolicy, Score, SegmentReader,
    TantivyDocument, Term,
};

use crate::enc_redb::EncBackend;
use crate::enc_tantivy::EncDirectory;
use crate::keys::{ChunkCipher, account_dek};
use crate::model::{
    Changes, Dump, DumpBuilder, IndexDoc, Integrity, Intent, ListRow, Mailbox, Membership, Message,
    Meta, Op, Query, R, Store, StoreError, Tx, run_batch, run_replay,
};
use crate::workload::Corpus;

pub const INDEX_DIR: &str = "index";
const CACHE_BYTES: usize = 4 * 1024 * 1024;
/// tantivy's minimum per-thread indexing arena (15 MB) is its floor.
pub const WRITER_BUDGET: usize = 32 * 1024 * 1024;

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const MAILBOXES: TableDefinition<u32, &[u8]> = TableDefinition::new("mailboxes");
const MESSAGES: TableDefinition<u64, &[u8]> = TableDefinition::new("messages");
/// (mailbox, uid) -> (message, modseq)
const MEMBERSHIPS: TableDefinition<(u32, u32), (u64, u64)> = TableDefinition::new("memberships");
/// (mailbox, modseq, uid): the changes-since index.
const BY_MODSEQ: TableDefinition<(u32, u64, u32), ()> = TableDefinition::new("by_modseq");
/// (message, mailbox, uid): memberships of a message.
const BY_MESSAGE: TableDefinition<(u64, u32, u32), ()> = TableDefinition::new("by_message");
const VANISHED: TableDefinition<(u32, u64, u32), ()> = TableDefinition::new("vanished");
const OPLOG: TableDefinition<u64, &[u8]> = TableDefinition::new("oplog");

fn db_error(error: impl Into<redb::Error>) -> StoreError {
    StoreError::new("redb", error.into())
}

fn index_error(error: tantivy::TantivyError) -> StoreError {
    StoreError::new("tantivy", error)
}

pub fn redb_cipher(account: u32) -> ChunkCipher {
    ChunkCipher::new(
        &account_dek(account),
        "redb-block-v1",
        crate::enc_redb::FILE,
        1,
    )
}

pub fn tantivy_cipher(account: u32) -> ChunkCipher {
    ChunkCipher::new(&account_dek(account), "tantivy-file-v1", INDEX_DIR, 1)
}

fn put_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (head, rest) = input.split_at(len);
    *input = rest;
    head
}

fn take_str(input: &mut &[u8]) -> String {
    let len = u32::from_be_bytes(take(input, 4).try_into().expect("4")) as usize;
    String::from_utf8_lossy(take(input, len)).into_owned()
}

fn take_u64(input: &mut &[u8]) -> u64 {
    u64::from_be_bytes(take(input, 8).try_into().expect("8"))
}

fn take_u32(input: &mut &[u8]) -> u32 {
    u32::from_be_bytes(take(input, 4).try_into().expect("4"))
}

fn encode_mailbox(mailbox: &Mailbox) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&mailbox.uidnext.to_be_bytes());
    out.extend_from_slice(&mailbox.highestmodseq.to_be_bytes());
    put_str(&mut out, &mailbox.name);
    out
}

fn decode_mailbox(id: u32, mut input: &[u8]) -> Mailbox {
    Mailbox {
        id,
        uidnext: take_u32(&mut input),
        highestmodseq: take_u64(&mut input),
        name: take_str(&mut input),
    }
}

fn encode_message(message: &Message) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&message.blob.to_be_bytes());
    out.extend_from_slice(&message.size.to_be_bytes());
    out.extend_from_slice(&message.received.to_be_bytes());
    out.extend_from_slice(&message.keywords.to_be_bytes());
    put_str(&mut out, &message.from);
    put_str(&mut out, &message.to);
    put_str(&mut out, &message.subject);
    put_str(&mut out, &message.msgid);
    out
}

fn decode_message(id: u64, mut input: &[u8]) -> Message {
    Message {
        id,
        blob: take_u64(&mut input),
        size: take_u32(&mut input),
        received: take_u64(&mut input) as i64,
        keywords: take_u32(&mut input),
        from: take_str(&mut input),
        to: take_str(&mut input),
        subject: take_str(&mut input),
        msgid: take_str(&mut input),
    }
}

#[derive(Clone, Copy)]
struct Fields {
    id: Field,
    subject: Field,
    from: Field,
    to: Field,
    body: Field,
}

impl Fields {
    fn text(&self) -> [Field; 4] {
        [self.subject, self.from, self.to, self.body]
    }
}

fn schema() -> Schema {
    let mut builder = Schema::builder();
    builder.add_u64_field("id", INDEXED | FAST);
    builder.add_text_field("subject", TEXT);
    builder.add_text_field("hfrom", TEXT);
    builder.add_text_field("hto", TEXT);
    builder.add_text_field("body", TEXT);
    builder.build()
}

pub struct RedbTantivy {
    db: Database,
    index: Index,
    reader: IndexReader,
    writer: Option<IndexWriter<TantivyDocument>>,
    fields: Fields,
    corpus: &'static Corpus,
    quick_repair: bool,
    /// `false` only for the power-loss negative control: redb commits with
    /// `Durability::None`, acknowledged before anything reaches the disk.
    durable: bool,
}

struct Tables<'t> {
    meta: redb::Table<'t, &'static str, u64>,
    mailboxes: redb::Table<'t, u32, &'static [u8]>,
    messages: redb::Table<'t, u64, &'static [u8]>,
    memberships: redb::Table<'t, (u32, u32), (u64, u64)>,
    by_modseq: redb::Table<'t, (u32, u64, u32), ()>,
    by_message: redb::Table<'t, (u64, u32, u32), ()>,
    vanished: redb::Table<'t, (u32, u64, u32), ()>,
    oplog: redb::Table<'t, u64, &'static [u8]>,
}

impl<'t> Tables<'t> {
    fn open(txn: &'t WriteTransaction) -> R<Self> {
        Ok(Self {
            meta: txn.open_table(META).map_err(db_error)?,
            mailboxes: txn.open_table(MAILBOXES).map_err(db_error)?,
            messages: txn.open_table(MESSAGES).map_err(db_error)?,
            memberships: txn.open_table(MEMBERSHIPS).map_err(db_error)?,
            by_modseq: txn.open_table(BY_MODSEQ).map_err(db_error)?,
            by_message: txn.open_table(BY_MESSAGE).map_err(db_error)?,
            vanished: txn.open_table(VANISHED).map_err(db_error)?,
            oplog: txn.open_table(OPLOG).map_err(db_error)?,
        })
    }

    fn read_meta(&self) -> R<Meta> {
        let get = |key: &str, default: u64| -> R<u64> {
            Ok(self
                .meta
                .get(key)
                .map_err(db_error)?
                .map_or(default, |value| value.value()))
        };
        Ok(Meta {
            last_seq: get("last_seq", 0)?,
            next_message: get("next_message", 1)?,
            next_mailbox: get("next_mailbox", 1)? as u32,
        })
    }

    fn write_meta(&mut self, meta: &Meta) -> R<()> {
        self.meta
            .insert("last_seq", meta.last_seq)
            .map_err(db_error)?;
        self.meta
            .insert("next_message", meta.next_message)
            .map_err(db_error)?;
        self.meta
            .insert("next_mailbox", u64::from(meta.next_mailbox))
            .map_err(db_error)?;
        Ok(())
    }
}

struct RedbTx<'t, 'w> {
    tables: Tables<'t>,
    writer: &'w IndexWriter<TantivyDocument>,
    fields: Fields,
}

impl Tx for RedbTx<'_, '_> {
    fn mailbox(&mut self, id: u32) -> R<Option<Mailbox>> {
        Ok(self
            .tables
            .mailboxes
            .get(id)
            .map_err(db_error)?
            .map(|value| decode_mailbox(id, value.value())))
    }

    fn put_mailbox(&mut self, mailbox: &Mailbox) -> R<()> {
        self.tables
            .mailboxes
            .insert(mailbox.id, encode_mailbox(mailbox).as_slice())
            .map_err(db_error)
            .map(drop)
    }

    fn message(&mut self, id: u64) -> R<Option<Message>> {
        Ok(self
            .tables
            .messages
            .get(id)
            .map_err(db_error)?
            .map(|value| decode_message(id, value.value())))
    }

    fn put_message(&mut self, message: &Message) -> R<()> {
        self.tables
            .messages
            .insert(message.id, encode_message(message).as_slice())
            .map_err(db_error)
            .map(drop)
    }

    fn membership(&mut self, mailbox: u32, uid: u32) -> R<Option<Membership>> {
        Ok(self
            .tables
            .memberships
            .get((mailbox, uid))
            .map_err(db_error)?
            .map(|value| {
                let (message, modseq) = value.value();
                Membership {
                    mailbox,
                    uid,
                    message,
                    modseq,
                }
            }))
    }

    fn membership_from(&mut self, mailbox: u32, uid: u32) -> R<Option<Membership>> {
        let mut range = self
            .tables
            .memberships
            .range((mailbox, uid)..=(mailbox, u32::MAX))
            .map_err(db_error)?;
        match range.next() {
            None => Ok(None),
            Some(entry) => {
                let (key, value) = entry.map_err(db_error)?;
                let (mailbox, uid) = key.value();
                let (message, modseq) = value.value();
                Ok(Some(Membership {
                    mailbox,
                    uid,
                    message,
                    modseq,
                }))
            }
        }
    }

    fn memberships_of(&mut self, message: u64) -> R<Vec<(u32, u32)>> {
        self.tables
            .by_message
            .range((message, 0, 0)..=(message, u32::MAX, u32::MAX))
            .map_err(db_error)?
            .map(|entry| {
                let (key, _) = entry.map_err(db_error)?;
                let (_, mailbox, uid) = key.value();
                Ok((mailbox, uid))
            })
            .collect()
    }

    fn put_membership(&mut self, membership: &Membership, previous: Option<&Membership>) -> R<()> {
        let Membership {
            mailbox,
            uid,
            message,
            modseq,
        } = *membership;
        if let Some(previous) = previous {
            self.tables
                .by_modseq
                .remove((previous.mailbox, previous.modseq, previous.uid))
                .map_err(db_error)?;
        }
        self.tables
            .memberships
            .insert((mailbox, uid), (message, modseq))
            .map_err(db_error)?;
        self.tables
            .by_modseq
            .insert((mailbox, modseq, uid), ())
            .map_err(db_error)?;
        self.tables
            .by_message
            .insert((message, mailbox, uid), ())
            .map_err(db_error)?;
        Ok(())
    }

    fn remove_membership(&mut self, membership: &Membership) -> R<()> {
        self.tables
            .memberships
            .remove((membership.mailbox, membership.uid))
            .map_err(db_error)?;
        self.tables
            .by_modseq
            .remove((membership.mailbox, membership.modseq, membership.uid))
            .map_err(db_error)?;
        self.tables
            .by_message
            .remove((membership.message, membership.mailbox, membership.uid))
            .map_err(db_error)?;
        Ok(())
    }

    fn put_vanished(&mut self, mailbox: u32, uid: u32, modseq: u64) -> R<()> {
        self.tables
            .vanished
            .insert((mailbox, modseq, uid), ())
            .map_err(db_error)
            .map(drop)
    }

    fn log(&mut self, seq: u64, op: &[u8]) -> R<()> {
        self.tables
            .oplog
            .insert(seq, op)
            .map_err(db_error)
            .map(drop)
    }

    fn index(&mut self, doc: &IndexDoc<'_>) -> R<()> {
        add_document(self.writer, self.fields, doc)
    }
}

fn add_document(
    writer: &IndexWriter<TantivyDocument>,
    fields: Fields,
    doc: &IndexDoc<'_>,
) -> R<()> {
    let mut document = TantivyDocument::new();
    document.add_u64(fields.id, doc.id);
    document.add_text(fields.subject, doc.subject);
    document.add_text(fields.from, doc.from);
    document.add_text(fields.to, doc.to);
    document.add_text(fields.body, doc.body);
    writer.add_document(document).map_err(index_error).map(drop)
}

/// Collects the `id` fast field of every match.
struct Ids;

struct SegmentIds {
    column: Column<u64>,
    ids: Vec<u64>,
}

impl Collector for Ids {
    type Fruit = Vec<u64>;
    type Child = SegmentIds;

    fn for_segment(&self, _: u32, segment: &SegmentReader) -> tantivy::Result<SegmentIds> {
        Ok(SegmentIds {
            column: segment.fast_fields().u64("id")?,
            ids: Vec::new(),
        })
    }

    fn requires_scoring(&self) -> bool {
        false
    }

    fn merge_fruits(&self, fruits: Vec<Vec<u64>>) -> tantivy::Result<Vec<u64>> {
        let mut ids: Vec<u64> = fruits.into_iter().flatten().collect();
        ids.sort_unstable();
        Ok(ids)
    }
}

impl SegmentCollector for SegmentIds {
    type Fruit = Vec<u64>;

    fn collect(&mut self, doc: DocId, _: Score) {
        if let Some(id) = self.column.first(doc) {
            self.ids.push(id);
        }
    }

    fn harvest(self) -> Vec<u64> {
        self.ids
    }
}

impl RedbTantivy {
    /// Opens or creates the store of `account` in `directory`. `plain`
    /// stores both engines without the cipher (control runs only).
    pub fn open(
        directory: &Path,
        account: u32,
        plain: bool,
        quick_repair: bool,
        corpus: &'static Corpus,
    ) -> R<Self> {
        std::fs::create_dir_all(directory).map_err(|e| StoreError::new("mkdir", e))?;
        let path = directory.join(crate::enc_redb::FILE);
        let mut builder = Builder::new();
        builder.set_cache_size(CACHE_BYTES);
        let db = if plain {
            builder.create(&path).map_err(db_error)?
        } else {
            let backend = EncBackend::open(&path, redb_cipher(account))
                .map_err(|e| StoreError::new("redb backend", e))?;
            builder.create_with_backend(backend).map_err(db_error)?
        };
        let fresh = {
            let txn = db.begin_read().map_err(db_error)?;
            matches!(
                txn.open_table(META),
                Err(redb::TableError::TableDoesNotExist(_))
            )
        };
        if fresh {
            let txn = db.begin_write().map_err(db_error)?;
            Tables::open(&txn)?.write_meta(&Meta::empty())?;
            txn.commit().map_err(db_error)?;
        }
        let cipher = (!plain).then(|| tantivy_cipher(account));
        let index_directory = EncDirectory::open(&directory.join(INDEX_DIR), cipher)
            .map_err(|e| StoreError::new("index directory", e))?;
        let index = if tantivy::Directory::exists(&index_directory, Path::new("meta.json"))
            .map_err(|e| StoreError::new("index directory", e))?
        {
            Index::open(index_directory).map_err(index_error)?
        } else {
            Index::create(index_directory, schema(), IndexSettings::default())
                .map_err(index_error)?
        };
        let schema = index.schema();
        let field = |name: &str| schema.get_field(name).map_err(index_error);
        let fields = Fields {
            id: field("id")?,
            subject: field("subject")?,
            from: field("hfrom")?,
            to: field("hto")?,
            body: field("body")?,
        };
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()
            .map_err(index_error)?;
        Ok(Self {
            db,
            index,
            reader,
            writer: None,
            fields,
            corpus,
            quick_repair,
            durable: true,
        })
    }

    /// Commits with `Durability::None` from now on (the power-loss
    /// negative control).
    pub fn without_durability(mut self) -> Self {
        self.durable = false;
        self
    }

    fn indexed_seq(&self) -> R<u64> {
        Ok(self
            .index
            .load_metas()
            .map_err(index_error)?
            .payload
            .and_then(|payload| payload.parse().ok())
            .unwrap_or(0))
    }

    fn commit_index(&mut self, seq: u64) -> R<()> {
        let writer = self.writer.as_mut().expect("writer open");
        let outcome = writer.prepare_commit().and_then(|mut prepared| {
            prepared.set_payload(&seq.to_string());
            prepared.commit()
        });
        if let Err(error) = outcome {
            self.writer = None;
            return Err(index_error(error));
        }
        self.reader.reload().map_err(index_error)
    }

    /// Indexes every append the op log holds past the index's payload.
    fn catch_up(&mut self) -> R<u64> {
        let indexed = self.indexed_seq()?;
        let last = self.meta()?.last_seq;
        if indexed >= last {
            return Ok(0);
        }
        let mut added = 0;
        let mut after = indexed;
        loop {
            let ops = self.oplog(after, 1_000)?;
            let Some(final_op) = ops.last() else { break };
            after = final_op.seq();
            let writer = self.writer.as_ref().expect("writer open");
            for op in &ops {
                if let Op::Append { message, .. } = op {
                    let text = self.corpus.body_text(message.blob);
                    add_document(
                        writer,
                        self.fields,
                        &IndexDoc {
                            id: message.id,
                            subject: &message.subject,
                            from: &message.from,
                            to: &message.to,
                            body: &text,
                        },
                    )?;
                    added += 1;
                }
            }
        }
        self.commit_index(last)?;
        Ok(added)
    }

    /// Waits for tantivy's background merges (end of a bulk load).
    pub fn finish_merges(&mut self) -> R<()> {
        if let Some(writer) = self.writer.take() {
            writer.wait_merging_threads().map_err(index_error)?;
        }
        self.reader.reload().map_err(index_error)
    }

    pub fn segments(&self) -> usize {
        self.reader.searcher().segment_readers().len()
    }

    fn write(&mut self, body: impl FnOnce(&mut RedbTx<'_, '_>, &mut Meta) -> R<bool>) -> R<u64> {
        self.open_writer()?;
        let mut txn = self.db.begin_write().map_err(db_error)?;
        if self.quick_repair {
            txn.set_quick_repair(true);
        }
        if !self.durable {
            txn.set_durability(Durability::None)
                .map_err(|e| StoreError::new("redb durability", e))?;
        }
        let writer = self.writer.as_ref().expect("writer open");
        let outcome = (|| {
            let tables = Tables::open(&txn)?;
            let mut tx = RedbTx {
                tables,
                writer,
                fields: self.fields,
            };
            let mut meta = tx.tables.read_meta()?;
            let appended = body(&mut tx, &mut meta)?;
            tx.tables.write_meta(&meta)?;
            Ok((meta.last_seq, appended))
        })();
        let committed = outcome.and_then(|done| txn.commit().map_err(db_error).map(|()| done));
        let (seq, appended) = match committed {
            Ok(done) => done,
            Err(error) => {
                let rolled_back = self.writer.as_mut().map(|writer| writer.rollback());
                if !matches!(rolled_back, Some(Ok(_))) {
                    self.writer = None;
                }
                return Err(error);
            }
        };
        if appended {
            self.commit_index(seq)?;
        }
        Ok(seq)
    }

    fn read<T>(&self, body: impl FnOnce(&redb::ReadTransaction) -> R<T>) -> R<T> {
        let txn = self.db.begin_read().map_err(db_error)?;
        body(&txn)
    }

    fn word_query(&self, word: &str) -> Box<dyn TantivyQuery> {
        Box::new(BooleanQuery::new(
            self.fields
                .text()
                .into_iter()
                .map(|field| {
                    (
                        Occur::Should,
                        Box::new(TermQuery::new(
                            Term::from_field_text(field, word),
                            IndexRecordOption::Basic,
                        )) as Box<dyn TantivyQuery>,
                    )
                })
                .collect(),
        ))
    }
}

impl Store for RedbTantivy {
    fn submit(&mut self, intents: &[Intent]) -> R<u64> {
        self.write(|tx, meta| run_batch(intents, meta, tx))
    }

    fn replay(&mut self, ops: &[Op]) -> R<u64> {
        let corpus = self.corpus;
        self.write(|tx, meta| run_replay(ops, corpus, meta, tx))
    }

    fn meta(&mut self) -> R<Meta> {
        self.read(|txn| {
            let table = txn.open_table(META).map_err(db_error)?;
            let get = |key: &str, default: u64| -> R<u64> {
                Ok(table
                    .get(key)
                    .map_err(db_error)?
                    .map_or(default, |value| value.value()))
            };
            Ok(Meta {
                last_seq: get("last_seq", 0)?,
                next_message: get("next_message", 1)?,
                next_mailbox: get("next_mailbox", 1)? as u32,
            })
        })
    }

    fn mailbox(&mut self, id: u32) -> R<Option<Mailbox>> {
        self.read(|txn| {
            let table = txn.open_table(MAILBOXES).map_err(db_error)?;
            Ok(table
                .get(id)
                .map_err(db_error)?
                .map(|value| decode_mailbox(id, value.value())))
        })
    }

    fn list(&mut self, mailbox: u32, low: u32, high: u32) -> R<Vec<ListRow>> {
        self.read(|txn| {
            let memberships = txn.open_table(MEMBERSHIPS).map_err(db_error)?;
            let messages = txn.open_table(MESSAGES).map_err(db_error)?;
            let mut rows = Vec::new();
            for entry in memberships
                .range((mailbox, low)..=(mailbox, high))
                .map_err(db_error)?
            {
                let (key, value) = entry.map_err(db_error)?;
                let (_, uid) = key.value();
                let (message_id, modseq) = value.value();
                let message = messages
                    .get(message_id)
                    .map_err(db_error)?
                    .map(|value| decode_message(message_id, value.value()))
                    .ok_or_else(|| {
                        StoreError(format!("membership of missing message {message_id}"))
                    })?;
                rows.push(ListRow {
                    uid,
                    message: message_id,
                    modseq,
                    keywords: message.keywords,
                    size: message.size,
                    received: message.received,
                    subject: message.subject,
                    from: message.from,
                });
            }
            Ok(rows)
        })
    }

    fn changes(&mut self, mailbox: u32, since: u64) -> R<Changes> {
        self.read(|txn| {
            let by_modseq = txn.open_table(BY_MODSEQ).map_err(db_error)?;
            let memberships = txn.open_table(MEMBERSHIPS).map_err(db_error)?;
            let messages = txn.open_table(MESSAGES).map_err(db_error)?;
            let vanished_table = txn.open_table(VANISHED).map_err(db_error)?;
            let mut changes = Changes::default();
            let bounds = (mailbox, since.saturating_add(1), 0)..=(mailbox, u64::MAX, u32::MAX);
            for entry in by_modseq.range(bounds.clone()).map_err(db_error)? {
                let (key, _) = entry.map_err(db_error)?;
                let (_, modseq, uid) = key.value();
                let (message_id, _) = memberships
                    .get((mailbox, uid))
                    .map_err(db_error)?
                    .ok_or_else(|| StoreError("modseq index out of step".into()))?
                    .value();
                let keywords = messages
                    .get(message_id)
                    .map_err(db_error)?
                    .map(|value| decode_message(message_id, value.value()).keywords)
                    .unwrap_or(0);
                changes.changed.push((uid, modseq, keywords));
            }
            for entry in vanished_table.range(bounds).map_err(db_error)? {
                let (key, _) = entry.map_err(db_error)?;
                changes.vanished.push(key.value().2);
            }
            Ok(changes)
        })
    }

    fn search(&mut self, query: &Query) -> R<Vec<u64>> {
        let fields = self.fields;
        let built: Box<dyn TantivyQuery> = match query {
            Query::Word(word) => self.word_query(word),
            Query::And(first, second) => Box::new(BooleanQuery::new(vec![
                (Occur::Must, self.word_query(first)),
                (Occur::Must, self.word_query(second)),
            ])),
            Query::Phrase(first, second) => Box::new(BooleanQuery::new(
                fields
                    .text()
                    .into_iter()
                    .map(|field| {
                        (
                            Occur::Should,
                            Box::new(PhraseQuery::new(vec![
                                Term::from_field_text(field, first),
                                Term::from_field_text(field, second),
                            ])) as Box<dyn TantivyQuery>,
                        )
                    })
                    .collect(),
            )),
            Query::FromAnd { from, word } => Box::new(BooleanQuery::new(vec![
                (
                    Occur::Must,
                    Box::new(TermQuery::new(
                        Term::from_field_text(fields.from, from),
                        IndexRecordOption::Basic,
                    )) as Box<dyn TantivyQuery>,
                ),
                (Occur::Must, self.word_query(word)),
            ])),
        };
        self.reader
            .searcher()
            .search(built.as_ref(), &Ids)
            .map_err(index_error)
    }

    fn oplog(&mut self, after: u64, limit: usize) -> R<Vec<Op>> {
        self.read(|txn| {
            let table = txn.open_table(OPLOG).map_err(db_error)?;
            let mut ops = Vec::new();
            for entry in table.range(after.saturating_add(1)..).map_err(db_error)? {
                if ops.len() == limit {
                    break;
                }
                let (_, value) = entry.map_err(db_error)?;
                ops.push(Op::decode(value.value())?);
            }
            Ok(ops)
        })
    }

    fn dump(&mut self) -> R<Dump> {
        let meta = self.meta()?;
        self.read(|txn| {
            let mut builder = DumpBuilder::new();
            for entry in txn
                .open_table(MAILBOXES)
                .map_err(db_error)?
                .iter()
                .map_err(db_error)?
            {
                let (key, value) = entry.map_err(db_error)?;
                builder.mailbox(&decode_mailbox(key.value(), value.value()));
            }
            for entry in txn
                .open_table(MESSAGES)
                .map_err(db_error)?
                .iter()
                .map_err(db_error)?
            {
                let (key, value) = entry.map_err(db_error)?;
                builder.message(&decode_message(key.value(), value.value()));
            }
            for entry in txn
                .open_table(MEMBERSHIPS)
                .map_err(db_error)?
                .iter()
                .map_err(db_error)?
            {
                let (key, value) = entry.map_err(db_error)?;
                let (mailbox, uid) = key.value();
                let (message, modseq) = value.value();
                builder.membership(&Membership {
                    mailbox,
                    uid,
                    message,
                    modseq,
                });
            }
            for entry in txn
                .open_table(VANISHED)
                .map_err(db_error)?
                .iter()
                .map_err(db_error)?
            {
                let (key, _) = entry.map_err(db_error)?;
                let (mailbox, modseq, uid) = key.value();
                builder.vanished(mailbox, modseq, uid);
            }
            for entry in txn
                .open_table(OPLOG)
                .map_err(db_error)?
                .iter()
                .map_err(db_error)?
            {
                let (key, value) = entry.map_err(db_error)?;
                builder.oplog(key.value(), value.value());
            }
            Ok(builder.finish(meta))
        })
    }

    fn integrity(&mut self) -> R<Integrity> {
        let pages = match self.db.check_integrity() {
            Ok(true) => "ok".to_owned(),
            Ok(false) => "repaired".to_owned(),
            Err(error) => format!("{error}"),
        };
        self.open_writer()?;
        let corrupted = self.index.validate_checksum().map_err(index_error)?;
        let index_docs = self.reader.searcher().num_docs();
        let (messages, appends_logged) = self.read(|txn| {
            let messages = txn
                .open_table(MESSAGES)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?;
            let mut appends = 0;
            for entry in txn
                .open_table(OPLOG)
                .map_err(db_error)?
                .iter()
                .map_err(db_error)?
            {
                let (_, value) = entry.map_err(db_error)?;
                if value.value().get(1) == Some(&2) {
                    appends += 1;
                }
            }
            Ok((messages, appends))
        })?;
        Ok(Integrity {
            ok: pages == "ok" && corrupted.is_empty(),
            detail: format!(
                "redb check_integrity {pages}; tantivy corrupted files {}",
                corrupted.len()
            ),
            messages,
            index_docs,
            appends_logged,
        })
    }

    /// A clean close: background merges finish before the writer goes,
    /// so no thread of this store keeps writing after it.
    fn close_writer(&mut self) {
        if let Some(writer) = self.writer.take() {
            let _ = writer.wait_merging_threads();
        }
    }

    fn open_writer(&mut self) -> R<()> {
        if self.writer.is_none() {
            let writer = self
                .index
                .writer_with_num_threads(1, WRITER_BUDGET)
                .map_err(index_error)?;
            self.writer = Some(writer);
            self.catch_up()?;
        }
        Ok(())
    }
}
