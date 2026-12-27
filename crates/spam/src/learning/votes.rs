//! What the accounts say of the senders whose mail they judged by hand, and of its
//! texts, in `global.db`: which account, of which message, keyed hashes of the sender
//! and the fuzzy hash of the text.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_pim::AddressKey;
use tabellarius_store::{DatabaseName, Store, StoreError, Tx, TxError};
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    SPAM_TEXT_HASH_BYTES, SPAM_TEXT_VOTES_PER_ACCOUNT_MAX, SPAM_VOTES_PER_ACCOUNT_MAX,
    SPAM_VOTES_PER_SENDER_MAX,
};

use crate::content::{is_mail_of_anybody, registered};
use crate::family::SpamOp;
use crate::statistics::{Label, Sign};
use crate::texts::TextHash;

/// The op-logged table of the votes.
pub(crate) const VOTES: &str = "spam_votes";
/// That of the accounts whose votes count for nobody else.
pub(crate) const SILENT: &str = "spam_silent_voters";

/// Of the key that signs them, which has other uses.
const LABEL: &[u8] = b"tabellarius spam vote\0";

/// The bytes of a keyed hash.
const KEY_BYTES: usize = 16;

/// What a vote is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Address,
    Domain,
    Text,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Domain => "domain",
            Self::Text => "text",
        }
    }

    /// The keyed hash of `text`, which is what a vote of this kind is on.
    fn key(self, text: &str, sign: Sign<'_>) -> [u8; KEY_BYTES] {
        let data = [LABEL, self.as_str().as_bytes(), b"\0", text.as_bytes()].concat();
        let mut key = [0; KEY_BYTES];
        key.copy_from_slice(&sign(&data)[..KEY_BYTES]);
        key
    }
}

impl RecordVotes {
    /// Of `account`, for so many messages as one op has
    /// ([`SPAM_VOTES_PER_OP`](tabellarius_types::limits::SPAM_VOTES_PER_OP)).
    pub(super) fn of(account: AccountId, votes: Vec<Vote>, taken_back: Vec<MessageId>) -> Self {
        Self {
            account,
            votes,
            taken_back,
        }
    }
}

impl ForgetVotes {
    pub(super) const fn of(account: AccountId) -> Self {
        Self { account }
    }
}

impl SilenceVotes {
    pub(super) const fn of(account: AccountId, is_silent: bool) -> Self {
        Self { account, is_silent }
    }
}

impl PruneVotes {
    pub(super) const fn before(before: i64) -> Self {
        Self { before }
    }
}

/// A sender whom authentication proves, by keyed hashes.
///
/// `Debug` shows neither.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Sender {
    address: [u8; KEY_BYTES],
    /// None where anybody can have an address: the others there are not to pay.
    domain: Option<[u8; KEY_BYTES]>,
}

impl fmt::Debug for Sender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Sender").finish_non_exhaustive()
    }
}

impl Sender {
    /// The sender at `address`, whose domain is `domain`, in lower case.
    pub(crate) fn of(address: &AddressKey, domain: &str, sign: Sign<'_>) -> Self {
        Self {
            address: Kind::Address.key(address.as_str(), sign),
            domain: (!is_mail_of_anybody(domain)).then(|| Kind::Domain.key(domain, sign)),
        }
    }

    fn keys(&self) -> impl Iterator<Item = (Kind, &[u8; KEY_BYTES])> {
        let domain = self.domain.as_ref().map(|key| (Kind::Domain, key));
        std::iter::once((Kind::Address, &self.address)).chain(domain)
    }
}

/// The text of a message, and whom the message says it is from: a keyed hash of what
/// somebody registered. Nothing has to prove it, since no vote on a text is one on its
/// author.
///
/// `Debug` shows neither.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct SaidText {
    pub(super) hash: TextHash,
    pub(super) author: [u8; KEY_BYTES],
}

impl fmt::Debug for SaidText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SaidText").finish_non_exhaustive()
    }
}

/// The bytes of a [`SaidText`] in the table.
const TEXT_BYTES: usize = SPAM_TEXT_HASH_BYTES + KEY_BYTES;

impl SaidText {
    /// The text of `hash` by an author at `domain`, in lower case.
    pub(crate) fn of(hash: TextHash, domain: &str, sign: Sign<'_>) -> Self {
        let author = Kind::Text.key(registered(domain), sign);
        Self { hash, author }
    }

    fn key(&self) -> Vec<u8> {
        [&self.hash.as_bytes()[..], &self.author].concat()
    }

    /// The one of the table whose key is `key`.
    pub(super) fn stored(key: &[u8; TEXT_BYTES]) -> Option<Self> {
        let (hash, author) = key.split_at(SPAM_TEXT_HASH_BYTES);
        Some(Self {
            hash: hash.to_vec().try_into().ok()?,
            author: author.try_into().ok()?,
        })
    }
}

/// What an account says of a sender and of a text by one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Vote {
    pub(crate) message: MessageId,
    pub(crate) label: Label,
    /// When it was said (UTC Unix milliseconds).
    pub(crate) at_unix_ms: i64,
    /// Who sent it, when authentication proves that.
    pub(crate) sender: Option<Sender>,
    /// What it says, when that is long enough to be known again and the User moved it.
    pub(crate) text: Option<SaidText>,
    /// Whether the User moved the message. One they only kept changes nothing of what
    /// they said of it.
    pub(crate) by_move: bool,
    /// The position of the word in the log of the account: of two the later one counts,
    /// whatever the clock said.
    pub(crate) seq: u64,
}

/// Records the votes of an account, and takes others back.
/// [`SPAM_VOTES_PER_ACCOUNT_MAX`] messages of an account count, and
/// [`SPAM_VOTES_PER_SENDER_MAX`] of one address: those the User moved before those they
/// only kept, then those said last by the log of the account, whatever the clock said.
/// The last [`SPAM_TEXT_VOTES_PER_ACCOUNT_MAX`] of them count for their texts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordVotes {
    account: AccountId,
    votes: Vec<Vote>,
    /// The messages that say nothing any more.
    taken_back: Vec<MessageId>,
}

/// Forgets every vote of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgetVotes {
    account: AccountId,
}

/// Has the votes of an account count for nobody else, or count again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilenceVotes {
    account: AccountId,
    is_silent: bool,
}

/// Forgets the votes of before a moment (UTC Unix milliseconds).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneVotes {
    before: i64,
}

/// `id` as the tables have it.
pub(crate) fn stored(id: impl AllocatedId) -> i64 {
    id.allocated().get().cast_signed()
}

impl RecordVotes {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        let account = stored(self.account);
        remove(tx, account, self.taken_back.iter().copied().map(stored))?;
        let mut senders = BTreeSet::new();
        {
            let mut insert = tx.statement(
                "INSERT INTO spam_votes
                     (account_id, message_id, kind, key, label, voted_at, by_move, said_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (account_id, message_id, kind) DO UPDATE
                     SET voted_at = CASE
                             WHEN (label, by_move) = (excluded.label, excluded.by_move)
                             THEN voted_at ELSE excluded.voted_at END,
                         label = excluded.label, by_move = excluded.by_move,
                         said_seq = excluded.said_seq
                     WHERE excluded.by_move",
            )?;
            for vote in &self.votes {
                let of_sender = vote.sender.iter().flat_map(Sender::keys);
                let keys = of_sender.map(|(kind, key)| (kind, key.to_vec()));
                let of_text = vote.text.map(|text| (Kind::Text, text.key()));
                for (kind, key) in keys.chain(of_text) {
                    insert.execute((
                        account,
                        stored(vote.message),
                        kind.as_str(),
                        key.as_slice(),
                        vote.label.as_str(),
                        vote.at_unix_ms,
                        vote.by_move,
                        vote.seq.cast_signed(),
                    ))?;
                }
                senders.extend(vote.sender.map(|sender| sender.address));
            }
        }
        let mut leaving = Vec::new();
        {
            let mut of_a_sender = tx.statement(OF_A_SENDER)?;
            for sender in senders {
                let mut there = of_a_sender.query_rows((account, sender.as_slice()), |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
                there.sort_unstable_by_key(|&place: &(bool, i64, i64)| std::cmp::Reverse(place));
                let others = there.into_iter().skip(SPAM_VOTES_PER_SENDER_MAX);
                leaving.extend(others.map(|(.., message)| message));
            }
        }
        remove(tx, account, leaving)?;
        let most = i64::try_from(SPAM_VOTES_PER_ACCOUNT_MAX).unwrap_or(i64::MAX);
        let leaving = tx.query_rows(OTHERS_OF_AN_ACCOUNT, (account, most), |row| row.get(0))?;
        remove(tx, account, leaving)?;
        let most = i64::try_from(SPAM_TEXT_VOTES_PER_ACCOUNT_MAX).unwrap_or(i64::MAX);
        let leaving = tx.query_rows(OTHER_TEXTS_OF_AN_ACCOUNT, (account, most), |row| {
            row.get::<_, i64>(0)
        })?;
        let mut remove = tx.statement(REMOVE_TEXT)?;
        for message in leaving {
            remove.execute((account, message))?;
        }
        Ok(())
    }
}

/// Removes what the messages say: the votes on an address, its domain and a text go
/// together.
fn remove(
    tx: &Tx<'_>,
    account: i64,
    messages: impl IntoIterator<Item = i64>,
) -> Result<(), TxError> {
    let mut remove =
        tx.statement("DELETE FROM spam_votes WHERE account_id = ?1 AND message_id = ?2")?;
    for message in messages {
        remove.execute((account, message))?;
    }
    Ok(())
}

impl ForgetVotes {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        let account = stored(self.account);
        tx.execute("DELETE FROM spam_votes WHERE account_id = ?1", [account])?;
        tx.execute(SPEAK, [account])?;
        Ok(())
    }
}

impl SilenceVotes {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        let change = match self.is_silent {
            true => "INSERT OR IGNORE INTO spam_silent_voters (account_id) VALUES (?1)",
            false => SPEAK,
        };
        tx.execute(change, [stored(self.account)])?;
        Ok(())
    }
}

const SPEAK: &str = "DELETE FROM spam_silent_voters WHERE account_id = ?1";

impl PruneVotes {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute("DELETE FROM spam_votes WHERE voted_at < ?1", [self.before])?;
        Ok(())
    }
}

pub(crate) const OF_A_SENDER: &str = "SELECT by_move, said_seq, message_id FROM spam_votes
     WHERE kind = 'address' AND key = ?2 AND account_id = ?1";
pub(crate) const OTHERS_OF_AN_ACCOUNT: &str = "SELECT message_id FROM spam_votes
     WHERE account_id = ?1 GROUP BY by_move, said_seq, message_id
     ORDER BY by_move DESC, said_seq DESC, message_id DESC LIMIT -1 OFFSET ?2";
pub(crate) const OTHER_TEXTS_OF_AN_ACCOUNT: &str = "SELECT message_id FROM spam_votes
     WHERE account_id = ?1 AND kind = 'text'
     ORDER BY by_move DESC, said_seq DESC, message_id DESC LIMIT -1 OFFSET ?2";
const REMOVE_TEXT: &str =
    "DELETE FROM spam_votes WHERE account_id = ?1 AND message_id = ?2 AND kind = 'text'";

/// What the votes say of one sender to one account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Said {
    /// The messages of the address the account junked and took none out of Junk after.
    pub(crate) own_of_the_address: usize,
    /// Those of the domain, and of how many addresses, when it took none out of Junk,
    /// nor kept one of an address it did not junk.
    pub(crate) own_of_the_domain: (usize, usize),
    /// The other accounts against the address, then for it.
    pub(crate) others_of_the_address: Others,
    /// The same for the domain.
    pub(crate) others_of_the_domain: Others,
}

/// How many other accounts are of each opinion. What an account moved says it, and what
/// it only kept when it moved nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Others {
    /// More of the messages they moved are spam than wanted.
    pub(crate) against: usize,
    /// Not so, or they only kept some.
    pub(crate) in_favor: usize,
}

pub(crate) const OWN: &str = "SELECT votes.label, votes.by_move, votes.said_seq, addresses.key
     FROM spam_votes AS votes CROSS JOIN spam_votes AS addresses
         ON addresses.account_id = votes.account_id
            AND addresses.message_id = votes.message_id AND addresses.kind = 'address'
     WHERE votes.kind = ?1 AND votes.key = ?2 AND votes.account_id = ?3";
pub(crate) const BY_ACCOUNT: &str = "SELECT account_id, sum(label = 'spam'),
         sum(label = 'wanted' AND by_move) FROM spam_votes
     WHERE kind = ?1 AND key = ?2 GROUP BY account_id";
const SILENT_VOTERS: &str = "SELECT account_id FROM spam_silent_voters";

/// A vote of the account a message is for.
struct Own {
    seq: i64,
    label: Label,
    by_move: bool,
    address: Vec<u8>,
}

/// The messages of an address the account junked and took none out of Junk after, by
/// `own`, which come in any order. Those it kept took back nothing.
fn junked_since(mut own: Vec<Own>) -> usize {
    own.retain(|vote| vote.by_move);
    own.sort_unstable_by_key(|vote| std::cmp::Reverse(vote.seq));
    let since = own.iter().take_while(|vote| vote.label == Label::Spam);
    since.count()
}

/// The messages of a domain the account junked, and of how many addresses, when it is
/// against the domain. One kept is for it, unless its address is among those.
fn junked_of_a_domain(own: &[Own]) -> (usize, usize) {
    let junked = own.iter().filter(|vote| vote.label == Label::Spam);
    let addresses: BTreeSet<_> = junked.clone().map(|vote| &vote.address).collect();
    let is_wanted = |vote: &Own| {
        vote.label == Label::Wanted && (vote.by_move || !addresses.contains(&vote.address))
    };
    match own.iter().any(is_wanted) {
        true => (0, 0),
        false => (junked.count(), addresses.len()),
    }
}

/// The accounts whose votes count for nobody else.
pub(super) async fn silent(store: &Store) -> Result<BTreeSet<AccountId>, StoreError> {
    accounts(store, SILENT_VOTERS).await
}

/// What the votes say of `sender` to `account`.
pub(crate) async fn said(
    store: &Store,
    account: AccountId,
    sender: Sender,
) -> Result<Said, StoreError> {
    let account = stored(account);
    let read = store.read_snapshot(DatabaseName::Global, move |snapshot| {
        let mut said = Said::default();
        let mut silent = BTreeSet::from([account]);
        snapshot.statement(SILENT_VOTERS)?.each_row((), |row| {
            silent.insert(row.get(0)?);
            Ok(())
        })?;
        for (kind, key) in sender.keys() {
            let mut own: Vec<Own> = Vec::new();
            let of = (kind.as_str(), key.as_slice(), account);
            snapshot.statement(OWN)?.each_row(of, |row| {
                own.push(Own {
                    label: Label::stored(&row.get::<_, String>(0)?),
                    by_move: row.get(1)?,
                    seq: row.get(2)?,
                    address: row.get(3)?,
                });
                Ok(())
            })?;
            let mut others = Others::default();
            let of = (kind.as_str(), key.as_slice());
            snapshot.statement(BY_ACCOUNT)?.each_row(of, |row| {
                let (spam, wanted): (i64, i64) = (row.get(1)?, row.get(2)?);
                match silent.contains(&row.get::<_, i64>(0)?) {
                    true => {}
                    false if spam > wanted => others.against += 1,
                    false => others.in_favor += 1,
                }
                Ok(())
            })?;
            match kind {
                Kind::Address => {
                    said.own_of_the_address = junked_since(own);
                    said.others_of_the_address = others;
                }
                Kind::Domain => {
                    said.own_of_the_domain = junked_of_a_domain(&own);
                    said.others_of_the_domain = others;
                }
                // Not one of a sender.
                Kind::Text => {}
            }
        }
        Ok(said)
    });
    read.await
}

/// What an account said by a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Known {
    pub(crate) label: Label,
    /// Its text, if the message said something of that.
    pub(crate) text: Option<TextHash>,
}

/// The messages `account` said something by.
pub(crate) async fn voted(
    store: &Store,
    account: AccountId,
) -> Result<BTreeMap<MessageId, Known>, StoreError> {
    let read = store.read(DatabaseName::Global, move |connection| {
        let mut select = connection.prepare(VOTED)?;
        let mut rows = select.query([stored(account)])?;
        let mut messages = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let Some(id) = std::num::NonZeroU64::new(row.get::<_, i64>(0)?.cast_unsigned()) else {
                continue;
            };
            let key: Option<[u8; TEXT_BYTES]> = row.get(1)?;
            let text = key.and_then(|key| SaidText::stored(&key));
            let label = Label::stored(&row.get::<_, String>(2)?);
            let known = messages.entry(MessageId::from_allocated(id));
            let known = known.or_insert(Known { label, text: None });
            known.text = text.map(|text| text.hash).or(known.text);
        }
        Ok(messages)
    });
    read.await
}

pub(crate) const VOTED: &str = "SELECT message_id, CASE kind WHEN 'text' THEN key END, label
     FROM spam_votes WHERE account_id = ?1";

/// The accounts `select` finds.
async fn accounts(store: &Store, select: &'static str) -> Result<BTreeSet<AccountId>, StoreError> {
    let read = store.read(DatabaseName::Global, move |connection| {
        let mut accounts = connection.prepare(select)?;
        let accounts = accounts.query_map((), |row| row.get::<_, i64>(0))?;
        let account = |stored: i64| {
            let stored = std::num::NonZeroU64::new(stored.cast_unsigned())?;
            Some(AccountId::from_allocated(stored))
        };
        let accounts = accounts.filter_map(|stored| stored.map(account).transpose());
        accounts.collect()
    });
    read.await
}

/// The accounts that have a vote, and whether one is from before `before`.
pub(crate) async fn voters(
    store: &Store,
    before: i64,
) -> Result<(BTreeSet<AccountId>, bool), StoreError> {
    let is_old = store.read(DatabaseName::Global, move |connection| {
        connection.query_row(IS_OLD, [before], |row| row.get(0))
    });
    Ok((accounts(store, VOTERS).await?, is_old.await?))
}

const VOTERS: &str = "SELECT DISTINCT account_id FROM spam_votes";
pub(crate) const IS_OLD: &str = "SELECT EXISTS (SELECT 1 FROM spam_votes WHERE voted_at < ?1)";

pub(crate) fn golden_samples() -> [SpamOp; 4] {
    let first = std::num::NonZeroU64::MIN;
    let account = AccountId::from_allocated(first.saturating_add(1));
    let message = |number| MessageId::from_allocated(first.saturating_add(number));
    let sender = |domain| Sender {
        address: [7; KEY_BYTES],
        domain,
    };
    let at_unix_ms = 1_796_515_200_000;
    let text = TextHash::try_from(vec![0x5e; SPAM_TEXT_HASH_BYTES]).ok();
    let vote = |number, label, sender, text: Option<TextHash>| Vote {
        message: message(number),
        label,
        at_unix_ms,
        sender,
        text: text.map(|hash| SaidText {
            hash,
            author: [5; KEY_BYTES],
        }),
        by_move: label == Label::Spam,
        seq: number,
    };
    let record = RecordVotes {
        account,
        votes: vec![
            vote(3, Label::Spam, Some(sender(Some([9; KEY_BYTES]))), text),
            vote(300, Label::Wanted, Some(sender(None)), None),
            vote(4, Label::Spam, None, text),
        ],
        taken_back: vec![message(5), message(600)],
    };
    [
        SpamOp::RecordVotes(record),
        SpamOp::ForgetVotes(ForgetVotes { account }),
        SpamOp::PruneVotes(PruneVotes { before: at_unix_ms }),
        SpamOp::SilenceVotes(SilenceVotes {
            account,
            is_silent: true,
        }),
    ]
}

#[cfg(test)]
pub(super) mod tests {
    use std::num::NonZeroU64;

    use tabellarius_store::{Batch, Seq};
    use tabellarius_types::actor::{Actor, Origin, Principal};
    use tabellarius_types::limits::SPAM_VOTES_PER_OP;

    use super::*;
    use crate::family::SpamFamily;
    use crate::test_support::{AT, Site};

    /// What a message says that nothing proves the author of.
    pub(in crate::learning) fn voted_text(
        id: usize,
        label: Label,
        text: (TextHash, &str),
        at_unix_ms: i64,
    ) -> Vote {
        Vote {
            sender: None,
            text: Some(SaidText::of(text.0, text.1, &sign)),
            at_unix_ms,
            ..vote(id, label, "a@example.org")
        }
    }

    fn number(number: usize) -> NonZeroU64 {
        NonZeroU64::new(number as u64).expect("not zero")
    }

    fn account(id: usize) -> AccountId {
        AccountId::from_allocated(number(id))
    }

    fn message(id: usize) -> MessageId {
        MessageId::from_allocated(number(id))
    }

    /// No keyed hash to use.
    fn sign(data: &[u8]) -> [u8; 32] {
        use std::hash::{DefaultHasher, Hasher};
        let mut hasher = DefaultHasher::new();
        hasher.write(data);
        let mut signed = [0; 32];
        signed[..8].copy_from_slice(&hasher.finish().to_le_bytes());
        signed
    }

    fn sender(address: &str) -> Sender {
        let (_, domain) = address.split_once('@').expect("an address");
        Sender::of(&AddressKey::of(address).expect("valid"), domain, &sign)
    }

    fn vote(id: usize, label: Label, address: &str) -> Vote {
        Vote {
            message: message(id),
            label,
            at_unix_ms: AT + i64::try_from(id).expect("small"),
            sender: Some(sender(address)),
            text: None,
            by_move: true,
            seq: id as u64,
        }
    }

    pub(in crate::learning) async fn commit(site: &Site, op: SpamOp) -> Seq {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
        batch.push::<SpamFamily>(op);
        let committed = site.store().submit(DatabaseName::Global, batch).await;
        committed.expect("committed").seq(0).expect("an op")
    }

    pub(in crate::learning) async fn record(site: &Site, of: usize, votes: Vec<Vote>) {
        let op = RecordVotes::of(account(of), votes, Vec::new());
        commit(site, SpamOp::RecordVotes(op)).await;
    }

    async fn said_of(site: &Site, to: usize, address: &str) -> Said {
        let said = said(site.store(), account(to), sender(address)).await;
        said.expect("read")
    }

    #[test]
    fn a_domain_of_anybody_is_no_sender() {
        let keys = |address| sender(address).keys().count();
        assert_eq!((keys("a@example.org"), keys("a@gmail.com")), (2, 1));
        assert!(sender("a@example.org") != sender("b@example.org"));
        assert_eq!(
            sender("a@example.org").domain,
            sender("b@example.org").domain
        );
        assert_eq!(format!("{:?}", sender("a@example.org")), "Sender { .. }");
    }

    #[tokio::test]
    async fn each_account_has_one_opinion() {
        use Label::{Spam, Wanted};
        let site = Site::open("opinions").await;
        let (one, other) = ("a@example.org", "b@example.org");
        record(&site, 1, vec![vote(1, Spam, one), vote(2, Spam, one)]).await;
        // One wanted since, then junked again: the last ones count.
        let changes = [(1, Spam), (2, Wanted), (3, Spam)];
        let votes = changes.map(|(id, label)| vote(id, label, one));
        record(&site, 2, votes.to_vec()).await;
        // As many of both is for it.
        record(&site, 3, vec![vote(1, Spam, one), vote(2, Wanted, one)]).await;
        record(
            &site,
            4,
            vec![
                vote(1, Spam, one),
                vote(2, Spam, other),
                vote(3, Spam, other),
            ],
        )
        .await;

        let said = said_of(&site, 1, one).await;
        let others = Others {
            against: 3,
            in_favor: 1,
        };
        assert_eq!(said_of(&site, 5, one).await.others_of_the_address, others);
        let expected = Said {
            own_of_the_address: 2,
            own_of_the_domain: (2, 1),
            others_of_the_address: Others {
                against: 2,
                in_favor: 1,
            },
            others_of_the_domain: Others {
                against: 2,
                in_favor: 1,
            },
        };
        assert_eq!(said, expected);
        let said = said_of(&site, 2, one).await;
        assert_eq!(
            (said.own_of_the_address, said.own_of_the_domain),
            (1, (0, 0))
        );
        assert_eq!(said_of(&site, 4, other).await.own_of_the_domain, (3, 2));
        assert_eq!(said_of(&site, 5, "a@example.net").await, Said::default());

        // What the User only kept changes nothing of what they said, to nobody.
        let kept = |id, address| Vote {
            by_move: false,
            ..vote(id, Wanted, address)
        };
        let of_one = (8..12).map(|id| kept(id, one)).chain([kept(1, one)]);
        record(&site, 1, of_one.collect()).await;
        assert_eq!(said_of(&site, 1, one).await, expected);
        assert_eq!(said_of(&site, 5, one).await.others_of_the_address, others);
        // Mail of others at the domain does, of the domain.
        record(&site, 1, vec![kept(12, other)]).await;
        let said = said_of(&site, 1, one).await;
        assert_eq!(
            (said.own_of_the_address, said.own_of_the_domain),
            (2, (0, 0))
        );
        record(&site, 5, vec![kept(1, one)]).await;
        let said = said_of(&site, 1, one).await;
        assert_eq!(said.others_of_the_address.in_favor, 2);

        // Those of one that is closed wait until it is open again.
        for (is_silent, against) in [(true, 2), (true, 2), (false, 3)] {
            let op = SilenceVotes::of(account(1), is_silent);
            commit(&site, SpamOp::SilenceVotes(op)).await;
            let said = said_of(&site, 5, one).await;
            assert_eq!(said.others_of_the_address.against, against);
            assert_eq!(said_of(&site, 1, one).await.own_of_the_address, 2);
        }
        commit(
            &site,
            SpamOp::SilenceVotes(SilenceVotes::of(account(1), true)),
        )
        .await;

        commit(&site, SpamOp::ForgetVotes(ForgetVotes::of(account(1)))).await;
        assert_eq!(said_of(&site, 1, one).await.own_of_the_address, 0);
        assert!(silent(site.store()).await.expect("read").is_empty());
        let (accounts, is_due) = voters(site.store(), AT + 3).await.expect("read");
        assert_eq!((accounts, is_due), ((2..=5).map(account).collect(), true));
        commit(&site, SpamOp::PruneVotes(PruneVotes::before(AT + 3))).await;
        let (accounts, is_due) = voters(site.store(), AT + 3).await.expect("read");
        assert_eq!((accounts, is_due), ([account(2), account(4)].into(), false));
    }

    /// The latest messages count, of a sender and of an account.
    #[tokio::test]
    async fn an_account_has_so_many_votes_at_most() {
        let site = Site::open("votes").await;
        let more = 5;
        let of_one = 1..=SPAM_VOTES_PER_SENDER_MAX + more;
        let votes = of_one.map(|id| vote(id, Label::Spam, "a@example.org"));
        record(&site, 1, votes.collect()).await;
        let known = voted(site.store(), account(1)).await.expect("read");
        assert_eq!(known.len(), SPAM_VOTES_PER_SENDER_MAX);
        assert!(!known.contains_key(&message(more)) && known.contains_key(&message(more + 1)));

        let last = 100 + SPAM_VOTES_PER_ACCOUNT_MAX + more;
        let votes: Vec<_> = (101..=last)
            .map(|id| vote(id, Label::Spam, &format!("a@host{id}.example")))
            .collect();
        for votes in votes.chunks(SPAM_VOTES_PER_OP) {
            record(&site, 1, votes.to_vec()).await;
        }
        let known = voted(site.store(), account(1)).await.expect("read");
        assert_eq!(known.len(), SPAM_VOTES_PER_ACCOUNT_MAX);
        assert_eq!(known.keys().next(), Some(&message(101 + more)));

        // What the User only kept is the first to leave, however late it came.
        let kept = |id, address: &str| Vote {
            by_move: false,
            ..vote(id, Label::Wanted, address)
        };
        record(&site, 1, vec![kept(last + 1, "a@example.net")]).await;
        let known = voted(site.store(), account(1)).await.expect("read");
        assert_eq!(known.keys().next_back(), Some(&message(last)));
        let of_one = 1..=SPAM_VOTES_PER_SENDER_MAX;
        let votes = of_one.map(|id| kept(id, "a@example.org"));
        record(&site, 2, votes.collect()).await;
        record(&site, 2, vec![vote(1, Label::Spam, "a@example.org")]).await;
        let later = kept(SPAM_VOTES_PER_SENDER_MAX + 1, "a@example.org");
        record(&site, 2, vec![later]).await;
        let known = voted(site.store(), account(2)).await.expect("read");
        assert_eq!(known.len(), SPAM_VOTES_PER_SENDER_MAX);
        assert_eq!(known.get(&message(1)).map(|it| it.label), Some(Label::Spam));
        assert!(!known.contains_key(&message(2)));
    }

    /// An account that junks one text after the other has its share of the list, and what
    /// it says of their senders stays.
    #[tokio::test]
    async fn an_account_says_something_of_so_many_texts_at_most() {
        let site = Site::open("text-share").await;
        let more = 3;
        let last = SPAM_TEXT_VOTES_PER_ACCOUNT_MAX + more;
        let votes = (1..=last).map(|id| {
            let mut hash = vec![0x5e; SPAM_TEXT_HASH_BYTES];
            hash[..2].copy_from_slice(&u16::try_from(id).expect("small").to_be_bytes());
            let hash = TextHash::try_from(hash).expect("a hash");
            Vote {
                sender: Some(sender(&format!("a@host{id}.example"))),
                ..voted_text(id, Label::Spam, (hash, "shop.example"), AT)
            }
        });
        for votes in votes.collect::<Vec<_>>().chunks(SPAM_VOTES_PER_OP) {
            record(&site, 1, votes.to_vec()).await;
        }
        let known = voted(site.store(), account(1)).await.expect("read");
        assert_eq!(known.len(), last);
        let of_texts = known.iter().filter(|(_, known)| known.text.is_some());
        let of_texts: Vec<_> = of_texts.map(|(message, _)| *message).collect();
        assert_eq!(of_texts, (more + 1..=last).map(message).collect::<Vec<_>>());
    }

    /// The last word is the one that comes last in the log, whatever the clock said and
    /// however often it was said, and its date is when it was said first.
    #[tokio::test]
    async fn the_position_says_which_word_is_the_last() {
        let site = Site::open("vote-order").await;
        let one = "a@example.org";
        let at = |id, label, seq, at_unix_ms| Vote {
            seq,
            at_unix_ms,
            ..vote(id, label, one)
        };
        record(&site, 1, vec![at(1, Label::Spam, 1, AT + 90)]).await;
        record(&site, 1, vec![at(2, Label::Wanted, 2, AT)]).await;
        assert_eq!(said_of(&site, 1, one).await.own_of_the_address, 0);
        record(&site, 1, vec![at(1, Label::Spam, 3, AT + 100)]).await;
        assert_eq!(said_of(&site, 1, one).await.own_of_the_address, 1);
        let dated = site.store().read(DatabaseName::Global, |of| {
            let first = "SELECT max(voted_at) FROM spam_votes WHERE message_id = 1";
            of.query_row(first, [], |row| row.get::<_, i64>(0))
        });
        assert_eq!(dated.await.expect("read"), AT + 90);
    }

    /// So is the bound: what the User said last stays, by whatever clock.
    #[tokio::test]
    async fn the_position_says_which_votes_leave() {
        let site = Site::open("vote-bound").await;
        let more = SPAM_VOTES_PER_SENDER_MAX + 1;
        let votes = (1..=more).map(|id| Vote {
            at_unix_ms: AT - id as i64,
            ..vote(id, Label::Spam, "a@example.org")
        });
        record(&site, 1, votes.collect()).await;
        let known = voted(site.store(), account(1)).await.expect("read");
        assert!(known.keys().copied().eq((2..=more).map(message)));

        let most = SPAM_VOTES_PER_ACCOUNT_MAX;
        let votes = (101..=100 + most).map(|id| Vote {
            at_unix_ms: AT - id as i64,
            ..vote(id, Label::Spam, &format!("a@host{id}.example"))
        });
        for votes in votes.collect::<Vec<_>>().chunks(SPAM_VOTES_PER_OP) {
            record(&site, 1, votes.to_vec()).await;
        }
        let known = voted(site.store(), account(1)).await.expect("read");
        assert!(known.keys().copied().eq((101..=100 + most).map(message)));
    }

    /// A vote on a text alone is one of the messages of the account, and goes with the
    /// rest of what its message says.
    #[tokio::test]
    async fn a_vote_on_a_text_is_bounded_and_taken_back_as_the_others() {
        let site = Site::open("text-votes").await;
        let hash = TextHash::try_from(vec![0x5e; SPAM_TEXT_HASH_BYTES]).expect("a hash");
        let text = |id, at| voted_text(id, Label::Spam, (hash, "shop.example.org"), AT + at);
        let both = Vote {
            sender: Some(sender("a@example.org")),
            ..text(1, 0)
        };
        assert_eq!(format!("{:?}", both.text), "Some(SaidText { .. })");
        // A name below one that somebody registered is of the same.
        let above = SaidText::of(hash, "example.org", &sign);
        assert!(both.text == Some(above));
        record(&site, 1, vec![both, text(2, 1)]).await;
        let known = voted(site.store(), account(1)).await.expect("read");
        let spam = Known {
            label: Label::Spam,
            text: Some(hash),
        };
        assert_eq!(
            known,
            BTreeMap::from([(message(1), spam), (message(2), spam)])
        );
        let op = RecordVotes::of(account(1), Vec::new(), vec![message(1)]);
        commit(&site, SpamOp::RecordVotes(op)).await;
        let known = voted(site.store(), account(1)).await.expect("read");
        assert_eq!(known, BTreeMap::from([(message(2), spam)]));

        let more = 5;
        let votes = (3..=SPAM_TEXT_VOTES_PER_ACCOUNT_MAX + more).map(|id| text(id, id as i64));
        let votes: Vec<_> = votes.collect();
        for votes in votes.chunks(SPAM_VOTES_PER_OP) {
            record(&site, 1, votes.to_vec()).await;
        }
        let known = voted(site.store(), account(1)).await.expect("read");
        assert_eq!(known.len(), SPAM_TEXT_VOTES_PER_ACCOUNT_MAX);
        assert_eq!(known.keys().next(), Some(&message(1 + more)));
    }

    #[tokio::test]
    async fn no_statement_reads_every_vote() {
        let site = Site::open("vote-plans").await;
        let read = site.store().read(DatabaseName::Global, |of| {
            let mut plans = Vec::new();
            for sql in [
                OWN,
                BY_ACCOUNT,
                VOTED,
                IS_OLD,
                OF_A_SENDER,
                OTHERS_OF_AN_ACCOUNT,
                OTHER_TEXTS_OF_AN_ACCOUNT,
                super::super::voted::VOTED,
            ] {
                let given = (1..=5).fold(sql.to_owned(), |sql, number| {
                    sql.replace(&format!("?{number}"), "'1'")
                });
                let mut explained = of.prepare(&format!("EXPLAIN QUERY PLAN {given}"))?;
                let mut rows = explained.query(())?;
                while let Some(row) = rows.next()? {
                    plans.push((sql, row.get::<_, String>(3)?));
                }
            }
            Ok(plans)
        });
        for (sql, plan) in read.await.expect("read") {
            let is_a_step = plan == "SCAN CONSTANT ROW" || plan.starts_with("SCALAR SUBQUERY");
            let is_by_index = plan.contains("COVERING INDEX") || plan.contains("PRIMARY KEY");
            assert!(
                is_a_step || plan.starts_with("SEARCH") && is_by_index,
                "{sql}: {plan}"
            );
        }
    }
}
