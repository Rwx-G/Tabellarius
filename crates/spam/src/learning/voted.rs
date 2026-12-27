//! The texts the accounts have on the list of the server by their votes.
//!
//! What is on the list is counted from the votes there are, never from what was on it:
//! what was taken back leaves no trace. A count is for the texts that changed since the
//! last one. At the start and once a day all are counted, so a stop in between loses
//! nothing.
//!
//! Only moves count. Whoever has two messages of a text of their own junked learns
//! whether it is listed, and so whether somebody else is against that: a word they were
//! to give, and no trace of what they only read and kept.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use tabellarius_store::{Batch, DatabaseName, Store, StoreError, Tx, TxError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{
    SPAM_TEXT_HASH_BYTES, SPAM_TEXT_RETENTION, SPAM_VOTED_TEXT_DOMAINS_MIN,
    SPAM_VOTED_TEXT_MESSAGES_MIN, SPAM_VOTED_TEXTS_MAX,
};
use tokio::time::sleep;

use crate::compute::now as instant;
use crate::family::{SpamFamily, SpamOp};
use crate::statistics::Label;
use crate::texts::{ListedBy, REFUSED, TextHash};

use super::learner::{Learner, LearningError, Reading};
use super::votes::{SaidText, silent, stored};

/// The votes read at once.
const PAGE: usize = 5_000;

/// Changes the texts the accounts have on the list. Those of the Operator, and those
/// the Operator refused, stay as they are.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListVotedTexts {
    /// Each with the time of the latest vote for it (UTC Unix milliseconds).
    listed: Vec<(TextHash, i64)>,
    removed: Vec<TextHash>,
}

impl ListVotedTexts {
    #[cfg(test)]
    pub(super) const fn listing(listed: Vec<(TextHash, i64)>) -> Self {
        Self {
            listed,
            removed: Vec::new(),
        }
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        let by = ListedBy::Users.as_str();
        for hash in &self.removed {
            tx.execute(
                "DELETE FROM spam_texts WHERE hash = ?1 AND listed_by = ?2",
                (hash.as_bytes(), by),
            )?;
        }
        for (hash, at_unix_ms) in &self.listed {
            tx.execute(
                "INSERT INTO spam_texts (hash, added_at, listed_by) VALUES (?1, ?2, ?3)
                 ON CONFLICT (hash) DO UPDATE SET added_at = excluded.added_at
                     WHERE listed_by = excluded.listed_by",
                (hash.as_bytes(), at_unix_ms, by),
            )?;
        }
        Ok(())
    }
}

/// Takes the texts near `refused`, which the Operator took off, off the list as well.
/// None is listed again while that one is remembered.
pub(crate) fn remove_near(refused: TextHash, tx: &Tx<'_>) -> Result<(), TxError> {
    let by = ListedBy::Users.as_str();
    let listed: Vec<Vec<u8>> = tx.query_rows(
        "SELECT hash FROM spam_texts WHERE listed_by = ?1",
        [by],
        |row| row.get(0),
    )?;
    let is_near =
        |hash: &Vec<u8>| TextHash::try_from(hash.clone()).is_ok_and(|hash| hash.is_near(refused));
    for hash in listed.into_iter().filter(is_near) {
        tx.execute(
            "DELETE FROM spam_texts WHERE hash = ?1 AND listed_by = ?2",
            (hash, by),
        )?;
    }
    Ok(())
}

pub(crate) fn golden_sample() -> Option<SpamOp> {
    let hash = |byte| TextHash::try_from(vec![byte; SPAM_TEXT_HASH_BYTES]).ok();
    Some(SpamOp::ListVotedTexts(ListVotedTexts {
        listed: vec![(hash(0x5e)?, 1_796_515_200_000)],
        removed: vec![hash(0x7a)?],
    }))
}

/// A vote on a text.
#[derive(Clone, Copy, Debug)]
struct Voted {
    text: SaidText,
    account: i64,
    label: Label,
    at_unix_ms: i64,
}

/// Where a page of the votes ends: the key, the account, the time and the message.
type Position = (Vec<u8>, i64, i64, i64);

pub(super) const VOTED: &str = "SELECT key, account_id, voted_at, message_id, label, by_move
     FROM spam_votes
     WHERE kind = 'text' AND (key, account_id, voted_at, message_id) > (?1, ?2, ?3, ?4)
     ORDER BY key, account_id, voted_at, message_id LIMIT ?5";

/// The votes on texts after `after`, by the hash of the text, but for those of the
/// accounts that are `silent`, and where they end: none at the last page.
async fn page(
    store: &Store,
    after: Position,
    silent: &BTreeSet<i64>,
) -> Result<(Vec<Voted>, Option<Position>), StoreError> {
    let read = store.read(DatabaseName::Global, move |connection| {
        let mut select = connection.prepare(VOTED)?;
        let (key, account, at, message) = after;
        let mut rows = select.query((key, account, at, message, PAGE as i64))?;
        let (mut votes, mut last, mut count) = (Vec::new(), None, 0);
        while let Some(row) = rows.next()? {
            let (key, account, at_unix_ms): (_, i64, i64) = (row.get(0)?, row.get(1)?, row.get(2)?);
            let label = Label::stored(&row.get::<_, String>(4)?);
            // One that was only kept was a vote once.
            let text = SaidText::stored(&key).filter(|_| matches!(row.get(5), Ok(true)));
            votes.extend(text.map(|text| Voted {
                text,
                account,
                label,
                at_unix_ms,
            }));
            count += 1;
            last = Some((key.to_vec(), account, at_unix_ms, row.get(3)?));
        }
        Ok((votes, last.filter(|_| count == PAGE)))
    });
    let (mut votes, last): (Vec<Voted>, _) = read.await?;
    votes.retain(|vote| !silent.contains(&vote.account));
    Ok((votes, last))
}

/// The latest texts the accounts called spam, [`SPAM_VOTED_TEXTS_MAX`] of them.
#[derive(Default)]
struct Latest {
    texts: BTreeSet<(i64, TextHash)>,
    /// The one whose votes are read, which come one after the other.
    of: Option<(TextHash, i64)>,
}

impl Latest {
    fn add(&mut self, vote: &Voted) {
        if vote.label != Label::Spam {
            return;
        }
        let hash = vote.text.hash;
        match &mut self.of {
            Some((of, at)) if *of == hash => *at = (*at).max(vote.at_unix_ms),
            _ => {
                self.end();
                self.of = Some((hash, vote.at_unix_ms));
            }
        }
    }

    fn end(&mut self) {
        if let Some((hash, at)) = self.of.take() {
            self.texts.insert((at, hash));
            if self.texts.len() > SPAM_VOTED_TEXTS_MAX {
                self.texts.pop_first();
            }
        }
    }
}

/// The texts to count for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Due {
    /// The latest, and all that are listed.
    All,
    /// Those near which a vote changed.
    Of(BTreeSet<TextHash>),
}

/// What changed since the list was made.
#[derive(Debug)]
pub(super) struct Changed(Mutex<Due>);

impl Default for Changed {
    /// A stop may have come after the votes and before the list.
    fn default() -> Self {
        Self(Mutex::new(Due::All))
    }
}

impl Changed {
    fn with<T>(&self, change: impl FnOnce(&mut Due) -> T) -> T {
        change(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Notes that votes on `texts` come or go.
    pub(super) fn add(&self, texts: impl IntoIterator<Item = TextHash>) {
        self.with(|due| {
            if let Due::Of(changed) = due {
                changed.extend(texts);
                // To count for as many is to count for all.
                if changed.len() > SPAM_VOTED_TEXTS_MAX {
                    *due = Due::All;
                }
            }
        });
    }

    /// Whether a text is to be counted for.
    pub(super) fn is_due(&self) -> bool {
        self.with(|due| !matches!(due, Due::Of(texts) if texts.is_empty()))
    }

    /// Notes that any vote may have changed.
    pub(super) fn add_all(&self) {
        self.with(|due| *due = Due::All);
    }
}

/// What the votes near a text say of it.
struct Support {
    hash: TextHash,
    spam: usize,
    /// Of the spam, as many as matter.
    domains: Vec<SaidText>,
    accounts: BTreeSet<i64>,
    latest: i64,
    is_wanted: bool,
    /// Whether the Operator took one near it off the list.
    is_refused: bool,
}

impl Support {
    const fn none(hash: TextHash) -> Self {
        Self {
            hash,
            spam: 0,
            domains: Vec::new(),
            accounts: BTreeSet::new(),
            latest: i64::MIN,
            is_wanted: false,
            is_refused: false,
        }
    }

    fn add(&mut self, vote: &Voted) {
        if vote.label == Label::Wanted {
            self.is_wanted = true;
            return;
        }
        self.spam += 1;
        self.latest = self.latest.max(vote.at_unix_ms);
        let author = vote.text.author;
        if self.domains.len() < SPAM_VOTED_TEXT_DOMAINS_MIN
            && self.domains.iter().all(|known| known.author != author)
        {
            self.domains.push(vote.text);
        }
        self.accounts.insert(vote.account);
    }

    fn is_enough(&self, enough: usize) -> bool {
        !self.is_wanted
            && !self.is_refused
            && self.spam >= SPAM_VOTED_TEXT_MESSAGES_MIN
            && self.domains.len() >= SPAM_VOTED_TEXT_DOMAINS_MIN
            && self.accounts.len() >= enough
    }
}

/// Adds `votes`, which come by their texts, to what each of `texts` has.
fn count(texts: &mut [Support], votes: &[Voted]) {
    for votes in votes.chunk_by(|one, next| one.text.hash == next.text.hash) {
        let Some(hash) = votes.first().map(|vote| vote.text.hash) else {
            continue;
        };
        for text in texts.iter_mut().filter(|text| text.hash.is_near(hash)) {
            votes.iter().for_each(|vote| text.add(vote));
        }
    }
}

/// The list as it is.
#[derive(Default)]
struct Listed {
    of_the_operator: BTreeSet<TextHash>,
    of_the_users: BTreeMap<TextHash, i64>,
    refused: Vec<TextHash>,
}

async fn listed(store: &Store) -> Result<Listed, StoreError> {
    let read = store.read(DatabaseName::Global, |connection| {
        let mut select = connection.prepare("SELECT hash, added_at, listed_by FROM spam_texts")?;
        let mut rows = select.query(())?;
        let mut listed = Vec::new();
        while let Some(row) = rows.next()? {
            let row: (Vec<u8>, i64, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
            listed.push(row);
        }
        Ok(listed)
    });
    let mut listed = Listed::default();
    for (hash, at, by) in read.await? {
        let Ok(hash) = TextHash::try_from(hash) else {
            continue;
        };
        if by == ListedBy::Users.as_str() {
            listed.of_the_users.insert(hash, at);
        } else if by == REFUSED {
            listed.refused.push(hash);
        } else {
            listed.of_the_operator.insert(hash);
        }
    }
    Ok(listed)
}

/// What changes of the list `listed` when `texts` have this support, and the others
/// what they had.
fn changes(listed: &Listed, texts: Vec<Support>, enough: usize, since: i64) -> ListVotedTexts {
    let counted: BTreeSet<_> = texts.iter().map(|text| text.hash).collect();
    let others = listed.of_the_users.iter();
    let others = others.filter(|(hash, _)| !counted.contains(hash));
    let others: Vec<_> = others.map(|(hash, latest)| (*hash, *latest)).collect();
    let mut wanted: Vec<_> = texts
        .into_iter()
        .filter(|text| text.is_enough(enough) && text.latest >= since)
        .map(|text| (text.hash, text.latest))
        .chain(others)
        .collect();
    wanted.sort_unstable_by_key(|(hash, latest)| (Reverse(*latest), *hash));
    wanted.truncate(SPAM_VOTED_TEXTS_MAX);
    let there: BTreeSet<_> = wanted.iter().map(|(hash, _)| *hash).collect();
    let removed = listed.of_the_users.keys();
    let removed = removed.filter(|hash| !there.contains(hash));
    let removed = removed.copied().collect();
    wanted.retain(|(hash, latest)| listed.of_the_users.get(hash) != Some(latest));
    ListVotedTexts {
        listed: wanted,
        removed,
    }
}

impl<R: Reading> Learner<R> {
    /// Has the list have the texts the votes say, when they changed since it was last
    /// asked. Stops when an account is to forget, unless it is for that.
    pub(super) async fn list_texts(&self, is_to_forget: bool) -> Result<(), LearningError> {
        if !self.texts_changed.is_due() {
            return Ok(());
        }
        let due = self.texts_changed.with(|due| due.clone());
        let go_on = || match is_to_forget {
            true => Ok(()),
            false => self.go_on(),
        };
        let now = self.now()?;
        let retention = milliseconds(SPAM_TEXT_RETENTION);
        let enough = (self.voters_min)().max(1);
        let listed = listed(&self.store).await?;
        let silent = silent(&self.store).await?;
        let silent = silent.into_iter().map(stored).collect();
        let of_the_users = listed.of_the_users.keys().copied();
        let texts: BTreeSet<_> = match &due {
            Due::Of(changed) => {
                let near = of_the_users.filter(|text| changed.iter().any(|it| it.is_near(*text)));
                near.chain(changed.iter().copied()).collect()
            }
            Due::All => {
                let mut latest = Latest::default();
                let mut next = Some(Position::default());
                while let Some(after) = next {
                    go_on()?;
                    let started = instant();
                    let (votes, last) = page(&self.store, after, &silent).await?;
                    votes.iter().for_each(|vote| latest.add(vote));
                    next = last;
                    sleep(started.elapsed()).await;
                }
                latest.end();
                let latest = latest.texts.into_iter().map(|(_, hash)| hash);
                of_the_users.chain(latest).collect()
            }
        };
        let is_open = |text: &TextHash| !listed.of_the_operator.contains(text);
        let texts = texts.into_iter().filter(is_open);
        let mut texts: Vec<_> = texts.map(Support::none).collect();

        let mut next = (!texts.is_empty()).then_some(Position::default());
        while let Some(after) = next {
            go_on()?;
            let started = instant();
            let (votes, last) = page(&self.store, after, &silent).await?;
            let counted = self.store.run_blocking(move || {
                count(&mut texts, &votes);
                texts
            });
            texts = counted.await?;
            next = last;
            sleep(started.elapsed()).await;
        }
        for text in &mut texts {
            text.is_refused = listed.refused.iter().any(|it| it.is_near(text.hash));
        }
        let changes = changes(&listed, texts, enough, now.sure.saturating_sub(retention));
        self.change_the_list(&listed.refused, changes, now.latest)
            .await?;
        // Nothing else changes a vote: it is the turn of this account.
        self.texts_changed
            .with(|due| *due = Due::Of(BTreeSet::new()));
        Ok(())
    }

    /// Writes `changes`, which were counted when the Operator had `refused` these texts.
    /// What is near one refused since leaves again: the removal of the Operator took off
    /// only what was listed then.
    async fn change_the_list(
        &self,
        refused: &[TextHash],
        mut changes: ListVotedTexts,
        now: i64,
    ) -> Result<(), LearningError> {
        while !changes.listed.is_empty() || !changes.removed.is_empty() {
            let has_listed = !changes.listed.is_empty();
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now);
            batch.push::<SpamFamily>(SpamOp::ListVotedTexts(changes));
            self.store.submit_aside(DatabaseName::Global, batch).await?;
            if !has_listed {
                break;
            }
            let there = listed(&self.store).await?;
            let since = there.refused.iter().filter(|text| !refused.contains(text));
            let since: Vec<_> = since.collect();
            let texts = there.of_the_users.into_keys();
            let texts = texts.filter(|text| since.iter().any(|refused| refused.is_near(*text)));
            changes = ListVotedTexts {
                listed: Vec::new(),
                removed: texts.collect(),
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use tabellarius_types::limits::{SPAM_TEXT_VOTES_PER_ACCOUNT_MAX, SPAM_VOTES_PER_OP};

    use crate::compute::Lender;
    use crate::family::RemoveSpamText;
    use crate::learning::votes::Vote;
    use crate::learning::votes::tests::{record, voted_text};
    use crate::test_support::{AT, Site};

    /// No message is read here.
    struct Nothing;

    impl Reading for Nothing {
        type Turn = ();

        async fn turn(&self, _: usize) -> Option<()> {
            None
        }

        fn lender(&self) -> Arc<dyn Lender> {
            unreachable!("nothing is read")
        }
    }

    fn hash(bytes: [u8; 2]) -> TextHash {
        let mut hash = vec![0xa5; SPAM_TEXT_HASH_BYTES];
        hash[33..].copy_from_slice(&bytes);
        TextHash::try_from(hash).expect("a hash")
    }

    fn voted(account: i64, label: Label, bytes: [u8; 2], domain: &str, at_unix_ms: i64) -> Voted {
        let vote = voted_text(1, label, (hash(bytes), domain), at_unix_ms);
        Voted {
            text: vote.text.expect("a text"),
            account,
            label,
            at_unix_ms,
        }
    }

    fn is_enough(votes: &[Voted], enough: usize) -> bool {
        let mut texts = [Support::none(hash([0, 0]))];
        count(&mut texts, votes);
        texts[0].is_enough(enough)
    }

    /// Each thing a text needs, when it alone is missing.
    #[test]
    fn a_text_needs_two_messages_of_two_domains_in_enough_accounts() {
        use Label::{Spam, Wanted};
        // Near the text, and not the same.
        let near = [0, 1];
        assert!(hash(near).is_near(hash([0, 0])));
        let one = voted(1, Spam, [0, 0], "a.example", 1);
        let other = voted(1, Spam, near, "b.example", 2);
        assert!(is_enough(&[one, other], 1));
        assert!(!is_enough(&[one], 1));
        assert!(!is_enough(&[one, voted(1, Spam, near, "a.example", 2)], 1));
        assert!(!is_enough(&[one, other], 2));
        assert!(is_enough(&[one, voted(2, Spam, near, "b.example", 2)], 2));
        for by in [1, 2] {
            let wanted = voted(by, Wanted, near, "c.example", 3);
            assert!(!is_enough(&[one, other, wanted], 1));
        }
        let far = [0x5a, 0x5a];
        let votes = [one, voted(1, Spam, far, "b.example", 2)];
        assert_eq!(is_enough(&votes, 1), hash(far).is_near(hash([0, 0])));
    }

    #[test]
    fn the_latest_texts_called_spam_are_asked_about() {
        let mut latest = Latest::default();
        let of = |number: usize| u16::try_from(number).expect("small").to_be_bytes();
        for number in 0..SPAM_VOTED_TEXTS_MAX + 3 {
            let at = i64::try_from(number).expect("small");
            // The first is called spam once more, last of all.
            latest.add(&voted(1, Label::Spam, of(number), "a.example", at));
            if number == 0 {
                latest.add(&voted(2, Label::Spam, of(0), "a.example", 10_000));
            }
            latest.add(&voted(3, Label::Wanted, of(number), "a.example", 20_000));
        }
        latest.end();
        assert_eq!(latest.texts.len(), SPAM_VOTED_TEXTS_MAX);
        assert_eq!(latest.texts.last(), Some(&(10_000, hash(of(0)))));
        assert_eq!(latest.texts.first(), Some(&(4, hash(of(4)))));
    }

    /// The votes on a text are read to the last one, however many there are of others.
    #[tokio::test]
    async fn a_text_past_the_first_page_is_listed() {
        let site = Site::open("voted-pages").await;
        let per_account = SPAM_TEXT_VOTES_PER_ACCOUNT_MAX;
        let accounts = PAGE / per_account + 1;
        for account in 1..=accounts {
            // The first bytes are those of a key, and so its place among the others.
            let votes: Vec<_> = (1..=per_account)
                .map(|id| voted_text(id, Label::Spam, (hash([0, 0]), "a.example"), AT))
                .collect();
            for votes in votes.chunks(SPAM_VOTES_PER_OP) {
                record(&site, account, votes.to_vec()).await;
            }
        }
        let last = TextHash::try_from(vec![0xff; SPAM_TEXT_HASH_BYTES]).expect("a hash");
        for (id, domain) in [(5_001, "a.example"), (5_002, "b.example")] {
            let vote = voted_text(id, Label::Spam, (last, domain), AT);
            record(&site, accounts + 1, vec![vote]).await;
        }
        // One that was only kept says nothing, as votes on texts once did.
        let kept = Vote {
            by_move: false,
            ..voted_text(5_003, Label::Wanted, (last, "c.example"), AT)
        };
        record(&site, accounts + 2, vec![kept]).await;
        let (mut after, mut found) = (Some(Position::default()), Vec::new());
        while let Some(position) = after {
            let (votes, next) = page(site.store(), position, &BTreeSet::new())
                .await
                .expect("read");
            found.push(votes.iter().filter(|vote| vote.text.hash == last).count());
            after = next;
        }
        assert!(found.len() > 1);
        assert_eq!((found[0], found.last()), (0, Some(&2)));

        let learner = Learner::new(Arc::clone(site.store()), Nothing, || 1, |_, _| {});
        learner.list_texts(false).await.expect("listed");
        let listed = listed(site.store()).await.expect("read").of_the_users;
        assert_eq!(listed.into_keys().collect::<Vec<_>>(), [last]);
    }

    /// The Operator takes a text off after the count read the list, and before what it
    /// found is written: the one near it is not listed for that.
    #[tokio::test]
    async fn a_text_that_is_taken_off_during_a_count_stays_off() {
        let site = Site::open("texts-race").await;
        let learner = Learner::new(Arc::clone(site.store()), Nothing, || 1, |_, _| ());
        let commit = async |op| {
            let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
            batch.push::<SpamFamily>(op);
            let committed = site.store().submit(DatabaseName::Global, batch).await;
            committed.expect("committed");
        };
        let first = ListVotedTexts::listing(vec![(hash([0, 0]), AT)]);
        commit(SpamOp::ListVotedTexts(first)).await;
        let read = listed(site.store()).await.expect("read");
        let found = ListVotedTexts::listing(vec![(hash([0, 1]), AT), (hash([0xff, 0xff]), AT)]);
        commit(SpamOp::RemoveSpamText(RemoveSpamText {
            hash: hash([0, 0]),
        }))
        .await;
        let changed = learner.change_the_list(&read.refused, found, AT).await;
        changed.expect("changed");
        let there = listed(site.store()).await.expect("read").of_the_users;
        let there: Vec<_> = there.into_keys().collect();
        assert_eq!(there, [hash([0xff, 0xff])]);
    }

    /// The list has the latest that are enough, and nothing is written of the others.
    #[test]
    fn only_what_changes_is_written() {
        let support = |number: usize, latest| {
            let domains = ["a.example", "b.example"];
            let of = |domain| voted(1, Label::Spam, [0, 0], domain, latest).text;
            Support {
                spam: 2,
                domains: domains.map(of).to_vec(),
                accounts: BTreeSet::from([1]),
                latest,
                ..Support::none(hash(u16::try_from(number).expect("small").to_be_bytes()))
            }
        };
        let at = |number: usize| i64::try_from(number).expect("small");
        let all = |count: usize| {
            (0..count)
                .map(|number| support(number, at(number)))
                .collect()
        };
        let first = changes(&Listed::default(), all(SPAM_VOTED_TEXTS_MAX + 2), 1, 0);
        assert_eq!(first.listed.len(), SPAM_VOTED_TEXTS_MAX);
        assert!(first.listed.iter().all(|(_, latest)| *latest >= 2));
        assert!(first.removed.is_empty());

        let listed = Listed {
            of_the_users: first.listed.iter().copied().collect(),
            ..Listed::default()
        };
        let same = changes(&listed, all(SPAM_VOTED_TEXTS_MAX + 2), 1, 0);
        assert!(same.listed.is_empty() && same.removed.is_empty());
        // What is too old leaves, and one with a later vote is dated anew.
        let mut later: Vec<_> = all(SPAM_VOTED_TEXTS_MAX + 2);
        later[5].latest = 5_000;
        let changed = changes(&listed, later, 1, 4);
        assert_eq!(changed.listed, [(hash([0, 5]), 5_000)]);
        assert_eq!(changed.removed.len(), 2);

        // A turn counts for one, and leaves the others as they are.
        let one = vec![Support::none(hash([0, 7]))];
        let changed = changes(&listed, one, 1, 4);
        assert!(changed.listed.is_empty());
        assert_eq!(changed.removed, [hash([0, 7])]);
    }

    #[test]
    fn a_turn_counts_for_what_it_changed_or_for_all() {
        let due = |changed: &Changed| changed.with(|due| due.clone());
        let changed = Changed::default();
        changed.add([hash([0, 1])]);
        assert_eq!(due(&changed), Due::All);
        assert!(changed.is_due());
        changed.with(|due| *due = Due::Of(BTreeSet::new()));
        assert!(!changed.is_due());
        changed.add([hash([0, 1])]);
        assert!(changed.is_due());
        assert_eq!(due(&changed), Due::Of(BTreeSet::from([hash([0, 1])])));
        let of = |number: usize| hash(u16::try_from(number).expect("small").to_be_bytes());
        changed.add((0..=SPAM_VOTED_TEXTS_MAX).map(of));
        assert_eq!(due(&changed), Due::All);
    }
}
