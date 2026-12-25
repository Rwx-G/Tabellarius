use std::num::NonZeroU64;

use tabellarius_store::test_families::create_test_account;
use tabellarius_store::{Committed, OpFamily};
use tabellarius_types::actor::{Actor, Origin, Principal};

use crate::Score;
use crate::statistics::tokens::tests::{sign, tokens_with};
use crate::statistics::{Supplement, judge};
use crate::test_support::{AT, Site};
use crate::{AuthorProof, Facts};

use super::*;

fn number(number: u64) -> NonZeroU64 {
    NonZeroU64::new(number).expect("not zero")
}

fn account() -> AccountId {
    AccountId::from_allocated(number(1))
}

const NAME: fn() -> DatabaseName = || DatabaseName::Account(account());

fn message(id: u64) -> MessageId {
    MessageId::from_allocated(number(id))
}

async fn site(name: &str) -> Site {
    let site = Site::open(name).await;
    let created = create_test_account(site.store(), account()).await;
    created.expect("an account");
    site
}

fn batch() -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::User, AT)
}

/// An example with these tokens and no text.
fn example(id: u64, label: Label, at: i64, tokens: &[i64]) -> Example {
    let tokens = tokens
        .iter()
        .flat_map(|token| token.to_be_bytes()[3..].to_vec());
    Example {
        message: message(id),
        label,
        source: Source::User,
        learned_at: at,
        tokens: tokens.collect(),
        pictures: Vec::new(),
    }
}

async fn commit(site: &Site, training: Training) -> Result<Committed, StoreError> {
    let mut batch = batch();
    training.add_to(&mut batch);
    site.store().submit(NAME(), batch).await
}

async fn learn(site: &Site, examples: Vec<Example>) {
    let training = train(site.store(), account(), examples).await;
    let training = training.expect("planned");
    if !training.is_empty() {
        commit(site, training).await.expect("committed");
    }
}

async fn forget(site: &Site, messages: Vec<MessageId>) {
    let training = untrain(site.store(), account(), messages).await;
    let training = training.expect("planned");
    if !training.is_empty() {
        commit(site, training).await.expect("committed");
    }
}

/// The tokens with their counts of spam and of wanted mail.
type Rows = Vec<(i64, i64, i64)>;

async fn counted(site: &Site) -> Rows {
    let read = site.store().read(NAME(), |of| {
        let mut rows = of.prepare("SELECT token, spam, wanted FROM spam_tokens ORDER BY token")?;
        rows.query_map((), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect()
    });
    read.await.expect("read")
}

async fn kept(site: &Site) -> Vec<(u64, String)> {
    let read = site.store().read(NAME(), |of| {
        let sql = "SELECT message_id, label FROM spam_examples ORDER BY message_id";
        of.prepare(sql)?
            .query_map((), |row| {
                Ok((row.get::<_, i64>(0)?.unsigned_abs(), row.get(1)?))
            })?
            .collect()
    });
    read.await.expect("read")
}

/// Has the counts wait for their builder, as those of an account of an older
/// build do, with rows no example has.
async fn await_builder(site: &Site) {
    let sql = "INSERT INTO store_derived_builds (derived_table, builder, builder_version)
                   VALUES ('spam_tokens', 'spam-tokens', 1);
               DELETE FROM spam_tokens;
               INSERT INTO spam_tokens VALUES (77, 7, 7);";
    site.store().tamper(NAME(), sql).await.expect("run");
}

struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 33) % bound
    }
}

/// Trainings, repeated, undone and past what is kept: the counts are those of a
/// model, and those of a builder that starts again.
#[tokio::test]
async fn the_counts_are_always_the_sum_of_the_examples() {
    let site = site("model").await;
    let mut random = Random(4_11);
    let mut model: BTreeMap<u64, (Label, i64, Vec<i64>)> = BTreeMap::new();
    let mut has_evicted = false;
    for round in 0..90 {
        if random.below(8) == 0 {
            let messages: Vec<_> = (0..20).map(|_| 1 + random.below(2_600)).collect();
            forget(&site, messages.iter().map(|&id| message(id)).collect()).await;
            for id in messages {
                model.remove(&id);
            }
        } else {
            let mut examples = Vec::new();
            for _ in 0..SPAM_EXAMPLES_PER_BATCH {
                let id = 1 + random.below(2_600);
                // More spam than is kept.
                let label = match random.below(3) {
                    0 => Label::Wanted,
                    _ => Label::Spam,
                };
                let at = AT + i64::try_from(random.below(1_000)).expect("small");
                let mut tokens: Vec<_> = (0..random.below(6))
                    .map(|_| i64::try_from(random.below(300) << 30).expect("small"))
                    .collect();
                tokens.sort_unstable();
                tokens.dedup();
                examples.push((id, label, at, tokens));
            }
            let given = examples.iter();
            let given = given.map(|(id, label, at, tokens)| example(*id, *label, *at, tokens));
            learn(&site, given.collect()).await;
            // The last of each message counts, and none that says what is known.
            let last: BTreeMap<_, _> = examples
                .into_iter()
                .map(|(id, label, at, tokens)| (id, (label, at, tokens)))
                .collect();
            for (id, (label, at, tokens)) in last {
                match model.get_mut(&id) {
                    Some(known) if known.0 == label => {}
                    Some(known) => (known.0, known.1) = (label, at),
                    None => {
                        model.insert(id, (label, at, tokens));
                    }
                }
            }
            for label in Label::ALL {
                let of_label = model.iter().filter(|(_, it)| it.0 == label);
                let mut ages: Vec<_> = of_label.map(|(&id, it)| (it.1, id)).collect();
                ages.sort_unstable();
                let excess = ages.len().saturating_sub(SPAM_EXAMPLES_PER_LABEL_MAX);
                has_evicted |= excess > 0;
                for (_, id) in &ages[..excess] {
                    model.remove(id);
                }
            }
        }
        if round % 10 != 9 {
            continue;
        }
        let examples: Vec<_> = model
            .iter()
            .map(|(&id, it)| (id, it.0.as_str().to_owned()))
            .collect();
        assert_eq!(kept(&site).await, examples, "{round}");
        let mut sums: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
        for (label, _, tokens) in model.values() {
            for &token in tokens {
                let sum = sums.entry(token).or_default();
                let (spam, wanted) = label.counts(1);
                *sum = (sum.0 + spam, sum.1 + wanted);
            }
        }
        let sums: Rows = sums
            .into_iter()
            .map(|(token, it)| (token, it.0, it.1))
            .collect();
        assert_eq!(counted(&site).await, sums, "{round}");
        await_builder(&site).await;
        build_counts(site.store(), account()).await.expect("built");
        assert_eq!(counted(&site).await, sums, "{round}");
    }
    assert!(has_evicted);
}

#[tokio::test]
async fn the_same_label_twice_is_learned_once() {
    let site = site("twice").await;
    let spam = |at| example(5, Label::Spam, at, &[1, 2]);
    learn(&site, vec![spam(AT)]).await;
    let again = train(site.store(), account(), vec![spam(AT + 1)]).await;
    assert!(again.expect("planned").is_empty());
    // The last word of a batch counts.
    learn(
        &site,
        vec![spam(AT), example(5, Label::Wanted, AT, &[1, 2])],
    )
    .await;
    assert_eq!(counted(&site).await, [(1, 0, 1), (2, 0, 1)]);
    let nobody = untrain(site.store(), account(), vec![message(6)]).await;
    assert!(nobody.expect("planned").is_empty());
    forget(&site, vec![message(5)]).await;
    assert_eq!(counted(&site).await, []);
}

#[tokio::test]
async fn of_two_trainings_of_one_state_the_second_is_refused() {
    let site = site("race").await;
    learn(&site, vec![example(1, Label::Spam, AT, &[1])]).await;
    let store = site.store();
    let of_new = |label| train(store, account(), vec![example(2, label, AT, &[2])]);
    let relabel = || train(store, account(), vec![example(1, Label::Wanted, AT, &[1])]);
    let (one, other) = (of_new(Label::Spam).await, of_new(Label::Wanted).await);
    let (relabeled, again) = (relabel().await, relabel().await);
    let undone = untrain(store, account(), vec![message(1)]).await;
    commit(&site, one.expect("planned"))
        .await
        .expect("committed");
    commit(&site, relabeled.expect("planned"))
        .await
        .expect("committed");
    let expected = [(1, 0, 1), (2, 1, 0)];
    for late in [other, again, undone] {
        let refused = commit(&site, late.expect("planned")).await;
        let refused = refused.err().expect("refused");
        assert!(is_outdated(&refused), "{refused}");
        assert_eq!(counted(&site).await, expected);
    }
    // Asked again, it knows better.
    forget(&site, vec![message(1)]).await;
    assert_eq!(counted(&site).await, [(2, 1, 0)]);
    assert!(!is_outdated(&StoreError::EmptyBatch));
}

/// An account that is full: two that each take the last place cannot both.
#[tokio::test]
async fn an_account_that_is_full_loses_its_oldest() {
    let site = site("full").await;
    let most = SPAM_EXAMPLES_PER_LABEL_MAX as u64;
    for first in (0..most - 1).step_by(SPAM_EXAMPLES_PER_BATCH) {
        let last = (first + SPAM_EXAMPLES_PER_BATCH as u64).min(most - 1);
        let ids = first..last;
        let examples = ids.map(|id| {
            let at = AT + i64::try_from(id).expect("small");
            example(id + 1, Label::Spam, at, &[1])
        });
        learn(&site, examples.collect()).await;
    }
    let store = site.store();
    let one_more = |id| {
        train(
            store,
            account(),
            vec![example(id, Label::Spam, AT + 5_000, &[1])],
        )
    };
    let (one, other) = (one_more(5_001).await, one_more(5_002).await);
    commit(&site, one.expect("planned"))
        .await
        .expect("committed");
    let refused = commit(&site, other.expect("planned")).await;
    assert!(is_outdated(&refused.err().expect("refused")));
    assert_eq!(kept(&site).await.len(), SPAM_EXAMPLES_PER_LABEL_MAX);

    learn(&site, vec![example(5_002, Label::Spam, AT + 5_000, &[1])]).await;
    let ids: Vec<_> = kept(&site).await.into_iter().map(|(id, _)| id).collect();
    assert_eq!((ids.len(), ids[0]), (SPAM_EXAMPLES_PER_LABEL_MAX, 2));
    // One older than all of them is none.
    let old = train(
        store,
        account(),
        vec![example(6_000, Label::Spam, AT - 1, &[1])],
    )
    .await;
    assert!(old.expect("planned").is_empty());
    let all = i64::try_from(SPAM_EXAMPLES_PER_LABEL_MAX).expect("small");
    assert_eq!(counted(&site).await, [(1, all, 0)]);
}

/// Nothing of a batch is there when any of it fails.
#[tokio::test]
async fn a_batch_that_fails_leaves_neither_example_nor_count() {
    let site = site("whole").await;
    learn(&site, vec![example(1, Label::Spam, AT, &[1])]).await;
    // A token of the example that nobody counted.
    let sql = "DELETE FROM spam_tokens";
    site.store().tamper(NAME(), sql).await.expect("run");
    let training = train(
        site.store(),
        account(),
        vec![
            example(1, Label::Wanted, AT, &[1]),
            example(2, Label::Spam, AT, &[0, 3]),
        ],
    );
    let failed = commit(&site, training.await.expect("planned")).await;
    let failed = failed.err().expect("refused");
    assert!(!is_outdated(&failed), "{failed}");
    assert_eq!(kept(&site).await, [(1, "spam".to_owned())]);
    assert_eq!(counted(&site).await, []);
}

#[tokio::test]
async fn no_more_than_a_batch_holds_is_learned_at_once() {
    let site = site("many").await;
    let count = SPAM_EXAMPLES_PER_BATCH + 1;
    let examples = (1..=count as u64).map(|id| example(id, Label::Spam, AT, &[]));
    let refused = train(site.store(), account(), examples.collect()).await;
    assert!(matches!(refused, Err(TrainingError::TooMany(it)) if it == count));
    let messages = (1..=count as u64).map(message).collect();
    let refused = untrain(site.store(), account(), messages).await;
    assert!(matches!(refused, Err(TrainingError::TooMany(it)) if it == count));
}

const SPAM: &str = "From: Shop <shop@example.net>\nSubject: cheap watches\n\n\
    Buy the best cheap watches online today with a large discount";
const WANTED: &str = "From: Friend <friend@example.org>\nSubject: lunch\n\n\
    Shall we have lunch near the station tomorrow at noon";

fn tokens_of(mail: &str) -> Tokens {
    tokens_with(mail, &Facts::new(), AuthorProof::Undetermined)
}

#[tokio::test]
async fn what_was_learned_tells_the_next_message() {
    let site = site("tells").await;
    let store = site.store();
    let (spam, wanted) = (tokens_of(SPAM), tokens_of(WANTED));
    let none = learned(store, account(), &spam)
        .await
        .expect("read")
        .expect("built");
    assert!(none.examples == Counts::default());
    for first in (0..200).step_by(SPAM_EXAMPLES_PER_BATCH / 2) {
        let ids = first..first + SPAM_EXAMPLES_PER_BATCH as u64 / 2;
        let examples = ids.flat_map(|id| {
            let of =
                |id, label, tokens| Example::new(message(id), label, Source::Import, AT, tokens);
            [
                of(2 * id + 1, Label::Spam, &spam),
                of(2 * id + 2, Label::Wanted, &wanted),
            ]
        });
        learn(&site, examples.collect()).await;
    }
    let judged = async |tokens: &Tokens| {
        let known = learned(store, account(), tokens)
            .await
            .expect("read")
            .expect("built");
        assert_eq!((known.examples.spam, known.examples.wanted), (200, 200));
        judge(tokens, &known, &Supplement::default()).points
    };
    assert_eq!(judged(&spam).await, Score::points(5));
    assert_eq!(judged(&wanted).await, Score::ZERO);
    let aligned = tokens_with(
        WANTED,
        &Facts::new(),
        crate::statistics::tokens::tests::ALIGNED,
    );
    assert_eq!(judged(&aligned).await, Score::points(-3));
    // Until its counts are built, it cannot tell.
    await_builder(&site).await;
    assert_eq!(learned(store, account(), &spam).await.expect("read"), None);
}

/// A picture is found again when some of its bits are others.
#[tokio::test]
async fn a_copy_of_a_picture_is_found() {
    let site = site("picture").await;
    let hash = |changed: u8| {
        let mut kept = [0x5a; ImageHash::KEPT_BYTES];
        kept[0] = tabellarius_sandbox::HASH_VERSION;
        kept[1] ^= changed;
        kept[ImageHash::KEPT_BYTES / 2 + 1] ^= changed;
        kept
    };
    let of = |hash: &[u8]| {
        let facts = Facts::new().picture_hash(hash);
        tokens_with("\n", &facts, AuthorProof::Undetermined)
    };
    let seen = of(&hash(0));
    assert_eq!(seen.pictures().len(), 1);
    let example = |id, label| Example::new(message(id), label, Source::User, AT, &seen);
    let examples = vec![
        example(1, Label::Spam),
        example(2, Label::Spam),
        example(3, Label::Wanted),
    ];
    learn(&site, examples).await;
    let mut other = hash(0);
    other[1..].iter_mut().for_each(|byte| *byte = !*byte);
    let found = async |hash: &[u8]| {
        let known = learned(site.store(), account(), &of(hash)).await;
        let pictures = known.expect("read").expect("built").pictures;
        (pictures.spam, pictures.wanted)
    };
    assert_eq!(found(&hash(0b11)).await, (2, 1));
    assert_eq!(found(&other).await, (0, 0));
}

/// Each statement finds its rows by an index.
#[tokio::test]
async fn no_statement_reads_every_example() {
    let site = site("plans").await;
    let read = site.store().read(NAME(), |of| {
        let mut plans = Vec::new();
        for sql in [TOTALS, COUNTS, PICTURES, COUNT, OLDEST] {
            let given = sql.replace("?1", "1").replace("?2", "2");
            let mut explained = of.prepare(&format!("EXPLAIN QUERY PLAN {given}"))?;
            let mut rows = explained.query(())?;
            while let Some(row) = rows.next()? {
                plans.push(row.get::<_, String>(3)?);
            }
        }
        Ok(plans)
    });
    for plan in read.await.expect("read") {
        let is_by_index = plan.contains("COVERING INDEX") || plan.contains("PRIMARY KEY");
        assert!(is_by_index, "{plan}");
    }
}

/// What an example takes in the log, at its largest.
#[test]
fn an_example_is_a_few_kilobytes() {
    use tabellarius_types::limits::{
        SPAM_EXAMPLE_MAX_BYTES, SPAM_PICTURE_HASHES_MAX, SPAM_TOKENS_PER_MESSAGE_MAX,
    };
    let largest = SpamOp::RecordExample(RecordExample {
        message: message(u64::MAX >> 1),
        label: Label::Wanted,
        source: Source::Import,
        learned_at: i64::MIN,
        tokens: vec![255; SPAM_TOKENS_PER_MESSAGE_MAX * TOKEN_BYTES],
        pictures: vec![255; SPAM_PICTURE_HASHES_MAX * ImageHash::KEPT_BYTES],
        seq: Some(u64::MAX),
    });
    let size = SpamFamily::encode(&largest).expect("encoded").len();
    assert!(size <= SPAM_EXAMPLE_MAX_BYTES, "{size}");
    assert!(!format!("{largest:?}").contains("255"));
    // The key of the server makes them.
    assert_ne!(sign(b"a"), sign(b"b"));
}
