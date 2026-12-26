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
    account_of(1)
}

pub(in crate::statistics) fn account_of(id: u64) -> AccountId {
    AccountId::from_allocated(number(id))
}

/// After all the tests learn, and no more than a moment.
const NOW: i64 = AT + 10_000;

const NAME: fn() -> DatabaseName = || DatabaseName::Account(account());

fn message(id: u64) -> MessageId {
    MessageId::from_allocated(number(id))
}

async fn site(name: &str) -> Site {
    site_of(name, 1).await
}

/// A store with the accounts from 1 to `accounts`.
pub(in crate::statistics) async fn site_of(name: &str, accounts: u64) -> Site {
    let site = Site::open(name).await;
    for id in 1..=accounts {
        let created = create_test_account(site.store(), account_of(id)).await;
        created.expect("an account");
    }
    site
}

/// Has the account `id` learn `count` examples of `label` with these `tokens`, of
/// messages from `first` on.
pub(in crate::statistics) async fn teach(
    site: &Site,
    id: u64,
    label: Label,
    (first, count): (u64, u64),
    tokens: &Tokens,
) {
    let messages = (first..first + count).map(message);
    let examples = messages.map(|message| Example::new(message, label, Source::User, AT, tokens));
    teach_all(site, id, &examples.collect::<Vec<_>>()).await;
}

/// Has the account `id` learn `examples`, as many at once as a batch may have.
pub(in crate::statistics) async fn teach_all(site: &Site, id: u64, examples: &[Example]) {
    for examples in examples.chunks(SPAM_EXAMPLES_PER_BATCH) {
        let training = train(site.store(), account_of(id), examples.to_vec(), NOW).await;
        let mut batch = batch();
        training.expect("planned").add_to(&mut batch);
        let name = DatabaseName::Account(account_of(id));
        let committed = site.store().submit(name, batch).await;
        committed.expect("committed");
    }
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
    let training = train(site.store(), account(), examples, NOW).await;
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
pub(in crate::statistics) async fn await_builder(site: &Site) {
    let sql = "INSERT INTO store_derived_builds (derived_table, builder, builder_version)
                   VALUES ('spam_tokens', 'spam-tokens', 1);
               DELETE FROM spam_tokens;
               INSERT INTO spam_tokens VALUES (77, 7, 7, 0);";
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
    let mut model: BTreeMap<u64, Example> = BTreeMap::new();
    let (mut has_evicted, mut has_upgraded) = (false, false);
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
                let source = match (random.below(8), label) {
                    (0..=3, _) => Source::User,
                    (4, _) => Source::Import,
                    (5, Label::Wanted) => Source::Read,
                    (_, Label::Wanted) => Source::Kept,
                    (_, Label::Spam) => Source::Obvious,
                };
                // A third of it is old.
                let since = if random.below(3) == 0 {
                    OLD - 1_000
                } else {
                    AT
                };
                let at = since + i64::try_from(random.below(1_000)).expect("small");
                let mut tokens: Vec<_> = (0..random.below(6))
                    .map(|_| i64::try_from(random.below(300) << 30).expect("small"))
                    .collect();
                tokens.sort_unstable();
                tokens.dedup();
                let example = example(id, label, at, &tokens);
                examples.push((id, Example { source, ..example }));
            }
            let given = examples.iter().map(|(_, example)| example.clone());
            learn(&site, given.collect()).await;
            // Of what is said of a message at once, the last of the strongest counts.
            let mut last: BTreeMap<u64, Example> = BTreeMap::new();
            for (id, said) in examples {
                if last
                    .get(&id)
                    .is_none_or(|it| rank(it.source) <= rank(said.source))
                {
                    last.insert(id, said);
                }
            }
            for (id, said) in last {
                let Some(known) = model.get_mut(&id) else {
                    model.insert(id, said);
                    continue;
                };
                let (rank, before) = (rank(said.source), rank(known.source));
                if rank > before || (rank == before && said.label != known.label) {
                    has_upgraded |= said.label == known.label;
                    // It keeps the tokens it was learned with.
                    let (tokens, pictures) = (known.tokens.clone(), known.pictures.clone());
                    *known = Example {
                        tokens,
                        pictures,
                        ..said
                    };
                }
            }
            for label in Label::ALL {
                let of_label = || model.iter().filter(|(_, it)| it.label == label);
                let excess = of_label()
                    .count()
                    .saturating_sub(SPAM_EXAMPLES_PER_LABEL_MAX);
                has_evicted |= excess > 0;
                let said = of_label().filter(|(_, it)| it.source != Source::Obvious);
                let mut latest: Vec<_> = said.map(|(&id, it)| (it.learned_at, id)).collect();
                latest.sort_unstable();
                let latest = latest.split_off(latest.len().saturating_sub(SPAM_EXAMPLES_RECENT));
                let others = of_label().filter(|(id, it)| !latest.contains(&(it.learned_at, **id)));
                let mut turns: Vec<_> = others
                    .map(|(&id, it)| (turn(it), it.learned_at, id))
                    .collect();
                turns.sort_unstable();
                for (_, _, id) in &turns[..excess] {
                    model.remove(id);
                }
            }
        }
        if round % 10 != 9 {
            continue;
        }
        let examples: Vec<_> = model
            .iter()
            .map(|(&id, it)| (id, it.label.as_str().to_owned()))
            .collect();
        assert_eq!(kept(&site).await, examples, "{round}");
        let mut sums: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
        let mut of_the_filter: BTreeMap<i64, i64> = BTreeMap::new();
        for example in model.values() {
            for token in unpacked(&example.tokens) {
                let sum = sums.entry(token).or_default();
                match example.label {
                    Label::Spam => sum.0 += 1,
                    Label::Wanted => sum.1 += 1,
                }
                if example.source == Source::Obvious {
                    *of_the_filter.entry(token).or_default() += 1;
                }
            }
        }
        let sums: Rows = sums
            .into_iter()
            .map(|(token, it)| (token, it.0, it.1))
            .collect();
        assert_eq!(counted(&site).await, sums, "{round}");
        assert_eq!(obvious(&site).await, of_the_filter, "{round}");
        await_builder(&site).await;
        build_counts(site.store(), account()).await.expect("built");
        assert_eq!(counted(&site).await, sums, "{round}");
        assert_eq!(obvious(&site).await, of_the_filter, "{round}");
    }
    assert!(has_evicted && has_upgraded);
}

/// A message that was only read is worth one that was kept.
fn worth(source: Source) -> Source {
    match source {
        Source::Read => Source::Kept,
        other => other,
    }
}

/// The first is worth the least.
fn rank(source: Source) -> usize {
    let order = [Source::Obvious, Source::Kept, Source::Import, Source::User];
    let place = order.iter().position(|it| *it == worth(source));
    place.expect("each is there")
}

/// Before when an example is old.
const OLD: i64 = NOW - SPAM_EXAMPLES_OLD_AFTER.as_millis() as i64;

/// When an example that is none of the latest leaves, the first first.
fn turn(example: &Example) -> usize {
    use Source::{Import, Kept, Obvious, User};
    let old = |source| (source, true);
    let later = |source| (source, false);
    let order = [
        old(Obvious),
        old(Kept),
        old(Import),
        later(Obvious),
        old(User),
        later(Kept),
        later(Import),
        later(User),
    ];
    let this = (worth(example.source), example.learned_at < OLD);
    let place = order.iter().position(|it| *it == this);
    place.expect("each is there")
}

/// In how many examples nobody but the filter judged each token is.
async fn obvious(site: &Site) -> BTreeMap<i64, i64> {
    let read = site.store().read(NAME(), |of| {
        let mut rows = of.prepare("SELECT token, obvious FROM spam_tokens WHERE obvious > 0")?;
        rows.query_map((), |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    });
    read.await.expect("read")
}

/// What the User said of a message stands against whatever nobody said, and a word
/// of theirs makes an example of what was only taken for one.
#[tokio::test]
async fn the_word_of_the_user_is_the_strongest() {
    let site = site("strongest").await;
    let said = |id, label, source| Example {
        source,
        ..example(id, label, AT, &[1])
    };
    learn(&site, vec![said(1, Label::Spam, Source::Obvious)]).await;
    assert_eq!(obvious(&site).await, BTreeMap::from([(1, 1)]));
    learn(&site, vec![said(1, Label::Spam, Source::User)]).await;
    assert_eq!(obvious(&site).await, BTreeMap::new());
    assert_eq!(counted(&site).await, [(1, 1, 0)]);
    let weaker = [
        said(1, Label::Spam, Source::Obvious),
        said(1, Label::Wanted, Source::Kept),
        said(1, Label::Wanted, Source::Import),
    ];
    for weaker in weaker {
        let training = train(site.store(), account(), vec![weaker.clone()], NOW).await;
        assert!(training.expect("planned").is_empty(), "{weaker:?}");
        // Nor when both come at once, in whatever order.
        let id = message(2);
        let user = said(2, Label::Spam, Source::User);
        let weaker = Example {
            message: id,
            ..weaker
        };
        learn(&site, vec![user, weaker]).await;
    }
    assert_eq!(counted(&site).await, [(1, 2, 0)]);
    assert_eq!(obvious(&site).await, BTreeMap::new());
    learn(&site, vec![said(1, Label::Wanted, Source::User)]).await;
    assert_eq!(counted(&site).await, [(1, 1, 1)]);
    // Obvious wanted mail is nothing.
    let nothing = train(
        site.store(),
        account(),
        vec![said(3, Label::Wanted, Source::Obvious)],
        NOW,
    );
    let refused = commit(&site, nothing.await.expect("planned")).await;
    assert!(!is_outdated(&refused.err().expect("refused")));
}

/// What nobody said leaves first, though it came last, and takes no place of what
/// somebody did.
#[tokio::test]
async fn an_account_that_is_full_loses_what_nobody_said_first() {
    let site = site("weakest").await;
    let said = |id, source, at| Example {
        source,
        ..example(id, Label::Spam, AT + at, &[1])
    };
    learn(&site, vec![said(1, Source::Obvious, 9_000)]).await;
    let most = SPAM_EXAMPLES_PER_LABEL_MAX as u64;
    let ids: Vec<_> = (2..=most).collect();
    for ids in ids.chunks(SPAM_EXAMPLES_PER_BATCH) {
        let examples = ids.iter().map(|&id| said(id, Source::User, 1));
        learn(&site, examples.collect()).await;
    }
    assert_eq!(kept(&site).await.len(), SPAM_EXAMPLES_PER_LABEL_MAX);
    // One of the filter takes the place of its older one alone.
    learn(&site, vec![said(5_000, Source::Obvious, 9_001)]).await;
    let ids = async || {
        kept(&site)
            .await
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids().await.first(), Some(&2));
    assert_eq!(ids().await.last(), Some(&5_000));
    learn(&site, vec![said(5_001, Source::User, 0)]).await;
    assert!(!ids().await.contains(&5_000));
    let training = vec![said(5_002, Source::Obvious, 9_002)];
    let training = train(site.store(), account(), training, NOW).await;
    assert!(training.expect("planned").is_empty());
    assert_eq!(kept(&site).await.len(), SPAM_EXAMPLES_PER_LABEL_MAX);
}

/// Fills the account with `count` examples of wanted mail from `source`, all learned
/// at `at`, with ids from 1 on.
async fn fill(site: &Site, source: Source, at: i64, count: usize) {
    let ids: Vec<_> = (1..=count as u64).collect();
    for ids in ids.chunks(SPAM_EXAMPLES_PER_BATCH) {
        let examples = ids.iter().map(|&id| Example {
            source,
            ..example(id, Label::Wanted, at, &[1])
        });
        learn(site, examples.collect()).await;
    }
}

/// How many examples each of these sources has, in the order of [`rank`].
async fn sources(site: &Site) -> [usize; 4] {
    let read = site.store().read(NAME(), |of| {
        let mut rows = of.prepare("SELECT strength, count(*) FROM spam_examples GROUP BY 1")?;
        let rows = rows.query_map((), |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<Result<Vec<(u32, u32)>, _>>()
    });
    let mut counts = [0; 4];
    for (strength, count) in read.await.expect("read") {
        counts[strength as usize - 1] = count as usize;
    }
    counts
}

/// What the User wants changes. An account full of what it imported or moved, long ago
/// or lately, learns the mail that is kept now.
#[tokio::test]
async fn an_account_that_is_full_goes_on_to_learn() {
    let most = SPAM_EXAMPLES_PER_LABEL_MAX;
    for (name, source, at, expected) in [
        // All that comes takes the place of what is old.
        ("old-import", Source::Import, OLD - 1, 400),
        ("old-user", Source::User, OLD - 1, 400),
        // Among what is as late, it has the share of what is the latest.
        ("import", Source::Import, OLD, SPAM_EXAMPLES_RECENT),
        ("user", Source::User, OLD, SPAM_EXAMPLES_RECENT),
    ] {
        let site = site(name).await;
        fill(&site, source, at, most).await;
        for first in (0..400).step_by(SPAM_EXAMPLES_PER_BATCH) {
            let kept = (first..first + SPAM_EXAMPLES_PER_BATCH as u64).map(|id| Example {
                source: Source::Kept,
                ..example(5_000 + id, Label::Wanted, AT + id.cast_signed(), &[2])
            });
            learn(&site, kept.collect()).await;
        }
        let mut wanted = [0, expected, 0, 0];
        wanted[rank(source)] = most - expected;
        assert_eq!(sources(&site).await, wanted, "{name}");
    }
}

/// What only the filter said has no share: it leaves what the User said where it is,
/// however old, and takes the place of an old import alone.
#[tokio::test]
async fn what_only_the_filter_said_takes_no_place_of_the_user() {
    for (name, source, is_learned) in [
        ("obvious-user", Source::User, false),
        ("obvious-import", Source::Import, true),
    ] {
        let site = site(name).await;
        let said = |id, source, at| Example {
            source,
            ..example(id, Label::Spam, at, &[1])
        };
        for first in (0..SPAM_EXAMPLES_PER_LABEL_MAX as u64).step_by(SPAM_EXAMPLES_PER_BATCH) {
            let ids = first + 1..=first + SPAM_EXAMPLES_PER_BATCH as u64;
            learn(&site, ids.map(|id| said(id, source, OLD - 1)).collect()).await;
        }
        let obvious = vec![said(5_000, Source::Obvious, AT)];
        let training = train(site.store(), account(), obvious, NOW).await;
        assert_eq!(!training.expect("planned").is_empty(), is_learned, "{name}");
    }
}

/// An example from the future would be the latest for ever.
#[tokio::test]
async fn nothing_is_learned_later_than_now() {
    let site = site("future").await;
    learn(&site, vec![example(1, Label::Spam, i64::MAX, &[1])]).await;
    let at = "SELECT learned_at FROM spam_examples";
    let at = site.store().read(NAME(), move |of| {
        of.query_row(at, (), |row| row.get::<_, i64>(0))
    });
    assert_eq!(at.await.expect("read"), NOW);
}

/// The first to leave come again in the same batch, from a stronger source: as many
/// others leave for the new ones.
#[tokio::test]
async fn those_that_are_said_again_leave_no_room() {
    let site = site("again").await;
    let most = SPAM_EXAMPLES_PER_LABEL_MAX;
    fill(&site, Source::Import, AT, most).await;
    let half = SPAM_EXAMPLES_PER_BATCH as u64 / 2;
    let again = (1..=half).map(|id| example(id, Label::Wanted, AT + 1, &[1]));
    let new = (1..=half).map(|id| example(5_000 + id, Label::Wanted, AT + 1, &[1]));
    learn(&site, again.chain(new).collect()).await;
    let ids: Vec<_> = kept(&site).await.into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids.len(), most);
    let gone = half + 1..=2 * half;
    assert!(
        gone.clone().all(|id| !ids.contains(&id)),
        "{:?}",
        &ids[..40]
    );
    assert!((1..=half).all(|id| ids.contains(&id)));
}

/// What an account knows of one label alone is read as well.
#[tokio::test]
async fn the_counts_of_one_label_are_read() {
    for label in Label::ALL {
        let site = site(&format!("one-{}", label.as_str())).await;
        let tokens = tokens_of(WANTED);
        teach(&site, 1, label, (1, 3), &tokens).await;
        let known = learned(site.store(), account(), &tokens).await;
        let known = known.expect("read").expect("built");
        let expected = match label {
            Label::Spam => Counts { spam: 3, wanted: 0 },
            Label::Wanted => Counts { spam: 0, wanted: 3 },
        };
        assert!(known.examples == expected && known.tokens.iter().all(|it| *it == expected));
    }
}

#[tokio::test]
async fn the_same_label_twice_is_learned_once() {
    let site = site("twice").await;
    let spam = |at| example(5, Label::Spam, at, &[1, 2]);
    learn(&site, vec![spam(AT)]).await;
    let again = train(site.store(), account(), vec![spam(AT + 1)], NOW).await;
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
    let of_new = |label| train(store, account(), vec![example(2, label, AT, &[2])], NOW);
    let relabel = || {
        train(
            store,
            account(),
            vec![example(1, Label::Wanted, AT, &[1])],
            NOW,
        )
    };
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
            NOW,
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
        NOW,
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
        NOW,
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
    let refused = train(site.store(), account(), examples.collect(), NOW).await;
    assert!(matches!(refused, Err(TrainingError::TooMany(it)) if it == count));
    let messages = (1..=count as u64).map(message).collect();
    let refused = untrain(site.store(), account(), messages).await;
    assert!(matches!(refused, Err(TrainingError::TooMany(it)) if it == count));
}

pub(in crate::statistics) const SPAM: &str = "From: Shop <shop@example.net>\nSubject: cheap watches\n\n\
    Buy the best cheap watches online today with a large discount";
pub(in crate::statistics) const WANTED: &str = "From: Friend <friend@example.org>\nSubject: lunch\n\n\
    Shall we have lunch near the station tomorrow at noon";

pub(in crate::statistics) fn tokens_of(mail: &str) -> Tokens {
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
    let points = judged(&spam).await;
    assert!(
        points > Score::ZERO && points < Score::points(1),
        "{points}"
    );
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
        for sql in [TOTALS, COUNTS, PICTURES, COUNT, PLACES, OBVIOUS, JUNKED] {
            let given = sql.replace("?1", "1").replace("?2", "2");
            let mut explained = of.prepare(&format!("EXPLAIN QUERY PLAN {given}"))?;
            let mut rows = explained.query(())?;
            while let Some(row) = rows.next()? {
                plans.push((sql, row.get::<_, String>(3)?));
            }
        }
        Ok(plans)
    });
    for (sql, plan) in read.await.expect("read") {
        let is_by_index = plan.contains("COVERING INDEX") || plan.contains("PRIMARY KEY");
        // Its rows have what the index does not, and are those of one source and some days.
        let is_of_some_days = sql == JUNKED && plan.contains("strength=? AND learned_at>?");
        assert!(is_by_index || is_of_some_days, "{plan}");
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
