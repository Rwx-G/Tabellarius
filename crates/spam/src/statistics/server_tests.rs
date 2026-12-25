use std::num::NonZeroU64;

use tabellarius_store::Batch;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AllocatedId, MessageId};

use crate::statistics::examples::tests::{
    SPAM, WANTED, account_of, site_of, teach, teach_all, tokens_of,
};
use crate::statistics::{Example, Source, untrain};
use crate::test_support::Site;

use super::*;

const ENOUGH: u64 = SPAM_SERVER_EXAMPLES_MIN as u64;

/// The accounts there have to be.
const LEAST: u64 = SPAM_SERVER_ACCOUNTS_MIN as u64;

/// Has `accounts` count, without the pauses.
async fn refresh(site: &Site, accounts: impl IntoIterator<Item = u64>) {
    let accounts = accounts.into_iter().map(account_of).collect();
    tokio::time::pause();
    let refreshed = refresh_the_others(site.store(), accounts, 1).await;
    tokio::time::resume();
    refreshed.expect("made");
}

async fn stored(site: &Site) -> (Rows, Has) {
    let read = site.store().read(DatabaseName::Global, |of| {
        let mut rows =
            of.prepare("SELECT token, spam, wanted FROM spam_server_tokens ORDER BY token")?;
        rows.query_map((), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect()
    });
    let has = labels(site.store()).await.expect("read");
    (read.await.expect("read"), has)
}

fn tokens(mail: &str) -> Vec<i64> {
    let tokens = tokens_of(mail);
    tokens.numbers().map(u64::cast_signed).collect()
}

/// The advertisement is learned as spam by the accounts `with`, each `count` times in 20.
async fn spam_of(site: &Site, with: &[(u64, u64)]) {
    let (spam, other) = (tokens_of(SPAM), tokens_of(WANTED));
    for &(id, count) in with {
        teach(site, id, Label::Spam, (1, count), &spam).await;
        teach(site, id, Label::Spam, (1 + count, ENOUGH - count), &other).await;
    }
}

#[tokio::test]
async fn one_account_alone_decides_nothing_for_the_others() {
    let site = site_of("hostile", 5).await;
    // One has it in all its spam, the next in a quarter.
    spam_of(&site, &[(1, 20), (2, 5), (3, 5), (4, 4), (5, 4)]).await;
    refresh(&site, 1..=5).await;
    let (rows, has) = stored(&site).await;
    let spam_alone = Has {
        spam: true,
        wanted: false,
    };
    assert_eq!(has, spam_alone);
    let of_wanted = tokens(WANTED);
    let mut of_spam = tokens(SPAM);
    of_spam.retain(|token| !of_wanted.contains(token));
    assert!(!of_spam.is_empty());
    for token in of_spam {
        let row = rows.iter().find(|row| row.0 == token).expect("there");
        let mean = (0.25 + 0.25 + 0.2 + 0.2) / 4.0;
        assert!((row.1 - mean).abs() < 0.000_1, "{row:?}");
        assert!(row.1 <= 0.25, "at most that of the next account");
        assert!(row.2.abs() < f32::EPSILON);
    }

    // The account that is gone is no longer in it, and the others are too few.
    refresh(&site, 2..=5).await;
    assert_eq!(stored(&site).await, (Vec::new(), Has::default()));
}

/// Those that have a word would learn that one more account does.
#[tokio::test]
async fn what_too_few_accounts_have_is_told_to_nobody() {
    let site = site_of("few", 5).await;
    spam_of(&site, &[(1, 10), (2, 10), (3, 10), (4, 10), (5, 2)]).await;
    refresh(&site, 1..=5).await;
    let (rows, has) = stored(&site).await;
    assert!(has.spam && !rows.is_empty());
    let shared = tokens(WANTED);
    assert!(rows.iter().all(|row| shared.contains(&row.0)));
}

/// One person with two accounts asks whether a third has a word: what comes of it is
/// the same whether it has or not.
#[tokio::test]
async fn two_accounts_cannot_ask_about_a_third() {
    let mut answers = Vec::new();
    for count_of_the_third in [0, 10] {
        let site = site_of(&format!("asks-{count_of_the_third}"), LEAST).await;
        spam_of(
            &site,
            &[(1, 20), (2, 20), (3, count_of_the_third), (4, 0), (5, 0)],
        )
        .await;
        refresh(&site, 1..=LEAST).await;
        let has = labels(site.store()).await.expect("read");
        let mut asked = tokens_of(SPAM);
        let common = tokens(WANTED);
        asked
            .seen
            .retain(|seen| !common.contains(&seen.token.cast_signed()));
        let found = supplement(site.store(), &asked, has).await.expect("read");
        assert!(found.spam.is_some());
        answers.push(found.spam);
    }
    assert_eq!(answers[0], answers[1]);
}

/// A label that too few accounts still have examples of is out of use, whatever of it
/// is in the table, while the other goes on.
#[tokio::test]
async fn a_label_too_few_accounts_have_goes_out_of_use() {
    let site = site_of("label", LEAST).await;
    for id in 1..=LEAST {
        teach(&site, id, Label::Spam, (1, ENOUGH), &tokens_of(SPAM)).await;
        teach(&site, id, Label::Wanted, (100, ENOUGH), &tokens_of(WANTED)).await;
    }
    refresh(&site, 1..=LEAST).await;
    let has = |spam, wanted| Has { spam, wanted };
    assert_eq!(stored(&site).await.1, has(true, true));
    let forgotten = (100..100 + ENOUGH)
        .map(|id| MessageId::from_allocated(NonZeroU64::new(id).expect("not zero")));
    let training = untrain(site.store(), account_of(1), forgotten.collect()).await;
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::User, 0);
    training.expect("planned").add_to(&mut batch);
    let name = DatabaseName::Account(account_of(1));
    site.store().submit(name, batch).await.expect("forgotten");
    refresh(&site, 1..=LEAST).await;
    assert_eq!(stored(&site).await.1, has(true, false));
}

#[tokio::test]
async fn an_account_that_learned_little_does_not_count() {
    let site = site_of("little", LEAST).await;
    for id in 1..=LEAST {
        let count = ENOUGH - u64::from(id == LEAST);
        teach(&site, id, Label::Wanted, (1, count), &tokens_of(WANTED)).await;
    }
    refresh(&site, 1..=LEAST).await;
    assert_eq!(stored(&site).await, (Vec::new(), Has::default()));
    teach(&site, LEAST, Label::Wanted, (100, 1), &tokens_of(WANTED)).await;
    refresh(&site, 1..=LEAST).await;
    let (rows, has) = stored(&site).await;
    assert!(has.wanted && !has.spam);
    let found: Vec<_> = rows.iter().map(|row| row.0).collect();
    assert_eq!(found, tokens(WANTED));

    let of_mail = tokens_of(WANTED);
    let read = supplement(site.store(), &of_mail, has).await.expect("read");
    assert_eq!(read.wanted, Some(vec![1.0; of_mail.len()]));
    assert_eq!(read.spam, None);
    // An account that is not there counts for nothing, and stops nothing.
    refresh(&site, (1..=LEAST).chain([77])).await;
    assert!(stored(&site).await.1.wanted);
    forget_the_others(site.store()).await.expect("emptied");
    assert_eq!(stored(&site).await, (Vec::new(), Has::default()));
}

/// As in a database an older build wrote, and after a replay.
#[tokio::test]
async fn a_table_that_waits_for_its_builder_is_built_by_a_refresh() {
    let site = site_of("waits", LEAST).await;
    for id in 1..=LEAST {
        teach(&site, id, Label::Spam, (1, ENOUGH), &tokens_of(SPAM)).await;
    }
    let waits = "INSERT INTO store_derived_builds (derived_table, builder, builder_version)
                 VALUES ('spam_server_tokens', 'spam-server-tokens', 1)";
    let database = DatabaseName::Global;
    site.store().tamper(database, waits).await.expect("run");
    refresh(&site, 1..=LEAST).await;
    let build = site
        .store()
        .derived_build::<SpamFamily>(database, SERVER_TOKENS);
    assert_eq!(build.await.expect("read"), DerivedBuild::Done);
    assert!(stored(&site).await.1.spam);
}

#[tokio::test]
async fn each_day_draws_other_accounts() {
    let site = Site::open("draw").await;
    let all = || (1..=1_000).map(account_of).collect::<Vec<_>>();
    let today = drawn(site.store(), all(), 1);
    assert_eq!(today.len(), SPAM_SERVER_ACCOUNTS_MAX);
    assert_eq!(drawn(site.store(), all(), 1), today);
    let tomorrow = drawn(site.store(), all(), 2);
    let both = tomorrow.iter().filter(|it| today.contains(it)).count();
    assert!(both < SPAM_SERVER_ACCOUNTS_MAX / 2, "{both}");
    assert_eq!(drawn(site.store(), vec![account_of(3)], 1), [account_of(3)]);
}

/// Of too many tokens those stay that tell spam from wanted mail.
#[test]
fn a_part_has_a_bounded_number_of_rows() {
    let shares = |share: f32| Shares {
        accounts: SPAM_SERVER_ACCOUNTS_MIN,
        sum: SPAM_SERVER_ACCOUNTS_MIN as f32 * share,
        most: share,
    };
    let tokens = (0..3 * MOST_IN_A_PART as i64).map(|token| {
        let tells = token % 3 == 0;
        let of_wanted = if tells { 0.1 } else { 0.5 };
        (token, (shares(0.5), shares(of_wanted)))
    });
    let accounts = (SPAM_SERVER_ACCOUNTS_MIN, SPAM_SERVER_ACCOUNTS_MIN);
    let rows = rows(tokens.collect(), accounts);
    assert_eq!(rows.len(), MOST_IN_A_PART);
    assert!(rows.iter().all(|row| row.0 % 3 == 0));
    assert_eq!(SPAM_SERVER_PARTS * MOST_IN_A_PART, 499_968);
}

#[tokio::test]
async fn no_statement_reads_the_whole_table() {
    let site = site_of("server-plans", 1).await;
    for (database, sql) in [
        (DatabaseName::Account(account_of(1)), PART),
        (DatabaseName::Global, SHARES),
    ] {
        let sql = ["?1", "?2", "?3"]
            .into_iter()
            .fold(sql.to_owned(), |sql, parameter| sql.replace(parameter, "1"));
        let read = site.store().read(database, move |of| {
            let mut plan = of.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
            plan.query_row((), |row| row.get::<_, String>(3))
        });
        let plan = read.await.expect("read");
        assert!(plan.contains("PRIMARY KEY"), "{plan}");
    }
}

/// Spam nobody but the filter judged teaches its account alone.
#[tokio::test]
async fn what_the_filter_judged_alone_is_told_to_nobody() {
    let site = site_of("obvious", LEAST).await;
    let tokens = tokens_of(SPAM);
    let learned = async |source, first| {
        let ids = first..first + ENOUGH;
        let examples = ids.map(|id| {
            let id = MessageId::from_allocated(NonZeroU64::new(id).expect("not zero"));
            Example::new(id, Label::Spam, source, 0, &tokens)
        });
        let examples: Vec<_> = examples.collect();
        for id in 1..=LEAST {
            teach_all(&site, id, &examples).await;
        }
    };
    learned(Source::Obvious, 1).await;
    refresh(&site, 1..=LEAST).await;
    assert_eq!(stored(&site).await, (Vec::new(), Has::default()));
    // Beside what the Users said it changes no share.
    learned(Source::User, 1_000).await;
    refresh(&site, 1..=LEAST).await;
    let (rows, has) = stored(&site).await;
    assert!(has.spam && !rows.is_empty());
    assert!(
        rows.iter().all(|row| (row.1 - 1.0).abs() < 0.000_1),
        "{rows:?}"
    );
}
