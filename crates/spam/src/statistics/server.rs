//! What the accounts learned together, for those that learned too little.
//!
//! The table is made again once a day from the counts of some accounts. It says how
//! common a token is in spam and in wanted mail, never in whose: a token that too
//! few accounts have is not in it, and the account that has it most often does not
//! count, so that nobody alone decides what is spam for the others.

use std::collections::HashMap;
use std::time::Duration;

use tabellarius_store::{DatabaseName, DerivedBuild, DerivedTx, Reached, Store, StoreError};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    SPAM_SERVER_ACCOUNTS_MAX, SPAM_SERVER_ACCOUNTS_MIN, SPAM_SERVER_EXAMPLES_MIN,
    SPAM_SERVER_PARTS, SPAM_SERVER_TOKEN_EXAMPLES_MIN, SPAM_SERVER_TOKENS_MAX,
};

use crate::family::{RejectionLogError, SpamFamily};

use super::combine::{Counts, Supplement};
use super::examples::{Label, totals_for_others};
use super::tokens::{TOKEN_BYTES, Tokens};

/// The derived table of how common each token is.
pub(crate) const SERVER_TOKENS: &str = "spam_server_tokens";
/// The labels enough accounts have examples of.
pub(crate) const SERVER_LABELS: &str = "spam_server_labels";

/// Of the key that draws the accounts, which has other uses.
const DRAW_LABEL: &[u8] = b"tabellarius spam accounts\0";

/// The tokens there can be.
const TOKENS: i64 = 1 << (8 * TOKEN_BYTES);

/// Between two parts, for the other work of the server.
const PAUSE: Duration = Duration::from_millis(50);

/// The tokens of the table in one part.
const MOST_IN_A_PART: usize = SPAM_SERVER_TOKENS_MAX / SPAM_SERVER_PARTS;

/// Whether there are statistics of the server for a label.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Has {
    pub(super) spam: bool,
    pub(super) wanted: bool,
}

/// How common a token is with the accounts for one label.
#[derive(Clone, Copy, Default)]
struct Shares {
    accounts: usize,
    sum: f32,
    most: f32,
}

impl Shares {
    /// Counts an account where `count` of `examples` have the token.
    fn add(&mut self, count: u32, examples: u32) {
        #[expect(clippy::cast_precision_loss, reason = "a few thousand at most")]
        let share = count as f32 / examples as f32;
        self.accounts += 1;
        self.sum += share;
        self.most = self.most.max(share);
    }

    /// The mean over all `accounts` but the one that has it most often, and nothing
    /// when too few have it.
    fn mean(self, accounts: usize) -> f32 {
        if self.accounts < SPAM_SERVER_ACCOUNTS_MIN || accounts < SPAM_SERVER_ACCOUNTS_MIN {
            return 0.0;
        }
        #[expect(clippy::cast_precision_loss, reason = "a hundred at most")]
        let others = (accounts - 1) as f32;
        ((self.sum - self.most) / others).clamp(0.0, 1.0)
    }
}

/// An account that counts, with its examples of the labels it counts for: the
/// others are zero.
struct Counting {
    account: AccountId,
    examples: Counts,
}

/// The rows of the table in one part.
type Rows = Vec<(i64, f32, f32)>;

fn clear(tx: &DerivedTx<'_>) -> Result<(), RejectionLogError> {
    tx.execute("DELETE FROM spam_server_tokens", ())?;
    tx.execute("DELETE FROM spam_server_labels", ())?;
    Ok(())
}

/// The builder of the table: what is in it comes from the accounts, which no
/// replay of this database reads, so it is empty until the next refresh.
pub(crate) fn rebuild(tx: &DerivedTx<'_>) -> Result<(), RejectionLogError> {
    clear(tx)
}

async fn write<F>(store: &Store, write: F) -> Result<(), StoreError>
where
    F: FnOnce(&DerivedTx<'_>) -> Result<(), RejectionLogError> + Send + 'static,
{
    let name = DatabaseName::Global;
    store
        .tend_derived::<SpamFamily, _>(name, SERVER_TOKENS, write)
        .await
}

/// Has the server forget what the accounts learned together.
pub async fn forget_the_others(store: &Store) -> Result<(), StoreError> {
    build_empty(store).await?;
    write(store, clear).await
}

/// Builds the table when it waits for that, as in a database an older build wrote.
async fn build_empty(store: &Store) -> Result<(), StoreError> {
    let name = DatabaseName::Global;
    let build = store.derived_build::<SpamFamily>(name, SERVER_TOKENS);
    if build.await? == DerivedBuild::Done {
        return Ok(());
    }
    let step =
        store.step_derived_build::<SpamFamily>(name, SERVER_TOKENS, None, Reached::End, rebuild);
    step.await
}

/// The accounts of `accounts` whose turn it is on `day`: whoever has not the key
/// cannot tell which.
fn drawn(store: &Store, mut accounts: Vec<AccountId>, day: i64) -> Vec<AccountId> {
    accounts.sort_by_cached_key(|account| {
        let account = account.allocated().get().to_be_bytes();
        let data = [DRAW_LABEL, &day.to_be_bytes(), &account].concat();
        store.lookup_key().sign(&data)
    });
    accounts.truncate(SPAM_SERVER_ACCOUNTS_MAX);
    accounts
}

const PART: &str = "SELECT token, spam - obvious, wanted FROM spam_tokens
     WHERE token >= ?1 AND token < ?2 AND (spam - obvious >= ?3 OR wanted >= ?3)";

/// The tokens from `from` to `to` that enough examples of `account` have.
async fn part_of(
    store: &Store,
    account: AccountId,
    (from, to): (i64, i64),
) -> Result<Vec<(i64, Counts)>, StoreError> {
    let read = store.read_aside(DatabaseName::Account(account), move |connection| {
        let mut rows = connection.prepare(PART)?;
        let rows = rows.query_map((from, to, SPAM_SERVER_TOKEN_EXAMPLES_MIN), |row| {
            let counts = Counts {
                spam: row.get(1)?,
                wanted: row.get(2)?,
            };
            Ok((row.get(0)?, counts))
        })?;
        rows.collect()
    });
    read.await
}

/// The rows of one part, those that tell the most when there are too many.
fn rows(tokens: HashMap<i64, (Shares, Shares)>, (spam, wanted): (usize, usize)) -> Rows {
    let rows = tokens
        .into_iter()
        .map(|(token, (of_spam, of_wanted))| (token, of_spam.mean(spam), of_wanted.mean(wanted)));
    let mut rows: Rows = rows
        .filter(|(_, spam, wanted)| *spam > 0.0 || *wanted > 0.0)
        .collect();
    if rows.len() > MOST_IN_A_PART {
        let tells = |row: &(i64, f32, f32)| (row.1 - row.2).abs();
        rows.sort_unstable_by(|one, other| {
            let by_difference = tells(other).total_cmp(&tells(one));
            by_difference.then(one.0.cmp(&other.0))
        });
        rows.truncate(MOST_IN_A_PART);
    }
    rows
}

/// Makes the statistics of the server again from what `accounts` learned. When
/// there are more than [`SPAM_SERVER_ACCOUNTS_MAX`], `day` says which.
///
/// An account that cannot be read, or that is gone, does not count. The table
/// changes part by part: meanwhile it has some of the last time.
pub async fn refresh_the_others(
    store: &Store,
    accounts: Vec<AccountId>,
    day: i64,
) -> Result<(), StoreError> {
    let mut counting = Vec::new();
    for account in drawn(store, accounts, day) {
        // One whose counts wait for their builder has them when it is used.
        let Ok(Some(examples)) = totals_for_others(store, account).await else {
            continue;
        };
        let counts = |examples: u32| match examples >= SPAM_SERVER_EXAMPLES_MIN {
            true => examples,
            false => 0,
        };
        let examples = Counts {
            spam: counts(examples.spam),
            wanted: counts(examples.wanted),
        };
        if examples != Counts::default() {
            counting.push(Counting { account, examples });
        }
    }
    let with = |has: fn(&Counting) -> bool| counting.iter().filter(|it| has(it)).count();
    let (spam, wanted) = (
        with(|it| it.examples.spam > 0),
        with(|it| it.examples.wanted > 0),
    );
    let is_enough = |accounts| accounts >= SPAM_SERVER_ACCOUNTS_MIN;
    if !is_enough(spam) && !is_enough(wanted) {
        return forget_the_others(store).await;
    }
    build_empty(store).await?;
    let labels = [(Label::Spam, spam), (Label::Wanted, wanted)];
    let missing: Vec<_> = labels.into_iter().filter(|it| !is_enough(it.1)).collect();
    // Before the rows say nothing of it.
    let remove = write(store, move |tx| {
        for (label, _) in missing {
            tx.execute(
                "DELETE FROM spam_server_labels WHERE label = ?1",
                [label.as_str()],
            )?;
        }
        Ok(())
    });
    remove.await?;
    let length = TOKENS / SPAM_SERVER_PARTS as i64;
    for from in (0..TOKENS).step_by(usize::try_from(length).unwrap_or(usize::MAX)) {
        let range = (from, from + length);
        let mut tokens: HashMap<i64, (Shares, Shares)> = HashMap::new();
        for Counting { account, examples } in &counting {
            let Ok(found) = part_of(store, *account, range).await else {
                continue;
            };
            for (token, counts) in found {
                let shares = tokens.entry(token).or_default();
                for (share, count, examples) in [
                    (&mut shares.0, counts.spam, examples.spam),
                    (&mut shares.1, counts.wanted, examples.wanted),
                ] {
                    if count >= SPAM_SERVER_TOKEN_EXAMPLES_MIN && examples > 0 {
                        share.add(count, examples);
                    }
                }
            }
        }
        let rows = rows(tokens, (spam, wanted));
        let replace = write(store, move |tx| {
            tx.execute(
                "DELETE FROM spam_server_tokens WHERE token >= ?1 AND token < ?2",
                range,
            )?;
            let mut insert = tx.statement(
                "INSERT INTO spam_server_tokens (token, spam, wanted) VALUES (?1, ?2, ?3)",
            )?;
            for row in rows {
                insert.execute(row)?;
            }
            Ok(())
        });
        replace.await?;
        tokio::time::sleep(PAUSE).await;
    }
    let there = labels.into_iter().filter(move |it| is_enough(it.1));
    let there: Vec<_> = there.map(|(label, _)| label.as_str()).collect();
    let add = write(store, move |tx| {
        for label in there {
            tx.execute(
                "INSERT OR IGNORE INTO spam_server_labels (label) VALUES (?1)",
                [label],
            )?;
        }
        Ok(())
    });
    add.await
}

/// The labels there are statistics of the server for.
pub(super) async fn labels(store: &Store) -> Result<Has, StoreError> {
    let read = store.read(DatabaseName::Global, |connection| {
        let mut has = Has::default();
        let mut labels = connection.prepare("SELECT label FROM spam_server_labels")?;
        let mut labels = labels.query(())?;
        while let Some(row) = labels.next()? {
            match Label::stored(&row.get::<_, String>(0)?) {
                Label::Spam => has.spam = true,
                Label::Wanted => has.wanted = true,
            }
        }
        Ok(has)
    });
    read.await
}

pub(super) const SHARES: &str = "SELECT spam, wanted FROM spam_server_tokens WHERE token = ?1";

/// What the others learned that is about the message `tokens` are of, for the
/// labels there `has` to be some.
pub(super) async fn supplement(
    store: &Store,
    tokens: &Tokens,
    has: Has,
) -> Result<Supplement, StoreError> {
    let numbers: Vec<_> = tokens.numbers().map(u64::cast_signed).collect();
    let read = store.read_snapshot(DatabaseName::Global, move |snapshot| {
        let mut shares = vec![(0.0_f32, 0.0_f32); numbers.len()];
        let mut statement = snapshot.statement(SHARES)?;
        for (token, share) in numbers.iter().zip(&mut shares) {
            statement.each_row([token], |row| {
                *share = (row.get(0)?, row.get(1)?);
                Ok(())
            })?;
        }
        Ok(shares)
    });
    let shares = read.await?;
    Ok(Supplement {
        spam: has
            .spam
            .then(|| shares.iter().map(|share| share.0).collect()),
        wanted: has
            .wanted
            .then(|| shares.iter().map(|share| share.1).collect()),
    })
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
