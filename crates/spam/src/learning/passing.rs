//! Looks once a day at the mail nobody moved: what the User kept is wanted, and what
//! the filter was sure of is spam.

use std::cmp::Reverse;
use std::collections::HashMap;

use tabellarius_pim::AddressKey;
use tabellarius_store::{JudgedCopy, Received};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::clock::{DAY_MS, milliseconds};
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::{
    SPAM_ALONE_EXAMPLES_MAX, SPAM_ALONE_EXAMPLES_PER_DAY, SPAM_FIRST_PASS_DAYS,
    SPAM_KEPT_AFTER_DAYS, SPAM_LEFT_AFTER_DAYS, SPAM_PASS_DAYS_MAX, SPAM_READ_EXAMPLES_MAX,
    SPAM_SAME_AUTHOR_EXAMPLES_MAX, SPAM_SAME_DOMAIN_EXAMPLES_MAX, SPAM_SORTED_WITHIN,
};

use crate::family::SpamOp;
use crate::record::VerdictRecord;
use crate::statistics::examples::{Head, build_counts, counts_of, heads, last_junked};
use crate::statistics::{AuthorTokens, Counts, Label, Source, sign_with};

use super::kept::{Act, act};
use super::learner::{Learner, LearningError, Lesson, Now, Reading, Teach, parts_of, record_of};
use super::obvious::is_obvious;
use super::state::{RecordPass, progress};

/// The messages looked at in one read.
const PAGE: usize = 200;

type Heads = std::collections::BTreeMap<MessageId, Head>;

/// A message the User kept, or that is surely spam.
struct Found {
    message: MessageId,
    received: Received,
    /// What tells its author from others; none when it names no one.
    author: Option<AuthorTokens>,
    /// The author, when authentication proves them.
    proved: Option<AddressKey>,
    address: Option<AddressKey>,
}

/// The messages of one day.
#[derive(Default)]
struct Day {
    kept: Vec<(Act, Found)>,
    obvious: Vec<Found>,
}

/// In how many examples each token is, with those that are about to be.
#[derive(Default)]
struct Known(HashMap<u64, Counts>);

impl Known {
    fn of(&self, token: u64) -> Counts {
        self.0.get(&token).copied().unwrap_or_default()
    }

    /// Counts one more example of `label` by `author`.
    fn add(&mut self, author: AuthorTokens, label: Label) {
        for token in [Some(author.address), author.domain].into_iter().flatten() {
            let counts = self.0.entry(token).or_default();
            match label {
                Label::Spam => counts.spam += 1,
                Label::Wanted => counts.wanted += 1,
            }
        }
    }
}

/// The day a pass goes on from after the `last` one it went through, unless that is
/// `today`.
fn next_day(last: Option<i64>, today: i64) -> Option<i64> {
    match last {
        None => Some(today - SPAM_FIRST_PASS_DAYS),
        Some(day) if day == today => None,
        // A clock was ahead: the days since are looked at from now on.
        Some(day) if day > today => Some(today),
        // One that was behind left a day of long ago.
        Some(day) => Some((day + 1).max(today - SPAM_PASS_DAYS_MAX)),
    }
}

impl<R: Reading> Learner<R> {
    /// Learns from the next day of `account` that has something, and says whether
    /// there may be more. The day goes with what is learned from it, so a pass that
    /// fails goes on from there.
    pub(super) async fn pass(&self, account: AccountId) -> Result<bool, LearningError> {
        let progress = progress(&self.store, account).await?;
        let now = self.now()?;
        if now.sure == i64::MIN {
            return Ok(false);
        }
        let today = now.sure.div_euclid(DAY_MS);
        let Some(first) = next_day(progress.day, today) else {
            return Ok(false);
        };
        build_counts(&self.store, account).await?;
        let heads = heads(&self.store, account).await?;
        for day in first..=today {
            let teach = self.look(account, day, now, progress.since, &heads).await?;
            if teach.is_empty() && day < today {
                continue;
            }
            let lesson = Lesson {
                teach,
                pass: Some(SpamOp::RecordPass(RecordPass { day })),
                ..Lesson::default()
            };
            self.write(account, Actor::new(Principal::System), lesson)
                .await?;
            return Ok(day < today);
        }
        Ok(false)
    }

    /// What there is to learn on `day` from the messages received from `since` on.
    async fn look(
        &self,
        account: AccountId,
        day: i64,
        now: Now,
        since: i64,
        heads: &Heads,
    ) -> Result<Vec<(MessageId, Teach)>, LearningError> {
        let mut found = Day::default();
        // All of the messages of a day are as old at least when the next one is over.
        for (after_days, is_last_look) in
            [(SPAM_KEPT_AFTER_DAYS, false), (SPAM_LEFT_AFTER_DAYS, true)]
        {
            let received_on = day - after_days - 1;
            let window = (
                (received_on * DAY_MS).max(since),
                (received_on + 1) * DAY_MS,
            );
            let mut before = None;
            loop {
                let page = self.store.judged_between(account, window, before, PAGE);
                let page = page.await?;
                before = page.last().map(|(received, _)| *received);
                let is_over = page.len() < PAGE;
                for (mut received, copy) in page {
                    received.at_unix_ms = received.at_unix_ms.min(now.latest);
                    if !heads.contains_key(&copy.id) {
                        self.sort(&mut found, received, &copy, is_last_look);
                    }
                }
                if is_over {
                    break;
                }
            }
        }
        if found.kept.is_empty() && found.obvious.is_empty() {
            return Ok(Vec::new());
        }
        let at = day * DAY_MS;
        let mut known = Known::default();
        let mut teach = Vec::new();
        self.choose_kept(account, found.kept, heads, at, &mut known, &mut teach)
            .await?;
        self.choose_obvious(account, found.obvious, heads, &mut known, &mut teach)
            .await?;
        Ok(teach)
    }

    /// Adds `copy` to those `found` when it is one to learn from.
    fn sort(&self, found: &mut Day, received: Received, copy: &JudgedCopy, is_last_look: bool) {
        let Some(record) = record_of(copy.verdict.as_deref()) else {
            return;
        };
        let act = act(copy, &record).filter(|act| is_last_look || *act != Act::Read);
        if let Some(act) = act {
            found.kept.push((act, self.found(received, copy, &record)));
        } else if is_last_look && is_obvious(copy, &record) {
            found.obvious.push(self.found(received, copy, &record));
        }
    }

    fn found(&self, received: Received, copy: &JudgedCopy, record: &VerdictRecord) -> Found {
        let proof = record.author_proof;
        let author = copy.from.as_deref();
        let author = author.and_then(|from| Some((from, parts_of(from)?)));
        let tokens = author.as_ref().map(|(from, (_, domain))| {
            AuthorTokens::of(from, domain.as_str(), proof, &sign_with(&self.store))
        });
        let address = author.map(|(_, (address, _))| address);
        Found {
            message: copy.id,
            received,
            author: tokens,
            proved: address.clone().filter(|_| proof.is_aligned()),
            address,
        }
    }

    /// Has `known` know how many examples `author` has.
    async fn count(
        &self,
        account: AccountId,
        known: &mut Known,
        author: AuthorTokens,
    ) -> Result<(), LearningError> {
        let tokens = [Some(author.address), author.domain].into_iter().flatten();
        let missing: Vec<_> = tokens.filter(|it| !known.0.contains_key(it)).collect();
        if !missing.is_empty() {
            let counts = counts_of(&self.store, account, missing.clone()).await?;
            known.0.extend(missing.into_iter().zip(counts));
        }
        Ok(())
    }

    /// Has the mail of an author go that the User junked since it came: what they do
    /// says more than what they leave.
    async fn leave_out_the_junked(
        &self,
        account: AccountId,
        kept: &mut Vec<(Act, Found)>,
        heads: &Heads,
    ) -> Result<(), LearningError> {
        let received = kept.iter().map(|(_, found)| found.received.at_unix_ms);
        let Some(since) = received.min() else {
            return Ok(());
        };
        let is_since = |head: &Head| {
            let is_junked = (head.label, head.source) == (Label::Spam, Some(Source::User));
            is_junked && head.learned_at >= since
        };
        if !heads.values().any(is_since) {
            return Ok(());
        }
        let authors = kept.iter().filter_map(|(_, found)| found.author);
        let authors = authors.map(|author| author.address).collect();
        let junked = last_junked(&self.store, account, authors, since).await?;
        kept.retain(|(_, found)| {
            let last = found.author.and_then(|author| junked.get(&author.address));
            last.is_none_or(|junked| *junked < found.received.at_unix_ms)
        });
        Ok(())
    }

    /// Adds the mail the User kept, the surest first, and what leaves for it. Each bears
    /// the date it came: a word of the User that comes later is the later one.
    async fn choose_kept(
        &self,
        account: AccountId,
        mut kept: Vec<(Act, Found)>,
        heads: &Heads,
        at_unix_ms: i64,
        known: &mut Known,
        teach: &mut Vec<(MessageId, Teach)>,
    ) -> Result<(), LearningError> {
        let within = milliseconds(SPAM_SORTED_WITHIN);
        let sorts = heads.values().any(|head| {
            head.source == Some(Source::User) && head.learned_at >= at_unix_ms - within
        });
        kept.retain(|(act, _)| sorts || *act != Act::Read);
        self.leave_out_the_junked(account, &mut kept, heads).await?;
        kept.sort_unstable_by_key(|(act, found)| (*act, Reverse(found.received)));
        let (mut chosen, mut of_reading) = (0, 0);
        for (act, found) in kept {
            if chosen == SPAM_ALONE_EXAMPLES_PER_DAY {
                break;
            }
            if let Some(author) = found.author {
                self.count(account, known, author).await?;
                let of_the_domain = author.domain.map_or(0, |domain| known.of(domain).wanted);
                if known.of(author.address).wanted >= SPAM_SAME_AUTHOR_EXAMPLES_MAX
                    || of_the_domain >= SPAM_SAME_DOMAIN_EXAMPLES_MAX
                {
                    continue;
                }
                known.add(author, Label::Wanted);
            }
            let source = match act {
                Act::Read => Source::Read,
                Act::Answered | Act::Flagged | Act::Filed => Source::Kept,
            };
            chosen += 1;
            of_reading += usize::from(source == Source::Read);
            let learn = Teach::Learn {
                label: Label::Wanted,
                source,
                at_unix_ms: found.received.at_unix_ms,
            };
            teach.push((found.message, learn));
        }
        let mut there = by_age(heads, &[Source::Kept, Source::Read]);
        let mut leaving = excess(&there, |source| source == Source::Read, of_reading)
            .saturating_sub(SPAM_READ_EXAMPLES_MAX);
        there.retain(|&(_, message, source)| {
            let leaves = leaving > 0 && source == Source::Read;
            if leaves {
                leaving -= 1;
                teach.push((message, Teach::Forget));
            }
            !leaves
        });
        let leaving = excess(&there, |_| true, chosen).saturating_sub(SPAM_ALONE_EXAMPLES_MAX);
        forget_first(&there, leaving, teach);
        Ok(())
    }

    /// Adds the spam nobody has to say is, and what leaves for it.
    async fn choose_obvious(
        &self,
        account: AccountId,
        mut obvious: Vec<Found>,
        heads: &Heads,
        known: &mut Known,
        teach: &mut Vec<(MessageId, Teach)>,
    ) -> Result<(), LearningError> {
        obvious.sort_unstable_by_key(|found| Reverse(found.received));
        let mut chosen = 0;
        for found in obvious {
            if chosen == SPAM_ALONE_EXAMPLES_PER_DAY {
                break;
            }
            if let Some(author) = found.author {
                self.count(account, known, author).await?;
                let is_wanted = |token| known.of(token).wanted > 0;
                let is_wanted = is_wanted(author.address) || author.domain.is_some_and(is_wanted);
                if known.of(author.address).spam >= SPAM_SAME_AUTHOR_EXAMPLES_MAX
                    || (found.proved.is_some() && is_wanted)
                {
                    continue;
                }
            }
            if let Some(address) = found.address
                && tabellarius_pim::is_known(&self.store, account, address).await?
            {
                continue;
            }
            if let Some(author) = found.author {
                known.add(author, Label::Spam);
            }
            chosen += 1;
            let learn = Teach::Learn {
                label: Label::Spam,
                source: Source::Obvious,
                at_unix_ms: found.received.at_unix_ms,
            };
            teach.push((found.message, learn));
        }
        let there = by_age(heads, &[Source::Obvious]);
        let leaving = excess(&there, |_| true, chosen).saturating_sub(SPAM_ALONE_EXAMPLES_MAX);
        forget_first(&there, leaving, teach);
        Ok(())
    }
}

type Aged = Vec<(i64, MessageId, Source)>;

/// The examples of `sources`, the oldest first.
fn by_age(heads: &Heads, sources: &[Source]) -> Aged {
    let of_sources = heads.iter().filter_map(|(&message, head)| {
        let source = head.source.filter(|source| sources.contains(source))?;
        Some((head.learned_at, message, source))
    });
    let mut there: Aged = of_sources.collect();
    there.sort_unstable_by_key(|(at, message, _)| (*at, *message));
    there
}

/// How many there will be of those `counts` says, with so many `coming`.
fn excess(there: &Aged, counts: impl Fn(Source) -> bool, coming: usize) -> usize {
    coming + there.iter().filter(|(.., source)| counts(*source)).count()
}

fn forget_first(there: &Aged, leaving: usize, teach: &mut Vec<(MessageId, Teach)>) {
    let leaving = there.iter().take(leaving);
    teach.extend(leaving.map(|&(_, message, _)| (message, Teach::Forget)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pass_goes_on_from_the_last_day_but_not_through_years() {
        const TODAY: i64 = 20_793;
        let next = |last| next_day(last, TODAY);
        assert_eq!(next(None), Some(TODAY - SPAM_FIRST_PASS_DAYS));
        assert_eq!(next(Some(TODAY)), None);
        assert_eq!(next(Some(TODAY - 1)), Some(TODAY));
        assert_eq!(next(Some(TODAY + 3_650)), Some(TODAY));
        let most = TODAY - SPAM_PASS_DAYS_MAX;
        assert_eq!(next(Some(most)), Some(most + 1));
        for long_ago in [most - 1, most - 2, 0, -1] {
            assert_eq!(next(Some(long_ago)), Some(most));
        }
    }
}
