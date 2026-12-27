//! Runs the layers on a message, then on the copy of each account.

use std::collections::HashMap;
use std::future::poll_fn;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;

use tabellarius_store::Blocking;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    SPAM_EVALUATION_TIME_MAX, SPAM_HELD_AFTER, SPAM_LAYER_TIME_MAX, SPAM_STANDING_TIME,
};
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until, timeout_at};

use crate::author::AuthorProof;
use crate::compute::{AllJobs, Compute, Lender, NoMemory, now};
use crate::decision::{Decision, Filing, Thresholds, filing, refusal};
use crate::findings::{AccountFindings, Cause, ServerFindings, Withheld};
use crate::layer::{Account, Answer, InvalidLayers, Layers, Placed, Rounds};
use crate::mail::Mail;
use crate::record::VerdictRecord;
use crate::refusal::RefusalReason;
use crate::standing::Standing;
use crate::turns::Client;

/// Whether a message may be refused for what the filter finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusals {
    /// It may.
    Made,
    /// It goes to Junk instead: it is for an address that takes the reports of
    /// strangers, or the server wrote it.
    Withheld,
}

/// A layer that was not evaluated, for the logs and the metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayerFailure {
    /// The name of the layer.
    pub layer: &'static str,
    /// Why.
    pub cause: Cause,
}

/// What the server layers say of a message.
#[derive(Clone, Debug)]
pub struct MessageVerdict {
    /// What they found.
    pub findings: Arc<ServerFindings>,
    /// Why it is to be refused, if it is.
    pub refusal: Option<RefusalReason>,
    /// Whether the sender is to try again later. Never when it is refused.
    pub is_deferred: bool,
    /// The layers that were not evaluated.
    pub failures: Vec<LayerFailure>,
    /// Those of them that [must judge it](crate::ServerLayer::MUST_JUDGE): it is
    /// deferred for any of them, unless it is refused or `refusals` are withheld.
    pub unjudged_by: Vec<LayerFailure>,
}

/// What becomes of the copy of one account.
#[derive(Clone, Debug)]
pub struct AccountVerdict {
    /// Where it goes.
    pub decision: Decision,
    /// What explains it.
    pub record: VerdictRecord,
    /// Whether it is Junk only for want of an answer: the author is proved, and
    /// nobody could tell whether the account knows them. Asked again later, it
    /// may be the Inbox.
    pub is_unsure: bool,
    /// The account layers that were not evaluated.
    pub failures: Vec<LayerFailure>,
}

/// What went wrong with a layer since the server started. Work on a message that does
/// not stop when it is told keeps its thread, and only a restart gives it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayerHealth {
    /// The name of the layer.
    pub layer: &'static str,
    /// Whether work of it never ends. Another thread takes its place, for a few.
    pub are_lost: bool,
    /// Whether there is none left for it: messages are judged without it, or deferred
    /// when it is one that [must judge them](crate::ServerLayer::MUST_JUDGE).
    pub are_held: bool,
    /// How often its code failed on a message or a copy.
    pub panics: u64,
    /// Whether it is such a layer.
    pub defers: bool,
}

fn health_of<L: ?Sized>(layer: &Placed<L>) -> LayerHealth {
    LayerHealth {
        layer: layer.name,
        are_lost: layer.jobs.never_end(),
        are_held: layer.jobs.are_held(),
        panics: layer.jobs.panics(),
        defers: layer.must_judge,
    }
}

type ReadThresholds = Box<dyn Fn() -> Thresholds + Send + Sync>;

/// The spam filter of the server: one, so that its bounds hold for all the
/// mail there is.
pub struct Filter {
    rounds: Rounds,
    thresholds: ReadThresholds,
    lender: Arc<dyn Lender>,
}

type Judging<T> = Pin<Box<dyn Future<Output = Result<T, Cause>> + Send>>;

/// What the layers work with.
struct Means<'a> {
    pool: &'a Blocking,
    /// Who sent the message.
    client: Client,
    lender: &'a Arc<dyn Lender>,
}

/// A layer whose answer is waited for. Dropped, it is given up: its task ends,
/// and the work it leaves behind is counted at once.
struct Asked {
    /// The place of the layer in its round.
    place: usize,
    compute: Compute,
    task: AbortHandle,
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.compute.give_up();
        self.task.abort();
    }
}

/// The answer of each of `layers`, in their order, all asked at once and none
/// waited for after `end`. What is under way when the future is dropped is
/// given up.
async fn ask<L, T>(
    layers: &[Placed<L>],
    means: &Means<'_>,
    end: Instant,
    judging: impl Fn(Arc<L>, Compute) -> Judging<T>,
) -> Vec<Result<T, Cause>>
where
    L: ?Sized,
    T: Send + 'static,
{
    let mut answers: Vec<_> = layers.iter().map(|_| Err(Cause::Late)).collect();
    let mut tasks = JoinSet::new();
    let mut asked = HashMap::new();
    let mut side_panics = Vec::new();
    let changed = Arc::new(Notify::new());
    // The rest is for the rounds that follow.
    let began = now();
    let may_wait_until = began + end.saturating_duration_since(began) / 2;
    for (place, layer) in layers.iter().enumerate() {
        let compute = Compute::new(
            means.pool.clone(),
            Arc::clone(means.lender),
            (layer.jobs.clone(), means.client),
            layer.time,
            (may_wait_until, end),
            Arc::clone(&changed),
        );
        side_panics.push(compute.side_panic().clone());
        let task = tasks.spawn(judging(Arc::clone(&layer.layer), compute.clone()));
        asked.insert(
            task.id(),
            Asked {
                place,
                compute,
                task,
            },
        );
    }
    // The time is kept here: a layer that blocks its thread does not see its own
    // go by. What has not answered counts as late.
    while let Some(next) = asked.values().map(|layer| layer.compute.until()).min() {
        tokio::select! {
            biased;
            Some(ended) = tasks.join_next_with_id() => {
                let (id, answer) = match ended {
                    Ok(ended) => ended,
                    Err(error) => (error.id(), Err(Cause::Panicked)),
                };
                if let Some(layer) = asked.remove(&id) {
                    answers[layer.place] = answer;
                }
            }
            () = changed.notified() => {}
            () = sleep_until(next) => {
                let now = now();
                asked.retain(|_, layer| layer.compute.until() > now);
            }
        }
    }
    for ((layer, answer), side_panic) in layers.iter().zip(&answers).zip(&side_panics) {
        if matches!(answer, Err(Cause::Held)) {
            layer.jobs.are_missed();
        }
        // Once for a message, whatever failed.
        if side_panic.take() || matches!(answer, Err(Cause::Panicked)) {
            layer.jobs.panicked();
        }
    }
    answers
}

/// The answer of a [`Protection`](crate::Protection), in the task of the
/// caller, waited for as long as `time`, and until `end` at most.
async fn answer_in_time<T>(
    mut answer: Answer<'_, T>,
    time: Duration,
    end: Instant,
) -> Result<T, Cause> {
    // One that panicked is not polled again.
    let answer = poll_fn(|context| {
        let polled = catch_unwind(AssertUnwindSafe(|| answer.as_mut().poll(context)));
        polled.unwrap_or(Poll::Ready(Err(Cause::Panicked)))
    });
    let until = end.min(sleep(time).deadline());
    let answer = timeout_at(until, answer).await;
    answer.unwrap_or(Err(Cause::Late))
}

fn failures<L: ?Sized, T>(
    layers: &[Placed<L>],
    answers: &[Result<T, Cause>],
) -> impl Iterator<Item = LayerFailure> {
    layers.iter().zip(answers).filter_map(|(layer, answer)| {
        let cause = *answer.as_ref().err()?;
        Some(LayerFailure {
            layer: layer.name,
            cause,
        })
    })
}

impl Filter {
    /// The filter that runs `layers` and decides by what `thresholds` gives,
    /// asked again for each message.
    pub fn new(
        layers: Layers,
        thresholds: impl Fn() -> Thresholds + Send + Sync + 'static,
    ) -> Result<Self, InvalidLayers> {
        Self::losing(AllJobs::new(SPAM_HELD_AFTER), layers, thresholds)
    }

    /// The same, whose layers work in the lanes of `jobs`.
    pub(crate) fn losing(
        jobs: AllJobs,
        layers: Layers,
        thresholds: impl Fn() -> Thresholds + Send + Sync + 'static,
    ) -> Result<Self, InvalidLayers> {
        Ok(Self {
            rounds: layers.rounds(&jobs)?,
            thresholds: Box::new(thresholds),
            lender: Arc::new(NoMemory),
        })
    }

    /// The filter of a server without any layer or setting: every message
    /// scores zero and goes to the Inbox.
    pub fn without_layers() -> Self {
        Self {
            rounds: Rounds {
                server: Vec::new(),
                account: Vec::new(),
                protection: None,
            },
            thresholds: Box::new(Thresholds::default),
            lender: Arc::new(NoMemory),
        }
    }

    /// The same, whose layers borrow memory from `lender`. They get none without
    /// one.
    #[must_use]
    pub fn borrowing_from(mut self, lender: Arc<dyn Lender>) -> Self {
        self.lender = lender;
        self
    }

    /// How it goes with each layer, and with the protection.
    pub fn health(&self) -> impl Iterator<Item = LayerHealth> {
        let server = self.rounds.server.iter().flatten();
        let server = server.map(health_of);
        let account = self.rounds.account.iter().flatten();
        let protection = self.rounds.protection.iter();
        // It has no thread to lose.
        let protection = protection.map(|asked| LayerHealth {
            layer: asked.name,
            are_lost: false,
            are_held: false,
            panics: asked.panics.load(Ordering::Relaxed),
            defers: false,
        });
        server.chain(account.map(health_of)).chain(protection)
    }

    fn means<'a>(&'a self, pool: &'a Blocking, mail: &Mail) -> Means<'a> {
        Means {
            pool,
            client: Client::at(mail.envelope().client.address),
            lender: &self.lender,
        }
    }

    /// What the server layers say of `mail`, which leads to `accounts`.
    ///
    /// Before the score alone refuses it, or a layer [defers](crate::ServerReport::defer)
    /// it, the protection is asked for each account, whether `refusals` are made or not: one that
    /// knows the author, or an answer that does not come, has the message
    /// accepted. That is so for an author who is proved, and against the score
    /// for one nobody could judge too: to come again later costs a friend
    /// little, and a forger the most. Nobody is asked when authentication says
    /// that the author is forged: a flood of such mail opens no account. A hard
    /// signal needs no question either. Nor does a message that a layer which
    /// [must judge it](crate::ServerLayer::MUST_JUDGE) did not, for want
    /// of time or of a thread, or since its code failed: that one might have refused it
    /// whoever the author is, and it is deferred.
    ///
    /// It takes [`SPAM_EVALUATION_TIME_MAX`] at most. Dropped, it leaves
    /// nothing behind but work that does not stop when it is told.
    pub async fn judge_message(
        &self,
        pool: &Blocking,
        mail: &Arc<Mail>,
        accounts: &[AccountId],
        refusals: Refusals,
    ) -> MessageVerdict {
        let end = sleep(SPAM_EVALUATION_TIME_MAX).deadline();
        let means = self.means(pool, mail);
        let mut findings = Arc::new(ServerFindings::default());
        let mut failed = Vec::new();
        let mut unjudged_by = Vec::new();
        for layers in &self.rounds.server {
            let answers = ask(layers, &means, end, |layer, compute| {
                let (mail, earlier) = (Arc::clone(mail), Arc::clone(&findings));
                Box::pin(async move { layer.judge(&mail, &earlier, &compute).await })
            });
            let answers = answers.await;
            failed.extend(failures(layers, &answers));
            let together = Arc::make_mut(&mut findings);
            for (layer, answer) in layers.iter().zip(answers) {
                if let (true, Err(cause)) = (layer.must_judge, &answer) {
                    unjudged_by.push(LayerFailure {
                        layer: layer.name,
                        cause: *cause,
                    });
                }
                together.add(layer.name, answer);
            }
        }
        // It is made even when the layer that authenticates failed: the
        // forged ones go all the same, and how the message came is known.
        if let Some(session) = &mail.envelope().session {
            Arc::make_mut(&mut findings).authenticate(session);
        }
        let found = refusal(&findings, (self.thresholds)().refusal);
        let is_for_the_score = found == Some(RefusalReason::ScoreTooHigh);
        let is_deferred = found.is_none() && findings.defers;
        let is_asked = match findings.author_proof() {
            AuthorProof::NotAligned => false,
            AuthorProof::Undetermined => is_for_the_score,
            AuthorProof::Aligned(_) => is_for_the_score || is_deferred,
        };
        let is_protected = if is_asked {
            let known = self.is_perhaps_known(mail, accounts, &findings, end).await;
            failed.extend(known.err());
            known.unwrap_or(true)
        } else {
            false
        };
        let comes_again = !unjudged_by.is_empty() || is_deferred && !is_protected;
        let is_withheld = is_protected || refusals == Refusals::Withheld;
        if is_withheld {
            let together = Arc::make_mut(&mut findings);
            together.withheld = found.map(|reason| Withheld {
                reason: reason.code().to_owned(),
                is_for_the_score,
                is_protected,
            });
            together.withheld_deferral = found.is_none() && comes_again;
        }
        let refusal = found.filter(|_| !is_withheld);
        MessageVerdict {
            is_deferred: refusal.is_none() && refusals == Refusals::Made && comes_again,
            findings,
            refusal,
            failures: failed,
            unjudged_by,
        }
    }

    /// What stands for the findings of a message that are lost once it was
    /// accepted: each server layer counts as not evaluated, so that the others
    /// decide and the copy says why. The failures are for the metrics.
    pub fn lost_findings(&self) -> (ServerFindings, Vec<LayerFailure>) {
        let mut findings = ServerFindings::default();
        let layers = self.rounds.server.iter().flatten();
        let failures = layers.map(|layer| {
            let cause = Cause::Lost;
            findings.add(layer.name, Err(cause));
            LayerFailure {
                layer: layer.name,
                cause,
            }
        });
        let failures = failures.collect();
        (findings, failures)
    }

    /// Where the copy of `account` goes, once the server layers found
    /// `of_the_server` in `mail`: then or in an earlier run of the server.
    ///
    /// The account is asked what the author is to it, for a short time, and
    /// its layers are told, or that nobody could tell. It is asked again, for as
    /// long as a layer, when only the answer can keep the copy out of Junk.
    ///
    /// It takes [`SPAM_EVALUATION_TIME_MAX`] at most, and leaves what
    /// [`Filter::judge_message`] leaves when it is dropped.
    pub async fn judge_account(
        &self,
        pool: &Blocking,
        mail: &Arc<Mail>,
        of_the_server: &Arc<ServerFindings>,
        account: &Account,
    ) -> AccountVerdict {
        let end = sleep(SPAM_EVALUATION_TIME_MAX).deadline();
        let means = self.means(pool, mail);
        let mut failed = Vec::new();
        let asked = |time| self.standing(mail, account.id, of_the_server, time, end);
        let mut standing = asked(SPAM_STANDING_TIME).await;
        let mut findings = Arc::new(AccountFindings {
            standing: standing.as_ref().ok().copied(),
            ..AccountFindings::default()
        });
        for layers in &self.rounds.account {
            let answers = ask(layers, &means, end, |layer, compute| {
                let (mail, account) = (Arc::clone(mail), account.clone());
                let (server, earlier) = (Arc::clone(of_the_server), Arc::clone(&findings));
                Box::pin(async move {
                    let judged = layer.judge(&mail, &account, &server, &earlier, &compute);
                    judged.await
                })
            });
            let answers = answers.await;
            failed.extend(failures(layers, &answers));
            let together = Arc::make_mut(&mut findings);
            for (layer, answer) in layers.iter().zip(answers) {
                together.add(layer.name, answer);
            }
        }
        let thresholds = (self.thresholds)();
        let filed = filing(
            of_the_server.withheld(),
            of_the_server.found.files_to_junk || findings.found.files_to_junk,
            of_the_server.score() + findings.score(),
            thresholds.junk,
        );
        let is_for_the_account = filed == Filing::JunkUnlessProtected;
        let is_worth_a_wait = is_for_the_account && of_the_server.author_proof().is_aligned();
        if is_worth_a_wait && standing.is_err() {
            standing = asked(SPAM_LAYER_TIME_MAX).await;
        }
        let told = Arc::make_mut(&mut findings);
        told.standing = standing.as_ref().ok().copied();
        if let Err(failure) = standing {
            told.untold(failure.layer, failure.cause);
            failed.push(failure);
        }
        let is_protected =
            is_for_the_account && findings.standing().is_some_and(Standing::protects);
        let decision = if filed == Filing::Inbox || is_protected {
            Decision::Inbox
        } else {
            Decision::Junk
        };
        AccountVerdict {
            decision,
            record: VerdictRecord::of(of_the_server, &findings, thresholds, decision, is_protected),
            is_unsure: is_worth_a_wait && findings.standing().is_none(),
            failures: failed,
        }
    }

    /// Where a copy for recipients that lead to no account would go, by what the
    /// server layers found: those of the accounts, and what protects the mail of
    /// one, count as not evaluated ([`Cause::NoAccount`]).
    pub fn judge_without_account(&self, of_the_server: &ServerFindings) -> AccountVerdict {
        let mut findings = AccountFindings::default();
        let of_the_accounts = self.rounds.account.iter().flatten();
        let protection = self.rounds.protection.iter();
        let names = of_the_accounts
            .map(|layer| layer.name)
            .chain(protection.map(|protection| protection.name));
        let failures = names.map(|layer| {
            let cause = Cause::NoAccount;
            findings.untold(layer, cause);
            LayerFailure { layer, cause }
        });
        let failures = failures.collect();
        let thresholds = (self.thresholds)();
        let filed = filing(
            of_the_server.withheld(),
            of_the_server.found.files_to_junk,
            of_the_server.score(),
            thresholds.junk,
        );
        let decision = match filed {
            Filing::Inbox => Decision::Inbox,
            Filing::Junk | Filing::JunkUnlessProtected => Decision::Junk,
        };
        AccountVerdict {
            decision,
            record: VerdictRecord::of(of_the_server, &findings, thresholds, decision, false),
            is_unsure: false,
            failures,
        }
    }

    /// Whether the author of `mail` may be somebody one of `accounts` knows.
    async fn is_perhaps_known(
        &self,
        mail: &Arc<Mail>,
        accounts: &[AccountId],
        findings: &ServerFindings,
        end: Instant,
    ) -> Result<bool, LayerFailure> {
        for account in accounts {
            let asked = self.standing(mail, *account, findings, SPAM_LAYER_TIME_MAX, end);
            if asked.await?.may_protect() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What the author of `mail` is to `account`, asked for as long as `time`:
    /// nobody it knows without a protection to say otherwise.
    async fn standing(
        &self,
        mail: &Arc<Mail>,
        account: AccountId,
        findings: &ServerFindings,
        time: Duration,
        end: Instant,
    ) -> Result<Standing, LayerFailure> {
        let Some(asked) = &self.rounds.protection else {
            return Ok(Standing::NotKnown);
        };
        let answer = asked.protection.standing(mail, account, findings);
        let answer = answer_in_time(answer, time, end).await;
        if answer == Err(Cause::Panicked) {
            asked.panics.fetch_add(1, Ordering::Relaxed);
        }
        answer.map_err(|cause| LayerFailure {
            layer: asked.name,
            cause,
        })
    }
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;
