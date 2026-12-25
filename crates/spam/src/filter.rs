//! Runs the layers on a message, then on the copy of each account.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use tabellarius_store::Blocking;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::SPAM_EVALUATION_TIME_MAX;
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until};

use crate::compute::{Compute, Lender, NoMemory, now};
use crate::decision::{Decision, Filing, Thresholds, filing, refusal};
use crate::findings::{AccountFindings, Cause, ServerFindings, Withheld};
use crate::layer::{Account, InvalidLayers, Layers, Placed, Rounds};
use crate::mail::Mail;
use crate::record::VerdictRecord;
use crate::refusal::RefusalReason;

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
}

/// What becomes of the copy of one account.
#[derive(Clone, Debug)]
pub struct AccountVerdict {
    /// Where it goes.
    pub decision: Decision,
    /// What explains it.
    pub record: VerdictRecord,
    /// The account layers that were not evaluated.
    pub failures: Vec<LayerFailure>,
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

impl Asked {
    /// Until when its answer is waited for, and not after `end`.
    fn until(&self, end: Instant) -> Instant {
        self.compute.until().min(end)
    }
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
    let changed = Arc::new(Notify::new());
    // The rest is for the rounds that follow.
    let began = now();
    let may_wait_until = began + end.saturating_duration_since(began) / 2;
    for (place, layer) in layers.iter().enumerate() {
        if layer.jobs.is_held() {
            answers[place] = Err(Cause::Held);
            continue;
        }
        let compute = Compute::new(
            means.pool.clone(),
            Arc::clone(means.lender),
            layer.jobs.clone(),
            layer.time,
            may_wait_until,
            Arc::clone(&changed),
        );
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
    while let Some(next) = asked.values().map(|layer| layer.until(end)).min() {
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
                asked.retain(|_, layer| layer.until(end) > now);
            }
        }
    }
    answers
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
        Ok(Self {
            rounds: layers.rounds()?,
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

    fn means<'a>(&'a self, pool: &'a Blocking) -> Means<'a> {
        Means {
            pool,
            lender: &self.lender,
        }
    }

    /// What the server layers say of `mail`, which leads to `accounts`.
    ///
    /// Before the score alone refuses it, or a layer [defers](crate::ServerReport::defer)
    /// it or is [late](crate::ServerLayer::DEFERS_WHEN_LATE) for it, the protection
    /// is asked for each account, whether `refusals` are made or not: one that
    /// protects the sender, or an answer that does not come, has the message
    /// accepted. A hard signal needs no question.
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
        let means = self.means(pool);
        let mut findings = Arc::new(ServerFindings::default());
        let mut failed = Vec::new();
        for layers in &self.rounds.server {
            let answers = ask(layers, &means, end, |layer, compute| {
                let (mail, earlier) = (Arc::clone(mail), Arc::clone(&findings));
                Box::pin(async move { layer.judge(&mail, &earlier, &compute).await })
            });
            let answers = answers.await;
            failed.extend(failures(layers, &answers));
            let together = Arc::make_mut(&mut findings);
            for (layer, answer) in layers.iter().zip(answers) {
                let is_late = matches!(answer, Err(Cause::Late));
                together.defers |= is_late && layer.defers_when_late;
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
        let is_protected = if is_for_the_score || is_deferred {
            let protects = self.protects(pool, mail, accounts, &findings, end).await;
            failed.extend(protects.err());
            protects.unwrap_or(true)
        } else {
            false
        };
        let is_withheld = is_protected || refusals == Refusals::Withheld;
        if is_withheld {
            let together = Arc::make_mut(&mut findings);
            together.withheld = found.map(|reason| Withheld {
                reason: reason.code().to_owned(),
                is_for_the_score,
                is_protected,
            });
            together.withheld_deferral = is_deferred && !is_protected;
        }
        MessageVerdict {
            findings,
            refusal: found.filter(|_| !is_withheld),
            is_deferred: is_deferred && !is_withheld,
            failures: failed,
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
        let means = self.means(pool);
        let mut findings = Arc::new(AccountFindings::default());
        let mut failed = Vec::new();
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
        let is_protected = if filed == Filing::JunkUnlessProtected {
            let of = [account.id];
            let protects = self.protects(pool, mail, &of, of_the_server, end).await;
            failed.extend(protects.err());
            protects.unwrap_or(false)
        } else {
            false
        };
        let decision = if filed == Filing::Inbox || is_protected {
            Decision::Inbox
        } else {
            Decision::Junk
        };
        AccountVerdict {
            decision,
            record: VerdictRecord::of(of_the_server, &findings, thresholds, decision, is_protected),
            failures: failed,
        }
    }

    /// Whether one of `accounts` protects `mail` from its score. No account
    /// does without a protection.
    async fn protects(
        &self,
        pool: &Blocking,
        mail: &Arc<Mail>,
        accounts: &[AccountId],
        findings: &Arc<ServerFindings>,
        end: Instant,
    ) -> Result<bool, LayerFailure> {
        let Some(protection) = &self.rounds.protection else {
            return Ok(false);
        };
        let (protections, means) = (std::slice::from_ref(protection), self.means(pool));
        let asked = ask(protections, &means, end, |layer, _| {
            let (mail, findings) = (Arc::clone(mail), Arc::clone(findings));
            let accounts = accounts.to_vec();
            Box::pin(async move {
                for account in accounts {
                    if layer.protects(&mail, account, &findings).await? {
                        return Ok(true);
                    }
                }
                Ok(false)
            })
        });
        let answer = asked.await.pop().unwrap_or(Err(Cause::Unavailable));
        answer.map_err(|cause| LayerFailure {
            layer: protection.name,
            cause,
        })
    }
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;
