//! SPF: whether the client may send for the domain of the sender. It needs
//! nothing of the message, so it starts before the message is there.

use std::sync::Arc;

use mail_auth_tab::dns::Resolver;
use mail_auth_tab::spf::verify::SpfParameters;
use mail_auth_tab::{MessageAuthenticator, SpfOutput, SpfResult};
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{SENDER_CHECK_TURN_TIME, SENDER_CHECKS_AT_ONCE, SPF_TIME_MAX};
use tabellarius_types::peer::OriginalClient;
use tokio::sync::{Mutex, MutexGuard, Semaphore, SemaphorePermit, watch};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::lookups::SpfLookups;
use super::{Outcome, limits};
use crate::findings::Cause;

/// Starts the checks of senders.
#[derive(Clone)]
pub struct SenderChecks {
    resolver: Arc<dyn Resolver>,
    clock: Arc<dyn Clock>,
    turns: Arc<Turns>,
}

/// The checks that are made at once: whoever sends chooses what the DNS answers
/// one, and what it holds of that times all the sessions is too much.
///
/// One whose nameservers do not answer keeps its turn for
/// [`SENDER_CHECK_TURN_TIME`] when others wait for one: a stranger may have as
/// many such domains as there are turns.
struct Turns {
    turns: Semaphore,
    queue: watch::Sender<Queue>,
    /// Held by the one that is next to give up its turn, the first that had it for
    /// that long.
    is_next: Mutex<()>,
}

/// Those that wait for a turn.
#[derive(Clone, Copy, Default)]
struct Queue {
    waiting: usize,
    /// Those that waited and do no more.
    gone: u64,
}

/// Counted among those that wait, until this is dropped.
struct Waiting<'a>(&'a watch::Sender<Queue>);

impl<'a> Waiting<'a> {
    fn begin(queue: &'a watch::Sender<Queue>) -> Self {
        queue.send_modify(|queue| queue.waiting += 1);
        Self(queue)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|queue| {
            queue.waiting -= 1;
            queue.gone += 1;
        });
    }
}

/// A turn that is over.
struct Over<'a> {
    _next: MutexGuard<'a, ()>,
    queue: watch::Receiver<Queue>,
    gone: u64,
}

impl Turns {
    fn new() -> Self {
        Self {
            turns: Semaphore::new(SENDER_CHECKS_AT_ONCE),
            queue: watch::Sender::new(Queue::default()),
            is_next: Mutex::new(()),
        }
    }

    async fn turn(&self) -> Option<SemaphorePermit<'_>> {
        let _waiting = Waiting::begin(&self.queue);
        // It fails when they are closed, which nobody does.
        self.turns.acquire().await.ok()
    }

    /// Ends once who has a turn now has to leave it to another.
    async fn is_over(&self) -> Over<'_> {
        sleep(SENDER_CHECK_TURN_TIME).await;
        let next = self.is_next.lock().await;
        let mut queue = self.queue.subscribe();
        // The sender lives as long as `self`.
        let found = queue.wait_for(|queue| queue.waiting > 0).await;
        let gone = found.map_or(0, |queue| queue.gone);
        Over {
            _next: next,
            queue,
            gone,
        }
    }
}

impl Over<'_> {
    /// Leaves `turn` to the first that waits, and has it taken before another turn
    /// is over: one that waits ends one check.
    async fn leave(mut self, turn: Option<SemaphorePermit<'_>>) {
        drop(turn);
        let gone = self.gone;
        let _ = self.queue.wait_for(|queue| queue.gone != gone).await;
    }
}

/// What SPF says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SenderResult {
    pub(super) outcome: Outcome,
    /// Whether the name of `HELO` was checked, for there is no sender.
    pub(super) is_helo: bool,
    /// The domain checked, when it is one.
    pub(super) domain: Option<DomainName>,
}

impl SenderResult {
    pub(super) fn none() -> Self {
        Self {
            outcome: Outcome::None,
            is_helo: false,
            domain: None,
        }
    }
}

/// The check of one sender, under way or done. It stops when nobody has it any
/// more.
#[derive(Clone)]
pub struct SenderCheck(Arc<UnderWay>);

struct UnderWay {
    result: watch::Receiver<Option<SenderResult>>,
    /// What it is until there is a result.
    late: SenderResult,
    task: Option<AbortHandle>,
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// It is equal to itself alone.
impl PartialEq for SenderCheck {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SenderCheck {}

impl SenderChecks {
    /// Those that ask `resolver`, `clock` saying when.
    pub fn new(resolver: Arc<dyn Resolver>, clock: Arc<dyn Clock>) -> Self {
        Self {
            resolver,
            clock,
            turns: Arc::new(Turns::new()),
        }
    }

    pub(super) fn authenticator(&self, resolver: Arc<dyn Resolver>) -> MessageAuthenticator {
        let now = u64::try_from(self.clock.now_unix_ms() / 1_000).unwrap_or_default();
        MessageAuthenticator::new(resolver, now, limits())
    }

    pub(super) fn resolver(&self) -> Arc<dyn Resolver> {
        Arc::clone(&self.resolver)
    }

    /// Checks `sender`, or the name of `HELO` when there is none, for
    /// `client`, on `mail_host`. It goes on in a task of its own, for
    /// [`SPF_TIME_MAX`] at most once it has its turn, and a client nobody knows
    /// needs no lookup.
    pub fn begin(
        &self,
        client: &OriginalClient,
        sender: Option<&str>,
        mail_host: &DomainName,
    ) -> SenderCheck {
        let helo = client.helo.clone().unwrap_or_default();
        let (local, domain) = match sender {
            None => (None, DomainName::parse_envelope(&helo).ok()),
            Some(sender) => match sender.rsplit_once('@') {
                Some((local, domain)) => (Some(local), DomainName::parse_envelope(domain).ok()),
                None => (Some(sender), None),
            },
        };
        let of = |outcome| SenderResult {
            outcome,
            is_helo: sender.is_none(),
            domain: domain.clone(),
        };
        let late = of(Outcome::TempError);
        let (tell, result) = watch::channel(None);
        let (Some(address), Some(domain)) = (client.address, domain.clone()) else {
            let result_now = match client.address {
                Some(_) => of(Outcome::None),
                None => SenderResult::none(),
            };
            tell.send_replace(Some(result_now));
            return SenderCheck(Arc::new(UnderWay {
                result,
                late,
                task: None,
            }));
        };
        let sender = local.map(|local| format!("{local}@{domain}"));
        let checks = self.clone();
        let mail_host = mail_host.clone();
        let mut found = late.clone();
        let task = tokio::spawn(async move {
            let turn = checks.turns.turn().await;
            let resolver = SpfLookups::new(checks.resolver());
            let authenticator = checks.authenticator(Arc::clone(&resolver) as _);
            let host = mail_host.as_str();
            let parameters = match &sender {
                Some(sender) => SpfParameters::mail_from(address, &helo, host, sender),
                None => SpfParameters::helo(address, domain.as_str(), host),
            };
            // Those that wait for their turn do not hold what it takes.
            let checked = Box::pin(authenticator.verify_spf(parameters));
            let (checked, over) = tokio::select! {
                biased;
                checked = timeout(SPF_TIME_MAX, checked) => {
                    (checked.ok(), None)
                }
                over = checks.turns.is_over() => (None, Some(over)),
            };
            if let Some(output) = checked {
                found.outcome = match Outcome::from(output.result()) {
                    // The names of the client may have been a match.
                    outcome if outcome != Outcome::Pass && resolver.has_run_out() => {
                        Outcome::TempError
                    }
                    outcome => outcome,
                };
            }
            tell.send_replace(Some(found));
            if let Some(over) = over {
                over.leave(turn).await;
            }
        });
        SenderCheck(Arc::new(UnderWay {
            result,
            late,
            task: Some(task.abort_handle()),
        }))
    }
}

impl SenderCheck {
    #[cfg(test)]
    pub(super) fn is_under_way(&self) -> bool {
        self.0.result.borrow().is_none()
    }

    /// Its result, or a temporary error when there is none at `until`. It fails when its
    /// code did.
    pub(super) async fn result(&self, until: Instant) -> Result<SenderResult, Cause> {
        let mut result = self.0.result.clone();
        let found = timeout_at(until, result.wait_for(Option::is_some)).await;
        match found {
            Ok(Ok(found)) => Ok(found.clone().unwrap_or_else(|| self.0.late.clone())),
            // Whoever tells it left without a word.
            Ok(Err(_)) => Err(Cause::Panicked),
            Err(_) => Ok(self.0.late.clone()),
        }
    }
}

impl SenderResult {
    /// The same, as the DMARC of `mail-auth` takes it.
    pub(super) fn output(&self) -> SpfOutput {
        let result = match self.outcome {
            Outcome::Pass => SpfResult::Pass,
            Outcome::Fail => SpfResult::Fail,
            Outcome::SoftFail => SpfResult::SoftFail,
            Outcome::Neutral => SpfResult::Neutral,
            Outcome::TempError => SpfResult::TempError,
            Outcome::PermError => SpfResult::PermError,
            Outcome::None => SpfResult::None,
        };
        SpfOutput::new(self.domain_text().to_owned()).with_result(result)
    }

    pub(super) fn domain_text(&self) -> &str {
        self.domain.as_ref().map_or("", DomainName::as_str)
    }
}

impl From<SpfResult> for Outcome {
    fn from(result: SpfResult) -> Self {
        match result {
            SpfResult::Pass => Self::Pass,
            SpfResult::Fail => Self::Fail,
            SpfResult::SoftFail => Self::SoftFail,
            SpfResult::Neutral => Self::Neutral,
            SpfResult::TempError => Self::TempError,
            SpfResult::PermError => Self::PermError,
            SpfResult::None => Self::None,
        }
    }
}
