//! SPF: whether the client may send for the domain of the sender. It needs
//! nothing of the message, so it starts before the message is there.

use std::sync::Arc;

use mail_auth_tab::dns::Resolver;
use mail_auth_tab::spf::verify::SpfParameters;
use mail_auth_tab::{MessageAuthenticator, SpfOutput, SpfResult};
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::SPF_TIME_MAX;
use tabellarius_types::peer::OriginalClient;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, timeout, timeout_at};

use super::lookups::ReverseInShort;
use super::{Outcome, limits};

/// Starts the checks of senders.
#[derive(Clone)]
pub struct SenderChecks {
    resolver: Arc<dyn Resolver>,
    clock: Arc<dyn Clock>,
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
        Self { resolver, clock }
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
    /// [`SPF_TIME_MAX`] at most, and a client nobody knows needs no lookup.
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
        let resolver = ReverseInShort::new(self.resolver());
        let authenticator = self.authenticator(Arc::clone(&resolver) as _);
        let mail_host = mail_host.clone();
        let mut found = late.clone();
        let task = tokio::spawn(async move {
            let host = mail_host.as_str();
            let parameters = match &sender {
                Some(sender) => SpfParameters::mail_from(address, &helo, host, sender),
                None => SpfParameters::helo(address, domain.as_str(), host),
            };
            let checked = timeout(SPF_TIME_MAX, authenticator.verify_spf(parameters)).await;
            if let Ok(output) = checked {
                found.outcome = match Outcome::from(output.result()) {
                    // The names of the client may have been a match.
                    outcome if outcome != Outcome::Pass && resolver.has_run_out() => {
                        Outcome::TempError
                    }
                    outcome => outcome,
                };
            }
            tell.send_replace(Some(found));
        });
        SenderCheck(Arc::new(UnderWay {
            result,
            late,
            task: Some(task.abort_handle()),
        }))
    }
}

impl SenderCheck {
    /// Its result, or a temporary error when there is none at `until`.
    pub(super) async fn result(&self, until: Instant) -> SenderResult {
        let mut result = self.0.result.clone();
        let found = timeout_at(until, result.wait_for(Option::is_some)).await;
        match found {
            Ok(Ok(found)) => found.clone().unwrap_or_else(|| self.0.late.clone()),
            // It took too long, or its code failed.
            _ => self.0.late.clone(),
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
