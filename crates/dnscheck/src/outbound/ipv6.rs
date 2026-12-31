//! Whether mail may leave over IPv6, and from which address. Large receivers
//! refuse what comes from an IPv6 address without a reverse DNS that leads
//! back, and the hosting provider can take it away at any time.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{OUTBOUND_IPV6_CHECK_INTERVAL, OUTBOUND_IPV6_CHECK_RETRY_INTERVAL};
use tabellarius_types::reach::unreachable;
use tokio::sync::{Notify, watch};
use tokio::time::sleep;

use crate::Lookup;
use crate::preflight::{Family, Network, Verdict, reverse_dns};

/// What an [`Ipv6Watch`] stands on.
pub struct Ipv6Site {
    /// The name the server greets other mail servers with.
    pub mail_host: DomainName,
    /// Reads the address that is set for mail to leave from. Without one, the
    /// route gives it.
    pub set: Box<dyn Fn() -> Option<Ipv6Addr> + Send + Sync>,
    /// Gives the address the host would send from over IPv6, when it has a
    /// route: [`Ipv6Site::route_of_the_host`], but for a test.
    pub route: Box<dyn Fn() -> Option<Ipv6Addr> + Send + Sync>,
    /// Gives what answers the questions of one look, with nothing remembered
    /// from the look before.
    pub begin: Box<dyn Fn() -> Arc<dyn Lookup> + Send + Sync>,
    /// Dates each look.
    pub clock: Arc<dyn Clock>,
    /// Told when IPv6 comes in use, goes out of it or changes its address, and
    /// of the first look that tells whether it may be used.
    pub changed: Box<dyn Fn(&Ipv6Use) + Send + Sync>,
}

impl Ipv6Site {
    /// The address the route of this host gives. Nothing is sent.
    pub fn route_of_the_host() -> Option<Ipv6Addr> {
        match (Network::REAL.source_towards)(Family::Ipv6.anywhere())? {
            IpAddr::V6(address) => Some(address),
            IpAddr::V4(_) => None,
        }
    }
}

/// How IPv6 stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6Use {
    /// The one address mail may leave from, or why there is none.
    pub allowed: Result<Ipv6Addr, String>,
    /// Why the last look told nothing, when it did not.
    pub unanswered: Option<String>,
    /// When the last look ended, UTC Unix milliseconds.
    pub looked_at_unix_ms: Option<i64>,
}

/// What is known, and of what.
struct State {
    /// The address that was set.
    set: Option<Ipv6Addr>,
    /// The address the last answer was about, or none without an answer.
    judged: Option<Ipv6Addr>,
    /// Whether somebody was told of it.
    is_told: bool,
    /// How often the address was withdrawn: a look that began before the last
    /// time does not count.
    withdrawals: u64,
    ipv6: Ipv6Use,
}

/// Looks up the reverse DNS of the address mail leaves from over IPv6 again and
/// again, and keeps what follows.
pub struct Ipv6Watch {
    site: Ipv6Site,
    state: Mutex<State>,
    /// Told when a look is due before its time.
    due: Notify,
}

/// What one look told.
enum Seen {
    /// Whether mail may leave from the address, and why not.
    Answer(Ipv6Addr, Result<(), String>),
    /// There is no address that mail could leave from.
    NoAddress(String),
    /// Nobody answered about the address.
    Nothing(Ipv6Addr, String),
}

impl Ipv6Watch {
    /// One that did not look yet: IPv6 is not used.
    pub fn new(site: Ipv6Site) -> Self {
        let state = State {
            set: (site.set)(),
            judged: None,
            is_told: false,
            withdrawals: 0,
            ipv6: not_looked_up(),
        };
        Self {
            site,
            state: Mutex::new(state),
            due: Notify::new(),
        }
    }

    /// The address mail may leave from now, if it may leave over IPv6.
    pub fn allowed(&self) -> Option<Ipv6Addr> {
        self.current().allowed.ok()
    }

    /// How IPv6 stands now. What was found of an address is not taken for
    /// another one that was set since.
    pub fn current(&self) -> Ipv6Use {
        let set = (self.site.set)();
        let state = self.state();
        if state.set == set {
            state.ipv6.clone()
        } else {
            not_looked_up()
        }
    }

    /// Has the next look made at once.
    pub fn look_again(&self) {
        self.due.notify_one();
    }

    /// Takes the address back at once, since somebody else found its reverse
    /// DNS wrong, and has it looked up again. No look under way gives it back.
    pub fn withdraw(&self) {
        let mut state = self.state();
        state.withdrawals += 1;
        let was_allowed = state.ipv6.allowed.is_ok();
        if was_allowed {
            state.ipv6.allowed =
                Err("a Preflight found the reverse DNS of its address wrong".to_owned());
        }
        let ipv6 = state.ipv6.clone();
        drop(state);
        if was_allowed {
            (self.site.changed)(&ipv6);
        }
        self.look_again();
    }

    /// Looks at once, then at intervals, when it is told to and when another address is set, for as
    /// long as it is polled. `settings` tells of each change of a setting.
    pub async fn run(&self, mut settings: watch::Receiver<u64>) {
        loop {
            let set = (self.site.set)();
            let pause = self.look(set).await;
            let another_is_set = async {
                while (self.site.set)() == set {
                    if settings.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            };
            tokio::select! {
                () = sleep(pause) => {}
                () = another_is_set => {}
                () = self.due.notified() => {}
            }
        }
    }

    /// Looks once, while `set` is the address that is set, and returns the
    /// pause until the next look.
    async fn look(&self, set: Option<Ipv6Addr>) -> Duration {
        let withdrawals = self.state().withdrawals;
        let seen = self.see(set).await;
        let pause = match &seen {
            Seen::Answer(..) => OUTBOUND_IPV6_CHECK_INTERVAL,
            Seen::NoAddress(_) | Seen::Nothing(..) => OUTBOUND_IPV6_CHECK_RETRY_INTERVAL,
        };
        self.record(set, withdrawals, seen);
        pause
    }

    async fn see(&self, set: Option<Ipv6Addr>) -> Seen {
        let Some(of_the_route) = (self.site.route)() else {
            return Seen::NoAddress("the host has no route over IPv6".to_owned());
        };
        let address = set.unwrap_or(of_the_route);
        if let Some(kind) = unreachable(address.into()) {
            return Seen::NoAddress(format!("the host sends from {address}, which is {kind}"));
        }
        let dns = (self.site.begin)();
        match reverse_dns(&dns, address.into(), &self.site.mail_host).await {
            Verdict::Passed { .. } | Verdict::Warning { .. } => Seen::Answer(address, Ok(())),
            Verdict::Failed { found, .. } => Seen::Answer(
                address,
                Err(format!("the reverse DNS of {address} is wrong: {found}")),
            ),
            Verdict::NotRun { reason, .. } => Seen::Nothing(address, reason),
        }
    }

    fn record(&self, set: Option<Ipv6Addr>, withdrawals: u64, seen: Seen) {
        let mut state = self.state();
        if state.withdrawals != withdrawals {
            return;
        }
        let before = state.ipv6.allowed.clone();
        let (judged, allowed, unanswered) = match seen {
            Seen::Answer(address, answer) => (Some(address), answer.map(|()| address), None),
            Seen::NoAddress(why) => (None, Err(why), None),
            Seen::Nothing(address, reason) if state.judged == Some(address) => {
                (state.judged, before.clone(), Some(reason))
            }
            Seen::Nothing(address, reason) => {
                let why = format!("nothing is known of the reverse DNS of {address}");
                (None, Err(why), Some(reason))
            }
        };
        let is_first_answer = !state.is_told && unanswered.is_none();
        let has_changed = is_first_answer || allowed.as_ref().ok() != before.as_ref().ok();
        let ipv6 = Ipv6Use {
            allowed,
            unanswered,
            looked_at_unix_ms: Some(self.site.clock.now_unix_ms()),
        };
        *state = State {
            set,
            judged,
            is_told: state.is_told || has_changed,
            withdrawals,
            ipv6: ipv6.clone(),
        };
        drop(state);
        if has_changed {
            (self.site.changed)(&ipv6);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn not_looked_up() -> Ipv6Use {
    Ipv6Use {
        allowed: Err("the reverse DNS of its address was not looked up yet".to_owned()),
        unanswered: None,
        looked_at_unix_ms: None,
    }
}
