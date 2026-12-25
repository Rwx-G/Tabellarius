//! What is asked about a client before its message is there: the lists about its
//! address, and its reverse names.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use mail_auth_tab::dns::{Answer as Found, Record, RecordType, Resolver};
use tabellarius_dns::reversed;
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    CLIENT_CHECKS_AT_ONCE, CLIENT_NAMES_BEFORE_WAIT, CLIENT_NAMES_MAX, CLIENT_NAMES_TIME_MAX,
};
use tabellarius_types::peer::{Peer, SendingClient};
use tokio::sync::{Semaphore, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, timeout_at};

use super::dynamic::is_dynamic;
use crate::compute::now;
use crate::greylist::Client;
use crate::reputation::{Answer, Confidence, Reputation};

/// Starts the checks of clients.
#[derive(Clone)]
pub struct ClientChecks {
    reputation: Arc<Reputation>,
    resolver: Arc<dyn Resolver>,
    /// The clients whose names are looked at, at once.
    turns: Arc<Semaphore>,
}

/// What the reverse zone of a client says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReverseName {
    /// This name leads back to its address.
    Confirmed {
        name: DomainName,
        /// Whether it is that of a line, as far as a name tells.
        is_dynamic: bool,
    },
    /// It has names, and none of those looked at leads back.
    Unconfirmed { is_dynamic: bool },
    /// It has none.
    Absent,
    /// Nobody could say, or not in time.
    Unavailable,
}

/// What the lists said so far.
#[derive(Default)]
struct Heard {
    /// Those that refuse clients and are worth a wait, until they answered.
    awaited: Vec<&'static Service>,
    /// The first that refuses this one.
    refuses: Option<&'static Service>,
    answers: Vec<Answer>,
}

/// The check of one client, under way or done. It stops when nobody has it any
/// more.
#[derive(Clone)]
pub struct ClientCheck(Arc<UnderWay>);

struct UnderWay {
    address: IpAddr,
    is_relayed: bool,
    heard: watch::Receiver<Heard>,
    name: watch::Receiver<Option<ReverseName>>,
    tasks: [AbortHandle; 2],
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// It is equal to itself alone.
impl PartialEq for ClientCheck {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ClientCheck {}

/// Shows no address.
impl fmt::Debug for ClientCheck {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientCheck")
            .finish_non_exhaustive()
    }
}

impl ClientChecks {
    /// Those that ask `reputation` about addresses, and `resolver` for names.
    pub fn new(reputation: Arc<Reputation>, resolver: Arc<dyn Resolver>) -> Self {
        Self {
            reputation,
            resolver,
            turns: Arc::new(Semaphore::new(CLIENT_CHECKS_AT_ONCE)),
        }
    }

    /// The address to judge `peer` by, and whether a Trusted relay told it. None
    /// when nobody knows it, or when it is that of no host of the Internet.
    fn judged(&self, peer: &Peer) -> Option<(IpAddr, bool)> {
        let (address, is_relayed) = match peer.sending_client() {
            SendingClient::Direct(address) => (address, false),
            SendingClient::Relayed { address, .. } => (address, true),
            SendingClient::Unknown { .. } => return None,
        };
        let may_ask = self.reputation.may_ask_about(address);
        may_ask.then_some((address, is_relayed))
    }

    /// Whether there is anything to ask about the client of `peer`.
    pub fn can_judge(&self, peer: &Peer) -> bool {
        self.judged(peer).is_some()
    }

    /// Asks about the client of `peer`, in tasks of its own. None when there is
    /// nothing to ask.
    pub fn begin(&self, peer: &Peer) -> Option<ClientCheck> {
        let (address, is_relayed) = self.judged(peer)?;
        let (tell, heard) = watch::channel(Heard {
            awaited: self.reputation.worth_waiting_for(address),
            ..Heard::default()
        });
        let reputation = Arc::clone(&self.reputation);
        let asked = tokio::spawn(async move {
            let told = |answer: Answer| {
                tell.send_modify(|heard| {
                    heard.awaited.retain(|service| *service != answer.service);
                    if answer.opinion.against() == Some(Confidence::High) {
                        heard.refuses.get_or_insert(answer.service);
                    }
                    heard.answers.push(answer);
                });
            };
            reputation.ask_about_client(address, told).await;
        });
        let (tell, name) = watch::channel(None);
        let resolver = Arc::clone(&self.resolver);
        let turns = Arc::clone(&self.turns);
        let named = tokio::spawn(async move {
            // It fails when they are closed, which nobody does.
            let _turn = turns.acquire().await;
            let until = now() + CLIENT_NAMES_TIME_MAX;
            tell.send_replace(Some(reverse_name(resolver, address, until).await));
        });
        Some(ClientCheck(Arc::new(UnderWay {
            address,
            is_relayed,
            heard,
            name,
            tasks: [asked.abort_handle(), named.abort_handle()],
        })))
    }
}

/// A check that asks nobody, for the tests of who waits for one.
#[cfg(any(test, feature = "test-addresses"))]
impl ClientCheck {
    /// Of a client for which `list`, which is worth a wait or not, answers after
    /// `time` whether it has it.
    pub fn scripted(
        list: &'static Service,
        is_worth_it: bool,
        time: std::time::Duration,
        has_it: bool,
    ) -> Self {
        let (tell, heard) = watch::channel(Heard {
            awaited: is_worth_it.then_some(list).into_iter().collect(),
            ..Heard::default()
        });
        let asked = tokio::spawn(async move {
            tokio::time::sleep(time).await;
            tell.send_modify(|heard| {
                heard.awaited.clear();
                heard.refuses = has_it.then_some(list);
            });
        });
        let (_, name) = watch::channel(None);
        Self(Arc::new(UnderWay {
            address: IpAddr::from([192, 0, 2, 1]),
            is_relayed: false,
            heard,
            name,
            tasks: [asked.abort_handle(), asked.abort_handle()],
        }))
    }
}

impl ClientCheck {
    /// The list for which a recipient of the client is to be refused, as far as
    /// the lists answered. None behind a Trusted relay, which would have to tell a
    /// sender that may be forged: the message is judged once it is there.
    pub fn refused_by(&self) -> Option<&'static Service> {
        match self.0.is_relayed {
            true => None,
            false => self.listed_by(),
        }
    }

    /// The list that refuses the client, behind a Trusted relay too.
    pub fn listed_by(&self) -> Option<&'static Service> {
        self.0.heard.borrow().refuses
    }

    /// Whether [`ClientCheck::refused_by`] may still change its answer for a list
    /// that is worth a wait.
    pub fn is_worth_waiting_for(&self) -> bool {
        let heard = self.0.heard.borrow();
        !self.0.is_relayed && heard.refuses.is_none() && !heard.awaited.is_empty()
    }

    /// Waits until it is not. Whoever calls it bounds the wait.
    pub async fn wait_for_lists(&self) {
        let mut heard = self.0.heard.clone();
        let is_over = |heard: &Heard| heard.refuses.is_some() || heard.awaited.is_empty();
        // It fails when all the answers are there.
        let _ = heard.wait_for(is_over).await;
    }

    /// Whether a Trusted relay told who the client is.
    pub(crate) fn is_relayed(&self) -> bool {
        self.0.is_relayed
    }

    /// The client as the greylist knows it, whose reverse zone says `name`.
    pub(crate) fn client(&self, name: &ReverseName) -> Client {
        Client::new(self.0.address, name)
    }

    /// What the lists say of it, as far as they do at the time `until`.
    pub(crate) async fn answers(&self, until: Instant) -> Vec<Answer> {
        let mut heard = self.0.heard.clone();
        // Who tells them leaves after the last one.
        let _ = timeout_at(until, heard.wait_for(|_| false)).await;
        heard.borrow().answers.clone()
    }

    /// What its reverse zone says at the time `until`.
    pub(crate) async fn name(&self, until: Instant) -> ReverseName {
        let mut name = self.0.name.clone();
        let found = timeout_at(until, name.wait_for(Option::is_some)).await;
        let found = found.ok().and_then(Result::ok);
        let found = found.and_then(|found| found.clone());
        found.unwrap_or(ReverseName::Unavailable)
    }
}

/// The name of the reverse zone for `address`.
fn reverse_zone(address: IpAddr) -> String {
    let zone = match address {
        IpAddr::V4(_) => "in-addr.arpa",
        IpAddr::V6(_) => "ip6.arpa",
    };
    format!("{}.{zone}", reversed(address))
}

/// What the DNS says of the names of `address` by the time `until`. The names of one
/// that has several come in an order that changes: which one stands for it does not,
/// unless those before it are slow. One that leads back is not lost for them.
pub(super) async fn reverse_name(
    resolver: Arc<dyn Resolver>,
    address: IpAddr,
    mut until: Instant,
) -> ReverseName {
    let address = address.to_canonical();
    let zone = reverse_zone(address);
    let found = timeout_at(until, resolver.resolve(&zone, RecordType::Ptr)).await;
    let records = match found {
        Ok(Found::Records { records, .. }) => records,
        Ok(Found::Absent { .. }) => return ReverseName::Absent,
        Ok(Found::InvalidName | Found::Unavailable(_)) | Err(_) => {
            return ReverseName::Unavailable;
        }
    };
    let names = records.into_iter().filter_map(|record| match record {
        Record::Ptr(name) => Some(name),
        _ => None,
    });
    let mut names: Vec<String> = names.collect();
    if names.is_empty() {
        return ReverseName::Absent;
    }
    names.sort_unstable();
    // Those that are no name of a host lead nowhere.
    let names = names.iter().take(CLIENT_NAMES_MAX);
    let mut names: Vec<_> = names
        .filter_map(|name| DomainName::parse(name).ok())
        .map(|name| (is_dynamic(&name, address), name))
        .collect();
    // One given to a server first.
    names.sort_unstable();
    names.dedup();
    let is_all_dynamic = !names.is_empty() && names.iter().all(|(is_dynamic, _)| *is_dynamic);
    let mut asked = JoinSet::new();
    for (place, (_, name)) in names.iter().enumerate() {
        let (resolver, name) = (Arc::clone(&resolver), name.clone());
        asked.spawn(async move { (place, leads_to(&*resolver, &name, address).await) });
    }
    let mut confirmed: Option<usize> = None;
    let mut awaited: BTreeSet<usize> = (0..names.len()).collect();
    let mut is_unknown = false;
    while let Ok(Some(ended)) = timeout_at(until, asked.join_next()).await {
        // One whose task panicked is awaited to the end.
        let Ok((place, leads_back)) = ended else {
            continue;
        };
        awaited.remove(&place);
        is_unknown |= leads_back.is_none();
        if leads_back == Some(true) {
            if confirmed.is_none() {
                until = until.min(now() + CLIENT_NAMES_BEFORE_WAIT);
            }
            confirmed = Some(confirmed.map_or(place, |first| first.min(place)));
        }
        if confirmed.is_some_and(|first| awaited.range(..first).next().is_none()) {
            break;
        }
    }
    match confirmed.map(|place| names.swap_remove(place)) {
        Some((is_dynamic, name)) => ReverseName::Confirmed { name, is_dynamic },
        None if is_unknown || !awaited.is_empty() => ReverseName::Unavailable,
        None => ReverseName::Unconfirmed {
            is_dynamic: is_all_dynamic,
        },
    }
}

/// Whether `name` has `address`; none when nobody could say.
async fn leads_to(resolver: &dyn Resolver, name: &DomainName, address: IpAddr) -> Option<bool> {
    let record_type = match address {
        IpAddr::V4(_) => RecordType::A,
        IpAddr::V6(_) => RecordType::Aaaa,
    };
    match resolver.resolve(name.as_str(), record_type).await {
        Found::Records { records, .. } => Some(records.iter().any(|record| match record {
            Record::A(found) => IpAddr::V4(*found) == address,
            Record::Aaaa(found) => IpAddr::V6(*found) == address,
            _ => false,
        })),
        Found::Absent { .. } | Found::InvalidName => Some(false),
        Found::Unavailable(_) => None,
    }
}
