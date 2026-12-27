//! What is asked about a client before its message is there: the lists about its
//! address, and its reverse names.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mail_auth_tab::dns::{Answer as Found, Record, RecordType, Resolver};
use tabellarius_dns::reversed;
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    CLIENT_CHECKS_AT_ONCE, CLIENT_NAMES_BEFORE_WAIT, CLIENT_NAMES_MAX, CLIENT_NAMES_PER_NETWORK,
    CLIENT_NAMES_TIME_MAX,
};
use tabellarius_types::peer::{Peer, SendingClient};
use tokio::sync::{Semaphore, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, timeout_at};

use super::dynamic::is_dynamic;
use crate::compute::{SidePanic, now};
use crate::greylist::{Client, network};
use crate::reputation::{Answer, Confidence, Reputation};

/// Starts the checks of clients.
#[derive(Clone)]
pub struct ClientChecks {
    reputation: Arc<Reputation>,
    resolver: Arc<dyn Resolver>,
    turns: Arc<NameTurns>,
}

/// The turns of the clients whose names are looked at. Those of one network have a
/// few of them at most: its zone can have each last as long as it may.
struct NameTurns {
    of_all: Semaphore,
    /// Those of each network that has clients here, with how many it has.
    of_networks: Mutex<BTreeMap<IpAddr, (usize, Arc<Semaphore>)>>,
}

impl NameTurns {
    fn new() -> Self {
        Self {
            of_all: Semaphore::new(CLIENT_CHECKS_AT_ONCE),
            of_networks: Mutex::default(),
        }
    }

    fn of_networks(&self) -> MutexGuard<'_, BTreeMap<IpAddr, (usize, Arc<Semaphore>)>> {
        // Nothing panics while it is held.
        self.of_networks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Does `work` for the client at `address` once it has its turn.
    async fn in_turn<T>(&self, address: IpAddr, work: impl Future<Output = T>) -> T {
        let (_present, of_network) = Present::enter(self, network(address));
        // They fail when they are closed, which nobody does. That of the network
        // first: who waits for it takes none of the others.
        let _turns = (of_network.acquire().await, self.of_all.acquire().await);
        work.await
    }
}

/// A client whose name is looked at, or waits for its turn.
struct Present<'a> {
    turns: &'a NameTurns,
    network: IpAddr,
}

impl<'a> Present<'a> {
    fn enter(turns: &'a NameTurns, network: IpAddr) -> (Self, Arc<Semaphore>) {
        let mut networks = turns.of_networks();
        let (count, of_network) = networks
            .entry(network)
            .or_insert_with(|| (0, Arc::new(Semaphore::new(CLIENT_NAMES_PER_NETWORK))));
        *count += 1;
        (Self { turns, network }, Arc::clone(of_network))
    }
}

impl Drop for Present<'_> {
    fn drop(&mut self) {
        let mut networks = self.turns.of_networks();
        if let Some((count, _)) = networks.get_mut(&self.network) {
            *count -= 1;
            if *count == 0 {
                networks.remove(&self.network);
            }
        }
    }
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
#[derive(Clone, Default)]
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
    tasks: Vec<AbortHandle>,
    side_panic: SidePanic,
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
            turns: Arc::new(NameTurns::new()),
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
        self.begin_with(peer, Heard::default(), None, SidePanic::default())
    }

    /// As [`ClientChecks::begin`], for what `earlier`, a check of the same client,
    /// found nobody to say. The rest stands as it is.
    pub fn begin_again(&self, peer: &Peer, earlier: &ClientCheck) -> Option<ClientCheck> {
        let mut heard = earlier.0.heard.borrow().clone();
        heard.answers.retain(|answer| !answer.opinion.is_passing());
        let name = earlier.0.name.borrow().clone();
        let name = name.filter(|name| *name != ReverseName::Unavailable);
        // What failed in the earlier one is counted with this one.
        self.begin_with(peer, heard, name, earlier.0.side_panic.clone())
    }

    /// Asks what is neither in `heard` nor in `name`.
    fn begin_with(
        &self,
        peer: &Peer,
        mut heard: Heard,
        name: Option<ReverseName>,
        side_panic: SidePanic,
    ) -> Option<ClientCheck> {
        let (address, is_relayed) = self.judged(peer)?;
        let answered: Vec<_> = heard.answers.iter().map(|answer| answer.service).collect();
        heard.awaited = self.reputation.worth_waiting_for(address);
        heard.awaited.retain(|service| !answered.contains(service));
        let (tell, heard) = watch::channel(heard);
        let reputation = Arc::clone(&self.reputation);
        let noted = side_panic.clone();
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
            let asked = reputation.ask_about_client(address, &answered, &noted, told);
            // Noted before `tell` leaves, which is when whoever waits goes on.
            noted.clone().watch(asked).await;
        });
        let mut tasks = vec![asked.abort_handle()];
        let is_named = name.is_some();
        let (tell, name) = watch::channel(name);
        if !is_named {
            let resolver = Arc::clone(&self.resolver);
            let turns = Arc::clone(&self.turns);
            let noted = side_panic.clone();
            let named = tokio::spawn(async move {
                let look = async {
                    let until = now() + CLIENT_NAMES_TIME_MAX;
                    reverse_name(resolver, address, until, &noted).await
                };
                let named = turns.in_turn(address, look);
                tell.send_replace(Some(noted.clone().watch(named).await));
            });
            tasks.push(named.abort_handle());
        }
        Some(ClientCheck(Arc::new(UnderWay {
            address,
            is_relayed,
            heard,
            name,
            tasks,
            side_panic,
        })))
    }
}

#[cfg(test)]
impl ClientChecks {
    /// The networks with a client whose name is looked at, or waits for its turn.
    pub(super) fn networks_present(&self) -> usize {
        self.turns.of_networks().len()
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
            tasks: vec![asked.abort_handle()],
            side_panic: SidePanic::default(),
        }))
    }

    /// Of a client about which `list` had nothing to say.
    pub fn without_answer(list: &'static Service) -> Self {
        let (_, heard) = watch::channel(Heard {
            answers: vec![Answer {
                service: list,
                opinion: crate::reputation::Opinion::Unavailable,
            }],
            ..Heard::default()
        });
        let (_, name) = watch::channel(None);
        Self(Arc::new(UnderWay {
            address: IpAddr::from([192, 0, 2, 1]),
            is_relayed: false,
            heard,
            name,
            tasks: Vec::new(),
            side_panic: SidePanic::default(),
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

    /// Whether it is over, refuses nobody, and something of the client is not known
    /// for a reason that may have passed ([`ClientChecks::begin_again`]).
    pub fn is_to_begin_again(&self) -> bool {
        let is_over = |is_closed: Result<bool, _>| is_closed.is_err();
        let is_over = is_over(self.0.heard.has_changed()) && is_over(self.0.name.has_changed());
        let heard = self.0.heard.borrow();
        let is_unnamed = *self.0.name.borrow() == Some(ReverseName::Unavailable);
        let is_unheard = |answer: &Answer| answer.opinion.is_passing();
        is_over && heard.refuses.is_none() && (is_unnamed || heard.answers.iter().any(is_unheard))
    }

    /// Whether a Trusted relay told who the client is.
    pub(crate) fn is_relayed(&self) -> bool {
        self.0.is_relayed
    }

    /// Where a panic of its tasks is noted, for the layer of the client to count.
    pub(crate) fn side_panic(&self) -> &SidePanic {
        &self.0.side_panic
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
    side_panic: &SidePanic,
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
        let led = async move { (place, leads_to(&*resolver, &name, address).await) };
        asked.spawn(side_panic.clone().watch(led));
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
