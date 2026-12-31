//! Whether a host is fit to send mail (FR-2): the checks of `tabellarius
//! preflight`, and later of the setup page. They open no store and change
//! nothing. What mail to the host needs, its open ports and the records that
//! lead to it, is seen from outside and is not checked here.
//!
//! A check that could not be made has not passed: it is
//! [`NotRun`](Verdict::NotRun), and when the host cannot be called fit
//! without it, it says what to do and the whole report does not pass.
//!
//! # What is contacted
//!
//! The nameservers of the host through `dns`, and on port 25 the mail
//! exchangers of [`PROVIDERS`]
//! ([`Egress::PREFLIGHT_PORT_25`](tabellarius_types::egress::Egress::PREFLIGHT_PORT_25)).
//! A probe reads their greeting and sends `QUIT`, never another command.
//!
//! # How long they take
//!
//! Whatever can be asked at the same time is, and everything ends within
//! [`PREFLIGHT_DEADLINE`]: a question still open then is one that got no
//! answer.

mod port25;
mod reverse;

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use tabellarius_dns::{
    Answer, Blocklist, BlocklistAnswer, Dns, RecordType, TestResult, Unusable, Validation,
    reversed, self_test,
};
use tabellarius_types::egress::reputation::{
    Class, Code, Codes, Expected, SelfTest, Source as Documented, TestEntry,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::PREFLIGHT_DEADLINE;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::{Answering, Lookup};
use tabellarius_types::reach::unreachable;

use crate::report::listed;

pub use port25::PROVIDERS;

/// The future of an answer of a [`Resolver`].
pub type Eventually<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the checks ask about names.
pub trait Resolver: Send + Sync {
    /// Whether answers can be authenticated. Asked first, before any lookup.
    fn validation(&self) -> Eventually<'_, Validation>;
    /// The `record_type` records of `name`, a complete name in ASCII form.
    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a>;
    /// Whether `list` lists `entry`, an address in reversed form.
    fn blocklist<'a>(
        &'a self,
        list: Blocklist<'a>,
        entry: &'a str,
    ) -> Eventually<'a, BlocklistAnswer>;
}

impl Resolver for Dns {
    fn validation(&self) -> Eventually<'_, Validation> {
        Box::pin(self.check())
    }

    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
        Box::pin(Dns::lookup(self, name, record_type))
    }

    fn blocklist<'a>(
        &'a self,
        list: Blocklist<'a>,
        entry: &'a str,
    ) -> Eventually<'a, BlocklistAnswer> {
        Box::pin(Dns::blocklist(self, list, entry))
    }
}

/// What is known of the host before anything is asked.
#[derive(Clone, Debug)]
pub struct Host {
    /// The name it greets other mail servers with.
    pub mail_host: DomainName,
    /// Its public addresses, as far as the Operator named them. The one its
    /// routes give in each family is checked beside them when it is public.
    pub addresses: Vec<IpAddr>,
    /// The addresses it is told to send from, each in the place of the one
    /// the routes give.
    pub sources: Sources,
    /// The blocklists to ask.
    pub blocklists: Vec<NamedBlocklist>,
    /// Whether the kernel holds the clock synchronized, or why it does not
    /// tell.
    pub clock_is_synchronized: Result<bool, String>,
}

/// The addresses mail leaves from, in each family that has one set. The routes
/// of the host give the others.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sources {
    /// Over IPv4.
    pub ipv4: Option<Ipv4Addr>,
    /// Over IPv6.
    pub ipv6: Option<Ipv6Addr>,
}

impl Sources {
    /// Whether mail can leave from `address`, the text of a setting. A private
    /// one can: address translation gives it a public one.
    pub fn allows_ipv4(address: Ipv4Addr) -> bool {
        !(address.is_loopback()
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_link_local()
            || address.is_broadcast())
    }

    /// Whether mail can leave from `address`: nothing translates an address of
    /// IPv6 that nobody outside reaches.
    pub fn allows_ipv6(address: Ipv6Addr) -> bool {
        unreachable(address.into()).is_none()
    }

    /// The key of the setting that holds that of `family`.
    pub const fn setting(family: Family) -> &'static str {
        match family {
            Family::Ipv4 => "outbound.source_ipv4",
            Family::Ipv6 => "outbound.source_ipv6",
        }
    }

    /// That of `family`.
    fn of(self, family: Family) -> Option<IpAddr> {
        match family {
            Family::Ipv4 => self.ipv4.map(IpAddr::from),
            Family::Ipv6 => self.ipv6.map(IpAddr::from),
        }
    }
}

/// A blocklist the Operator named, with the codes its operator documents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedBlocklist {
    /// Its zone.
    pub zone: DomainName,
    /// The codes that mean a listing.
    pub codes: Vec<Ipv4Addr>,
}

impl NamedBlocklist {
    /// The code of a listing where a blocklist documents no other (RFC 5782,
    /// section 2.1), and the address every blocklist lists, for tests
    /// (section 5).
    pub const DEFAULT_CODE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    /// The address no blocklist lists: one that does lists everything
    /// (RFC 5782, section 5).
    const NEVER_LISTED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

    /// What the list says about `entry`, asked through `resolver`.
    async fn ask(&self, resolver: &Bounded, entry: &str) -> BlocklistAnswer {
        let listings: Vec<Code> = self.codes.iter().map(|&address| code(address)).collect();
        let list = Blocklist {
            name: self.zone.as_str(),
            zone: self.zone.as_str(),
            codes: Codes {
                listings: &listings,
                bits: &[],
                refusals: &[],
            },
        };
        resolver.blocklist(list, entry).await
    }
}

/// The code at `address` of a listing in a list the Operator named. Nothing
/// here reads its class.
const fn code(address: Ipv4Addr) -> Code {
    Code {
        address,
        class: Class::Low,
        meaning: "a listing",
    }
}

/// Why a text names no blocklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidBlocklist {
    /// The part before `=` is not a domain name.
    #[error("the zone of a blocklist is a domain name")]
    Zone,
    /// A code is not an address of 127.0.0.0/8.
    #[error("the codes of a blocklist are addresses of 127.0.0.0/8, joined by commas")]
    Code,
}

/// Reads `ZONE` or `ZONE=CODE,CODE`.
///
/// ```
/// use tabellarius_dnscheck::preflight::NamedBlocklist;
///
/// let list: NamedBlocklist = "bl.example.org=127.0.0.2,127.0.0.4".parse().expect("a list");
/// assert_eq!(list.codes.len(), 2);
/// let list: NamedBlocklist = "bl.example.org".parse().expect("a list");
/// assert_eq!(list.codes, [NamedBlocklist::DEFAULT_CODE]);
/// ```
impl FromStr for NamedBlocklist {
    type Err = InvalidBlocklist;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (zone, codes) = match text.split_once('=') {
            None => (text, vec![Self::DEFAULT_CODE]),
            Some((zone, codes)) => {
                let codes = codes.split(',').map(|code| {
                    let code: Option<Ipv4Addr> = code.trim().parse().ok();
                    code.filter(Ipv4Addr::is_loopback)
                        .ok_or(InvalidBlocklist::Code)
                });
                (zone, codes.collect::<Result<_, _>>()?)
            }
        };
        Ok(Self {
            zone: DomainName::parse_typed(zone).map_err(|_| InvalidBlocklist::Zone)?,
            codes,
        })
    }
}

/// The version of the Internet Protocol an address is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// Version 4.
    Ipv4,
    /// Version 6.
    Ipv6,
}

impl Family {
    /// Each of them.
    pub const ALL: [Family; 2] = [Family::Ipv4, Family::Ipv6];

    /// That of `address`.
    pub fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Family::Ipv4,
            IpAddr::V6(_) => Family::Ipv6,
        }
    }

    /// The records holding its addresses.
    fn record_type(self) -> RecordType {
        match self {
            Family::Ipv4 => RecordType::A,
            Family::Ipv6 => RecordType::AAAA,
        }
    }

    /// An address on the internet, to read the route to it: that of
    /// a.root-servers.net, since hosts drop the documentation ranges. Nothing
    /// is sent there.
    pub(crate) fn anywhere(self) -> IpAddr {
        match self {
            Family::Ipv4 => Ipv4Addr::new(198, 41, 0, 4).into(),
            Family::Ipv6 => Ipv6Addr::new(0x2001, 0x503, 0xba3e, 0, 0, 0, 2, 0x30).into(),
        }
    }

    /// `entry`, one of the test entries of a blocklist, as a list of the
    /// addresses of this family holds it (RFC 5782, section 5).
    fn test_entry(self, entry: Ipv4Addr) -> IpAddr {
        match self {
            Family::Ipv4 => entry.into(),
            Family::Ipv6 => entry.to_ipv6_mapped().into(),
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Family::Ipv4 => "IPv4",
            Family::Ipv6 => "IPv6",
        })
    }
}

/// What the checks found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The mail host it is about, whose name the reverse DNS has to lead to.
    pub mail_host: DomainName,
    /// Each check, in the order of [`Subject`].
    pub checks: Vec<Check>,
}

impl Report {
    /// Whether no check failed and none that has to be made was left out.
    /// Warnings do not count.
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|check| {
            !matches!(
                check.verdict,
                Verdict::Failed { .. } | Verdict::NotRun { fix: Some(_), .. }
            )
        })
    }
}

/// One thing checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What.
    pub subject: Subject,
    /// The result.
    pub verdict: Verdict,
}

/// What a [`Check`] looks at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// Whether DNS answers can be authenticated.
    Dnssec,
    /// Whether the clock is kept synchronized.
    Clock,
    /// Whether mail servers outside are reached on port 25.
    OutboundPort25(Family),
    /// Whether the name of an address leads back to it.
    ReverseDns(Sender),
    /// Whether a blocklist lists an address; of none, when none was named.
    Blocklist(Option<(DomainName, Sender)>),
}

impl fmt::Display for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Dnssec => formatter.write_str("DNSSEC validation"),
            Subject::Clock => formatter.write_str("clock"),
            Subject::OutboundPort25(family) => write!(formatter, "outgoing port 25 over {family}"),
            Subject::ReverseDns(sender) => write!(formatter, "reverse DNS of {sender}"),
            Subject::Blocklist(None) => formatter.write_str("blocklists"),
            Subject::Blocklist(Some((zone, sender))) => {
                write!(formatter, "blocklist {zone} about {sender}")
            }
        }
    }
}

/// Where the host sends mail from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    /// This address.
    Address(IpAddr),
    /// The address of this family, which is not known.
    Unknown(Family),
}

impl Sender {
    /// The family of the address.
    pub(crate) fn family(&self) -> Family {
        match self {
            Sender::Address(address) => Family::of(*address),
            Sender::Unknown(family) => *family,
        }
    }
}

impl fmt::Display for Sender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Sender::Address(address) => address.fmt(formatter),
            Sender::Unknown(family) => write!(formatter, "the {family} address"),
        }
    }
}

/// The result of a [`Check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It is as it should be.
    Passed {
        /// What was found.
        found: String,
    },
    /// Mail works, and may work less well for it.
    Warning {
        /// What was found.
        found: String,
        /// What would be better.
        advice: String,
    },
    /// Mail does not work with it.
    Failed {
        /// What was found.
        found: String,
        /// What repairs it.
        fix: String,
    },
    /// It could not be made.
    NotRun {
        /// Why.
        reason: String,
        /// What lets it be made, when the host is not known to be fit
        /// without it.
        fix: Option<String>,
    },
}

/// What repairs a DNS that does not answer.
const ANSWERING_DNS: &str = "make the nameservers in /etc/resolv.conf answer, then run the checks again: a resolver on this host, such as Unbound, or the ones the hosting provider names";

/// The check the DNS left open for `reason`.
fn unanswered(reason: impl fmt::Display) -> Verdict {
    Verdict::NotRun {
        reason: format!("the DNS did not answer: {reason}"),
        fix: Some(ANSWERING_DNS.to_owned()),
    }
}

/// A resolver whose answers all come before `end`.
struct Bounded {
    resolver: Arc<dyn Resolver>,
    end: Instant,
}

impl Bounded {
    fn too_late() -> String {
        format!(
            "no answer within the {} s of the checks",
            PREFLIGHT_DEADLINE.as_secs()
        )
    }
}

impl Resolver for Bounded {
    fn validation(&self) -> Eventually<'_, Validation> {
        Box::pin(async {
            let answer = timeout_at(self.end, self.resolver.validation()).await;
            answer.unwrap_or_else(|_| Validation::Unavailable {
                reason: Self::too_late(),
            })
        })
    }

    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
        Box::pin(async move {
            let answer = timeout_at(self.end, self.resolver.lookup(name, record_type)).await;
            answer.unwrap_or_else(|_| Answer::Unavailable {
                reason: Self::too_late(),
            })
        })
    }

    fn blocklist<'a>(
        &'a self,
        list: Blocklist<'a>,
        entry: &'a str,
    ) -> Eventually<'a, BlocklistAnswer> {
        Box::pin(async move {
            let answer = timeout_at(self.end, self.resolver.blocklist(list, entry)).await;
            answer.unwrap_or(BlocklistAnswer::Unavailable(Unusable::NoAnswer))
        })
    }
}

impl Lookup for Bounded {
    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
        Resolver::lookup(self, name, record_type)
    }
}

/// What each of `tasks` gives, in their order. It panics when one does: a
/// report without that check could pass.
async fn all_at_once<T: Send + 'static>(
    tasks: impl IntoIterator<Item = impl Future<Output = T> + Send + 'static>,
) -> Vec<T> {
    let mut running = JoinSet::new();
    for (place, task) in tasks.into_iter().enumerate() {
        running.spawn(async move { (place, task.await) });
    }
    let mut given = running.join_all().await;
    given.sort_by_key(|(place, _)| *place);
    given.into_iter().map(|(_, given)| given).collect()
}

/// The network of the host, as far as the checks use it without the DNS.
#[derive(Clone, Copy)]
pub(crate) struct Network {
    /// The port of the mail servers.
    pub(crate) smtp_port: u16,
    /// The address the host would send from to this one, if it has a route.
    pub(crate) source_towards: fn(IpAddr) -> Option<IpAddr>,
}

impl Network {
    pub(crate) const REAL: Self = Self {
        smtp_port: 25,
        source_towards: |address| source_towards(address).ok(),
    };
}

/// What the kernel would send from to `address`. Connecting a datagram socket
/// only chooses the route: no packet leaves.
fn source_towards(address: IpAddr) -> std::io::Result<IpAddr> {
    let any: IpAddr = match Family::of(address) {
        Family::Ipv4 => Ipv4Addr::UNSPECIFIED.into(),
        Family::Ipv6 => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind(SocketAddr::new(any, 0))?;
    socket.connect(SocketAddr::new(address, Network::REAL.smtp_port))?;
    Ok(socket.local_addr()?.ip())
}

/// The address the host sends from in one family, or why it is not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Public(IpAddr),
    /// Of this kind, which nobody outside reaches.
    Hidden(IpAddr, &'static str),
    NoRoute(Family),
}

impl Source {
    fn of(address: IpAddr) -> Self {
        match unreachable(address) {
            None => Source::Public(address),
            Some(kind) => Source::Hidden(address, kind),
        }
    }

    fn sender(self) -> Sender {
        match self {
            Source::Public(address) => Sender::Address(address),
            Source::Hidden(address, _) => Sender::Unknown(Family::of(address)),
            Source::NoRoute(family) => Sender::Unknown(family),
        }
    }

    /// The public address, or the verdict of a check that needs it.
    fn public(self) -> Result<IpAddr, Verdict> {
        match self {
            Source::Public(address) => Ok(address),
            Source::Hidden(address, kind) => Err(Verdict::NotRun {
                reason: format!(
                    "the host sends from {address}, which is {kind}: behind address translation it cannot see its public address"
                ),
                fix: Some(
                    "name the public address the host sends from, which the hosting provider or the router shows"
                        .to_owned(),
                ),
            }),
            Source::NoRoute(family) => Err(no_route(family)),
        }
    }
}

fn no_route(family: Family) -> Verdict {
    Verdict::NotRun {
        reason: format!("the host has no route over {family}"),
        fix: None,
    }
}

/// The addresses `host` sends from in `family`: those that are named, and the
/// one that is set, or else the one its default route gives. That one is left
/// out when it is not public and another is named, which stands for it.
fn sources(family: Family, host: &Host, network: Network) -> Vec<Source> {
    let mut sources: Vec<Source> = Vec::new();
    let of_family = host
        .addresses
        .iter()
        .filter(|address| Family::of(**address) == family);
    for source in of_family.map(|address| Source::of(*address)) {
        if !sources.contains(&source) {
            sources.push(source);
        }
    }
    let set = host.sources.of(family);
    let found = set.or_else(|| (network.source_towards)(family.anywhere()));
    let found = found.map_or(Source::NoRoute(family), Source::of);
    let is_known = matches!(found, Source::Public(_)) && !sources.contains(&found);
    if sources.is_empty() || is_known {
        sources.push(found);
    }
    sources
}

/// Checks `host`, asking `resolver`, within [`PREFLIGHT_DEADLINE`].
pub async fn run(resolver: Arc<dyn Resolver>, host: Host) -> Report {
    run_on(resolver, host, Network::REAL).await
}

/// What [`run`] finds of the reverse DNS of `address`, asked alone, within
/// [`PREFLIGHT_DEADLINE`] too.
pub async fn reverse_dns(
    dns: &Arc<dyn Lookup>,
    address: IpAddr,
    mail_host: &DomainName,
) -> Verdict {
    let checked = timeout(PREFLIGHT_DEADLINE, reverse::check(dns, address, mail_host));
    let checked = checked.await;
    checked.unwrap_or_else(|_| unanswered(Bounded::too_late()))
}

pub(crate) async fn run_on(resolver: Arc<dyn Resolver>, host: Host, network: Network) -> Report {
    let resolver = Arc::new(Bounded {
        resolver,
        end: sleep(PREFLIGHT_DEADLINE).deadline(),
    });
    // No lookup answers before it.
    let validation = resolver.validation().await;
    let mut checks = vec![
        Check {
            subject: Subject::Dnssec,
            verdict: dnssec(validation),
        },
        Check {
            subject: Subject::Clock,
            verdict: clock(&host.clock_is_synchronized),
        },
    ];

    let sources = Family::ALL.map(|family| (family, sources(family, &host, network)));
    let mut running: Vec<Eventually<'static, Vec<Check>>> = Vec::new();
    running.push(Box::pin(port25::check(
        Arc::clone(&resolver),
        network,
        host.sources,
    )));
    for &source in sources.iter().flat_map(|(_, sources)| sources) {
        let (resolver, mail_host) = (Arc::clone(&resolver), host.mail_host.clone());
        running.push(Box::pin(async move {
            let verdict = match source.public() {
                Ok(address) => reverse::check(&resolver, address, &mail_host).await,
                Err(verdict) => verdict,
            };
            let subject = Subject::ReverseDns(source.sender());
            vec![Check { subject, verdict }]
        }));
    }
    if host.blocklists.is_empty() {
        running.push(Box::pin(async {
            vec![Check {
                subject: Subject::Blocklist(None),
                verdict: Verdict::NotRun {
                    reason: "none was named".to_owned(),
                    fix: None,
                },
            }]
        }));
    }
    for list in host.blocklists {
        for (family, sources) in &sources {
            running.push(Box::pin(ask_blocklist(
                Arc::clone(&resolver),
                list.clone(),
                *family,
                sources.clone(),
            )));
        }
    }
    checks.extend(all_at_once(running).await.into_iter().flatten());
    Report {
        mail_host: host.mail_host,
        checks,
    }
}

fn dnssec(validation: Validation) -> Verdict {
    match validation {
        Validation::Available => Verdict::Passed {
            found: "the nameservers of the host let answers be authenticated".to_owned(),
        },
        Validation::Unavailable { reason } => Verdict::Failed {
            found: reason,
            fix: "name in /etc/resolv.conf a nameserver that passes DNSSEC records on: a resolver on this host, such as Unbound, or another one of the hosting provider, which can say which of them do".to_owned(),
        },
    }
}

fn clock(is_synchronized: &Result<bool, String>) -> Verdict {
    const FIX: &str = "run a time service, such as systemd-timesyncd (`timedatectl set-ntp true`) or chrony, and let it reach its time servers on UDP port 123; if they do not answer, ask the hosting provider which time servers to use";
    match is_synchronized {
        Ok(true) => Verdict::Passed {
            found: "the kernel holds it synchronized".to_owned(),
        },
        Ok(false) => Verdict::Failed {
            found: "nothing keeps it synchronized: signatures, certificates and one-time codes are refused on a clock that is wrong".to_owned(),
            fix: FIX.to_owned(),
        },
        Err(reason) => Verdict::NotRun {
            reason: format!("the kernel does not tell its state: {reason}"),
            fix: Some(FIX.to_owned()),
        },
    }
}

/// Whether `list` lists each of `sources`, all of `family`. One that fails
/// its self-test about the family is not asked about them: what it would say
/// is worth nothing.
async fn ask_blocklist(
    resolver: Arc<Bounded>,
    list: NamedBlocklist,
    family: Family,
    sources: Vec<Source>,
) -> Vec<Check> {
    let public = sources.iter().filter_map(|source| source.public().ok());
    let entries: Vec<IpAddr> = public.collect();
    let mut tested = TestResult::NoAnswer;
    let mut answers = Vec::new();
    if !entries.is_empty() {
        tested = test_blocklist(&resolver, &list, family).await;
        if tested == TestResult::Passed {
            let asked = entries.into_iter().map(|entry| {
                let (resolver, list) = (Arc::clone(&resolver), list.clone());
                async move { list.ask(&resolver, &reversed(entry)).await }
            });
            answers = all_at_once(asked).await;
        }
    }
    let mut answers = answers.into_iter();
    let checks = sources.into_iter().map(|source| {
        let verdict = match source.public() {
            Err(verdict) => verdict,
            Ok(address) => match answers.next() {
                Some(BlocklistAnswer::NotListed) => Verdict::Passed {
                    found: "not listed".to_owned(),
                },
                Some(BlocklistAnswer::Listed(codes)) => Verdict::Failed {
                    found: format!("listed, under {}", listed(codes)),
                    fix: format!(
                        "ask the operator of {} to remove {address}, on its site; if the listing is about the network of the hosting provider, ask the provider for another address",
                        list.zone
                    ),
                },
                Some(BlocklistAnswer::Unavailable(_)) | None => {
                    unavailable(&list, family, &tested)
                }
            },
        };
        Check {
            subject: Subject::Blocklist(Some((list.zone.clone(), source.sender()))),
            verdict,
        }
    });
    checks.collect()
}

/// Whether `list` answers this host about the addresses of `family`.
async fn test_blocklist(resolver: &Bounded, list: &NamedBlocklist, family: Family) -> TestResult {
    let [listed, clean] = [NamedBlocklist::DEFAULT_CODE, NamedBlocklist::NEVER_LISTED]
        .map(|entry| reversed(family.test_entry(entry)));
    let entry = |text| TestEntry {
        text,
        source: Documented::Rfc5782,
    };
    let test = SelfTest {
        listed: entry(&listed),
        // The Operator named the codes of a listing, not that of this one.
        expected: Expected::AnyListing,
        clean: entry(&clean),
    };
    self_test(
        test,
        |entry| async move { list.ask(resolver, &entry).await },
    )
    .await
}

/// No failure of the host: some lists refuse the nameservers of whole hosting
/// providers, and many cover one family alone.
fn unavailable(list: &NamedBlocklist, family: Family, tested: &TestResult) -> Verdict {
    let found = match tested {
        TestResult::Passed => String::new(),
        failed => format!("in its self-test {failed}; "),
    };
    Verdict::NotRun {
        reason: format!(
            "unavailable: {found}the list does not answer as one of {family} addresses does (RFC 5782, section 5); it may refuse the nameservers of this host, or hold no {family} address, or answer with a code that was not named: name every code it documents, not {} alone",
            listed(&list.codes)
        ),
        fix: None,
    }
}

/// Why `answer` is none a check can use, when it is.
fn unusable(answer: &Answer) -> Option<String> {
    match answer {
        Answer::Bogus => Some("signatures that do not hold (bogus)".to_owned()),
        Answer::Unavailable { reason } => Some(reason.clone()),
        Answer::Secure(_) | Answer::Insecure(_) => None,
    }
}
