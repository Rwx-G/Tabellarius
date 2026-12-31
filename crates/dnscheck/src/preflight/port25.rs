//! Whether mail servers outside are reached on port 25, which many hosting
//! providers block until they are asked.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tabellarius_dns::{RData, RecordType};
use tabellarius_types::limits::{PREFLIGHT_GREETING_MAX_BYTES, PREFLIGHT_PROBE_DEADLINE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, sleep, timeout_at};

use super::{
    Bounded, Check, Family, Network, Resolver, Sources, Subject, Verdict, all_at_once, no_route,
    unanswered, unusable,
};
use crate::report::{addresses, listed, records};

/// The domains whose mail exchangers are probed: large providers, run apart
/// from one another, whose mail servers take a connection from anybody.
pub const PROVIDERS: &[&str] = &["gmail.com", "outlook.com", "yahoo.com", "icloud.com"];

/// What became of one provider in one family.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Tried {
    /// It greeted.
    Greeted,
    /// It answered with this code, which is no greeting.
    TurnedAway(u16),
    /// No greeting came, for this reason.
    Silent(String),
    /// The host has no route to it.
    NoRoute,
    /// The host does not let a connection leave from the address that is set,
    /// for this reason.
    NoSource(String),
    /// The DNS holds no address of the family for its mail, for this reason.
    NoAddress(String),
    /// The DNS did not tell where it is.
    Unanswered(String),
}

/// The probes leave from the addresses `set`, as the mail will.
pub(super) async fn check(resolver: Arc<Bounded>, network: Network, set: Sources) -> Vec<Check> {
    let mut checks = all_at_once(Family::ALL.map(|family| {
        let resolver = Arc::clone(&resolver);
        async move {
            Check {
                subject: Subject::OutboundPort25(family),
                verdict: check_family(&resolver, family, network, set.of(family)).await,
            }
        }
    }))
    .await;
    // One family is enough, and none is not.
    if checks
        .iter()
        .all(|check| matches!(check.verdict, Verdict::NotRun { fix: None, .. }))
        && let Some(Check {
            verdict: Verdict::NotRun { fix, .. },
            ..
        }) = checks.first_mut()
    {
        *fix = Some(
            "give the host an address and a route to the internet: mail needs one of IPv4 and IPv6"
                .to_owned(),
        );
    }
    checks
}

async fn check_family(
    resolver: &Arc<Bounded>,
    family: Family,
    network: Network,
    from: Option<IpAddr>,
) -> Verdict {
    // Before the DNS is asked: one that is silent about a family the host
    // does not have is no fault of the host.
    if (network.source_towards)(family.anywhere()).is_none() {
        return no_route(family);
    }
    let tried = all_at_once(PROVIDERS.iter().map(|provider| {
        let resolver = Arc::clone(resolver);
        async move { try_provider(&resolver, provider, family, network, from).await }
    }))
    .await;
    verdict(family, PROVIDERS.iter().copied().zip(tried))
}

/// What to do when providers answer 5xx in place of their greeting: no other
/// time will do.
const TURNED_AWAY: &str = "providers turn this address away: check its reverse DNS and the blocklists, then ask the hosting provider for an address that may send mail";

fn verdict<'a>(family: Family, tried: impl Iterator<Item = (&'a str, Tried)>) -> Verdict {
    let mut greeted = Vec::new();
    let mut missed = Vec::new();
    let mut contacted = false;
    let (mut unanswered_by_dns, mut without_address) = (false, false);
    let mut without_route = false;
    let mut without_source = None;
    let (mut turned_away, mut put_off) = (false, false);
    for (provider, tried) in tried {
        match tried {
            Tried::Greeted => greeted.push(provider),
            Tried::TurnedAway(code) => {
                contacted = true;
                if (500..=599).contains(&code) {
                    turned_away = true;
                } else {
                    put_off = true;
                }
                missed.push(format!(
                    "{provider} answered {code} in place of its greeting"
                ));
            }
            Tried::Silent(reason) => {
                contacted = true;
                missed.push(format!("{provider}: {reason}"));
            }
            Tried::NoRoute => {
                without_route = true;
                missed.push(format!("{provider}: no route to it"));
            }
            // The same for each of them.
            Tried::NoSource(reason) => without_source = Some(reason),
            // Not every provider takes mail over IPv6; each does over IPv4.
            Tried::NoAddress(_) if family == Family::Ipv6 => {}
            Tried::NoAddress(reason) => {
                without_address = true;
                missed.push(format!("{provider}: {reason}"));
            }
            Tried::Unanswered(reason) => {
                unanswered_by_dns = true;
                missed.push(format!("{provider}: {reason}"));
            }
        }
    }
    if let Some(reason) = without_source {
        let setting = Sources::setting(family);
        return Verdict::Failed {
            found: reason,
            fix: format!(
                "give `{setting}` an address of this host, or nothing to let the host choose: `tabellarius admin config set {setting} ADDRESS`"
            ),
        };
    }
    if greeted.is_empty() && !contacted {
        return if unanswered_by_dns {
            unanswered(listed(missed))
        } else if without_address {
            Verdict::NotRun {
                reason: format!("the DNS names no mail server to try: {}", listed(missed)),
                fix: Some(
                    "name other nameservers in /etc/resolv.conf, then run the checks again: these providers take mail, so the present ones do not pass on what the DNS holds"
                        .to_owned(),
                ),
            }
        } else if without_route {
            no_route(family)
        } else {
            Verdict::NotRun {
                reason: format!("no provider asked has an {family} address"),
                fix: None,
            }
        };
    }
    if greeted.is_empty() {
        return Verdict::Failed {
            found: format!("no provider greeted: {}", listed(missed)),
            fix: if turned_away {
                format!("the port is open, and {TURNED_AWAY}")
            } else if put_off {
                "the port is open, and the providers put this address off: run the checks again later".to_owned()
            } else {
                format!(
                    "ask the hosting provider to open outgoing TCP port 25 over {family} for this server, which many block until they are asked, and check the firewall of the host"
                )
            },
        };
    }
    let found = format!("{} greeted", listed(greeted));
    if missed.is_empty() {
        Verdict::Passed { found }
    } else {
        Verdict::Warning {
            found: format!("{found}; {}", listed(missed)),
            advice: if turned_away {
                TURNED_AWAY.to_owned()
            } else {
                "run the checks again later: mail to a provider that does not greet waits in the queue".to_owned()
            },
        }
    }
}

async fn try_provider(
    resolver: &Bounded,
    provider: &str,
    family: Family,
    network: Network,
    from: Option<IpAddr>,
) -> Tried {
    let answer = resolver.lookup(provider, RecordType::MX).await;
    if let Some(reason) = unusable(&answer) {
        return Tried::Unanswered(reason);
    }
    let best = records(&answer)
        .iter()
        .filter_map(|record| match record {
            RData::MX(mx) => Some((mx.preference, mx.exchange.to_ascii())),
            _ => None,
        })
        .min();
    let Some((_, exchanger)) = best.filter(|(_, exchanger)| exchanger != ".") else {
        return Tried::NoAddress("no mail exchanger".to_owned());
    };
    let answer = resolver.lookup(&exchanger, family.record_type()).await;
    if let Some(reason) = unusable(&answer) {
        return Tried::Unanswered(reason);
    }
    let Some(address) = addresses(&answer).next() else {
        let exchanger = exchanger.trim_end_matches('.');
        return Tried::NoAddress(format!(
            "its mail exchanger {exchanger} has no {family} address"
        ));
    };
    // A firewall may answer that there is none: the routes of the host tell.
    if (network.source_towards)(address).is_none() {
        return Tried::NoRoute;
    }
    let address = SocketAddr::new(address, network.smtp_port);
    probe(address, from, resolver.end).await
}

/// Connects to `address`, from `from` when it is set, reads the greeting and
/// says goodbye, all before `end`.
async fn probe(address: SocketAddr, from: Option<IpAddr>, end: Instant) -> Tried {
    let in_time = || sleep(PREFLIGHT_PROBE_DEADLINE).deadline().min(end);
    let given = in_time();
    let socket = match socket_from(address, from) {
        Ok(socket) => socket,
        Err(tried) => return tried,
    };
    let mut connection = None;
    let greeting = async {
        let stream = connection.insert(socket.connect(address).await?);
        read_greeting(stream).await
    };
    let tried = match timeout_at(given, greeting).await {
        Ok(Ok(220)) => Tried::Greeted,
        Ok(Ok(code)) => Tried::TurnedAway(code),
        Ok(Err(error)) => Tried::Silent(error.to_string()),
        // Less than a mail server may take: its silence means nothing.
        Err(_) if given == end => {
            Tried::Unanswered("the DNS answered too late to wait for it".to_owned())
        }
        Err(_) => Tried::Silent(format!(
            "no {} in time",
            if connection.is_some() {
                "greeting"
            } else {
                "connection"
            }
        )),
    };
    if let (Tried::Greeted | Tried::TurnedAway(_), Some(stream)) = (&tried, &mut connection) {
        // Whatever becomes of the goodbye, the greeting came.
        let _ = timeout_at(in_time(), say_goodbye(stream)).await;
    }
    tried
}

/// A socket to reach `address`, bound to `from` when it is set.
fn socket_from(address: SocketAddr, from: Option<IpAddr>) -> Result<TcpSocket, Tried> {
    let socket = match address.ip() {
        IpAddr::V4(_) => TcpSocket::new_v4(),
        IpAddr::V6(_) => TcpSocket::new_v6(),
    };
    let socket = socket.map_err(|error| Tried::Silent(error.to_string()))?;
    if let Some(from) = from {
        socket
            .bind(SocketAddr::new(from, 0))
            .map_err(|error| Tried::NoSource(format!("cannot send from {from}: {error}")))?;
    }
    Ok(socket)
}

/// The code of the greeting, once its last line came (RFC 5321, section
/// 4.2.1).
async fn read_greeting(stream: &mut TcpStream) -> io::Result<u16> {
    let mut greeting = Vec::with_capacity(PREFLIGHT_GREETING_MAX_BYTES);
    let mut source = stream.take(PREFLIGHT_GREETING_MAX_BYTES as u64);
    loop {
        let read = source.read_buf(&mut greeting).await?;
        let mut rest = greeting.as_slice();
        while let Some(end) = rest.iter().position(|&byte| byte == b'\n') {
            let (line, after) = rest.split_at(end + 1);
            let (code, last) = reply_line(line)
                .ok_or_else(|| io::Error::other("what answers is not a mail server"))?;
            if last {
                return Ok(code);
            }
            rest = after;
        }
        if greeting.len() >= PREFLIGHT_GREETING_MAX_BYTES {
            return Err(io::Error::other("a greeting without an end"));
        }
        if read == 0 {
            return Err(io::Error::other("the connection closed without a greeting"));
        }
    }
}

/// The code of a line of a reply, and whether the reply ends with it.
fn reply_line(line: &[u8]) -> Option<(u16, bool)> {
    let (digits, rest) = line.split_at_checked(3)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code = std::str::from_utf8(digits).ok()?.parse().ok()?;
    match rest.first()? {
        b'-' => Some((code, false)),
        b' ' | b'\r' | b'\n' => Some((code, true)),
        _ => None,
    }
}

/// Ends the session, and waits for the server to close it: a connection
/// dropped with its answer unread is reset.
async fn say_goodbye(stream: &mut TcpStream) -> io::Result<()> {
    stream.write_all(b"QUIT\r\n").await?;
    stream.shutdown().await?;
    let mut ignored = [0; 512];
    while stream.read(&mut ignored).await? > 0 {}
    Ok(())
}
