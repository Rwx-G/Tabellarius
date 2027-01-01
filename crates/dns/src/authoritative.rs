//! What each authoritative nameserver of a zone says of the TXT records of a
//! name (AD-16, AD-29), and whether they are the record of a DKIM key.
//!
//! The nameservers of the host may keep an answer for as long as its TTL
//! says, and a zone reaches its own nameservers one after the other. Whoever
//! waits for a record to be published everywhere asks each of them by itself:
//! the nameservers of the host only say which they are. What comes back is not
//! validated, and is worth nothing but to know what that server has now. It
//! counts from a server that says it has the zone alone: another one, as a
//! former nameserver is, knows nothing of what is published.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use mail_auth_tab::crypto::{Algorithm, CryptoError};
use mail_auth_tab::dkim::{DkimError, DomainKey};
use mail_auth_tab::dns::TxtRecordParser;
use tabellarius_crypto::DkimProbe;
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::limits::{
    DKIM_RECORD_DEADLINE, DNS_ALIASES_MAX, DNS_AUTHORITATIVE_DEADLINE,
    DNS_AUTHORITATIVE_SERVERS_MAX, DNS_TXT_CHARACTERS_MAX, DNS_TXT_RECORDS_MAX,
};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

use crate::answer::{Answer, Found, refusal};
use crate::resolver::{ShortResolver, authoritative};
use crate::service::{Dns, OwnCaches, complete};

/// The addresses of one nameserver that are asked.
const ADDRESSES_MAX: usize = 4;

/// What the nameservers of a zone say of the TXT records of a name. `T` is
/// what is made of the records of one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedText<T = Vec<String>> {
    /// The name the records are at: the one asked, or where its aliases lead
    /// once every nameserver has them.
    pub name: String,
    /// What each nameserver says, in the order of their names. One whose
    /// addresses do not agree is there once for each thing they say.
    pub servers: Vec<ServerText<T>>,
}

/// What one nameserver says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerText<T = Vec<String>> {
    /// Its name.
    pub server: String,
    /// It.
    pub says: ServerSays<T>,
}

/// What a nameserver says of the TXT records of a name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServerSays<T = Vec<String>> {
    /// What it has. When texts are asked for, they are cut to
    /// [`DNS_TXT_CHARACTERS_MAX`] each, and to [`DNS_TXT_RECORDS_MAX`] of them,
    /// the one looked for among them when the server has it.
    Values(T),
    /// That the name is an alias of another.
    Alias(String),
    /// Nothing, and why.
    Silent(String),
}

/// What a nameserver has where the record of a DKIM key is to be.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DkimRecordFound {
    /// One record, under which the key verifies.
    Right,
    /// No TXT record.
    Missing,
    /// So many TXT records: a receiver takes whichever it likes (RFC 6376,
    /// section 3.6.2.2).
    Several(usize),
    /// One record, which not every receiver would use to verify the key.
    Wrong {
        /// What is wrong with it.
        problem: &'static str,
        /// Its text, of which [`DNS_TXT_CHARACTERS_MAX`] are left when it is
        /// longer: its two ends, since all RSA keys of a size begin alike.
        text: String,
    },
}

impl DkimRecordFound {
    /// What `texts`, the whole TXT records of a name, are to the key that made
    /// `probe`: a receiver would find the same, whatever a DNS provider made of
    /// the spaces and the order.
    fn of(texts: &[Vec<u8>], probe: &DkimProbe) -> Self {
        let text = match texts {
            [] => return Self::Missing,
            [text] => text,
            several => return Self::Several(several.len()),
        };
        let algorithm = match probe.key_type() {
            DkimKeyType::Ed25519 => Algorithm::Ed25519Sha256,
            DkimKeyType::Rsa => Algorithm::RsaSha256,
        };
        let verified = DomainKey::parse(text).and_then(|key| {
            key.verify_bytes(probe.signed(), probe.signature(), algorithm)?;
            Ok(key)
        });
        let problem = match verified {
            Ok(key) if !key.allows_sha256() => {
                "its h= does not allow SHA-256, which the server signs with"
            }
            Ok(key) if !key.allows_email() => "its s= does not allow email",
            Ok(key) if key.is_testing() => {
                "its t=y says DKIM is only tested, and receivers may take the mail for unsigned"
            }
            Ok(_) if !has_padded_base64(text) => {
                "its p= is no padded base64, and some receivers do not read it"
            }
            Ok(_) => return Self::Right,
            Err(mail_auth_tab::Error::Crypto(CryptoError::FailedVerification)) => {
                "it has another key, or a part of this one"
            }
            Err(mail_auth_tab::Error::Crypto(CryptoError::IncompatibleAlgorithms)) => {
                "it is for a key of another type"
            }
            Err(mail_auth_tab::Error::Dkim(DkimError::PublicKeyRevoked)) => {
                "it has no key, which revokes the selector"
            }
            Err(_) => "it is no record of a DKIM key",
        };
        Self::Wrong {
            problem,
            text: ends_told(text),
        }
    }
}

/// Whether the key in the DKIM record `text` is the base64 of RFC 4648, padded,
/// spaces left out. The parser of `mail-auth-tab` reads more than that.
fn has_padded_base64(text: &[u8]) -> bool {
    let key = text.split(|&byte| byte == b';').find_map(|tag| {
        let end = tag.iter().position(|&byte| byte == b'=')?;
        (tag[..end].trim_ascii() == b"p").then(|| &tag[end + 1..])
    });
    key.is_some_and(|key| {
        let is_space = u8::is_ascii_whitespace;
        let key: Vec<u8> = key.iter().copied().filter(|byte| !is_space(byte)).collect();
        let digits = [&b"=="[..], b"="]
            .into_iter()
            .find_map(|padding| key.strip_suffix(padding))
            .unwrap_or(&key);
        let is_digit = |byte: &u8| byte.is_ascii_alphanumeric() || b"+/".contains(byte);
        key.len().is_multiple_of(4) && digits.iter().all(is_digit)
    })
}

impl Dns {
    /// Asks each authoritative nameserver of the zone of `name`, a complete
    /// name in ASCII form, for its TXT records, among which `value` is looked
    /// for, without any cache. An alias all of them have is followed. The
    /// error says why the nameservers are not known.
    pub async fn published_text(
        self: &Arc<Self>,
        name: &str,
        value: &str,
    ) -> Result<PublishedText, String> {
        let value = value.as_bytes().to_vec();
        let read = move |texts| values(texts, &value);
        self.published(name, Arc::new(read), DNS_AUTHORITATIVE_DEADLINE)
            .await
    }

    /// Asks each authoritative nameserver of the zone of `name`, a complete
    /// name in ASCII form, whether it has the record of the DKIM key that made
    /// `probe` there, as [`Dns::published_text`] asks for texts, within
    /// [`DKIM_RECORD_DEADLINE`].
    pub async fn published_dkim_record(
        self: &Arc<Self>,
        name: &str,
        probe: DkimProbe,
    ) -> Result<PublishedText<DkimRecordFound>, String> {
        let read = move |texts: Vec<Vec<u8>>| DkimRecordFound::of(&texts, &probe);
        self.published(name, Arc::new(read), DKIM_RECORD_DEADLINE)
            .await
    }

    async fn published<T: Clone + Ord + Send + 'static>(
        self: &Arc<Self>,
        name: &str,
        read: Read<T>,
        within: Duration,
    ) -> Result<PublishedText<T>, String> {
        let deadline = sleep(within).deadline();
        let mut name = complete(name)?;
        let caches = Arc::new(self.with_own_caches());
        for _ in 0..=DNS_ALIASES_MAX {
            let (zone, servers) = timeout_at(deadline, servers_of(&caches, &name))
                .await
                .map_err(|_| "the nameservers of its zone are not found in time")??;
            let question = Question {
                name: name.clone(),
                zone,
                read: Arc::clone(&read),
            };
            let question = Arc::new(question);
            let asked = servers.into_iter().map(|server| {
                let named = shown(&server);
                let (caches, question) = (Arc::clone(&caches), Arc::clone(&question));
                let asked =
                    async move { ask(addresses_of(&caches, &server).await, question).await };
                (named, asked)
            });
            let said = each_until(deadline, asked.collect()).await;
            let mut everything = said.values().flatten();
            let first = everything.next();
            if let Some(ServerSays::Alias(target)) = first
                && everything.all(|says| Some(says) == first)
            {
                name = complete(target)?;
                continue;
            }
            let of_server = |(server, says): (String, BTreeSet<ServerSays<T>>)| {
                says.into_iter().map(move |says| ServerText {
                    server: server.clone(),
                    says,
                })
            };
            return Ok(PublishedText {
                name: shown(&name),
                servers: said.into_iter().flat_map(of_server).collect(),
            });
        }
        Err("the chain of aliases is too long".to_owned())
    }
}

/// What is made of the TXT records a nameserver has, each whole.
type Read<T> = Arc<dyn Fn(Vec<Vec<u8>>) -> T + Send + Sync>;

/// `texts` as they are told, `value` among them when it is there, however many
/// there are.
fn values(mut texts: Vec<Vec<u8>>, value: &[u8]) -> Vec<String> {
    texts.sort_by_key(|text| text != value);
    let mut values: Vec<String> = texts
        .iter()
        .take(DNS_TXT_RECORDS_MAX)
        .map(|text| told(text))
        .collect();
    values.sort();
    values
}

/// What a nameserver is asked.
struct Question<T> {
    name: Name,
    /// The zone that holds the name.
    zone: Name,
    read: Read<T>,
}

/// What each of `asked`, by the name of its nameserver, says until `deadline`;
/// they run at once. One that is not done then says so.
async fn each_until<T: Ord + Send + 'static>(
    deadline: Instant,
    asked: Vec<(
        String,
        impl Future<Output = BTreeSet<ServerSays<T>>> + Send + 'static,
    )>,
) -> BTreeMap<String, BTreeSet<ServerSays<T>>> {
    let mut said = BTreeMap::new();
    let mut asking = JoinSet::new();
    for (server, answer) in asked {
        let late = ServerSays::Silent(NOT_IN_TIME.to_owned());
        said.insert(server.clone(), BTreeSet::from([late]));
        asking.spawn(async move { (server, answer.await) });
    }
    while let Ok(Some(answered)) = timeout_at(deadline, asking.join_next()).await {
        if let Ok((server, says)) = answered {
            said.insert(server, says);
        }
    }
    said
}

/// The zone that holds `name`, and the names of its authoritative nameservers.
async fn servers_of(caches: &OwnCaches, name: &Name) -> Result<(Name, BTreeSet<Name>), String> {
    let mut zone = name.clone();
    let names = loop {
        let (alias, servers) = tokio::join!(
            records(caches, &zone, RecordType::CNAME),
            records(caches, &zone, RecordType::NS)
        );
        // Those of an alias are the nameservers of its target.
        let servers = if alias?.is_empty() {
            servers?
        } else {
            Vec::new()
        };
        let names: BTreeSet<Name> = servers
            .into_iter()
            .filter_map(|record| match record {
                RData::NS(server) => Some(server.0),
                _ => None,
            })
            .collect();
        if !names.is_empty() {
            break names;
        }
        if zone.is_root() {
            return Err(format!("no zone holds {}", shown(name)));
        }
        zone = zone.base_name();
    };
    if names.len() > DNS_AUTHORITATIVE_SERVERS_MAX {
        return Err(format!(
            "the zone {} has more than {DNS_AUTHORITATIVE_SERVERS_MAX} nameservers",
            shown(&zone)
        ));
    }
    Ok((zone, names))
}

/// The addresses of the nameserver `server`, or why it has none.
async fn addresses_of(caches: &OwnCaches, server: &Name) -> Result<Vec<IpAddr>, String> {
    let (v4, v6) = tokio::join!(
        records(caches, server, RecordType::A),
        records(caches, server, RecordType::AAAA)
    );
    let failed = [&v4, &v6]
        .into_iter()
        .find_map(|found| found.as_ref().err())
        .map_or("it has no address in the DNS", String::as_str)
        .to_owned();
    let found = v4.into_iter().chain(v6).flatten();
    let addresses: Vec<IpAddr> = found
        .filter_map(|record| match record {
            RData::A(address) => Some(address.0.into()),
            RData::AAAA(address) => Some(address.0.into()),
            _ => None,
        })
        .take(ADDRESSES_MAX)
        .collect();
    if addresses.is_empty() {
        Err(failed)
    } else {
        Ok(addresses)
    }
}

/// The `record_type` records of `name` that the nameservers of the host give;
/// the error says why they give no answer.
async fn records(
    caches: &OwnCaches,
    name: &Name,
    record_type: RecordType,
) -> Result<Vec<RData>, String> {
    match caches.lookup(&name.to_ascii(), record_type).await {
        Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
            Ok(records)
        }
        Answer::Secure(Found::Absent(_)) | Answer::Insecure(Found::Absent(_)) => Ok(Vec::new()),
        Answer::Bogus => Err(format!(
            "the signatures of {} in the DNS do not hold",
            shown(name)
        )),
        Answer::Unavailable { reason } => Err(format!(
            "the DNS gives no answer about {}: {reason}",
            shown(name)
        )),
    }
}

/// Why an address of a nameserver says nothing of a name.
enum Unsaid {
    /// Nothing came from there.
    Unreached(String),
    /// What came is a refusal, or no answer of the zone: others who ask there
    /// get that too.
    Useless(String),
}

/// What a nameserver answers `question` at each of its `addresses`. One address
/// that is not reached does not count while another answers: a host may have no
/// way to the addresses of one family.
async fn ask<T: Ord + Send + 'static>(
    addresses: Result<Vec<IpAddr>, String>,
    question: Arc<Question<T>>,
) -> BTreeSet<ServerSays<T>> {
    let addresses = match addresses {
        Ok(addresses) => addresses,
        Err(reason) => return BTreeSet::from([ServerSays::Silent(reason)]),
    };
    let mut asked = JoinSet::new();
    for address in addresses {
        let question = Arc::clone(&question);
        asked.spawn(async move { ask_address(address, &question).await });
    }
    let mut said = BTreeSet::new();
    let mut silent = None;
    while let Some(answer) = asked.join_next().await {
        match answer {
            Ok(Ok(says)) => {
                said.insert(says);
            }
            Ok(Err(Unsaid::Useless(reason))) => {
                said.insert(ServerSays::Silent(reason));
            }
            Ok(Err(Unsaid::Unreached(reason))) => silent = Some(reason),
            Err(_) => silent = Some("it could not be asked".to_owned()),
        }
    }
    if said.is_empty() {
        said.insert(ServerSays::Silent(silent.unwrap_or_default()));
    }
    said
}

async fn ask_address<T>(address: IpAddr, question: &Question<T>) -> Result<ServerSays<T>, Unsaid> {
    let Question { name, zone, read } = question;
    let server = authoritative(address).map_err(|error| Unsaid::Unreached(error.to_string()))?;
    // The alias first: the resolver would look for its target at this server,
    // which may know nothing of it.
    let alias = said_by(&server, name, RecordType::CNAME).await?;
    if let Some(RData::CNAME(target)) = alias.first() {
        return Ok(ServerSays::Alias(shown(&target.0)));
    }
    let texts = said_by(&server, name, RecordType::TXT).await?;
    if texts.is_empty() && said_by(&server, zone, RecordType::SOA).await?.is_empty() {
        // Nothing in an empty answer says whether the server has the zone.
        return Err(not_of_the_zone());
    }
    let texts = texts.iter().filter_map(|record| match record {
        RData::TXT(text) => Some(text.txt_data.concat()),
        _ => None,
    });
    Ok(ServerSays::Values(read(texts.collect())))
}

/// What is said of a server that has nothing of the zone.
fn not_of_the_zone() -> Unsaid {
    Unsaid::Useless("it answers, but not as a nameserver of the zone".to_owned())
}

/// What is said of a server whose answer does not come.
const NOT_IN_TIME: &str = "it does not answer in time";

/// The `record_type` records `server` gives for `name` itself.
async fn said_by(
    server: &ShortResolver,
    name: &Name,
    record_type: RecordType,
) -> Result<Vec<RData>, Unsaid> {
    match server.lookup(name.clone(), record_type).await {
        Ok(lookup) if !lookup.message().metadata.authoritative => Err(not_of_the_zone()),
        Ok(lookup) => Ok(of_name(&lookup, name, record_type)),
        // A referral to other nameservers.
        Err(NetError::Dns(DnsError::NoRecordsFound(nothing)))
            if nothing.ns.is_some() && nothing.soa.is_none() =>
        {
            Err(not_of_the_zone())
        }
        Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
        Err(NetError::Dns(DnsError::ResponseCode(code))) => Err(Unsaid::Useless(refusal(code))),
        Err(NetError::Timeout) => Err(Unsaid::Unreached(NOT_IN_TIME.to_owned())),
        // An answer came, which cannot be read.
        Err(
            error @ (NetError::Dns(_)
            | NetError::Proto(_)
            | NetError::Truncated
            | NetError::ForeignClassRecord { .. }),
        ) => Err(Unsaid::Useless(error.to_string())),
        Err(error) => Err(Unsaid::Unreached(error.to_string())),
    }
}

fn of_name(lookup: &Lookup, name: &Name, record_type: RecordType) -> Vec<RData> {
    let answers = lookup.answers().iter();
    answers
        .filter(|record| record.name == *name && record.record_type() == record_type)
        .map(|record| record.data.clone())
        .collect()
}

/// A text of a nameserver as it is shown: anybody may have written it.
fn told(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    escaped(text.chars().take(DNS_TXT_CHARACTERS_MAX))
}

/// As [`told`], with both ends of a text that is cut.
fn ends_told(text: &[u8]) -> String {
    const END: usize = DNS_TXT_CHARACTERS_MAX / 2;
    let characters: Vec<char> = String::from_utf8_lossy(text).chars().collect();
    match characters.as_slice() {
        whole if whole.len() <= 2 * END => escaped(whole.iter().copied()),
        cut => {
            let (head, tail) = (&cut[..END], &cut[cut.len() - END..]);
            let escaped = |end: &[char]| escaped(end.iter().copied());
            format!("{}...{}", escaped(head), escaped(tail))
        }
    }
}

fn escaped(characters: impl Iterator<Item = char>) -> String {
    characters.flat_map(char::escape_default).collect()
}

/// `name` without the dot at its end.
fn shown(name: &Name) -> String {
    let mut text = name.to_ascii().to_ascii_lowercase();
    if text.len() > 1 {
        text.truncate(text.trim_end_matches('.').len());
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_told_on_one_line_and_cut() {
        assert_eq!(told(b"a-b_C9"), "a-b_C9");
        assert_eq!(
            told(b"a\r\n\x1b[31m\"\xff"),
            "a\\r\\n\\u{1b}[31m\\\"\\u{fffd}"
        );
        assert_eq!(told(&[b'a'; 300]).len(), DNS_TXT_CHARACTERS_MAX);
    }

    #[test]
    fn a_long_record_of_a_key_is_told_by_its_two_ends() {
        let whole = format!("{}{}", "a".repeat(32), "b".repeat(32));
        assert_eq!(whole.len(), DNS_TXT_CHARACTERS_MAX);
        assert_eq!(ends_told(whole.as_bytes()), whole);
        let long = format!("{}x{}", "a".repeat(32), "b".repeat(32));
        let expected = format!("{}...{}", "a".repeat(32), "b".repeat(32));
        assert_eq!(ends_told(long.as_bytes()), expected);
    }

    #[test]
    fn the_key_of_a_record_is_padded_base64_whatever_its_spaces() {
        for (record, expected) in [
            ("v=DKIM1; p=QUJD", true),
            ("v=DKIM1;p = QU JD\t;t=s", true),
            ("p=QUI=", true),
            ("p=QQ= =", true),
            ("p=QUI", false),
            ("p=QQ=", false),
            ("p=QQ", false),
            ("p=Q-I=", false),
            ("p=Q===", false),
            ("v=DKIM1; np=QUJD", false),
        ] {
            assert_eq!(has_padded_base64(record.as_bytes()), expected, "{record}");
        }
    }

    /// The clock moves on once nothing else is to be done.
    #[tokio::test(start_paused = true)]
    async fn a_nameserver_that_is_not_done_at_the_deadline_is_named() {
        let deadline = sleep(Duration::from_secs(5)).deadline();
        let asked = ["ns1", "ns2"].map(|server| {
            let answer = async move {
                let long = if server == "ns1" { 4 } else { 6 };
                sleep(Duration::from_secs(long)).await;
                BTreeSet::from([ServerSays::Values(server)])
            };
            (server.to_owned(), answer)
        });
        let said = each_until(deadline, asked.into()).await;
        assert_eq!(sleep(Duration::ZERO).deadline(), deadline);
        let late = ServerSays::Silent(NOT_IN_TIME.to_owned());
        assert_eq!(said["ns1"], BTreeSet::from([ServerSays::Values("ns1")]));
        assert_eq!(said["ns2"], BTreeSet::from([late]));
    }

    #[test]
    fn a_name_is_shown_without_its_last_dot() {
        for (name, expected) in [("Ns1.Example.ORG.", "ns1.example.org"), (".", ".")] {
            assert_eq!(shown(&Name::from_ascii(name).expect("a name")), expected);
        }
    }
}
