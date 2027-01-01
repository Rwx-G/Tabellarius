//! The DNS records of a Hosted domain (layer L2, FR-9): whether mail for it
//! reaches this server, and whether its host names lead here. And whether a
//! host is fit to send mail at all ([`preflight`], FR-2), and what follows from
//! it for the mail that leaves ([`outbound`], FR-41). And whether the records of
//! new DKIM keys are on every nameserver ([`dkim_records_lacking`], FR-40).
//!
//! # The addresses of the server
//!
//! They are those its mail host resolves to, not those of its interfaces,
//! which are private behind a translating router. The mail host is the one
//! name to get right: every other name has to agree with it. Nothing here
//! can tell that these addresses are the server's: the Administrator is
//! shown them. What is refused is an address no host outside reaches, and a
//! mail host that is an alias (RFC 2181, section 10.3).
//!
//! # Changed records
//!
//! An Administrator who corrects a record verifies the domain again at once.
//! So each verification starts from empty caches of its own. What the
//! nameservers of the host cache is out of reach.
//!
//! # What is not known
//!
//! A nameserver that does not answer says nothing about the records. Such a
//! check is neither passed nor failed, unless what did come is wrong whatever
//! the rest is: IPv4 and IPv6 addresses are compared apart. Signatures that
//! do not hold are a failure: a resolver that validates refuses the name, and
//! mail with it.

#![forbid(unsafe_code)]

mod dkim;
pub mod outbound;
pub mod preflight;
mod report;

#[cfg(test)]
mod outbound_tests;
#[cfg(test)]
mod preflight_tests;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tabellarius_dns::{Dns, OwnCaches};
use tabellarius_types::host::{DomainName, HostSet};
use tokio::task::JoinSet;

pub use dkim::{DkimRecordLacking, PublishedDkim, dkim_records_lacking, published_dkim_through};
pub use report::{Check, Dnssec, Outcome, RECORDS_NOT_VERIFIED, Report, Subject};
/// What a [`Lookup`] answers with.
pub use tabellarius_dns::{
    Absence, Answer, DkimProbe, DkimRecordFound, Found, PublishedText, RData, RecordType,
    ServerSays, ServerText, rdata,
};

/// The future of an [`Answer`].
pub type Answering<'a> = Pin<Box<dyn Future<Output = Answer> + Send + 'a>>;

/// What answers the questions of a verification, or of one look at the reverse
/// DNS of an address.
pub trait Lookup: Send + Sync {
    /// The `record_type` records of `name`, a complete name in ASCII form.
    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a>;
}

/// [`Dns`] itself is none: it answers from what it cached before.
impl Lookup for OwnCaches {
    fn lookup<'a>(&'a self, name: &'a str, record_type: RecordType) -> Answering<'a> {
        Box::pin(OwnCaches::lookup(self, name, record_type))
    }
}

/// Verifies Hosted domains.
#[derive(Clone)]
pub struct Verifier {
    begin: Arc<dyn Fn() -> Arc<dyn Lookup> + Send + Sync>,
}

/// The records asked for each host name.
const ADDRESS_TYPES: [RecordType; 2] = [RecordType::A, RecordType::AAAA];

impl Verifier {
    /// A verifier that asks the nameservers of `dns`, past its caches.
    pub fn of(dns: Arc<Dns>) -> Self {
        Self::new(move || Arc::new(dns.with_own_caches()))
    }

    /// A verifier that asks what `begin` gives, called once at the start of
    /// each verification.
    pub fn new(begin: impl Fn() -> Arc<dyn Lookup> + Send + Sync + 'static) -> Self {
        Self {
            begin: Arc::new(begin),
        }
    }

    /// Checks that mail for the Hosted domain `domain` comes to the mail host
    /// of `hosts`, that the mail host has addresses of its own, and that
    /// every name `hosts` has for the domain leads to the same addresses.
    ///
    /// The lookups run at once, so this takes as long as the slowest. They
    /// stop when the future is dropped.
    pub async fn verify(&self, hosts: &HostSet, domain: &DomainName) -> Report {
        let mail_host = hosts.mail_host();
        let names: Vec<&DomainName> = hosts
            .iter()
            .filter(|(_, host)| host.domain.as_ref() == Some(domain))
            .map(|(name, _)| name)
            .collect();

        let dns = (self.begin)();
        let mut asking = JoinSet::new();
        let mut ask = |name: &DomainName, record_type| {
            let (dns, name) = (Arc::clone(&dns), name.clone());
            asking.spawn(async move {
                let answer = dns.lookup(name.as_str(), record_type).await;
                (name, record_type, answer)
            });
        };
        ask(domain, RecordType::MX);
        ask(mail_host, RecordType::CNAME);
        for name in names.iter().copied().chain([mail_host]) {
            for record_type in ADDRESS_TYPES {
                ask(name, record_type);
            }
        }
        let mut answers = Answers(Vec::new());
        while let Some(answered) = asking.join_next().await {
            // One that died leaves its question without an answer.
            answers.0.extend(answered.ok());
        }

        let server = Addresses::new(&answers, mail_host);
        let mut checks = vec![
            report::mx(domain, mail_host, answers.get(domain, RecordType::MX)),
            report::mail_host(
                mail_host,
                &answers.get(mail_host, RecordType::CNAME),
                &server,
            ),
        ];
        checks.extend(names.into_iter().map(|name| {
            let addresses = Addresses::new(&answers, name);
            report::host_name(name, &addresses, mail_host, &server)
        }));
        Report { checks }
    }
}

/// The answers to the questions of a verification.
struct Answers(Vec<(DomainName, RecordType, Answer)>);

impl Answers {
    fn get(&self, name: &DomainName, record_type: RecordType) -> Answer {
        self.0
            .iter()
            .find(|(asked, of_type, _)| asked == name && *of_type == record_type)
            .map_or_else(
                || Answer::Unavailable {
                    reason: "the lookup did not come to its end".to_owned(),
                },
                |(_, _, answer)| answer.clone(),
            )
    }
}

/// What the DNS answered about the addresses of a name.
struct Addresses {
    /// The answer for each of [`ADDRESS_TYPES`], in that order.
    families: [Answer; ADDRESS_TYPES.len()],
}

impl Addresses {
    fn new(answers: &Answers, name: &DomainName) -> Self {
        Self {
            families: ADDRESS_TYPES.map(|record_type| answers.get(name, record_type)),
        }
    }
}
