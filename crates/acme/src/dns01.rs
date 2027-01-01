//! The DNS-01 challenge (RFC 8555, section 8.4), whose record a person
//! publishes: what it is, and which nameservers have it.

use std::pin::Pin;
use std::sync::Arc;

use tabellarius_dns::{Dns, PublishedText, ServerSays};
use tabellarius_types::limits::{ACME_RECORD_SERVERS_TOLD_MAX, ACME_RECORD_TOLD_MAX_CHARS};

use crate::DnsRecord;

/// The label the record of a name is under.
pub(crate) const RECORD_LABEL: &str = "_acme-challenge";

/// The values named one by one for a nameserver.
const VALUES_TOLD_MAX: usize = 3;

type Asking = Pin<Box<dyn Future<Output = Result<PublishedText, String>> + Send>>;

/// Finds what each authoritative nameserver has at a name, where a value is
/// looked for, or says why they are not known.
pub type Published = Arc<dyn Fn(String, String) -> Asking + Send + Sync>;

/// What `dns` finds, asking each nameserver by itself.
pub fn published_through(dns: Arc<Dns>) -> Published {
    Arc::new(move |name, value| {
        let dns = Arc::clone(&dns);
        Box::pin(async move { dns.published_text(&name, &value).await })
    })
}

impl DnsRecord {
    /// The name it is at.
    pub fn name(&self) -> String {
        format!("{RECORD_LABEL}.{}", self.host)
    }

    /// It as the line of a zone file, to paste as it is.
    pub fn line(&self) -> String {
        format!("{}. 300 IN TXT \"{}\"", self.name(), self.value)
    }

    /// What `published` lacks for the certification authority to find it,
    /// whichever nameserver it asks: nothing when each of them has it. One
    /// that has other values as well does.
    pub(crate) fn lacks(&self, published: &Result<PublishedText, String>) -> Vec<String> {
        let published = match published {
            Ok(published) => published,
            Err(reason) => return vec![short(reason)],
        };
        let lacking = published.servers.iter().filter_map(|server| {
            let found = match &server.says {
                ServerSays::Values(values) if values.contains(&self.value) => return None,
                ServerSays::Values(values) if values.is_empty() => "has no such record".to_owned(),
                ServerSays::Values(values) => {
                    let told = values.iter().take(VALUES_TOLD_MAX);
                    let told: Vec<_> = told.map(|value| format!("\"{value}\"")).collect();
                    let more = more_than(told.len(), values.len());
                    format!("has {}{more} instead", told.join(", "))
                }
                ServerSays::Alias(target) => {
                    format!("has an alias, which not every nameserver is known to have: {target}")
                }
                ServerSays::Silent(reason) => format!("gives no answer: {reason}"),
            };
            Some(short(&format!("{} {found}", server.server)))
        });
        let mut lacking: Vec<_> = lacking.collect();
        let more = more_than(ACME_RECORD_SERVERS_TOLD_MAX, lacking.len());
        if !more.is_empty() {
            lacking.truncate(ACME_RECORD_SERVERS_TOLD_MAX);
            lacking.push(format!("the same goes for others,{more}"));
        }
        if published.servers.is_empty() {
            lacking.push("its zone has no nameserver".to_owned());
        }
        lacking
    }
}

/// As much of `text`, which somebody else wrote some of, as is told.
fn short(text: &str) -> String {
    text.chars().take(ACME_RECORD_TOLD_MAX_CHARS).collect()
}

fn more_than(told: usize, all: usize) -> String {
    match all.saturating_sub(told) {
        0 => String::new(),
        more => format!(" and {more} more"),
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_dns::ServerText;

    use super::*;

    fn record() -> DnsRecord {
        DnsRecord {
            host: "imap.example.org".to_owned(),
            value: "new".to_owned(),
        }
    }

    fn values(values: &[&str]) -> ServerSays {
        ServerSays::Values(values.iter().map(|&value| value.to_owned()).collect())
    }

    fn lacking(says: impl IntoIterator<Item = ServerSays>) -> Vec<String> {
        let servers = says.into_iter().enumerate().map(|(at, says)| ServerText {
            server: format!("ns{at}.example.org"),
            says,
        });
        record().lacks(&Ok(PublishedText {
            name: record().name(),
            servers: servers.collect(),
        }))
    }

    #[test]
    fn a_record_is_told_as_the_line_of_a_zone_file() {
        assert_eq!(
            record().line(),
            "_acme-challenge.imap.example.org. 300 IN TXT \"new\""
        );
    }

    #[test]
    fn every_nameserver_must_have_the_value_whatever_else_it_has() {
        assert_eq!(
            lacking([values(&["new"]), values(&["new", "old"])]),
            [""; 0]
        );
        assert_eq!(
            lacking([
                values(&["new"]),
                values(&[]),
                values(&["old"]),
                ServerSays::Silent("a timeout".to_owned()),
                ServerSays::Alias("x.example.net".to_owned()),
            ]),
            [
                "ns1.example.org has no such record",
                "ns2.example.org has \"old\" instead",
                "ns3.example.org gives no answer: a timeout",
                "ns4.example.org has an alias, which not every nameserver is known to have: x.example.net",
            ]
        );
        assert_eq!(lacking([]).len(), 1, "no nameserver has it");
        assert_eq!(record().lacks(&Err("no zone".to_owned())), ["no zone"]);
    }

    #[test]
    fn what_is_told_of_the_nameservers_is_bounded() {
        let many = values(&["a", "b", "c", "d", "e"]);
        let told = lacking(vec![many; ACME_RECORD_SERVERS_TOLD_MAX + 3]);
        assert_eq!(told.len(), ACME_RECORD_SERVERS_TOLD_MAX + 1);
        assert!(told[0].ends_with("has \"a\", \"b\", \"c\" and 2 more instead"));
        assert!(told[ACME_RECORD_SERVERS_TOLD_MAX].contains("3 more"));
        let long = "x".repeat(2 * ACME_RECORD_TOLD_MAX_CHARS);
        let told = lacking([values(&[&long])]);
        assert_eq!(told[0].chars().count(), ACME_RECORD_TOLD_MAX_CHARS);
    }
}
