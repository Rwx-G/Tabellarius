//! Whether the records of new DKIM keys are published (FR-40): until each
//! authoritative nameserver of the domain has them, a receiver may find none for
//! what the keys sign.

use std::pin::Pin;
use std::sync::Arc;

use tabellarius_dns::{DkimProbe, DkimRecordFound, Dns, PublishedText, ServerSays};
use tabellarius_types::limits::{DKIM_RECORD_SERVERS_TOLD_MAX, DKIM_RECORD_TOLD_MAX_CHARS};
use tokio::task::JoinSet;

type Found = Result<PublishedText<DkimRecordFound>, String>;

/// Finds what each authoritative nameserver has at a name for the key that made
/// a probe, or says why they are not known.
pub type PublishedDkim<P = DkimProbe> =
    Arc<dyn Fn(String, P) -> Pin<Box<dyn Future<Output = Found> + Send>> + Send + Sync>;

/// What `dns` finds, asking each nameserver by itself.
pub fn published_dkim_through(dns: Arc<Dns>) -> PublishedDkim {
    Arc::new(move |name, probe| {
        let dns = Arc::clone(&dns);
        Box::pin(async move { dns.published_dkim_record(&name, probe).await })
    })
}

/// A record that is not right on every nameserver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimRecordLacking {
    /// Its name.
    pub name: String,
    /// What each nameserver that has it wrong has instead, or why it is not
    /// known. There is one line at least.
    pub servers: Vec<String>,
}

/// Which of `records`, each a name and what its key made a probe of, `published`
/// does not find right everywhere, in their order: none when all the keys can
/// sign. They are looked for at once.
pub async fn dkim_records_lacking<P: Send + 'static>(
    published: &PublishedDkim<P>,
    records: Vec<(String, P)>,
) -> Vec<DkimRecordLacking> {
    let mut lacking: Vec<_> = records
        .iter()
        .map(|(name, _)| DkimRecordLacking {
            name: name.clone(),
            servers: vec!["the lookup did not come to its end".to_owned()],
        })
        .collect();
    let mut asking = JoinSet::new();
    for (at, (name, probe)) in records.into_iter().enumerate() {
        let asked = published(name, probe);
        asking.spawn(async move { (at, lacks(&asked.await)) });
    }
    while let Some(answered) = asking.join_next().await {
        // One that died leaves its record as not looked for.
        if let Ok((at, servers)) = answered {
            lacking[at].servers = servers;
        }
    }
    lacking.retain(|record| !record.servers.is_empty());
    lacking
}

/// What is wrong with what was `found`, nameserver by nameserver.
fn lacks(found: &Found) -> Vec<String> {
    let published = match found {
        Ok(published) => published,
        Err(reason) => return vec![short(reason)],
    };
    if published.servers.is_empty() {
        return vec!["its zone has no nameserver".to_owned()];
    }
    let mut lacking = Vec::new();
    for server in &published.servers {
        let says = match &server.says {
            ServerSays::Values(DkimRecordFound::Right) => continue,
            ServerSays::Values(DkimRecordFound::Missing) => "has no such record".to_owned(),
            ServerSays::Values(DkimRecordFound::Several(count)) => {
                format!("has {count} TXT records there, and there must be one")
            }
            ServerSays::Values(DkimRecordFound::Wrong { problem, text }) => {
                format!("has a wrong record, {problem}: \"{text}\"")
            }
            ServerSays::Alias(target) => {
                format!("has an alias, which not every nameserver is known to have: {target}")
            }
            ServerSays::Silent(reason) => format!("gives no answer: {reason}"),
        };
        lacking.push(short(&format!("{} {says}", server.server)));
    }
    let more = lacking.len().saturating_sub(DKIM_RECORD_SERVERS_TOLD_MAX);
    if more > 0 {
        lacking.truncate(DKIM_RECORD_SERVERS_TOLD_MAX);
        lacking.push(format!("and {more} more"));
    }
    lacking
}

/// As much of `text`, which somebody else wrote some of, as is told.
fn short(text: &str) -> String {
    text.chars().take(DKIM_RECORD_TOLD_MAX_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use tabellarius_dns::ServerText;
    use tabellarius_types::limits::{DNS_TXT_CHARACTERS_MAX, DOMAIN_NAME_MAX_BYTES};

    use super::*;

    const RIGHT: ServerSays<DkimRecordFound> = ServerSays::Values(DkimRecordFound::Right);

    fn found(says: impl IntoIterator<Item = ServerSays<DkimRecordFound>>) -> Found {
        let servers = says.into_iter().enumerate().map(|(at, says)| ServerText {
            server: format!("ns{at}.example.org"),
            says,
        });
        Ok(PublishedText {
            name: "s1._domainkey.example.org".to_owned(),
            servers: servers.collect(),
        })
    }

    #[test]
    fn every_nameserver_must_have_the_one_right_record() {
        assert_eq!(lacks(&found([RIGHT, RIGHT])), [""; 0]);
        let wrong = DkimRecordFound::Wrong {
            problem: "it is no record of a DKIM key",
            text: "v=spf1".to_owned(),
        };
        assert_eq!(
            lacks(&found([
                RIGHT,
                ServerSays::Values(DkimRecordFound::Missing),
                ServerSays::Values(DkimRecordFound::Several(2)),
                ServerSays::Values(wrong),
                ServerSays::Alias("x.example.net".to_owned()),
                ServerSays::Silent("a timeout".to_owned()),
            ])),
            [
                "ns1.example.org has no such record",
                "ns2.example.org has 2 TXT records there, and there must be one",
                "ns3.example.org has a wrong record, it is no record of a DKIM key: \"v=spf1\"",
                "ns4.example.org has an alias, which not every nameserver is known to have: x.example.net",
                "ns5.example.org gives no answer: a timeout",
            ]
        );
        assert_eq!(lacks(&found([])).len(), 1, "no nameserver has it");
        assert_eq!(lacks(&Err("no zone".to_owned())), ["no zone"]);
    }

    #[test]
    fn what_is_wrong_is_told_however_long_the_rest_is() {
        let long = "x".repeat(DOMAIN_NAME_MAX_BYTES);
        let problem = "its h= does not allow SHA-256, which the server signs with";
        let text = "\\u{1b}".repeat(DNS_TXT_CHARACTERS_MAX);
        for (says, expected) in [
            (
                ServerSays::Values(DkimRecordFound::Wrong { problem, text }),
                problem,
            ),
            (ServerSays::Alias(long.clone()), "is known to have"),
        ] {
            let found = PublishedText {
                name: "s1._domainkey.example.org".to_owned(),
                servers: vec![ServerText {
                    server: long.clone(),
                    says,
                }],
            };
            let told = lacks(&Ok(found));
            assert_eq!(told[0].chars().count(), DKIM_RECORD_TOLD_MAX_CHARS);
            assert!(told[0].contains(expected), "{told:?}");
        }
    }

    #[test]
    fn what_is_told_of_the_nameservers_is_bounded() {
        let missing = ServerSays::Values(DkimRecordFound::Missing);
        let told = lacks(&found(vec![missing; DKIM_RECORD_SERVERS_TOLD_MAX + 3]));
        assert_eq!(told.len(), DKIM_RECORD_SERVERS_TOLD_MAX + 1);
        assert_eq!(told[DKIM_RECORD_SERVERS_TOLD_MAX], "and 3 more");
        let long = "x".repeat(2 * DKIM_RECORD_TOLD_MAX_CHARS);
        for told in [
            lacks(&Err(long.clone())),
            lacks(&found([ServerSays::Silent(long)])),
        ] {
            assert_eq!(told[0].chars().count(), DKIM_RECORD_TOLD_MAX_CHARS);
        }
    }

    #[tokio::test]
    async fn the_records_that_lack_are_told_in_their_order() {
        #[derive(Clone, Copy)]
        enum Is {
            Right,
            Missing,
            Dying,
        }
        let published: PublishedDkim<Is> = Arc::new(|_, is| {
            Box::pin(async move {
                match is {
                    Is::Right => found([RIGHT]),
                    Is::Missing => found([ServerSays::Values(DkimRecordFound::Missing)]),
                    Is::Dying => panic!("as a defect would"),
                }
            })
        });
        let asked = [("a", Is::Missing), ("b", Is::Right), ("c", Is::Dying)];
        let records = asked.map(|(name, is)| (name.to_owned(), is)).to_vec();
        let lacking = dkim_records_lacking(&published, records).await;
        let told: Vec<_> = lacking
            .iter()
            .map(|record| (record.name.as_str(), record.servers.concat()))
            .collect();
        assert_eq!(
            told[0],
            ("a", "ns0.example.org has no such record".to_owned())
        );
        assert_eq!((told.len(), told[1].0), (2, "c"));
        assert!(told[1].1.contains("did not come to its end"));
        let right = vec![("b".to_owned(), Is::Right)];
        assert_eq!(dkim_records_lacking(&published, right).await, []);
    }
}
