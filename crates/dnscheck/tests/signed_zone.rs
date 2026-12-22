//! Verifications of domains in the zones of the end-to-end harness, which
//! Knot signs and serves.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_dns::{Dns, Settings, TrustAnchor, Validation};
use tabellarius_dnscheck::{Dnssec, Outcome, Subject, Verifier};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::host::{DomainName, HostSet};

/// The file with the DNSKEY records of `test.`.
const ANCHOR: &str = "TABELLARIUS_SIGNED_ZONE_ANCHOR";
/// The `resolv.conf` naming its nameserver.
const RESOLV_CONF: &str = "TABELLARIUS_SIGNED_ZONE_RESOLV_CONF";

const MAIL_HOST: &str = "mail.test";
/// The client host name the zone of `hosted.test` has.
const CLIENT: &str = "imap.hosted.test";

fn path_in(variable: &str) -> PathBuf {
    let path = std::env::var_os(variable);
    path.unwrap_or_else(|| panic!("{variable} is not set: run sh tests/e2e/run.sh dns"))
        .into()
}

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

#[tokio::test]
#[ignore = "asks the nameserver of the harness: sh tests/e2e/run.sh dns"]
async fn each_domain_of_the_signed_zones_is_verified_for_what_it_holds() {
    let dns = Dns::new(Settings {
        resolv_conf: path_in(RESOLV_CONF),
        trust_anchor: TrustAnchor::read(&path_in(ANCHOR)).expect("the anchor"),
        alerts: Arc::new(RecordingAlerts::default()),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| {}),
    });
    assert_eq!(dns.check().await, Validation::Available);
    let verifier = Verifier::of(Arc::new(dns));

    let mut hosts = HostSet::new(name(MAIL_HOST)).expect("short enough");
    for (domain, clients) in [
        ("hosted.test", vec![name(CLIENT)]),
        ("astray.test", Vec::new()),
        ("nomail.test", Vec::new()),
        ("insecure.test", Vec::new()),
        ("bogus.test", Vec::new()),
    ] {
        hosts
            .add_domain(&name(domain), &clients.into_iter().collect())
            .expect("short enough");
    }

    // For each check, the name, whether it passed and its DNSSEC state.
    let secure = |name, passed| (name, passed, Dnssec::Secure);
    let mail_host = secure(MAIL_HOST, true);
    for (domain, expected) in [
        (
            "hosted.test",
            vec![
                secure("hosted.test", true),
                mail_host,
                secure("autoconfig.hosted.test", true),
                secure(CLIENT, true),
                secure("mta-sts.hosted.test", true),
            ],
        ),
        (
            "astray.test",
            vec![
                secure("astray.test", false),
                mail_host,
                secure("autoconfig.astray.test", false),
                secure("mta-sts.astray.test", false),
            ],
        ),
        (
            "nomail.test",
            vec![
                secure("nomail.test", false),
                mail_host,
                secure("autoconfig.nomail.test", true),
                secure("mta-sts.nomail.test", true),
            ],
        ),
        (
            "insecure.test",
            vec![
                ("insecure.test", true, Dnssec::Insecure),
                mail_host,
                ("autoconfig.insecure.test", true, Dnssec::Insecure),
                ("mta-sts.insecure.test", true, Dnssec::Insecure),
            ],
        ),
        (
            "bogus.test",
            vec![
                ("bogus.test", false, Dnssec::Bogus),
                mail_host,
                ("autoconfig.bogus.test", false, Dnssec::Bogus),
                ("mta-sts.bogus.test", false, Dnssec::Bogus),
            ],
        ),
    ] {
        let report = verifier.verify(&hosts, &name(domain)).await;
        println!("{domain}: {report:#?}");
        let found: Vec<(&str, bool, Dnssec)> = report
            .checks
            .iter()
            .map(|check| {
                let passed = match check.outcome {
                    Outcome::Passed { .. } => true,
                    Outcome::Failed { .. } => false,
                    Outcome::NotKnown { .. } => panic!("{domain}: no answer: {check:?}"),
                };
                (check.name.as_str(), passed, check.dnssec)
            })
            .collect();
        assert_eq!(found, expected, "{domain}");
        assert_eq!(
            report.passed(),
            expected.iter().all(|(_, passed, _)| *passed),
            "{domain}"
        );
    }

    // The same server under a name that is an alias.
    let mut hosts = HostSet::new(name("autoconfig.hosted.test")).expect("short enough");
    let domain = name("nomail.test");
    hosts.add_domain(&domain, &[].into()).expect("short enough");
    let report = verifier.verify(&hosts, &domain).await;
    let mail_host = report
        .checks
        .iter()
        .find(|check| check.subject == Subject::MailHost)
        .expect("checked");
    let Outcome::Failed { found, .. } = &mail_host.outcome else {
        panic!("{mail_host:?}")
    };
    assert!(found.contains("CNAME mail.test."), "{found}");
}
