//! The delivery under DANE to the Postfix of the end-to-end harness, by the zones
//! that Knot signs and serves (story 5.7b). The release binary trusts the keys of
//! the root zone alone, so the worker runs here, with the key of `test.`.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use peers::Stage;
use tabellarius_dns::{Dns, Settings, TrustAnchor, Validation};
use tabellarius_fetch::{Fetcher, Policies};
use tabellarius_queue::{
    Answer, AppliedPolicy, DeliveryStatus, MtaStsPolicies, OwnCause, TlsFailureKind,
};
use tabellarius_smtp::outbound::{Internet, KeptInQueue};
use tabellarius_tls::{ClientTls, PolicyText, SharedAnchors};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::NoAlerts;

/// The file with the DNSKEY records of `test.`.
const ANCHOR: &str = "TABELLARIUS_SIGNED_ZONE_ANCHOR";
/// The `resolv.conf` naming its nameserver.
const RESOLV_CONF: &str = "TABELLARIUS_SIGNED_ZONE_RESOLV_CONF";

/// What decides over the mail of a domain, and is recorded.
#[derive(Debug, PartialEq)]
enum Held {
    /// DANE, with the records of this host.
    Dane(&'static str),
    MtaSts,
}

fn path_in(variable: &str) -> PathBuf {
    let path = std::env::var_os(variable);
    path.unwrap_or_else(|| panic!("{variable} is not set: run sh tests/e2e/run.sh dns"))
        .into()
}

#[tokio::test]
#[ignore = "sends to the mail servers of the harness: sh tests/e2e/run.sh dns"]
async fn mail_goes_by_the_records_of_signed_zones() {
    let mut stage = Stage::open("signed-zone").await;
    let clock = || Arc::new(SystemClock);
    let dns = Arc::new(Dns::new(Settings {
        resolv_conf: path_in(RESOLV_CONF),
        trust_anchor: TrustAnchor::read(&path_in(ANCHOR)).expect("the anchor"),
        alerts: Arc::new(NoAlerts),
        clock: clock(),
        cache_usage: Box::new(|_| ()),
    }));
    assert_eq!(dns.check().await, Validation::Available);
    let tls = ClientTls::new(Arc::new(PolicyText::default), clock());
    let kept = KeptInQueue::new(
        Arc::clone(&stage.scratch.store),
        Arc::new(MtaStsPolicies::default()),
    );
    let fetcher = Fetcher::new(Arc::clone(&dns), tls);
    let policies = Policies::new(Arc::clone(&dns), fetcher, Arc::new(kept), clock());
    let internet = Internet::new(dns, policies, SharedAnchors::of_system(clock()));
    stage.deliver_over(internet, Duration::from_secs(60));

    use Held::{Dane, MtaSts};
    let mismatch = Some((OwnCause::DaneUnmet, TlsFailureKind::CertificateNotTrusted));
    let untold = Some((OwnCause::DaneUnknown, TlsFailureKind::DnssecInvalid));
    let not_named = Some((OwnCause::MtaStsUnmet, TlsFailureKind::ValidationFailure));
    // What they are is told in tests/e2e/dns/test.zone.
    let cases = [
        ("by-key.test", Dane("mx.by-key.test"), None),
        ("by-authority.test", Dane("mx.by-authority.test"), None),
        // Its policy does not name the server, and is not asked for.
        ("both.test", Dane("mx.by-key.test"), None),
        ("mismatched.test", Dane("mx.mismatched.test"), mismatch),
        ("blocked.test", Dane("dane-lost.test"), untold),
        ("unproven.test", Dane("dane-bogus.test"), untold),
        ("forged.insecure.test", MtaSts, not_named),
        // Its server has no records.
        ("enforced.test", MtaSts, None),
    ];
    let mut queued = Vec::new();
    for (domain, ..) in &cases {
        let to = format!("user01@{domain}");
        queued.push(
            stage
                .send(
                    &[&to],
                    "From: shop@example.org\r\nSubject: hello\r\n\r\nhello\r\n",
                )
                .await,
        );
    }
    for ((domain, held, waits), number) in cases.into_iter().zip(queued) {
        let record = stage.tried(number).await;
        let attempt = stage.addresses(number, 1).await.remove(0);
        println!("{domain}: {:?} {:?}", record.status, attempt.detail);
        let status = match waits {
            None => DeliveryStatus::Delivered,
            Some(_) => DeliveryStatus::Deferred,
        };
        assert_eq!(record.status, status, "{domain}");
        let failure = attempt.detail.failure.as_ref().map(|failure| failure.kind);
        assert_eq!(failure, waits.map(|(_, kind)| kind), "{domain}");
        if let Some((cause, _)) = waits {
            let answers = record.events.iter().rev();
            let mut answers = answers.filter_map(|event| event.detail.answer.as_ref());
            assert_eq!(answers.next(), Some(&Answer::Own(cause)), "{domain}");
        }
        match (&attempt.detail.policy, held) {
            (AppliedPolicy::Dane { base, .. }, Dane(host)) => assert_eq!(base, host, "{domain}"),
            (AppliedPolicy::MtaSts { domain: of, .. }, MtaSts) => assert_eq!(of, domain),
            (policy, held) => panic!("{domain}: {policy:?} for {held:?}"),
        }
    }

    // A zone that does not validate has no servers anybody could believe.
    let number = stage
        .send(
            &["user01@bogus.test"],
            "From: shop@example.org\r\nSubject: hello\r\n\r\n",
        )
        .await;
    let record = stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Deferred, "{record:?}");
    stage.stop().await;
}
