//! The resolver against the zones of the end-to-end harness, which Knot
//! signs and serves.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_dns::{
    Absence, Answer, Dns, Found, RData, RecordType, Settings, TrustAnchor, Validation, rdata,
};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::RecordingAlerts;

/// The file with the DNSKEY records of `test.`.
const ANCHOR: &str = "TABELLARIUS_SIGNED_ZONE_ANCHOR";
/// The `resolv.conf` naming its nameserver.
const RESOLV_CONF: &str = "TABELLARIUS_SIGNED_ZONE_RESOLV_CONF";

fn path_in(variable: &str) -> PathBuf {
    let path = std::env::var_os(variable);
    path.unwrap_or_else(|| panic!("{variable} is not set: run sh tests/e2e/run.sh dns"))
        .into()
}

#[tokio::test]
#[ignore = "asks the nameserver of the harness: sh tests/e2e/run.sh dns"]
async fn the_signed_zones_are_told_apart() {
    let alerts = Arc::new(RecordingAlerts::default());
    let dns = Dns::new(Settings {
        resolv_conf: path_in(RESOLV_CONF),
        trust_anchor: TrustAnchor::read(&path_in(ANCHOR)).expect("the anchor"),
        alerts: Arc::clone(&alerts) as _,
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| {}),
    });
    assert_eq!(dns.check().await, Validation::Available);
    assert_eq!(alerts.raised(), []);

    let address = |last| Found::Records(vec![RData::A(rdata::A(Ipv4Addr::new(192, 0, 2, last)))]);
    let absent = Found::Absent(Absence::Name);
    for (name, expected) in [
        ("secure.test", Answer::Secure(address(10))),
        ("www.insecure.test", Answer::Insecure(address(20))),
        ("www.bogus.test", Answer::Bogus),
        ("absent.test", Answer::Secure(absent.clone())),
        ("moved.test", Answer::Secure(absent.clone())),
        ("www.former.test", Answer::Secure(address(40))),
        ("absent.insecure.test", Answer::Insecure(absent)),
    ] {
        let answer = dns.lookup(name, RecordType::A).await;
        println!("{name}: {answer:?}");
        assert_eq!(answer, expected, "{name}");
    }
}
