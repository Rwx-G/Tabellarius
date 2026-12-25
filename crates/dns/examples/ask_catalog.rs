//! Asks each reputation service of the catalog about its own test entries,
//! through the nameservers of this host, and says what came. It is for the
//! maintainer who reads the terms and the codes again
//! (docs/operations/reputation-services.md): no test and no tier runs it,
//! for it asks the real services.
//!
//! ```sh
//! cargo run -p tabellarius-dns --example ask_catalog
//! ```

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use tabellarius_dns::{Dns, Settings, TestResult, TrustAnchor, Validation};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::egress::reputation::Service;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let dns = Dns::new(Settings {
        resolv_conf: PathBuf::from("/etc/resolv.conf"),
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(RecordingAlerts::default()),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| ()),
    });
    if let Validation::Unavailable { reason } = dns.check().await {
        println!("DNSSEC validation is unavailable: {reason}");
    }
    let mut all_passed = true;
    for service in Service::CATALOG {
        for (asked, _) in service.asked {
            let name = service.name();
            match dns.test_reputation(service, None, *asked).await {
                Some(result) => {
                    all_passed &= result == TestResult::Passed;
                    println!("{name}, {asked}: {result}");
                }
                None => println!("{name}, {asked}: not asked, it needs a key"),
            }
        }
    }
    if all_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
