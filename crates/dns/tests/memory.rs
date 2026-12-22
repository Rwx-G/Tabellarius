//! What the caches of the resolver take, against what is counted for them:
//! alone in its process, whose memory it measures.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use support::Nameserver;
use tabellarius_dns::{Answer, RecordType, Validation};
use tabellarius_types::limits::DNS_CACHE_BYTES;

/// The private memory of this process, in bytes.
fn private_memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
    1_024
        * kib
            .expect("a size")
            .trim()
            .parse::<u64>()
            .expect("a number")
}

#[tokio::test]
async fn the_caches_take_less_than_what_is_counted() {
    const ZONES: usize = 250;
    // What the first lookups take once and for all is not in the caches.
    const WARM_UP: usize = 20;
    let server = Nameserver::start_with_zones(ZONES).await;
    let latest = Arc::new(AtomicU64::new(0));
    let (dns, _, _) = server.resolver_reporting(Box::new({
        let latest = Arc::clone(&latest);
        move |bytes| latest.store(bytes, Ordering::Relaxed)
    }));
    assert_eq!(dns.check().await, Validation::Available);

    let addresses = (0..ZONES).map(|zone| format!("www.z{zone}.test"));
    // Then as many names of one zone, each absence with its proof.
    let absent = (0..ZONES).map(|name| format!("n{name}.test"));
    let mut start = (0, 0);
    let mut highest = 0;
    let mut replaced = 0;
    for (number, name) in addresses.chain(absent).enumerate() {
        let before = latest.load(Ordering::Relaxed);
        let answer = dns.lookup(&name, RecordType::A).await;
        assert!(matches!(answer, Answer::Secure(_)), "{name}: {answer:?}");
        let counted = latest.load(Ordering::Relaxed);
        if number + 1 == WARM_UP {
            start = (private_memory(), counted);
        }
        if number < WARM_UP {
            continue;
        }
        // A replaced resolver gives its memory back to the next.
        replaced += u32::from(counted < before);
        highest = highest.max(counted);
        let held = private_memory().saturating_sub(start.0);
        if (number + 1) % 25 == 0 {
            println!("{}: {held} bytes held, {counted} counted", number + 1);
        }
        assert!(
            held <= highest - start.1,
            "{name}: {held} bytes held, {highest} counted at most"
        );
    }
    assert!(replaced > 0);
    assert!(highest <= DNS_CACHE_BYTES, "{highest}");
}
