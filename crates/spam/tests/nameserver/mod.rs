//! A nameserver whose owner means harm, over UDP and TCP, and the memory of the
//! process that asks it.

#[path = "../../../types/tests/support/memory.rs"]
mod memory;
#[path = "../../../dns/tests/support/sockets.rs"]
mod sockets;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub use memory::private_memory;
use tabellarius_dns::{Dns, Settings, TrustAnchor};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::limits::{DNS_ANSWER_RECORDS_MAX, DNS_UDP_ANSWER_MAX_BYTES};

pub const TXT: u8 = 16;

/// What it says of a name, in labels, and of a type.
type Zone = fn(&[String], u8) -> Says;

pub enum Says {
    Nothing,
    /// There is no such record.
    Absent,
    /// The data of its records.
    Records(Vec<Vec<u8>>),
    /// As many mail exchangers of other names, as long as names may be, as one
    /// answer may have. Whether an alias leads there has to be asked.
    ForOthers,
}

/// The data of a record of `text`.
pub fn text(text: &str) -> Vec<u8> {
    let strings = text.as_bytes().chunks(255);
    strings
        .flat_map(|string| [&[string.len() as u8], string].concat())
        .collect()
}

fn answer(query: &[u8], zone: Zone, is_tcp: bool) -> Option<Vec<u8>> {
    let (mut labels, mut at) = (Vec::new(), 12);
    while query[at] != 0 {
        let end = at + 1 + usize::from(query[at]);
        labels.push(String::from_utf8_lossy(&query[at + 1..end]).to_lowercase());
        at = end;
    }
    let (kind, end) = (query[at + 2], at + 5);
    let mut answer = query[..end].to_vec();
    answer[2] |= 0x80;
    answer[3] = 0x80;
    answer[6..12].fill(0);
    // A record of the name at `owner`, kept for no time.
    let record = |owner: u16, data: &[u8]| {
        let fixed = [0, kind, 0, 1, 0, 0, 0, 0];
        let length = (data.len() as u16).to_be_bytes();
        let owner = (0xc000 | owner).to_be_bytes();
        [&owner, &fixed[..], &length, data].concat()
    };
    let records = match zone(&labels, kind) {
        Says::Nothing => return None,
        Says::Absent => Vec::new(),
        Says::Records(all) => all.iter().map(|data| record(12, data)).collect(),
        Says::ForOthers => {
            let long = [&[60][..], &[b'n'; 60]].concat().repeat(4);
            let first = record(12, &[&[0, 1], &long[..], &[0]].concat());
            // Its name comes after its fixed fields and its preference.
            let at = (end + 12 + 2) as u16;
            let [high, low] = (0xc000 | at).to_be_bytes();
            let others = (1..DNS_ANSWER_RECORDS_MAX as u16)
                .map(|number| record(at, &[&number.to_be_bytes()[..], &[high, low]].concat()));
            std::iter::once(first).chain(others).collect()
        }
    };
    let whole = [&answer[..], &records.concat()].concat();
    if !is_tcp && whole.len() > usize::from(DNS_UDP_ANSWER_MAX_BYTES) {
        // To be asked for over TCP.
        answer[2] |= 2;
        return Some(answer);
    }
    answer = whole;
    answer[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    Some(answer)
}

/// The resolver of the server, which asks a nameserver on `address` that says what
/// `zone` does.
pub async fn resolver(address: Ipv4Addr, zone: Zone) -> Arc<Dns> {
    sockets::serve(address, move |query, is_tcp| answer(query, zone, is_tcp));
    let name = format!("tabellarius-nameserver-{}.conf", std::process::id());
    let resolv_conf = std::env::temp_dir().join(name);
    std::fs::write(&resolv_conf, format!("nameserver {}\n", address)).expect("written");
    let dns = Dns::new(Settings {
        resolv_conf,
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| ()),
    });
    dns.check().await;
    Arc::new(dns)
}

/// The most private memory the process has within `time` of the start of `work`.
pub async fn most_held(time: Duration, work: impl FnOnce()) -> u64 {
    let is_over = Arc::new(AtomicBool::new(false));
    let watcher = std::thread::spawn({
        let is_over = Arc::clone(&is_over);
        move || {
            let mut most = 0;
            while !is_over.load(Ordering::Relaxed) {
                most = most.max(private_memory());
                std::thread::sleep(Duration::from_millis(1));
            }
            most
        }
    });
    work();
    tokio::time::sleep(time).await;
    is_over.store(true, Ordering::Relaxed);
    watcher.join().expect("watched")
}
