//! What the messages for several accounts hold in memory while they wait and
//! while they are recorded, against what is reserved for them: alone in its
//! process, whose memory it measures.

#![forbid(unsafe_code)]

use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use tabellarius_delivery::{Delivery, Destination, Receipt, ReceivedMail, Reception};
use tabellarius_queue::{Envelope, Notify, OriginalRecipient, Recipient, Target};
use tabellarius_spam::Refusals;
use tabellarius_types::SystemClock;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ALIAS_TARGETS_MAX, INBOUND_ACCEPTED_AT_ONCE, INBOUND_ADDRESS_MAX_BYTES,
    INBOUND_ENVELOPE_ID_MAX_BYTES, INBOUND_HELLO_MAX_BYTES, INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES,
    INBOUND_RECEIVED_LINES_MAX, INBOUND_RECIPIENTS_MAX, INBOUND_RECORDINGS_BYTES,
    INBOUND_TARGETS_MAX, TRACE_LINE_MAX_BYTES,
};
use tabellarius_types::peer::OriginalClient;
use tokio::task::JoinSet;

#[expect(dead_code, reason = "the other tests use the rest")]
mod support;

const TEXT: &[u8] = b"Subject: Hello\r\n\r\nAt noon\r\n";

/// The private memory of this process, in bytes.
fn private_memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
    let kib = kib.expect("a size").trim().parse::<u64>();
    1_024 * kib.expect("a number")
}

/// Holds every text that is being recorded until it opens, and counts the
/// readers that came to it.
#[derive(Default)]
struct Gate {
    is_open: Mutex<bool>,
    opened: Condvar,
    came: AtomicUsize,
}

impl Gate {
    fn open(&self) {
        *self.is_open.lock().expect("no panic") = true;
        self.opened.notify_all();
    }

    fn came(&self) -> usize {
        self.came.load(Ordering::Relaxed)
    }
}

struct Gated {
    gate: Arc<Gate>,
    text: Cursor<&'static [u8]>,
    /// Whether it is read to be recorded: it was judged before.
    is_recorded: bool,
}

impl Read for Gated {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.is_recorded && self.text.position() == 0 {
            self.gate.came.fetch_add(1, Ordering::Relaxed);
            let is_open = self.gate.is_open.lock().expect("no panic");
            let is_open = self.gate.opened.wait_while(is_open, |is_open| !*is_open);
            drop(is_open.expect("no panic"));
        }
        self.text.read(buffer)
    }
}

/// The message that takes most: every value is as long as a record takes it,
/// and each recipient has a tag and leads to as many accounts as an Alias may,
/// all of them others. Only `account` exists.
fn largest(
    account: AccountId,
    gate: &Arc<Gate>,
) -> ReceivedMail<impl Fn() -> Gated + Send + 'static> {
    let recipient = Recipient {
        address: "r".repeat(INBOUND_ADDRESS_MAX_BYTES),
        notify: Some(Notify {
            success: true,
            failure: true,
            delay: true,
        }),
        original: Some(OriginalRecipient {
            kind: "rfc822".to_owned(),
            address: "o".repeat(INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES - "rfc822".len()),
        }),
    };
    let mut numbers = (1_000..).filter_map(NonZeroU64::new);
    let mut destinations: Vec<_> = (0..INBOUND_RECIPIENTS_MAX)
        .map(|_| Destination {
            accounts: numbers
                .by_ref()
                .take(ALIAS_TARGETS_MAX)
                .map(AccountId::from_allocated)
                .collect(),
            tag: Some("t".repeat(INBOUND_ADDRESS_MAX_BYTES)),
        })
        .collect();
    // The last one that is asked for.
    *destinations
        .last_mut()
        .and_then(|destination| destination.accounts.last_mut())
        .expect("an account") = account;
    let (gate, readings) = (Arc::clone(gate), AtomicUsize::new(0));
    ReceivedMail {
        envelope: Envelope {
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            hello: "h".repeat(INBOUND_HELLO_MAX_BYTES),
            client: OriginalClient {
                address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
                helo: Some("c".repeat(INBOUND_HELLO_MAX_BYTES)),
            },
            received_id: "a2b3c4d5e6f7".to_owned(),
            received: vec!["l".repeat(TRACE_LINE_MAX_BYTES - 16); INBOUND_RECEIVED_LINES_MAX],
            size: TEXT.len() as u64,
            sender: Some("s".repeat(64)),
            smtputf8: true,
            returned: None,
            id: Some("e".repeat(INBOUND_ENVELOPE_ID_MAX_BYTES)),
            recipients: vec![recipient; INBOUND_RECIPIENTS_MAX],
        },
        destinations,
        received_at_unix_ms: 0,
        text: move || Gated {
            gate: Arc::clone(&gate),
            text: Cursor::new(TEXT),
            is_recorded: readings.fetch_add(1, Ordering::Relaxed) > 0,
        },
        session: None,
        refusals: Refusals::Made,
        may_be_stored: Box::new(|| true),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_largest_messages_hold_no_more_than_what_is_reserved() {
    /// All but the first ones wait for a turn.
    const MESSAGES: usize = 6 * INBOUND_ACCEPTED_AT_ONCE;
    let root = std::env::temp_dir().join(format!("tabellarius-memory-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let clock = Arc::new(SystemClock);
    let (store, directory) = support::start(&root, clock.clone()).await;
    let account = support::add_account(&store, &directory, 0, "user01").await;
    let delivery = Arc::new(Delivery::new(clock.clone()));
    let reception = Arc::new(Reception::new(clock, delivery, Arc::new(directory)));

    let gate = Arc::new(Gate::default());
    let at_rest = private_memory();
    let mails: Vec<_> = (0..MESSAGES).map(|_| largest(account, &gate)).collect();
    // What the sessions hold of them already.
    let handed_over = private_memory();
    let of_one = handed_over.saturating_sub(at_rest) / MESSAGES as u64;
    assert!(of_one > INBOUND_TARGETS_MAX as u64, "nothing was measured");

    let mut received = JoinSet::new();
    let begun = Arc::new(AtomicUsize::new(0));
    for mail in mails {
        let (store, reception) = (Arc::clone(&store), Arc::clone(&reception));
        let begun = Arc::clone(&begun);
        received.spawn(async move {
            begun.fetch_add(1, Ordering::Relaxed);
            reception.receive(&store, mail).await
        });
    }
    while gate.came() < INBOUND_ACCEPTED_AT_ONCE
        || begun.load(Ordering::Relaxed) < MESSAGES
        || reception.memory_in_use() > 0
    {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let waiting = private_memory().saturating_sub(handed_over);

    let is_over = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (gate, is_over) = (Arc::clone(&gate), Arc::clone(&is_over));
        std::thread::spawn(move || {
            let mut peak = 0;
            while !is_over.load(Ordering::Relaxed) {
                // Beside what the sessions of those that still wait hold.
                let left = MESSAGES.saturating_sub(gate.came()) as u64;
                let held = private_memory().saturating_sub(at_rest + left * of_one);
                peak = peak.max(held);
                std::thread::sleep(Duration::from_micros(200));
            }
            peak
        })
    };
    gate.open();
    let mut last = None;
    while let Some(ended) = received.join_next().await {
        match ended.expect("no panic") {
            Ok(Receipt::Recorded(record)) => last = Some(record),
            other => panic!("not recorded: {other:?}"),
        }
    }
    is_over.store(true, Ordering::Relaxed);
    let recording = sampler.join().expect("no panic");
    println!(
        "{of_one} bytes for each message handed over, {waiting} more for all while they wait, \
         {recording} at most for those being recorded, {INBOUND_RECORDINGS_BYTES} reserved"
    );
    let found = tabellarius_queue::record(&store, last.expect("one"));
    let found = found.await.expect("read").expect("it is there");
    assert_eq!(found.targets.len(), INBOUND_TARGETS_MAX);
    let targets = INBOUND_TARGETS_MAX * size_of::<Target>();
    assert!(
        waiting < ((MESSAGES - INBOUND_ACCEPTED_AT_ONCE) * targets) as u64,
        "{waiting}: they have their targets before their turn"
    );
    assert!(recording <= INBOUND_RECORDINGS_BYTES, "{recording}");
    reception.finish().await;
    let _ = std::fs::remove_dir_all(&root);
}
