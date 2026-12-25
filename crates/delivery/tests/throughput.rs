//! The mail the pipeline takes (NFR-4), on as many cores as the container of
//! the tier gives. The test is `#[ignore]`, for it measures the machine:
//! `sh scripts/check.sh throughput` runs it, every night.
//!
//! It delivers once as fast as it can, for the figure, then at the rate the
//! server must sustain, whatever became of the messages before: when the
//! pipeline is slower than that, messages pile up, and the test fails.
//!
//! Its spam filter has two layers of the test, which ask of the pipeline what
//! those of a server do: one reads every byte of a message, on a thread of the
//! store, and one waits for an answer as a lookup at a resolver near by does.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_delivery::{
    Delivered, Delivery, DeliveryError, IncomingMessage, Recipient, ReturnPath,
};
use tabellarius_directory::Directory;
use tabellarius_spam::{
    Cause, Compute, Layers, Mail, Score, ServerFindings, ServerLayer, ServerReport, ServerRound,
};
use tabellarius_store::Store;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::GLIBC_MALLOC_ARENAS;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, SystemClock};

#[path = "support/filter.rs"]
mod filter;
#[path = "support/mix.rs"]
mod mix;
mod support;

use filter::judged_by;
use mix::{REQUIRED_PER_SECOND, SIZES};
use support::{Rng, add_account, start};

const MEDIAN: usize = 75_000;
const OFFERED_FOR_SECONDS: usize = 60;
const FLAT_OUT_MESSAGES: usize = 600;
/// Those a client of the flat out run waits for at once, more than are read
/// at once.
const FLAT_OUT_AT_ONCE: usize = 16;
/// The accounts of the reference load.
const ACCOUNTS: usize = tabellarius_types::limits::REFERENCE_ACCOUNTS as usize;

/// How long an answer of the DNS takes on the way to a resolver and back.
const LOOKUP_TIME: Duration = Duration::from_millis(20);
/// What a layer reads between two looks at its budget.
const STEP: usize = 4_096;

/// Reads the whole message.
struct EveryByte;

impl ServerLayer for EveryByte {
    const NAME: &'static str = "every-byte";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let mail = Arc::clone(mail);
        let is_text = compute.run(move |budget| {
            let mut above_ascii = 0;
            for bytes in mail.bytes().chunks(STEP) {
                budget.step()?;
                above_ascii += bytes.iter().filter(|byte| !byte.is_ascii()).count();
            }
            Ok(above_ascii == 0)
        });
        let points = Score::points(i32::from(is_text.await?));
        Ok(ServerReport::new().signal("text", points, None))
    }
}

/// Waits for an answer.
struct Lookup;

impl ServerLayer for Lookup {
    const NAME: &'static str = "lookup";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        tokio::time::sleep(LOOKUP_TIME).await;
        Ok(ServerReport::new())
    }
}

struct Site {
    root: PathBuf,
    store: Arc<Store>,
    directory: Directory,
    delivery: Delivery,
    accounts: Vec<AccountId>,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new() -> Self {
        let name = format!("tabellarius-throughput-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let (store, directory) = start(&root, Arc::new(SystemClock)).await;
        let mut accounts = Vec::new();
        for number in 1..=ACCOUNTS {
            let (now, name) = (SystemClock.now_unix_ms(), format!("user{number:02}"));
            accounts.push(add_account(&store, &directory, now, &name).await);
        }
        Self {
            root,
            store,
            directory,
            delivery: judged_by(
                Arc::new(SystemClock),
                Layers::none().then_server(ServerRound::new().with(EveryByte).with(Lookup)),
            ),
            accounts,
        }
    }

    async fn deliver(&self, number: usize) -> Result<Delivered, DeliveryError> {
        let received = received(number);
        let message = IncomingMessage::mail(
            &ReturnPath::to("user01@example.org").expect("an address"),
            &[],
            OriginalClient::default(),
            SystemClock.now_unix_ms(),
            received.len(),
            Cursor::new(received),
        );
        let recipient = Recipient {
            account: self.accounts[number % self.accounts.len()],
            tag: None,
        };
        self.delivery
            .deliver(&self.store, &self.directory, message, &[recipient])
            .await
    }
}

/// Message `number` of the mix: a text, and a file in base64 when it is long
/// enough to have one.
fn received(number: usize) -> Vec<u8> {
    const TEXT: usize = 3_000;
    let mut rng = Rng(number as u64);
    let size = SIZES[number % SIZES.len()];
    let mut message = format!(
        "From: Ann <user01@example.org>\r\nTo: user02@example.org\r\n\
         Subject: Message {number}\r\nMessage-ID: <{number}@mail.example.org>\r\n\
         References: <{}@mail.example.org>\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"part\"\r\n\r\n\
         --part\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
        number / 2
    )
    .into_bytes();
    message.extend(rng.text(TEXT));
    message.extend_from_slice(
        b"\r\n--part\r\nContent-Type: application/octet-stream\r\n\
          Content-Disposition: attachment; filename=\"report.bin\"\r\n\
          Content-Transfer-Encoding: base64\r\n\r\n",
    );
    message.extend(rng.text(size.saturating_sub(message.len())));
    message.extend_from_slice(b"\r\n--part--\r\n");
    message
}

/// Counts a message as done, however its delivery ends.
struct Done<'a>(&'a AtomicUsize);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn flat_out(site: &Arc<Site>) -> f64 {
    let next = Arc::new(AtomicUsize::new(0));
    let begun = SystemClock.monotonic();
    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..FLAT_OUT_AT_ONCE {
        let (site, next) = (Arc::clone(site), Arc::clone(&next));
        clients.spawn(async move {
            loop {
                let number = next.fetch_add(1, Ordering::Relaxed);
                if number >= FLAT_OUT_MESSAGES {
                    break;
                }
                site.deliver(number).await.expect("delivered");
            }
        });
    }
    while let Some(client) = clients.join_next().await {
        client.expect("a client");
    }
    let took = SystemClock.monotonic() - begun;
    FLAT_OUT_MESSAGES as f64 / took.as_secs_f64()
}

/// How many messages were on their way at each new one, when they come at
/// the required rate.
async fn backlogs(site: &Arc<Site>) -> Vec<usize> {
    let every = Duration::from_secs(1) / REQUIRED_PER_SECOND;
    let mut ticks = tokio::time::interval(every);
    // A tick that comes late does not move the next ones.
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let under_way = Arc::new(AtomicUsize::new(0));
    let mut deliveries = tokio::task::JoinSet::new();
    let mut backlogs = Vec::new();
    for number in 0..OFFERED_FOR_SECONDS * REQUIRED_PER_SECOND as usize {
        ticks.tick().await;
        backlogs.push(under_way.fetch_add(1, Ordering::Relaxed));
        let (site, under_way) = (Arc::clone(site), Arc::clone(&under_way));
        deliveries.spawn(async move {
            let _done = Done(&under_way);
            site.deliver(FLAT_OUT_MESSAGES + number)
                .await
                .expect("delivered");
        });
    }
    while let Some(delivery) = deliveries.join_next().await {
        delivery.expect("a delivery");
    }
    backlogs
}

/// The fewest messages on their way during `quarter`. When the pipeline keeps
/// up, a slow sync leaves messages behind for a while and they are caught up
/// with; when it does not, even the fewest grow.
fn fewest(quarter: &[usize]) -> usize {
    *quarter.iter().min().expect("messages")
}

#[test]
fn the_mix_has_the_median_it_must_have() {
    assert!(SIZES.is_sorted());
    assert_eq!(SIZES[SIZES.len() / 2], MEDIAN);
    for (number, size) in SIZES.into_iter().enumerate() {
        let length = received(number).len();
        assert!((size..size + 500).contains(&length), "{length} for {size}");
    }
}

#[test]
#[ignore = "measures the machine: sh scripts/check.sh throughput"]
fn the_pipeline_sustains_the_required_rate() {
    // The rate is that of a server under the unit of `dist/`.
    let arenas = std::env::var("MALLOC_ARENA_MAX");
    assert_eq!(arenas, Ok(GLIBC_MALLOC_ARENAS.to_string()));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let site = Arc::new(Site::new().await);
        let rate = flat_out(&site).await;
        println!("flat out: {rate:.1} messages/s of a median of {MEDIAN} bytes");
        let backlogs = backlogs(&site).await;
        // The pipeline warms up in the first quarter.
        let quarter = backlogs.len() / 4;
        let early = fewest(&backlogs[quarter..2 * quarter]);
        let late = fewest(&backlogs[3 * quarter..]);
        println!(
            "at {REQUIRED_PER_SECOND} messages/s for {OFFERED_FOR_SECONDS} s: at least {early} on their \
             way in the second quarter, {late} in the last one; {} at most",
            backlogs.iter().max().expect("messages")
        );
        // Half a minute lies between the two quarters: a pipeline that lacks
        // one message in thirty leaves a second of mail more in the last one.
        assert!(
            late < early + REQUIRED_PER_SECOND as usize,
            "messages pile up"
        );
        assert!(
            rate >= f64::from(REQUIRED_PER_SECOND),
            "too slow: {rate:.1}"
        );
        let site = Arc::into_inner(site).expect("every delivery is over");
        site.directory.finish().await;
    });
}
