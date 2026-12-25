//! Large messages whose pictures never end, and what the others wait for them.
//! This program is the server of its test and, started again with an argument,
//! the children of its sandbox. It has no harness, so that a child has one
//! thread.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_delivery::{Delivery, Destination, ReceivedMail, Reception};
use tabellarius_sandbox::{Program, Sandbox, Seen, run_with};
use tabellarius_spam::{Filter, Layers, Pictures, Refusals, ServerRound, Thresholds};
use tabellarius_store::Store;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{SANDBOX_MESSAGE_TIME_MAX, is_large_delivery};
use tabellarius_types::{Clock, SystemClock};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[path = "../../delivery/tests/support/mod.rs"]
mod support;

const FLOOD: usize = 30;

/// The messages of the flood, and the one that has no picture.
const SIZE: usize = 11 * 1024 * 1024;

/// A decoder that does not end.
fn hang(_: &[u8]) -> Seen {
    loop {
        std::hint::spin_loop();
    }
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("child") {
        run_with(hang);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(large_messages_with_slow_pictures_do_not_hold_up_another());
    println!("test large_messages_with_slow_pictures_do_not_hold_up_another ... ok");
    ExitCode::SUCCESS
}

struct Shared(Arc<Vec<u8>>);

impl AsRef<[u8]> for Shared {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A message with `head`, and a body that makes it as long as any here.
fn mail(head: &str) -> Arc<Vec<u8>> {
    let mut mail = format!("{head}\r\n\r\n").into_bytes();
    let line = b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5\r\n";
    while mail.len() < SIZE {
        mail.extend_from_slice(line);
    }
    Arc::new(mail)
}

/// How long `text` takes to be in `account`.
async fn taken(
    reception: Arc<Reception>,
    store: Arc<Store>,
    account: AccountId,
    text: Arc<Vec<u8>>,
) -> Duration {
    let envelope = support::envelope(text.len());
    let mail = ReceivedMail {
        envelope,
        session: None,
        destinations: vec![Destination {
            accounts: vec![account],
            tag: None,
        }],
        received_at_unix_ms: 0,
        text: move || Cursor::new(Shared(Arc::clone(&text))),
        refusals: Refusals::Made,
        may_be_stored: Box::new(|| true),
    };
    let start = SystemClock.monotonic();
    assert!(reception.receive(&store, mail).await.is_ok());
    SystemClock.monotonic() - start
}

/// A large message keeps its memory while the pictures of another are looked at,
/// and few fit there.
async fn large_messages_with_slow_pictures_do_not_hold_up_another() {
    assert!(is_large_delivery(SIZE));
    let root = std::env::temp_dir().join(format!("tabellarius-flood-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let clock = Arc::new(SystemClock);
    let (store, directory) = support::start(&root, clock.clone()).await;
    let account = support::add_account(&store, &directory, 0, "user").await;
    let program = Program::new("/proc/self/exe", ["child"]);
    let sandbox = Arc::new(Sandbox::new(program, CancellationToken::new(), |_| {}));
    let round = ServerRound::new().with(Pictures::new(Arc::clone(&sandbox)));
    let filter = Filter::new(Layers::none().then_server(round), Thresholds::default);
    let filter = filter.expect("a filter");
    let delivery = Arc::new(Delivery::with_filter(clock.clone(), filter, Arc::new(())));
    let reception = Arc::new(Reception::new(clock, delivery, Arc::new(directory)));

    // A picture by its first bytes, beside a long text.
    let picture = mail(
        "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: image/gif\r\n\r\n\
         GIF89a\x40\x01\x40\x01\0\0\0\r\n--b\r\nContent-Type: text/plain",
    );
    let text = mail("Subject: Report\r\nContent-Type: text/plain");
    let of = |text: &Arc<Vec<u8>>| {
        taken(
            Arc::clone(&reception),
            Arc::clone(&store),
            account,
            Arc::clone(text),
        )
    };
    let alone = of(&text).await;
    let mut flood = JoinSet::new();
    for _ in 0..FLOOD {
        flood.spawn(of(&picture));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let behind = of(&text).await;
    flood.join_all().await;

    // Each is read in its turn, and the pictures of few have their time.
    let count = u32::try_from(FLOOD).expect("few");
    let most = count * (alone + SANDBOX_MESSAGE_TIME_MAX / 4);
    println!("  alone {alone:?}, behind {count} {behind:?}, at most {most:?}");
    assert!(behind < most, "they hold it up");
    reception.finish().await;
    sandbox.finish().await;
    drop(store);
    let _ = std::fs::remove_dir_all(&root);
}
