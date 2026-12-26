//! A large message, while the picture of another has the sandbox.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_delivery::{Delivery, Destination, ReceivedMail, Reception};
use tabellarius_sandbox::{Program, Sandbox};
use tabellarius_spam::{Filter, Layers, Pictures, Refusals, ServerRound, Thresholds};
use tabellarius_store::Store;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{SPAM_LAYER_TIME_MAX, is_large_delivery};
use tabellarius_types::{Clock, SystemClock};
use tokio_util::sync::CancellationToken;

#[path = "../../delivery/tests/support/mod.rs"]
mod support;

/// How often it is tried: a busy machine is late now and then, and a message that
/// waits as long as its layer lets it each time.
const TRIES: usize = 5;

const SIZE: usize = 11 * 1024 * 1024;

struct Shared(Arc<Vec<u8>>);

impl AsRef<[u8]> for Shared {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A message with `head`, and a body that makes it a large one.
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

/// A large message keeps its memory while it waits, and few fit there: others as
/// large would wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_message_waits_little_for_the_pictures_of_others() {
    assert!(is_large_delivery(SIZE));
    let root = std::env::temp_dir().join(format!("tabellarius-flood-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let clock = Arc::new(SystemClock);
    let (store, directory) = support::start(&root, clock.clone()).await;
    let account = support::add_account(&store, &directory, 0, "user").await;
    // No child starts: nobody has both a place and memory.
    let program = Program::new("/nonexistent", [""; 0]);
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
    // The only place is another's until the end.
    let (tell, has_it) = tokio::sync::oneshot::channel();
    let (keep, kept) = std::sync::mpsc::channel::<()>();
    let other = tokio::spawn({
        let sandbox = Arc::clone(&sandbox);
        let lend = move || {
            let _ = tell.send(());
            // Until the other end is dropped.
            let _ = tokio::task::block_in_place(|| kept.recv());
            None::<()>
        };
        async move {
            sandbox
                .hashes(vec![vec![0]], SPAM_LAYER_TIME_MAX, lend)
                .await
        }
    });
    has_it.await.expect("a place");
    // Well before its layer would have it wait no longer.
    let soon = SPAM_LAYER_TIME_MAX * 4 / 5;
    let mut all_taken = Vec::new();
    while all_taken.last().is_none_or(|last| *last >= soon) {
        assert!(
            all_taken.len() < TRIES,
            "it waits for its layer: {all_taken:?}"
        );
        let (reception, store) = (Arc::clone(&reception), Arc::clone(&store));
        all_taken.push(taken(reception, store, account, Arc::clone(&picture)).await);
    }
    println!("  in its account after {all_taken:?}");
    drop(keep);
    other.await.expect("no panic");
    reception.finish().await;
    sandbox.finish().await;
    drop(store);
    let _ = std::fs::remove_dir_all(&root);
}
