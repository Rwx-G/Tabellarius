//! No file read or write of the store runs on the runtime thread. The
//! guard is the kernel's per-thread I/O accounting
//! (`/proc/<pid>/task/<tid>/io`): every `read` and `write` family system
//! call a thread makes, on a file, a socket or a pipe, is counted there. A
//! current-thread runtime without an I/O driver parks on a futex, so its
//! thread makes none of them; any file read or write, or SQLite page I/O,
//! on it shows up. A control test checks the guard sees one.
//!
//! What it cannot see: `stat`, `open`, `flock`, `fsync`, `rename`,
//! `mkdir` and `unlink` move none of these counters. Those calls are kept
//! off the runtime by construction instead: every crate function that
//! makes one takes the blocking pool's `OnPool` token.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::future::{Future, poll_fn};
use std::sync::mpsc;
use std::task::Poll;
use std::thread;
use std::time::Duration;

use tabellarius_store::{DatabaseName, Store, StoreError};
use tabellarius_types::limits::SPOOL_MEMORY_PER_MESSAGE_BYTES;

use common::Fixture;

const COUNTERS: [&str; 4] = ["rchar", "wchar", "syscr", "syscw"];

/// The calling thread's id, from `/proc/thread-self`.
fn current_thread_id() -> String {
    let link = fs::read_link("/proc/thread-self").expect("/proc/thread-self");
    link.file_name()
        .expect("a thread id")
        .to_string_lossy()
        .into_owned()
}

/// The I/O counters of thread `id`, read from another thread so the
/// reading itself is not counted on it.
fn io_counters(id: &str) -> BTreeMap<String, u64> {
    let path = format!("/proc/self/task/{id}/io");
    std::thread::spawn(move || fs::read_to_string(path).expect("thread I/O counters"))
        .join()
        .expect("reader thread")
        .lines()
        .filter_map(|line| line.split_once(": "))
        .filter(|(name, _)| COUNTERS.contains(name))
        .map(|(name, value)| (name.to_owned(), value.parse().expect("a counter")))
        .collect()
}

#[test]
fn the_store_never_blocks_its_current_thread_runtime() {
    let fixture = Fixture::new("blocking");
    let keys = fixture.keys(&[1]);
    let data = fixture.data();
    let runtime = common::runtime();
    let thread = current_thread_id();
    let before = io_counters(&thread);
    runtime.block_on(async move {
        for _ in 0..2 {
            let store = Store::open(
                data.clone(),
                keys.clone(),
                common::registry(),
                common::clock(),
            )
            .await
            .expect("opened");
            for name in DatabaseName::SERVER {
                let tables: i64 = store
                    .read(name, |connection| {
                        connection
                            .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
                    })
                    .await
                    .expect("read");
                assert!(tables > 0);
                store.page_key_state(name).expect("state");
            }
            // One message in memory, and one in a file.
            for size in [1, 3 * SPOOL_MEMORY_PER_MESSAGE_BYTES] {
                let mut writer = store.spool().receive();
                for part in vec![b'x'; size].chunks(8 * 1024) {
                    writer.append(part).await.expect("taken");
                }
                let message = writer.finish().await.expect("received");
                assert_eq!(message.size(), size);
                message.discard().await.expect("removed");
                drop(message);
                let mut given_up = store.spool().receive();
                given_up.append(&vec![b'x'; size]).await.expect("taken");
            }
            store.close().await.expect("closed");
        }
    });
    let after = io_counters(&thread);
    assert_eq!(before.len(), COUNTERS.len(), "{before:?}");
    assert_eq!(after, before, "the runtime thread made I/O system calls");
}

#[test]
fn work_of_a_caller_runs_on_the_pool_and_its_panic_is_an_error() {
    let fixture = Fixture::new("caller-work");
    let store = fixture.open().expect("opened");
    let runtime = common::runtime();
    let ran_on = runtime
        .block_on(store.run_blocking(|| thread::current().id()))
        .expect("it ran");
    assert_ne!(ran_on, thread::current().id());
    let panicked = runtime.block_on(store.run_blocking(|| -> u8 { panic!("work that panics") }));
    assert!(
        matches!(panicked, Err(StoreError::BlockingJobPanicked)),
        "{panicked:?}"
    );
    let after = runtime.block_on(store.run_blocking(|| 7));
    assert_eq!(after.expect("the pool goes on"), 7);
    fixture.close(store);
}

/// What the work holds, such as a permit, is then held until it ends.
#[test]
fn work_goes_on_without_its_caller() {
    // For a test that fails: it would wait for ever.
    const LONG: Duration = Duration::from_secs(60);
    let fixture = Fixture::new("caller-gone");
    let store = fixture.open().expect("opened");
    let (release, released) = mpsc::channel::<()>();
    let (report, reports) = mpsc::channel();
    common::runtime().block_on(async {
        let mut work = Box::pin(store.run_blocking(move || {
            let released = released.recv_timeout(LONG);
            let _ = report.send(released.is_ok());
        }));
        poll_fn(|context| {
            assert!(work.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
    });
    release.send(()).expect("the work still waits");
    assert_eq!(reports.recv_timeout(LONG), Ok(true));
    fixture.close(store);
}

#[test]
fn the_guard_sees_a_blocking_read_on_the_runtime_thread() {
    let runtime = common::runtime();
    let thread = current_thread_id();
    let before = io_counters(&thread);
    runtime.block_on(async {
        fs::read("/proc/self/status").expect("a blocking read");
    });
    let after = io_counters(&thread);
    assert_ne!(
        after, before,
        "the guard missed a read on the runtime thread"
    );
}
