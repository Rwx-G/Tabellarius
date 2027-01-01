//! What the loops of forced kills share: a child process of the test binary,
//! and how it is killed at its place.

use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use tabellarius_search::{IndexError, SearchFamily};
use tabellarius_store::{DatabaseName, DerivedTx, Store};
use tabellarius_types::id::AccountId;

/// How long a child may take to start, and the flows to end.
pub const WAIT: Duration = Duration::from_secs(120);

/// The test `child_process` of this test binary, in a process of its own.
pub fn child() -> Command {
    let mut child = Command::new(std::env::current_exe().expect("this executable"));
    child.args(["--exact", "child_process", "--nocapture"]);
    child
}

/// Starts `child`, and kills it with SIGKILL once it said `awaited` and `then`
/// returned.
pub fn kill(mut child: Command, awaited: &str, then: impl FnOnce()) {
    let mut child = child.stdout(Stdio::piped()).spawn().expect("started");
    let output = BufReader::new(child.stdout.take().expect("piped"));
    let (send, ready) = mpsc::channel();
    let line = awaited.to_owned();
    let reader = std::thread::spawn(move || {
        for said in output.lines().map_while(Result::ok) {
            // The harness prints the name of the test on the same line.
            if said.contains(&line) {
                let _ = send.send(());
            }
        }
    });
    let started = ready.recv_timeout(WAIT).is_ok();
    then();
    child.kill().expect("killed");
    let status = child.wait().expect("waited");
    reader.join().expect("read to its end");
    assert!(started, "the child never said \"{awaited}\": {status}");
    // A child that failed ended before the kill, and said why.
    assert_eq!(status.signal(), Some(9), "{status}");
}

/// Begins a transaction in `account` that never ends, and returns once every
/// other one waits for it.
pub async fn hold_writes(store: &Arc<Store>, account: AccountId) {
    let (begun, has_begun) = tokio::sync::oneshot::channel();
    let store = Arc::clone(store);
    tokio::spawn(async move {
        let name = DatabaseName::Account(account);
        let hold = move |_: &DerivedTx<'_>| -> Result<(), IndexError> {
            let _ = begun.send(());
            loop {
                std::thread::park();
            }
        };
        let held = store.tend_derived::<SearchFamily, _>(name, "search_words", hold);
        held.await.expect("it never ends");
    });
    has_begun.await.expect("begun");
}
