//! A session of port 25 (`tabellarius-smtp`), from the first word of the peer
//! to its last, from a stranger and from a Trusted relay. The same session is
//! read whole and cut into reads: the replies and the messages stored are the
//! same, a message is acknowledged when it is stored and only then, it went to
//! nobody but the accounts its recipients lead to, and it came from nobody but
//! the peer, whatever a stranger says. A handshake never starts: whatever
//! follows `STARTTLS` in the input comes before its reply.

#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::smtp_stage::{PEER, RELAY, Stage};
use tabellarius_fuzz::{StreamInput, master_keys, runtime, scratch_dir};
use tabellarius_store::{Registry, Store};
use tabellarius_types::SystemClock;
use tokio::runtime::Runtime;

/// The store whose spool the sessions use, open for as long as the process.
struct Server {
    runtime: Runtime,
    stage: Stage,
    _store: Store,
}

fn server() -> &'static Server {
    static SERVER: OnceLock<Server> = OnceLock::new();
    SERVER.get_or_init(|| {
        let runtime = runtime();
        let registry = Arc::new(Registry::builder().build().expect("an empty registry"));
        let store = Store::open(
            scratch_dir("smtp-session"),
            Arc::new(master_keys()),
            registry,
            Arc::new(SystemClock),
        );
        let store = runtime.block_on(store).expect("a store");
        Server {
            runtime,
            stage: Stage::new(store.spool().clone()),
            _store: store,
        }
    })
}

fuzz_target!(|input: StreamInput<'_>| {
    let Server { runtime, stage, .. } = server();
    for peer in [PEER, RELAY] {
        runtime.block_on(stage.assert_sound(peer, input.stream, &input.reads()));
    }
});
