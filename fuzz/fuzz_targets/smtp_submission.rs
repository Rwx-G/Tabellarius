//! A session of submission over TLS (`tabellarius-smtp`), of a client that has
//! signed in with a Sending identity. The same session is read whole and cut into
//! records: the replies and the messages stored are the same, a message is
//! acknowledged when it is stored and only then, and one that is stored is from
//! senders the identity has, in its envelope and in its header, and says neither
//! who its blind recipients are nor where the client is. Said by a client that
//! has not signed in, the same bytes have nothing stored.

#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::submitting::Desk;
use tabellarius_fuzz::{StreamInput, master_keys, runtime, scratch_dir};
use tabellarius_store::{Registry, Store};
use tabellarius_types::SystemClock;
use tokio::runtime::Runtime;

/// The store whose spool the sessions use, open for as long as the process.
struct Server {
    runtime: Runtime,
    desk: Desk,
    _store: Store,
}

fn server() -> &'static Server {
    static SERVER: OnceLock<Server> = OnceLock::new();
    SERVER.get_or_init(|| {
        let runtime = runtime();
        let registry = Arc::new(Registry::builder().build().expect("an empty registry"));
        let store = Store::open(
            scratch_dir("smtp-submission"),
            Arc::new(master_keys()),
            registry,
            Arc::new(SystemClock),
        );
        let store = runtime.block_on(store).expect("a store");
        Server {
            runtime,
            desk: Desk::new(store.spool().clone()),
            _store: store,
        }
    })
}

fuzz_target!(|input: StreamInput<'_>| {
    let Server { runtime, desk, .. } = server();
    runtime.block_on(desk.assert_sound(input.stream, &input.reads()));
});
