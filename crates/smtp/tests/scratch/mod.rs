//! A store in a directory of its own, for the spool the sessions use.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{IntentRegistry, Registry, Store};
use tabellarius_types::SystemClock;

/// A store whose directory goes with it.
pub struct Scratch {
    root: PathBuf,
    pub store: Arc<Store>,
}

impl Scratch {
    pub async fn open(name: &str) -> Self {
        Self::open_in(std::env::temp_dir(), name).await
    }

    /// Opens it on the file system of `parent`.
    pub async fn open_in(parent: PathBuf, name: &str) -> Self {
        let registry = Registry::builder().build().expect("an empty registry");
        let intents = IntentRegistry::builder().build().expect("no handler");
        Self::open_with(parent, name, registry, intents).await
    }

    /// Opens it with what `registry` holds.
    pub async fn open_with(
        parent: PathBuf,
        name: &str,
        registry: Registry,
        intents: IntentRegistry,
    ) -> Self {
        // A test that opens several may have the one before still closing.
        static OPENED: AtomicUsize = AtomicUsize::new(0);
        let number = OPENED.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        let root = parent.join(format!("tabellarius-smtp-{name}-{process}-{number}"));
        let _ = fs::remove_dir_all(&root);
        let data = root.join("data");
        fs::create_dir_all(&data).expect("a data directory");
        let keys = test_master_keys(&root.join("credentials")).expect("test keys");
        let clock = Arc::new(SystemClock);
        let store =
            Store::open_with_intents(data, keys, Arc::new(registry), Arc::new(intents), clock);
        let store = Arc::new(store.await.expect("a store"));
        Self { root, store }
    }

    pub fn root(&self) -> &PathBuf {
        &self.root
    }

    /// The files of the spool now.
    pub fn spool_files(&self) -> Vec<PathBuf> {
        fs::read_dir(self.root.join("data/spool"))
            .expect("the spool")
            .map(|entry| entry.expect("an entry").path())
            .collect()
    }

    /// Fails unless the spool is empty and holds no memory, once the store had the
    /// time to remove the files that were dropped: what they took is given back
    /// after that.
    pub fn assert_spool_is_empty(&self) {
        const TRIES: usize = 60_000;
        for _ in 0..TRIES {
            if self.spool_files().is_empty() && self.store.spool().memory_in_use() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let memory = self.store.spool().memory_in_use();
        panic!(
            "the spool holds {:?} and {memory} bytes",
            self.spool_files()
        );
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
