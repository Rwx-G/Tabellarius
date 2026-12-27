//! Helpers shared by the integration tests: a scratch directory with a data
//! directory and test KEK credentials, a current-thread runtime, file
//! snapshots, and the child process the lock tests run.

#![allow(
    dead_code,
    unused_imports,
    reason = "each test binary includes this module and uses part of it"
)]

mod files;

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use tabellarius_crypto::{CREDENTIAL_NAME, CredentialName, MasterKeys};
use tabellarius_store::{Registry, Store, StoreError};
use tabellarius_types::{Clock, SystemClock};

pub use files::{kek_hex, running_user, snapshot};

/// The variable that makes a test binary act as the child process.
pub const CHILD_ROLE: &str = "TABELLARIUS_STORE_TEST_CHILD";
/// What starts the child's report line, apart from the test harness's own
/// output.
pub const CHILD_REPORT: &str = "child report: ";
const CHILD_DATA: &str = "TABELLARIUS_STORE_TEST_DATA";
const CHILD_CREDENTIALS: &str = "TABELLARIUS_STORE_TEST_CREDENTIALS";

pub struct Fixture {
    root: PathBuf,
    pub runtime: tokio::runtime::Runtime,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tabellarius-store-it-{name}-{}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).expect("clear the scratch directory");
        }
        fs::create_dir_all(root.join("data")).expect("data directory");
        Self {
            root,
            runtime: runtime(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn data(&self) -> PathBuf {
        self.root.join("data")
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.data().join(name)
    }

    /// The directory of a credential holding `generations`, each with the
    /// KEK of its own number.
    pub fn credentials(&self, generations: &[u32]) -> PathBuf {
        let name = generations
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("-");
        let directory = self.root.join(format!("credentials-{name}"));
        fs::create_dir_all(&directory).expect("credentials directory");
        let credential: String = generations
            .iter()
            .map(|&generation| format!("{generation} {}\n", kek_hex(generation)))
            .collect();
        fs::write(directory.join(CREDENTIAL_NAME), credential).expect("credential written");
        directory
    }

    pub fn keys(&self, generations: &[u32]) -> Arc<MasterKeys> {
        Arc::new(
            MasterKeys::load(
                Some(&self.credentials(generations)),
                &CredentialName::default(),
            )
            .expect("test KEKs load"),
        )
    }

    pub fn open_with(&self, generations: &[u32]) -> Result<Store, StoreError> {
        self.runtime.block_on(Store::open(
            self.data(),
            self.keys(generations),
            registry(),
            clock(),
        ))
    }

    pub fn open(&self) -> Result<Store, StoreError> {
        self.open_with(&[1])
    }

    /// Opens with KEK generation 1 and the op families of `registry`.
    pub fn open_registered(&self, registry: Arc<Registry>) -> Result<Store, StoreError> {
        self.runtime
            .block_on(Store::open(self.data(), self.keys(&[1]), registry, clock()))
    }

    pub fn close(&self, store: Store) {
        self.runtime.block_on(store.close()).expect("closed");
    }

    /// This test binary running its test `name` alone, for [`child_setup`] to find the
    /// data directory and KEK generation 1.
    pub fn child_command(&self, name: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().expect("test binary"));
        command
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD_DATA, self.data())
            .env(CHILD_CREDENTIALS, self.credentials(&[1]));
        command
    }

    /// Starts this test binary as a child process acting as `role` on the
    /// data directory with KEK generation 1, and waits for its report:
    /// what follows [`CHILD_REPORT`] on the first line holding it.
    pub fn child(&self, role: &str) -> (Child, String) {
        let mut child = self
            .child_command("child_process")
            .env(CHILD_ROLE, role)
            .stdout(Stdio::piped())
            .spawn()
            .expect("child started");
        let mut lines = BufReader::new(child.stdout.take().expect("child stdout")).lines();
        let report = lines
            .find_map(|line| {
                // The harness may have written its own text earlier on
                // the same line.
                line.expect("child output")
                    .split_once(CHILD_REPORT)
                    .map(|(_, report)| report.to_owned())
            })
            .unwrap_or_default();
        (child, report)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.data(), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The data directory and credential a child process was started with.
pub fn child_setup() -> (PathBuf, Arc<MasterKeys>) {
    let data = PathBuf::from(std::env::var_os(CHILD_DATA).expect("child data directory"));
    let credentials =
        PathBuf::from(std::env::var_os(CHILD_CREDENTIALS).expect("child credentials"));
    let keys =
        MasterKeys::load(Some(&credentials), &CredentialName::default()).expect("child KEKs load");
    (data, Arc::new(keys))
}

/// A registry without any family: these tests write no op.
/// The system clock: these tests do not drive time.
pub fn clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

pub fn registry() -> Arc<Registry> {
    Arc::new(Registry::builder().build().expect("an empty registry"))
}

pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread runtime")
}

pub fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o7777
}

pub fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode set");
}

/// The names in `directory`, sorted.
pub fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

pub fn error_of<T>(result: Result<T, StoreError>) -> StoreError {
    match result {
        Ok(_) => panic!("the store opened"),
        Err(error) => error,
    }
}
