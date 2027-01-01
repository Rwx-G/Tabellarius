//! What a look at the DKIM keys of many domains takes of the memory: alone in
//! its process, whose memory it measures. Another one stored the keys, and had
//! their room in its heap.

#![forbid(unsafe_code)]

#[path = "../../types/tests/support/memory.rs"]
#[expect(dead_code, reason = "the peak is measured, not what stays")]
mod memory;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_crypto::DkimKey;
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_identity::{DkimKeys, DkimSigning, IdentityFamily, uses_of_domain};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    IntentRegistry, KeyringFamily, MailboxFamily, Registry, SequenceFamily, Store,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::dkim::Selector;
use tabellarius_types::host::{DomainName, HostSet};

const AT: i64 = 1_796_515_200_000;
/// Their keys take many times what the count of the system may be off by, which
/// is two hundred KB for each processor the process ran on: it has one.
const DOMAINS: usize = 1_000;
/// Between what the row and the record of a key were measured to take and what
/// they take with the key open beside them.
const SHOWN_KEY_BYTES: u64 = 6 * 1_024;
/// Where the process that measures finds the store.
const ROOT: &str = "TABELLARIUS_KEY_MEMORY_ROOT";

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).expect("a name")
}

fn actor() -> Actor {
    Actor::new(Principal::System)
}

fn names() -> Vec<DomainName> {
    let names = (0..DOMAINS).map(|number| domain(&format!("d{number}.example")));
    names.collect()
}

async fn open(root: &Path) -> Arc<Store> {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .family::<AuthFamily>()
        .family::<IdentityFamily>()
        .build()
        .expect("registry");
    let intents = IntentRegistry::builder()
        .handler(CreateAccountStore)
        .build()
        .expect("handlers");
    let store = Store::open_with_intents(
        root.join("data"),
        test_master_keys(&root.join("credentials")).expect("KEK"),
        Arc::new(registry),
        Arc::new(intents),
        Arc::new(ManualClock::new(AT)),
    );
    Arc::new(store.await.expect("opened"))
}

/// Gives each domain a key of the largest size.
async fn fill(store: &Arc<Store>) {
    let hosts = HostSet::new(domain("mail.example.com")).expect("short enough");
    let directory = Directory::load(hosts, vec![uses_of_domain], store).await;
    let directory = directory.expect("loaded");
    let keys = DkimKeys::default();
    let files = include_str!("../../crypto/tests/fixtures/dkim-keys.txt");
    let (_, file) = files.split_once("== rsa-4096-pkcs1\n").expect("there");
    let (file, _) = file.split_once("== ").expect("another follows");
    for name in names() {
        let created = directory.create_domain(store, actor(), AT, name.clone(), None);
        created.await.expect("added");
        let key = DkimKey::from_pem(file.as_bytes()).expect("a key");
        let selector = Selector::parse("s1").expect("a selector");
        let imported = keys.import(store, actor(), AT, name, selector, key);
        imported.await.expect("stored");
    }
    directory.finish().await;
    keys.finish().await;
}

/// The most the process held since it had `before`, for each of the domains.
fn taken_of_each(before: u64) -> u64 {
    let peak = memory::size("self", "VmHWM:").expect("Linux");
    peak.checked_sub(before).expect("a peak") / DOMAINS as u64
}

async fn measure(store: &Arc<Store>) {
    let (names, keys) = (names(), DkimKeys::default());
    // What the first look takes once and for all is not of the keys.
    let one = keys.shown(store, names[..1].to_vec()).await.expect("read");
    assert_eq!(one.len(), 1);
    // The peak starts again from what is held now (proc_pid_clear_refs(5)).
    std::fs::write("/proc/self/clear_refs", "5").expect("its own");
    let before = memory::size("self", "VmRSS:").expect("Linux");
    let shown = keys.shown(store, names.clone()).await;
    let of_each = taken_of_each(before);
    println!("a key shown takes {of_each} bytes at most");
    let shown = shown.expect("read");
    assert!(shown.values().flatten().all(|key| key.is_usable));
    assert_eq!(shown.len(), DOMAINS);

    // The same count, with the keys open beside what is shown of them.
    let mut open = Vec::new();
    for name in &names {
        open.push(keys.signing(store, name).await.expect("read"));
    }
    let with_open = taken_of_each(before);
    println!("with the key open it takes {with_open} bytes at most");
    let is_open = |signing: &DkimSigning| matches!(signing, DkimSigning::With(_));
    assert!(open.iter().all(is_open));
    drop(shown);

    assert!(of_each > 0, "nothing was measured");
    assert!(of_each < SHOWN_KEY_BYTES, "{of_each}");
    assert!(with_open > SHOWN_KEY_BYTES, "{with_open}");
    keys.finish().await;
}

#[tokio::test]
async fn the_keys_of_a_list_are_opened_one_after_the_other() {
    if let Some(root) = std::env::var_os(ROOT) {
        return measure(&open(Path::new(&root)).await).await;
    }
    let root = std::env::temp_dir().join(format!("tabellarius-key-memory-{}", std::process::id()));
    std::fs::create_dir_all(root.join("data")).expect("created");
    let store = open(&root).await;
    fill(&store).await;
    let store = Arc::into_inner(store).expect("nobody else has it");
    store.close().await.expect("closed");
    let measured = Command::new("taskset")
        .args(["--cpu-list", "0"])
        .arg(std::env::current_exe().expect("this test"))
        .args(["--exact", "--nocapture"])
        .arg("the_keys_of_a_list_are_opened_one_after_the_other")
        .env(ROOT, &root)
        .output();
    let measured = measured.expect("util-linux");
    let (said, failed) = (&measured.stdout, &measured.stderr);
    let (said, failed) = (
        String::from_utf8_lossy(said),
        String::from_utf8_lossy(failed),
    );
    println!("{said}");
    // With the signal, if one ended it.
    let status = measured.status;
    assert!(status.success(), "{status}\n{said}\n{failed}");
    std::fs::remove_dir_all(&root).expect("removed");
}
