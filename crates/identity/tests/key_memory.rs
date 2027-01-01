//! What a look at the DKIM keys of many domains takes of the memory: alone in
//! its process, whose memory it measures.

#![forbid(unsafe_code)]

#[path = "../../types/tests/support/memory.rs"]
#[expect(dead_code, reason = "the peak is measured, not what stays")]
mod memory;

use std::sync::Arc;

use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_crypto::DkimKey;
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_identity::{DkimKeys, IdentityFamily, uses_of_domain};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    IntentRegistry, KeyringFamily, MailboxFamily, Registry, SequenceFamily, Store,
};
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::dkim::Selector;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::DKIM_OPEN_KEY_BYTES;

const AT: i64 = 1_796_515_200_000;
/// Enough for what the process takes at any moment to weigh little on each.
const DOMAINS: usize = 200;

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).expect("a name")
}

fn actor() -> Actor {
    Actor::new(Principal::System)
}

/// The bound lies between what the row and the record of a key were measured to
/// take and what they take with the key open beside them.
#[tokio::test]
async fn the_keys_of_a_list_are_opened_one_after_the_other() {
    let root = std::env::temp_dir().join(format!("tabellarius-key-memory-{}", std::process::id()));
    std::fs::create_dir_all(root.join("data")).expect("created");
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
    let store = Arc::new(store.await.expect("opened"));
    let hosts = HostSet::new(domain("mail.example.com")).expect("short enough");
    let directory = Directory::load(hosts, vec![uses_of_domain], &store).await;
    let directory = directory.expect("loaded");
    let keys = DkimKeys::default();

    let files = include_str!("../../crypto/tests/fixtures/dkim-keys.txt");
    let (_, file) = files.split_once("== rsa-4096-pkcs1\n").expect("there");
    let (file, _) = file.split_once("== ").expect("another follows");
    let names: Vec<DomainName> = (0..DOMAINS)
        .map(|number| domain(&format!("d{number}.example")))
        .collect();
    for name in &names {
        let created = directory.create_domain(&store, actor(), AT, name.clone(), None);
        created.await.expect("added");
        let key = DkimKey::from_pem(file.as_bytes()).expect("a key");
        let selector = Selector::parse("s1").expect("a selector");
        let imported = keys.import(&store, actor(), AT, name.clone(), selector, key);
        imported.await.expect("stored");
    }

    // What the first look takes once and for all is not of the keys.
    let one = keys.shown(&store, names[..1].to_vec()).await.expect("read");
    assert_eq!(one.len(), 1);
    // The peak starts again from what is held now (proc_pid_clear_refs(5)).
    std::fs::write("/proc/self/clear_refs", "5").expect("its own");
    let before = memory::size("self", "VmRSS:").expect("Linux");
    let shown = keys.shown(&store, names).await.expect("read");
    let peak = memory::size("self", "VmHWM:").expect("Linux");
    let of_each = peak.saturating_sub(before) / DOMAINS as u64;
    println!("a key shown takes {of_each} bytes at most");
    assert!(shown.values().flatten().all(|key| key.is_usable));
    assert_eq!(shown.len(), DOMAINS);
    assert!(of_each < DKIM_OPEN_KEY_BYTES * 9 / 16, "{of_each}");

    directory.finish().await;
    keys.finish().await;
    drop(store);
    std::fs::remove_dir_all(&root).expect("removed");
}
