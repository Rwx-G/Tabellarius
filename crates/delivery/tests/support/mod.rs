//! What the tests of deliveries share: the store and the directory of a
//! data directory, started as a server starts them.

use std::path::Path;
use std::sync::Arc;

use tabellarius_audit::AuditFamily;
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{
    IntentRegistry, KeyringFamily, MailboxFamily, Registry, SequenceFamily, Store,
};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::AccountId;

/// A splitmix64 generator: the tests need reproducible draws, not
/// cryptographic ones.
pub struct Rng(pub u64);

#[allow(dead_code, reason = "each test binary uses what it needs of it")]
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// `length` bytes of base64 in lines, different at each call.
    pub fn text(&mut self, length: usize) -> Vec<u8> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const LINE: usize = 78;
        let mut text = Vec::with_capacity(length + LINE);
        while text.len() < length {
            let mut bits = self.next();
            for _ in 0..8 {
                match text.len() % LINE {
                    76 => text.extend_from_slice(b"\r\n"),
                    _ => text.push(ALPHABET[(bits & 63) as usize]),
                }
                bits >>= 6;
            }
        }
        text.truncate(length);
        text
    }
}

pub fn system() -> Actor {
    Actor::new(Principal::System)
}

pub fn domain() -> DomainName {
    DomainName::parse("example.org").expect("a name")
}

/// Starts what a server starts of it on the files under `root`.
pub async fn start(root: &Path, clock: Arc<dyn Clock>) -> (Arc<Store>, Directory) {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .build()
        .expect("registry");
    let intents = IntentRegistry::builder()
        .handler(CreateAccountStore)
        .build()
        .expect("handlers");
    let data = root.join("data");
    std::fs::create_dir_all(&data).expect("created");
    let store = Store::open_with_intents(
        data,
        test_master_keys(&root.join("credentials")).expect("KEK"),
        Arc::new(registry),
        Arc::new(intents),
        clock,
    )
    .await
    .expect("opened");
    let mail_host = DomainName::parse("mail.example.com").expect("a name");
    let server = HostSet::new(mail_host).expect("short enough");
    let directory = Directory::load(server, Vec::new(), &store)
        .await
        .expect("loaded");
    (Arc::new(store), directory)
}

/// Adds the account `local_part@example.org`, and the domain if it is the
/// first one.
pub async fn add_account(
    store: &Arc<Store>,
    directory: &Directory,
    now: i64,
    local_part: &str,
) -> AccountId {
    if directory.snapshot().domains().is_empty() {
        directory
            .create_domain(store, system(), now, domain(), None)
            .await
            .expect("added");
    }
    let address = Address::new(local_part, domain()).expect("an address");
    let created = directory
        .create_account(store, system(), now, address)
        .await
        .expect("created");
    assert!(created.store_ready);
    created.id
}
