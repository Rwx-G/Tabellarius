//! The Hosted domains of a store with their DKIM keys, and who signs with them.
//! Shared by the tests of `crates/smtp`, by those of its signing step and by those
//! of the jobs of the server.

use std::sync::Arc;

use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_crypto::DkimKey;
use tabellarius_directory::{CreateAccountStore, Directory, DirectoryFamily};
use tabellarius_identity::{DkimKeys, DkimSigner, DkimSigning, IdentityFamily, uses_of_domain};
use tabellarius_store::{
    DatabaseName, IntentRegistry, KeyringFamily, MailboxFamily, Registry, RegistryBuilder,
    SequenceFamily, Store,
};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::alert::RecordingAlerts;
use tabellarius_types::dkim::{DkimKeyType, Selector};
use tabellarius_types::host::{DomainName, HostSet};

/// The day the keys of the tests are made.
pub const MADE_AT: i64 = 1_796_515_200_000;

fn name(text: &str) -> DomainName {
    DomainName::parse_typed(text).expect("a name")
}

fn actor() -> Actor {
    Actor::new(Principal::System)
}

/// What the domains and their keys are kept with.
pub fn families() -> RegistryBuilder {
    Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .family::<AuthFamily>()
        .family::<IdentityFamily>()
}

pub fn intents() -> IntentRegistry {
    let intents = IntentRegistry::builder().handler(CreateAccountStore);
    intents.build().expect("handlers")
}

pub struct Hosted {
    store: Arc<Store>,
    pub directory: Directory,
    pub keys: Arc<DkimKeys>,
    pub alerts: Arc<RecordingAlerts>,
}

impl Hosted {
    /// No domain yet.
    pub async fn load(store: &Arc<Store>) -> Self {
        let hosts = HostSet::new(name("mail.example.com")).expect("short enough");
        let directory = Directory::load(hosts, vec![uses_of_domain], store).await;
        Self {
            store: Arc::clone(store),
            directory: directory.expect("loaded"),
            keys: Arc::default(),
            alerts: Arc::default(),
        }
    }

    pub async fn host(&self, domain: &str) {
        let (directory, store) = (&self.directory, &self.store);
        let created = directory.create_domain(store, actor(), MADE_AT, name(domain), None);
        created.await.expect("added");
    }

    /// Removes `domain`, with its keys.
    pub async fn remove(&self, domain: &str) {
        let (directory, store) = (&self.directory, &self.store);
        let removed = directory.remove_domain(store, actor(), MADE_AT, name(domain));
        removed.await.expect("removed");
        let forgotten = self.keys.forget_removed(store, MADE_AT).await;
        forgotten.expect("forgotten");
    }

    /// Makes the keys `domain` lacks, which wait.
    pub async fn create(&self, domain: &str) {
        let made = self
            .keys
            .create(&self.store, actor(), MADE_AT, name(domain));
        made.await.expect("made");
    }

    /// Makes others, which wait.
    pub async fn rotate(&self, domain: &str) {
        let made = self
            .keys
            .rotate(&self.store, actor(), MADE_AT, name(domain));
        made.await.expect("made");
    }

    pub async fn confirm(&self, domain: &str) {
        let waiting = self.keys.waiting(&self.store, name(domain)).await;
        let waiting = waiting.expect("they wait");
        let confirmed = self
            .keys
            .confirm(&self.store, actor(), MADE_AT, waiting, true);
        confirmed.await.expect("confirmed");
    }

    /// Deletes those that wait.
    pub async fn discard(&self, domain: &str) {
        let gone = self
            .keys
            .discard(&self.store, actor(), MADE_AT, name(domain));
        gone.await.expect("deleted");
    }

    /// Hosts `domain` with a key of each type that signs.
    pub async fn with_keys(&self, domain: &str) {
        self.host(domain).await;
        self.create(domain).await;
        self.confirm(domain).await;
    }

    pub async fn import(&self, domain: &str, selector: &str, key_type: DkimKeyType) {
        let key = DkimKey::generate(key_type).expect("generated");
        let selector = Selector::parse(selector).expect("a selector");
        let (keys, store) = (&self.keys, &self.store);
        let imported = keys.import(store, actor(), MADE_AT, name(domain), selector, key);
        imported.await.expect("stored");
    }

    /// What `domain` signs with now.
    pub async fn signers(&self, domain: &str) -> Arc<[DkimSigner]> {
        match self.keys.signing(&self.store, &name(domain)).await {
            Ok(DkimSigning::With(signers) | DkimSigning::Partly { signers, .. }) => signers,
            _ => panic!("{domain} has keys that sign"),
        }
    }

    /// Has every selector be none this build reads.
    pub async fn make_unreadable(&mut self) {
        let change = "UPDATE dkim_keys SET selector = 'a_' || selector";
        let changed = self.store.tamper(DatabaseName::Global, change).await;
        changed.expect("written");
        self.keys = Arc::default();
    }

    /// Damages the sealed keys of `key_type`, every one without, and has them
    /// opened again.
    pub async fn damage(&mut self, key_type: Option<DkimKeyType>) {
        let mut damage = "UPDATE dkim_keys SET sealed_key = zeroblob(64) \
                          WHERE sealed_key IS NOT NULL"
            .to_owned();
        if let Some(key_type) = key_type {
            damage += &format!(" AND type = '{key_type}'");
        }
        let damaged = self.store.tamper(DatabaseName::Global, damage).await;
        damaged.expect("written");
        self.keys = Arc::default();
    }
}
