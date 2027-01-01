//! The one op registry of the binary (AD-5): the writers, replay and
//! `tabellarius check` share it. A family joins it here in the change that
//! adds the family, with its lines in the committed id list
//! (`crates/store/tests/fixtures/ops/registered-ids.txt`) and its golden
//! fixtures beside that list.
//!
//! The lifecycle registry (AD-17), the intent registry (AD-27) and the
//! settings registry (AD-23, [`settings`]) are assembled next to it
//! ([`Registries`]), and all are checked at every start. The intent
//! registry has one handler per intent kind, and every kind of
//! `IntentKind::REGISTERED` must have one: an owning crate adds its
//! handler here in the change that registers its kind. The lifecycle
//! registry covers the store's own tables and file kinds, each family's
//! table registrations (a family table without one refuses the start), and
//! the log streams of this binary, which join [`LOG_STREAMS`]. The PR-tier
//! test below also opens fresh stores of every kind and fails naming any
//! table nobody registered.

use tabellarius_acme::AcmeFamily;
use tabellarius_alert::AlertFamily;
use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_config::{SettingsFamily, SettingsRegistryError};
use tabellarius_delivery::FanOut;
use tabellarius_directory::{CreateAccountStore, DirectoryFamily};
use tabellarius_identity::{IdentityFamily, RemoveSuppressionList};
use tabellarius_pim::PimFamily;
use tabellarius_queue::QueueFamily;
use tabellarius_search::SearchFamily;
use tabellarius_spam::SpamFamily;
use tabellarius_spam::learning::SPAM_LEARNER;
use tabellarius_spam::metric::SPAM_METRIC;
use tabellarius_store::{
    IntentRegistry, IntentRegistryBuilder, IntentRegistryError, KeyringFamily, LifecycleError,
    LifecycleRegistry, LogStream, MailboxFamily, Registry, RegistryBuilder, RegistryError,
    SequenceFamily,
};

use crate::settings::Sections;
use crate::{logging, settings};

/// Every log stream of this binary.
const LOG_STREAMS: &[LogStream] = &[logging::SERVICE_LOG];

/// Why the process does not start.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InvalidRegistry {
    #[error("the op registry is invalid: {0}")]
    Op(#[from] RegistryError),
    #[error("the lifecycle registry is invalid: {0}")]
    Lifecycle(#[from] LifecycleError),
    #[error("the intent registry is invalid: {0}")]
    Intent(#[from] IntentRegistryError),
    #[error("the settings registry is invalid: {0}")]
    Settings(#[from] SettingsRegistryError),
}

/// The registries a server starts with, all valid.
pub(crate) struct Registries {
    pub(crate) ops: Registry,
    pub(crate) intents: IntentRegistry,
    pub(crate) settings: Sections,
}

impl Registries {
    /// The registries of this build.
    pub(crate) fn assemble() -> Result<Self, InvalidRegistry> {
        Self::checked(assemble(), lifecycle, intents(), settings::assemble())
    }

    /// `ops`, `intents` and `settings`, with the lifecycle registry
    /// `lifecycle` makes for `ops`, each refused when it is invalid.
    pub(crate) fn checked(
        ops: Result<Registry, RegistryError>,
        lifecycle: impl FnOnce(&Registry) -> Result<LifecycleRegistry, LifecycleError>,
        intents: Result<IntentRegistry, IntentRegistryError>,
        settings: Result<Sections, SettingsRegistryError>,
    ) -> Result<Self, InvalidRegistry> {
        let ops = ops?;
        lifecycle(&ops)?;
        Ok(Self {
            ops,
            intents: intents?,
            settings: settings?,
        })
    }
}

/// Adds every op family and durable consumer of this build to `builder`.
pub(crate) fn families(builder: RegistryBuilder) -> RegistryBuilder {
    builder
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<SettingsFamily>()
        .family::<AlertFamily>()
        .family::<DirectoryFamily>()
        .family::<AcmeFamily>()
        .family::<MailboxFamily>()
        .family::<SearchFamily>()
        .family::<QueueFamily>()
        .family::<AuthFamily>()
        .family::<IdentityFamily>()
        .family::<SpamFamily>()
        .family::<PimFamily>()
        .consumer(SPAM_LEARNER)
        .consumer(SPAM_METRIC)
}

/// Every op family of this build.
pub(crate) fn assemble() -> Result<Registry, RegistryError> {
    families(Registry::builder()).build()
}

/// Adds the handler of every intent kind of this build to `builder`.
pub(crate) fn handlers(builder: IntentRegistryBuilder) -> IntentRegistryBuilder {
    builder
        .handler(CreateAccountStore)
        .owned_flow::<FanOut>()
        .owned_flow::<RemoveSuppressionList>()
}

/// The handler of every intent kind of this build, refused when a kind has
/// two or a registered kind has none.
pub(crate) fn intents() -> Result<IntentRegistry, IntentRegistryError> {
    let intents = handlers(IntentRegistry::builder()).build()?;
    intents.require_registered()?;
    Ok(intents)
}

/// The lifecycle of every table, file kind and log stream of this build,
/// for the op registry `registry`.
pub(crate) fn lifecycle(registry: &Registry) -> Result<LifecycleRegistry, LifecycleError> {
    LOG_STREAMS
        .iter()
        .fold(LifecycleRegistry::builder(registry), |builder, stream| {
            builder.log_stream(*stream)
        })
        .build()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use tabellarius_store::Registry;
    use tabellarius_store::test_families::{Alpha, Beta, Gamma, Zeta, fresh_store_lifecycle_gaps};
    use tabellarius_types::lifecycle::LifecycleClass;

    use super::{assemble, families, intents, lifecycle};

    fn fixtures() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../store/tests/fixtures/ops")
    }

    fn problems(found: &[impl std::fmt::Display]) -> String {
        found
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn the_registry_builds() {
        assemble().expect("no duplicate family, variant or table");
    }

    #[test]
    fn every_registered_intent_kind_has_exactly_one_handler() {
        intents().expect("one handler for each registered intent kind, none twice");
    }

    #[test]
    fn the_registry_matches_the_committed_id_list() {
        let registry = assemble().expect("registry");
        let committed =
            fs::read_to_string(fixtures().join("registered-ids.txt")).expect("committed id list");
        let found = registry.check_id_list(&committed);
        assert!(found.is_empty(), "{}", problems(&found));
    }

    #[test]
    fn server_keys_is_the_one_key_file_of_this_build() {
        let registry = assemble().expect("registry");
        let lifecycle = lifecycle(&registry).expect("the lifecycle registry builds");
        let tables = lifecycle
            .tables()
            .filter(|table| table.registration.class == LifecycleClass::KeyFile)
            .map(|table| table.registration.table);
        let files = lifecycle
            .file_kinds()
            .iter()
            .filter(|kind| kind.class == Some(LifecycleClass::KeyFile))
            .map(|kind| kind.path);
        let streams = lifecycle
            .log_streams()
            .iter()
            .filter(|stream| stream.class == LifecycleClass::KeyFile)
            .map(|stream| stream.name);
        let key_files: Vec<&str> = tables.chain(files).chain(streams).collect();
        assert_eq!(key_files, ["server.keys"]);
    }

    /// A scratch directory of its own, removed on drop.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn every_table_of_fresh_stores_of_every_kind_has_a_lifecycle() {
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "tabellarius-binary-lifecycle-{}",
            std::process::id()
        )));
        if scratch.0.exists() {
            fs::remove_dir_all(&scratch.0).expect("stale scratch directory removed");
        }
        fs::create_dir_all(&scratch.0).expect("scratch directory");
        let registry = Arc::new(
            families(Registry::builder())
                .family::<Alpha>()
                .family::<Beta>()
                .family::<Gamma>()
                .family::<Zeta>()
                .build()
                .expect("the families of this build and the test families register"),
        );
        let lifecycle = lifecycle(&registry).expect("the lifecycle registry builds");
        let gaps = fresh_store_lifecycle_gaps(registry, &lifecycle, &scratch.0)
            .expect("the fresh stores open and close");
        assert!(gaps.is_empty(), "{}", problems(&gaps));
    }

    #[test]
    fn every_registered_variant_reproduces_its_golden_fixture() {
        let registry = assemble().expect("registry");
        let directory = fixtures();
        let found = registry.check_fixtures(|path| fs::read_to_string(directory.join(path)).ok());
        assert!(found.is_empty(), "{}", problems(&found));
    }
}
