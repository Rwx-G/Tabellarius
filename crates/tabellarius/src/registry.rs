//! The one op registry of the binary (AD-5): the writers, replay and
//! `tabellarius check` share it. A family joins it here in the change that
//! adds the family, with its lines in the committed id list
//! (`crates/store/tests/fixtures/ops/registered-ids.txt`) and its golden
//! fixtures beside that list.
//!
//! The lifecycle registry (AD-17) and the intent registry (AD-27) are
//! assembled next to it, and `main` checks all three at every start. The
//! intent registry has one handler per intent kind, and every kind of
//! `IntentKind::REGISTERED` must have one: an owning crate adds its
//! handler here in the change that registers its kind. This build has no
//! intent kind yet. The lifecycle registry covers the store's own tables
//! and file kinds, each family's table registrations (a family table
//! without one refuses the start), and the log streams of this binary.
//! This build registers no log stream yet: the logging story registers its
//! streams here. The PR-tier test below also opens fresh stores of every
//! kind and fails naming any table nobody registered.

use tabellarius_store::{
    IntentRegistry, IntentRegistryBuilder, IntentRegistryError, KeyringFamily, LifecycleError,
    LifecycleRegistry, Registry, RegistryBuilder, RegistryError, SequenceFamily,
};

/// Adds every op family of this build to `builder`.
fn families(builder: RegistryBuilder) -> RegistryBuilder {
    builder.family::<KeyringFamily>().family::<SequenceFamily>()
}

/// Every op family of this build.
pub(crate) fn assemble() -> Result<Registry, RegistryError> {
    families(Registry::builder()).build()
}

/// Adds the handler of every intent kind of this build to `builder`: none
/// yet.
fn handlers(builder: IntentRegistryBuilder) -> IntentRegistryBuilder {
    builder
}

/// The handler of every intent kind of this build, refused when a kind has
/// two or a registered kind has none.
pub(crate) fn intents() -> Result<IntentRegistry, IntentRegistryError> {
    let intents = handlers(IntentRegistry::builder()).build()?;
    intents.require_registered()?;
    Ok(intents)
}

/// The lifecycle of every table, file kind and log stream of this build,
/// for the op registry `registry`; no log stream is registered yet.
pub(crate) fn lifecycle(registry: &Registry) -> Result<LifecycleRegistry, LifecycleError> {
    LifecycleRegistry::builder(registry).build()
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
