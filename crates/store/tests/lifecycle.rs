//! The lifecycle registry through the public API, with the two op families
//! owned outside `store` (`owners::delta`, `owners::epsilon`): an owning
//! crate registers its tables' lifecycles next to its ops, the binary adds
//! its log streams, and every table of fresh stores of every kind is
//! registered.

#![forbid(unsafe_code)]

mod common;
#[allow(
    dead_code,
    reason = "this binary registers the owners' lifecycles and runs none of their ops"
)]
mod owners;

use std::num::NonZeroU64;
use std::sync::Arc;

use tabellarius_store::{
    Batch, DatabaseName, KeyringFamily, LifecycleRegistry, LogStream, OpFamily, Registry,
    TableOwner,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, PersonalData, Retention,
};
use tabellarius_types::limits::REJECTION_LOG_RETENTION;

use common::Fixture;
use owners::delta::Delta;
use owners::epsilon::Epsilon;

const MAIL_LOG: LogStream = LogStream {
    name: "mail",
    class: LifecycleClass::Ephemeral,
    lifecycle: Lifecycle {
        personal_data: PersonalData::Metadata,
        retention: Retention::Fixed(REJECTION_LOG_RETENTION),
        deletion: &[DeletionHook::RetentionPrune],
    },
};

fn registry() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<Delta>()
            .family::<Epsilon>()
            .build()
            .expect("the owners register"),
    )
}

#[test]
fn owners_register_the_lifecycle_of_their_tables_and_fresh_stores_hold_no_other() {
    let registry = registry();
    let lifecycle = LifecycleRegistry::builder(&registry)
        .log_stream(MAIL_LOG)
        .build()
        .expect("the lifecycle registry builds");
    let owned = Delta::LIFECYCLE.iter().chain(Epsilon::LIFECYCLE);
    for registration in owned {
        let found = lifecycle
            .table(registration.database, registration.table)
            .expect("registered");
        assert_eq!(found.registration, *registration);
        assert!(matches!(found.owner, TableOwner::Family(_)));
    }
    assert_eq!(lifecycle.log_streams(), [MAIL_LOG]);

    let fixture = Fixture::new("lifecycle-owners");
    let store = fixture
        .open_registered(Arc::clone(&registry))
        .expect("the store opens");
    let account = AccountId::from_allocated(NonZeroU64::MIN);
    let mut keys = Batch::new(
        Actor::new(Principal::System)
            .with_reason("lifecycle")
            .expect("a short reason"),
        Origin::System,
        0,
    );
    keys.push::<KeyringFamily>(store.new_account_keys(account).expect("keys"));
    fixture
        .runtime
        .block_on(store.submit(DatabaseName::Global, keys))
        .expect("account keys recorded");
    fixture
        .runtime
        .block_on(store.blob_id_key(account))
        .expect("the account database opens");
    let gaps = fixture
        .runtime
        .block_on(store.lifecycle_gaps(&lifecycle))
        .expect("listed");
    fixture.close(store);
    assert_eq!(gaps, []);
}
