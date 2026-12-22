//! Op families owned outside `store`, as an owning crate would write them
//! with `store`'s public API only: each owns its own tables, and `delta`
//! and `epsilon` expose functions returning ops for a caller's batch and
//! functions submitting a batch of their own (AD-5 Same transaction);
//! `eta` names blobs (AD-8). They are registered only in the registry of
//! these tests, with their committed id list and golden fixtures under
//! `fixtures/owner-ops/`.

pub mod delta;
pub mod epsilon;
pub mod eta;

use std::sync::Arc;

use tabellarius_store::Registry;

/// The registry of the owners, as their committed id list holds them.
pub fn registry() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<delta::Delta>()
            .family::<epsilon::Epsilon>()
            .family::<eta::Eta>()
            .build()
            .expect("the owners register"),
    )
}
