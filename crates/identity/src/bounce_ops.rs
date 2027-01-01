//! The ops and the table of the keys of the bounce tokens.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_crypto::KeyGeneration;
use tabellarius_store::{DatabaseKind, KeyedHashColumns, Prepare, Table, TableLifecycle, Tx};
use tabellarius_types::id::AllocatedId;
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass, OpLogResidue, ResidueBound};
use tabellarius_types::limits::BOUNCE_KEYS_MAX;
use tabellarius_types::utc::Utc;

use crate::{IdentityError, IdentityOp};

/// The keys of the bounce tokens. Each is derived from the generation of the
/// server DEK its row names, which it holds back.
pub(crate) const BOUNCE_KEYS: Table = Table {
    name: "bounce_keys",
    database: DatabaseKind::Global,
    // A version is never given again: what an older key of it signed would be
    // taken. The one that signs has not stopped.
    schema: "CREATE TABLE bounce_keys (
                 version INTEGER PRIMARY KEY AUTOINCREMENT,
                 key_generation INTEGER NOT NULL,
                 created_at INTEGER NOT NULL,
                 stopped_at INTEGER
             ) STRICT;",
    keyed_hash: Some(KeyedHashColumns {
        generation: "key_generation",
        expires_at: None,
    }),
};

/// Keys of the server: nothing about a person, and nothing of the keys.
pub(crate) const LIFECYCLE: TableLifecycle = TableLifecycle {
    table: BOUNCE_KEYS.name,
    database: DatabaseKind::Global,
    class: LifecycleClass::OpLogged,
    lifecycle: Lifecycle::NO_PERSONAL_DATA,
    residue: Some(OpLogResidue {
        what: "the ops that made a key of the bounce tokens, with its version and the generation of the server DEK it is derived from",
        bounded_by: &ResidueBound::REQUIRED,
    }),
};

/// Why no other key is made, in words for an Administrator.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BounceKeyRefusal {
    /// As many as the server may have would be exceeded.
    #[error(
        "bounces are still taken for {} earlier keys, and the server has {BOUNCE_KEYS_MAX} keys at most: this works from {}",
        BOUNCE_KEYS_MAX - 1,
        Utc(*.from_unix_ms)
    )]
    TooMany {
        /// When the first of them goes (UTC Unix milliseconds).
        from_unix_ms: i64,
    },
    /// Every version a token can name was used.
    #[error("no other key can be made: every version a bounce token can name was used")]
    NoneLeft,
}

/// A version, as the store allocates it.
#[derive(Clone, Copy)]
pub(crate) struct Allocated(NonZeroU64);

impl AllocatedId for Allocated {
    fn from_allocated(value: NonZeroU64) -> Self {
        Self(value)
    }

    fn allocated(self) -> NonZeroU64 {
        self.0
    }
}

/// Makes the next key, which signs from then on in the place of the one that
/// did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakeBounceKey {
    /// Its version, the next one of its table.
    pub version: u16,
    /// The generation of the server DEK it is derived from.
    pub key_generation: u32,
    /// When that is, UTC Unix milliseconds.
    pub at_unix_ms: i64,
}

/// Deletes the keys that stopped before a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneBounceKeys {
    /// That time, UTC Unix milliseconds.
    pub stopped_before_unix_ms: i64,
}

impl MakeBounceKey {
    pub(crate) fn check(&self, prepare: &mut Prepare<'_>) -> Result<(), IdentityError> {
        let next: Allocated = prepare.allocate(BOUNCE_KEYS.name)?;
        if next.allocated().get() != u64::from(self.version) {
            return Err(IdentityError::Outdated);
        }
        prepare.check_server_generation(KeyGeneration::new(self.key_generation)?)?;
        Ok(())
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), IdentityError> {
        tx.execute(
            "UPDATE bounce_keys SET stopped_at = ?1 WHERE stopped_at IS NULL",
            [self.at_unix_ms],
        )?;
        tx.execute(
            "INSERT INTO bounce_keys (version, key_generation, created_at) VALUES (?1, ?2, ?3)",
            (self.version, self.key_generation, self.at_unix_ms),
        )?;
        Ok(())
    }
}

impl PruneBounceKeys {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), IdentityError> {
        tx.execute(
            "DELETE FROM bounce_keys WHERE stopped_at < ?1",
            [self.stopped_before_unix_ms],
        )?;
        Ok(())
    }
}

pub(crate) fn golden_samples() -> Vec<IdentityOp> {
    let at_unix_ms = 1_796_515_200_000;
    vec![
        IdentityOp::MakeBounceKey(MakeBounceKey {
            version: 2,
            key_generation: 1,
            at_unix_ms,
        }),
        IdentityOp::PruneBounceKeys(PruneBounceKeys {
            stopped_before_unix_ms: at_unix_ms,
        }),
    ]
}
