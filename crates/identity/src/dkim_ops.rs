//! The ops and the table of the DKIM keys of the Hosted domains.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_crypto::KeyGeneration;
use tabellarius_directory::is_hosted_still;
use tabellarius_store::{DatabaseKind, KeyedHashColumns, Prepare, Table, TableLifecycle, Tx};
use tabellarius_types::dkim::{DkimKeyType, RecordNameTooLong, Selector};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, DomainId};
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass, OpLogResidue, ResidueBound};
use tabellarius_types::limits::DKIM_RETIRED_KEYS_MAX;
use tabellarius_types::utc::Utc;

use crate::{IdentityError, IdentityOp};

/// The DKIM keys of each domain.
pub(crate) const DKIM_KEYS: Table = Table {
    name: "dkim_keys",
    database: DatabaseKind::Global,
    // A retired key has neither a sealed form nor its generation.
    schema: "CREATE TABLE dkim_keys (
                 domain INTEGER NOT NULL,
                 selector TEXT NOT NULL COLLATE NOCASE,
                 type TEXT NOT NULL,
                 bits INTEGER NOT NULL,
                 public_key BLOB NOT NULL,
                 state TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 retired_at INTEGER,
                 key_generation INTEGER,
                 sealed_key BLOB,
                 PRIMARY KEY (domain, selector)
             ) STRICT;
             CREATE UNIQUE INDEX dkim_keys_in_use ON dkim_keys (domain, type, state)
                 WHERE state <> 'retired';",
    keyed_hash: Some(KeyedHashColumns {
        generation: "key_generation",
        expires_at: None,
    }),
};

/// Keys of a domain: nothing about a person.
pub(crate) const LIFECYCLE: TableLifecycle = TableLifecycle {
    table: DKIM_KEYS.name,
    database: DatabaseKind::Global,
    class: LifecycleClass::OpLogged,
    lifecycle: Lifecycle::NO_PERSONAL_DATA,
    residue: Some(OpLogResidue {
        what: "the ops that created, imported and sealed again a DKIM key, with the sealed form of its private key, which a retired, discarded or deleted one has nowhere else",
        bounded_by: &ResidueBound::REQUIRED,
    }),
};

/// Where a DKIM key stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkimKeyState {
    /// Its record is to be published. It signs nothing.
    Waiting,
    /// It signs.
    Signing,
    /// It signs nothing, and its private key is gone.
    Retired {
        /// Until when its record is to stay published (UTC Unix milliseconds).
        record_until_unix_ms: i64,
    },
}

impl DkimKeyState {
    /// Its name, as tables and answers have it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Signing => "signing",
            Self::Retired { .. } => "retired",
        }
    }
}

/// Why a change of the DKIM keys of a domain is refused, in words for an
/// Administrator.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DkimRefusal {
    /// The server does not host the domain.
    #[error("{domain} is not a Hosted domain: a subdomain needs to be one itself")]
    NotHosted {
        /// The domain.
        domain: DomainName,
    },
    /// New keys wait already.
    #[error(
        "{domain} has DKIM keys that wait for their records: `confirm` has them sign once the records are published, and `discard` deletes them"
    )]
    Waits {
        /// The domain.
        domain: DomainName,
    },
    /// No key waits.
    #[error("{domain} has no DKIM key that waits for its record")]
    NoneWaits {
        /// The domain.
        domain: DomainName,
    },
    /// The keys that wait are not those whose records were looked for.
    #[error("the DKIM keys of {domain} changed meanwhile, and nothing was done: try again")]
    Changed {
        /// The domain.
        domain: DomainName,
    },
    /// A key that is to sign does not open.
    #[error(
        "the DKIM key {selector} of {domain} cannot be used, and the log says why: `discard` it and make another"
    )]
    Unusable {
        /// The domain.
        domain: DomainName,
        /// Its selector.
        selector: Selector,
    },
    /// A key that is in the way cannot be read by this build.
    #[error(
        "the DKIM key {selector:?} of {domain} cannot be read by this server, and the log says why: if it waits for its record, `discard` deletes it; if it signs, `rotate` and `confirm` replace it"
    )]
    Unreadable {
        /// The domain.
        domain: DomainName,
        /// Its selector, as it is stored.
        selector: String,
    },
    /// The DNS has no room for the record.
    #[error(transparent)]
    NameTooLong(#[from] RecordNameTooLong),
    /// As many retired keys as a domain may have would be exceeded.
    #[error(
        "the records of the retired DKIM keys of {domain} are still needed, and a domain has {DKIM_RETIRED_KEYS_MAX} of them at most: this works from {}",
        Utc(*.from_unix_ms)
    )]
    TooManyRetired {
        /// The domain.
        domain: DomainName,
        /// When enough of them may go (UTC Unix milliseconds).
        from_unix_ms: i64,
    },
    /// Another key has the selector.
    #[error("{domain} has another DKIM key with the selector {selector}")]
    SelectorTaken {
        /// The domain.
        domain: DomainName,
        /// The selector.
        selector: Selector,
    },
    /// A key of that type signs already.
    #[error("{domain} signs with an {key_type} key already, whose selector is {selector}")]
    Signs {
        /// The domain.
        domain: DomainName,
        /// The type.
        key_type: DkimKeyType,
        /// The selector of the one that signs.
        selector: Selector,
    },
}

/// A DKIM key as an op stores it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDkimKey {
    /// Its selector.
    pub selector: Selector,
    /// Its type.
    pub key_type: DkimKeyType,
    /// Its size in bits.
    pub bits: u32,
    /// Its public key, as its record holds it.
    pub public_key: Vec<u8>,
    /// The server DEK generation the private key is sealed under.
    pub key_generation: u32,
    /// The sealed private key.
    pub sealed_key: Vec<u8>,
}

/// Stores new DKIM keys of a domain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddDkimKeys {
    /// The domain.
    pub domain: DomainId,
    /// The keys, one of a type at most.
    pub keys: Vec<StoredDkimKey>,
    /// When they were made, UTC Unix milliseconds.
    pub created_at_unix_ms: i64,
}

/// Has the keys of a domain that wait sign, and retires those of their types
/// that signed, whose private keys go.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmDkimKeys {
    /// The domain.
    pub domain: DomainId,
    /// The selectors of all its keys that wait.
    pub selectors: Vec<Selector>,
    /// When the others are retired, UTC Unix milliseconds.
    pub at_unix_ms: i64,
}

/// Deletes the keys of a domain that wait.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscardDkimKeys {
    /// The domain.
    pub domain: DomainId,
    /// The selectors of all its keys that wait, as they are stored: also those
    /// that are none for this build.
    pub selectors: Vec<String>,
}

/// Replaces the sealed form of a private key with one under a newer generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealDkimKey {
    /// The domain.
    pub domain: DomainId,
    /// The selector of the key.
    pub selector: Selector,
    /// The server DEK generation it is sealed under now.
    pub key_generation: u32,
    /// The sealed private key.
    pub sealed_key: Vec<u8>,
}

/// Deletes the keys of a domain that were retired before a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneDkimKeys {
    /// The domain.
    pub domain: DomainId,
    /// That time, UTC Unix milliseconds.
    pub retired_before_unix_ms: i64,
}

/// Deletes all the keys of a domain that is hosted no longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfDomain {
    /// The domain.
    pub domain: DomainId,
}

/// Refuses `state` for a key of `key_type` when `domain` has another in it.
fn check_is_free(
    prepare: &Prepare<'_>,
    domain: DomainId,
    key_type: DkimKeyType,
    state: DkimKeyState,
) -> Result<(), IdentityError> {
    let taken = prepare.query_optional(
        "SELECT 1 FROM dkim_keys WHERE domain = ?1 AND type = ?2 AND state = ?3",
        (number(domain), key_type.name(), state.name()),
        |_| Ok(()),
    )?;
    taken.map_or(Ok(()), |()| Err(IdentityError::Outdated))
}

fn check_is_hosted(prepare: &Prepare<'_>, domain: DomainId) -> Result<(), IdentityError> {
    if is_hosted_still(prepare, domain)? {
        Ok(())
    } else {
        Err(IdentityError::Outdated)
    }
}

/// Refuses `selectors` unless they are all those of the keys of `domain` that
/// wait.
fn check_wait(
    prepare: &Prepare<'_>,
    domain: DomainId,
    selectors: &[&str],
) -> Result<(), IdentityError> {
    let waiting: Vec<String> = prepare.query_rows(
        "SELECT selector FROM dkim_keys WHERE domain = ?1 AND state = ?2",
        (number(domain), DkimKeyState::Waiting.name()),
        |row| row.get(0),
    )?;
    let is_named = |waiting: &String| selectors.contains(&waiting.as_str());
    if waiting.len() == selectors.len() && waiting.iter().all(is_named) {
        Ok(())
    } else {
        Err(IdentityError::Outdated)
    }
}

impl AddDkimKeys {
    pub(crate) fn check(
        &self,
        prepare: &Prepare<'_>,
        state: DkimKeyState,
    ) -> Result<(), IdentityError> {
        check_is_hosted(prepare, self.domain)?;
        for key in &self.keys {
            check_is_free(prepare, self.domain, key.key_type, state)?;
            let taken = prepare.query_optional(
                "SELECT 1 FROM dkim_keys WHERE domain = ?1 AND selector = ?2",
                (number(self.domain), key.selector.as_str()),
                |_| Ok(()),
            )?;
            if taken.is_some() {
                return Err(IdentityError::Outdated);
            }
            prepare.check_server_generation(KeyGeneration::new(key.key_generation)?)?;
        }
        Ok(())
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>, state: DkimKeyState) -> Result<(), IdentityError> {
        for key in &self.keys {
            tx.execute(
                "INSERT INTO dkim_keys
                     (domain, selector, type, bits, public_key, state, created_at,
                      key_generation, sealed_key)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                (
                    number(self.domain),
                    key.selector.as_str(),
                    key.key_type.name(),
                    key.bits,
                    &key.public_key,
                    state.name(),
                    self.created_at_unix_ms,
                    key.key_generation,
                    &key.sealed_key,
                ),
            )?;
        }
        Ok(())
    }
}

impl ConfirmDkimKeys {
    pub(crate) fn check(&self, prepare: &Prepare<'_>) -> Result<(), IdentityError> {
        check_is_hosted(prepare, self.domain)?;
        let selectors: Vec<&str> = self.selectors.iter().map(Selector::as_str).collect();
        check_wait(prepare, self.domain, &selectors)
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), IdentityError> {
        for selector in &self.selectors {
            tx.execute(
                "UPDATE dkim_keys
                 SET state = 'retired', retired_at = ?3, key_generation = NULL, sealed_key = NULL
                 WHERE domain = ?1 AND state = 'signing'
                     AND type = (SELECT type FROM dkim_keys WHERE domain = ?1 AND selector = ?2)",
                (number(self.domain), selector.as_str(), self.at_unix_ms),
            )?;
            tx.execute(
                "UPDATE dkim_keys SET state = 'signing' WHERE domain = ?1 AND selector = ?2",
                (number(self.domain), selector.as_str()),
            )?;
        }
        Ok(())
    }
}

impl DiscardDkimKeys {
    pub(crate) fn check(&self, prepare: &Prepare<'_>) -> Result<(), IdentityError> {
        check_is_hosted(prepare, self.domain)?;
        let selectors: Vec<&str> = self.selectors.iter().map(String::as_str).collect();
        check_wait(prepare, self.domain, &selectors)
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), IdentityError> {
        for selector in &self.selectors {
            tx.execute(
                "DELETE FROM dkim_keys WHERE domain = ?1 AND selector = ?2",
                (number(self.domain), selector),
            )?;
        }
        Ok(())
    }
}

impl SealDkimKey {
    pub(crate) fn check(&self, prepare: &Prepare<'_>) -> Result<(), IdentityError> {
        let has_one = prepare.query_optional(
            "SELECT 1 FROM dkim_keys
             WHERE domain = ?1 AND selector = ?2 AND sealed_key IS NOT NULL",
            (number(self.domain), self.selector.as_str()),
            |_| Ok(()),
        )?;
        has_one.ok_or(IdentityError::Outdated)?;
        prepare.check_server_generation(KeyGeneration::new(self.key_generation)?)?;
        Ok(())
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), IdentityError> {
        tx.execute(
            "UPDATE dkim_keys SET key_generation = ?3, sealed_key = ?4
             WHERE domain = ?1 AND selector = ?2",
            (
                number(self.domain),
                self.selector.as_str(),
                self.key_generation,
                &self.sealed_key,
            ),
        )?;
        Ok(())
    }
}

impl PruneDkimKeys {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), IdentityError> {
        tx.execute(
            "DELETE FROM dkim_keys WHERE domain = ?1 AND state = 'retired' AND retired_at < ?2",
            (number(self.domain), self.retired_before_unix_ms),
        )?;
        Ok(())
    }
}

impl OfDomain {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), IdentityError> {
        tx.execute(
            "DELETE FROM dkim_keys WHERE domain = ?1",
            [number(self.domain)],
        )?;
        Ok(())
    }
}

/// `id` as the table has it.
pub(crate) fn number(id: DomainId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The id a row has as `number`.
pub(crate) fn id_of(number: i64) -> Option<DomainId> {
    NonZeroU64::new(u64::try_from(number).ok()?).map(DomainId::from_allocated)
}

pub(crate) fn golden_samples() -> Vec<IdentityOp> {
    let domain = DomainId::from_allocated(NonZeroU64::MIN);
    let at = 1_796_515_200_000;
    let key = |key_type, byte| StoredDkimKey {
        selector: Selector::of_day(at, key_type, |_| false),
        key_type,
        bits: 256,
        public_key: vec![byte; 32],
        key_generation: 1,
        sealed_key: vec![byte; 48],
    };
    let [first, second] = [(DkimKeyType::Ed25519, 1), (DkimKeyType::Rsa, 2)]
        .map(|(key_type, byte)| key(key_type, byte));
    let selectors = vec![first.selector.clone(), second.selector.clone()];
    vec![
        IdentityOp::CreateDkimKeys(AddDkimKeys {
            domain,
            keys: vec![first.clone(), second],
            created_at_unix_ms: at,
        }),
        IdentityOp::ImportDkimKey(AddDkimKeys {
            domain,
            keys: vec![first.clone()],
            created_at_unix_ms: at,
        }),
        IdentityOp::ConfirmDkimKeys(ConfirmDkimKeys {
            domain,
            selectors: selectors.clone(),
            at_unix_ms: at,
        }),
        IdentityOp::DiscardDkimKeys(DiscardDkimKeys {
            domain,
            selectors: selectors.iter().map(Selector::to_string).collect(),
        }),
        IdentityOp::SealDkimKey(SealDkimKey {
            domain,
            selector: first.selector,
            key_generation: 2,
            sealed_key: vec![3; 48],
        }),
        IdentityOp::PruneDkimKeys(PruneDkimKeys {
            domain,
            retired_before_unix_ms: at,
        }),
        IdentityOp::DeleteDkimKeys(OfDomain { domain }),
    ]
}
