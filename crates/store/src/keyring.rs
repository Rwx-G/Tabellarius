//! The keyring family (AD-9 Hierarchy), owned by the store: the wrapped
//! account and Shadow DEK generations and the account blob-id keys, in
//! `global.db`, and the account DEK generations retired since. It never
//! holds the server DEK, which lives only in `server.keys`. Keys are created at random by the caller (through
//! [`crate::Store`]) before an op is built, so ops carry wrapped keys only
//! and replay rebuilds the same rows.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use tabellarius_crypto::{
    CryptoError, KekGeneration, KeyGeneration, KeyKind, Keyring, MacKey, MasterKeys,
    WRAPPED_KEY_LEN, WrappedKey,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, OpLogResidue, PersonalData, ResidueBound, Retention,
};

use crate::error::StoreError;
use crate::lifecycle::TableLifecycle;
use crate::ops::{
    CodecError, DatabaseKind, OpFamily, StorageEffect, Table, Variant, decode_payload,
    encode_payload,
};
use crate::tx::{Tx, TxError};

/// The table holding every wrapped key copy.
pub(crate) const KEYRING_TABLE: &str = "keyring_keys";

/// The table recording each retired account DEK generation; its wrapped
/// copies stay in [`KEYRING_TABLE`], and no account keyring holds it again.
pub(crate) const RETIRED_KEYS_TABLE: &str = "keyring_retired";

/// The first DEK generation of an account.
pub(crate) const FIRST_DEK_GENERATION: u32 = 1;

/// Whose key a row holds: an account, or the Shadow mode sample when
/// `None`.
pub type KeyOwner = Option<AccountId>;

/// How an owner is stored and named in a wrapping context.
pub(crate) fn owner_text(owner: KeyOwner) -> String {
    match owner {
        Some(account) => format!("account/{account}"),
        None => "shadow".to_owned(),
    }
}

/// The context a key of `owner` and `kind` is wrapped with: a key moved to
/// another owner or another kind does not unwrap.
pub(crate) fn wrapping_context(owner: KeyOwner, kind: KeyKind) -> Vec<u8> {
    let mut context = b"tabellarius keyring v1\0".to_vec();
    context.extend_from_slice(owner_text(owner).as_bytes());
    context.push(0);
    context.push(kind.code());
    context
}

/// An account's first DEK generation and its blob-id key, recorded when
/// its store is created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAccountKeys {
    /// The account.
    pub account: AccountId,
    /// Its DEK generation 1, wrapped.
    pub dek: Vec<u8>,
    /// Its blob-id key, wrapped; it never rotates.
    pub blob_id_key: Vec<u8>,
}

/// A new DEK generation of an account, after a rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddAccountDek {
    /// The account.
    pub account: AccountId,
    /// The next generation, wrapped.
    pub dek: Vec<u8>,
}

/// An account DEK generation retired, once no page of the account's
/// database and no blob of the account is sealed under it (story 1.19).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetireAccountDek {
    /// The account.
    pub account: AccountId,
    /// The generation retired; never the newest.
    pub generation: u32,
}

/// A new Shadow DEK generation (the first one included).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddShadowDek {
    /// The next generation, wrapped.
    pub dek: Vec<u8>,
}

/// Every Shadow DEK generation destroyed, when the mode ends: what is sealed
/// under one opens to nobody from then on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestroyShadowDek {}

/// A copy of a recorded key under another KEK generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCopy {
    /// Whose key it is.
    pub owner: KeyOwner,
    /// The copy, wrapped.
    pub wrapped: Vec<u8>,
}

/// Copies of recorded keys re-wrapped under the current KEK generation, on
/// a KEK rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewrapKeys {
    /// The copies.
    pub copies: Vec<KeyCopy>,
}

/// The ops of [`KeyringFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyringOp {
    /// Variant 1.
    CreateAccountKeys(CreateAccountKeys),
    /// Variant 2.
    AddAccountDek(AddAccountDek),
    /// Variant 3.
    AddShadowDek(AddShadowDek),
    /// Variant 4.
    RewrapKeys(RewrapKeys),
    /// Variant 5.
    RetireAccountDek(RetireAccountDek),
    /// Variant 6.
    DestroyShadowDek(DestroyShadowDek),
}

/// Why a keyring op failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// A wrapped key that does not parse.
    #[error("a wrapped key is malformed: {0}")]
    Malformed(#[source] CryptoError),
    /// A wrapped key of another kind or generation than the op records.
    #[error(
        "{owner}: expected a {expected} of generation {generation}, found a {found_kind} of generation {found_generation}"
    )]
    UnexpectedKey {
        /// Whose key.
        owner: String,
        /// The kind the op records.
        expected: KeyKind,
        /// The generation it records.
        generation: u32,
        /// The kind found.
        found_kind: KeyKind,
        /// The generation found.
        found_generation: u32,
    },
    /// An account that already has keys.
    #[error("{0} already has keys")]
    AccountHasKeys(String),
    /// A new generation for an account without keys.
    #[error("{0} has no keys")]
    NoKeys(String),
    /// A copy that the keyring already holds with other bytes.
    #[error(
        "{owner} already holds another copy of {kind} generation {generation} under KEK generation {kek_generation}"
    )]
    ConflictingCopy {
        /// Whose key.
        owner: String,
        /// Its kind.
        kind: KeyKind,
        /// Its generation.
        generation: u32,
        /// The KEK generation of the copy.
        kek_generation: u32,
    },
    /// A retirement of an account's newest DEK generation.
    #[error("{owner}: DEK generation {generation} is the newest and cannot be retired")]
    RetiringNewest {
        /// Whose key.
        owner: String,
        /// The generation.
        generation: u32,
    },
    /// A copy of a key the keyring does not record.
    #[error("{owner} has no {kind} of generation {generation} to copy")]
    UnknownKey {
        /// Whose key.
        owner: String,
        /// Its kind.
        kind: KeyKind,
        /// Its generation.
        generation: u32,
    },
}

/// The store's keyring family.
pub struct KeyringFamily;

impl OpFamily for KeyringFamily {
    const ID: FamilyId = FamilyId::KEYRING;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "CreateAccountKeys",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "AddAccountDek",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 3,
            name: "AddShadowDek",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 4,
            name: "RewrapKeys",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 5,
            name: "RetireAccountDek",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 6,
            name: "DestroyShadowDek",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: KEYRING_TABLE,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE keyring_keys (
                     owner TEXT NOT NULL,
                     kind INTEGER NOT NULL,
                     generation INTEGER NOT NULL,
                     kek_generation INTEGER NOT NULL,
                     wrapped BLOB NOT NULL,
                     PRIMARY KEY (owner, kind, generation, kek_generation)
                 ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: RETIRED_KEYS_TABLE,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE keyring_retired (
                     owner TEXT NOT NULL,
                     kind INTEGER NOT NULL,
                     generation INTEGER NOT NULL,
                     PRIMARY KEY (owner, kind, generation)
                 ) STRICT;",
            keyed_hash: None,
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: KEYRING_TABLE,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Credentials,
                retention: Retention::WhileAccountExists,
                deletion: &[DeletionHook::AccountDestruction, DeletionHook::OwningOp],
            },
            residue: Some(OpLogResidue {
                what: "the keyring ops of a destroyed account or of an ended Shadow mode: its DEK generations and blob-id key, wrapped under the KEK generations of their time",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: RETIRED_KEYS_TABLE,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle {
                personal_data: PersonalData::Metadata,
                retention: Retention::WhileAccountExists,
                deletion: &[DeletionHook::AccountDestruction],
            },
            residue: Some(OpLogResidue {
                what: "the retirements of a destroyed account's DEK generations: the account id and the generation numbers, no key",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
    ];

    type Op = KeyringOp;
    type Error = KeyringError;

    fn variant(op: &KeyringOp) -> u16 {
        match op {
            KeyringOp::CreateAccountKeys(_) => 1,
            KeyringOp::AddAccountDek(_) => 2,
            KeyringOp::AddShadowDek(_) => 3,
            KeyringOp::RewrapKeys(_) => 4,
            KeyringOp::RetireAccountDek(_) => 5,
            KeyringOp::DestroyShadowDek(_) => 6,
        }
    }

    fn encode(op: &KeyringOp) -> Result<Vec<u8>, CodecError> {
        match op {
            KeyringOp::CreateAccountKeys(payload) => encode_payload(payload),
            KeyringOp::AddAccountDek(payload) => encode_payload(payload),
            KeyringOp::AddShadowDek(payload) => encode_payload(payload),
            KeyringOp::RewrapKeys(payload) => encode_payload(payload),
            KeyringOp::RetireAccountDek(payload) => encode_payload(payload),
            KeyringOp::DestroyShadowDek(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<KeyringOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(KeyringOp::CreateAccountKeys),
            (2, 1) => decode_payload(payload).map(KeyringOp::AddAccountDek),
            (3, 1) => decode_payload(payload).map(KeyringOp::AddShadowDek),
            (4, 1) => decode_payload(payload).map(KeyringOp::RewrapKeys),
            (5, 1) => decode_payload(payload).map(KeyringOp::RetireAccountDek),
            (6, 1) => decode_payload(payload).map(KeyringOp::DestroyShadowDek),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn apply(op: &KeyringOp, tx: &Tx<'_>) -> Result<(), KeyringError> {
        match op {
            KeyringOp::CreateAccountKeys(CreateAccountKeys {
                account,
                dek,
                blob_id_key,
            }) => {
                let owner = Some(*account);
                if newest_recorded(tx, owner, KeyKind::AccountDek)?.is_some() {
                    return Err(KeyringError::AccountHasKeys(owner_text(owner)));
                }
                let dek = expect_key(owner, dek, KeyKind::AccountDek, FIRST_DEK_GENERATION)?;
                let blob_id_key = expect_key(owner, blob_id_key, KeyKind::BlobIdKey, 0)?;
                insert(tx, owner, &dek)?;
                insert(tx, owner, &blob_id_key)
            }
            KeyringOp::AddAccountDek(AddAccountDek { account, dek }) => {
                let owner = Some(*account);
                let newest = newest_recorded(tx, owner, KeyKind::AccountDek)?
                    .ok_or_else(|| KeyringError::NoKeys(owner_text(owner)))?;
                let dek = expect_key(owner, dek, KeyKind::AccountDek, newest + 1)?;
                insert(tx, owner, &dek)
            }
            KeyringOp::AddShadowDek(AddShadowDek { dek }) => {
                let next = newest_recorded(tx, None, KeyKind::ShadowDek)?
                    .map_or(FIRST_DEK_GENERATION, |newest| newest + 1);
                let dek = expect_key(None, dek, KeyKind::ShadowDek, next)?;
                insert(tx, None, &dek)
            }
            KeyringOp::RewrapKeys(RewrapKeys { copies }) => {
                for KeyCopy { owner, wrapped } in copies {
                    let copy = WrappedKey::from_bytes(wrapped).map_err(KeyringError::Malformed)?;
                    let kind = copy.kind();
                    let generation = copy.key_generation().get();
                    if !recorded(tx, *owner, kind, generation)? {
                        return Err(KeyringError::UnknownKey {
                            owner: owner_text(*owner),
                            kind,
                            generation,
                        });
                    }
                    insert(tx, *owner, &copy)?;
                }
                Ok(())
            }
            KeyringOp::RetireAccountDek(RetireAccountDek {
                account,
                generation,
            }) => {
                let owner = Some(*account);
                let kind = KeyKind::AccountDek;
                if !recorded(tx, owner, kind, *generation)? {
                    return Err(KeyringError::UnknownKey {
                        owner: owner_text(owner),
                        kind,
                        generation: *generation,
                    });
                }
                if newest_recorded(tx, owner, kind)? == Some(*generation) {
                    return Err(KeyringError::RetiringNewest {
                        owner: owner_text(owner),
                        generation: *generation,
                    });
                }
                tx.execute(
                    "INSERT INTO keyring_retired (owner, kind, generation) VALUES (?1, ?2, ?3)
                     ON CONFLICT DO NOTHING",
                    (owner_text(owner), kind.code(), *generation),
                )?;
                Ok(())
            }
            KeyringOp::DestroyShadowDek(DestroyShadowDek {}) => {
                let owner = owner_text(None);
                let destroyed =
                    tx.execute("DELETE FROM keyring_keys WHERE owner = ?1", [&owner])?;
                if destroyed == 0 {
                    return Err(KeyringError::NoKeys(owner));
                }
                Ok(())
            }
        }
    }

    fn golden_samples() -> Vec<KeyringOp> {
        let account = AccountId::from_allocated(NonZeroU64::MIN);
        let wrapped = |fill: u8| vec![fill; WRAPPED_KEY_LEN];
        vec![
            KeyringOp::CreateAccountKeys(CreateAccountKeys {
                account,
                dek: wrapped(0x11),
                blob_id_key: wrapped(0x22),
            }),
            KeyringOp::AddAccountDek(AddAccountDek {
                account,
                dek: wrapped(0x33),
            }),
            KeyringOp::AddShadowDek(AddShadowDek { dek: wrapped(0x44) }),
            KeyringOp::RewrapKeys(RewrapKeys {
                copies: vec![
                    KeyCopy {
                        owner: Some(account),
                        wrapped: wrapped(0x55),
                    },
                    KeyCopy {
                        owner: None,
                        wrapped: wrapped(0x66),
                    },
                ],
            }),
            KeyringOp::RetireAccountDek(RetireAccountDek {
                account,
                generation: 1,
            }),
            KeyringOp::DestroyShadowDek(DestroyShadowDek {}),
        ]
    }
}

/// `bytes` parsed, when it is a key of `kind` and `generation`.
fn expect_key(
    owner: KeyOwner,
    bytes: &[u8],
    kind: KeyKind,
    generation: u32,
) -> Result<WrappedKey, KeyringError> {
    let key = WrappedKey::from_bytes(bytes).map_err(KeyringError::Malformed)?;
    if key.kind() != kind || key.key_generation().get() != generation {
        return Err(KeyringError::UnexpectedKey {
            owner: owner_text(owner),
            expected: kind,
            generation,
            found_kind: key.kind(),
            found_generation: key.key_generation().get(),
        });
    }
    Ok(key)
}

fn newest_recorded(tx: &Tx<'_>, owner: KeyOwner, kind: KeyKind) -> Result<Option<u32>, TxError> {
    Ok(tx
        .query_optional(
            "SELECT max(generation) FROM keyring_keys WHERE owner = ?1 AND kind = ?2",
            (owner_text(owner), kind.code()),
            |row| row.get::<_, Option<u32>>(0),
        )?
        .flatten())
}

fn recorded(tx: &Tx<'_>, owner: KeyOwner, kind: KeyKind, generation: u32) -> Result<bool, TxError> {
    Ok(tx
        .query_optional(
            "SELECT 1 FROM keyring_keys WHERE owner = ?1 AND kind = ?2 AND generation = ?3",
            (owner_text(owner), kind.code(), generation),
            |_| Ok(()),
        )?
        .is_some())
}

/// Records `key`; the same bytes recorded already are kept, other bytes
/// under the same KEK generation fail the op.
fn insert(tx: &Tx<'_>, owner: KeyOwner, key: &WrappedKey) -> Result<(), KeyringError> {
    let wrapped = key.to_bytes().to_vec();
    let recorded = tx.query_optional(
        "SELECT wrapped FROM keyring_keys
         WHERE owner = ?1 AND kind = ?2 AND generation = ?3 AND kek_generation = ?4",
        (
            owner_text(owner),
            key.kind().code(),
            key.key_generation().get(),
            key.kek_generation().get(),
        ),
        |row| row.get::<_, Vec<u8>>(0),
    )?;
    match recorded {
        Some(recorded) if recorded == wrapped => Ok(()),
        Some(_) => Err(KeyringError::ConflictingCopy {
            owner: owner_text(owner),
            kind: key.kind(),
            generation: key.key_generation().get(),
            kek_generation: key.kek_generation().get(),
        }),
        None => {
            tx.execute(
                "INSERT INTO keyring_keys (owner, kind, generation, kek_generation, wrapped)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (
                    owner_text(owner),
                    key.kind().code(),
                    key.key_generation().get(),
                    key.kek_generation().get(),
                    wrapped,
                ),
            )?;
            Ok(())
        }
    }
}

/// One recorded copy, read back.
pub(crate) struct StoredCopy {
    kind: KeyKind,
    generation: u32,
    wrapped: WrappedKey,
}

/// Every copy recorded for `owner`, of every kind and generation.
fn copies_of(connection: &Connection, owner: KeyOwner) -> rusqlite::Result<Vec<StoredCopy>> {
    copies_where(connection, owner, "")
}

/// Every copy recorded for `owner` but those of retired generations.
fn live_copies_of(connection: &Connection, owner: KeyOwner) -> rusqlite::Result<Vec<StoredCopy>> {
    copies_where(
        connection,
        owner,
        "AND NOT EXISTS (SELECT 1 FROM keyring_retired AS retired
                         WHERE retired.owner = keys.owner AND retired.kind = keys.kind
                           AND retired.generation = keys.generation)",
    )
}

/// The copies recorded for `owner` that `condition` (an `AND` clause on
/// the row `keys`) keeps.
fn copies_where(
    connection: &Connection,
    owner: KeyOwner,
    condition: &str,
) -> rusqlite::Result<Vec<StoredCopy>> {
    let mut statement = connection.prepare(&format!(
        "SELECT wrapped FROM keyring_keys AS keys WHERE owner = ?1 {condition}
         ORDER BY kind, generation, kek_generation"
    ))?;
    let blobs = statement
        .query_map([owner_text(owner)], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    blobs
        .into_iter()
        .map(|blob| {
            let wrapped = WrappedKey::from_bytes(&blob).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    Box::new(error),
                )
            })?;
            Ok(StoredCopy {
                kind: wrapped.kind(),
                generation: wrapped.key_generation().get(),
                wrapped,
            })
        })
        .collect()
}

/// Per key of `kind`, the copy to unwrap: under the current KEK
/// generation when there is one, else under any loaded one. A key recorded
/// with no copy under a loaded KEK generation is an error naming it.
fn usable_copies(
    owner: KeyOwner,
    copies: Vec<StoredCopy>,
    kind: KeyKind,
    master_keys: &MasterKeys,
) -> Result<BTreeMap<u32, WrappedKey>, StoreError> {
    let loaded: Vec<KekGeneration> = master_keys.generations().collect();
    let current = master_keys.current_generation();
    let mut recorded: BTreeMap<u32, Option<WrappedKey>> = BTreeMap::new();
    for copy in copies.into_iter().filter(|copy| copy.kind == kind) {
        let kept = recorded.entry(copy.generation).or_default();
        if !loaded.contains(&copy.wrapped.kek_generation()) {
            continue;
        }
        if kept
            .as_ref()
            .is_none_or(|kept| kept.kek_generation() != current)
        {
            *kept = Some(copy.wrapped);
        }
    }
    recorded
        .into_iter()
        .map(|(generation, copy)| {
            copy.map(|copy| (generation, copy))
                .ok_or_else(|| StoreError::KeyNotLoaded {
                    owner: owner_text(owner),
                    kind,
                    generation,
                })
        })
        .collect()
}

/// Every copy recorded for `owner` but those of its retired generations,
/// or `None` when the keyring table does not exist yet.
pub(crate) fn recorded_copies(
    connection: &Connection,
    owner: KeyOwner,
) -> rusqlite::Result<Option<Vec<StoredCopy>>> {
    let keyring_exists = connection.query_row(
        "SELECT count(*) > 0 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
        [KEYRING_TABLE],
        |row| row.get::<_, bool>(0),
    )?;
    if !keyring_exists {
        return Ok(None);
    }
    live_copies_of(connection, owner).map(Some)
}

/// The account DEK generations of `account`, unwrapped from its recorded
/// `copies`, and its blob-id key. An account without keys is
/// [`StoreError::UnknownAccount`].
pub(crate) fn account_keys(
    copies: Option<Vec<StoredCopy>>,
    master_keys: &MasterKeys,
    account: AccountId,
) -> Result<(Keyring, MacKey), StoreError> {
    let owner = Some(account);
    let copies = copies.ok_or(StoreError::UnknownAccount { account })?;
    let (blob_id_copies, copies): (Vec<_>, Vec<_>) = copies
        .into_iter()
        .partition(|copy| copy.kind == KeyKind::BlobIdKey);
    let mut keyring = Keyring::new(KeyKind::AccountDek).map_err(StoreError::Key)?;
    let deks = usable_copies(owner, copies, KeyKind::AccountDek, master_keys)?;
    if deks.is_empty() {
        return Err(StoreError::UnknownAccount { account });
    }
    let dek_context = wrapping_context(owner, KeyKind::AccountDek);
    for wrapped in deks.values() {
        let dek = master_keys
            .unwrap_dek(wrapped, &dek_context)
            .map_err(StoreError::Key)?;
        keyring.insert(dek).map_err(StoreError::Key)?;
    }
    let blob_id_key = usable_copies(owner, blob_id_copies, KeyKind::BlobIdKey, master_keys)?
        .into_values()
        .next()
        .ok_or(StoreError::UnknownAccount { account })?;
    let blob_id_key = master_keys
        .unwrap_blob_id_key(&blob_id_key, &wrapping_context(owner, KeyKind::BlobIdKey))
        .map_err(StoreError::Key)?;
    Ok((keyring, blob_id_key))
}

/// The Shadow DEK generations, unwrapped from the recorded `copies`; none when
/// there is no key, so no sample.
pub(crate) fn shadow_keyring(
    copies: Option<Vec<StoredCopy>>,
    master_keys: &MasterKeys,
) -> Result<Option<Keyring>, StoreError> {
    let kind = KeyKind::ShadowDek;
    let deks = usable_copies(None, copies.unwrap_or_default(), kind, master_keys)?;
    if deks.is_empty() {
        return Ok(None);
    }
    let mut keyring = Keyring::new(kind).map_err(StoreError::Key)?;
    let context = wrapping_context(None, kind);
    for wrapped in deks.values() {
        let dek = master_keys
            .unwrap_dek(wrapped, &context)
            .map_err(StoreError::Key)?;
        keyring.insert(dek).map_err(StoreError::Key)?;
    }
    Ok(Some(keyring))
}

/// The newest generation recorded for `owner` and `kind`.
pub(crate) fn newest_generation(
    connection: &Connection,
    path: &std::path::Path,
    owner: KeyOwner,
    kind: KeyKind,
) -> Result<Option<KeyGeneration>, StoreError> {
    let newest: Option<u32> = connection
        .query_row(
            "SELECT max(generation) FROM keyring_keys WHERE owner = ?1 AND kind = ?2",
            (owner_text(owner), kind.code()),
            |row| row.get(0),
        )
        .map_err(StoreError::sql(path))?;
    newest
        .map(|generation| KeyGeneration::new(generation).map_err(StoreError::Key))
        .transpose()
}

/// A copy under the current KEK generation of every recorded key that has
/// none, re-wrapped from a loaded copy and checked to hold the key of
/// every other loaded copy. A key with no loaded copy is an error.
pub(crate) fn copies_to_rewrap(
    connection: &Connection,
    path: &std::path::Path,
    master_keys: &MasterKeys,
) -> Result<Vec<KeyCopy>, StoreError> {
    let current = master_keys.current_generation();
    let owners: Vec<String> = connection
        .prepare("SELECT DISTINCT owner FROM keyring_keys ORDER BY owner")
        .and_then(|mut statement| {
            statement
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()
        })
        .map_err(StoreError::sql(path))?;
    let mut copies = Vec::new();
    for text in owners {
        let owner = parse_owner(&text).ok_or_else(|| StoreError::Bookkeeping {
            database: path.to_path_buf(),
            reason: format!("the keyring names an unknown owner {text:?}"),
        })?;
        let stored = copies_of(connection, owner).map_err(StoreError::sql(path))?;
        let mut by_key: BTreeMap<(u8, u32), Vec<WrappedKey>> = BTreeMap::new();
        for copy in stored {
            by_key
                .entry((copy.kind.code(), copy.generation))
                .or_default()
                .push(copy.wrapped);
        }
        for key_copies in by_key.values() {
            if key_copies
                .iter()
                .any(|copy| copy.kek_generation() == current)
            {
                continue;
            }
            let loaded: Vec<&WrappedKey> = key_copies
                .iter()
                .filter(|copy| {
                    master_keys
                        .generations()
                        .any(|kek| kek == copy.kek_generation())
                })
                .collect();
            let Some(source) = loaded.first() else {
                let named = &key_copies[0];
                return Err(StoreError::KeyNotLoaded {
                    owner: owner_text(owner),
                    kind: named.kind(),
                    generation: named.key_generation().get(),
                });
            };
            let context = wrapping_context(owner, source.kind());
            let rewrapped = master_keys
                .rewrap(source, &context, &context)
                .map_err(StoreError::Key)?;
            for recorded in &loaded {
                if !master_keys
                    .wrap_the_same_key(recorded, &context, &rewrapped, &context)
                    .map_err(StoreError::Key)?
                {
                    return Err(StoreError::KeyCopiesDiffer {
                        owner: owner_text(owner),
                        kind: source.kind(),
                        generation: source.key_generation().get(),
                    });
                }
            }
            copies.push(KeyCopy {
                owner,
                wrapped: rewrapped.to_bytes().to_vec(),
            });
        }
    }
    Ok(copies)
}

fn parse_owner(text: &str) -> Option<KeyOwner> {
    if text == "shadow" {
        return Some(None);
    }
    text.strip_prefix("account/")?.parse().ok().map(Some)
}

/// Creates a key of `kind` and `generation` for `owner` at random,
/// wrapped under the current KEK generation, ready for an op.
pub(crate) fn create_key(
    master_keys: &MasterKeys,
    owner: KeyOwner,
    kind: KeyKind,
    generation: u32,
) -> Result<WrappedKey, StoreError> {
    let generation = KeyGeneration::new(generation).map_err(StoreError::Key)?;
    master_keys
        .create_key(kind, generation, &wrapping_context(owner, kind))
        .map_err(StoreError::Key)
}
