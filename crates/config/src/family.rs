//! The ops and the tables of the settings and of the secrets.

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, KeyedHashColumns, OpFamily, Prepare, SealedSecret, StorageEffect,
    Table, TableLifecycle, Tx, TxError, Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};

use crate::value::Value;

const SETTINGS: &str = "settings";
const SECRETS: &str = "secrets";

/// Why an op of the settings failed.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct SettingsError(#[from] TxError);

/// Stores the value of a setting. Only [`Settings::set`] builds one, once
/// the value is accepted.
///
/// [`Settings::set`]: crate::Settings::set
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSetting {
    key: String,
    /// The code of the value's kind.
    kind: u8,
    /// The value's text form.
    value: String,
}

impl StoreSetting {
    pub(crate) fn new(key: &str, value: &Value) -> Self {
        Self {
            key: key.to_owned(),
            kind: value.kind().code(),
            value: value.to_string(),
        }
    }
}

/// Stores a secret, sealed and bound to its key, in the place of the one
/// before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSecret {
    pub(crate) key: String,
    pub(crate) secret: SealedSecret,
}

/// Removes a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveSecret {
    pub(crate) key: String,
}

/// What the sealed secret of `key` is bound to: no other row opens it.
pub(crate) fn secret_context(key: &str) -> Vec<u8> {
    [b"secrets/", key.as_bytes()].concat()
}

/// The ops of [`SettingsFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsOp {
    /// Variant 1.
    StoreSetting(StoreSetting),
    /// Variant 2.
    StoreSecret(StoreSecret),
    /// Variant 3.
    RemoveSecret(RemoveSecret),
}

/// The op family of the settings.
pub struct SettingsFamily;

impl OpFamily for SettingsFamily {
    const ID: FamilyId = FamilyId::SETTINGS;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "StoreSetting", StorageEffect::Grows),
        variant(2, "StoreSecret", StorageEffect::Grows),
        variant(3, "RemoveSecret", StorageEffect::DoesNotGrow),
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: SETTINGS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE settings (
                     key TEXT PRIMARY KEY,
                     kind INTEGER NOT NULL,
                     value TEXT NOT NULL
                 ) STRICT, WITHOUT ROWID;",
            keyed_hash: None,
        },
        Table {
            name: SECRETS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE secrets (
                         key TEXT PRIMARY KEY NOT NULL,
                         key_generation INTEGER NOT NULL,
                         sealed BLOB NOT NULL
                     ) STRICT;",
            keyed_hash: Some(KeyedHashColumns {
                generation: "key_generation",
                expires_at: None,
            }),
        },
    ];
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: SETTINGS,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            // The policy of the server, but for the settings registered as
            // about a person.
            lifecycle: Lifecycle {
                personal_data: PersonalData::Identity,
                retention: Retention::UntilEvent(LifecycleEvent::SettingChanged),
                deletion: &[DeletionHook::OwningOp],
            },
            residue: Some(OpLogResidue {
                what: "the ops that stored the earlier values of a setting about a person",
                bounded_by: &ResidueBound::REQUIRED,
            }),
        },
        TableLifecycle {
            table: SECRETS,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            // The keys of the server to services, which are about nobody.
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
    ];

    type Op = SettingsOp;
    type Error = SettingsError;

    fn variant(op: &SettingsOp) -> u16 {
        match op {
            SettingsOp::StoreSetting(_) => 1,
            SettingsOp::StoreSecret(_) => 2,
            SettingsOp::RemoveSecret(_) => 3,
        }
    }

    fn encode(op: &SettingsOp) -> Result<Vec<u8>, CodecError> {
        match op {
            SettingsOp::StoreSetting(payload) => encode_payload(payload),
            SettingsOp::StoreSecret(payload) => encode_payload(payload),
            SettingsOp::RemoveSecret(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<SettingsOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(SettingsOp::StoreSetting),
            (2, 1) => decode_payload(payload).map(SettingsOp::StoreSecret),
            (3, 1) => decode_payload(payload).map(SettingsOp::RemoveSecret),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: SettingsOp, prepare: &mut Prepare<'_>) -> Result<SettingsOp, SettingsError> {
        if let SettingsOp::StoreSecret(StoreSecret { secret, .. }) = &op {
            prepare.check_sealed_secret(secret)?;
        }
        Ok(op)
    }

    fn apply(op: &SettingsOp, tx: &Tx<'_>) -> Result<(), SettingsError> {
        match op {
            SettingsOp::StoreSetting(StoreSetting { key, kind, value }) => tx.execute(
                "INSERT INTO settings (key, kind, value) VALUES (?1, ?2, ?3)
             ON CONFLICT (key) DO UPDATE SET kind = excluded.kind, value = excluded.value",
                (key, kind, value),
            )?,
            SettingsOp::StoreSecret(StoreSecret { key, secret }) => tx.execute(
                "INSERT INTO secrets (key, key_generation, sealed) VALUES (?1, ?2, ?3)
                 ON CONFLICT (key) DO UPDATE SET key_generation = excluded.key_generation,
                     sealed = excluded.sealed",
                (key, secret.key_generation, &secret.sealed),
            )?,
            SettingsOp::RemoveSecret(RemoveSecret { key }) => {
                tx.execute("DELETE FROM secrets WHERE key = ?1", [key])?
            }
        };
        Ok(())
    }

    fn golden_samples() -> Vec<SettingsOp> {
        let key = || "reputation.key.spamhaus".to_owned();
        vec![
            SettingsOp::StoreSetting(StoreSetting::new(
                "server.drain_deadline",
                &Value::Duration(std::time::Duration::from_secs(3)),
            )),
            SettingsOp::StoreSecret(StoreSecret {
                key: key(),
                secret: SealedSecret {
                    key_generation: 1,
                    sealed: vec![0x5e, 0xa1, 0xed],
                },
            }),
            SettingsOp::RemoveSecret(RemoveSecret { key: key() }),
        ]
    }
}

const fn variant(number: u16, name: &'static str, storage: StorageEffect) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database: DatabaseKind::Global,
        storage,
        derived: &[],
    }
}
