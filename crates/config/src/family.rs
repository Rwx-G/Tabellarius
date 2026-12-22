//! The op and the table of the settings.

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, OpFamily, StorageEffect, Table, TableLifecycle, Tx, TxError, Variant,
    decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};

use crate::value::Value;

const SETTINGS: &str = "settings";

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

/// The ops of [`SettingsFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsOp {
    /// Variant 1.
    StoreSetting(StoreSetting),
}

/// The op family of the settings.
pub struct SettingsFamily;

impl OpFamily for SettingsFamily {
    const ID: FamilyId = FamilyId::SETTINGS;
    const VARIANTS: &'static [Variant] = &[Variant {
        number: 1,
        name: "StoreSetting",
        version: 1,
        database: DatabaseKind::Global,
        storage: StorageEffect::Grows,
        derived: &[],
    }];
    const TABLES: &'static [Table] = &[Table {
        name: SETTINGS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE settings (
                     key TEXT PRIMARY KEY,
                     kind INTEGER NOT NULL,
                     value TEXT NOT NULL
                 ) STRICT, WITHOUT ROWID;",
        keyed_hash: None,
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[TableLifecycle {
        table: SETTINGS,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        // The policy of the server, but for the settings registered as about
        // a person.
        lifecycle: Lifecycle {
            personal_data: PersonalData::Identity,
            retention: Retention::UntilEvent(LifecycleEvent::SettingChanged),
            deletion: &[DeletionHook::OwningOp],
        },
        residue: Some(OpLogResidue {
            what: "the ops that stored the earlier values of a setting about a person",
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }];

    type Op = SettingsOp;
    type Error = SettingsError;

    fn variant(op: &SettingsOp) -> u16 {
        match op {
            SettingsOp::StoreSetting(_) => 1,
        }
    }

    fn encode(op: &SettingsOp) -> Result<Vec<u8>, CodecError> {
        match op {
            SettingsOp::StoreSetting(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<SettingsOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(SettingsOp::StoreSetting),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn apply(op: &SettingsOp, tx: &Tx<'_>) -> Result<(), SettingsError> {
        let SettingsOp::StoreSetting(StoreSetting { key, kind, value }) = op;
        tx.execute(
            "INSERT INTO settings (key, kind, value) VALUES (?1, ?2, ?3)
             ON CONFLICT (key) DO UPDATE SET kind = excluded.kind, value = excluded.value",
            (key, kind, value),
        )?;
        Ok(())
    }

    fn golden_samples() -> Vec<SettingsOp> {
        vec![SettingsOp::StoreSetting(StoreSetting::new(
            "server.drain_deadline",
            &Value::Duration(std::time::Duration::from_secs(3)),
        ))]
    }
}
