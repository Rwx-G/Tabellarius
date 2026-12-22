//! The `alert` op family and its table in `global.db`.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, OpFamily, Prepare, StorageEffect, Table, TableLifecycle, Tx, TxError,
    Variant, decode_payload, encode_payload,
};
use tabellarius_types::alert::AlertKind;
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};

/// The table of alerts, which their ids are allocated from.
pub(crate) const ALERTS: &str = "alerts";

/// Why an op of the family failed.
#[derive(Debug, thiserror::Error)]
pub enum AlertError {
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// An alert reached `apply` without the id `prepare` allocates.
    #[error("the alert has no id")]
    MissingId,
}

/// The id of an alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AlertId(NonZeroU64);

impl AllocatedId for AlertId {
    fn from_allocated(value: NonZeroU64) -> Self {
        Self(value)
    }

    fn allocated(self) -> NonZeroU64 {
        self.0
    }
}

/// Opens an alert, unless its condition has one open already.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaiseAlert {
    /// The id, set by `prepare`.
    pub id: Option<AlertId>,
    /// The kind of condition, by its stored name.
    pub kind: String,
    /// What it is about, among those of its kind.
    pub subject: String,
    /// What the Administrator reads.
    pub text: String,
    /// When it was raised, UTC Unix milliseconds.
    pub at_unix_ms: i64,
}

/// Gives the open alert of a condition another text, if it has one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewordAlert {
    /// The kind of condition, by its stored name.
    pub kind: String,
    /// What it is about, among those of its kind.
    pub subject: String,
    /// What the Administrator reads.
    pub text: String,
}

/// Clears the open alert of a condition, if it has one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearAlert {
    /// The kind of condition, by its stored name.
    pub kind: String,
    /// What it is about, among those of its kind.
    pub subject: String,
    /// When it cleared, UTC Unix milliseconds.
    pub at_unix_ms: i64,
}

/// Deletes the alerts that cleared before a time; an open one stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneAlerts {
    /// The time, UTC Unix milliseconds, which the caller computed.
    pub cleared_before_unix_ms: i64,
}

/// The ops of [`AlertFamily`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlertOp {
    /// Variant 1.
    RaiseAlert(RaiseAlert),
    /// Variant 2.
    ClearAlert(ClearAlert),
    /// Variant 3.
    PruneAlerts(PruneAlerts),
    /// Variant 4.
    RewordAlert(RewordAlert),
}

/// The family owning `alerts`.
pub struct AlertFamily;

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

impl OpFamily for AlertFamily {
    const ID: FamilyId = FamilyId::ALERT;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "RaiseAlert", StorageEffect::Grows),
        // The time it adds makes the row longer.
        variant(2, "ClearAlert", StorageEffect::Grows),
        variant(3, "PruneAlerts", StorageEffect::DoesNotGrow),
        variant(4, "RewordAlert", StorageEffect::Grows),
    ];
    const TABLES: &'static [Table] = &[Table {
        name: ALERTS,
        database: DatabaseKind::Global,
        schema: "CREATE TABLE alerts (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     kind TEXT NOT NULL,
                     subject TEXT NOT NULL,
                     text TEXT NOT NULL,
                     raised_at INTEGER NOT NULL,
                     cleared_at INTEGER
                 ) STRICT;
                 CREATE UNIQUE INDEX alerts_open ON alerts (kind, subject)
                     WHERE cleared_at IS NULL;
                 CREATE INDEX alerts_cleared_at ON alerts (cleared_at);",
        keyed_hash: None,
    }];
    const LIFECYCLE: &'static [TableLifecycle] = &[TableLifecycle {
        table: ALERTS,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            // The database an alert names may be an account's.
            personal_data: PersonalData::Identity,
            retention: Retention::UntilEvent(LifecycleEvent::AlertCleared),
            deletion: &[DeletionHook::RetentionPrune],
        },
        residue: Some(OpLogResidue {
            what: "the ops that raised, reworded and cleared a pruned alert, with each text it had",
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }];

    type Op = AlertOp;
    type Error = AlertError;

    fn variant(op: &AlertOp) -> u16 {
        match op {
            AlertOp::RaiseAlert(_) => 1,
            AlertOp::ClearAlert(_) => 2,
            AlertOp::PruneAlerts(_) => 3,
            AlertOp::RewordAlert(_) => 4,
        }
    }

    fn encode(op: &AlertOp) -> Result<Vec<u8>, CodecError> {
        match op {
            AlertOp::RaiseAlert(payload) => encode_payload(payload),
            AlertOp::ClearAlert(payload) => encode_payload(payload),
            AlertOp::PruneAlerts(payload) => encode_payload(payload),
            AlertOp::RewordAlert(payload) => encode_payload(payload),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<AlertOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(AlertOp::RaiseAlert),
            (2, 1) => decode_payload(payload).map(AlertOp::ClearAlert),
            (3, 1) => decode_payload(payload).map(AlertOp::PruneAlerts),
            (4, 1) => decode_payload(payload).map(AlertOp::RewordAlert),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    fn prepare(op: AlertOp, prepare: &mut Prepare<'_>) -> Result<AlertOp, AlertError> {
        match op {
            AlertOp::RaiseAlert(raise) if raise.id.is_none() => {
                Ok(AlertOp::RaiseAlert(RaiseAlert {
                    id: Some(prepare.allocate(ALERTS)?),
                    ..raise
                }))
            }
            op => Ok(op),
        }
    }

    fn apply(op: &AlertOp, tx: &Tx<'_>) -> Result<(), AlertError> {
        match op {
            AlertOp::RaiseAlert(raise) => {
                let id = raise.id.ok_or(AlertError::MissingId)?;
                tx.execute(
                    "INSERT INTO alerts (id, kind, subject, text, raised_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (kind, subject) WHERE cleared_at IS NULL DO NOTHING",
                    (
                        // Allocated from SQLite's high-water mark, an `i64`.
                        id.allocated().get() as i64,
                        &raise.kind,
                        &raise.subject,
                        &raise.text,
                        raise.at_unix_ms,
                    ),
                )?
            }
            AlertOp::ClearAlert(clear) => tx.execute(
                "UPDATE alerts SET cleared_at = ?3
                 WHERE kind = ?1 AND subject = ?2 AND cleared_at IS NULL",
                (&clear.kind, &clear.subject, clear.at_unix_ms),
            )?,
            AlertOp::PruneAlerts(prune) => tx.execute(
                "DELETE FROM alerts WHERE cleared_at < ?1",
                [prune.cleared_before_unix_ms],
            )?,
            AlertOp::RewordAlert(reword) => tx.execute(
                "UPDATE alerts SET text = ?3
                 WHERE kind = ?1 AND subject = ?2 AND cleared_at IS NULL",
                (&reword.kind, &reword.subject, &reword.text),
            )?,
        };
        Ok(())
    }

    fn golden_samples() -> Vec<AlertOp> {
        let kind = AlertKind::OpLogGrowth.as_str().to_owned();
        vec![
            AlertOp::RaiseAlert(RaiseAlert {
                id: Some(AlertId(NonZeroU64::MIN)),
                kind: kind.clone(),
                subject: "global.db".to_owned(),
                text: "the op log of global.db grows".to_owned(),
                at_unix_ms: 1_796_515_200_000,
            }),
            AlertOp::ClearAlert(ClearAlert {
                kind: kind.clone(),
                subject: "global.db".to_owned(),
                at_unix_ms: 1_796_518_800_000,
            }),
            AlertOp::PruneAlerts(PruneAlerts {
                cleared_before_unix_ms: 1_793_923_200_000,
            }),
            AlertOp::RewordAlert(RewordAlert {
                kind,
                subject: "global.db".to_owned(),
                text: "the op log of global.db still grows".to_owned(),
            }),
        ]
    }
}
