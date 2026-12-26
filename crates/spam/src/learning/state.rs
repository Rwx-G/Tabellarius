//! How far the learner went in an account, beside its watermarks.

use serde::{Deserialize, Serialize};
use tabellarius_store::{DatabaseName, Prepare, Store, StoreError, Tx, TxError};
use tabellarius_types::id::AccountId;

use crate::family::{RejectionLogError, SpamOp};

/// The op-logged table, of one row at most.
pub(crate) const LEARNING: &str = "spam_learning";

/// The pass over what nobody moved went through a day: a later one than before, unless a
/// clock was ahead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordPass {
    /// The day (UTC), in days since 1970.
    pub(super) day: i64,
}

/// Has an account learn nothing of what was before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartOver {
    /// When (UTC Unix milliseconds).
    at_unix_ms: i64,
    /// The position of the op, which `prepare` gives.
    seq: Option<u64>,
}

impl StartOver {
    /// From `at_unix_ms` on.
    pub(super) const fn at(at_unix_ms: i64) -> Self {
        Self {
            at_unix_ms,
            seq: None,
        }
    }
}

impl RecordPass {
    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        tx.execute(
            "INSERT INTO spam_learning (id, day, since_seq, since) VALUES (1, ?1, 0, 0)
             ON CONFLICT (id) DO UPDATE SET day = excluded.day",
            [self.day],
        )?;
        Ok(())
    }
}

impl StartOver {
    /// The op with its position.
    pub(crate) fn prepare(self, prepare: &Prepare<'_>) -> Self {
        let seq = Some(prepare.seq().get());
        Self { seq, ..self }
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), RejectionLogError> {
        let seq = self.seq.ok_or(RejectionLogError::NotPrepared)?;
        tx.execute(
            "INSERT INTO spam_learning (id, day, since_seq, since) VALUES (1, NULL, ?1, ?2)
             ON CONFLICT (id) DO UPDATE
                 SET since_seq = excluded.since_seq, since = max(since, excluded.since)",
            (seq.cast_signed(), self.at_unix_ms),
        )?;
        Ok(())
    }
}

pub(crate) fn golden_samples() -> [SpamOp; 2] {
    let start_over = StartOver {
        at_unix_ms: 1_796_515_200_000,
        seq: Some(300),
    };
    [
        SpamOp::RecordPass(RecordPass { day: 20_793 }),
        SpamOp::StartOver(start_over),
    ]
}

/// How far the learner went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Progress {
    /// The last day the pass went through; none before the first.
    pub(crate) day: Option<i64>,
    /// What the User did up to this position of the log says nothing.
    pub(crate) since_seq: u64,
    /// Nor does what came before this moment (UTC Unix milliseconds), unless the
    /// User moves it.
    pub(crate) since: i64,
}

pub(crate) async fn progress(store: &Store, account: AccountId) -> Result<Progress, StoreError> {
    let read = store.read_aside(DatabaseName::Account(account), |connection| {
        let mut row = connection.prepare("SELECT day, since_seq, since FROM spam_learning")?;
        let mut rows = row.query(())?;
        Ok(match rows.next()? {
            Some(row) => Progress {
                day: row.get(0)?,
                since_seq: row.get::<_, i64>(1)?.cast_unsigned(),
                since: row.get(2)?,
            },
            None => Progress::default(),
        })
    });
    read.await
}
