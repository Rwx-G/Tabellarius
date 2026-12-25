//! The sequence family (AD-5, AD-6 import raise), owned by the store: an
//! op that raises a database's `seq`, so that the next entry of its `oplog`
//! is above a value the caller read elsewhere (an import's highest source
//! `HIGHESTMODSEQ`). It is logged like any op; it writes no table, and the
//! writer and replay raise the `oplog`'s high-water mark when they log it,
//! so replay reproduces the gap exactly.

use std::any::{Any, TypeId};

use serde::{Deserialize, Serialize};
use tabellarius_types::family::FamilyId;

use crate::ops::{
    CodecError, DatabaseKind, OpFamily, StorageEffect, Table, Variant, decode_payload,
    encode_payload,
};
use crate::tx::Tx;

/// The largest value a raise accepts. It sits far below the `oplog`'s
/// signed 64-bit key limit, so a database raised to it still has room for
/// more entries than it will ever log.
pub const SEQ_RAISE_MAX: u64 = 1 << 62;

/// Raises the database's `seq` so that its next `oplog` entry is above
/// `above`; a database already past it is left as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaiseSequence {
    /// The value the next entry's `seq` must be above, at most
    /// [`SEQ_RAISE_MAX`].
    pub above: u64,
}

/// The ops of [`SequenceFamily`]: one variant per kind of database, since a
/// variant applies to one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceOp {
    /// Variant 1, in `global.db`.
    RaiseGlobalSequence(RaiseSequence),
    /// Variant 2, in `queue.db`.
    RaiseQueueSequence(RaiseSequence),
    /// Variant 3, in an account database.
    RaiseAccountSequence(RaiseSequence),
}

impl SequenceOp {
    /// The raise of a database of kind `database` above `above`; none for a
    /// kind no op applies to.
    pub const fn raise(database: DatabaseKind, above: u64) -> Option<SequenceOp> {
        let raise = RaiseSequence { above };
        match database {
            DatabaseKind::Global => Some(SequenceOp::RaiseGlobalSequence(raise)),
            DatabaseKind::Queue => Some(SequenceOp::RaiseQueueSequence(raise)),
            DatabaseKind::Account => Some(SequenceOp::RaiseAccountSequence(raise)),
            DatabaseKind::Shadow => None,
        }
    }

    /// The value the next entry's `seq` must be above.
    pub const fn above(self) -> u64 {
        match self {
            SequenceOp::RaiseGlobalSequence(raise)
            | SequenceOp::RaiseQueueSequence(raise)
            | SequenceOp::RaiseAccountSequence(raise) => raise.above,
        }
    }
}

/// Why a sequence op failed.
#[derive(Debug, thiserror::Error)]
pub enum SequenceError {
    /// A raise past [`SEQ_RAISE_MAX`].
    #[error("cannot raise the sequence above {above}: the largest raise is {SEQ_RAISE_MAX}")]
    AboveLimit {
        /// The value asked for.
        above: u64,
    },
}

/// The store's sequence family.
pub struct SequenceFamily;

const fn variant(number: u16, name: &'static str, database: DatabaseKind) -> Variant {
    Variant {
        number,
        name,
        version: 1,
        database,
        storage: StorageEffect::DoesNotGrow,
        derived: &[],
    }
}

impl OpFamily for SequenceFamily {
    const ID: FamilyId = FamilyId::SEQUENCE;
    const VARIANTS: &'static [Variant] = &[
        variant(1, "RaiseGlobalSequence", DatabaseKind::Global),
        variant(2, "RaiseQueueSequence", DatabaseKind::Queue),
        variant(3, "RaiseAccountSequence", DatabaseKind::Account),
    ];
    const TABLES: &'static [Table] = &[];

    type Op = SequenceOp;
    type Error = SequenceError;

    fn variant(op: &SequenceOp) -> u16 {
        match op {
            SequenceOp::RaiseGlobalSequence(_) => 1,
            SequenceOp::RaiseQueueSequence(_) => 2,
            SequenceOp::RaiseAccountSequence(_) => 3,
        }
    }

    fn encode(op: &SequenceOp) -> Result<Vec<u8>, CodecError> {
        match op {
            SequenceOp::RaiseGlobalSequence(raise)
            | SequenceOp::RaiseQueueSequence(raise)
            | SequenceOp::RaiseAccountSequence(raise) => encode_payload(raise),
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<SequenceOp, CodecError> {
        match (variant, version) {
            (1, 1) => decode_payload(payload).map(SequenceOp::RaiseGlobalSequence),
            (2, 1) => decode_payload(payload).map(SequenceOp::RaiseQueueSequence),
            (3, 1) => decode_payload(payload).map(SequenceOp::RaiseAccountSequence),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    /// Checks the value only: the raise itself is the store's, done when
    /// the op is logged.
    fn apply(op: &SequenceOp, _tx: &Tx<'_>) -> Result<(), SequenceError> {
        let above = op.above();
        if above > SEQ_RAISE_MAX {
            return Err(SequenceError::AboveLimit { above });
        }
        Ok(())
    }

    fn golden_samples() -> Vec<SequenceOp> {
        vec![
            SequenceOp::RaiseGlobalSequence(RaiseSequence { above: 1_000_000 }),
            SequenceOp::RaiseQueueSequence(RaiseSequence { above: 1_000_000 }),
            SequenceOp::RaiseAccountSequence(RaiseSequence { above: 1_000_000 }),
        ]
    }
}

/// The value an op of family `F` raises its database's `seq` above, when it
/// is a sequence raise.
pub(crate) fn raised_above<F: OpFamily>(op: &F::Op) -> Option<u64> {
    if TypeId::of::<F>() != TypeId::of::<SequenceFamily>() {
        return None;
    }
    (op as &dyn Any)
        .downcast_ref::<SequenceOp>()
        .map(|op| op.above())
}
