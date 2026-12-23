//! An op before and after its `prepare`.

use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};

use crate::mailbox::MailboxError;

/// What was asked for, then what `prepare` made of it. Only the latter has a
/// payload, and only the former can be prepared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stage<Asked, Prepared> {
    Asked(Asked),
    Prepared(Prepared),
}

impl<Asked, Prepared> Stage<Asked, Prepared> {
    /// What was asked for: an op read from a log is not a new one.
    pub(crate) fn asked(self) -> Result<Asked, MailboxError> {
        match self {
            Stage::Asked(asked) => Ok(asked),
            Stage::Prepared(_) => Err(MailboxError::ChangedAlready),
        }
    }

    pub(crate) fn prepared(&self) -> Result<&Prepared, MailboxError> {
        match self {
            Stage::Asked(_) => Err(MailboxError::NotPrepared),
            Stage::Prepared(prepared) => Ok(prepared),
        }
    }
}

impl<Asked, Prepared: Serialize> Serialize for Stage<Asked, Prepared> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.prepared()
            .map_err(ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de, Asked, Prepared: Deserialize<'de>> Deserialize<'de> for Stage<Asked, Prepared> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Prepared::deserialize(deserializer).map(Stage::Prepared)
    }
}
