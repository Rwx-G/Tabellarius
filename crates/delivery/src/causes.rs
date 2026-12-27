//! Why a copy is not made: the few classes a log line and an alert may give.
//! The errors themselves stay here, for they may name an account.

use std::error::Error;
use std::fmt;
use std::io;

use tabellarius_queue::QueueError;
use tabellarius_store::StoreError;

use crate::pipeline::{CopyError, DeliveryError};

/// The class of the reason a flow is left open for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cause {
    /// The record has no body.
    BodyMissing,
    /// Its body is not what was sealed.
    BodyDamaged,
    /// Its row says nothing this build can read.
    RecordDamaged,
    /// Its body is there and cannot be read now.
    BodyUnread,
    /// `queue.db` does not answer, or refuses a commit.
    Queue,
    /// The copy took longer than the fan-out waits for one, or would have
    /// joined another that did.
    TooLong,
    /// The disk is full.
    DiskFull,
    /// The database of the account takes no commit until the server starts
    /// again.
    WritesStopped,
    /// The account has no store yet.
    NoStore,
    /// The files of the account cannot be read or written.
    Files,
    /// The database of the account failed or refused the copy.
    Database,
    /// The account cannot say whether it knows the author, who is proved, and
    /// the score has the copy go to Junk unless it does.
    AuthorUntold,
    /// The server stops.
    Stopping,
}

impl Cause {
    /// Whether the record lost what its copies are made of: no try will do
    /// better.
    pub(crate) fn is_loss(self) -> bool {
        matches!(
            self,
            Cause::BodyMissing | Cause::BodyDamaged | Cause::RecordDamaged
        )
    }

    /// Its bit in a set of causes.
    pub(crate) fn bit(self) -> u32 {
        1 << self as u32
    }

    /// Why an account did not take its copy.
    fn of_account(error: &StoreError) -> Self {
        match error {
            error if error.is_disk_full() => Cause::DiskFull,
            StoreError::WriterStopped { .. }
            | StoreError::WritesStopped { .. }
            | StoreError::CommitUnknown { .. } => Cause::WritesStopped,
            StoreError::UnknownAccount { .. } => Cause::NoStore,
            StoreError::Closed => Cause::Stopping,
            StoreError::NotADirectory { .. }
            | StoreError::NotARegularFile { .. }
            | StoreError::ForeignDirectory { .. }
            | StoreError::NotOwned { .. }
            | StoreError::Permissions { .. } => Cause::Files,
            error if io_kind(error).is_some() => Cause::Files,
            _ => Cause::Database,
        }
    }

    /// Why the body of a record was not read.
    fn of_body(error: &StoreError) -> Self {
        match (io_kind(error), error) {
            (Some(io), _) => Cause::of_body_io(io),
            (None, error) if error.is_blob_damaged() => Cause::BodyDamaged,
            (None, StoreError::Closed) => Cause::Stopping,
            // Its key is not here, or its format is that of another build.
            (None, _) => Cause::BodyUnread,
        }
    }

    fn of_body_io(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::NotFound => Cause::BodyMissing,
            // Not as many bytes as the record says.
            io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData => Cause::BodyDamaged,
            // What is not read for another reason may be later.
            _ => Cause::BodyUnread,
        }
    }

    fn of_record(error: &QueueError) -> Self {
        match error {
            QueueError::Body { source, .. } => Cause::of_body(source),
            QueueError::Envelope { .. } | QueueError::Outcome { .. } | QueueError::DamagedId => {
                Cause::RecordDamaged
            }
            QueueError::Store(StoreError::Closed) => Cause::Stopping,
            _ => Cause::Queue,
        }
    }
}

/// What an alert says of it.
impl fmt::Display for Cause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Cause::BodyMissing => "its body is missing",
            Cause::BodyDamaged => "its body is damaged",
            Cause::RecordDamaged => "its record is damaged",
            Cause::BodyUnread => "its body cannot be read now",
            Cause::Queue => "queue.db cannot be read or written",
            Cause::TooLong => "a copy takes too long",
            Cause::DiskFull => "the disk is full",
            Cause::WritesStopped => "the database of the account takes no write",
            Cause::NoStore => "the account has no store yet",
            Cause::Files => "the files of the account cannot be read or written",
            Cause::Database => "the database of the account failed",
            Cause::AuthorUntold => "the account cannot say whether it knows the author",
            Cause::Stopping => "the server stops",
        })
    }
}

/// A cause, and what the system said if a file is behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) cause: Cause,
    pub(crate) io: Option<io::ErrorKind>,
}

impl Failure {
    /// A failure of `queue.db`.
    pub(crate) fn of_queue(error: &StoreError) -> Self {
        let cause = match error {
            StoreError::Closed => Cause::Stopping,
            // The flow carries nothing this build can read.
            StoreError::Codec(_) => Cause::RecordDamaged,
            _ => Cause::Queue,
        };
        let io = io_kind(error);
        Self { cause, io }
    }

    /// A failure of the store of an account.
    pub(crate) fn of_account(error: &StoreError) -> Self {
        let (cause, io) = (Cause::of_account(error), io_kind(error));
        Self { cause, io }
    }

    /// A failure about the record or its body.
    pub(crate) fn of_record(error: &QueueError) -> Self {
        let (cause, io) = (Cause::of_record(error), io_kind(error));
        Self { cause, io }
    }

    pub(crate) fn of_copy(error: &CopyError) -> Self {
        match error {
            CopyError::Body(error) => Self::of_record(error),
            CopyError::Delivery(DeliveryError::NotStored(error)) => Self::of_account(error),
            CopyError::Delivery(DeliveryError::Unreadable(kind)) => Self {
                cause: Cause::of_body_io(*kind),
                io: Some(*kind),
            },
            CopyError::Delivery(DeliveryError::AuthorUntold) => Cause::AuthorUntold.into(),
            CopyError::AccountHangs => Cause::TooLong.into(),
            // They are about the recipients, of which a copy has one that was
            // looked up, or about a message that is not recorded yet.
            CopyError::Delivery(
                DeliveryError::NoRecipient
                | DeliveryError::SeveralAccounts
                | DeliveryError::NoSuchAccount
                | DeliveryError::AccountClosed
                | DeliveryError::Refused(_)
                | DeliveryError::Deferred(_)
                | DeliveryError::GivenUp,
            ) => Cause::Database.into(),
        }
    }
}

impl From<Cause> for Failure {
    fn from(cause: Cause) -> Self {
        Self { cause, io: None }
    }
}

/// The kind of the input or output error behind `error`, if there is one.
fn io_kind(error: &(dyn Error + 'static)) -> Option<io::ErrorKind> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return Some(error.kind());
        }
        next = error.source();
    }
    None
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::flows::tests::record;

    fn io_error(kind: io::ErrorKind) -> StoreError {
        StoreError::Io {
            action: "open",
            path: PathBuf::from("a file"),
            source: kind.into(),
        }
    }

    fn of_body(source: StoreError) -> Failure {
        Failure::of_record(&QueueError::Body {
            record: record(1),
            source: Box::new(source),
        })
    }

    #[test]
    fn a_body_that_may_be_read_later_is_not_lost() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::ResourceBusy,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::Other,
        ] {
            let failure = of_body(io_error(kind));
            assert_eq!((failure.cause, failure.io), (Cause::BodyUnread, Some(kind)));
            assert!(!failure.cause.is_loss());
        }
        assert!(!of_body(StoreError::Closed).cause.is_loss());
        for (kind, cause) in [
            (io::ErrorKind::NotFound, Cause::BodyMissing),
            (io::ErrorKind::UnexpectedEof, Cause::BodyDamaged),
        ] {
            assert_eq!(of_body(io_error(kind)).cause, cause);
            assert!(cause.is_loss());
        }
    }

    /// The same error is not of the same class wherever it comes from.
    #[test]
    fn a_failure_says_whose_it_is() {
        let full = || io_error(io::ErrorKind::StorageFull);
        assert_eq!(Failure::of_account(&full()).cause, Cause::DiskFull);
        assert_eq!(Failure::of_queue(&full()).cause, Cause::Queue);
        assert_eq!(
            Failure::of_queue(&full()).io,
            Some(io::ErrorKind::StorageFull)
        );
        let of_store = |error| Failure::of_copy(&DeliveryError::from(error).into()).cause;
        assert_eq!(of_store(io_error(io::ErrorKind::NotFound)), Cause::Files);
        assert_eq!(of_store(StoreError::EmptyBatch), Cause::Database);
        let hangs = Failure::of_copy(&CopyError::AccountHangs);
        assert_eq!(hangs.cause, Cause::TooLong);
        let untold = Failure::of_copy(&DeliveryError::AuthorUntold.into());
        assert_eq!(untold.cause, Cause::AuthorUntold);
        assert!(!untold.cause.is_loss());
        assert_eq!(of_store(StoreError::Closed), Cause::Stopping);
    }
}
