//! What the Operator sees of the certificates.

use std::sync::{Arc, Mutex, PoisonError};

use crate::groups::Position;

/// The state of each group, for the Operator.
#[derive(Clone, Default)]
pub struct Status(Arc<Mutex<Vec<(Position, GroupStatus)>>>);

impl Status {
    /// The groups, those of the server first, each with its place.
    pub fn groups(&self) -> Vec<(Position, GroupStatus)> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set(&self, groups: Vec<(Position, GroupStatus)>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = groups;
    }
}

/// The state of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupStatus {
    /// Its name in the messages.
    pub group: String,
    /// The names it must have a certificate for.
    pub names: Vec<String>,
    /// The certificate in use, or the one that expired.
    pub certificate: Option<CertificateStatus>,
    /// Those of its names that are left out for now.
    pub left_out: Vec<LeftOut>,
    /// The DNS records it waits for.
    pub records: Vec<AwaitedRecord>,
    /// Whether these records took the place of others that nobody published
    /// in time.
    pub records_changed: bool,
    /// What the job makes of it.
    pub state: State,
    /// The last attempt at a certificate.
    pub last_attempt: Option<Attempt>,
}

/// A certificate in use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateStatus {
    /// Its names.
    pub names: Vec<String>,
    /// The type of its key, by its name.
    pub key_type: &'static str,
    /// The directory of the certification authority it comes from.
    pub directory: String,
    /// When it was issued, UTC Unix milliseconds.
    pub issued_at_unix_ms: i64,
    /// When it expires, UTC Unix milliseconds.
    pub expires_at_unix_ms: i64,
    /// Whether it did: it is then served no more.
    pub expired: bool,
}

/// A name left out of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut {
    /// It.
    pub name: String,
    /// Why.
    pub reason: String,
    /// When the certificate that still serves it expires, UTC Unix
    /// milliseconds; nothing when none does.
    pub served_until_unix_ms: Option<i64>,
}

/// A DNS record somebody has to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwaitedRecord {
    /// It, as the line of a zone file.
    pub line: String,
    /// What the last look at the nameservers found in its place, one text for
    /// each that lacks it; nothing before the first look.
    pub lacking: Option<Vec<String>>,
}

/// What the job makes of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The certificate in use has every name.
    Issued,
    /// A certificate is being ordered.
    Ordering,
    /// A certificate is missing, misses a name or is due for renewal, and is
    /// ordered later.
    Waiting {
        /// What for.
        reason: String,
    },
}

/// An attempt at a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// When it began, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// Why it gave none; nothing when it gave one.
    pub error: Option<String>,
}
