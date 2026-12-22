//! Alerts raised by crates that have no edge to `alert` (AD-2, AD-32): the
//! binary injects an [`AlertSink`], which records each [`Alert`] as an op of
//! the `alert` crate once that crate exists. A crate raises through the sink
//! and never learns how the alert travels.
//!
//! ```
//! use tabellarius_types::alert::{Alert, AlertSink, RecordingAlerts};
//!
//! let sink = RecordingAlerts::default();
//! sink.raise(Alert::OpLogGrowthWithoutSnapshot {
//!     database: "global.db".to_owned(),
//!     entries: 12,
//!     threshold: 10,
//! });
//! assert_eq!(sink.raised().len(), 1);
//! ```

use std::sync::{Mutex, PoisonError};

/// An event a crate reports to the Administrator. Later stories add the
/// events of their crates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    /// A database's op log holds more entries than the threshold above its
    /// latest verified backup snapshot (all of them when no snapshot was
    /// verified), so retention cannot truncate it (AD-5 Retention).
    OpLogGrowthWithoutSnapshot {
        /// The database, as its path relative to the data directory.
        database: String,
        /// The entries above the snapshot position.
        entries: u64,
        /// The threshold they passed.
        threshold: u64,
    },
    /// A durable consumer is more entries behind a source database's op log
    /// than the threshold, in one of the databases it writes to (AD-11).
    ConsumerLagging {
        /// The consumer's registered id.
        consumer: String,
        /// The database whose op log it reads.
        source: String,
        /// The database holding the watermark that lags.
        target: String,
        /// The entries of the source's op log above that watermark.
        entries_behind: u64,
        /// The threshold they passed.
        threshold: u64,
    },
}

/// Where a crate raises its alerts; injected by the binary (AD-2). Raising
/// never fails for the caller: a sink handles its own failures.
pub trait AlertSink: Send + Sync {
    /// Raises `alert`.
    fn raise(&self, alert: Alert);
}

/// A sink that drops every alert, for callers that have nowhere to send
/// them.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAlerts;

impl AlertSink for NoAlerts {
    fn raise(&self, _alert: Alert) {}
}

/// A sink that keeps every alert it receives, in order, for a caller that
/// reads them once the call it gave the sink to returned.
#[derive(Debug, Default)]
pub struct RecordingAlerts {
    raised: Mutex<Vec<Alert>>,
}

impl RecordingAlerts {
    /// Every alert raised so far, oldest first.
    pub fn raised(&self) -> Vec<Alert> {
        self.raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl AlertSink for RecordingAlerts {
    fn raise(&self, alert: Alert) {
        self.raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(alert);
    }
}
