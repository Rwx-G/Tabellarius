//! Alerts raised by crates that have no edge to `alert` (AD-2, AD-32): the
//! binary injects an [`AlertSink`], which records each [`Alert`] as an op of
//! the `alert` crate. A crate raises through the sink and never learns how
//! the alert travels.
//!
//! An alert says that a condition holds. Its [`AlertKey`] names the
//! condition: raising an alert whose key is open already opens no other, so
//! a crate raises at every check that finds the condition and clears the key
//! at every check that does not. At most the text of the open one follows
//! ([`Alert::text_follows`]).
//!
//! ```
//! use tabellarius_types::alert::{Alert, AlertKey, AlertSink, RecordingAlerts};
//!
//! let sink = RecordingAlerts::default();
//! let growth = Alert::OpLogGrowthWithoutSnapshot {
//!     database: "global.db".to_owned(),
//!     entries: 12,
//!     threshold: 10,
//! };
//! assert_eq!(growth.key(), AlertKey::op_log_growth("global.db"));
//! sink.raise(growth);
//! sink.clear(&AlertKey::op_log_growth("queue.db"));
//! assert_eq!(sink.raised().len(), 1);
//! assert_eq!(sink.cleared(), [AlertKey::op_log_growth("queue.db")]);
//! ```

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::{Mutex, PoisonError};

use crate::intent::IntentKind;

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
    /// A cross-store flow that could not be completed yet (AD-27), at the
    /// start or since.
    IntentLeftOpen {
        /// The kind of the intent.
        kind: IntentKind,
        /// Its id.
        id: String,
        /// Why it stays open, at the last run.
        reason: String,
    },
    /// The start or the maintenance left more flows open than it names one by
    /// one.
    IntentsLeftOpen {
        /// How many it did not name.
        unnamed: u64,
    },
    /// DNSSEC validation is not proven to work, so no DNS answer counts as
    /// authenticated and DANE is disabled (AD-29).
    DnsValidationUnavailable {
        /// What the self-check found when it raised the alert; the condition
        /// may last for another reason.
        reason: String,
    },
    /// A blocklist answered with a code its documentation does not give, so
    /// its answer says nothing about what was looked up (AD-29).
    UndocumentedBlocklistCode {
        /// The zone of the list.
        zone: String,
        /// The code.
        code: Ipv4Addr,
    },
}

impl Alert {
    /// The condition the alert is about.
    pub fn key(&self) -> AlertKey {
        match self {
            Alert::OpLogGrowthWithoutSnapshot { database, .. } => AlertKey::op_log_growth(database),
            Alert::ConsumerLagging {
                consumer,
                source,
                target,
                ..
            } => AlertKey::consumer_lag(consumer, source, target),
            Alert::IntentLeftOpen { kind, id, .. } => AlertKey::intent_open(*kind, id),
            Alert::IntentsLeftOpen { .. } => AlertKey::intents_open(),
            Alert::DnsValidationUnavailable { .. } => AlertKey::dns_validation(),
            Alert::UndocumentedBlocklistCode { zone, .. } => AlertKey::blocklist_code(zone),
        }
    }

    /// Whether the text of an open alert becomes that of the last one raised
    /// for its condition. Not when it holds a figure that moves at each
    /// check, each of which would be stored, nor when it says where the
    /// current state is shown.
    pub const fn text_follows(&self) -> bool {
        match self {
            Alert::IntentLeftOpen { .. } => true,
            Alert::OpLogGrowthWithoutSnapshot { .. }
            | Alert::ConsumerLagging { .. }
            | Alert::IntentsLeftOpen { .. }
            | Alert::DnsValidationUnavailable { .. }
            | Alert::UndocumentedBlocklistCode { .. } => false,
        }
    }
}

/// What the Administrator reads.
impl fmt::Display for Alert {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Alert::OpLogGrowthWithoutSnapshot {
                database,
                entries,
                threshold,
            } => write!(
                formatter,
                "the op log of {database} holds {entries} entries that no verified backup covers, more than {threshold}"
            ),
            Alert::ConsumerLagging {
                consumer,
                source,
                target,
                entries_behind,
                threshold,
            } => write!(
                formatter,
                "consumer {consumer} is {entries_behind} entries behind {source} in {target}, more than {threshold}"
            ),
            Alert::IntentLeftOpen { kind, id, reason } => {
                write!(formatter, "intent {kind} {id} is not completed: {reason}")
            }
            Alert::IntentsLeftOpen { unnamed } => {
                write!(formatter, "{unnamed} more intents are not completed")
            }
            Alert::DnsValidationUnavailable { reason } => write!(
                formatter,
                "DNSSEC validation is unavailable and DANE is disabled (`tabellarius admin dns status` gives the current reason): {reason}"
            ),
            Alert::UndocumentedBlocklistCode { zone, code } => write!(
                formatter,
                "blocklist {zone} answered {code}, a code it does not document, so its answers are not used"
            ),
        }
    }
}

/// The kinds of condition alerts are about, each with the name stored with
/// its alerts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlertKind {
    /// [`Alert::OpLogGrowthWithoutSnapshot`].
    OpLogGrowth,
    /// [`Alert::ConsumerLagging`].
    ConsumerLag,
    /// [`Alert::IntentLeftOpen`].
    IntentOpen,
    /// [`Alert::IntentsLeftOpen`].
    IntentsOpen,
    /// [`Alert::DnsValidationUnavailable`].
    DnsValidation,
    /// [`Alert::UndocumentedBlocklistCode`].
    BlocklistCode,
}

impl AlertKind {
    /// Every kind.
    pub const ALL: [AlertKind; 6] = [
        AlertKind::OpLogGrowth,
        AlertKind::ConsumerLag,
        AlertKind::IntentOpen,
        AlertKind::IntentsOpen,
        AlertKind::DnsValidation,
        AlertKind::BlocklistCode,
    ];

    /// The stored name, never changed once an alert may carry it.
    pub const fn as_str(self) -> &'static str {
        match self {
            AlertKind::OpLogGrowth => "op-log-growth",
            AlertKind::ConsumerLag => "consumer-lag",
            AlertKind::IntentOpen => "intent-open",
            AlertKind::IntentsOpen => "intents-open",
            AlertKind::DnsValidation => "dns-validation",
            AlertKind::BlocklistCode => "blocklist-code",
        }
    }

    /// The kind whose stored name is `name`, if this build knows it.
    pub fn from_name(name: &str) -> Option<AlertKind> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

impl fmt::Display for AlertKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Names one condition: at most one alert per key is open at a time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlertKey {
    kind: AlertKind,
    subject: String,
}

impl AlertKey {
    /// The key of `kind` about `subject`, as an open alert stores it.
    pub fn new(kind: AlertKind, subject: impl Into<String>) -> Self {
        Self {
            kind,
            subject: subject.into(),
        }
    }

    /// The growth of the op log of `database`.
    pub fn op_log_growth(database: &str) -> Self {
        Self::new(AlertKind::OpLogGrowth, database)
    }

    /// The lag of `consumer` behind `source` in `target`.
    pub fn consumer_lag(consumer: &str, source: &str, target: &str) -> Self {
        Self::new(
            AlertKind::ConsumerLag,
            format!("{consumer} {source} {target}"),
        )
    }

    /// The intent `id` of `kind` left open; [`AlertKey::intent`] reads it
    /// back.
    pub fn intent_open(kind: IntentKind, id: &str) -> Self {
        Self::new(AlertKind::IntentOpen, format!("{} {id}", kind.code()))
    }

    /// The kind and id of the intent an [`AlertKind::IntentOpen`] key names;
    /// `None` for any other key, and for a kind this build does not know.
    pub fn intent(&self) -> Option<(IntentKind, &str)> {
        if self.kind != AlertKind::IntentOpen {
            return None;
        }
        let (code, id) = self.subject.split_once(' ')?;
        Some((IntentKind::from_code(code.parse().ok()?)?, id))
    }

    /// The id of the consumer an [`AlertKind::ConsumerLag`] key names;
    /// `None` for any other key.
    pub fn consumer(&self) -> Option<&str> {
        if self.kind != AlertKind::ConsumerLag {
            return None;
        }
        // An id has no space.
        self.subject.split(' ').next()
    }

    /// The intents left open past those named.
    pub fn intents_open() -> Self {
        Self::new(AlertKind::IntentsOpen, "")
    }

    /// The state of DNSSEC validation.
    pub fn dns_validation() -> Self {
        Self::new(AlertKind::DnsValidation, "")
    }

    /// The codes of the blocklist `zone`.
    pub fn blocklist_code(zone: &str) -> Self {
        Self::new(AlertKind::BlocklistCode, zone)
    }

    /// The kind of condition.
    pub fn kind(&self) -> AlertKind {
        self.kind
    }

    /// What it is about, among the conditions of its kind.
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

impl fmt::Display for AlertKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(formatter)?;
        if !self.subject.is_empty() {
            write!(formatter, " {}", self.subject)?;
        }
        Ok(())
    }
}

/// Where a crate raises its alerts; injected by the binary (AD-2). Neither
/// call blocks or fails its caller: a sink handles its own failures. Both
/// are made at every check of a condition, not only when it changes, so what
/// a sink could not take is offered to it again.
pub trait AlertSink: Send + Sync {
    /// The condition of `alert` holds.
    fn raise(&self, alert: Alert);

    /// The condition `key` names does not hold, or no longer.
    fn clear(&self, key: &AlertKey);
}

/// A sink that drops every alert, for callers that have nowhere to send
/// them.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAlerts;

impl AlertSink for NoAlerts {
    fn raise(&self, _alert: Alert) {}

    fn clear(&self, _key: &AlertKey) {}
}

/// A sink that keeps every call it receives, in order, for a caller that
/// reads them once the call it gave the sink to returned.
#[derive(Debug, Default)]
pub struct RecordingAlerts {
    raised: Mutex<Vec<Alert>>,
    cleared: Mutex<Vec<AlertKey>>,
}

impl RecordingAlerts {
    /// Every alert raised so far, oldest first.
    pub fn raised(&self) -> Vec<Alert> {
        self.raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every key cleared so far, oldest first.
    pub fn cleared(&self) -> Vec<AlertKey> {
        self.cleared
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

    fn clear(&self, key: &AlertKey) {
        self.cleared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(key.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn every_kind_is_found_by_a_name_of_its_own() {
        let names: BTreeSet<&str> = AlertKind::ALL.iter().map(|kind| kind.as_str()).collect();
        assert_eq!(names.len(), AlertKind::ALL.len());
        for kind in AlertKind::ALL {
            assert_eq!(AlertKind::from_name(kind.as_str()), Some(kind));
        }
        assert_eq!(AlertKind::from_name("nothing"), None);
    }

    #[test]
    fn a_key_leaves_the_figures_out_and_the_text_shows_them() {
        let growth = |entries| Alert::OpLogGrowthWithoutSnapshot {
            database: "global.db".to_owned(),
            entries,
            threshold: 10,
        };
        assert_eq!(growth(11).key(), growth(12).key());
        assert!(growth(12).to_string().contains("12"));
        assert_ne!(
            AlertKey::op_log_growth("global.db"),
            AlertKey::op_log_growth("queue.db")
        );
    }

    #[test]
    fn the_alert_about_dns_says_where_the_current_reason_is() {
        let text = Alert::DnsValidationUnavailable {
            reason: "no answer".to_owned(),
        }
        .to_string();
        assert!(text.contains("`tabellarius admin dns status`"), "{text}");
        assert!(text.ends_with("no answer"), "{text}");
    }

    #[test]
    fn the_key_of_a_lag_gives_the_consumer_back() {
        let lag = AlertKey::consumer_lag("search", "global.db", "queue.db");
        assert_eq!(lag.consumer(), Some("search"));
        assert_eq!(AlertKey::op_log_growth("global.db").consumer(), None);
    }

    #[cfg(feature = "test-families")]
    #[test]
    fn the_key_of_an_intent_reads_back_whatever_its_id_holds() {
        let kind = IntentKind::TEST_GLOBAL_NOTES;
        for id in ["flow-1", "a flow with spaces"] {
            assert_eq!(AlertKey::intent_open(kind, id).intent(), Some((kind, id)));
        }
        assert_eq!(AlertKey::new(AlertKind::IntentOpen, "0 x").intent(), None);
        assert_eq!(AlertKey::blocklist_code("1 x").intent(), None);
    }
}
