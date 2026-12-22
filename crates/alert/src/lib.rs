//! Alerts (layer L2, AD-32): the conditions an Administrator must hear
//! about, each recorded in `global.db` once for as long as it holds.
//!
//! A crate raises a [`types::alert::Alert`](tabellarius_types::alert::Alert)
//! through the `AlertSink` the binary injects, which is [`Alerts`]. It knows
//! from memory which conditions are open, so raising one again costs neither
//! an op nor a read, unless its text follows the condition and changed; it
//! queues what changes and [`Alerts::record`], a background task of the
//! binary, commits it. The state is read back at the start
//! ([`Alerts::load`]), so a condition lasting across a restart keeps its
//! alert, and one that ended meanwhile is cleared by the first check that no
//! longer finds it. An alert whose condition nothing in this build checks,
//! left by another build, is cleared then too.
//!
//! The queue and the open alerts are bounded
//! ([`ALERTS_OPEN_MAX`](tabellarius_types::limits::ALERTS_OPEN_MAX)). A
//! change that finds no room, or that `global.db` refuses, is logged and
//! forgotten: the next raise or clear of the same condition tries it again.
//! What is still queued when the server stops is lost the same way.
//!
//! [`prune`] deletes the alerts that cleared more than
//! [`ALERT_RETENTION`](tabellarius_types::limits::ALERT_RETENTION) ago.
//! Sending alerts anywhere, and acknowledging them, come with a later story.

#![forbid(unsafe_code)]

mod ops;
mod recorder;
mod stored;

pub use ops::{
    AlertError, AlertFamily, AlertId, AlertOp, ClearAlert, PruneAlerts, RaiseAlert, RewordAlert,
};
pub use recorder::Alerts;
pub use stored::{Listing, StoredAlert, list, prune};
