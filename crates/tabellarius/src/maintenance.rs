//! The background work of the store: its maintenance call on a timer, and
//! what that call and the start left undone, in the log.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_store::{IntentSweep, MaintenanceReport, Store};
use tabellarius_types::alert::{Alert, RecordingAlerts};
use tokio::time::sleep;

use crate::logging::describe;

/// Calls [`Store::maintain`] every `interval` until the store is closed. The
/// alerts it raises are logged until the `alert` crate records them.
pub(crate) async fn run(store: Arc<Store>, interval: Duration) {
    let mut failures = Repeats::default();
    let mut alerts = Repeats::default();
    loop {
        sleep(interval).await;
        let raised = RecordingAlerts::default();
        let Ok(report) = store.maintain(&raised).await else {
            return;
        };
        for text in failures.new_ones(problems(&report)) {
            tracing::error!("store maintenance: {text}");
        }
        for text in alerts.new_ones(raised.raised().iter().map(alert_message)) {
            tracing::warn!("alert: {text}");
        }
        log_progress(&report);
    }
}

/// Logs each intent the startup sweep left open.
pub(crate) fn log_sweep(sweep: &IntentSweep) {
    for problem in sweep_problems(sweep) {
        tracing::error!("startup: {problem}");
    }
}

fn sweep_problems(sweep: &IntentSweep) -> impl Iterator<Item = String> + '_ {
    let unreported =
        (sweep.unreported > 0).then(|| format!("{} more intents stay open", sweep.unreported));
    let failed = sweep.failed.iter().map(|failed| describe(failed));
    failed.chain(unreported)
}

/// A line to log, and what it is about: the text without the figures that
/// change from one round to the next.
struct Message {
    subject: String,
    text: String,
}

impl From<String> for Message {
    fn from(text: String) -> Self {
        Self {
            subject: text.clone(),
            text,
        }
    }
}

fn alert_message(alert: &Alert) -> Message {
    let subject = match alert {
        Alert::OpLogGrowthWithoutSnapshot { database, .. } => format!("growth {database}"),
        Alert::ConsumerLagging {
            consumer,
            source,
            target,
            ..
        } => format!("lag {consumer} {source} {target}"),
    };
    Message {
        subject,
        text: format!("{alert:?}"),
    }
}

fn problems(report: &MaintenanceReport) -> Vec<Message> {
    let mut problems: Vec<Message> = report
        .failures
        .iter()
        .map(|failure| {
            let place = failure
                .database
                .map(|name| format!(" of {name}"))
                .unwrap_or_default();
            let step = failure.step;
            format!("{step:?}{place} failed: {}", describe(&failure.error)).into()
        })
        .collect();
    problems.extend(sweep_problems(&report.intents).map(Message::from));
    if let Some(anomaly) = &report.wall_clock_anomaly {
        problems.push(Message {
            subject: "wall clock".to_owned(),
            text: format!("the wall clock jumped ahead: {anomaly:?}"),
        });
    }
    if report.freshness_records_failed > 0 {
        problems.push(
            "records of a database's progress were refused"
                .to_owned()
                .into(),
        );
    }
    problems
}

fn log_progress(report: &MaintenanceReport) {
    for generation in &report.server_dek_rotations {
        tracing::info!(?generation, "the server key rotated");
    }
    for (account, generation) in &report.account_dek_rotations {
        tracing::info!(%account, ?generation, "an account key rotated");
    }
    for generation in &report.retired_server_deks {
        tracing::info!(?generation, "a server key generation was retired");
    }
    for (account, generation) in &report.retired_account_deks {
        tracing::info!(%account, ?generation, "an account key generation was retired");
    }
}

/// The subjects of the previous round, so what lasts is logged when it
/// starts, or starts again, and not at every round.
#[derive(Default)]
struct Repeats(BTreeSet<String>);

impl Repeats {
    /// The texts of `messages` whose subject the previous round had not.
    fn new_ones(&mut self, messages: impl IntoIterator<Item = Message>) -> Vec<String> {
        let previous = std::mem::take(&mut self.0);
        messages
            .into_iter()
            .filter(|message| {
                self.0.insert(message.subject.clone()) && !previous.contains(&message.subject)
            })
            .map(|message| message.text)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tabellarius_store::{
        DatabaseName, IntentFailed, IntentFailure, IntentHome, IntentId, MaintenanceFailure,
        MaintenanceStep, StoreError, WallClockAnomaly,
    };
    use tabellarius_types::intent::IntentKind;

    use super::*;
    use crate::bootstrap::LogLevel;
    use crate::logging::tests::{Captured, scrubber};

    #[test]
    fn a_lasting_failure_is_new_once_and_again_after_it_went() {
        let mut repeats = Repeats::default();
        let round = |messages: &[&str]| -> Vec<Message> {
            messages.iter().map(|m| (*m).to_owned().into()).collect()
        };
        assert_eq!(repeats.new_ones(round(&["a", "b"])), ["a", "b"]);
        assert_eq!(repeats.new_ones(round(&["b", "c"])), ["c"]);
        assert_eq!(repeats.new_ones(round(&["a"])), ["a"]);
    }

    #[test]
    fn an_alert_is_new_once_per_subject_and_again_after_it_cleared() {
        let growth = |database: &str, entries| Alert::OpLogGrowthWithoutSnapshot {
            database: database.to_owned(),
            entries,
            threshold: 10,
        };
        let mut repeats = Repeats::default();
        let mut new = |alerts: &[Alert]| repeats.new_ones(alerts.iter().map(alert_message)).len();
        assert_eq!(new(&[growth("global.db", 11)]), 1);
        assert_eq!(new(&[growth("global.db", 12), growth("queue.db", 11)]), 1);
        assert_eq!(new(&[]), 0);
        assert_eq!(new(&[growth("global.db", 13)]), 1);
    }

    fn left_open() -> IntentSweep {
        IntentSweep {
            completed: 0,
            failed: vec![IntentFailed {
                home: IntentHome::Global,
                kind: IntentKind::TEST_GLOBAL_NOTES,
                id: IntentId::new("flow-1").expect("an id"),
                failure: IntentFailure::Panicked {
                    message: "the secret".to_owned(),
                },
            }],
            unreported: 3,
        }
    }

    /// What `log` writes to the service log.
    fn logged(log: impl FnOnce()) -> String {
        let captured = Captured::default();
        let output = captured.clone();
        let subscriber =
            crate::logging::subscriber(LogLevel::Info, scrubber(), false, move || output.clone());
        tracing::subscriber::with_default(subscriber, log);
        captured.text()
    }

    #[test]
    fn a_report_names_every_problem_with_its_cause_and_no_panic_message() {
        let report = |clock_unix_ms| MaintenanceReport {
            failures: vec![MaintenanceFailure {
                step: MaintenanceStep::BlobCollection,
                database: Some(DatabaseName::Queue),
                error: StoreError::Io {
                    action: "list",
                    path: "/data/queue/blobs".into(),
                    source: io::Error::other("the disk is gone"),
                },
            }],
            intents: left_open(),
            wall_clock_anomaly: Some(WallClockAnomaly {
                recorded_unix_ms: 1,
                clock_unix_ms,
                allowed_unix_ms: 2,
            }),
            freshness_records_failed: 1,
            ..MaintenanceReport::default()
        };
        let mut repeats = Repeats::default();
        let log = logged(|| {
            for text in repeats.new_ones(problems(&report(50))) {
                tracing::error!("{text}");
            }
        });
        for expected in [
            "BlobCollection of queue.db failed: cannot list /data/queue/blobs: the disk is gone",
            "flow-1",
            "panicked (message withheld)",
            "3 more intents stay open",
            "the wall clock jumped ahead",
            "progress were refused",
        ] {
            assert!(log.contains(expected), "no `{expected}`: {log}");
        }
        assert!(!log.contains("the secret"), "{log}");
        assert_eq!(
            repeats.new_ones(problems(&report(60))),
            Vec::<String>::new(),
            "only the clock moved"
        );
    }

    #[test]
    fn the_startup_sweep_logs_what_stays_open() {
        let log = logged(|| log_sweep(&left_open()));
        assert_eq!(log.lines().count(), 2, "{log}");
        assert!(log.contains("flow-1"), "{log}");
        assert!(!log.contains("the secret"), "{log}");
    }
}
