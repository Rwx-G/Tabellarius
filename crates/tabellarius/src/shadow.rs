//! The Shadow mode of this server (FR-35): the copies of the mail another server
//! delivers are judged as mail is, counted, and drawn for the sample. None is
//! delivered.
//!
//! The setting `spam.shadow.source` turns it on. The mode begins with the first
//! copy, whose sample then lasts until somebody ends it, or until
//! [`SHADOW_LIFE`] is over: emptying the setting stops the copies alone.

use std::io::{Cursor, Read};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_admin::end_shadow;
use tabellarius_config::Settings;
use tabellarius_delivery::{CopiedRecipient, Delivery, ShadowCopy};
use tabellarius_smtp::CopyOutcome;
use tabellarius_spam::shadow::{self, Judged, Missed, MissedCopies, keep};
use tabellarius_store::{ShadowBegun, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::limits::{
    SHADOW_JUDGED_AT_ONCE, SHADOW_SILENCE_ALERT, SHADOW_WATCH_INTERVAL, SHADOW_WRITE_FAILURES_MAX,
    SHADOW_WRITE_RETRY,
};
use tokio::sync::Semaphore;
use tokio::time::sleep;

use crate::logging::describe;
use crate::metrics::Metrics;
use crate::settings::ShadowSettings;

/// What judges the copies and keeps the sample.
pub(crate) struct Shadow {
    pub(crate) store: Arc<Store>,
    pub(crate) delivery: Arc<Delivery>,
    pub(crate) settings: Arc<Settings>,
    pub(crate) source: ShadowSettings,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) turns: Turns,
    pub(crate) missed: Arc<MissedCopies>,
    pub(crate) writing: Writing,
}

/// The copies that are judged at once: the others wait, and leave the mail that is
/// delivered its place.
pub(crate) struct Turns(pub(crate) Semaphore);

impl Default for Turns {
    fn default() -> Self {
        Self(Semaphore::new(SHADOW_JUDGED_AT_ONCE))
    }
}

/// Whether the sample can be written to: nobody writes to one that keeps failing,
/// for each try costs the disk the bytes of a message.
#[derive(Default)]
pub(crate) struct Writing(Mutex<Failures>);

#[derive(Default)]
struct Failures {
    in_a_row: u32,
    /// The last one, by the monotonic clock.
    last_at: Duration,
}

impl Writing {
    fn is_tried(&self, monotonic: Duration) -> bool {
        let failures = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        failures.in_a_row < SHADOW_WRITE_FAILURES_MAX
            || monotonic.saturating_sub(failures.last_at) >= SHADOW_WRITE_RETRY
    }

    /// A mode begins, whose sample is another one.
    fn begin(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Failures::default();
    }

    fn ended(&self, is_written: bool, monotonic: Duration) {
        let mut failures = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *failures = Failures {
            in_a_row: if is_written {
                0
            } else {
                failures.in_a_row.saturating_add(1)
            },
            last_at: monotonic,
        };
    }
}

fn itself() -> Actor {
    Actor::new(Principal::System)
}

fn ms(time: Duration) -> i64 {
    i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
}

impl Shadow {
    /// Judges `copy`, whose text `text` reads from its start each time, and has it
    /// counted. It is not once `goes_on` says no, which is asked before anything
    /// is written.
    pub(crate) async fn judge<R: Read + Send + 'static>(
        &self,
        copy: tabellarius_smtp::ShadowCopy,
        text: impl Fn() -> R,
        goes_on: impl FnOnce() -> bool,
    ) -> CopyOutcome {
        let id = copy.id.clone();
        let Ok(_turn) = self.turns.0.acquire().await else {
            return CopyOutcome::NotJudged;
        };
        match self.begin(copy.peer.address()).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(id, "a copy is not judged: the Shadow mode was turned off");
                return CopyOutcome::NotJudged;
            }
            Err(error) => {
                let why = describe(&error);
                tracing::error!(id, "a copy is not judged, for there is no sample: {why}");
                return CopyOutcome::NotJudged;
            }
        }
        let client = copy.peer.original_client(&copy.hello);
        let size = copy.text.size() as u64;
        let judging = self.delivery.judge_copy(
            &self.store,
            ShadowCopy {
                client: client.clone(),
                sender: copy.sender.clone(),
                smtputf8: copy.smtputf8,
                recipients: copy
                    .recipients
                    .into_iter()
                    .map(|recipient| CopiedRecipient {
                        address: recipient.address,
                        tag: recipient.tag,
                        accounts: recipient.accounts,
                        is_exempt: recipient.is_exempt,
                    })
                    .collect(),
                received: copy.received.into(),
                received_at_unix_ms: copy.received_at_unix_ms,
                size,
                text: &text,
                session: copy.session,
            },
        );
        let judged = match judging.await {
            Ok(judged) => judged,
            Err(error) => {
                tracing::error!(id, "a copy is not judged: {}", describe(&error));
                return CopyOutcome::NotJudged;
            }
        };
        if !goes_on() {
            return CopyOutcome::NotJudged;
        }
        let outcomes: Vec<_> = judged.verdicts.iter().map(|one| one.outcome).collect();
        let kept = keep(
            &self.store,
            Judged {
                at_unix_ms: copy.received_at_unix_ms,
                size: judged.above.len() as u64 + size,
                server_version: env!("CARGO_PKG_VERSION"),
                sender: copy.sender.as_deref(),
                client: client.address,
                findings: &judged.findings,
                refusal: judged.refusal,
                withheld: judged.withheld,
                verdicts: judged.verdicts,
                said: &judged.said,
            },
            Cursor::new(judged.above).chain(text()),
        );
        // The sender has nothing to do about what comes of it: the copy was
        // judged, and another one would meet the same.
        let kept = if self.writing.is_tried(self.clock.monotonic()) {
            let kept = kept.await;
            self.writing.ended(kept.is_ok(), self.clock.monotonic());
            match kept {
                Ok(kept) => Some(kept),
                Err(error) => {
                    let why = describe(&error);
                    tracing::error!(id, "a copy was judged and is not counted: {why}");
                    None
                }
            }
        } else {
            None
        };
        if kept.is_none() {
            self.missed.count(Missed::NotCounted);
        }
        self.metrics.count_copy(kept);
        for outcome in outcomes {
            self.metrics.count_shadow_verdict(outcome);
        }
        CopyOutcome::Judged
    }

    /// Has the sample there, or says that no copy is taken from `peer` any more: one
    /// whose recipients were taken just before the end does not begin the mode again.
    async fn begin(&self, peer: IpAddr) -> Result<bool, StoreError> {
        let begun = self.settings.while_none_changes(async {
            if !self.source.is_source(peer) {
                return Ok(None);
            }
            if self.store.has_shadow_sample().await? && !self.store.is_shadow_cut().await? {
                return Ok(Some(ShadowBegun::Before));
            }
            self.begin_now().await.map(Some)
        });
        let begun = begun.await?;
        if begun == Some(ShadowBegun::Now) {
            self.missed.begin();
            self.writing.begin();
            tracing::warn!(
                "Shadow mode begins with its first copy: a sample of the mail of the live server is kept here from now on"
            );
        }
        Ok(begun.is_some())
    }

    async fn begin_now(&self) -> Result<ShadowBegun, StoreError> {
        // Never before what the store has seen: a clock that is behind would have
        // the mode be old at once.
        let now = self.store.wall_time_unix_ms()?;
        shadow::begin(&self.store, itself(), Origin::System, now).await
    }

    /// Has the beginning of a mode be whole that was cut, or it would be taken for a
    /// restored one.
    async fn end_a_cut(&self) -> Result<(), StoreError> {
        if self.store.has_shadow_sample().await? && self.store.is_shadow_cut().await? {
            self.begin_now().await?;
        }
        Ok(())
    }

    /// Says in the log that the mode is on, or that its sample is there still.
    pub(crate) async fn announce(&self) {
        if let Err(error) = self.end_a_cut().await {
            let why = describe(&error);
            tracing::error!("the sample of Shadow mode cannot be begun: {why}");
        }
        let has_sample = match self.store.has_shadow_sample().await {
            Ok(has_sample) => has_sample,
            Err(error) => {
                let why = describe(&error);
                tracing::error!("cannot tell whether there is a sample of Shadow mode: {why}");
                false
            }
        };
        if self.source.source().is_some() {
            tracing::warn!(
                "Shadow mode is on: the copies of the live server are judged and not delivered, and a sample of its mail is kept here"
            );
        } else if has_sample {
            tracing::warn!(
                "Shadow mode is off and its sample is kept here still, until `tabellarius admin shadow end`"
            );
        }
    }

    /// Raises the alerts of the mode and ends it once its time is over.
    pub(crate) async fn watch(self: Arc<Self>, alerts: Arc<dyn AlertSink>) {
        let mut watch = Watch::default();
        loop {
            self.look(&mut watch, &*alerts).await;
            sleep(SHADOW_WATCH_INTERVAL).await;
        }
    }

    pub(crate) async fn look(&self, watch: &mut Watch, alerts: &dyn AlertSink) {
        let now = self.clock.now_unix_ms();
        if self.source.source().is_none() {
            watch.on_since = None;
        } else {
            // A clock that is set back does not put the silence off.
            watch.on_since = Some(watch.on_since.map_or(now, |on| on.min(now)));
        }
        // Those that cannot be written wait for the next look.
        let _ = self.missed.write(&self.store, now).await;
        let monotonic = self.clock.monotonic();
        let elapsed = watch
            .grown_at
            .map(|last| monotonic.saturating_sub(last))
            .unwrap_or_default();
        let grown = match shadow::Now::of(&self.store) {
            Ok(aged_to) => shadow::grow(&self.store, aged_to, elapsed)
                .await
                .map(|age| age.map(|age| (age, aged_to.earliest))),
            Err(error) => Err(error),
        };
        let age = match grown {
            Ok(age) => {
                watch.grown_at = Some(monotonic);
                age
            }
            Err(StoreError::NoShadowSample) => None,
            Err(StoreError::Closed) => return,
            Err(error) => {
                watch.failed(format!(
                    "the sample of Shadow mode cannot be read or written to, so it does not end by itself: {}",
                    describe(&error)
                ));
                return;
            }
        };
        let last = age.map(|(age, _)| age.last_at_unix_ms);
        let last = last.filter(|last| *last <= now);
        let silent_since = watch
            .on_since
            .map(|on| last.map_or(on, |last| last.max(on)));
        match silent_since {
            Some(since) if now.saturating_sub(since) >= ms(SHADOW_SILENCE_ALERT) => {
                alerts.raise(Alert::ShadowCopiesMissing {
                    last_at_unix_ms: last,
                });
            }
            _ => alerts.clear(&AlertKey::shadow_copies()),
        }
        match age {
            Some((age, aged_to)) if age.is_over(aged_to) => {
                if self.end(watch, now).await {
                    alerts.clear(&AlertKey::shadow_end());
                    alerts.clear(&AlertKey::shadow_copies());
                    watch.on_since = None;
                }
                return;
            }
            Some((age, aged_to)) if age.alerted.is_some() => {
                alerts.raise(Alert::ShadowEndsSoon {
                    at_unix_ms: age.ends_at(aged_to),
                });
            }
            _ => alerts.clear(&AlertKey::shadow_end()),
        }
        watch.last_failure = None;
    }

    /// Ends the mode, whose time is over, and says whether it did.
    async fn end(&self, watch: &mut Watch, now: i64) -> bool {
        let by = (itself(), Origin::System);
        let key = ShadowSettings::KEY;
        let ended = end_shadow(&self.settings, &self.store, key, by, now, false);
        match ended.await {
            Ok(ended) => {
                tracing::warn!(
                    labeled = ended.report.progress().labeled,
                    "Shadow mode ended by itself: its sample is destroyed, with its labels, and its report is kept"
                );
                if let Some(error) = &ended.files_left {
                    let why = describe(error);
                    tracing::error!("files of its sample are left, which no key opens: {why}");
                }
                true
            }
            Err(error) => {
                let why = describe(&error);
                watch.failed(format!(
                    "Shadow mode cannot be ended, and its time is over: {why}"
                ));
                false
            }
        }
    }
}

/// What the watch remembers from one look to the next.
#[derive(Default)]
pub(crate) struct Watch {
    /// When the mode was first seen on, since the start of the server.
    on_since: Option<i64>,
    /// When the sample grew older last, by the monotonic clock.
    grown_at: Option<Duration>,
    /// What was said last of what does not work.
    last_failure: Option<String>,
}

impl Watch {
    /// Says `what`, unless the look before met the same.
    fn failed(&mut self, what: String) {
        if self.last_failure.as_ref() != Some(&what) {
            tracing::error!("{what}");
            self.last_failure = Some(what);
        }
    }
}
