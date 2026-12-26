//! The Shadow mode: how it stands, and its end.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, AuditFamily, Target};
use tabellarius_config::{SetError, Settings};
use tabellarius_http::problem;
use tabellarius_spam::Cause;
use tabellarius_spam::shadow::{
    self, Count, Counted, Ended, Missed, MissedCopies, NotKept, Proof, Report, WeekLabels,
    WithheldWeek,
};
use tabellarius_store::{Store, StoreError};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::limits::{
    SHADOW_PROOF_DAYS, SHADOW_PROOF_LABELS, SHADOW_PROOF_MISSED_PER_WEEK, SHADOW_PROOF_SPAM,
    SHADOW_SILENCE_ALERT,
};

use crate::domains::{Body, acting};
use crate::failure::{Refused, store_failure};
use crate::settings::not_changed;
use crate::{Admin, LocalPeer};

/// Where the copies of the Shadow mode come from.
pub struct ShadowSource {
    /// The key of the setting, whose default is nowhere: the mode is off.
    pub key: &'static str,
    /// Reads the address that is set, with whether it is a Trusted relay now.
    pub read: Box<dyn Fn() -> Option<(IpAddr, bool)> + Send + Sync>,
    /// The copies that were not judged and counted.
    pub missed: Arc<MissedCopies>,
}

/// How the Shadow mode stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowStatus {
    /// The address copies are taken from: none when the mode is off.
    pub source: Option<IpAddr>,
    /// The sample.
    pub sample: ShadowSample,
    /// What keeps the mode from telling all it could, in words.
    pub problems: Vec<String>,
    /// What the modes that ended found, the last one first.
    pub ended: Vec<ShadowEnded>,
}

/// The sample of the Shadow mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ShadowSample {
    /// There is none: no copy came since the last end.
    None,
    /// There is one, which cannot be read.
    Unreadable,
    /// There is one, perhaps empty.
    There {
        /// When the mode ends by itself, UTC Unix milliseconds: it counts from
        /// the first copy, and the alert of the end has its time before.
        ends_at_unix_ms: Option<i64>,
        /// What it has.
        found: Box<ShadowFound>,
    },
}

/// What a Shadow mode found. It names nobody.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowFound {
    /// When the first copy came, UTC Unix milliseconds.
    pub first_at_unix_ms: Option<i64>,
    /// When the last one did.
    pub last_at_unix_ms: Option<i64>,
    /// Whether the sample could not be read at the end, so that nothing else is
    /// known.
    pub is_lost: bool,
    /// How many messages of the sample have a label.
    pub labeled: u64,
    /// How many of these labels say spam.
    pub labeled_spam: u64,
    /// What was counted, by week.
    pub counts: Vec<Count>,
    /// How many messages the sample has, or had, by week.
    pub sample: Vec<SampleWeek>,
    /// What the labels show, by week.
    pub weeks: Vec<WeekLabels>,
    /// The weeks of which it says nothing that tells what the filter decided. A
    /// [`ShadowStatus`] says it of none, unless it was asked for the report.
    pub withheld: Vec<WithheldWeek>,
    /// Whether they show that the filter may be depended on.
    pub proof: Proof,
    /// What they have to show for that.
    pub needs: ProofNeeds,
}

/// What the sample has of a week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleWeek {
    /// When the week began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// The messages.
    pub messages: u64,
}

/// What the labels have to show before a server depends on the filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofNeeds {
    /// For how many days copies came.
    pub days: i64,
    /// How many labels there are.
    pub labels: u64,
    /// How many of them say spam.
    pub spam: u64,
    /// How much spam may be missed in a week.
    pub missed_per_week: u64,
}

impl Default for ProofNeeds {
    fn default() -> Self {
        Self {
            days: SHADOW_PROOF_DAYS,
            labels: SHADOW_PROOF_LABELS,
            spam: SHADOW_PROOF_SPAM,
            missed_per_week: SHADOW_PROOF_MISSED_PER_WEEK,
        }
    }
}

/// A Shadow mode that ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowEnded {
    /// When, UTC Unix milliseconds.
    pub ended_at_unix_ms: i64,
    /// What it found: none when this build cannot read it.
    pub found: Option<ShadowFound>,
}

/// The body that ends the Shadow mode. The answer is a [`ShadowEnd`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShadowEnding {
    /// Whether to end it though its sample cannot be read, which leaves a report
    /// that knows nothing.
    pub may_be_lost: bool,
    /// Why, for the audit log.
    pub reason: Option<String>,
}

/// What the end of the Shadow mode did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowEnd {
    /// What is kept of it.
    pub found: ShadowFound,
    /// Whether files of the sample are left. No key opens them, and the next
    /// start removes them.
    pub files_left: bool,
}

impl From<Report> for ShadowFound {
    fn from(report: Report) -> Self {
        let mut sample = BTreeMap::<i64, u64>::new();
        for alike in &report.sample {
            *sample.entry(alike.week_unix_ms).or_default() += alike.count;
        }
        let sample = sample
            .into_iter()
            .map(|(week_unix_ms, messages)| SampleWeek {
                week_unix_ms,
                messages,
            });
        let progress = report.progress();
        Self {
            first_at_unix_ms: report.first_at_unix_ms,
            last_at_unix_ms: report.last_at_unix_ms,
            is_lost: report.is_lost,
            labeled: progress.labeled,
            labeled_spam: progress.spam,
            proof: report.proof(),
            counts: report.counts,
            sample: sample.collect(),
            weeks: report.weeks,
            withheld: report.withheld,
            needs: ProofNeeds::default(),
        }
    }
}

/// Ends the Shadow mode of `store` at `at_unix_ms`: destroys its sample with the
/// labels and empties the setting `key`, its source. The report, the change of
/// the setting and the entries of the audit log commit with the destruction of
/// the key, or nothing changes.
///
/// [`StoreError::NoShadowSample`] when there is no sample. One that cannot be
/// read has the mode go on, unless `may_be_lost`.
pub async fn end_shadow(
    settings: &Settings,
    store: &Arc<Store>,
    key: &str,
    (actor, origin): (Actor, Origin),
    at_unix_ms: i64,
    may_be_lost: bool,
) -> Result<Ended, SetError> {
    let store = Arc::clone(store);
    let ending = settings.reset_within(actor, origin, at_unix_ms, key, async move |mut batch| {
        batch.push::<AuditFamily>(tabellarius_audit::entry(
            Action::ShadowEnd,
            Target::ShadowSample,
        ));
        shadow::end(&store, batch, at_unix_ms, may_be_lost).await
    });
    ending.await
}

fn ms(time: std::time::Duration) -> i64 {
    i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
}

/// Of how many evaluations of a layer one has to fail to be a problem: a service
/// that is slow once is none.
const FAILURES_TOLD_FROM: u64 = 10;

/// What is wrong with the layers of the filter, by what `report` counts.
fn problems_of_layers(report: &Report, problems: &mut Vec<String>) {
    let copies = report.count(Counted::Message);
    if copies > 0 && report.count(Counted::Evaluated) == 0 {
        problems.push(format!(
            "the filter judged nothing: no layer of it was evaluated for any of the {copies} copies, so the verdicts say nothing"
        ));
    }
    let mut evaluated = BTreeMap::<&str, u64>::new();
    let mut failed = BTreeMap::<&str, BTreeMap<&str, u64>>::new();
    for count in &report.counts {
        if count.what == Counted::Evaluated.name() {
            *evaluated.entry(&count.name).or_default() += count.count;
        } else if count.what == Counted::NotEvaluated.name()
            && let Some((layer, cause)) = count.name.rsplit_once(' ')
            // As it should be: the accounts need not exist here.
            && cause != Cause::NoAccount.name()
        {
            let causes = failed.entry(layer).or_default();
            *causes.entry(cause).or_default() += count.count;
        }
    }
    for (layer, causes) in failed {
        let failures: u64 = causes.values().sum();
        let all = failures + evaluated.get(layer).copied().unwrap_or_default();
        if failures.saturating_mul(FAILURES_TOLD_FROM) < all {
            continue;
        }
        let causes: Vec<_> = causes
            .iter()
            .map(|(cause, count)| format!("{cause} {count}"))
            .collect();
        problems.push(format!(
            "the layer {layer} was not evaluated {failures} times of {all}: {}",
            causes.join(", ")
        ));
    }
}

/// What is wrong with the copies that are not in the counts of `report`.
fn problems_of_missed(
    source: Option<IpAddr>,
    missed: &MissedCopies,
    report: Option<&Report>,
    problems: &mut Vec<String>,
) {
    let number = |what: Missed| {
        let counts = report.iter().flat_map(|report| &report.counts);
        let of_it = counts
            .filter(|count| count.what == Counted::Missed.name() && count.name == what.name());
        of_it.map(|count| count.count).sum::<u64>() + missed.unwritten(what)
    };
    let refused = number(Missed::Refused);
    if refused > 0 {
        let mut problem = format!("{refused} copies were refused");
        if let Some(from) = missed.last_refused() {
            problem.push_str(&format!(", the last one from {from}"));
        }
        problem.push_str(&match source {
            Some(source) => format!(": only {source} may bring them"),
            None => ": the mode is off, so have the live server stop".to_owned(),
        });
        problems.push(problem);
    }
    let not_judged = number(Missed::NotJudged);
    if not_judged > 0 {
        problems.push(format!(
            "{not_judged} copies were not judged, and the live server gave them up: the log of the server says why"
        ));
    }
    let not_counted = number(Missed::NotCounted);
    if not_counted > 0 {
        problems.push(format!(
            "{not_counted} copies were judged and are not counted: the sample could not be written to"
        ));
    }
}

/// What is wrong with a mode that takes copies from `source` and found `report`.
fn problems(
    source: Option<(IpAddr, bool)>,
    missed: &MissedCopies,
    report: Option<&Report>,
    now: i64,
) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(report) = report {
        problems_of_layers(report, &mut problems);
    }
    if let Some((_, false)) = source {
        problems.push(
            "no copy is taken: the source is not one of the Trusted relays any more".to_owned(),
        );
    }
    let address = source.map(|(address, _)| address);
    problems_of_missed(address, missed, report, &mut problems);
    let Some(report) = report else {
        return problems;
    };
    if report.last_at_unix_ms.is_none() || report.count(Counted::Restored) > 0 {
        problems.push(
            "the server was restored from a backup, which does not have the sample: what was counted, kept and labeled before is gone"
                .to_owned(),
        );
    }
    if let Some(last) = report.last_at_unix_ms
        && source.is_some()
        && now.saturating_sub(last) >= ms(SHADOW_SILENCE_ALERT)
    {
        problems.push("no copy came for a while: look at the live server".to_owned());
    }
    let copies = report.count(Counted::Message);
    let without = report.count(Counted::WithoutClient);
    if without > 0 {
        problems.push(format!(
            "{without} of {copies} copies did not say which client brought them: SPF and the lists of clients were not evaluated for them, so have the live server send XFORWARD"
        ));
    }
    let not_kept = |why: NotKept| {
        let counts = report.counts.iter();
        let of_it = counts
            .filter(|count| count.what == Counted::NotKept.name() && count.name == why.name());
        of_it.map(|count| count.count).sum::<u64>()
    };
    for (why, what) in [
        (NotKept::NoRoom, "the disk had no room"),
        (NotKept::Failed, "they could not be written"),
    ] {
        let count = not_kept(why);
        if count > 0 {
            problems.push(format!(
                "{count} copies are counted and not in the sample: {what}"
            ));
        }
    }
    problems
}

pub(crate) async fn status(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    let report = async { Ok(shadow::report(&admin.store).await?.without_outcomes()) };
    stands(&admin, report).await
}

/// The same with what the labels show, which counts as shown from then on.
pub(crate) async fn report(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    let now = admin.clock.now_unix_ms();
    stands(&admin, shadow::tell(&admin.store, now)).await
}

/// How the mode stands, by its `report`.
async fn stands(
    admin: &Admin,
    report: impl Future<Output = Result<Report, StoreError>>,
) -> Response {
    let ShadowSource { read, missed, .. } = &admin.shadow;
    let source = read();
    let now = admin.clock.now_unix_ms();
    // Those that cannot be written are told all the same.
    let _ = missed.write(&admin.store, now).await;
    let found = async { Ok((report.await?, shadow::span(&admin.store).await?)) };
    let (sample, problems) = match found.await {
        Ok((report, age)) => {
            let problems = problems(source, missed, Some(&report), now);
            let aged_to = admin.store.prune_time_unix_ms().unwrap_or(now);
            let ends = age.map(|age| age.ends_at(aged_to));
            let sample = ShadowSample::There {
                ends_at_unix_ms: ends,
                found: Box::new(report.into()),
            };
            (sample, problems)
        }
        Err(StoreError::NoShadowSample) => {
            (ShadowSample::None, problems(source, missed, None, now))
        }
        Err(StoreError::Closed) => {
            return store_failure(&StoreError::Closed, "the Shadow mode cannot be read");
        }
        Err(error) => {
            // Told here, and not in the place of all the rest: it can be ended.
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "the sample of the Shadow mode cannot be read"
            );
            let mut problems = problems(source, missed, None, now);
            problems.push(
                "the sample cannot be read, and the log of the server says why; the mode does not end by itself then"
                    .to_owned(),
            );
            (ShadowSample::Unreadable, problems)
        }
    };
    let ended = match shadow::reports(&admin.store).await {
        Ok(reports) => reports.into_iter().map(|(at, report)| ShadowEnded {
            ended_at_unix_ms: at,
            found: report.ok().map(ShadowFound::from),
        }),
        Err(error) => {
            return store_failure(&error, "the reports of the Shadow mode cannot be read");
        }
    };
    Json(ShadowStatus {
        source: source.map(|(address, _)| address),
        sample,
        problems,
        ended: ended.collect(),
    })
    .into_response()
}

pub(crate) async fn end(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(ending): Body<ShadowEnding>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, ending.reason)?;
    let now = admin.clock.now_unix_ms();
    // The report has them, unless the sample cannot be written to.
    let _ = admin.shadow.missed.write(&admin.store, now).await;
    let ended = end_shadow(
        &admin.settings,
        &admin.store,
        admin.shadow.key,
        (actor, Origin::Administrator),
        now,
        ending.may_be_lost,
    );
    Ok(match ended.await {
        Ok(ended) => {
            if let Some(error) = &ended.files_left {
                tracing::error!(
                    error = error as &dyn std::error::Error,
                    "files of the sample of the Shadow mode are left, which no key opens"
                );
            }
            Json(ShadowEnd {
                files_left: ended.files_left.is_some(),
                found: ended.report.into(),
            })
            .into_response()
        }
        Err(SetError::Store(StoreError::NoShadowSample)) => problem(
            StatusCode::NOT_FOUND,
            Some("the Shadow mode has no sample, so there is nothing to end"),
        ),
        Err(error) => not_changed(&error, "the Shadow mode was not ended"),
    })
}
