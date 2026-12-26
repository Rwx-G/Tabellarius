//! The fan-out of the recorded messages: each account gets its copy once,
//! whatever stops the server in between.
//!
//! The flows are run here and not by the store, because a copy takes reading
//! and writing blobs ([`OwnedFlow`]). Every one is found in `queue.db` when
//! the server starts, then from time to time; those of the messages that
//! were just accepted are tried at once.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tabellarius_directory::Directory;
use tabellarius_queue::{
    Envelope, Findings, InboundId, Outcome, count_open, record, set_outcomes, waiting,
};
use tabellarius_spam::{self as spam, ServerFindings};
use tabellarius_store::{
    DatabaseKind, IntentHome, IntentId, IntentIdError, OpenFlow, OwnedFlow, Store, StoreError,
};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::{
    FAN_OUT_COPIES_PER_TURN, FAN_OUT_COPY_TIME_MAX, FAN_OUTS_AT_ONCE, INBOUND_ALERTS_MAX,
    INBOUND_OPEN_RECORDS_MAX, INBOUND_UNREAD_ALERT, INBOUND_WAIT_ALERT,
};
use tabellarius_types::utc::Utc;
use tokio::time::timeout;

use crate::causes::{Cause, Failure};
use crate::content::trace_of_mail;
use crate::flows::{Flow, Flows, Line};
use crate::gauge::{Change, Gauge};
use crate::holds::{Hand, Hold, Holds, Thing};
use crate::pipeline::{Delivery, Recipient, RecordedCopy};
use crate::tasks::Tasks;
use crate::trace::{ReturnPath, TraceError, TraceHeader};
use crate::tries::{LastEnd, Tries};
use crate::turns::is_large;

/// The flow that gives every account of a recorded message its copy (AD-27).
/// It starts in the commit that adds the record, carries the id of the record
/// alone, and is named by it.
///
/// It does not end because it is old. The message was acknowledged, so a copy
/// that is there twice is better than one that is nowhere: that happens when
/// a flow goes on more than
/// [`INTENT_APPLIED_RETENTION`](tabellarius_types::limits::INTENT_APPLIED_RETENTION)
/// after a copy whose outcome was not recorded, on a server that was stopped
/// in between.
pub struct FanOut;

impl OwnedFlow for FanOut {
    const KIND: IntentKind = IntentKind::FAN_OUT_MAIL;
    const HOME: IntentHome = IntentHome::Queue;
    // The record says which accounts wait for their copy.
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Queue;

    type Payload = InboundId;
}

/// The id of the flow of `record`.
pub(crate) fn intent_id(record: InboundId) -> Result<IntentId, IntentIdError> {
    IntentId::new(record.to_string())
}

/// The trace headers of the message with `envelope`, the same for every
/// account it leads to.
pub(crate) fn trace_of(
    sender: Option<&str>,
    received: &[String],
) -> Result<(ReturnPath, TraceHeader), TraceError> {
    let return_path = match sender {
        None => ReturnPath::null(),
        Some(address) => ReturnPath::to(address)?,
    };
    let lines: Vec<&str> = received.iter().map(String::as_str).collect();
    Ok((return_path, TraceHeader::new("Received", &lines)?))
}

/// What a turn of a flow led to.
enum Turn {
    /// Accounts are left to try.
    GoesOn,
    /// Every account has its outcome, and the flow is complete.
    Done,
    /// The flow was completed before.
    Gone,
}

/// How often the clock is asked whether a copy ran out of its time.
const TIME_CHECKED_EVERY: Duration = Duration::from_millis(100);

/// What `future` gives, or `None` when it did not within `limit`: it is
/// dropped then. The time counts from before it is first polled.
async fn within<T>(
    clock: &dyn Clock,
    limit: Duration,
    future: impl Future<Output = T>,
) -> Option<T> {
    let mut future = pin!(future);
    let start = clock.monotonic();
    loop {
        if let Ok(given) = timeout(TIME_CHECKED_EVERY, future.as_mut()).await {
            return Some(given);
        }
        if clock.monotonic().saturating_sub(start) >= limit {
            return None;
        }
    }
}

/// The fan-out of the server.
pub(crate) struct FanOuts {
    clock: Arc<dyn Clock>,
    delivery: Arc<Delivery>,
    directory: Arc<Directory>,
    flows: Flows,
    tries: Mutex<Tries>,
    gauge: Gauge,
    /// Whether a message was refused for the number of open records since the
    /// last pass.
    has_refused: AtomicBool,
    holds: Arc<Holds>,
    /// The copies under way, each of which owns what it has in hand. One that
    /// nobody waits for any more goes on here until it ends.
    copies: Tasks,
    /// The ids of the flows with an alert of their own.
    alerted: Mutex<BTreeSet<String>>,
}

/// A part of the work, which never ends.
type Work<'run> = Pin<Box<dyn Future<Output = Infallible> + Send + 'run>>;

impl FanOuts {
    pub(crate) fn new(
        clock: Arc<dyn Clock>,
        delivery: Arc<Delivery>,
        directory: Arc<Directory>,
    ) -> Self {
        Self {
            clock,
            delivery,
            directory,
            flows: Flows::default(),
            tries: Mutex::default(),
            gauge: Gauge::default(),
            has_refused: AtomicBool::new(false),
            holds: Arc::default(),
            copies: Tasks::default(),
            alerted: Mutex::default(),
        }
    }

    pub(crate) fn gauge(&self) -> &Gauge {
        &self.gauge
    }

    /// Whether one more record may be open. If not, the next pass has an alert
    /// say so. A server that starts has not counted them before its first
    /// pass, and those being accepted are not counted yet: there may be a few
    /// more than [`INBOUND_OPEN_RECORDS_MAX`].
    pub(crate) fn has_room(&self) -> bool {
        let has_room = !self.is_full();
        if !has_room {
            self.has_refused.store(true, Ordering::Relaxed);
        }
        has_room
    }

    fn is_full(&self) -> bool {
        self.gauge.read() >= INBOUND_OPEN_RECORDS_MAX
    }

    pub(crate) fn flows(&self) -> &Flows {
        &self.flows
    }

    pub(crate) fn copies_in_hand(&self) -> usize {
        self.holds.copies()
    }

    /// Stops the copies under way, and returns once none holds the store.
    pub(crate) async fn stop_copies(&self) {
        self.copies.stop().await;
    }

    /// Has the flow of `record` tried at once: it was just accepted, in the
    /// commit `change` was held for.
    pub(crate) fn begin(&self, record: InboundId, change: Change<'_>) {
        change.opened();
        // It may have ended already, found by a pass: whoever serves it next
        // notes that it is there, if it is.
        self.flows.add_new(record);
    }

    /// Runs the flows, [`FAN_OUTS_AT_ONCE`] at once, for as long as it is
    /// polled.
    pub(crate) async fn run(&self, store: &Arc<Store>, alerts: &dyn AlertSink, interval: Duration) {
        self.flows.clear();
        self.tries().start_again();
        self.alerted().clear();
        let mut work: Vec<Work<'_>> = vec![Box::pin(self.look_for_flows(store, alerts, interval))];
        for number in 0..FAN_OUTS_AT_ONCE {
            let prefers = match number % 2 {
                0 => Line::New,
                _ => Line::Again,
            };
            work.push(Box::pin(self.work(store, alerts, prefers)));
        }
        poll_fn(|context| {
            for part in &mut work {
                let _ = part.as_mut().poll(context);
            }
            Poll::Pending
        })
        .await
    }

    /// Lists every open flow at once, and again `interval` after each pass:
    /// those of an earlier run of the server, those that were left open, and
    /// those there was no room for.
    async fn look_for_flows(
        &self,
        store: &Store,
        alerts: &dyn AlertSink,
        interval: Duration,
    ) -> Infallible {
        // By the monotonic clock, and for whoever reads the alert.
        let mut fails_since: Option<(Duration, i64)> = None;
        loop {
            match self.pass(store, alerts).await {
                Ok(()) => {
                    fails_since = None;
                    alerts.clear(&AlertKey::inbound_records_unread());
                }
                Err(error) => {
                    let now = self.clock.monotonic();
                    let now_unix_ms = self.clock.now_unix_ms();
                    let (since, since_unix_ms) = *fails_since.get_or_insert_with(|| {
                        tracing::error!(%error, "the inbound records cannot be read");
                        (now, now_unix_ms)
                    });
                    if now.saturating_sub(since) > INBOUND_UNREAD_ALERT {
                        alerts.raise(Alert::InboundRecordsUnread { since_unix_ms });
                    }
                }
            }
            let _ = timeout(interval, self.flows.caught_up()).await;
        }
    }

    /// Counts the open records, says whether they are too many, gives a turn
    /// to those it is time to try, and raises the alerts of those that wait
    /// for too long.
    async fn pass(&self, store: &Store, alerts: &dyn AlertSink) -> Result<(), StoreError> {
        self.gauge.recount(count_open(store)).await?;
        if self.has_refused.swap(false, Ordering::Relaxed) || self.is_full() {
            alerts.raise(Alert::InboundRecordsFull);
        } else {
            alerts.clear(&AlertKey::inbound_records_full());
        }
        let now = self.clock.monotonic();
        let others_are_due = self.tries().others_are_due(now);
        // Until every record that is late was tried once in this run, what an
        // earlier one counted may still be so.
        let (mut unnamed, mut is_known) = (0_u64, true);
        let mut page = store.owned_flows::<FanOut>(None).await?;
        while !page.is_empty() {
            for id in &page.unreadable {
                let reason = Cause::RecordDamaged.to_string();
                unnamed += u64::from(!self.alert(alerts, id.as_str(), reason));
            }
            for flow in &page.flows {
                let record = flow.payload;
                let is_due = {
                    let mut tries = self.tries();
                    tries.see(record, now);
                    tries.is_due(record, now).unwrap_or(others_are_due)
                };
                let is_new = is_due && self.flows.add_found(record).await;
                let last_end = self.tries().last_end(record);
                let is_lost = matches!(last_end, LastEnd::Failed(cause) if cause.is_loss());
                if !is_lost && !self.is_late(record, flow.created_at_unix_ms) {
                    continue;
                }
                let id = record.to_string();
                let cause = match last_end {
                    // One among too many to say more of it.
                    LastEnd::Unknown => {
                        if !self.alerted().contains(&id) {
                            unnamed += 1;
                            clear_alert(alerts, &id);
                        }
                        continue;
                    }
                    // It is about to be tried, for the first time in this run
                    // or because its flow ended since the page was read.
                    LastEnd::None if is_new => {
                        is_known = false;
                        continue;
                    }
                    // It was waiting for its turn, or had it, before this pass.
                    LastEnd::None => None,
                    LastEnd::Failed(cause) => Some(cause),
                };
                // Again at each pass, for the sink may have had no room.
                let reason = reason(flow.created_at_unix_ms, cause);
                unnamed += u64::from(!self.alert(alerts, &id, reason));
            }
            page = store.owned_flows(Some(&page)).await?;
        }
        if others_are_due {
            self.tries().others_had_their_turn(now);
        }
        if unnamed > 0 {
            alerts.raise(Alert::InboundRecordsWait { unnamed });
        } else if is_known {
            alerts.clear(&AlertKey::inbound_records());
        }
        Ok(())
    }

    /// Gives one flow after the other its turn.
    async fn work(&self, store: &Arc<Store>, alerts: &dyn AlertSink, prefers: Line) -> Infallible {
        loop {
            let mut flow = self.flows.next(prefers).await;
            let record = flow.record;
            match self.turn(store, &mut flow).await {
                Ok(Turn::GoesOn) => {
                    self.flows.put_back(flow);
                    continue;
                }
                Ok(Turn::Done) => {
                    let counts = outcomes_of(store, record).await;
                    self.end(alerts, record);
                    if let Some((delivered, dropped)) = counts {
                        tracing::info!(%record, delivered, dropped, "inbound record done");
                    }
                }
                Ok(Turn::Gone) => self.end(alerts, record),
                Err(failure) => self.leave(alerts, &flow, failure),
            }
            self.flows.forget(record);
        }
    }

    /// Forgets everything about `record`, whose flow is complete, and the
    /// alert about it. Nothing is awaited in between, nor when a pass raises
    /// one: no pass finds a part of it gone and not the other.
    fn end(&self, alerts: &dyn AlertSink, record: InboundId) {
        let id = record.to_string();
        self.alerted().remove(&id);
        clear_alert(alerts, &id);
        self.tries().end(record);
    }

    /// Tries the next accounts of `flow`, and records what became of their
    /// copies in one commit.
    async fn turn(&self, store: &Arc<Store>, flow: &mut Flow) -> Result<Turn, Failure> {
        let record = flow.record;
        let id = intent_id(record).map_err(|_| Cause::RecordDamaged)?;
        let intent = store.owned_flow::<FanOut>(&id).await;
        let Some(intent) = intent.map_err(|error| Failure::of_queue(&error))? else {
            return Ok(Turn::Gone);
        };
        let began = self.clock.monotonic();
        self.tries().see(record, began);
        flow.since_unix_ms = Some(intent.created_at_unix_ms);
        let found = waiting(store, record, flow.after, FAN_OUT_COPIES_PER_TURN).await;
        let Some(found) = found.map_err(|error| Failure::of_record(&error))? else {
            // It was closed before a stop, which came before this commit.
            return complete(store, &intent).await;
        };
        if found.targets.is_empty() {
            // Every account was tried, and one that did not get its copy keeps
            // the record open.
            return Err(flow.left_for().unwrap_or(Cause::Queue).into());
        }
        let envelope = &found.envelope;
        let trace = match trace_of(envelope.sender.as_deref(), &envelope.received) {
            Ok((path, received)) => trace_of_mail(&path, &[received]),
            Err(_) => {
                self.left_out(flow, Cause::RecordDamaged.into());
                String::new()
            }
        };
        let (intent, trace) = (Arc::new(intent), Arc::from(trace));
        let size = usize::try_from(found.envelope.size).unwrap_or(usize::MAX);
        let envelope = judged_envelope(found.envelope, found.accepted_at_unix_ms, None);
        let envelope = Arc::new(envelope);
        let findings = findings_of(record, &found.findings).map(Arc::new);
        let mut outcomes = Vec::new();
        for target in found.targets {
            let account = target.account;
            flow.after = Some(account);
            let copy = RecordedCopy {
                flow: Arc::clone(&intent),
                trace: Arc::clone(&trace),
                size,
                envelope: Arc::clone(&envelope),
                findings: findings.clone(),
                recipient: Recipient {
                    account,
                    tag: target.tag,
                },
            };
            match self.outcome_of(store, copy, flow.loss).await {
                Ok(outcome) => outcomes.push((account, outcome)),
                Err(failure) => self.left_out(flow, failure),
            }
            // The others go on once other records had their turn.
            let taken = self.clock.monotonic().saturating_sub(began);
            if taken >= FAN_OUT_COPY_TIME_MAX {
                break;
            }
        }
        if !outcomes.is_empty() {
            let (actor, now) = (Actor::new(Principal::System), self.clock.now_unix_ms());
            let change = self.gauge.change().await;
            let set = set_outcomes(store, actor, now, record, outcomes).await;
            if set.map_err(|error| Failure::of_record(&error))? {
                change.closed();
                return complete(store, &intent).await;
            }
        }
        Ok(Turn::GoesOn)
    }

    /// What became of the copy of one account: what was settled before, or a
    /// copy made now unless the record lost what it is made of.
    ///
    /// It waits for other copies and for its turn as long as that takes, for
    /// they end; for a copy that hangs, not at all.
    async fn outcome_of(
        &self,
        store: &Arc<Store>,
        copy: RecordedCopy,
        loss: Option<Cause>,
    ) -> Result<Outcome, Failure> {
        // Dropped with this future, whatever ends it.
        let (hand, _waiter) = self.holds.begin();
        let account = copy.recipient.account;
        let one_copy = take(&hand, Thing::Copy).await?;
        let question = {
            let (store, delivery) = (Arc::clone(store), Arc::clone(&self.delivery));
            let (directory, flow) = (Arc::clone(&self.directory), Arc::clone(&copy.flow));
            let in_hand = take(&hand, Thing::Account(account)).await?;
            async move {
                let settled = delivery.settled(&store, &directory, &flow, account).await;
                drop(in_hand);
                (settled, one_copy)
            }
        };
        let (settled, one_copy) = self.in_time(question).await?;
        if let Some(outcome) = settled.map_err(|error| Failure::of_account(&error))? {
            return Ok(outcome);
        }
        if let Some(loss) = loss {
            return Err(loss.into());
        }
        let body = take(&hand, Thing::Body(copy.flow.payload)).await?;
        let one_large = match is_large(copy.stored_size()) {
            true => Some(take(&hand, Thing::LargeCopy).await?),
            false => None,
        };
        let reading = self.delivery.turn_of(&copy).await;
        let reading = reading.map_err(|error| Failure::of_copy(&error.into()))?;
        let (store, delivery) = (Arc::clone(store), Arc::clone(&self.delivery));
        let made = self.in_time(async move {
            let made = delivery.deliver_copy(&store, copy, reading, body, &hand);
            let made = made.await;
            drop((one_copy, one_large));
            made
        });
        made.await?
            .map(|()| Outcome::Delivered)
            .map_err(|error| Failure::of_copy(&error))
    }

    /// What `work` gives, unless it takes longer than
    /// [`FAN_OUT_COPY_TIME_MAX`]. It then goes on in its task with all it
    /// owns, until it ends or the server stops.
    async fn in_time<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, Cause> {
        // It starts in there, so that its time counts from before.
        let given = async { self.copies.start(work).await };
        match within(&*self.clock, FAN_OUT_COPY_TIME_MAX, given).await {
            Some(given) => given.map_err(|_| Cause::Stopping),
            None => Err(Cause::TooLong),
        }
    }

    fn left_out(&self, flow: &mut Flow, failure: Failure) {
        flow.left_out(failure.cause);
        self.say(flow.record, failure);
    }

    /// One log line for each record and cause.
    fn say(&self, record: InboundId, failure: Failure) {
        if self.tries().met(record, failure.cause) {
            let io = failure.io.map(tracing::field::debug);
            tracing::warn!(%record, cause = %failure.cause, io, "inbound record left open");
        }
    }

    /// Leaves `flow` to a later pass, with an alert when it is time for one.
    fn leave(&self, alerts: &dyn AlertSink, flow: &Flow, failure: Failure) {
        let (record, cause) = (flow.record, failure.cause);
        self.say(record, failure);
        self.tries().failed(record, cause, self.clock.monotonic());
        // Without its time it was not read, and the next pass comes back to it.
        let Some(since) = flow.since_unix_ms else {
            return;
        };
        if cause.is_loss() || self.is_late(record, since) {
            self.alert(alerts, &record.to_string(), reason(since, Some(cause)));
        }
    }

    /// Whether `record`, accepted at `since_unix_ms`, waits for longer than it
    /// should: by the wall clock, or by the time since it was first seen here,
    /// for the clock may have been ahead when it was accepted.
    fn is_late(&self, record: InboundId, since_unix_ms: i64) -> bool {
        let waited = self.clock.now_unix_ms().saturating_sub(since_unix_ms);
        let waited = Duration::from_millis(u64::try_from(waited).unwrap_or(0));
        let seen = self.tries().waited(record, self.clock.monotonic());
        waited.max(seen) > INBOUND_WAIT_ALERT
    }

    /// Says that the flow `id` is left open, unless as many as may be named
    /// are: returns whether it is named. If not, the alert an earlier run of
    /// the server left about it goes. It names the record and nothing else:
    /// the accounts are in `queue.db`.
    fn alert(&self, alerts: &dyn AlertSink, id: &str, reason: String) -> bool {
        {
            let mut alerted = self.alerted();
            if !alerted.contains(id) {
                if alerted.len() >= INBOUND_ALERTS_MAX {
                    drop(alerted);
                    clear_alert(alerts, id);
                    return false;
                }
                alerted.insert(id.to_owned());
            }
        }
        alerts.raise(Alert::IntentLeftOpen {
            kind: FanOut::KIND,
            id: id.to_owned(),
            reason,
        });
        true
    }

    fn alerted(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.alerted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tries(&self) -> MutexGuard<'_, Tries> {
        self.tries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the spam filter is told of a message received at `at_unix_ms` in
/// `session`, from what the peer said of it. A recorded message has no session
/// any more, and needs none: who sent it was found out before.
pub(crate) fn judged_envelope(
    envelope: Envelope,
    at_unix_ms: i64,
    session: Option<spam::Session>,
) -> spam::Envelope {
    let recipients = envelope.recipients.into_iter();
    spam::Envelope {
        client: envelope.client,
        sender: envelope.sender,
        smtputf8: envelope.smtputf8,
        recipients: recipients.map(|recipient| recipient.address).collect(),
        received_at_unix_ms: at_unix_ms,
        session,
    }
}

/// What the server layers found in the message of `record` before it was
/// accepted. None when it could not be kept, or this build cannot read it: the
/// message was accepted, so its copies are made all the same.
fn findings_of(record: InboundId, findings: &Findings) -> Option<ServerFindings> {
    match ServerFindings::from_bytes(&findings.0) {
        Ok(findings) => Some(findings),
        Err(error) => {
            tracing::warn!(%record, %error, "the findings of a message are lost");
            None
        }
    }
}

/// Has `hand` take `thing`, unless a copy that hangs has it.
async fn take(hand: &Hand, thing: Thing) -> Result<Hold, Cause> {
    hand.take(thing).await.ok_or(Cause::TooLong)
}

fn clear_alert(alerts: &dyn AlertSink, id: &str) {
    alerts.clear(&AlertKey::intent_open(FanOut::KIND, id));
}

/// The reason of the alert about a record that waits since `since_unix_ms`.
fn reason(since_unix_ms: i64, cause: Option<Cause>) -> String {
    let since = Utc(since_unix_ms);
    match cause {
        Some(loss) if loss.is_loss() => loss.to_string(),
        Some(cause) => format!("an account waits for its copy since {since}: {cause}"),
        None => format!("an account waits for its copy since {since}: not all were tried yet"),
    }
}

async fn complete(store: &Store, intent: &OpenFlow<FanOut>) -> Result<Turn, Failure> {
    let completed = store.complete_owned(intent).await;
    completed
        .map(|()| Turn::Done)
        .map_err(|error| Failure::of_queue(&error))
}

/// How many accounts of the closed record `id` got a copy, and how many did
/// not. `None` when it is not read, or was pruned already, for the server was
/// stopped before it completed the flow.
async fn outcomes_of(store: &Store, id: InboundId) -> Option<(usize, usize)> {
    let targets = record(store, id).await.ok()??.targets;
    let delivered = targets
        .iter()
        .filter(|target| target.outcome == Some(Outcome::Delivered))
        .count();
    Some((delivered, targets.len() - delivered))
}

#[cfg(test)]
#[path = "fan_out_tests.rs"]
mod tests;
