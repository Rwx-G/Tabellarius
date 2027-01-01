//! What is due among the messages that leave, who has it in hand, and what
//! each attempt gave.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_store::{Batch, Rounds, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{
    OUTBOUND_CLAIM_LOST_PAUSE, OUTBOUND_EXPIRED_PER_COMMIT, outbound_retry_pause,
};
use tokio::sync::Notify;

use crate::inbound::{QUEUE, QueueError, is_open, release};
use crate::message::{OutboundId, Recipient};
use crate::ops::{QueueFamily, QueueOp};
use crate::outbound_message::{
    AttemptResult, DamagedRow, OutboundEnvelope, Source, TlsRequirement, id_of, parameters_from_row,
};
use crate::outbound_ops::{ExpireOutbound, FinishAttempt, FinishedTry};
use crate::sql;

/// The recipients of one message in one domain: its position, and the domain
/// in the form the DNS has it.
type Share = (i64, String);

/// The shares nobody else may claim.
struct Holds {
    clock: Arc<dyn Clock>,
    shares: Mutex<Shares>,
}

#[derive(Default)]
struct Shares {
    held: BTreeMap<Share, Held>,
    /// When the holds of [`Held::Lost`] end by the monotonic clock, the first
    /// one before the others.
    ends: BTreeSet<(Duration, Share)>,
    /// Those a claim let go since the last look began: what that look reads
    /// may be older than the results of the claim.
    freed: BTreeSet<Share>,
}

#[derive(Clone, Copy)]
enum Held {
    /// By a claim.
    Claimed,
    /// By nobody, for a while: the claim ended without results.
    Lost,
}

impl Holds {
    fn shares(&self) -> MutexGuard<'_, Shares> {
        self.shares.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Begins a look at the rows, one at a time ([`Outbound::looking`]), before
    /// anything is read. It copies nothing: there may be a hold for every
    /// message that waits.
    fn begin_look(&self) {
        let now = self.clock.monotonic();
        let mut shares = self.shares();
        shares.freed.clear();
        while let Some((end, _)) = shares.ends.first()
            && *end <= now
            && let Some((_, share)) = shares.ends.pop_first()
        {
            shares.held.remove(&share);
        }
    }

    /// Whether the share a look came across is not to be claimed.
    fn is_held(&self, share: &Share) -> bool {
        let shares = self.shares();
        shares.held.contains_key(share) || shares.freed.contains(share)
    }

    /// Whether the results of a claim may be missing from what a look reads.
    fn is_claimed(&self, share: &Share) -> bool {
        let shares = self.shares();
        matches!(shares.held.get(share), Some(Held::Claimed)) || shares.freed.contains(share)
    }

    fn lose(&self, share: Share) {
        let end = self.clock.monotonic() + OUTBOUND_CLAIM_LOST_PAUSE;
        let mut shares = self.shares();
        shares.ends.insert((end, share.clone()));
        shares.held.insert(share, Held::Lost);
    }

    fn free(&self, share: Share) {
        let mut shares = self.shares();
        shares.held.remove(&share);
        shares.freed.insert(share);
    }

    /// How long until the first hold without a claim ends, in no domain of
    /// `skip`.
    fn first_end(&self, skip: &BTreeSet<String>) -> Option<Duration> {
        let shares = self.shares();
        let mut ends = shares.ends.iter();
        let (end, _) = ends.find(|(_, (_, domain))| !skip.contains(domain))?;
        Some(end.saturating_sub(self.clock.monotonic()))
    }
}

/// The hold of a claim, which ends with it.
struct Hold {
    holds: Arc<Holds>,
    share: Share,
    /// The recipients whose result is not committed.
    left: Mutex<BTreeSet<DeliveryId>>,
}

impl Hold {
    fn take(holds: &Arc<Holds>, share: Share, left: Mutex<BTreeSet<DeliveryId>>) -> Self {
        holds.shares().held.insert(share.clone(), Held::Claimed);
        Self {
            holds: Arc::clone(holds),
            share,
            left,
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let share = std::mem::take(&mut self.share);
        let left = self.left.get_mut().unwrap_or_else(PoisonError::into_inner);
        if left.is_empty() {
            self.holds.free(share);
        } else {
            self.holds.lose(share);
        }
    }
}

/// The recipients of one message in one domain that are due, for one attempt.
/// Until it is dropped nobody else gets them. Those that have no result by then
/// are due again after [`OUTBOUND_CLAIM_LOST_PAUSE`], or at once after
/// [`Claim::release`], and no try is counted.
pub struct Claim {
    /// The message.
    pub message: OutboundId,
    /// Who had it sent.
    pub source: Source,
    /// The sender of its envelope; `None` for the null reverse path.
    pub sender: Option<String>,
    /// The id the server gave it when it came.
    pub received_id: String,
    /// The size of its body, in bytes.
    pub size: u64,
    /// Whether it may leave without TLS.
    pub tls: TlsRequirement,
    /// When it was submitted, UTC Unix milliseconds.
    pub submitted_at_unix_ms: i64,
    /// When what still waits is given up, UTC Unix milliseconds.
    pub expires_at_unix_ms: i64,
    /// The rest of its envelope.
    pub envelope: OutboundEnvelope,
    /// The domain of the recipients.
    pub domain: DomainName,
    /// The recipients, at least one.
    pub recipients: Vec<ClaimedRecipient>,
    hold: Hold,
}

/// A recipient of a [`Claim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedRecipient {
    /// Its Delivery record.
    pub delivery: DeliveryId,
    /// The recipient, as the submitter gave it.
    pub recipient: Recipient,
    /// Which try this is, from 1.
    pub number: u32,
}

impl Claim {
    /// Gives the claim back before anything was sent: those without a result
    /// are due again at once, as when the server of the domain takes no other
    /// connection now. Whoever gives it back has its domain in the `skip` of
    /// [`Outbound::claim`] until a connection there ends, or gets it again.
    pub fn release(mut self) {
        let left = self.hold.left.get_mut();
        left.unwrap_or_else(PoisonError::into_inner).clear();
    }
}

/// Shows no address.
impl std::fmt::Debug for Claim {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Claim")
            .field("message", &self.message)
            .field("recipients", &self.recipients)
            .finish_non_exhaustive()
    }
}

/// How many external recipients wait.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitingRecipients {
    /// All of them.
    pub waiting: u64,
    /// Those that are due, claimed ones included.
    pub due: u64,
}

/// The messages that leave, for whoever delivers them: one for the server,
/// since it knows who has what in hand. A restart forgets that, and all that
/// is due can be claimed again.
pub struct Outbound {
    holds: Arc<Holds>,
    /// Held while the rows are read, and until what was found is held or
    /// ended: none is both claimed and expired.
    looking: tokio::sync::Mutex<()>,
    queued: Notify,
}

impl Outbound {
    /// Nothing is claimed yet.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let shares = Mutex::default();
        Self {
            holds: Arc::new(Holds { clock, shares }),
            looking: tokio::sync::Mutex::default(),
            queued: Notify::new(),
        }
    }

    /// Says that a message was queued.
    pub fn queued(&self) {
        self.queued.notify_one();
    }

    /// Waits until a message is queued, or returns at once when one was since
    /// the last time. For one worker.
    pub async fn wait_queued(&self) {
        self.queued.notified().await;
    }

    /// Claims the recipients of one message in one domain that are due at
    /// `now_unix_ms`, those that wait the longest first, in no domain of
    /// `skip`: those that take no other connection now. `None` when there is
    /// nothing to do.
    ///
    /// One whose next attempt is further away than any pause was dated by a
    /// clock that was wrong, and is due. One that expired is not claimed, but
    /// for its first attempt while it expired by the clock alone, and not by
    /// [`Store::prune_time_unix_ms`] too: no clock that is wrong ends it untried.
    ///
    /// It looks at each domain once, so one with much due mail hides no other.
    /// A message that cannot be read is left for later, with a line in the
    /// log, and hides none either.
    pub async fn claim(
        &self,
        store: &Store,
        now_unix_ms: i64,
        skip: &BTreeSet<DomainName>,
    ) -> Result<Option<Claim>, QueueError> {
        let _looking = self.looking.lock().await;
        let look = self.look(store, now_unix_ms, skip)?;
        loop {
            self.holds.begin_look();
            let Some(found) = next_share(store, look.clone()).await? else {
                return Ok(None);
            };
            let share = found.share.clone();
            match found.into_claim(&self.holds) {
                Ok(claim) => return Ok(Some(claim)),
                Err(error) => {
                    let position = share.0;
                    tracing::error!(position, %error, "an outbound message cannot be read");
                    self.holds.lose(share);
                }
            }
        }
    }

    /// Commits what the attempt of `claim` gave by `at_unix_ms` for some of its
    /// recipients or for all, in one commit. The others stay claimed. One that
    /// is deferred is due again after its pause
    /// ([`outbound_retry_pause`](tabellarius_types::limits::outbound_retry_pause)),
    /// at its expiry at the latest. One that is deferred past it ends as
    /// expired, unless only a clock that jumped says so, by
    /// [`Store::prune_time_unix_ms`]: it is left to [`Outbound::expire`]. The
    /// others end. The last one to end closes the message, whose body goes
    /// unless local recipients wait for their copy.
    ///
    /// Returns whether those that are deferred ended as expired.
    ///
    /// After an error the same results may be given again: those that were
    /// committed change nothing.
    pub async fn finish(
        &self,
        store: &Store,
        claim: &Claim,
        at_unix_ms: i64,
        results: Vec<(DeliveryId, AttemptResult)>,
    ) -> Result<bool, QueueError> {
        let message = claim.message;
        let aged_to_unix_ms = at_unix_ms.min(store.prune_time_unix_ms()?);
        let mut ended = BTreeSet::new();
        let of_claim = results.into_iter().map(|(delivery, result)| {
            let mut recipients = claim.recipients.iter();
            let recipient = recipients.find(|recipient| recipient.delivery == delivery)?;
            ended.insert(delivery).then(|| FinishedTry {
                delivery,
                number: recipient.number,
                result: result.cut(),
                next_attempt_at_unix_ms: None,
            })
        });
        let results: Option<Vec<_>> = of_claim.collect();
        let results = results.ok_or(QueueError::OtherResults { message })?;
        let mut batch = batch(at_unix_ms);
        batch.push::<QueueFamily>(QueueOp::FinishAttempt(FinishAttempt {
            message,
            at_unix_ms,
            aged_to_unix_ms,
            results,
        }));
        store.submit(QUEUE, batch).await?;
        let left = claim.hold.left.lock();
        left.unwrap_or_else(PoisonError::into_inner)
            .retain(|delivery| !ended.contains(delivery));
        release_if_closed(store, message).await;
        Ok(claim.expires_at_unix_ms <= aged_to_unix_ms)
    }

    /// Ends the recipients whose message expired by `now_unix_ms`, in commits
    /// of [`OUTBOUND_EXPIRED_PER_COMMIT`], logs each, and returns how many. One that is
    /// claimed is left to the results of its attempt. The time to give is
    /// [`Store::prune_time_unix_ms`].
    pub async fn expire(&self, store: &Store, now_unix_ms: i64) -> Result<u64, QueueError> {
        let mut ended = 0;
        let mut rounds = Rounds::default();
        loop {
            let _looking = self.looking.lock().await;
            self.holds.begin_look();
            let holds = Arc::clone(&self.holds);
            let found: Vec<(i64, String)> = store
                .read(QUEUE, move |connection| {
                    let mut statement = connection.prepare(sql::EXPIRED)?;
                    let mut rows = statement.query([now_unix_ms])?;
                    let mut found = Vec::new();
                    while let Some(row) = rows.next()? {
                        let share = (row.get(1)?, row.get(2)?);
                        if !holds.is_claimed(&share) {
                            found.push((row.get(0)?, row.get(3)?));
                        }
                        if found.len() == OUTBOUND_EXPIRED_PER_COMMIT {
                            break;
                        }
                    }
                    Ok(found)
                })
                .await?;
            if found.is_empty() {
                return Ok(ended);
            }
            rounds.begin(found.clone())?;
            let found = found.into_iter().map(|(delivery, message)| {
                let message: OutboundId = message.parse().map_err(|_| DamagedRow::Id)?;
                Ok((id_of(delivery)?, message))
            });
            let found: Vec<(DeliveryId, OutboundId)> = found.collect::<Result<_, DamagedRow>>()?;
            let deliveries = found.iter().map(|(delivery, _)| *delivery).collect();
            let mut batch = batch(now_unix_ms);
            batch.push::<QueueFamily>(QueueOp::ExpireOutbound(ExpireOutbound {
                at_unix_ms: now_unix_ms,
                deliveries,
            }));
            store.submit(QUEUE, batch).await?;
            ended += found.len() as u64;
            for (delivery, message) in &found {
                tracing::info!(%message, %delivery, outcome = "expired", "delivery over");
            }
            let messages: BTreeSet<_> = found.into_iter().map(|(_, message)| message).collect();
            for message in messages {
                release_if_closed(store, message).await;
            }
        }
    }

    /// When [`Outbound::claim`], which has just found nothing for the same
    /// `now_unix_ms` and `skip`, may find something next: later than
    /// `now_unix_ms`, in UTC Unix milliseconds. `None` while it finds nothing
    /// until a message is queued, a claim ends, a domain leaves `skip` or the
    /// clock is set.
    pub async fn next_due(
        &self,
        store: &Store,
        now_unix_ms: i64,
        skip: &BTreeSet<DomainName>,
    ) -> Result<Option<i64>, QueueError> {
        let _looking = self.looking.lock().await;
        let look = self.look(store, now_unix_ms, skip)?;
        self.holds.begin_look();
        // What is left of a millisecond is a whole one: it is not over yet.
        let lost = self.holds.first_end(&look.skip);
        let lost =
            lost.map(|left| now_unix_ms.saturating_add(milliseconds(left).saturating_add(1)));
        let first = store
            .read(QUEUE, move |connection| {
                let mut in_domain = connection.prepare(sql::IN_DOMAIN)?;
                let mut first: Option<i64> = None;
                let mut next_domain = connection.prepare(sql::NEXT_DOMAIN)?;
                let mut domain = String::new();
                loop {
                    let mut rows = next_domain.query([&domain])?;
                    let Some(row) = rows.next()? else {
                        return Ok(first);
                    };
                    domain = row.get(0)?;
                    if look.skip.contains(&domain) {
                        continue;
                    }
                    for (from, to) in [(i64::MIN, look.last_pause()), look.misdated()] {
                        let mut rows = in_domain.query((&domain, from, to))?;
                        while let Some(row) = rows.next()? {
                            let share = (row.get(0)?, domain.clone());
                            if look.may_claim(row.get(1)?, row.get(2)?)
                                && !look.holds.is_held(&share)
                            {
                                let due: i64 = row.get(3)?;
                                let due = if look.is_due(due) { look.now } else { due };
                                first = Some(first.map_or(due, |first| first.min(due)));
                                break;
                            }
                        }
                    }
                }
            })
            .await?;
        Ok(first.into_iter().chain(lost).min())
    }

    fn look(
        &self,
        store: &Store,
        now: i64,
        skip: &BTreeSet<DomainName>,
    ) -> Result<Look, StoreError> {
        Ok(Look {
            now,
            aged_to: now.min(store.prune_time_unix_ms()?),
            skip: Arc::new(skip.iter().map(ToString::to_string).collect()),
            holds: Arc::clone(&self.holds),
        })
    }

    /// Counts the external recipients that wait. It reads an index that has
    /// them alone.
    pub async fn count(
        &self,
        store: &Store,
        now_unix_ms: i64,
    ) -> Result<WaitingRecipients, StoreError> {
        let (waiting, due): (i64, i64) = store
            .read(QUEUE, move |connection| {
                connection
                    .prepare(sql::COUNT_WAITING)?
                    .query_row([now_unix_ms, last_pause(now_unix_ms)], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
            })
            .await?;
        Ok(WaitingRecipients {
            waiting: waiting.cast_unsigned(),
            due: due.cast_unsigned(),
        })
    }
}

fn batch(at_unix_ms: i64) -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::System, at_unix_ms)
}

/// Deletes the body of `message` if it is closed. The commit that may have
/// closed it stands, so a failure is for the log.
async fn release_if_closed(store: &Store, message: OutboundId) {
    match is_open(store, sql::MESSAGE_IS_OPEN, message.body()).await {
        Ok(Some(true)) => {}
        Ok(Some(false) | None) | Err(_) => release(store, message.body()).await,
    }
}

/// The latest time the next attempt of a recipient has if the clock was right:
/// one pause from now.
fn last_pause(now: i64) -> i64 {
    now.saturating_add(milliseconds(outbound_retry_pause(u32::MAX)))
}

/// What may be claimed at one moment.
#[derive(Clone)]
struct Look {
    now: i64,
    /// The time by which what is over has ended, never later than `now`.
    aged_to: i64,
    skip: Arc<BTreeSet<String>>,
    holds: Arc<Holds>,
}

impl Look {
    fn last_pause(&self) -> i64 {
        last_pause(self.now)
    }

    /// From when to when a next attempt was dated by a clock that was wrong.
    fn misdated(&self) -> (i64, i64) {
        (self.last_pause().saturating_add(1), i64::MAX)
    }

    fn is_due(&self, next_attempt_at: i64) -> bool {
        next_attempt_at <= self.now || self.last_pause() < next_attempt_at
    }

    /// Whether a recipient that had `tries`, of a message that expires then, is
    /// still tried.
    fn may_claim(&self, tries: u32, expires_at: i64) -> bool {
        self.now < expires_at || (tries == 0 && self.aged_to < expires_at)
    }
}

/// The rows of a claim, of one moment.
struct ShareRows {
    share: Share,
    message: MessageRow,
    /// The delivery, the tries, the address and the parameters of each
    /// recipient.
    recipients: Vec<(i64, u32, String, Vec<u8>)>,
}

struct MessageRow {
    id: String,
    origin: u8,
    submitter: i64,
    sender: Option<String>,
    received_id: String,
    size: i64,
    tls: u8,
    submitted_at: i64,
    expires_at: i64,
    envelope: Vec<u8>,
}

/// The share that waits the longest of those that `look` may claim.
async fn next_share(store: &Store, look: Look) -> Result<Option<ShareRows>, StoreError> {
    let read = store.read(QUEUE, move |connection| {
        let mut next_domain = connection.prepare(sql::NEXT_DOMAIN)?;
        let mut domains: Vec<(i64, String)> = Vec::new();
        let mut last = String::new();
        loop {
            let mut rows = next_domain.query([&last])?;
            let Some(row) = rows.next()? else {
                break;
            };
            last = row.get(0)?;
            let (first, latest): (i64, i64) = (row.get(1)?, row.get(2)?);
            let is_due = look.is_due(first) || look.is_due(latest);
            if is_due && !look.skip.contains(&last) {
                domains.push((first.min(look.now), last.clone()));
            }
        }
        domains.sort_unstable();
        let mut in_domain = connection.prepare(sql::IN_DOMAIN)?;
        let mut found = None;
        'domains: for (_, domain) in domains {
            for (from, to) in [(i64::MIN, look.now), look.misdated()] {
                let mut rows = in_domain.query((&domain, from, to))?;
                while let Some(row) = rows.next()? {
                    let share = (row.get(0)?, domain.clone());
                    let expires_at: i64 = row.get(2)?;
                    if look.may_claim(row.get(1)?, expires_at) && !look.holds.is_held(&share) {
                        found = Some((share, expires_at));
                        break 'domains;
                    }
                }
            }
        }
        let Some((share, expires_at)) = found else {
            return Ok(None);
        };
        let mut recipients = connection
            .prepare(sql::DUE_RECIPIENTS)?
            .query_map((share.0, &share.1, look.now, look.last_pause()), |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        recipients.retain(|(_, tries, ..)| look.may_claim(*tries, expires_at));
        let mut statement = connection.prepare(sql::MESSAGE_TO_SEND)?;
        let message = statement.query_row([share.0], |row| {
            Ok(MessageRow {
                id: row.get(0)?,
                origin: row.get(1)?,
                submitter: row.get(2)?,
                sender: row.get(3)?,
                received_id: row.get(4)?,
                size: row.get(5)?,
                tls: row.get(6)?,
                submitted_at: row.get(7)?,
                expires_at: row.get(8)?,
                envelope: row.get(9)?,
            })
        })?;
        Ok(Some(ShareRows {
            share,
            message,
            recipients,
        }))
    });
    read.await
}

impl ShareRows {
    fn into_claim(self, holds: &Arc<Holds>) -> Result<Claim, DamagedRow> {
        let message = self.message;
        let recipients = self.recipients.into_iter();
        let recipients = recipients.map(|(delivery, tries, address, parameters)| {
            let (notify, original) = parameters_from_row(&parameters)?;
            Ok::<_, DamagedRow>(ClaimedRecipient {
                delivery: id_of(delivery)?,
                recipient: Recipient {
                    address,
                    notify,
                    original,
                },
                number: tries.saturating_add(1),
            })
        });
        let recipients: Vec<_> = recipients.collect::<Result<_, _>>()?;
        let left = recipients.iter().map(|recipient| recipient.delivery);
        let left = Mutex::new(left.collect());
        let domain = DomainName::parse(&self.share.1).map_err(|_| DamagedRow::Domain)?;
        Ok(Claim {
            message: message.id.parse().map_err(|_| DamagedRow::Id)?,
            source: Source::from_columns(message.origin, message.submitter)?,
            sender: message.sender,
            received_id: message.received_id,
            size: message.size.cast_unsigned(),
            tls: TlsRequirement::try_from(message.tls)?,
            submitted_at_unix_ms: message.submitted_at,
            expires_at_unix_ms: message.expires_at,
            envelope: OutboundEnvelope::from_row(&message.envelope)?,
            domain,
            recipients,
            hold: Hold::take(holds, self.share, left),
        })
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::{ManualClock, SystemClock};

    use super::*;

    fn holds() -> Holds {
        Holds {
            clock: Arc::new(ManualClock::new(0)),
            shares: Mutex::default(),
        }
    }

    fn share(message: i64) -> Share {
        (message, "example.net".to_owned())
    }

    fn time_of<T>(work: impl FnOnce() -> T) -> Duration {
        let begun = SystemClock.monotonic();
        std::hint::black_box(work());
        SystemClock.monotonic() - begun
    }

    #[test]
    fn a_look_does_not_copy_the_holds() {
        const LOOKS: usize = 50;
        let holds = holds();
        (0..100_000).for_each(|message| holds.lose(share(message)));
        let one_copy = time_of(|| holds.shares().held.clone());
        let looks = time_of(|| {
            for _ in 0..LOOKS {
                holds.begin_look();
                assert!(holds.is_held(&share(1)) && !holds.is_held(&share(-1)));
                assert!(holds.first_end(&BTreeSet::new()).is_some());
            }
        });
        assert!(
            looks < one_copy,
            "{looks:?} for {LOOKS}, {one_copy:?} a copy"
        );
    }

    /// Its results may be committed after the look read the rows.
    #[test]
    fn a_share_let_go_during_a_look_is_held_until_the_next_one() {
        let holds = Arc::new(holds());
        let hold = Hold::take(&holds, share(1), Mutex::default());
        holds.begin_look();
        drop(hold);
        assert!(holds.is_held(&share(1)) && holds.is_claimed(&share(1)));
        holds.begin_look();
        assert!(!holds.is_held(&share(1)) && !holds.is_claimed(&share(1)));
    }
}
