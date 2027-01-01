//! The Suppression list of each identity (FR-50): who it writes to no more,
//! because a receiver said for good that there is no such address, or because
//! they asked for it.

use std::fmt;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_audit::{Action, NotRecorded};
use tabellarius_store::{
    Batch, Committed, DatabaseName, IntentId, OpenFlow, Rounds, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{
    DELIVERY_REPORT_ANSWER_MAX_BYTES, SENDING_RECIPIENTS_PER_PRUNE, SUPPRESSIONS_PER_PAGE,
    SUPPRESSIONS_PER_PRUNE, SUPPRESSIONS_READ_PER_PAGE,
};
use tabellarius_types::sending::SendingIdentityName;
use tabellarius_types::text::on_one_line;

use crate::ops::number;
use crate::recipient_ops::FIRST_LEFT as FIRST_KNOWN;
use crate::service::{By, State, target};
use crate::suppression_ops::{AFTER, FIRST_DUE, FIRST_LEFT, ONE};
use crate::{
    ChangeError, DeleteKnownRecipients, DeleteSuppressionList, Identities, IdentityFamily,
    IdentityOp, PruneSuppressions, RemoveSuppression, RemoveSuppressionList, SuppressRecipient,
    SuppressionCause,
};

const QUEUE: DatabaseName = DatabaseName::Queue;

/// A moment, and how long an entry made by a bounce counts there: the setting
/// in force, which so moves every expiry when it changes.
///
/// The moment is the time by which the store deletes what is old
/// ([`SuppressionPeriod::now`]), so a clock that runs ahead ends no entry. One
/// that ran ahead for long and was set right leaves entries of the future. Such
/// an entry counts as made now. The next prune dates it so, and from then on it
/// lasts no longer than one made at that moment. While the store holds a later
/// time for true than the clock has ([`Store::wall_time_unix_ms`]), the clock
/// may be the one that is wrong, as at the start of a host without a battery:
/// the entries up to that time keep theirs.
///
/// ```
/// use std::time::Duration;
///
/// use tabellarius_identity::SuppressionPeriod;
///
/// let period = SuppressionPeriod {
///     now_unix_ms: 5_000,
///     lasts: Duration::from_secs(2),
/// };
/// assert_eq!(period.expiry_unix_ms(4_000), 6_000);
/// assert!(period.has_expired(3_000) && !period.has_expired(3_001));
/// // One of the future.
/// assert_eq!(period.expiry_unix_ms(9_000), 7_000);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuppressionPeriod {
    /// The moment, UTC Unix milliseconds.
    pub now_unix_ms: i64,
    /// How long an entry counts.
    pub lasts: Duration,
}

impl SuppressionPeriod {
    /// The moment it is for `store`, where an entry counts for `lasts`:
    /// [`Store::prune_time_unix_ms`], or `clock_unix_ms` in a new store, which
    /// wrote down no time yet.
    pub fn now(store: &Store, clock_unix_ms: i64, lasts: Duration) -> Result<Self, StoreError> {
        let now_unix_ms = settled_time(store, clock_unix_ms)?;
        Ok(Self { now_unix_ms, lasts })
    }

    /// When an entry made at `at_unix_ms` expires, UTC Unix milliseconds.
    pub fn expiry_unix_ms(self, at_unix_ms: i64) -> i64 {
        let made_at = at_unix_ms.min(self.now_unix_ms);
        made_at.saturating_add(milliseconds(self.lasts))
    }

    /// Whether an entry made at `at_unix_ms` counts no more.
    pub fn has_expired(self, at_unix_ms: i64) -> bool {
        at_unix_ms <= self.expired_to_unix_ms()
    }

    /// The last time of which an entry expired.
    fn expired_to_unix_ms(self) -> i64 {
        self.now_unix_ms.saturating_sub(milliseconds(self.lasts))
    }
}

/// The moment it is for `store`: [`Store::prune_time_unix_ms`], or
/// `clock_unix_ms` in a new store, which wrote down no time yet.
pub(crate) fn settled_time(store: &Store, clock_unix_ms: i64) -> Result<i64, StoreError> {
    match store.recorded_time_unix_ms()? {
        i64::MIN => Ok(clock_unix_ms),
        _ => store.prune_time_unix_ms(),
    }
}

/// An entry of a Suppression list. `Debug` shows neither the address nor the
/// answer.
#[derive(Clone, PartialEq, Eq)]
pub struct Suppression {
    /// The recipient, as the submitter gave it.
    pub recipient: String,
    /// Why it is there.
    pub cause: SuppressionCause,
    /// The Delivery record of the failure, or of the message whose link it was.
    pub delivery: DeliveryId,
    /// The code of the answer; none for what this server found by itself, or an
    /// unsubscribe.
    pub code: Option<u16>,
    /// The enhanced code.
    pub enhanced: Option<String>,
    /// The text of the answer, on one line.
    pub answer: Option<String>,
    /// Since when it is there, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// When it counts no more, UTC Unix milliseconds; none for one that has no
    /// end ([`SuppressionCause::expires`]).
    pub expires_at_unix_ms: Option<i64>,
}

impl fmt::Debug for Suppression {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Suppression")
            .field("cause", &self.cause)
            .field("delivery", &self.delivery)
            .field("code", &self.code)
            .field("enhanced", &self.enhanced)
            .field("at_unix_ms", &self.at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

/// A failure that puts its recipient on the Suppression list of an identity.
#[derive(Clone)]
pub struct Failure<'a> {
    /// The identity that wrote to it.
    pub identity: SendingIdentityId,
    /// The recipient, as the submitter gave it.
    pub recipient: &'a str,
    /// Why it goes there.
    pub cause: SuppressionCause,
    /// The Delivery record of the failure.
    pub delivery: DeliveryId,
    /// The code of the answer.
    pub code: Option<u16>,
    /// The enhanced code that counted.
    pub enhanced: Option<String>,
    /// The text of the answer, of which
    /// [`DELIVERY_REPORT_ANSWER_MAX_BYTES`] are kept, on one line.
    pub answer: Option<&'a str>,
}

impl Failure<'_> {
    /// The op that puts the recipient on the list at this moment of `period`.
    pub(crate) fn op(&self, period: SuppressionPeriod) -> Option<IdentityOp> {
        Some(IdentityOp::Suppress(Box::new(SuppressRecipient {
            identity: self.identity,
            address: AddressKey::of(self.recipient)?,
            recipient: self.recipient.to_owned(),
            cause: self.cause,
            delivery: self.delivery,
            code: self.code,
            enhanced: self.enhanced.clone(),
            answer: self.answer.map(kept),
            at_unix_ms: period.now_unix_ms,
            expired_to_unix_ms: period.expired_to_unix_ms(),
        })))
    }
}

/// Why a Suppression list cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum SuppressionError {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// It holds an entry this build does not know.
    #[error("an entry of a Suppression list cannot be read: its {what} is {number}")]
    Row {
        /// What of it.
        what: &'static str,
        /// What it holds.
        number: i64,
    },
}

/// Which entries of a Suppression list are read.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SuppressionQuery {
    /// Those with this in their address, whatever its case; all without.
    pub part: Option<String>,
    /// Those after this [`SuppressionPage::next`].
    pub after: Option<String>,
}

/// Some entries of a Suppression list.
#[derive(Clone, PartialEq, Eq)]
pub struct SuppressionPage {
    /// The entries, in the order of their addresses:
    /// [`SUPPRESSIONS_PER_PAGE`] at most, and perhaps none though others
    /// follow.
    pub entries: Vec<Suppression>,
    /// The address the next page goes on after; none at the end.
    pub next: Option<String>,
}

/// An entry as its row has it.
struct Row {
    address: String,
    recipient: String,
    cause: u8,
    delivery: i64,
    code: Option<u16>,
    enhanced: Option<String>,
    answer: Option<String>,
    at_unix_ms: i64,
}

/// Reads a [`Row`] from a row of [`ONE`] or [`AFTER`].
macro_rules! row {
    ($row:expr) => {
        Row {
            address: $row.get(0)?,
            recipient: $row.get(1)?,
            cause: $row.get(2)?,
            delivery: $row.get(3)?,
            code: $row.get(4)?,
            enhanced: $row.get(5)?,
            answer: $row.get(6)?,
            at_unix_ms: $row.get(7)?,
        }
    };
}

impl Row {
    /// Whether it counts no more at this moment of `period`. One of a cause this
    /// build does not know counts.
    fn has_expired(&self, period: SuppressionPeriod) -> bool {
        SuppressionCause::of_code(self.cause).is_some_and(SuppressionCause::expires)
            && period.has_expired(self.at_unix_ms)
    }

    fn read(self, period: SuppressionPeriod) -> Result<Suppression, SuppressionError> {
        let refused = |what, number| SuppressionError::Row { what, number };
        let delivery = u64::try_from(self.delivery).ok().and_then(NonZeroU64::new);
        let cause = SuppressionCause::of_code(self.cause)
            .ok_or_else(|| refused("cause", self.cause.into()))?;
        Ok(Suppression {
            recipient: self.recipient,
            cause,
            delivery: delivery
                .map(DeliveryId::from_allocated)
                .ok_or_else(|| refused("Delivery record", self.delivery))?,
            code: self.code,
            enhanced: self.enhanced,
            answer: self.answer,
            at_unix_ms: self.at_unix_ms,
            expires_at_unix_ms: cause
                .expires()
                .then(|| period.expiry_unix_ms(self.at_unix_ms)),
        })
    }
}

async fn find(
    store: &Store,
    identity: SendingIdentityId,
    address: &AddressKey,
    period: SuppressionPeriod,
) -> Result<Option<Suppression>, SuppressionError> {
    let address = address.as_str().to_owned();
    let found = store.read(QUEUE, move |connection| {
        let mut select = connection.prepare(ONE)?;
        let mut rows = select.query((number(identity), address))?;
        Ok(match rows.next()? {
            Some(row) => Some(row!(row)),
            None => None,
        })
    });
    let found = found.await?.filter(|row| !row.has_expired(period));
    found.map(|row| row.read(period)).transpose()
}

async fn page(
    store: &Store,
    identity: SendingIdentityId,
    query: SuppressionQuery,
    period: SuppressionPeriod,
) -> Result<SuppressionPage, SuppressionError> {
    let part = query.part.map(|part| part.to_lowercase());
    let after = query.after.unwrap_or_default();
    let read = store.read(QUEUE, move |connection| {
        let mut select = connection.prepare(AFTER)?;
        let mut rows = select.query((number(identity), after))?;
        let (mut found, mut last, mut looked_at) = (Vec::new(), None, 0);
        while let Some(row) = rows.next()? {
            if found.len() == SUPPRESSIONS_PER_PAGE || looked_at == SUPPRESSIONS_READ_PER_PAGE {
                return Ok((found, last));
            }
            looked_at += 1;
            let row = row!(row);
            last = Some(row.address.clone());
            let has = |part: &String| {
                row.address.contains(part) || row.recipient.to_lowercase().contains(part)
            };
            if !row.has_expired(period) && part.as_ref().is_none_or(has) {
                found.push(row);
            }
        }
        Ok((found, None))
    });
    let (found, next) = read.await?;
    let entries = found.into_iter().map(|row| row.read(period));
    Ok(SuppressionPage {
        entries: entries.collect::<Result<_, _>>()?,
        next,
    })
}

/// Deletes the entries that expired at this moment of `period`, and dates those
/// past the wall time of the store at that time, in commits of
/// [`SUPPRESSIONS_PER_PRUNE`] at most of each. Nothing is written when there is
/// none.
pub async fn prune_suppressions(
    store: &Store,
    period: SuppressionPeriod,
) -> Result<(), StoreError> {
    let prune = PruneSuppressions {
        expired_to_unix_ms: period.expired_to_unix_ms(),
        wall_time_unix_ms: store.wall_time_unix_ms()?,
        most: SUPPRESSIONS_PER_PRUNE,
    };
    let first_due = || {
        store.read(QUEUE, move |connection| {
            let mut select = connection.prepare(FIRST_DUE)?;
            let due = (prune.expired_to_unix_ms, prune.wall_time_unix_ms);
            let rows = select.query_map(due, |row| {
                let key: (i64, String) = (row.get(0)?, row.get(1)?);
                Ok(key)
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        })
    };
    let mut rounds = Rounds::default();
    loop {
        let due = first_due().await?;
        if due.is_empty() {
            return Ok(());
        }
        rounds.begin(due)?;
        let system = Actor::new(Principal::System);
        let mut batch = Batch::new(system, Origin::System, period.now_unix_ms);
        batch.push::<IdentityFamily>(IdentityOp::PruneSuppressions(prune));
        store.submit(QUEUE, batch).await?;
    }
}

/// Removes the lists of the identities that are gone, where a deletion stopped
/// before its end. Nothing is written when there is none.
///
/// It takes some time for long lists, so it is for the background: what is left
/// of them counts for nothing meanwhile
/// ([`Identities::suppression`]).
pub async fn remove_deleted_lists(store: &Store) -> Result<(), StoreError> {
    let mut first_failure = Ok(());
    let mut page = store.owned_flows::<RemoveSuppressionList>(None).await?;
    while !page.is_empty() {
        for id in &page.unreadable {
            tracing::error!("the flow {id} that removes a Suppression list cannot be read");
        }
        for flow in &page.flows {
            // One that fails hides no other.
            first_failure = first_failure.and(remove_list(store, flow).await);
        }
        page = store.owned_flows(Some(&page)).await?;
    }
    first_failure
}

/// Removes the list that the flow `id` is about.
pub(crate) async fn remove_deleted_list(store: &Store, id: &IntentId) -> Result<(), StoreError> {
    match store.owned_flow(id).await? {
        Some(flow) => remove_list(store, &flow).await,
        // Another run ended it.
        None => Ok(()),
    }
}

/// Removes what is left of a list, and of the recipients known for its identity,
/// in commits of [`SUPPRESSIONS_PER_PRUNE`] entries and
/// [`SENDING_RECIPIENTS_PER_PRUNE`] recipients at most, between which others
/// write to `queue.db`. Two runs at once do no harm: the identity has no new entry,
/// and its id is never given again.
async fn remove_list(
    store: &Store,
    flow: &OpenFlow<RemoveSuppressionList>,
) -> Result<(), StoreError> {
    let identity = flow.payload.id;
    let first_left = || {
        store.read(QUEUE, move |connection| {
            let mut left = [None, None];
            for (left, sql) in left.iter_mut().zip([FIRST_LEFT, FIRST_KNOWN]) {
                let mut select = connection.prepare(sql)?;
                let mut rows = select.query([number(identity)])?;
                *left = rows
                    .next()?
                    .map(|row| row.get::<_, String>(0))
                    .transpose()?;
            }
            Ok((left != [None, None]).then_some(left))
        })
    };
    // First without a look: a failure whose caller went away may still wait to
    // be written, and no read sees it. What is asked for now is written after.
    let mut rounds = Rounds::default();
    loop {
        let system = Actor::new(Principal::System);
        let mut batch = Batch::new(system, Origin::System, flow.created_at_unix_ms);
        batch.push::<IdentityFamily>(IdentityOp::DeleteSuppressionList(DeleteSuppressionList {
            identity,
            most: SUPPRESSIONS_PER_PRUNE,
        }));
        batch.push::<IdentityFamily>(IdentityOp::DeleteKnownRecipients(DeleteKnownRecipients {
            identity,
            most: SENDING_RECIPIENTS_PER_PRUNE,
        }));
        store.submit(QUEUE, batch).await?;
        let Some(left) = first_left().await? else {
            return store.complete_owned(flow).await;
        };
        rounds.begin(left)?;
    }
}

/// What is kept of an answer.
fn kept(answer: &str) -> String {
    let mut text = String::new();
    for character in answer.chars().filter_map(on_one_line) {
        if text.len() + character.len_utf8() > DELIVERY_REPORT_ANSWER_MAX_BYTES {
            break;
        }
        text.push(character);
    }
    text
}

impl Identities {
    /// The entry of `address` on the Suppression list of `identity` that counts
    /// at this moment of `period`; none for an identity that is gone, whatever
    /// is left of its list. An index finds it, however long the list is.
    pub async fn suppression(
        &self,
        store: &Store,
        identity: SendingIdentityId,
        address: &AddressKey,
        period: SuppressionPeriod,
    ) -> Result<Option<Suppression>, SuppressionError> {
        if self.snapshot().get(identity).is_none() {
            return Ok(None);
        }
        find(store, identity, address, period).await
    }

    /// What `query` finds on the Suppression list of `identity` that counts at
    /// this moment of `period`; nothing for an identity that is gone. One page
    /// looks at [`SUPPRESSIONS_READ_PER_PAGE`] entries at most.
    pub async fn suppressions(
        &self,
        store: &Store,
        identity: SendingIdentityId,
        query: SuppressionQuery,
        period: SuppressionPeriod,
    ) -> Result<SuppressionPage, SuppressionError> {
        if self.snapshot().get(identity).is_none() {
            return Ok(SuppressionPage {
                entries: Vec::new(),
                next: None,
            });
        }
        page(store, identity, query, period).await
    }

    /// Commits `batch` in `queue.db`, which records `failures`, with the entry
    /// of each at this moment of `period`: a failure and its entry are stored
    /// together or not at all.
    ///
    /// No identity is deleted from the look at the identities to the end of the
    /// commit, so no entry comes after the removal of its list. Others commit
    /// their failures meanwhile. A caller that goes away leaves a commit that
    /// was asked for, which comes before that removal all the same.
    ///
    /// There is no entry for an identity that is gone, nor for a recipient
    /// without an [`AddressKey`], such as one at an address literal, which no
    /// lookup would find.
    pub async fn submit_failures(
        &self,
        store: &Store,
        mut batch: Batch,
        failures: &[Failure<'_>],
        period: SuppressionPeriod,
    ) -> Result<Committed, StoreError> {
        let _turn = self.state().turn.read().await;
        let snapshot = self.snapshot();
        for failure in failures {
            if snapshot.get(failure.identity).is_some()
                && let Some(op) = failure.op(period)
            {
                batch.push::<IdentityFamily>(op);
            }
        }
        store.submit(QUEUE, batch).await
    }

    /// Takes `address` off the Suppression list of the identity `name`, on
    /// behalf of `actor`, at `at_unix_ms` (UTC Unix milliseconds); whether it
    /// was there at this moment of `period`. The audit log has it before it
    /// takes effect, without the address.
    pub async fn remove_suppression(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        name: SendingIdentityName,
        address: AddressKey,
        period: SuppressionPeriod,
    ) -> Result<bool, ChangeError> {
        let by = By { actor, at_unix_ms };
        let (state, store) = (Arc::clone(self.state()), Arc::clone(store));
        self.changes()
            .to_its_end(async move { remove(&state, &store, by, name, address, period).await })
            .await
            .unwrap_or(Err(ChangeError::Died))
    }
}

async fn remove(
    state: &State,
    store: &Store,
    By { actor, at_unix_ms }: By,
    name: SendingIdentityName,
    address: AddressKey,
    period: SuppressionPeriod,
) -> Result<bool, ChangeError> {
    // So that the entry is not replaced, nor the identity deleted, meanwhile.
    let _turn = state.turn.write().await;
    let (id, identity) = state.named(&name)?;
    let found = find(store, id, &address, period).await;
    let Some(entry) = found.map_err(|error| ChangeError::Suppression(error.into()))? else {
        return Ok(false);
    };
    let (origin, now) = (Origin::Administrator, at_unix_ms);
    let action = Action::SendingSuppressionRemove {
        delivery: entry.delivery,
    };
    let recorded = tabellarius_audit::record(
        store,
        actor.clone(),
        origin,
        now,
        action,
        target(id, &identity),
    );
    recorded
        .await
        .map_err(|NotRecorded(error)| ChangeError::Store(error))?;
    let mut batch = Batch::new(actor, origin, now);
    batch.push::<IdentityFamily>(IdentityOp::RemoveSuppression(RemoveSuppression {
        identity: id,
        address,
        delivery: entry.delivery,
    }));
    match store.submit(QUEUE, batch).await {
        Ok(_) => Ok(true),
        Err(error) if error.nothing_persists() => Err(error.into()),
        Err(error) => Err(ChangeError::Unknown(error.into())),
    }
}
