//! The recipients of List mail who ask for no more of it.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use tabellarius_identity::{
    Identities, KnownRecipient, ListRecipients, SuppressionCause, UnsubscribeKeys, Unsubscribed,
    known_recipient,
};
use tabellarius_store::{Batch, Rounds, Store, StoreError, Tx};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{AllocatedId, DeliveryId};
use tabellarius_types::limits::UNSUBSCRIBE_ENDS_MAX;
use tabellarius_types::unsubscribe::{
    IdHolder, UnsubscribeOutcome, UnsubscribeToken, Unsubscriber,
};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::bounces::sent_delivery;
use crate::claims::{Outbound, release_if_closed};
use crate::inbound::{QUEUE, QueueError};
use crate::message::OutboundId;
use crate::ops::{QueueFamily, QueueOp, QueueOpError, stored};
use crate::outbound_message::{DamagedRow, DeliveryStatus, EventDetail, Source, coded, id_of};
use crate::outbound_ops::record_event;
use crate::sql;
use crate::suppressed::{EndSuppressed, SuppressedBy};

coded! {
    /// How a recipient asked for no more mail.
    UnsubscribeWay, "way to unsubscribe":
    /// By a request to the link of a message.
    Link = 1,
    /// By mail to the address of a message.
    Mail = 2,
}

/// Says in the Delivery record of a message that its recipient unsubscribed by
/// it. The status stays, and one that is pruned stays gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordUnsubscribe {
    pub(crate) delivery: DeliveryId,
    /// When, UTC Unix milliseconds.
    pub(crate) at_unix_ms: i64,
    pub(crate) way: UnsubscribeWay,
}

impl RecordUnsubscribe {
    pub(crate) fn apply(self, tx: &Tx<'_>) -> Result<(), QueueOpError> {
        let delivery = stored(self.delivery);
        let there = tx.query_optional(sql::SENT_DELIVERY, [delivery], |_| Ok(()))?;
        if there.is_none() {
            return Ok(());
        }
        let detail = EventDetail {
            unsubscribed_by: Some(self.way),
            ..EventDetail::default()
        };
        let kind = DeliveryStatus::Unsubscribed;
        record_event(tx, delivery, kind, self.at_unix_ms, Some(&detail))
    }
}

/// Who the links in List mail are of, and what comes of them: one for the server,
/// for the mail that leaves and for both ways in.
pub struct Unsubscribes {
    identities: Arc<Identities>,
    keys: Arc<UnsubscribeKeys>,
    outbound: Arc<Outbound>,
    /// Told how many copies that nobody had in hand an unsubscribe ended.
    ended: Box<dyn Fn(usize) + Send + Sync>,
    /// Those that are written, each in a task of its own.
    under_way: Mutex<JoinSet<()>>,
}

impl Unsubscribes {
    /// The lists are those of `identities`, `keys` sign the tokens, and `outbound`
    /// knows which copies are in hand: the one that whoever delivers them has.
    pub fn new(
        identities: Arc<Identities>,
        keys: Arc<UnsubscribeKeys>,
        outbound: Arc<Outbound>,
    ) -> Self {
        Self {
            identities,
            keys,
            outbound,
            ended: Box::new(|_| ()),
            under_way: Mutex::default(),
        }
    }

    /// Has `ended` told how many copies an unsubscribe ended, after each commit that
    /// did. One that a claim had in hand is not among them: whoever has the claim
    /// sends it or tells that it was not sent ([`LookedUp`](crate::LookedUp)).
    #[must_use]
    pub fn with_ended(self, ended: Box<dyn Fn(usize) + Send + Sync>) -> Self {
        Self { ended, ..self }
    }

    /// Whom the links of a message from `source` are of: each of `recipients`, in
    /// that order, as the commit that queued it noted them.
    pub async fn recipients(
        &self,
        store: &Store,
        source: Source,
        recipients: Vec<AddressKey>,
    ) -> Result<ListRecipients, StoreError> {
        let Source::Identity(identity) = source;
        let recipients = self.identities.list_recipients(store, identity, recipients);
        recipients.await
    }

    /// The token of `of`, whose recipient has the address `address` and mail from
    /// `source`; none while no key signs.
    pub fn token(
        &self,
        of: Unsubscriber,
        source: Source,
        address: &AddressKey,
    ) -> Option<UnsubscribeToken> {
        let Source::Identity(identity) = source;
        self.keys.token(of, IdHolder { identity, address })
    }

    /// Whom `token` is of, if this server made it for who has its id now, it is
    /// not too old, and their identity is there. Otherwise why not. They can
    /// unsubscribe, or do so again.
    ///
    /// Anybody may write a token, so it costs one row by its key at most. Nobody
    /// who is told that there is no such recipient knows that the token is not
    /// forged: that is to be answered, and counted, as one that is.
    pub async fn find(
        &self,
        store: &Store,
        token: &UnsubscribeToken,
    ) -> Result<Unsubscriber, UnsubscribeOutcome> {
        if !self.keys.has_key_of(token) {
            return Err(UnsubscribeOutcome::Forged);
        }
        let known = known_recipient(store, token.recipient()).await;
        let known = known.map_err(|error| {
            tracing::error!(%error, "a link to unsubscribe cannot be looked up now");
            UnsubscribeOutcome::StoreFailed
        })?;
        let of = self
            .keys
            .check(token, known.as_ref().map(KnownRecipient::holder));
        let Some(known) = known else {
            return Err(UnsubscribeOutcome::NotKnown);
        };
        let of = of.ok_or(UnsubscribeOutcome::Forged)?;
        match self.identities.snapshot().get(known.identity) {
            Some(_) => Ok(of),
            None => Err(UnsubscribeOutcome::NotKnown),
        }
    }

    /// Puts the recipient `of` is of on the Suppression list of the identity that
    /// wrote to them, for good, and says so in the Delivery record of the message,
    /// if that is still kept: both in one commit, at `at_unix_ms` (UTC Unix
    /// milliseconds). `of` comes from [`Unsubscribes::find`].
    ///
    /// Every copy of the identity that waits for them ends before this returns: the
    /// list may be gone with the identity before their next attempt. The same commit
    /// ends [`UNSUBSCRIBE_ENDS_MAX`] of them, and others follow until none is left,
    /// also when the recipient was on the list before. Where one of those others fails,
    /// the look before the next attempt ends what waits ([`Outbound::look_up`]). One
    /// whose transaction is under way still gets there, and its record then says so
    /// ([`Outbound::finish`]).
    ///
    /// It is on stable storage once this returns. What was asked for goes to its end
    /// whether or not this future is still polled: then `over` is told of the
    /// outcome, and [`Unsubscribes::finish`] waits for what is left.
    pub async fn unsubscribe(
        self: &Arc<Self>,
        store: &Arc<Store>,
        of: Unsubscriber,
        way: UnsubscribeWay,
        at_unix_ms: i64,
        over: impl FnOnce(UnsubscribeOutcome) + Send + 'static,
    ) -> UnsubscribeOutcome {
        let (this, store) = (Arc::clone(self), Arc::clone(store));
        let (answer, outcome) = oneshot::channel();
        {
            let mut under_way = self.under_way();
            while under_way.try_join_next().is_some() {}
            under_way.spawn(async move {
                let outcome = this.taken(&store, of, way, at_unix_ms).await;
                let delivery = of.delivery;
                tracing::info!(%delivery, outcome = outcome.name(), "unsubscribe received");
                // Whoever hears of the end may close the store.
                drop((this, store));
                over(outcome);
                // The caller may be gone.
                let _ = answer.send(outcome);
            });
        }
        // None when that task died.
        outcome.await.unwrap_or(UnsubscribeOutcome::StoreFailed)
    }

    fn under_way(&self) -> MutexGuard<'_, JoinSet<()>> {
        self.under_way
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for those whose caller went away. Afterwards nothing here holds the
    /// store, provided no caller is left to start another.
    pub async fn finish(&self) {
        let mut under_way = std::mem::take(&mut *self.under_way());
        while under_way.join_next().await.is_some() {}
    }

    async fn taken(
        &self,
        store: &Store,
        of: Unsubscriber,
        way: UnsubscribeWay,
        at_unix_ms: i64,
    ) -> UnsubscribeOutcome {
        match self.written(store, of, way, at_unix_ms).await {
            Ok(Unsubscribed::Now) => UnsubscribeOutcome::Unsubscribed,
            Ok(Unsubscribed::Before) => UnsubscribeOutcome::Again,
            Ok(Unsubscribed::NotKnown) => UnsubscribeOutcome::NotKnown,
            Err(error) => {
                let delivery = of.delivery;
                tracing::error!(%delivery, %error, "an unsubscribe cannot be looked up or written now");
                UnsubscribeOutcome::StoreFailed
            }
        }
    }

    async fn written(
        &self,
        store: &Store,
        of: Unsubscriber,
        way: UnsubscribeWay,
        at_unix_ms: i64,
    ) -> Result<Unsubscribed, QueueError> {
        let Some(recipient) = known_recipient(store, of.recipient).await? else {
            return Ok(Unsubscribed::NotKnown);
        };
        let source = Source::Identity(recipient.identity);
        // An id of before the database was put back may be of somebody else now.
        let sent = sent_delivery(store, of.delivery).await?;
        let is_theirs =
            sent.is_some_and(|sent| (sent.source, &sent.recipient) == (source, &recipient.address));
        let by = SuppressedBy {
            cause: SuppressionCause::Unsubscribed,
            failure: of.delivery,
            expires_at_unix_ms: None,
        };
        let address = recipient.address.clone();
        let found = self.found(store, source, &address).await?;
        let ends = found.ends(at_unix_ms, by);
        let also = |batch: &mut Batch| {
            if is_theirs {
                batch.push::<QueueFamily>(QueueOp::RecordUnsubscribe(RecordUnsubscribe {
                    delivery: of.delivery,
                    at_unix_ms,
                    way,
                }));
            }
            if let Some(ends) = ends {
                batch.push::<QueueFamily>(ends);
            }
        };
        let identities = &self.identities;
        let unsubscribed = identities.unsubscribe(store, recipient, of.delivery, at_unix_ms, also);
        let unsubscribed = unsubscribed.await?;
        match unsubscribed {
            Unsubscribed::Now => self.tell(store, found).await,
            // Nothing of it was written.
            Unsubscribed::Before => drop(found),
            Unsubscribed::NotKnown => return Ok(unsubscribed),
        }
        // They are on the list, whatever becomes of this: the look before the next
        // attempt ends what is left.
        if let Err(error) = self.end_all(store, source, &address, by, at_unix_ms).await {
            let delivery = of.delivery;
            tracing::error!(%delivery, %error, "copies for a recipient who unsubscribed wait still");
        }
        Ok(unsubscribed)
    }

    /// Ends the copies `source` has for `address` that wait, each round
    /// [`UNSUBSCRIBE_ENDS_MAX`] at most in a commit, until there is none.
    async fn end_all(
        &self,
        store: &Store,
        source: Source,
        address: &AddressKey,
        by: SuppressedBy,
        at_unix_ms: i64,
    ) -> Result<(), QueueError> {
        let mut rounds = Rounds::default();
        loop {
            let found = self.found(store, source, address).await?;
            let Some(ends) = found.ends(at_unix_ms, by) else {
                return Ok(());
            };
            let deliveries = found.copies.iter().map(|copy| copy.delivery);
            rounds.begin(deliveries.collect::<Vec<_>>())?;
            let system = Actor::new(Principal::System);
            let mut batch = Batch::new(system, Origin::Delivery, at_unix_ms);
            batch.push::<QueueFamily>(ends);
            store.submit(QUEUE, batch).await?;
            self.tell(store, found).await;
        }
    }

    /// The copies `source` has for `address` that wait. Nobody claims one until what
    /// is returned is dropped.
    async fn found(
        &self,
        store: &Store,
        source: Source,
        address: &AddressKey,
    ) -> Result<Found<'_>, QueueError> {
        // Most have none, and hold up no delivery.
        if waiting_to(store, source, address).await?.is_empty() {
            return Ok(Found::default());
        }
        let alone = self.outbound.look_alone().await;
        let mut copies = waiting_to(store, source, address).await?;
        for copy in &mut copies {
            let domain = std::mem::take(&mut copy.domain);
            copy.is_in_hand = self
                .outbound
                .is_in_hand(copy.position, domain, copy.delivery);
        }
        Ok(Found {
            copies,
            alone: Some(alone),
        })
    }

    /// Tells of the copies of `found`, which were ended, but for those in hand, and
    /// deletes the bodies nobody needs any more.
    async fn tell(&self, store: &Store, found: Found<'_>) {
        let Found { copies, alone } = found;
        drop(alone);
        let told = copies.iter().filter(|copy| !copy.is_in_hand);
        let count = told.clone().count();
        if count > 0 {
            (self.ended)(count);
        }
        for WaitingCopy {
            delivery, message, ..
        } in told
        {
            tracing::info!(%message, %delivery, outcome = "suppressed", "not sent");
        }
        let messages: BTreeSet<_> = copies.iter().map(|copy| copy.message).collect();
        for message in messages {
            release_if_closed(store, message).await;
        }
    }
}

/// A copy that waits.
struct WaitingCopy {
    delivery: DeliveryId,
    message: OutboundId,
    /// The position of the message, and the domain of the recipient.
    position: i64,
    domain: String,
    /// Whether a claim has it.
    is_in_hand: bool,
}

/// The copies that wait for one recipient, none of which is claimed meanwhile.
#[derive(Default)]
struct Found<'a> {
    copies: Vec<WaitingCopy>,
    alone: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl Found<'_> {
    /// The op that ends them; none when there is none.
    fn ends(&self, at_unix_ms: i64, by: SuppressedBy) -> Option<QueueOp> {
        let recipients = self.copies.iter().map(|copy| (copy.delivery, by));
        let recipients: Vec<_> = recipients.collect();
        (!recipients.is_empty()).then_some(QueueOp::EndSuppressed(EndSuppressed {
            at_unix_ms,
            recipients,
        }))
    }
}

/// The copies `source` has in the queue for `recipient`, the latest ones first and
/// [`UNSUBSCRIBE_ENDS_MAX`] at most.
async fn waiting_to(
    store: &Store,
    source: Source,
    recipient: &AddressKey,
) -> Result<Vec<WaitingCopy>, QueueError> {
    let recipient = recipient.as_str().to_owned();
    let (origin, submitter) = source.to_columns();
    let found: Vec<(i64, String, i64, String)> = store
        .read(QUEUE, move |connection| {
            let mut statement = connection.prepare(sql::WAITING_TO)?;
            let most = UNSUBSCRIBE_ENDS_MAX as i64;
            let asked = (recipient, origin, submitter, most);
            let rows = statement.query_map(asked, |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?;
            rows.collect()
        })
        .await?;
    let found = found
        .into_iter()
        .map(|(delivery, message, position, domain)| {
            Ok(WaitingCopy {
                delivery: id_of(delivery)?,
                message: message.parse().map_err(|_| DamagedRow::Id)?,
                position,
                domain,
                is_in_hand: false,
            })
        });
    Ok(found.collect::<Result<_, DamagedRow>>()?)
}

pub(crate) fn golden_samples() -> Vec<QueueOp> {
    vec![QueueOp::RecordUnsubscribe(RecordUnsubscribe {
        delivery: DeliveryId::from_allocated(std::num::NonZeroU64::MIN),
        at_unix_ms: 1_796_515_200_000,
        way: UnsubscribeWay::Link,
    })]
}
