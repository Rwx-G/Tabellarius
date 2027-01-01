//! The keys that sign the tokens of an unsubscribe, and what such a token puts
//! on the Suppression list.

use std::sync::{Arc, PoisonError, RwLock};

use tabellarius_crypto::MacKey;
use tabellarius_store::{Batch, DatabaseName, OpFailure, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{UNSUBSCRIBE_KEY_SIGNS, UNSUBSCRIBE_KEY_TAKEN_AFTER};
use tabellarius_types::unsubscribe::{IdHolder, UnsubscribeToken, Unsubscriber};

use crate::changes::Changes;
use crate::ops::number;
use crate::service::last_id;
use crate::suppression::settled_time;
use crate::unsubscribe_ops::{IS_UNSUBSCRIBED, UNSUBSCRIBE_KEYS, context};
use crate::{
    ChangeError, Identities, IdentityError, IdentityFamily, IdentityOp, KnownRecipient,
    MakeUnsubscribeKey, PruneUnsubscribeKeys, SealUnsubscribeKey, SuppressionCause,
    UnsubscribeRecipient,
};

/// The keys of the tokens of an unsubscribe.
pub struct UnsubscribeKeys {
    state: Arc<State>,
    changes: Changes,
}

struct State {
    /// Every key the store has, by version.
    ring: RwLock<Arc<[Key]>>,
    /// Held from the look at the stored keys to the last change of them.
    turn: tokio::sync::Mutex<()>,
}

struct Key {
    version: u16,
    generation: u32,
    sealed: Vec<u8>,
    created_at_unix_ms: i64,
    /// None while it signs.
    stopped_at_unix_ms: Option<i64>,
    /// None for one that does not open: it is damaged, or the server DEK it is
    /// sealed under is missing.
    key: Option<MacKey>,
}

/// What an unsubscribe changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsubscribed {
    /// The recipient is on the list from now on.
    Now,
    /// They had unsubscribed before, and nothing was written.
    Before,
    /// They are known no more, or their identity is gone, and nothing was written.
    NotKnown,
}

impl UnsubscribeKeys {
    /// Loads the keys `store` holds, and makes the first one. Called once, before
    /// any service starts, at `at_unix_ms` (UTC Unix milliseconds).
    ///
    /// A store that takes no first key now, as on a full disk, does not fail the
    /// start: List mail waits, and [`UnsubscribeKeys::keep`] makes the key once
    /// it can.
    pub async fn load(store: &Store, at_unix_ms: i64) -> Result<Self, StoreError> {
        let keys = Self {
            state: Arc::new(State {
                ring: RwLock::new(stored(store).await?),
                turn: tokio::sync::Mutex::new(()),
            }),
            changes: Changes::default(),
        };
        if let Err(error) = keys.state.keep(store, at_unix_ms).await {
            tracing::error!(
                "the keys of the links to unsubscribe cannot be kept, and List mail waits without one: {error}"
            );
        }
        Ok(keys)
    }

    /// The token of `of`, whose recipient is `holder`, under the key that signs;
    /// none while none can.
    pub fn token(&self, of: Unsubscriber, holder: IdHolder<'_>) -> Option<UnsubscribeToken> {
        let ring = self.state.ring();
        let signing = ring.last().filter(|key| key.stopped_at_unix_ms.is_none())?;
        let key = signing.key.as_ref()?;
        let sign = |signed: &[u8]| key.sign_short(signed);
        Some(UnsubscribeToken::signed(signing.version, of, holder, sign))
    }

    /// Whether `token` names a key that is still taken. Otherwise no recipient
    /// needs to be looked up for it.
    pub fn has_key_of(&self, token: &UnsubscribeToken) -> bool {
        let ring = self.state.ring();
        let is_named = |key: &Key| key.version == token.key_version() && key.key.is_some();
        ring.iter().any(is_named)
    }

    /// Whom `token` is of, when a key that is still taken signed it for `holder`,
    /// who has its id now. None takes as long ([`UnsubscribeToken::verified`]).
    pub fn check(
        &self,
        token: &UnsubscribeToken,
        holder: Option<IdHolder<'_>>,
    ) -> Option<Unsubscriber> {
        let ring = self.state.ring();
        let named = ring.iter().find(|key| key.version == token.key_version())?;
        let key = named.key.as_ref()?;
        token.verified(holder, |signed, mac| key.verify_short(signed, mac).is_ok())
    }

    /// Does at `at_unix_ms` (UTC Unix milliseconds) what is due:
    ///
    /// - deletes the keys that stopped more than [`UNSUBSCRIBE_KEY_TAKEN_AFTER`]
    ///   ago;
    /// - makes another when the one that signs did for [`UNSUBSCRIBE_KEY_SIGNS`],
    ///   does not open, or is none;
    /// - seals again each that is not under the newest server DEK generation, so
    ///   that the older ones can retire. One that does not open holds its own back
    ///   until it goes.
    ///
    /// What is due goes to its end whether or not this future is still polled.
    /// [`UnsubscribeKeys::finish`] waits for what is left that way.
    pub async fn keep(&self, store: &Arc<Store>, at_unix_ms: i64) -> Result<(), ChangeError> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        self.changes
            .to_its_end(async move { state.keep(&store, at_unix_ms).await })
            .await
            .unwrap_or(Err(ChangeError::Died))
    }

    /// Waits for the changes whose caller went away. Afterwards nothing here
    /// holds the store, provided no caller is left to start another.
    pub async fn finish(&self) {
        self.changes.finish().await;
    }
}

impl State {
    fn ring(&self) -> Arc<[Key]> {
        Arc::clone(&self.ring.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Takes the keys `store` has, whatever was known of an earlier commit.
    async fn reload(&self, store: &Store) -> Result<Arc<[Key]>, StoreError> {
        let ring = stored(store).await?;
        *self.ring.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&ring);
        Ok(ring)
    }

    async fn keep(&self, store: &Store, at_unix_ms: i64) -> Result<(), ChangeError> {
        let _turn = self.turn.lock().await;
        // A clock that runs ahead for a while ends no key before its time.
        let now = settled_time(store, at_unix_ms)?;
        let mut ring = self.reload(store).await?;

        let stopped_before_unix_ms = now.saturating_sub(milliseconds(UNSUBSCRIBE_KEY_TAKEN_AFTER));
        let is_over = |at: i64| at < stopped_before_unix_ms;
        if ring
            .iter()
            .any(|key| key.stopped_at_unix_ms.is_some_and(is_over))
        {
            let prune = PruneUnsubscribeKeys {
                stopped_before_unix_ms,
            };
            commit(store, now, IdentityOp::PruneUnsubscribeKeys(prune)).await?;
            ring = self.reload(store).await?;
        }

        let signs_on = |key: &Key| {
            let signed_for = now.saturating_sub(key.created_at_unix_ms);
            key.stopped_at_unix_ms.is_none()
                && key.key.is_some()
                && signed_for < milliseconds(UNSUBSCRIBE_KEY_SIGNS)
        };
        if !ring.last().is_some_and(signs_on) {
            let version = last_id(store, UNSUBSCRIBE_KEYS.name)
                .await?
                .saturating_add(1);
            // One is made every few weeks, so they do not run out.
            let version = u16::try_from(version).unwrap_or(u16::MAX);
            let sealed = store.new_mac_key(&context(version))?;
            let make = MakeUnsubscribeKey {
                version,
                key_generation: sealed.generation.get(),
                sealed_key: sealed.sealed,
                at_unix_ms: now,
            };
            commit(store, now, IdentityOp::MakeUnsubscribeKey(make)).await?;
            ring = self.reload(store).await?;
        }

        let newest = store.newest_server_dek_generation()?;
        let is_older = |key: &&Key| key.generation != newest.get() && key.key.is_some();
        if ring.iter().any(|key| is_older(&key)) {
            for key in ring.iter().filter(is_older) {
                let sealed = store.seal_mac_key_again(&key.sealed, &context(key.version))?;
                let seal = SealUnsubscribeKey {
                    version: key.version,
                    key_generation: sealed.generation.get(),
                    sealed_key: sealed.sealed,
                };
                commit(store, now, IdentityOp::SealUnsubscribeKey(seal)).await?;
            }
            self.reload(store).await?;
        }
        Ok(())
    }
}

async fn commit(store: &Store, at_unix_ms: i64, op: IdentityOp) -> Result<(), StoreError> {
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, at_unix_ms);
    batch.push::<IdentityFamily>(op);
    store.submit(DatabaseName::Global, batch).await?;
    Ok(())
}

/// The keys `store` holds, opened.
async fn stored(store: &Store) -> Result<Arc<[Key]>, StoreError> {
    let mut keys: Vec<Key> = store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT version, key_generation, sealed_key, created_at, stopped_at
                     FROM unsubscribe_keys ORDER BY version",
                )?
                .query_map([], |row| {
                    Ok(Key {
                        version: row.get(0)?,
                        generation: row.get(1)?,
                        sealed: row.get(2)?,
                        created_at_unix_ms: row.get(3)?,
                        stopped_at_unix_ms: row.get(4)?,
                        key: None,
                    })
                })?
                .collect()
        })
        .await?;
    for key in &mut keys {
        match store.open_mac_key(&key.sealed, &context(key.version)) {
            Ok(opened) => key.key = Some(opened),
            Err(error @ StoreError::SigningKey(_)) => tracing::error!(
                "the key {} of the links to unsubscribe cannot be used, and the links it signed do not work: {error}",
                key.version
            ),
            Err(error) => return Err(error),
        }
    }
    Ok(keys.into())
}

impl Identities {
    /// Puts `recipient` on the Suppression list of their identity, by a link of
    /// the message of `delivery`, at `at_unix_ms` (UTC Unix milliseconds). The
    /// entry has no end, and takes the place of one a bounce made. `also` is
    /// committed with it, or not at all when nothing is written.
    ///
    /// No identity is deleted meanwhile, as for
    /// [`Identities::submit_failures`]. Of two at once for one recipient, one
    /// writes.
    pub async fn unsubscribe(
        &self,
        store: &Store,
        recipient: KnownRecipient,
        delivery: DeliveryId,
        at_unix_ms: i64,
        also: impl FnOnce(&mut Batch),
    ) -> Result<Unsubscribed, StoreError> {
        let _turn = self.state().turn.read().await;
        let KnownRecipient {
            identity,
            address,
            recipient,
        } = recipient;
        if self.snapshot().get(identity).is_none() {
            return Ok(Unsubscribed::NotKnown);
        }
        // Most of those who ask again do so much later: no writer waits for them.
        if is_unsubscribed(store, identity, address.clone()).await? {
            return Ok(Unsubscribed::Before);
        }
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::Delivery, at_unix_ms);
        batch.push::<IdentityFamily>(IdentityOp::UnsubscribeRecipient(Box::new(
            UnsubscribeRecipient {
                identity,
                address,
                recipient,
                delivery,
                at_unix_ms,
            },
        )));
        also(&mut batch);
        match store.submit(DatabaseName::Queue, batch).await {
            Ok(_) => Ok(Unsubscribed::Now),
            Err(error) if is_second(&error) => Ok(Unsubscribed::Before),
            Err(error) => Err(error),
        }
    }
}

async fn is_unsubscribed(
    store: &Store,
    identity: SendingIdentityId,
    address: AddressKey,
) -> Result<bool, StoreError> {
    let cause = SuppressionCause::Unsubscribed.code();
    store
        .read(DatabaseName::Queue, move |connection| {
            let mut select = connection.prepare(IS_UNSUBSCRIBED)?;
            select.exists((number(identity), address.as_str(), cause))
        })
        .await
}

/// Whether `error` says that another one came first.
fn is_second(error: &StoreError) -> bool {
    let StoreError::OpFailed {
        source: OpFailure::Prepare(source),
        ..
    } = error
    else {
        return false;
    };
    matches!(
        source.downcast_ref(),
        Some(IdentityError::AlreadyUnsubscribed)
    )
}
