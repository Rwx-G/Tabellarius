//! The keys of the bounce tokens of a running server.

use std::sync::{Arc, PoisonError, RwLock};

use tabellarius_audit::{Action, AuditFamily, Target};
use tabellarius_crypto::KeyGeneration;
use tabellarius_store::{Batch, DatabaseName, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{BOUNCE_KEY_TAKEN_AFTER, BOUNCE_KEYS_MAX};

use crate::bounce_ops::BOUNCE_KEYS;
use crate::changes::Changes;
use crate::service::last_id;
use crate::{
    BounceKeyRefusal, ChangeError, IdentityFamily, IdentityOp, MakeBounceKey, PruneBounceKeys,
    Refusal,
};

const TAKEN_AFTER_MS: i64 = BOUNCE_KEY_TAKEN_AFTER.as_millis() as i64;

/// A key of the bounce tokens, without the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BounceKeyShown {
    /// Its version, which each token names.
    pub version: u16,
    /// The generation of the server DEK it is derived from.
    pub key_generation: KeyGeneration,
    /// When it was made, UTC Unix milliseconds.
    pub created_at_unix_ms: i64,
    /// Until when bounces are taken for it, UTC Unix milliseconds; `None` while
    /// it signs.
    pub taken_until_unix_ms: Option<i64>,
}

impl BounceKeyShown {
    fn is_taken(&self, now_unix_ms: i64) -> bool {
        self.taken_until_unix_ms
            .is_none_or(|until| now_unix_ms <= until)
    }
}

/// What a token that somebody wrote to is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceTokenCheck {
    /// The one the server made for this delivery.
    Of(DeliveryId),
    /// One with the version of a key that is taken, which did not sign it.
    Forged,
    /// One whose version is none that is taken: a key that went, or none there
    /// ever was.
    NoSuchKey,
}

/// The keys of the bounce tokens.
pub struct BounceKeys {
    state: Arc<State>,
    changes: Changes,
}

struct State {
    ring: RwLock<Arc<Ring>>,
    /// Held from the look at the ring to the publication of the one after it.
    turn: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
struct Ring {
    /// Those that signed before, by version.
    earlier: Vec<BounceKeyShown>,
    /// None while the first one could not be stored.
    signing: Option<BounceKeyShown>,
}

impl BounceKeys {
    /// Loads the keys `store` holds, and makes the first one. Called once,
    /// before any service starts, at `at_unix_ms` (UTC Unix milliseconds).
    ///
    /// A store that takes no first key now, as on a full disk, does not fail the
    /// start: mail still comes in, none leaves, and [`BounceKeys::keep`] makes
    /// the key once it can.
    pub async fn load(store: &Store, at_unix_ms: i64) -> Result<Self, ChangeError> {
        let keys = Self {
            state: Arc::new(State {
                ring: RwLock::new(Arc::new(stored(store).await?)),
                turn: tokio::sync::Mutex::new(()),
            }),
            changes: Changes::default(),
        };
        if let Err(error) = keys.state.have_one(store, at_unix_ms).await {
            tracing::error!(
                "the first key of the bounce tokens cannot be made, and no mail leaves without: {error}"
            );
        }
        Ok(keys)
    }

    /// The keys there are, by version: the last one signs, unless none could be
    /// made yet.
    pub fn shown(&self) -> Vec<BounceKeyShown> {
        let ring = self.state.ring();
        ring.keys().copied().collect()
    }

    /// The token of `delivery`, under the key that signs; none while there is no
    /// key yet.
    pub fn token(
        &self,
        store: &Store,
        delivery: DeliveryId,
    ) -> Result<Option<BounceToken>, StoreError> {
        let Some(signing) = self.state.ring().signing else {
            return Ok(None);
        };
        let key = store.bounce_key(signing.key_generation, signing.version)?;
        let token = BounceToken::signed(signing.version, delivery, |signed| key.sign_short(signed));
        Ok(Some(token))
    }

    /// What `token` is at `now_unix_ms`. No database is read for it.
    pub fn check(
        &self,
        store: &Store,
        token: &BounceToken,
        now_unix_ms: i64,
    ) -> Result<BounceTokenCheck, StoreError> {
        let ring = self.state.ring();
        let named = |key: &&BounceKeyShown| key.version == token.key_version();
        let Some(key) = ring
            .keys()
            .find(named)
            .filter(|key| key.is_taken(now_unix_ms))
        else {
            return Ok(BounceTokenCheck::NoSuchKey);
        };
        let key = store.bounce_key(key.key_generation, key.version)?;
        let delivery = token.verified(|signed, mac| key.verify_short(signed, mac).is_ok());
        Ok(delivery.map_or(BounceTokenCheck::Forged, BounceTokenCheck::Of))
    }

    /// Makes another key, which signs from now on, on behalf of `actor`, at
    /// `at_unix_ms` (UTC Unix milliseconds). Bounces are taken for the one
    /// before for [`BOUNCE_KEY_TAKEN_AFTER`].
    ///
    /// The change goes to its end whether or not this future is still polled;
    /// so does [`BounceKeys::keep`]. [`BounceKeys::finish`] waits for those left
    /// that way.
    pub async fn rotate(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
    ) -> Result<BounceKeyShown, ChangeError> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        self.changes
            .to_its_end(async move {
                let _turn = state.turn.lock().await;
                let old = state.have_one(&store, at_unix_ms).await?;
                let op = state.next(&store, at_unix_ms).await?;
                let action = Action::BounceKeyRotate {
                    old: old.version,
                    new: op.version,
                };
                let mut batch = Batch::new(actor, Origin::Administrator, at_unix_ms);
                batch.push::<AuditFamily>(tabellarius_audit::entry(action, Target::BounceKeys));
                state.replace(&store, batch, op).await
            })
            .await
            .unwrap_or(Err(ChangeError::Died))
    }

    /// Makes another key when none signs, or one that is not of the newest server
    /// DEK generation, dated `at_unix_ms`. Deletes those no bounce is taken for any
    /// more, which frees their generations: by `at_unix_ms` and by the time of the
    /// store ([`Store::prune_time_unix_ms`]), so that a clock that is ahead deletes
    /// none that is still needed.
    pub async fn keep(&self, store: &Arc<Store>, at_unix_ms: i64) -> Result<(), ChangeError> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        self.changes
            .to_its_end(async move {
                let _turn = state.turn.lock().await;
                state.prune(&store, at_unix_ms).await?;
                let signing = state.have_one(&store, at_unix_ms).await?;
                if signing.key_generation != store.newest_server_dek_generation()? {
                    let op = state.next(&store, at_unix_ms).await?;
                    let batch = by_the_server(at_unix_ms);
                    state.replace(&store, batch, op).await?;
                }
                Ok(())
            })
            .await
            .unwrap_or(Err(ChangeError::Died))
    }

    /// Waits for the changes whose caller went away. Afterwards nothing here
    /// holds the store, provided no caller is left to start another.
    pub async fn finish(&self) {
        self.changes.finish().await;
    }
}

impl Ring {
    fn keys(&self) -> impl Iterator<Item = &BounceKeyShown> {
        self.earlier.iter().chain(&self.signing)
    }
}

/// All of these but `ring` are called by who holds the turn.
impl State {
    fn ring(&self) -> Arc<Ring> {
        Arc::clone(&self.ring.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The key that signs. When none does, the one the store has after all, or
    /// the first one, which is made.
    async fn have_one(
        &self,
        store: &Store,
        at_unix_ms: i64,
    ) -> Result<BounceKeyShown, ChangeError> {
        if let Some(signing) = self.ring().signing {
            return Ok(signing);
        }
        // An earlier commit may have gone through without a confirmation.
        let ring = stored(store).await?;
        if let Some(signing) = ring.signing {
            self.publish(ring);
            return Ok(signing);
        }
        let op = self.next(store, at_unix_ms).await?;
        self.replace(store, by_the_server(at_unix_ms), op).await
    }

    /// The op that makes the next key, unless there are too many.
    async fn next(&self, store: &Store, at_unix_ms: i64) -> Result<MakeBounceKey, ChangeError> {
        let ring = self.ring();
        if ring.keys().count() >= BOUNCE_KEYS_MAX {
            let first = ring.keys().filter_map(|key| key.taken_until_unix_ms).min();
            let from_unix_ms = first.unwrap_or(at_unix_ms);
            return Err(BounceKeyRefusal::TooMany { from_unix_ms }.into());
        }
        let version = last_id(store, BOUNCE_KEYS.name).await?.saturating_add(1);
        Ok(MakeBounceKey {
            version: u16::try_from(version).map_err(|_| BounceKeyRefusal::NoneLeft)?,
            key_generation: store.newest_server_dek_generation()?.get(),
            at_unix_ms,
        })
    }

    /// Commits `op` in `batch`, and has its key sign. When it is not known
    /// whether it is stored, the one before signs on: the next start tells, and
    /// takes the bounces of both.
    async fn replace(
        &self,
        store: &Store,
        batch: Batch,
        op: MakeBounceKey,
    ) -> Result<BounceKeyShown, ChangeError> {
        commit(store, batch, IdentityOp::MakeBounceKey(op)).await?;
        let made = BounceKeyShown {
            version: op.version,
            key_generation: KeyGeneration::new(op.key_generation)?,
            created_at_unix_ms: op.at_unix_ms,
            taken_until_unix_ms: None,
        };
        let before = self.ring();
        let mut earlier = before.earlier.clone();
        earlier.extend(before.signing.map(|signing| BounceKeyShown {
            taken_until_unix_ms: Some(op.at_unix_ms.saturating_add(TAKEN_AFTER_MS)),
            ..signing
        }));
        self.publish(Ring {
            earlier,
            signing: Some(made),
        });
        Ok(made)
    }

    async fn prune(&self, store: &Store, at_unix_ms: i64) -> Result<(), ChangeError> {
        let pruned_at = at_unix_ms.min(store.prune_time_unix_ms()?);
        let mut ring = Ring::clone(&self.ring());
        let count = ring.earlier.len();
        ring.earlier.retain(|key| key.is_taken(pruned_at));
        if ring.earlier.len() == count {
            return Ok(());
        }
        let op = IdentityOp::PruneBounceKeys(PruneBounceKeys {
            stopped_before_unix_ms: pruned_at.saturating_sub(TAKEN_AFTER_MS),
        });
        commit(store, by_the_server(at_unix_ms), op).await?;
        self.publish(ring);
        Ok(())
    }

    fn publish(&self, ring: Ring) {
        *self.ring.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(ring);
    }
}

fn by_the_server(at_unix_ms: i64) -> Batch {
    Batch::new(Actor::new(Principal::System), Origin::System, at_unix_ms)
}

async fn commit(store: &Store, mut batch: Batch, op: IdentityOp) -> Result<(), ChangeError> {
    batch.push::<IdentityFamily>(op);
    match store.submit(DatabaseName::Global, batch).await {
        Ok(_) => Ok(()),
        Err(error) if error.nothing_persists() => Err(error.into()),
        Err(error) => Err(ChangeError::Unknown(error.into())),
    }
}

/// The keys `store` holds.
async fn stored(store: &Store) -> Result<Ring, ChangeError> {
    let rows: Vec<(u16, u32, i64, Option<i64>)> = store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT version, key_generation, created_at, stopped_at FROM bounce_keys
                     ORDER BY version",
                )?
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect()
        })
        .await?;
    let keys = rows
        .into_iter()
        .map(
            |(version, key_generation, created_at_unix_ms, stopped_at)| {
                Ok(BounceKeyShown {
                    version,
                    key_generation: KeyGeneration::new(key_generation)?,
                    created_at_unix_ms,
                    taken_until_unix_ms: stopped_at
                        .map(|at: i64| at.saturating_add(TAKEN_AFTER_MS)),
                })
            },
        )
        .collect::<Result<Vec<_>, ChangeError>>();
    let mut earlier = keys?;
    let signing = earlier.pop_if(|key| key.taken_until_unix_ms.is_none());
    Ok(Ring { earlier, signing })
}

impl From<BounceKeyRefusal> for ChangeError {
    fn from(refusal: BounceKeyRefusal) -> Self {
        Self::Refused(Refusal::BounceKey(refusal))
    }
}
