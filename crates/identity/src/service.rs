//! The Sending identities of a running server: loaded, read, changed.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::{Arc, PoisonError, RwLock};

use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, AuditFamily, Target};
use tabellarius_auth::{
    Admission, Auth, AuthFamily, AuthOp, CreateSendingCredentialError, NewSecret, OnIdentityStop,
    RevokeSendingCredentialError, RevokeSendingCredentials, SendingCredential, SendingIdentities,
};
use tabellarius_crypto::CryptoError;
use tabellarius_directory::Changed;
use tabellarius_store::{
    Batch, DatabaseName, IntentIdError, IntentStart, OpFailure, Store, StoreError,
};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::id::{AllocatedId, SendingCredentialId, SendingIdentityId};
use tabellarius_types::sending::{
    AllowedSender, SendingIdentityName, SendingIdentityType, SendingLimits, SourceNetwork,
};

use crate::changes::Changes;
use crate::load::{self, LoadError};
use crate::ops::IDENTITIES;
use crate::suppression::remove_deleted_list;
use crate::suppression_ops::intent_id;
use crate::{
    Attributes, ChangeIdentity, CreateIdentity, IdentityError, IdentityFamily, IdentityOp,
    OfIdentity, Refusal, RemoveSuppressionList, SendingIdentity, Snapshot, SuppressionError,
};

/// The limits somebody asks for; the others stay as they are, or are those of a
/// new identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsAsked {
    /// Recipients in a minute.
    pub per_minute: Option<u32>,
    /// Recipients in an hour.
    pub per_hour: Option<u32>,
    /// Recipients in a day.
    pub per_day: Option<u32>,
    /// Recipients of one message.
    pub per_message: Option<u32>,
    /// How long mail waits in the queue before it is given up, in seconds.
    pub queue_expiry_seconds: Option<u32>,
}

impl LimitsAsked {
    fn over(self, limits: SendingLimits) -> SendingLimits {
        SendingLimits {
            per_minute: self.per_minute.unwrap_or(limits.per_minute),
            per_hour: self.per_hour.unwrap_or(limits.per_hour),
            per_day: self.per_day.unwrap_or(limits.per_day),
            per_message: self.per_message.unwrap_or(limits.per_message),
            queue_expiry_seconds: self
                .queue_expiry_seconds
                .unwrap_or(limits.queue_expiry_seconds),
        }
    }
}

/// A Sending identity to create.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewIdentity {
    /// Its name.
    pub name: SendingIdentityName,
    /// Its type.
    pub kind: SendingIdentityType,
    /// What it may send as.
    pub senders: BTreeSet<AllowedSender>,
    /// Where it signs in from; everywhere without one.
    pub sources: BTreeSet<SourceNetwork>,
    /// Its limits.
    pub limits: LimitsAsked,
}

/// What to replace of a Sending identity; what is not there stays as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Replacement {
    /// All it may send as from now on.
    pub senders: Option<BTreeSet<AllowedSender>>,
    /// All it signs in from: everywhere when that is nothing.
    pub sources: Option<BTreeSet<SourceNetwork>>,
    /// Its limits.
    pub limits: LimitsAsked,
}

/// Why nothing was changed.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    /// The change is refused.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// The change was not committed.
    #[error("the change was not stored: {0}")]
    Store(#[source] StoreError),
    /// The commit failed when the change may be stored: the next start tells.
    /// What it stops is stopped until then.
    #[error("it is not known whether the change was stored: {0}")]
    Unknown(#[source] Box<StoreError>),
    /// A stored row is refused by this build.
    #[error("a stored DKIM key is refused: {0}")]
    Row(String),
    /// A DKIM key could not be made, or not be used.
    #[error("the cryptographic library failed: {0}")]
    Crypto(#[from] CryptoError),
    /// The Suppression list cannot be read.
    #[error(transparent)]
    Suppression(Box<SuppressionError>),
    /// No flow can have the id of the deletion.
    #[error("the flow of the deletion cannot be named: {0}")]
    Intent(#[from] IntentIdError),
    /// The task making the change died; whether it was committed is not known
    /// here.
    #[error("the change did not come to its end")]
    Died,
}

impl From<StoreError> for ChangeError {
    fn from(error: StoreError) -> Self {
        if let StoreError::OpFailed {
            source: OpFailure::Prepare(source),
            ..
        } = &error
            && let Some(IdentityError::Refused(refusal)) = source.downcast_ref()
        {
            return Self::Refused(refusal.clone());
        }
        Self::Store(error)
    }
}

/// Why no credential was created or revoked.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError<E> {
    /// There is no such identity, or the task making the change died.
    #[error(transparent)]
    Identity(#[from] ChangeError),
    /// What `auth` says.
    #[error(transparent)]
    Auth(E),
}

/// The Sending identities of a running server.
pub struct Identities {
    state: Arc<State>,
    changes: Changes,
}

pub(crate) struct State {
    snapshot: RwLock<Arc<Snapshot>>,
    /// Held from the reading of a snapshot to the publication of the one after
    /// it, and while a credential is created: no identity goes meanwhile. What
    /// records a failure shares it with others that do.
    pub(crate) turn: tokio::sync::RwLock<()>,
    on_stop: RwLock<Vec<OnIdentityStop>>,
}

/// What a change is made with.
pub(crate) struct By {
    pub(crate) actor: Actor,
    pub(crate) at_unix_ms: i64,
}

impl Identities {
    /// Loads what `store` holds of the Sending identities. Called once, before
    /// any service starts.
    pub async fn load(store: &Store) -> Result<Self, LoadError> {
        Ok(Self {
            state: Arc::new(State {
                snapshot: RwLock::new(Arc::new(load::snapshot(store).await?)),
                turn: tokio::sync::RwLock::new(()),
                on_stop: RwLock::default(),
            }),
            changes: Changes::default(),
        })
    }

    pub(crate) fn changes(&self) -> &Changes {
        &self.changes
    }

    pub(crate) fn state(&self) -> &Arc<State> {
        &self.state
    }

    /// The Sending identities now.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.state.snapshot()
    }

    /// Creates `new`, on behalf of `actor`, at `at_unix_ms` (UTC Unix
    /// milliseconds). It is there before this returns, and has no credential.
    ///
    /// The change goes to its end whether or not this future is still polled,
    /// so nothing committed stays unpublished; so do the changes below.
    /// [`Identities::finish`] waits for those left that way.
    pub async fn create(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        new: NewIdentity,
    ) -> Result<Arc<SendingIdentity>, ChangeError> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        self.changes
            .to_its_end(async move {
                let _turn = state.turn.write().await;
                let id = next_id(&store).await?;
                let identity = Arc::new(SendingIdentity {
                    name: new.name,
                    kind: new.kind,
                    is_suspended: false,
                    attributes: Attributes {
                        senders: new.senders,
                        sources: new.sources,
                        limits: new.limits.over(SendingLimits::default()),
                    },
                    created_at_unix_ms: at_unix_ms,
                });
                let op = IdentityOp::Create(CreateIdentity {
                    id,
                    name: identity.name.clone(),
                    kind: identity.kind,
                    attributes: identity.attributes.clone(),
                    created_at_unix_ms: at_unix_ms,
                });
                let batch = Batch::new(actor, Origin::Administrator, at_unix_ms);
                let action = Action::SendingIdentityCreate {
                    new: identity.described(),
                };
                let target = target(id, &identity);
                let committed = commit(&store, batch, op, action, target).await;
                state.settle(id, Some(Arc::clone(&identity)), committed)?;
                Ok(identity)
            })
            .await
            .unwrap_or(Err(ChangeError::Died))
    }

    /// Replaces of the identity `name` what `replacement` has. Gives it as it
    /// is then, and whether anything had to be done. Its sessions end when its
    /// sources change.
    pub async fn change(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        name: SendingIdentityName,
        replacement: Replacement,
    ) -> Result<(Arc<SendingIdentity>, Changed), ChangeError> {
        self.alter(store, By { actor, at_unix_ms }, name, move |id, before| {
            let mut after = SendingIdentity::clone(before);
            let attributes = &mut after.attributes;
            if let Some(senders) = replacement.senders {
                attributes.senders = senders;
            }
            if let Some(sources) = replacement.sources {
                attributes.sources = sources;
            }
            attributes.limits = replacement.limits.over(attributes.limits);
            let op = IdentityOp::Change(ChangeIdentity {
                id,
                attributes: attributes.clone(),
            });
            let action = Action::SendingIdentityChange {
                old: before.described(),
                new: after.described(),
            };
            (after, op, action)
        })
        .await
    }

    /// Suspends the identity `name`: it signs in nowhere, its sessions end, and
    /// it keeps its credentials.
    pub async fn suspend(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        name: SendingIdentityName,
    ) -> Result<Changed, ChangeError> {
        self.set_suspended(store, By { actor, at_unix_ms }, name, true)
            .await
    }

    /// Resumes the identity `name`: its credentials work again.
    pub async fn resume(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        name: SendingIdentityName,
    ) -> Result<Changed, ChangeError> {
        self.set_suspended(store, By { actor, at_unix_ms }, name, false)
            .await
    }

    async fn set_suspended(
        &self,
        store: &Arc<Store>,
        by: By,
        name: SendingIdentityName,
        is_suspended: bool,
    ) -> Result<Changed, ChangeError> {
        self.alter(store, by, name, move |id, before| {
            let after = SendingIdentity {
                is_suspended,
                ..SendingIdentity::clone(before)
            };
            let of = OfIdentity { id };
            if is_suspended {
                (
                    after,
                    IdentityOp::Suspend(of),
                    Action::SendingIdentitySuspend,
                )
            } else {
                (after, IdentityOp::Resume(of), Action::SendingIdentityResume)
            }
        })
        .await
        .map(|(_, changed)| changed)
    }

    /// Commits what `decide` makes of the identity `name`, unless that is what
    /// it is already, and publishes it.
    async fn alter(
        &self,
        store: &Arc<Store>,
        by: By,
        name: SendingIdentityName,
        decide: impl FnOnce(
            SendingIdentityId,
            &Arc<SendingIdentity>,
        ) -> (SendingIdentity, IdentityOp, Action)
        + Send
        + 'static,
    ) -> Result<(Arc<SendingIdentity>, Changed), ChangeError> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        self.changes
            .to_its_end(async move {
                let _turn = state.turn.write().await;
                let (id, before) = state.named(&name)?;
                let (after, op, action) = decide(id, &before);
                if after == *before {
                    return Ok((before, Changed::AsItWas));
                }
                let after = Arc::new(after);
                let batch = Batch::new(by.actor, Origin::Administrator, by.at_unix_ms);
                let committed = commit(&store, batch, op, action, target(id, &after)).await;
                state.settle(id, Some(Arc::clone(&after)), committed)?;
                Ok((after, Changed::Made))
            })
            .await
            .unwrap_or(Err(ChangeError::Died))
    }

    /// Deletes the identity `name` with all its credentials, in one batch. Its
    /// sessions end, and its name is free. Its Suppression list counts no more
    /// and goes right after; when that fails, [`remove_deleted_lists`] does it.
    ///
    /// [`remove_deleted_lists`]: crate::remove_deleted_lists
    pub async fn delete(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        name: SendingIdentityName,
    ) -> Result<(), ChangeError> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        self.changes.to_its_end(async move {
            let turn = state.turn.write().await;
            let (id, before) = state.named(&name)?;
            let mut batch = Batch::new(actor, Origin::Administrator, at_unix_ms);
            let credentials = RevokeSendingCredentials { identity: id };
            batch.push::<AuthFamily>(AuthOp::RevokeSendingCredentials(credentials));
            let action = Action::SendingIdentityDelete {
                old: before.described(),
            };
            let (of, intent) = (OfIdentity { id }, intent_id(id)?);
            let batch = with_entry(batch, IdentityOp::Delete(of), action, target(id, &before));
            let started = store
                .start_owned::<RemoveSuppressionList>(intent.clone(), &of, batch)
                .await;
            let committed = match started {
                Ok(IntentStart::Started(_)) => Ok(()),
                // An id is never given again, and its flow starts with the end
                // of its identity.
                Ok(IntentStart::Existing(_)) => return Err(Refusal::NoneSuch { name }.into()),
                Err(error) => Err(error),
            };
            state.settle(id, None, committed)?;
            drop(turn);
            if let Err(error) = remove_deleted_list(&store, &intent).await {
                tracing::error!(
                    "the Suppression list of the deleted Sending identity {id} stays for now, and its removal is tried again: {error}"
                );
            }
            Ok(())
        })
        .await
        .unwrap_or(Err(ChangeError::Died))
    }

    /// Creates a credential of the identity `name`, which `auth` signs in with
    /// from then on. A suspended one gets it too, for when it is resumed.
    pub async fn create_credential(
        &self,
        auth: &Arc<Auth>,
        store: &Arc<Store>,
        actor: Actor,
        name: SendingIdentityName,
        label: String,
    ) -> Result<NewSecret<SendingCredentialId>, CredentialError<CreateSendingCredentialError>> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        let auth = Arc::clone(auth);
        self.changes
            .to_its_end(async move {
                let _turn = state.turn.write().await;
                let (id, _) = state.named(&name).map_err(ChangeError::from)?;
                let origin = Origin::Administrator;
                auth.create_sending_credential(&store, id, name, &label, actor, origin)
                    .await
                    .map_err(CredentialError::Auth)
            })
            .await
            .unwrap_or(Err(ChangeError::Died.into()))
    }

    /// Revokes the credential `credential` of the identity `name`: the sessions
    /// it opened end.
    pub async fn revoke_credential(
        &self,
        auth: &Arc<Auth>,
        store: &Arc<Store>,
        actor: Actor,
        name: SendingIdentityName,
        credential: SendingCredentialId,
    ) -> Result<(), CredentialError<RevokeSendingCredentialError>> {
        let (state, store) = (Arc::clone(&self.state), Arc::clone(store));
        let auth = Arc::clone(auth);
        self.changes
            .to_its_end(async move {
                let _turn = state.turn.write().await;
                let (id, _) = state.named(&name).map_err(ChangeError::from)?;
                let origin = Origin::Administrator;
                auth.revoke_sending_credential(&store, id, name, credential, actor, origin)
                    .await
                    .map_err(CredentialError::Auth)
            })
            .await
            .unwrap_or(Err(ChangeError::Died.into()))
    }

    /// The credentials of the identity `name`, in the order they were created
    /// in.
    pub async fn credentials(
        &self,
        auth: &Auth,
        store: &Store,
        name: &SendingIdentityName,
    ) -> Result<Vec<SendingCredential>, ChangeError> {
        let (id, _) = self.state.named(name)?;
        Ok(auth.sending_credentials(store, id).await?)
    }

    /// Waits for the changes whose caller went away. Afterwards nothing here
    /// holds the store, provided no caller is left to start another. The
    /// changes of credentials go on in [`Auth`], which is to finish after this.
    pub async fn finish(&self) {
        self.changes.finish().await;
    }
}

impl SendingIdentities for Identities {
    fn named(&self, login: &str) -> Option<SendingIdentityId> {
        let name = SendingIdentityName::parse_typed(login).ok()?;
        self.snapshot().named(&name).map(|(id, _)| id)
    }

    fn admits(&self, id: SendingIdentityId, client: IpAddr) -> Option<Admission> {
        self.snapshot()
            .get(id)
            .map(|identity| identity.admits(client))
    }

    /// The other changes wait while `told` runs, so it does nothing long.
    fn on_stop(&self, told: OnIdentityStop) {
        self.state
            .on_stop
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(told);
    }
}

impl State {
    fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshot.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn named(
        &self,
        name: &SendingIdentityName,
    ) -> Result<(SendingIdentityId, Arc<SendingIdentity>), Refusal> {
        let snapshot = self.snapshot();
        let found = snapshot.named(name);
        found
            .map(|(id, identity)| (id, Arc::clone(identity)))
            .ok_or_else(|| Refusal::NoneSuch { name: name.clone() })
    }

    /// Has `id` be `after`, or be gone, once that is `committed`, and tells of
    /// it when what it was may have let in what `after` does not. When it is
    /// not known whether it is stored, one that is suspended or deleted is so
    /// all the same, and any other change is told of alone. The caller holds
    /// the turn.
    fn settle(
        &self,
        id: SendingIdentityId,
        after: Option<Arc<SendingIdentity>>,
        committed: Result<(), StoreError>,
    ) -> Result<(), ChangeError> {
        let outcome = match committed {
            Err(error) if error.nothing_persists() => return Err(error.into()),
            Err(error) => Err(ChangeError::Unknown(error.into())),
            Ok(()) => Ok(()),
        };
        let mut snapshot = Snapshot::clone(&self.snapshot());
        let before = match &after {
            Some(after) => snapshot.identities.insert(id, Arc::clone(after)),
            None => snapshot.identities.remove(&id),
        };
        let is_shut = |identity: Option<&Arc<SendingIdentity>>| {
            identity.is_none_or(|identity| identity.is_suspended)
        };
        if outcome.is_ok() || (is_shut(after.as_ref()) && !is_shut(before.as_ref())) {
            *self
                .snapshot
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
        }
        let goes_on = |before: &SendingIdentity| {
            after.as_ref().is_some_and(|after| {
                !after.is_suspended && after.attributes.sources == before.attributes.sources
            })
        };
        if before.is_some_and(|before| !goes_on(&before)) {
            let on_stop = self.on_stop.read().unwrap_or_else(PoisonError::into_inner);
            for told in on_stop.iter() {
                told(id);
            }
        }
        outcome
    }
}

pub(crate) fn target(id: SendingIdentityId, identity: &SendingIdentity) -> Target {
    Target::SendingIdentity {
        id,
        name: identity.name.clone(),
    }
}

/// `batch` with `op` and its entry.
fn with_entry(mut batch: Batch, op: IdentityOp, action: Action, target: Target) -> Batch {
    batch.push::<IdentityFamily>(op);
    batch.push::<AuditFamily>(tabellarius_audit::entry(action, target));
    batch
}

/// Commits `op` in `batch`, with its entry.
async fn commit(
    store: &Store,
    batch: Batch,
    op: IdentityOp,
    action: Action,
    target: Target,
) -> Result<(), StoreError> {
    let batch = with_entry(batch, op, action, target);
    store.submit(DatabaseName::Global, batch).await.map(drop)
}

/// The id of the next identity. The writer refuses to create it with another.
async fn next_id(store: &Store) -> Result<SendingIdentityId, StoreError> {
    let last = last_id(store, IDENTITIES).await?;
    // Past the last id, the allocation in the writer says there is none.
    Ok(SendingIdentityId::from_allocated(
        NonZeroU64::MIN.saturating_add(last),
    ))
}

/// The last id `table` ever had, 0 before the first.
pub(crate) async fn last_id(store: &Store, table: &'static str) -> Result<u64, StoreError> {
    let last: i64 = store
        .read(DatabaseName::Global, move |connection| {
            connection.query_row(
                "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = ?1",
                [table],
                |row| row.get(0),
            )
        })
        .await?;
    Ok(u64::try_from(last).unwrap_or(0))
}
