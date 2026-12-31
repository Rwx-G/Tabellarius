//! Signing in as a Sending identity (FR-47, AD-12): an application that has no
//! account, and one secret or more that open submission alone, from the
//! networks it is allowed.
//!
//! A right secret that opens nothing is refused as a wrong one is, and is
//! recorded: somebody has it where it is of no use. It waits in memory for the
//! next rows of the journal, whose commit would else tell by its time that the
//! secret is right.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use tabellarius_audit::{Action, AuditFamily, Target};
use tabellarius_crypto::{CredentialLabel, MAC_TAG_LEN};
use tabellarius_store::{Batch, DatabaseName, JournalRows, JournalTx, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::clock::HOUR_MS;
use tabellarius_types::id::{SendingCredentialId, SendingIdentityId};
use tabellarius_types::limits::{
    SENDING_CREDENTIALS_PER_IDENTITY_MAX, SENDING_REFUSALS_BYTES, SENDING_REFUSALS_PER_INTERVAL,
    SENDING_SIGN_IN_ROWS_PER_HOUR,
};
use tabellarius_types::peer::source_network;
use tabellarius_types::sending::SendingIdentityName;

use crate::grant::{Basis, HolderId};
use crate::journal::lock;
use crate::limiter::Who;
use crate::ops::{SENDING_CREDENTIALS, SENDING_SIGN_INS, id_of, number};
use crate::secret::{self, Kind, LabelRule, NewSecret};
use crate::{
    Auth, AuthError, AuthFamily, AuthOp, Authenticated, CreateSendingCredential, Holder,
    NotSignedIn, Password, Protocol, RehashSendingCredential, RevokeSendingCredential, Unavailable,
    refusal,
};

/// Whether a Sending identity signs in from where a client is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// It does.
    Admitted,
    /// It is suspended.
    Suspended,
    /// Its sources have not the address of the client.
    OtherSource,
}

/// What is told of a Sending identity whose sessions are to end.
pub type OnIdentityStop = Box<dyn Fn(SendingIdentityId) + Send + Sync>;

/// Where the Sending identities are looked up, from memory: asked twice in a
/// sign-in, it answers with what is so at each moment.
pub trait SendingIdentities: Send + Sync {
    /// The one that signs in as `login`, as it was typed.
    fn named(&self, login: &str) -> Option<SendingIdentityId>;

    /// Whether `id` signs in from `client`; none when it is gone.
    fn admits(&self, id: SendingIdentityId, client: IpAddr) -> Option<Admission>;

    /// Calls `told` with each one that is suspended or deleted, or whose
    /// sources change, from now on, once [`SendingIdentities::admits`] says so.
    fn on_stop(&self, told: OnIdentityStop);
}

/// What came of a right secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    SignedIn,
    OtherProtocol,
    Suspended,
    OtherSource,
}

// The rows an identity gets past those of its hour: `types::limits` counts them
// as as many again. A submission comes to any outcome but that of the other
// protocols, and each of those to that one alone.
const _: () = assert!(
    SENDING_CREDENTIALS_PER_IDENTITY_MAX * (Protocol::ALL.len() + Outcome::ALL.len())
        <= SENDING_SIGN_IN_ROWS_PER_HOUR,
    "the sign-ins of a Sending identity take more rows than are counted for it"
);

impl Outcome {
    const ALL: [Self; 4] = [
        Self::SignedIn,
        Self::OtherProtocol,
        Self::Suspended,
        Self::OtherSource,
    ];

    /// Its name in the journal, never given to another.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::SignedIn => "signed_in",
            Self::OtherProtocol => "other_protocol",
            Self::Suspended => "suspended",
            Self::OtherSource => "other_source",
        }
    }
}

/// The credentials of the Sending identities, as [`Kind`] of secrets.
pub(crate) struct Credentials;

impl Kind for Credentials {
    type Id = SendingCredentialId;
    type Holder = SendingIdentityId;

    const WHAT: &'static str = "the credential of a Sending identity";
    const LABEL: CredentialLabel = CredentialLabel::SendingCredential;
    const TABLE: &'static str = SENDING_CREDENTIALS;
    const HOLDER: &'static str = "identity";
    const SCOPES: &'static str = "0";

    fn rehash(
        id: SendingCredentialId,
        identity: SendingIdentityId,
        generation: u32,
        hash: [u8; MAC_TAG_LEN],
    ) -> AuthOp {
        AuthOp::RehashSendingCredential(RehashSendingCredential {
            id,
            identity,
            generation,
            hash,
        })
    }
}

/// A credential of a Sending identity in a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendingCredential {
    /// Its id.
    pub id: SendingCredentialId,
    /// Its label, which another one may have too.
    pub label: String,
    /// When it was created, UTC Unix milliseconds.
    pub created_at_unix_ms: i64,
    /// The last sign-in with it that the journal has, UTC Unix milliseconds.
    pub last_use_unix_ms: Option<i64>,
}

/// Why no credential was created.
#[derive(Debug, thiserror::Error)]
pub enum CreateSendingCredentialError {
    /// The label is refused.
    #[error(transparent)]
    Label(#[from] LabelRule),
    /// The identity has as many as it may.
    #[error(
        "the Sending identity has {SENDING_CREDENTIALS_PER_IDENTITY_MAX} credentials, the most it may have: revoke one first"
    )]
    TooMany,
    /// The server cannot; to be tried again later.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

impl From<StoreError> for CreateSendingCredentialError {
    fn from(error: StoreError) -> Self {
        match refusal(&error) {
            Some(AuthError::TooManySendingCredentials) => Self::TooMany,
            _ => Self::Unavailable(error.into()),
        }
    }
}

/// Why no credential was revoked.
#[derive(Debug, thiserror::Error)]
pub enum RevokeSendingCredentialError {
    /// The identity has none of that id.
    #[error("the Sending identity has no such credential")]
    NoneSuch,
    /// The server cannot; to be tried again later.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

impl From<StoreError> for RevokeSendingCredentialError {
    fn from(error: StoreError) -> Self {
        match refusal(&error) {
            Some(AuthError::SendingCredentialGone) => Self::NoneSuch,
            _ => Self::Unavailable(error.into()),
        }
    }
}

/// What came of the right secret of a credential.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Trace {
    pub(crate) identity: SendingIdentityId,
    pub(crate) credential: SendingCredentialId,
    pub(crate) outcome: Outcome,
    pub(crate) protocol: Protocol,
    /// The last client it came to that for, and when.
    pub(crate) peer: IpAddr,
    pub(crate) at_unix_ms: i64,
    /// How often it did.
    pub(crate) count: u64,
}

/// The rows that record `traces`.
pub(crate) fn rows_of(traces: Vec<Trace>) -> JournalRows {
    JournalRows::new::<AuthFamily>(SENDING_SIGN_INS, move |tx| {
        traces.iter().try_for_each(|trace| trace.record(tx))
    })
}

impl Trace {
    /// Counts it in the row its hour has for that, which shows the time and the
    /// address of the last one of its network. When its identity has no row
    /// left in this hour, that is the newest one of the credential, the outcome
    /// and the protocol.
    fn record(&self, tx: &JournalTx<'_>) -> Result<(), AuthError> {
        let &Self {
            identity,
            credential,
            outcome,
            protocol,
            peer,
            at_unix_ms,
            count,
        } = self;
        let count = i64::try_from(count).unwrap_or(i64::MAX);
        let hour = at_unix_ms.div_euclid(HOUR_MS) * HOUR_MS;
        // In one text, since the network of an address is told here alone.
        let rows: Option<(u32, Option<String>)> = tx.query_optional(
            "SELECT count(*), group_concat(id || ' ' || coalesce(peer, ''), ',')
                 FILTER (WHERE credential = ?4 AND outcome = ?5 AND protocol = ?6)
             FROM auth_sending_sign_ins WHERE at >= ?1 AND at < ?2 AND identity = ?3",
            (
                hour,
                hour.saturating_add(HOUR_MS),
                number(identity),
                number(credential),
                outcome.name(),
                protocol.name(),
            ),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let (of_identity, alike) = rows.unwrap_or_default();
        let network = source_network(peer);
        let alike: Vec<(i64, bool)> = alike
            .unwrap_or_default()
            .split(',')
            .filter_map(|row| {
                let (id, address) = row.split_once(' ')?;
                let is_of_network = address
                    .parse()
                    .is_ok_and(|address| source_network(address) == network);
                Some((id.parse().ok()?, is_of_network))
            })
            .collect();
        let its_own = alike.iter().find(|(_, is_its_own)| *is_its_own);
        let shared = || {
            let is_full = of_identity as usize >= SENDING_SIGN_IN_ROWS_PER_HOUR;
            alike.iter().max().filter(|_| is_full)
        };
        if let Some(&(id, _)) = its_own.or_else(shared) {
            tx.execute(
                "UPDATE auth_sending_sign_ins
                 SET count = count + ?4, at = max(at, ?2), peer = ?3
                 WHERE id = ?1",
                (id, at_unix_ms, peer.to_string(), count),
            )?;
        } else {
            tx.execute(
                "INSERT INTO auth_sending_sign_ins
                     (at, identity, credential, outcome, protocol, peer, count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                (
                    at_unix_ms,
                    number(identity),
                    number(credential),
                    outcome.name(),
                    protocol.name(),
                    peer.to_string(),
                    count,
                ),
            )?;
        }
        Ok(())
    }
}

// A vector that grows has room for up to twice what it holds.
const _: () = assert!(
    2 * SENDING_REFUSALS_PER_INTERVAL * size_of::<Trace>() <= SENDING_REFUSALS_BYTES,
    "the refusals of right secrets take more memory than their bound"
);

/// The right secrets refused since the last rows were written.
#[derive(Default)]
pub(crate) struct Refusals(Mutex<Vec<Trace>>);

impl Refusals {
    /// Counts `refused` with those of its network, or once there are
    /// [`SENDING_REFUSALS_PER_INTERVAL`] with any like it.
    pub(crate) fn count(&self, refused: Trace) {
        let mut traces = lock(&self.0);
        let of = |trace: &Trace| (trace.credential, trace.outcome, trace.protocol);
        let is_full = traces.len() >= SENDING_REFUSALS_PER_INTERVAL;
        let find = |any_network: bool| {
            traces.iter().position(|trace| {
                of(trace) == of(&refused)
                    && (any_network || source_network(trace.peer) == source_network(refused.peer))
            })
        };
        let found = find(false).or_else(|| is_full.then(|| find(true)).flatten());
        if let Some(index) = found {
            let count = traces[index].count.saturating_add(refused.count);
            traces[index] = Trace { count, ..refused };
        } else if !is_full {
            traces.push(refused);
        }
    }

    /// The rows of those counted so far, which are then forgotten; none without
    /// one.
    pub(crate) fn take(&self) -> Option<JournalRows> {
        let traces = std::mem::take(&mut *lock(&self.0));
        (!traces.is_empty()).then(|| rows_of(traces))
    }
}

impl Auth {
    /// What a right secret of `identity` opens to `client` through `protocol`;
    /// none when the identity is gone.
    fn outcome(
        &self,
        identity: SendingIdentityId,
        protocol: Protocol,
        client: IpAddr,
    ) -> Option<Outcome> {
        let admission = self.identities.admits(identity, client)?;
        Some(match (protocol, admission) {
            (Protocol::Submission, Admission::Admitted) => Outcome::SignedIn,
            (Protocol::Submission, Admission::Suspended) => Outcome::Suspended,
            (Protocol::Submission, Admission::OtherSource) => Outcome::OtherSource,
            _ => Outcome::OtherProtocol,
        })
    }

    /// Signs `identity` in with the credential `password` is. None when it is
    /// none that opens `protocol` to `client`, for any reason there is: it is
    /// then to be tried as the password of nobody, at the cost of one.
    pub(crate) async fn check_sending_credential(
        &self,
        store: &Store,
        identity: Option<SendingIdentityId>,
        password: &Password,
        protocol: Protocol,
        client: IpAddr,
        who: Who,
    ) -> Result<Option<Authenticated>, NotSignedIn> {
        let Some(secret) = password.app_password() else {
            return Ok(None);
        };
        // No identity has the id 0, and it is looked up all the same.
        let holder = identity.map_or(0, number);
        let found = secret::find::<Credentials>(store, holder, &secret).await?;
        let Some((identity, found)) = identity.zip(found) else {
            return Ok(None);
        };
        let at_unix_ms = store.wall_time_unix_ms()?;
        let trace = |outcome| Trace {
            identity,
            credential: found.id,
            outcome,
            protocol,
            peer: client,
            at_unix_ms,
            count: 1,
        };
        let refuse = |outcome: Option<Outcome>| {
            if let Some(outcome) = outcome {
                self.refusals.count(trace(outcome));
                self.failed.notify_one();
            }
            Ok(None)
        };
        match self.outcome(identity, protocol, client) {
            Some(Outcome::SignedIn) => {}
            refused => return refuse(refused),
        }
        if let Some((generation, hash)) = found.renewed {
            self.count_submission();
            secret::rehash::<Credentials>(store, identity, found.id, generation, hash).await;
        }
        let holder = HolderId::SendingIdentity(identity);
        let grant = self.grants.open(holder, Basis::SendingCredential(found.id));
        // It may have been revoked meanwhile, and the identity suspended,
        // changed or deleted.
        if !secret::is_there::<Credentials>(store, identity, found.id).await? {
            return Ok(None);
        }
        match self.outcome(identity, protocol, client) {
            Some(Outcome::SignedIn) => {}
            refused => return refuse(refused),
        }
        self.limiter.succeed(who, holder)?;
        let row = rows_of(vec![trace(Outcome::SignedIn)]);
        if let Err(error) = store.journal(DatabaseName::Global, row).await {
            tracing::error!(
                "a sign-in of Sending identity {identity} is not in the journal: {error}"
            );
        }
        Ok(Some(Authenticated {
            holder: Holder::SendingIdentity(identity),
            grant,
        }))
    }

    /// Creates a credential of `identity`, whose name is `name`. The caller sees to
    /// it that the identity stays there until this returns.
    pub async fn create_sending_credential(
        &self,
        store: &Arc<Store>,
        identity: SendingIdentityId,
        name: SendingIdentityName,
        typed_label: &str,
        actor: Actor,
        origin: Origin,
    ) -> Result<NewSecret<SendingCredentialId>, CreateSendingCredentialError> {
        let label = secret::label(typed_label)?;
        let (store, numbering) = (Arc::clone(store), Arc::clone(&self.numbering));
        self.changes
            .run(async move {
                // Held to the commit: two at once would take one id.
                let _turn = numbering.lock().await;
                let id = secret::next_id::<Credentials>(&store).await?;
                let (secret, generation, hash) = secret::draw::<Credentials>(&store, identity)?;
                let created_at_unix_ms = store.wall_time_unix_ms()?;
                let mut batch = Batch::new(actor, origin, created_at_unix_ms);
                batch.push::<AuthFamily>(AuthOp::CreateSendingCredential(
                    CreateSendingCredential {
                        id,
                        identity,
                        generation,
                        hash,
                        label: label.clone(),
                        created_at_unix_ms,
                    },
                ));
                batch.push::<AuditFamily>(tabellarius_audit::entry(
                    Action::SendingCredentialCreate { credential: id },
                    Target::SendingIdentity { id: identity, name },
                ));
                store.submit(DatabaseName::Global, batch).await?;
                Ok(NewSecret { id, label, secret })
            })
            .await?
    }

    /// The credentials of `identity`, in the order they were created in.
    pub async fn sending_credentials(
        &self,
        store: &Store,
        identity: SendingIdentityId,
    ) -> Result<Vec<SendingCredential>, StoreError> {
        let listed: Vec<Option<SendingCredential>> = store
            .read(DatabaseName::Global, move |connection| {
                connection
                    .prepare(
                        "SELECT id, label, created_at,
                                (SELECT max(at) FROM auth_sending_sign_ins
                                 WHERE credential = auth_sending_credentials.id AND outcome = ?2)
                         FROM auth_sending_credentials WHERE identity = ?1 ORDER BY id",
                    )?
                    .query_map((number(identity), Outcome::SignedIn.name()), |row| {
                        let Some(id) = id_of(row.get(0)?) else {
                            return Ok(None);
                        };
                        Ok(Some(SendingCredential {
                            id,
                            label: row.get(1)?,
                            created_at_unix_ms: row.get(2)?,
                            last_use_unix_ms: row.get(3)?,
                        }))
                    })?
                    .collect()
            })
            .await?;
        Ok(listed.into_iter().flatten().collect())
    }

    /// Revokes the credential `id` of `identity`, whose name is `name`: nothing
    /// signs in with it any more, and the sessions it opened end.
    pub async fn revoke_sending_credential(
        &self,
        store: &Arc<Store>,
        identity: SendingIdentityId,
        name: SendingIdentityName,
        id: SendingCredentialId,
        actor: Actor,
        origin: Origin,
    ) -> Result<(), RevokeSendingCredentialError> {
        let mut batch = Batch::new(actor, origin, store.wall_time_unix_ms()?);
        batch.push::<AuthFamily>(AuthOp::RevokeSendingCredential(RevokeSendingCredential {
            id,
            identity,
        }));
        batch.push::<AuditFamily>(tabellarius_audit::entry(
            Action::SendingCredentialRevoke { credential: id },
            Target::SendingIdentity { id: identity, name },
        ));
        let (store, grants) = (Arc::clone(store), self.grants.clone());
        self.changes
            .run(async move {
                let revoked = store.submit(DatabaseName::Global, batch).await;
                // Also when it is not known whether it was committed.
                if !matches!(&revoked, Err(error) if error.nothing_persists()) {
                    grants.end_sending_credential(identity, id);
                }
                revoked?;
                Ok(())
            })
            .await?
    }
}
