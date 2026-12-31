//! App passwords: a secret drawn for one device, which opens the protocols it
//! was made for and nothing else, and can be taken back alone (AD-12).

use std::fmt;
use std::sync::Arc;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tabellarius_audit::{Action, AppPasswordNamed, AuditFamily, Target};
use tabellarius_crypto::{CredentialLabel, MAC_TAG_LEN};
use tabellarius_directory::AccountState;
use tabellarius_store::{Batch, DatabaseName, JournalRows, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AccountId, AppPasswordId};
use tabellarius_types::limits::{APP_PASSWORD_USE_WRITTEN_EVERY, APP_PASSWORDS_PER_ACCOUNT_MAX};

use crate::accounts::Principal;
use crate::grant::{Basis, HolderId};
use crate::limiter::Who;
use crate::ops::{APP_PASSWORD_USES, APP_PASSWORDS, id_of, number};
use crate::secret::{self, Kind, LabelRule, NewSecret};
use crate::{
    Auth, AuthError, AuthFamily, AuthOp, Authenticated, CreateAppPassword, NotSignedIn, Password,
    PrincipalType, Protocol, RehashAppPassword, RevokeAppPassword, Unavailable, refusal,
};

/// The protocols an App password opens, at least one. One that is added to
/// [`Protocol`] later is in none that exists.
///
/// ```
/// use tabellarius_auth::{Protocol, Scopes};
///
/// let scopes = Scopes::new([Protocol::Imap]).expect("one at least");
/// assert!(scopes.contains(Protocol::Imap) && !scopes.contains(Protocol::Dav));
/// assert!(Scopes::new([]).is_none());
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scopes(u32);

impl Scopes {
    /// The scopes that open `protocols`; none when there is none.
    pub fn new(protocols: impl IntoIterator<Item = Protocol>) -> Option<Self> {
        let bits = protocols
            .into_iter()
            .fold(0, |bits, protocol| bits | protocol.bit());
        (bits != 0).then_some(Self(bits))
    }

    /// The scope that opens `protocol`.
    pub fn of(protocol: Protocol) -> Self {
        Self(protocol.bit())
    }

    /// What a row holds: a bit no protocol of this build has opens nothing.
    fn stored(bits: u32) -> Self {
        Self(bits)
    }

    pub(crate) fn bits(self) -> u32 {
        self.0
    }

    /// Whether they open `protocol`.
    pub fn contains(self, protocol: Protocol) -> bool {
        self.0 & protocol.bit() != 0
    }

    /// The protocols they open.
    pub fn protocols(self) -> impl Iterator<Item = Protocol> {
        Protocol::ALL
            .into_iter()
            .filter(move |&protocol| self.contains(protocol))
    }
}

impl fmt::Debug for Scopes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_set().entries(self.protocols()).finish()
    }
}

impl Serialize for Scopes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.0)
    }
}

impl<'de> Deserialize<'de> for Scopes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bits = u32::deserialize(deserializer)?;
        Self::new(Self(bits).protocols())
            .filter(|known| known.0 == bits)
            .ok_or_else(|| D::Error::custom(format_args!("{bits:#x} is no set of scopes")))
    }
}

/// An App password that was just created.
pub type NewAppPassword = NewSecret<AppPasswordId>;

/// The App passwords, as [`Kind`] of secrets.
pub(crate) struct AppPasswords;

impl Kind for AppPasswords {
    type Id = AppPasswordId;
    type Holder = AccountId;

    const WHAT: &'static str = "App password";
    const LABEL: CredentialLabel = CredentialLabel::AppPassword;
    const TABLE: &'static str = APP_PASSWORDS;
    const HOLDER: &'static str = "account";
    const SCOPES: &'static str = "scopes";

    fn rehash(
        id: AppPasswordId,
        account: AccountId,
        generation: u32,
        hash: [u8; MAC_TAG_LEN],
    ) -> AuthOp {
        AuthOp::RehashAppPassword(RehashAppPassword {
            id,
            account,
            generation,
            hash,
        })
    }
}

/// An App password in a list.
#[derive(Clone, PartialEq, Eq)]
pub struct AppPassword {
    /// Its id.
    pub id: AppPasswordId,
    /// Its label, which another one may have too.
    pub label: String,
    /// What it opens.
    pub scopes: Scopes,
    /// When it was created, UTC Unix milliseconds.
    pub created_at_unix_ms: i64,
    /// Its last use, late by [`APP_PASSWORD_USE_WRITTEN_EVERY`] at most and
    /// what the journal takes to be written; none when it was never used.
    pub last_use: Option<LastUse>,
}

/// Shows what an audit entry does: a label says something of its holder.
impl fmt::Debug for AppPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppPassword")
            .field("id", &self.id)
            .field("scopes", &self.scopes)
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("last_use", &self.last_use)
            .finish_non_exhaustive()
    }
}

/// The last use of an App password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastUse {
    /// When, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// The name of the protocol it signed in through.
    pub protocol: String,
}

/// Why no App password was created.
#[derive(Debug, thiserror::Error)]
pub enum CreateAppPasswordError {
    /// There is no such account.
    #[error("there is no such account")]
    NoAccount,
    /// The account is closed.
    #[error("the account is closed: undelete it first")]
    Closed,
    /// The account signs in on the web alone.
    #[error("the account of an Administrator has no App passwords")]
    NotForAdministrators,
    /// The label is refused.
    #[error(transparent)]
    Label(#[from] LabelRule),
    /// The account has as many as it may.
    #[error(
        "the account has {APP_PASSWORDS_PER_ACCOUNT_MAX} App passwords, the most it may have: revoke one first"
    )]
    TooMany,
    /// The server cannot; to be tried again later.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

impl From<StoreError> for CreateAppPasswordError {
    fn from(error: StoreError) -> Self {
        match refusal(&error) {
            Some(AuthError::TooManyAppPasswords) => Self::TooMany,
            _ => Self::Unavailable(error.into()),
        }
    }
}

/// Why no App password was revoked.
#[derive(Debug, thiserror::Error)]
pub enum RevokeAppPasswordError {
    /// The account has none of that id.
    #[error("the account has no such App password")]
    NoneSuch,
    /// The server cannot; to be tried again later.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

impl From<StoreError> for RevokeAppPasswordError {
    fn from(error: StoreError) -> Self {
        match refusal(&error) {
            Some(AuthError::AppPasswordGone) => Self::NoneSuch,
            _ => Self::Unavailable(error.into()),
        }
    }
}

/// What `id` of `account` opens; none when the account has no such App
/// password.
async fn scopes_of(
    store: &Store,
    account: AccountId,
    id: AppPasswordId,
) -> Result<Option<Scopes>, StoreError> {
    store
        .read(DatabaseName::Global, move |connection| {
            let mut select = connection
                .prepare("SELECT scopes FROM auth_app_passwords WHERE id = ?1 AND account = ?2")?;
            let mut rows = select.query((number(id), number(account)))?;
            rows.next()?
                .map(|row| row.get(0).map(Scopes::stored))
                .transpose()
        })
        .await
}

/// Records the last use of `id`, unless one was written a moment ago.
pub(crate) fn used(id: AppPasswordId, protocol: Protocol, at_unix_ms: i64) -> JournalRows {
    let every = milliseconds(APP_PASSWORD_USE_WRITTEN_EVERY);
    JournalRows::new::<AuthFamily>(APP_PASSWORD_USES, move |tx| {
        // One from later was written while the clock was ahead, and would stay
        // until then.
        tx.execute(
            "INSERT INTO auth_app_password_uses (app_password, at, protocol)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (app_password) DO UPDATE SET
                 at = excluded.at, protocol = excluded.protocol
             WHERE auth_app_password_uses.at <= ?4 OR auth_app_password_uses.at > excluded.at",
            (
                number(id),
                at_unix_ms,
                protocol.name(),
                at_unix_ms.saturating_sub(every),
            ),
        )?;
        Ok(())
    })
}

/// Deletes the last uses whose App password is gone. A sign-in under way can
/// write one after the revocation, so the prune looks for them again.
pub(crate) async fn forget_uses(store: &Store) -> Result<(), StoreError> {
    let left: Vec<i64> = store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT app_password FROM auth_app_password_uses
                     WHERE app_password NOT IN (SELECT id FROM auth_app_passwords)",
                )?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await?;
    if left.is_empty() {
        return Ok(());
    }
    // An id is never given again, so none of them comes back meanwhile.
    let rows =
        JournalRows::new::<AuthFamily>(APP_PASSWORD_USES, move |tx| -> Result<_, AuthError> {
            for id in left {
                tx.execute(
                    "DELETE FROM auth_app_password_uses WHERE app_password = ?1",
                    [id],
                )?;
            }
            Ok(())
        });
    store.journal(DatabaseName::Global, rows).await
}

impl Auth {
    /// Signs `principal` in with the App password `password` is. None when it
    /// is none that opens `protocol`, for any reason there is: it is then to
    /// be tried as the password of the account, at the cost of one. No failure
    /// limits it, but the number of the sign-ins that succeeded does.
    pub(crate) async fn check_app_password(
        &self,
        store: &Store,
        principal: Option<Principal>,
        password: &Password,
        protocol: Protocol,
        who: Who,
    ) -> Result<Option<Authenticated>, NotSignedIn> {
        let Some(secret) = password.app_password() else {
            return Ok(None);
        };
        // No account has the id 0, and it is looked up all the same.
        let account = principal.map_or(0, |principal| number(principal.account));
        let Some(found) = secret::find::<AppPasswords>(store, account, &secret).await? else {
            return Ok(None);
        };
        let scopes = Scopes::stored(found.scopes);
        let opens = |principal: &Principal| principal.may_use_app_password(protocol, scopes);
        let Some(account) = principal.filter(opens).map(|principal| principal.account) else {
            return Ok(None);
        };
        if let Some((generation, hash)) = found.renewed {
            self.count_submission();
            secret::rehash::<AppPasswords>(store, account, found.id, generation, hash).await;
        }
        let holder = HolderId::Account(account);
        let grant = self.grants.open(holder, Basis::AppPassword(found.id));
        // It may have been revoked meanwhile, and the account suspended or
        // closed.
        if !secret::is_there::<AppPasswords>(store, account, found.id).await? {
            return Ok(None);
        }
        let Some(principal) = self.accounts.of(account).filter(opens) else {
            return Ok(None);
        };
        // Before anything is written: no hash slows down a client that signs
        // in again and again.
        self.limiter.succeed(who, holder)?;
        let row = used(found.id, protocol, store.wall_time_unix_ms()?);
        if let Err(error) = store.journal(DatabaseName::Global, row).await {
            tracing::error!("the last use of an App password is not in the journal: {error}");
        }
        Ok(Some(Authenticated {
            holder: principal.into(),
            grant,
        }))
    }

    /// Creates an App password of `account` that opens `scopes`. Its label
    /// tells it from the others for the holder. A suspended account gets one
    /// too, which signs in once the account is active again.
    pub async fn create_app_password(
        &self,
        store: &Arc<Store>,
        account: AccountId,
        typed_label: &str,
        scopes: Scopes,
        actor: Actor,
        origin: Origin,
    ) -> Result<NewAppPassword, CreateAppPasswordError> {
        let label = secret::label(typed_label)?;
        let found = self
            .accounts
            .of(account)
            .ok_or(CreateAppPasswordError::NoAccount)?;
        if found.state == AccountState::Closed {
            return Err(CreateAppPasswordError::Closed);
        }
        if found.principal != PrincipalType::User {
            return Err(CreateAppPasswordError::NotForAdministrators);
        }
        let (store, numbering) = (Arc::clone(store), Arc::clone(&self.numbering));
        self.changes
            .run(async move {
                // Held to the commit: two at once would take one id.
                let _turn = numbering.lock().await;
                let id = secret::next_id::<AppPasswords>(&store).await?;
                create(&store, id, account, label, scopes, actor, origin).await
            })
            .await?
    }

    /// The App passwords of `account`, in the order they were created in.
    pub async fn app_passwords(
        &self,
        store: &Store,
        account: AccountId,
    ) -> Result<Vec<AppPassword>, StoreError> {
        let listed: Vec<Option<AppPassword>> = store
            .read(DatabaseName::Global, move |connection| {
                connection
                    .prepare(
                        "SELECT id, label, scopes, created_at, at, protocol
                         FROM auth_app_passwords
                         LEFT JOIN auth_app_password_uses ON app_password = id
                         WHERE account = ?1 ORDER BY id",
                    )?
                    .query_map([number(account)], |row| {
                        let Some(id) = id_of(row.get(0)?) else {
                            return Ok(None);
                        };
                        let used_at: Option<i64> = row.get(4)?;
                        Ok(Some(AppPassword {
                            id,
                            label: row.get(1)?,
                            scopes: Scopes::stored(row.get(2)?),
                            created_at_unix_ms: row.get(3)?,
                            last_use: match used_at {
                                Some(at_unix_ms) => Some(LastUse {
                                    at_unix_ms,
                                    protocol: row.get(5)?,
                                }),
                                None => None,
                            },
                        }))
                    })?
                    .collect()
            })
            .await?;
        Ok(listed.into_iter().flatten().collect())
    }

    /// Revokes the App password `id` of `account`: nothing signs in with it
    /// any more, and the sessions it opened end.
    pub async fn revoke_app_password(
        &self,
        store: &Arc<Store>,
        account: AccountId,
        id: AppPasswordId,
        actor: Actor,
        origin: Origin,
    ) -> Result<(), RevokeAppPasswordError> {
        let scopes = scopes_of(store, account, id).await?;
        let scopes = scopes.ok_or(RevokeAppPasswordError::NoneSuch)?;
        let mut batch = Batch::new(actor, origin, store.wall_time_unix_ms()?);
        batch.push::<AuthFamily>(AuthOp::RevokeAppPassword(RevokeAppPassword { id, account }));
        batch.push::<AuditFamily>(tabellarius_audit::entry(
            Action::AccountAppPasswordRevoke {
                app_password: named(id, scopes),
            },
            Target::Account(account),
        ));
        let (store, grants) = (Arc::clone(store), self.grants.clone());
        self.changes
            .run(async move {
                let revoked = store.submit(DatabaseName::Global, batch).await;
                // Also when it is not known whether it was committed.
                if !matches!(&revoked, Err(error) if error.nothing_persists()) {
                    grants.end_app_password(account, id);
                }
                revoked?;
                if let Err(error) = forget_uses(&store).await {
                    tracing::warn!(
                        "the last use of a revoked App password stays until the next prune: {error}"
                    );
                }
                Ok(())
            })
            .await?
    }
}

async fn create(
    store: &Store,
    id: AppPasswordId,
    account: AccountId,
    label: String,
    scopes: Scopes,
    actor: Actor,
    origin: Origin,
) -> Result<NewAppPassword, CreateAppPasswordError> {
    let (secret, generation, hash) = secret::draw::<AppPasswords>(store, account)?;
    let created_at_unix_ms = store.wall_time_unix_ms()?;
    let mut batch = Batch::new(actor, origin, created_at_unix_ms);
    batch.push::<AuthFamily>(AuthOp::CreateAppPassword(CreateAppPassword {
        id,
        account,
        scopes,
        generation,
        hash,
        label: label.clone(),
        created_at_unix_ms,
    }));
    batch.push::<AuditFamily>(tabellarius_audit::entry(
        Action::AccountAppPasswordCreate {
            app_password: named(id, scopes),
        },
        Target::Account(account),
    ));
    store.submit(DatabaseName::Global, batch).await?;
    Ok(NewAppPassword { id, label, secret })
}

fn named(id: AppPasswordId, scopes: Scopes) -> AppPasswordNamed {
    AppPasswordNamed {
        id,
        scopes: scopes.protocols().map(Protocol::name).collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_crypto::{AppPasswordSecret, KeyGeneration};
    use tabellarius_types::actor::Principal as ActingPrincipal;
    use tabellarius_types::id::AllocatedId;

    use super::*;
    use crate::secret::{find_by, hash_scope, next_id, rehash};
    use crate::tests::Site;

    #[test]
    fn scopes_are_read_back_and_none_or_an_unknown_one_is_not() {
        let read = |bits: u32| {
            let encoded = tabellarius_store::encode_payload(&bits).expect("encoded");
            tabellarius_store::decode_payload::<Scopes>(&encoded)
        };
        let mut all = 0;
        for protocol in Protocol::ALL {
            let one = Scopes::new([protocol]).expect("one");
            assert_eq!(read(one.bits()).expect("known"), one);
            assert_eq!(all & protocol.bit(), 0, "two protocols share a bit");
            all |= protocol.bit();
            for other in Protocol::ALL {
                assert_eq!(one.contains(other), other == protocol);
            }
        }
        assert_eq!(
            read(all).expect("known").protocols().count(),
            Protocol::ALL.len()
        );
        assert!(read(0).is_err());
        assert!(read(all + 1).is_err(), "no protocol has it");
        // A row of a build that knew one more opens what this one knows.
        let newer = Scopes::stored((all + 1) | Protocol::Imap.bit());
        assert_eq!(newer.protocols().collect::<Vec<_>>(), [Protocol::Imap]);
    }

    const ACCOUNT: i64 = 1;

    /// An App password of [`ACCOUNT`] in a new store, whose key was drawn
    /// again since.
    struct Rotated {
        /// Its files go with it.
        _site: Site,
        store: Arc<Store>,
        id: AppPasswordId,
        secret: AppPasswordSecret,
        before: Hashes,
    }

    type Hashes = Vec<(KeyGeneration, [u8; MAC_TAG_LEN])>;

    impl Rotated {
        async fn new(name: &str) -> Self {
            let site = Site::new(name).await;
            let store = site.open().await;
            let account = AccountId::from_allocated(NonZeroU64::MIN);
            assert_eq!(number(account), ACCOUNT);
            let id = next_id::<AppPasswords>(&store).await.expect("read");
            let created = create(
                &store,
                id,
                account,
                "a phone".to_owned(),
                Scopes::of(Protocol::Imap),
                Actor::new(ActingPrincipal::System),
                Origin::System,
            );
            let secret = created.await.expect("created").secret;
            let before = hashes(&store, &secret);
            store.rotate_server_dek().await.expect("rotated");
            Self {
                _site: site,
                store,
                id,
                secret,
                before,
            }
        }

        /// What the first sign-in after a rotation does.
        async fn renew(&self) {
            let (generation, hash) = hashes(&self.store, &self.secret)[0];
            let account = AccountId::from_allocated(NonZeroU64::MIN);
            rehash::<AppPasswords>(&self.store, account, self.id, generation, hash).await;
        }
    }

    fn hashes(store: &Store, secret: &AppPasswordSecret) -> Hashes {
        let scope = hash_scope(ACCOUNT);
        let hasher = store.keyed_hasher(CredentialLabel::AppPassword, &scope);
        let hasher = hasher.expect("a key");
        hasher.candidates(secret.expose().as_bytes()).collect()
    }

    /// Another sign-in stores the hash under the new key once this one looked
    /// for it there, and before it looks under the old one.
    #[tokio::test]
    async fn a_hash_renewed_between_two_looks_is_found() {
        use std::sync::mpsc::sync_channel;
        let rotated = Rotated::new("app-renewed").await;
        let (looked, mut at_the_second) = tokio::sync::mpsc::channel(1);
        let (renewed, wait) = sync_channel::<()>(1);
        let wait = Arc::new(std::sync::Mutex::new(wait));
        let found = find_by::<AppPasswords, _>(&rotated.store, ACCOUNT, || {
            let (looked, wait) = (looked.clone(), Arc::clone(&wait));
            let hashes = hashes(&rotated.store, &rotated.secret).into_iter();
            Ok(hashes.enumerate().map(move |(place, hash)| {
                if place == 1 && looked.blocking_send(()).is_ok() {
                    let _ = wait.lock().expect("sound").recv();
                }
                hash
            }))
        });
        let renew = async {
            at_the_second.recv().await.expect("looked twice");
            rotated.renew().await;
            at_the_second.close();
            drop(renewed);
        };
        let (found, ()) = tokio::join!(found, renew);
        assert_eq!(found.expect("read").map(|found| found.id), Some(rotated.id));
    }

    /// The key is drawn, and the hash stored under it, once this sign-in has
    /// its hashes.
    #[tokio::test]
    async fn a_hash_renewed_under_a_key_drawn_meanwhile_is_found() {
        let rotated = Rotated::new("app-drawn").await;
        rotated.renew().await;
        let is_first = std::cell::Cell::new(true);
        let found = find_by::<AppPasswords, _>(&rotated.store, ACCOUNT, || {
            Ok(if is_first.replace(false) {
                rotated.before.clone()
            } else {
                hashes(&rotated.store, &rotated.secret)
            })
        });
        let found = found.await.expect("read");
        assert_eq!(found.map(|found| found.id), Some(rotated.id));
    }
}
