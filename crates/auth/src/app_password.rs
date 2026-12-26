//! App passwords: a secret drawn for one device, which opens the protocols it
//! was made for and nothing else, and can be taken back alone (AD-12).

use std::fmt;
use std::num::NonZeroU64;
use std::sync::Arc;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tabellarius_audit::{Action, AppPasswordNamed, AuditFamily, Target};
use tabellarius_crypto::{AppPasswordSecret, CredentialLabel, KeyGeneration, MAC_TAG_LEN};
use tabellarius_directory::AccountState;
use tabellarius_store::{Batch, DatabaseName, JournalRows, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal as ActingPrincipal};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AccountId, AllocatedId, AppPasswordId};
use tabellarius_types::limits::{
    APP_PASSWORD_LABEL_MAX_CODE_POINTS, APP_PASSWORD_USE_WRITTEN_EVERY,
    APP_PASSWORDS_PER_ACCOUNT_MAX,
};
use tabellarius_types::text::{is_one_line, shows_nothing};
use zeroize::Zeroizing;

use crate::accounts::Principal;
use crate::grant::Basis;
use crate::limiter::Who;
use crate::ops::{APP_PASSWORD_USES, APP_PASSWORDS, number};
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

/// Why a text is no label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LabelRule {
    /// Nothing of it can be seen.
    #[error("the label of an App password is empty")]
    Empty,
    /// It has too many characters.
    #[error(
        "the label of an App password has at most {APP_PASSWORD_LABEL_MAX_CODE_POINTS} characters"
    )]
    TooLong,
    /// It would not be shown as the one line it is.
    #[error(
        "the label of an App password is one line, without control characters nor marks that change the direction of the text"
    )]
    NotOneLine,
}

/// `typed` without the white space around it, when that is a label.
fn label(typed: &str) -> Result<String, LabelRule> {
    let label = typed.trim();
    if !label
        .chars()
        .any(|character| !character.is_whitespace() && !shows_nothing(character))
    {
        return Err(LabelRule::Empty);
    }
    if label.chars().count() > APP_PASSWORD_LABEL_MAX_CODE_POINTS {
        return Err(LabelRule::TooLong);
    }
    if !is_one_line(label) {
        return Err(LabelRule::NotOneLine);
    }
    Ok(label.to_owned())
}

/// An App password that was just created. Nothing gives its secret again, and
/// nothing formats it.
pub struct NewAppPassword {
    /// Its id.
    pub id: AppPasswordId,
    /// Its label, as it is stored.
    pub label: String,
    secret: AppPasswordSecret,
}

impl NewAppPassword {
    /// The secret in groups, for the one time it is shown.
    pub fn secret(&self) -> Zeroizing<String> {
        self.secret.grouped()
    }
}

/// Shows its id, and nothing else.
impl fmt::Debug for NewAppPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewAppPassword")
            .field("id", &self.id)
            .finish_non_exhaustive()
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

/// What the hash of an App password of `account` is keyed for.
pub(crate) const fn hash_scope(account: i64) -> [u8; 8] {
    account.to_be_bytes()
}

/// The row a secret was found by.
struct Found {
    id: AppPasswordId,
    scopes: Scopes,
    /// The hash it is to have instead, when a generation is newer.
    renewed: Option<(KeyGeneration, [u8; MAC_TAG_LEN])>,
}

/// The App password of `account` whose secret is `secret`.
async fn find(
    store: &Store,
    account: i64,
    secret: &AppPasswordSecret,
) -> Result<Option<Found>, StoreError> {
    find_by(store, account, || {
        let hasher = store.keyed_hasher(CredentialLabel::AppPassword, &hash_scope(account))?;
        let hashes: Vec<_> = hasher.candidates(secret.expose().as_bytes()).collect();
        Ok(hashes)
    })
    .await
}

/// The App password of `account` that has one of the hashes `hash` gives, that
/// of the newest key first. A miss is looked for again when a key was drawn
/// meanwhile: another sign-in may have stored the hash under that one.
async fn find_by<H>(
    store: &Store,
    account: i64,
    hash: impl Fn() -> Result<H, StoreError>,
) -> Result<Option<Found>, StoreError>
where
    H: IntoIterator<Item = (KeyGeneration, [u8; MAC_TAG_LEN])> + Send + 'static,
{
    loop {
        let hashes = hash()?;
        let (newest, found) = store
            .read(DatabaseName::Global, move |connection| {
                // All of one moment: another sign-in may store the hash under
                // the newest key between two of them.
                let snapshot = connection.unchecked_transaction()?;
                let mut select = snapshot.prepare(
                    "SELECT id, scopes FROM auth_app_passwords
                     WHERE hash = ?1 AND key_generation = ?2 AND account = ?3",
                )?;
                let mut first = None;
                for (generation, hash) in hashes {
                    let newest = *first.get_or_insert((generation, hash));
                    let mut rows = select.query((hash, generation.get(), account))?;
                    if let Some(row) = rows.next()? {
                        let (id, scopes) = (app_password_id(row.get(0)?), row.get(1)?);
                        let found = id.map(|id| Found {
                            id,
                            scopes: Scopes::stored(scopes),
                            renewed: (newest.0 != generation).then_some(newest),
                        });
                        return Ok((Some(newest.0), found));
                    }
                }
                Ok((first.map(|(generation, _)| generation), None))
            })
            .await?;
        let is_newest = |(generation, _)| Some(generation) == newest;
        if found.is_some() || hash()?.into_iter().next().is_none_or(is_newest) {
            return Ok(found);
        }
    }
}

/// The App password a row names.
fn app_password_id(number: i64) -> Option<AppPasswordId> {
    NonZeroU64::new(u64::try_from(number).ok()?).map(AppPasswordId::from_allocated)
}

/// An App password as the tables name it.
pub(crate) fn app_password_number(id: AppPasswordId) -> i64 {
    id.allocated().get().cast_signed()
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
            let mut rows = select.query((app_password_number(id), number(account)))?;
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
                app_password_number(id),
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
        let Some(found) = find(store, account, &secret).await? else {
            return Ok(None);
        };
        let opens = |principal: &Principal| principal.may_use_app_password(protocol, found.scopes);
        let Some(account) = principal.filter(opens).map(|principal| principal.account) else {
            return Ok(None);
        };
        if let Some((generation, hash)) = found.renewed {
            self.count_submission();
            rehash(store, account, found.id, generation, hash).await;
        }
        let grant = self.grants.open(account, Basis::AppPassword(found.id));
        // It may have been revoked meanwhile, and the account suspended or
        // closed.
        if scopes_of(store, account, found.id).await?.is_none() {
            return Ok(None);
        }
        let Some(principal) = self.accounts.of(account).filter(opens) else {
            return Ok(None);
        };
        // Before anything is written: no hash slows down a client that signs
        // in again and again.
        self.limiter.succeed(who, principal.account)?;
        let row = used(found.id, protocol, store.wall_time_unix_ms()?);
        if let Err(error) = store.journal(DatabaseName::Global, row).await {
            tracing::error!("the last use of an App password is not in the journal: {error}");
        }
        Ok(Some(Authenticated {
            account: principal.account,
            principal: principal.principal,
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
        let label = label(typed_label)?;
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
                let id = next_id(&store).await?;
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
                        let Some(id) = app_password_id(row.get(0)?) else {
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

/// The id of the next App password. The writer refuses to create it with
/// another ([`AuthError::AppPasswordIdTaken`]).
async fn next_id(store: &Store) -> Result<AppPasswordId, StoreError> {
    let last: i64 = store
        .read(DatabaseName::Global, |connection| {
            connection.query_row(
                "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = ?1",
                [APP_PASSWORDS],
                |row| row.get(0),
            )
        })
        .await?;
    // Past the last id, the allocation in the writer says there is none.
    let last = u64::try_from(last).unwrap_or(0);
    Ok(AppPasswordId::from_allocated(
        NonZeroU64::MIN.saturating_add(last),
    ))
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
    let secret = AppPasswordSecret::generate().map_err(Unavailable::from)?;
    let hash_scope = hash_scope(number(account));
    let hasher = store.keyed_hasher(CredentialLabel::AppPassword, &hash_scope)?;
    let (generation, hash) = hasher.newest(secret.expose().as_bytes());
    let created_at_unix_ms = store.wall_time_unix_ms()?;
    let mut batch = Batch::new(actor, origin, created_at_unix_ms);
    batch.push::<AuthFamily>(AuthOp::CreateAppPassword(CreateAppPassword {
        id,
        account,
        scopes,
        generation: generation.get(),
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

/// Stores the hash of `id` under the newest generation, so that an older one
/// can retire (AD-9). Whoever signs in is signed in without it: the next
/// sign-in tries again.
async fn rehash(
    store: &Store,
    account: AccountId,
    id: AppPasswordId,
    generation: KeyGeneration,
    hash: [u8; MAC_TAG_LEN],
) {
    let submitted = async {
        let mut batch = Batch::new(
            Actor::new(ActingPrincipal::System),
            Origin::System,
            store.wall_time_unix_ms()?,
        );
        batch.push::<AuthFamily>(AuthOp::RehashAppPassword(RehashAppPassword {
            id,
            account,
            generation: generation.get(),
            hash,
        }));
        store.submit(DatabaseName::Global, batch).await
    };
    if let Err(error) = submitted.await
        && !matches!(refusal(&error), Some(AuthError::AppPasswordGone))
    {
        tracing::error!("the hash of App password {id} stays under an old key: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn a_label_is_one_visible_line() {
        let longest = "\u{e9}".repeat(APP_PASSWORD_LABEL_MAX_CODE_POINTS);
        for (typed, expected) in [
            ("Pixel", Ok("Pixel")),
            ("  a phone\n", Ok("a phone")),
            ("\u{1f4f1}", Ok("\u{1f4f1}")),
            (&longest, Ok(&*longest)),
            ("", Err(LabelRule::Empty)),
            (" \t", Err(LabelRule::Empty)),
            ("\u{200b} \u{3164}", Err(LabelRule::Empty)),
            (&format!("{longest}s"), Err(LabelRule::TooLong)),
            ("two\nlines", Err(LabelRule::NotOneLine)),
            ("a\u{1b}[2Jb", Err(LabelRule::NotOneLine)),
            ("a\u{202e}b", Err(LabelRule::NotOneLine)),
        ] {
            assert_eq!(label(typed), expected.map(str::to_owned), "{typed:?}");
        }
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
            let id = next_id(&store).await.expect("read");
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
            rehash(&self.store, account, self.id, generation, hash).await;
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
        let found = find_by(&rotated.store, ACCOUNT, || {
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
        let found = find_by(&rotated.store, ACCOUNT, || {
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
