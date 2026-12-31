//! Credentials of the accounts and signing in with them (AD-12): passwords as
//! argon2id hashes, the Activation links that set them, and which protocol
//! accepts what.
//!
//! [`Auth::authenticate`] gives one refusal, [`SignInError::Refused`], for
//! whatever is wrong, after the same work: an address no account has, a
//! password that is not the one, an account that is suspended, a protocol
//! that takes no password. One hash runs in each case, against a hash made of
//! the parameters of today when there is none to compare with. Somebody is
//! refused without one when too many wait to hash, and when the same password
//! was wrong there before. Who knew the password that was replaced a moment ago
//! is refused after a second one.
//!
//! Whoever failed too often is told [`SignInError::Limited`] instead, before
//! anything is looked at, with the time to wait: one limiter counts the
//! failures of every protocol, by network and by address.
//!
//! What has the shape of an App password is looked up as one first, and signs
//! in without a hash. When it is none that works there, it goes on as a wrong
//! password does.
//!
//! A login without `@` is the name of a Sending identity, which no account can
//! have. Its credentials are such secrets too, and nothing else signs it in:
//! what does not is refused as for a name nobody has.
//!
//! A sign-in gives a [`Grant`], which ends when what it rests on is taken back:
//! whoever serves the session closes it then.
//!
//! No Administrator sets or reads a password. [`Auth::issue_link`] makes a
//! link its holder sets one with, through [`Auth::activate`], and what is
//! stored of the link is a keyed hash. No other call sets a password, and it
//! applies the rules of [`PasswordRule`] before it hashes one.
//!
//! A password can be asked for over TLS only: the proof has no other source.
//!
//! ```compile_fail
//! use tabellarius_auth::{Auth, Credential, Protocol};
//! use tabellarius_store::Store;
//! use tabellarius_types::peer::Peer;
//!
//! async fn serve(auth: &Auth, store: &Store, stream: &tokio::net::TcpStream, peer: &Peer,
//!                credential: Credential<'_>) {
//!     let _ = auth.authenticate(store, credential, Protocol::Imap, peer, stream).await;
//! }
//! ```
//!
//! ```
//! use tabellarius_auth::{Auth, Credential, Protocol, TlsProof};
//! use tabellarius_store::Store;
//! use tabellarius_types::peer::Peer;
//!
//! async fn serve(auth: &Auth, store: &Store, proof: &TlsProof, peer: &Peer,
//!                credential: Credential<'_>) {
//!     let _ = auth.authenticate(store, credential, Protocol::Imap, peer, proof).await;
//! }
//! ```

#![forbid(unsafe_code)]

mod accounts;
mod app_password;
mod breached;
mod changes;
mod grant;
mod hashing;
mod journal;
mod labeling;
mod limiter;
mod link;
mod ops;
mod password;
mod secret;
mod sending;
#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_audit::{Action, AuditFamily, Target};
use tabellarius_crypto::MAC_TAG_LEN;
use tabellarius_directory::AccountState;
use tabellarius_store::{
    Batch, DatabaseName, JOURNAL_COMMIT_INTERVAL, OpFailure, Store, StoreError,
};
pub use tabellarius_tls::TlsProof;
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin, Principal as ActingPrincipal};
use tabellarius_types::address::Address;
use tabellarius_types::clock::milliseconds;
use tabellarius_types::id::{AccountId, SendingIdentityId};
use tabellarius_types::limits::{
    SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER, SECURITY_EVENTS_RETENTION,
};
use tabellarius_types::peer::{Peer, SendingClient, source_network};
use tokio::sync::Notify;

pub use crate::accounts::{Accounts, OnStop, Principal, Protocol};
pub use crate::app_password::{
    AppPassword, CreateAppPasswordError, LastUse, NewAppPassword, RevokeAppPasswordError, Scopes,
};
pub use crate::breached::{BreachedPasswords, InvalidBreachedPasswords};
use crate::changes::Changes;
pub use crate::grant::Grant;
use crate::grant::{Basis, Grants, HolderId};
use crate::hashing::Hashing;
pub use crate::hashing::Unavailable;
use crate::journal::{Failures, Pseudonyms};
pub use crate::labeling::{LabelingLink, LabelingSession, Labelings, OpenedLabeling, page_nonce};
use crate::limiter::{Limited, Limiter, Who, WrongPassword};
pub use crate::limiter::{LimitedBy, Limits, Rate};
pub use crate::link::{ActivationLink, LinkRecord};
pub use crate::ops::{
    AuthError, AuthFamily, AuthOp, CreateAppPassword, CreateSendingCredential, IssueActivationLink,
    PrincipalType, PruneActivationLinks, RedeemActivationLink, RehashAppPassword,
    RehashSendingCredential, ReplacePasswordHash, RevokeAppPassword, RevokePassword,
    RevokeSendingCredential, RevokeSendingCredentials, SecondFactorKind, StoreSecondFactor,
};
use crate::ops::{SENDING_SIGN_INS, SIGN_INS, id_of, issued_by, number};
use crate::password::{AccountWords, Normalized};
pub use crate::password::{BrokenRules, Password, PasswordRule};
pub use crate::secret::{LabelRule, NewSecret};
use crate::sending::Refusals;
pub use crate::sending::{
    Admission, CreateSendingCredentialError, OnIdentityStop, RevokeSendingCredentialError,
    SendingCredential, SendingIdentities,
};

/// What somebody signs in with.
#[derive(Debug)]
pub struct Credential<'a> {
    /// The address, or the name of a Sending identity, as it was typed.
    pub login: &'a str,
    /// The password, an App password, or the secret of a Sending identity.
    pub password: Password,
}

/// Whom a session is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    /// An account.
    Account {
        /// Its id.
        account: AccountId,
        /// Its type.
        principal: PrincipalType,
    },
    /// A Sending identity, which has no account.
    SendingIdentity(SendingIdentityId),
}

impl From<Principal> for Holder {
    fn from(principal: Principal) -> Self {
        Self::Account {
            account: principal.account,
            principal: principal.principal,
        }
    }
}

/// Who signed in.
#[derive(Debug)]
pub struct Authenticated {
    /// Who it is.
    pub holder: Holder,
    /// What the session goes on by: it is to be closed once this ends.
    pub grant: Grant,
}

/// Why nobody signed in.
#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    /// For any reason there is: the peer is told no more, and neither is the
    /// caller.
    #[error("the sign-in is refused")]
    Refused,
    /// There were too many before. Nothing was looked at of this one, so its
    /// password may be right, which nobody is told: neither that, nor whether
    /// there is such an account.
    #[error("there were too many sign-ins: the next one is looked at in {wait:?}")]
    Limited {
        /// How long to wait before the next one.
        wait: Duration,
    },
    /// The server cannot tell; to be tried again later.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

/// Why no password was set.
#[derive(Debug, thiserror::Error)]
pub enum ActivationError {
    /// The password cannot be chosen, for these reasons. A link that works
    /// goes on working. For one that does not, the words of the account are
    /// not among the reasons.
    #[error(transparent)]
    Password(#[from] BrokenRules),
    /// The link does not work, for any reason there is.
    #[error("the Activation link does not work: it may be used, expired or replaced by another")]
    LinkRefused,
    /// Too many passwords wait to be hashed. The link works as before.
    #[error("the server is busy: try again in a moment")]
    Busy,
    /// The server cannot tell; to be tried again later.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

/// Why no link was issued.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// There is no such account.
    #[error("there is no such account")]
    NoAccount,
    /// The account is closed.
    #[error("the account is closed: undelete it first")]
    Closed,
    /// The server cannot; to be tried again later.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
}

impl From<StoreError> for SignInError {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.into())
    }
}

/// [`SignInError`], with what limited a sign-in, which the caller is not told.
enum NotSignedIn {
    Refused,
    Limited(Limited),
    Unavailable(Unavailable),
}

impl From<Limited> for NotSignedIn {
    fn from(limited: Limited) -> Self {
        Self::Limited(limited)
    }
}

impl From<StoreError> for NotSignedIn {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.into())
    }
}

impl From<Unavailable> for NotSignedIn {
    fn from(error: Unavailable) -> Self {
        Self::Unavailable(error)
    }
}

/// Why [`Auth::check`] signs nobody in.
enum Failed {
    /// The password was not good, as it is remembered.
    Wrong(WrongPassword),
    /// It was the right one, of somebody who cannot sign in any more.
    Late,
    /// Too many wait to hash: the peer is refused, for nothing it did.
    Busy,
    Unavailable(Unavailable),
}

impl From<StoreError> for Failed {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.into())
    }
}

impl From<Unavailable> for Failed {
    fn from(error: Unavailable) -> Self {
        Self::Unavailable(error)
    }
}

impl From<StoreError> for ActivationError {
    fn from(error: StoreError) -> Self {
        match refusal(&error) {
            Some(AuthError::LinkGone) => Self::LinkRefused,
            _ => Self::Unavailable(error.into()),
        }
    }
}

impl From<StoreError> for IssueError {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.into())
    }
}

/// Why an op of this family was refused, when that is what `error` says.
fn refusal(error: &StoreError) -> Option<&AuthError> {
    match error {
        StoreError::OpFailed {
            source: OpFailure::Prepare(source),
            ..
        } => source.downcast_ref(),
        _ => None,
    }
}

/// What becomes of the password an account has when a link to set another is
/// issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurrentPassword {
    /// It works until the link is used.
    Kept,
    /// It is deleted with the commit of the link, and nothing signs in until
    /// the link is used.
    Revoked,
}

/// How often a sign-in verifies its password: again when the hash was replaced
/// meanwhile, by a sign-in beside it that renewed it or by a reset.
const VERIFICATIONS_MAX: usize = 2;

/// What is told of each failed sign-in, and which count limited it if one did.
type OnFailure = Box<dyn Fn(Protocol, Option<LimitedBy>) + Send + Sync>;

/// Signs people in, and gives them the means to.
///
/// It keeps no store: each call is given the one to use. A change that ends
/// sessions goes to its end without its caller, and holds the store until
/// then: whoever closes the store waits with [`Auth::finish`] first.
pub struct Auth {
    accounts: Arc<dyn Accounts>,
    identities: Arc<dyn SendingIdentities>,
    breached: BreachedPasswords<'static>,
    limiter: Limiter,
    hashing: Hashing,
    failures: Failures,
    /// The right secrets of Sending identities that were refused.
    refusals: Refusals,
    /// Told when there is a failure to write.
    failed: Notify,
    on_failure: OnFailure,
    pseudonyms: Pseudonyms,
    /// What the open sessions go on by.
    grants: Grants,
    /// The changes under way that end sessions, or number something.
    changes: Changes,
    /// Held from the reading of the id of the next secret to the commit that
    /// takes it.
    numbering: Arc<tokio::sync::Mutex<()>>,
    /// The redemptions and new hashes that were handed to the writer.
    #[cfg(test)]
    submitted: std::sync::atomic::AtomicUsize,
}

/// A link that works, and the account it sets the password of.
struct Redeemable {
    account: AccountId,
    address: Address,
    generation: u32,
    hash: [u8; MAC_TAG_LEN],
}

/// A sign-in that did not succeed yet. It is counted as one that failed when
/// this is dropped, so a caller that leaves before the answer counts too.
struct Attempt<'a> {
    auth: &'a Auth,
    known: Option<AccountId>,
    protocol: Protocol,
    client: IpAddr,
    at_unix_ms: i64,
    failed: bool,
    limited: Option<LimitedBy>,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.failed {
            let failures = &self.auth.failures;
            failures.count(self.known, self.protocol, self.client, self.at_unix_ms);
            self.auth.failed.notify_one();
            (self.auth.on_failure)(self.protocol, self.limited);
        }
    }
}

/// Whom the sign-ins of `peer` are of: the client a Trusted relay speaks for.
/// Those whose client a relay does not know are its own.
fn client_of(peer: &Peer) -> IpAddr {
    match peer.sending_client() {
        SendingClient::Direct(address) | SendingClient::Relayed { address, .. } => address,
        SendingClient::Unknown { .. } => peer.address(),
    }
}

impl Auth {
    /// Signs in the accounts of `accounts` and the Sending identities of
    /// `identities`, lets nobody choose a password of `breached`, and calls
    /// `on_failure` for each sign-in that fails, one that was limited
    /// included, with what limited it. `limits` is asked at each sign-in, so a
    /// change holds at once.
    pub fn new(
        accounts: Arc<dyn Accounts>,
        identities: Arc<dyn SendingIdentities>,
        breached: BreachedPasswords<'static>,
        clock: Arc<dyn Clock>,
        limits: impl Fn() -> Limits + Send + Sync + 'static,
        on_failure: impl Fn(Protocol, Option<LimitedBy>) + Send + Sync + 'static,
    ) -> Result<Self, Unavailable> {
        let grants = Grants::default();
        let of_stopped = grants.clone();
        accounts.on_stop(Box::new(move |account| of_stopped.end_account(account)));
        let of_stopped = grants.clone();
        identities.on_stop(Box::new(move |identity| {
            of_stopped.end_sending_identity(identity);
        }));
        Ok(Self {
            accounts,
            identities,
            breached,
            limiter: Limiter::new(clock, Box::new(limits))?,
            hashing: Hashing::new(),
            failures: Failures::default(),
            refusals: Refusals::default(),
            failed: Notify::new(),
            on_failure: Box::new(on_failure),
            pseudonyms: Pseudonyms::default(),
            grants,
            changes: Changes::default(),
            numbering: Arc::default(),
            #[cfg(test)]
            submitted: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Reads back from the journal which networks signed in to which account
    /// lately, so that a restart does not take the owners for strangers. To be
    /// called before anybody signs in.
    pub async fn recall_known_sources(&self, store: &Store) -> Result<(), StoreError> {
        let now = store.wall_time_unix_ms()?;
        for (account, peer, at) in journal::known_sources(store, now).await? {
            let ago = Duration::from_millis(u64::try_from(now.saturating_sub(at)).unwrap_or(0));
            self.limiter.recall(account, source_network(peer), ago);
        }
        Ok(())
    }

    /// Who `credential` is of, for a peer that came through `protocol` over
    /// TLS.
    pub async fn authenticate(
        &self,
        store: &Store,
        credential: Credential<'_>,
        protocol: Protocol,
        peer: &Peer,
        _over_tls: &TlsProof,
    ) -> Result<Authenticated, SignInError> {
        let address = Address::parse_typed(credential.login).ok();
        let principal = address
            .as_ref()
            .and_then(|address| self.accounts.at(address));
        let client = client_of(peer);
        // What no account can have as its address is limited as what is typed.
        let typed = address.map_or_else(
            || credential.login.to_lowercase(),
            |address| address.to_string(),
        );
        let who = self.limiter.who(source_network(client), Some(&typed));
        let mut attempt = Attempt {
            auth: self,
            known: principal.map(|principal| principal.account),
            protocol,
            client,
            at_unix_ms: store.wall_time_unix_ms()?,
            failed: true,
            limited: None,
        };
        let password = credential.password;
        let by_secret = if credential.login.contains('@') {
            self.check_app_password(store, principal, &password, protocol, who)
                .await
        } else {
            let identity = self.identities.named(credential.login);
            self.check_sending_credential(store, identity, &password, protocol, client, who)
                .await
        };
        let outcome = match by_secret.transpose() {
            Some(answer) => answer,
            None => {
                self.check_limited(store, principal, password, protocol, who)
                    .await
            }
        };
        let outcome = outcome.map_err(|failure| match failure {
            NotSignedIn::Limited(limited) => {
                attempt.limited = Some(limited.by);
                SignInError::Limited { wait: limited.wait }
            }
            NotSignedIn::Refused => SignInError::Refused,
            NotSignedIn::Unavailable(error) => SignInError::Unavailable(error),
        });
        // Nobody failed but the server when it cannot tell.
        attempt.failed = matches!(
            outcome,
            Err(SignInError::Refused | SignInError::Limited { .. })
        );
        // A Sending identity has a journal of its own.
        if let Ok(Authenticated {
            holder: Holder::Account { account, .. },
            ..
        }) = &outcome
        {
            let row = journal::success(*account, protocol, client, attempt.at_unix_ms);
            if let Err(error) = store.journal(DatabaseName::Global, row).await {
                tracing::error!("a sign-in is not in the journal: {error}");
            }
        }
        outcome
    }

    /// Checks the password of `who` once there is an attempt for it. The
    /// attempt stays charged when the caller goes away meanwhile.
    async fn check_limited(
        &self,
        store: &Store,
        principal: Option<Principal>,
        password: Password,
        protocol: Protocol,
        who: Who,
    ) -> Result<Authenticated, NotSignedIn> {
        let account = principal.map(|principal| principal.account);
        let charge = self.limiter.charge(who, account)?;
        match self.check(store, principal, password, protocol, who).await {
            Ok(signed_in) => {
                self.limiter.give_back(charge);
                // Those checked at once may be a few too many. To limit one now
                // would tell that its password is right.
                if let Some(account) = account {
                    let _ = self.limiter.succeed(who, HolderId::Account(account));
                }
                Ok(signed_in)
            }
            Err(Failed::Wrong(wrong)) => {
                // A device that tries an old password again and again guesses
                // nothing.
                if self.limiter.remember(wrong) {
                    self.limiter.give_back(charge);
                }
                Err(NotSignedIn::Refused)
            }
            Err(Failed::Late) => Err(NotSignedIn::Refused),
            Err(Failed::Busy) => {
                self.limiter.give_back(charge);
                Err(NotSignedIn::Refused)
            }
            Err(Failed::Unavailable(error)) => {
                self.limiter.give_back(charge);
                Err(NotSignedIn::Unavailable(error))
            }
        }
    }

    async fn check(
        &self,
        store: &Store,
        principal: Option<Principal>,
        password: Password,
        protocol: Protocol,
        who: Who,
    ) -> Result<Authenticated, Failed> {
        // No account has the id 0, and it is looked up all the same.
        let account = principal.map_or(0, |principal| number(principal.account));
        for _ in 0..VERIFICATIONS_MAX {
            let turn = self.hashing.turn().await.ok_or(Failed::Busy)?;
            // Read once it is its turn, for the password may change while it
            // waits.
            let (stored, second_factor) = stored_credentials(store, account).await?;
            let permitted =
                principal.filter(|principal| principal.may_sign_in(protocol, second_factor));
            let presented = password.presented();
            let wrong = self.wrong_password(
                who,
                protocol,
                presented.as_ref(),
                stored.as_deref(),
                permitted,
            );
            if self.limiter.was_wrong(wrong) {
                return Err(Failed::Wrong(wrong));
            }
            let verified = self
                .hashing
                .verify(store, turn, presented, stored.clone(), permitted.is_some())
                .await?;
            let mut good = stored;
            if let (Some(upgraded), Some(principal)) = (verified.upgraded, permitted)
                && self
                    .replace_hash(store, principal.account, good.clone(), upgraded.clone())
                    .await
            {
                good = Some(upgraded);
            }
            // Before the read below: a password taken back after it ends the
            // grant.
            let grant = permitted
                .filter(|_| verified.matches)
                .zip(good.as_deref())
                .map(|(permitted, hash)| {
                    let basis = Basis::Password(hash.into());
                    let holder = HolderId::Account(permitted.account);
                    self.grants.open(holder, basis)
                });
            // Read again for whoever is refused too, so that all wait as long.
            let (stored, second_factor) = stored_credentials(store, account).await?;
            let (permitted, grant) = permitted.zip(grant).ok_or(Failed::Wrong(wrong))?;
            if stored != good {
                continue;
            }
            // It may have been suspended or closed, or have got a second
            // factor, meanwhile.
            return self
                .accounts
                .of(permitted.account)
                .filter(|principal| principal.may_sign_in(protocol, second_factor))
                .map(|principal| Authenticated {
                    holder: principal.into(),
                    grant,
                })
                .ok_or(Failed::Late);
        }
        Err(Failed::Late)
    }

    /// How `presented` is remembered if it is wrong: with what it was compared
    /// to and whether it could sign in at all, so that it is looked at again
    /// once either changes.
    fn wrong_password(
        &self,
        who: Who,
        protocol: Protocol,
        presented: Option<&Normalized>,
        stored: Option<&str>,
        permitted: Option<Principal>,
    ) -> WrongPassword {
        let facts = [presented.is_some(), stored.is_some(), permitted.is_some()].map(u8::from);
        // `permitted` may differ from one protocol to the next where there is an
        // account. Without the protocol, the charges would tell.
        let protocol = protocol.name().as_bytes();
        let presented = presented.map_or(&b""[..], Normalized::as_bytes);
        let stored = stored.unwrap_or_default().as_bytes();
        self.limiter
            .wrong_password(who, &[protocol, &facts, presented, stored])
    }

    /// Puts `upgraded` in the place of the hash `verified`, and says whether it
    /// is there. Whoever signed in is signed in when it cannot be stored: the
    /// next sign-in tries again.
    async fn replace_hash(
        &self,
        store: &Store,
        account: AccountId,
        verified: Option<String>,
        upgraded: String,
    ) -> bool {
        let submitted = async {
            let mut batch = Batch::new(
                Actor::new(ActingPrincipal::System),
                Origin::System,
                store.wall_time_unix_ms()?,
            );
            batch.push::<AuthFamily>(AuthOp::ReplacePasswordHash(ReplacePasswordHash {
                account,
                verified,
                password: upgraded,
            }));
            self.submit(store, batch).await
        };
        match submitted.await {
            Ok(()) => true,
            Err(error) => {
                // Another took its place meanwhile, which is the one to keep.
                if !matches!(refusal(&error), Some(AuthError::PasswordChanged)) {
                    tracing::error!(
                        "the weak password hash of account {account} stays as it is: {error}"
                    );
                }
                false
            }
        }
    }

    async fn submit(&self, store: &Store, batch: Batch) -> Result<(), StoreError> {
        self.count_submission();
        store.submit(DatabaseName::Global, batch).await.map(|_| ())
    }

    fn count_submission(&self) {
        #[cfg(test)]
        self.submitted
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Commits `batch`, which replaces or revokes the password of `account`,
    /// and ends the sessions that rest on the one it had.
    async fn submit_new_password(
        &self,
        store: &Arc<Store>,
        account: AccountId,
        batch: Batch,
    ) -> Result<Result<(), StoreError>, Unavailable> {
        self.count_submission();
        let (store, grants) = (Arc::clone(store), self.grants.clone());
        self.changes
            .run(async move {
                let outcome = store.submit(DatabaseName::Global, batch).await;
                // Also when it is not known whether it was committed.
                if !matches!(&outcome, Err(error) if error.nothing_persists()) {
                    let mark = grants.mark();
                    let current = match stored_credentials(&store, number(account)).await {
                        Ok((current, _)) => current,
                        Err(error) => {
                            tracing::error!(
                                "every session opened with a password of account {account} ends, since the new one cannot be read: {error}"
                            );
                            None
                        }
                    };
                    grants.end_passwords(account, mark, current.as_deref());
                }
                outcome.map(drop)
            })
            .await
    }

    /// Waits for the changes whose caller went away. Afterwards nothing here
    /// holds the store, provided no caller is left to start another.
    pub async fn finish(&self) {
        self.changes.finish().await;
    }

    /// Draws a link for an account that does not exist yet. It works once its
    /// record is committed with the account ([`LinkRecord::add_to`]).
    pub fn new_link(
        &self,
        store: &Store,
        principal: PrincipalType,
    ) -> Result<(ActivationLink, LinkRecord), Unavailable> {
        link::draw(store, principal)
    }

    /// Issues a link to set the password of `account` with, and does with the
    /// password it has what `current` says: the sessions opened with one that
    /// is revoked end. The link it had stops working. A suspended account gets
    /// one too, which works once it is active again.
    pub async fn issue_link(
        &self,
        store: &Arc<Store>,
        account: AccountId,
        current: CurrentPassword,
        actor: Actor,
        origin: Origin,
    ) -> Result<ActivationLink, IssueError> {
        let found = self.accounts.of(account).ok_or(IssueError::NoAccount)?;
        if found.state == AccountState::Closed {
            return Err(IssueError::Closed);
        }
        let (link, record) = link::draw(store, found.principal)?;
        let mut batch = Batch::new(actor, origin, store.wall_time_unix_ms()?);
        if current == CurrentPassword::Revoked {
            batch.push::<AuthFamily>(AuthOp::RevokePassword(RevokePassword { account }));
            batch.push::<AuditFamily>(tabellarius_audit::entry(
                Action::AccountPasswordRevoke,
                Target::Account(account),
            ));
        }
        record.add_to(account, &mut batch);
        match current {
            CurrentPassword::Kept => {
                store.submit(DatabaseName::Global, batch).await?;
            }
            CurrentPassword::Revoked => self.submit_new_password(store, account, batch).await??,
        }
        Ok(link)
    }

    /// When the pending link of `account` stops working, UTC Unix
    /// milliseconds; none when it has no link that works.
    pub async fn pending_link(
        &self,
        store: &Store,
        account: AccountId,
    ) -> Result<Option<i64>, StoreError> {
        let now = store.wall_time_unix_ms()?;
        store
            .read(DatabaseName::Global, move |connection| {
                connection.query_row(
                    "SELECT max(expires_at) FROM auth_activation_links
                     WHERE account = ?1 AND expires_at > ?2 AND issued_at <= ?3",
                    (number(account), now, issued_by(now)),
                    |row| row.get(0),
                )
            })
            .await
    }

    /// Sets `password` for the account that `link` was issued for, and spends
    /// the link. The sessions opened with the password it had end; its App
    /// passwords go on working. `surface` is the type of principal that sets passwords where
    /// the link was presented: a link for another type is refused there.
    pub async fn activate(
        &self,
        store: &Arc<Store>,
        link: &str,
        password: &Password,
        surface: PrincipalType,
        actor: Actor,
        origin: Origin,
    ) -> Result<AccountId, ActivationError> {
        // The address of its account is needed for the rules. A link that does
        // not work is refused after the hash only, so that the time it takes
        // does not tell.
        let found = self.redeemable(store, link, surface).await?;
        let words = AccountWords::of(found.as_ref().map(|found| &found.address));
        let chosen = password.chosen(&words, self.breached)?;
        let turn = self.hashing.turn().await.ok_or(ActivationError::Busy)?;
        let hashed = self.hashing.hash(store, turn, chosen).await?;
        // Again: it may have expired, or the account have changed, meanwhile.
        // One that began to work, or whose account has another address now,
        // is refused too: the words of that address were not looked for.
        let Redeemable {
            account,
            generation,
            hash,
            ..
        } = self
            .redeemable(store, link, surface)
            .await?
            .filter(|now| {
                found.is_some_and(|before| {
                    (before.account, before.address) == (now.account, now.address.clone())
                })
            })
            .ok_or(ActivationError::LinkRefused)?;
        let mut batch = Batch::new(actor, origin, store.wall_time_unix_ms()?);
        batch.push::<AuthFamily>(AuthOp::RedeemActivationLink(RedeemActivationLink {
            account,
            principal: surface,
            generation,
            hash,
            password: hashed,
        }));
        batch.push::<AuditFamily>(tabellarius_audit::entry(
            Action::AccountPasswordSet,
            Target::Account(account),
        ));
        self.submit_new_password(store, account, batch).await??;
        Ok(account)
    }

    /// What `link` sets the password of where a `surface` presents it; none
    /// when it does not work there.
    async fn redeemable(
        &self,
        store: &Store,
        link: &str,
        surface: PrincipalType,
    ) -> Result<Option<Redeemable>, ActivationError> {
        let now = store.wall_time_unix_ms()?;
        let hashes: Vec<_> = link::hashes(store, surface, link)?
            .into_iter()
            .map(|(generation, hash)| (generation.get(), hash))
            .collect();
        let found = store
            .read(DatabaseName::Global, move |connection| {
                let mut select = connection.prepare(
                    "SELECT account FROM auth_activation_links
                     WHERE hash = ?1 AND key_generation = ?2 AND principal = ?3
                         AND expires_at > ?4 AND issued_at <= ?5",
                )?;
                for (generation, hash) in hashes {
                    let mut rows =
                        select.query((hash, generation, surface.code(), now, issued_by(now)))?;
                    if let Some(row) = rows.next()? {
                        return Ok(Some((row.get::<_, i64>(0)?, generation, hash)));
                    }
                }
                Ok(None)
            })
            .await?;
        Ok(found.and_then(|(account, generation, hash)| {
            let account = self
                .accounts
                .of(id_of(account)?)
                .filter(|found| found.state == AccountState::Active && found.principal == surface)?
                .account;
            Some(Redeemable {
                account,
                address: self.accounts.address_of(account)?,
                generation,
                hash,
            })
        }))
    }

    /// Writes the failed sign-ins to the journal, those of each interval
    /// together, until `store` is closed.
    pub async fn run(&self, store: &Store) {
        loop {
            self.failed.notified().await;
            tokio::time::sleep(JOURNAL_COMMIT_INTERVAL).await;
            match self.flush(store).await {
                Ok(()) => {}
                Err(StoreError::Closed) => return,
                Err(error) => {
                    tracing::error!("failed sign-ins are not in the journal: {error}");
                }
            }
        }
    }

    /// Hands the failures counted so far to the journal of `store`, which
    /// commits them when it closes at the latest: for the end of the server,
    /// once nobody signs in any more.
    pub async fn flush(&self, store: &Store) -> Result<(), StoreError> {
        let mut written = Ok(());
        for rows in [self.failures.take(), self.refusals.take()]
            .into_iter()
            .flatten()
        {
            written = written.and(store.journal(DatabaseName::Global, rows).await);
        }
        written
    }

    /// Deletes the links that expired or were issued while the clock was
    /// ahead, the sign-ins past their retention and the last uses of App
    /// passwords that are gone, and puts pseudonyms in the place of the
    /// addresses that are due.
    pub async fn prune(&self, store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
        // By the clock links are issued and used by: `now_unix_ms` may be the
        // mark of a store that does not trust that clock, and a link would
        // be deleted as soon as it is issued.
        let issued_by_unix_ms = issued_by(store.wall_time_unix_ms()?);
        let useless = store
            .read(DatabaseName::Global, move |connection| {
                connection.query_row(
                    "SELECT EXISTS (SELECT 1 FROM auth_activation_links
                                    WHERE expires_at <= ?1 OR issued_at > ?2)",
                    (now_unix_ms, issued_by_unix_ms),
                    |row| row.get(0),
                )
            })
            .await?;
        if useless {
            let mut batch = Batch::new(
                Actor::new(ActingPrincipal::System),
                Origin::System,
                now_unix_ms,
            );
            batch.push::<AuthFamily>(AuthOp::PruneActivationLinks(PruneActivationLinks {
                expired_by_unix_ms: now_unix_ms,
                issued_by_unix_ms,
            }));
            store.submit(DatabaseName::Global, batch).await?;
        }
        let before = |age: Duration| now_unix_ms.saturating_sub(milliseconds(age));
        for table in [SIGN_INS, SENDING_SIGN_INS] {
            for rows in [
                journal::delete(table, before(SECURITY_EVENTS_RETENTION)),
                self.pseudonyms
                    .replace(table, before(SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER)),
            ] {
                store.journal(DatabaseName::Global, rows).await?;
            }
        }
        app_password::forget_uses(store).await
    }
}

/// The password hash of `account` and whether it has a second factor.
async fn stored_credentials(
    store: &Store,
    account: i64,
) -> Result<(Option<String>, bool), StoreError> {
    store
        .read(DatabaseName::Global, move |connection| {
            connection.query_row(
                "SELECT (SELECT hash FROM auth_passwords WHERE account = ?1),
                        EXISTS (SELECT 1 FROM auth_second_factors WHERE account = ?1)",
                [account],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .await
}
