//! What a session needs from the server it runs in, and what it gives.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    IMAP_LONG_COMMANDS_MAX, IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX, IMAP_SESSIONS_PER_ACCOUNT_MAX,
};
use tabellarius_types::peer::Peer;
use tokio::sync::Semaphore;

use crate::credential::Credential;

/// What the sessions of a server share.
pub struct Server {
    pub(crate) site: Arc<dyn Site>,
    pub(crate) sessions: Arc<AccountSessions>,
    /// The room for commands longer than a peer may send before it signs in.
    pub(crate) long_commands: Arc<Semaphore>,
}

impl Server {
    /// The one server of a process: it counts the sessions of each account.
    pub fn new(site: Arc<dyn Site>) -> Self {
        Self {
            site,
            sessions: Arc::default(),
            long_commands: Arc::new(Semaphore::new(IMAP_LONG_COMMANDS_MAX)),
        }
    }
}

/// What a session asks of the server it runs in. No method may block.
pub trait Site: Send + Sync {
    /// The name of an account in the logs.
    fn account_pseudonym(&self, account: AccountId) -> String;

    /// Counts what happened in a session.
    fn count(&self, event: Event);
}

/// Says whose a credential is, for one connection protected by TLS: whoever
/// makes it holds the proof of that.
pub trait SignIn: Send + Sync {
    /// The account `credential` signs `peer` in to, and until when.
    ///
    /// The future is dropped, and the session closed, once the peer had its
    /// time to sign in or the server waits no more.
    fn sign_in(&self, credential: Credential, peer: Peer) -> SigningIn<'_>;
}

/// What becomes of a credential.
pub type SigningIn<'a> = Pin<Box<dyn Future<Output = Result<SignedIn, SignInFailure>> + Send + 'a>>;

/// Whom a credential signs in, and for how long.
pub struct SignedIn {
    /// The account.
    pub account: AccountId,
    /// Completes once the session has to end, because what it was opened with
    /// was taken back. The session keeps it until then or until it ends by
    /// itself, and starts no command once it completed.
    pub until: Until,
}

/// See [`SignedIn::until`]. It is polled now and then with a waker that wakes
/// nobody, and has to wake the last one it was polled with.
pub type Until = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Why nobody is signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInFailure {
    /// The credential is no good, for whatever reason: the peer is told the
    /// same for each.
    Refused,
    /// The server cannot tell now. The peer is told so, for its password may
    /// be right, and it has not failed.
    Unavailable,
    /// There were too many before, and nothing was looked at of this one. The
    /// peer is told so, for its password may be right.
    Limited {
        /// How long until the next one is looked at.
        wait: Duration,
    },
}

/// The sessions each account has open.
#[derive(Default)]
pub(crate) struct AccountSessions(Mutex<HashMap<AccountId, OfAccount>>);

/// What the sessions of one account share.
struct OfAccount {
    open: usize,
    /// Its share of [`Server::long_commands`].
    long_commands: Arc<Semaphore>,
}

impl Default for OfAccount {
    fn default() -> Self {
        Self {
            open: 0,
            long_commands: Arc::new(Semaphore::new(IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX)),
        }
    }
}

impl AccountSessions {
    /// A place for one more session of `account`, or nothing when it has as
    /// many as it may.
    pub(crate) fn enter(self: &Arc<Self>, account: AccountId) -> Option<AccountPlace> {
        let mut accounts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let of_account = accounts.entry(account).or_default();
        if of_account.open >= IMAP_SESSIONS_PER_ACCOUNT_MAX {
            return None;
        }
        of_account.open += 1;
        Some(AccountPlace {
            sessions: Arc::clone(self),
            account,
            long_commands: Arc::clone(&of_account.long_commands),
        })
    }
}

/// One session of an account, until this is dropped.
pub(crate) struct AccountPlace {
    sessions: Arc<AccountSessions>,
    pub(crate) account: AccountId,
    /// The share of the account in [`Server::long_commands`].
    pub(crate) long_commands: Arc<Semaphore>,
}

impl Drop for AccountPlace {
    fn drop(&mut self) {
        let mut accounts = self
            .sessions
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Entry::Occupied(mut of_account) = accounts.entry(self.account) {
            of_account.get_mut().open -= 1;
            if of_account.get().open == 0 {
                of_account.remove();
            }
        }
    }
}

/// Declares [`Event`] with the list of its values, which cannot miss one.
macro_rules! events {
    ($($(#[$about:meta])* $event:ident,)*) => {
        /// What happened in a session, to be counted. None says of whom.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Event {
            $($(#[$about])* $event,)*
        }

        impl Event {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$event,)*];
        }
    };
}

events! {
    /// A peer did not sign in with what it sent.
    SignInRefused,
    /// The server could not tell whose a credential is.
    SignInUnavailable,
    /// A sign-in was not looked at, for too many before it.
    SignInLimited,
    /// A session was closed for its failed sign-ins.
    TooManyFailedSignIns,
    /// A session was closed for the commands in a row that were refused with
    /// `BAD`.
    TooManyBadCommands,
    /// A session was closed at its sign-in: its account has as many as it
    /// may.
    TooManySessions,
    /// A literal was refused before it was sent, for being too large.
    LiteralTooLarge,
    /// A session was closed for a command too long whose end nobody waits
    /// for.
    CommandTooLong,
    /// A session was closed for a bare CR or LF: what follows could be taken
    /// for commands.
    InvalidFraming,
    /// A session was closed for bytes found after `STARTTLS` before its
    /// answer. Those a socket did not have yet when it was looked at make the
    /// handshake fail instead.
    BytesBeforeTls,
    /// A session was closed for the time its peer took: to sign in, to send a
    /// command or the next one, or to read an answer.
    TimedOut,
    /// A session was closed because what its peer signed in with was taken
    /// back, or its account is no longer active.
    SignedOut,
    /// A session ended because the code failed.
    SessionPanicked,
}
