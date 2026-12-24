//! What a session needs from the server it runs in, and what it gives.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::mem::{Discriminant, discriminant};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_delivery::{Delivery, DeliveryError};
use tabellarius_directory::Directory;
use tabellarius_search::Search;
use tabellarius_store::{Store, StoreError};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES, IMAP_APPENDS_MAX, IMAP_APPENDS_PER_ACCOUNT_MAX,
    IMAP_CHANGES_BYTES, IMAP_FAULT_LOG_INTERVAL, IMAP_LONG_COMMANDS_MAX,
    IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX, IMAP_ORDERS_PLACES_MAX, IMAP_OUTLINES_MAX,
    IMAP_READ_JOBS_BYTES, IMAP_READ_JOBS_PER_ACCOUNT_MAX, IMAP_SAVED_RESULTS_BYTES,
    IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES, IMAP_SELECTED_MESSAGES_MAX,
    IMAP_SELECTED_MESSAGES_PER_ACCOUNT_MAX, IMAP_SESSIONS_PER_ACCOUNT_MAX, SPOOL_PIECE_BYTES,
};
use tabellarius_types::peer::Peer;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep};

use crate::credential::Credential;

/// What the sessions of a server share.
pub struct Server {
    pub(crate) site: Arc<dyn Site>,
    pub(crate) sessions: Arc<AccountSessions>,
    /// The room for commands longer than a peer may send before it signs in.
    pub(crate) long_commands: Arc<Semaphore>,
    /// The places of [`Self::long_commands`] the orders may have.
    pub(crate) orders: Arc<Semaphore>,
    /// The room for the messages of the selected Mailboxes.
    pub(crate) selected_messages: Arc<Semaphore>,
    /// The bytes of the search results that are saved.
    pub(crate) saved_results: Arc<Semaphore>,
    /// The room for the messages that come to a file of the spool.
    pub(crate) appends: Arc<Semaphore>,
    /// The room of the reads of messages under way.
    pub(crate) reads: Reads,
    /// The memory of the changes of messages under way
    /// ([`IMAP_CHANGES_BYTES`]).
    pub(crate) changes: SharedMemory,
    /// Every search of every session: it says how many run, and in whose turn.
    pub(crate) search: Search,
    /// Where the mail is.
    pub(crate) store: Arc<Store>,
    /// The failures that were logged lately.
    pub(crate) faults: LoggedFaults,
    /// Whose the mail is.
    pub(crate) directory: Arc<Directory>,
    /// What reads a message whole again, among the mail that comes, and puts
    /// those of `APPEND` in a Mailbox.
    pub(crate) delivery: Arc<Delivery>,
}

/// When each kind of failure was last logged. Every session may run into one,
/// as often as its client asks for something.
#[derive(Default)]
pub(crate) struct LoggedFaults(Mutex<HashMap<Fault, Instant>>);

/// A kind of failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Fault {
    Store(Discriminant<StoreError>),
    /// The bytes of a message are gone or damaged, which tells nothing of the
    /// others.
    Message,
    Delivery(Discriminant<DeliveryError>),
}

impl From<&StoreError> for Fault {
    fn from(error: &StoreError) -> Self {
        Self::Store(discriminant(error))
    }
}

impl From<&DeliveryError> for Fault {
    fn from(error: &DeliveryError) -> Self {
        match error {
            DeliveryError::NotStored(error) => error.into(),
            error => Self::Delivery(discriminant(error)),
        }
    }
}

impl LoggedFaults {
    /// Whether to log `fault` now: none of its kind was for
    /// [`IMAP_FAULT_LOG_INTERVAL`]. The caller does it when this says so,
    /// since it is not said twice.
    pub(crate) fn is_to_log(&self, fault: Fault) -> bool {
        // The clock of the timers, as for every limit of a session.
        let now = sleep(Duration::ZERO).deadline();
        let mut logged = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let last = logged.get(&fault);
        let is_due = last.is_none_or(|at| now.duration_since(*at) >= IMAP_FAULT_LOG_INTERVAL);
        if is_due {
            logged.insert(fault, now);
        }
        is_due
    }
}

/// The memory the sessions have together for something.
pub(crate) struct SharedMemory {
    units: Arc<Semaphore>,
    bytes: u64,
}

impl SharedMemory {
    /// The bytes one permit stands for: a semaphore takes 32 bits of them at
    /// once.
    const UNIT_BYTES: u64 = 1_024;

    fn of(bytes: u64) -> Self {
        let units = usize::try_from(bytes / Self::UNIT_BYTES);
        Self {
            units: Arc::new(Semaphore::new(units.unwrap_or(0))),
            bytes,
        }
    }

    /// Waits for `bytes`, or for all there is when that is less. The first to
    /// wait is the first served. `None` never comes: nobody closes this.
    pub(crate) async fn take(&self, bytes: u64) -> Option<OwnedSemaphorePermit> {
        let units = bytes.min(self.bytes).div_ceil(Self::UNIT_BYTES);
        let units = u32::try_from(units).ok()?;
        Arc::clone(&self.units).acquire_many_owned(units).await.ok()
    }

    fn in_use(&self) -> u64 {
        let units = self.bytes / Self::UNIT_BYTES;
        let free = self.units.available_permits() as u64;
        units.saturating_sub(free) * Self::UNIT_BYTES
    }
}

/// The memory the sessions have together to read messages
/// ([`IMAP_READS_BYTES`](tabellarius_types::limits::IMAP_READS_BYTES)).
pub(crate) struct Reads {
    jobs: SharedMemory,
    outlines: Arc<Semaphore>,
}

impl Reads {
    fn new() -> Self {
        Self {
            jobs: SharedMemory::of(IMAP_READ_JOBS_BYTES),
            outlines: Arc::new(Semaphore::new(IMAP_OUTLINES_MAX)),
        }
    }

    /// Waits for `bytes` for a job, as [`SharedMemory::take`] does: whoever
    /// calls this has a share of its account ([`AccountPlace::read_jobs`]), so
    /// the others wait for few.
    pub(crate) async fn take(&self, bytes: u64) -> Option<OwnedSemaphorePermit> {
        self.jobs.take(bytes).await
    }

    /// Waits for the room of an outline, on the same terms.
    pub(crate) async fn keep_outline(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.outlines).acquire_owned().await.ok()
    }
}

impl Server {
    /// The one server of a process, for the mail of `store`: it counts the
    /// sessions of each account. `directory` and `delivery` are those of the
    /// process too.
    pub fn new(
        site: Arc<dyn Site>,
        store: Arc<Store>,
        directory: Arc<Directory>,
        delivery: Arc<Delivery>,
    ) -> Self {
        Self {
            site,
            sessions: Arc::default(),
            long_commands: Arc::new(Semaphore::new(IMAP_LONG_COMMANDS_MAX)),
            orders: Arc::new(Semaphore::new(IMAP_ORDERS_PLACES_MAX)),
            selected_messages: Arc::new(Semaphore::new(IMAP_SELECTED_MESSAGES_MAX)),
            saved_results: Arc::new(Semaphore::new(IMAP_SAVED_RESULTS_BYTES)),
            appends: Arc::new(Semaphore::new(IMAP_APPENDS_MAX)),
            reads: Reads::new(),
            changes: SharedMemory::of(IMAP_CHANGES_BYTES),
            search: Search::new(),
            store,
            faults: LoggedFaults::default(),
            directory,
            delivery,
        }
    }

    /// The same server with room for `messages` in the selected Mailboxes of
    /// all its sessions, and not for [`IMAP_SELECTED_MESSAGES_MAX`].
    pub fn selecting_at_most(self, messages: usize) -> Self {
        Self {
            selected_messages: Arc::new(Semaphore::new(messages)),
            ..self
        }
    }

    /// The memory the jobs that read messages have, in bytes: at most
    /// [`IMAP_READ_JOBS_BYTES`], and for one account that of
    /// [`IMAP_READ_JOBS_PER_ACCOUNT_MAX`] jobs.
    pub fn read_memory_in_use(&self) -> u64 {
        self.reads.jobs.in_use()
    }
}

/// What a session asks of the server it runs in. No method may block.
pub trait Site: Send + Sync {
    /// The name of an account in the logs.
    fn account_pseudonym(&self, account: AccountId) -> String;

    /// The bytes the mail of an account may take, if there is a limit.
    fn quota_bytes(&self, account: AccountId) -> Option<u64>;

    /// The largest message an `APPEND` may bring, in bytes.
    fn max_message_size(&self) -> usize;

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
    /// The one search for an order that is under way.
    order_search: Arc<Semaphore>,
    /// Its share of [`Server::selected_messages`].
    selected_messages: Arc<Semaphore>,
    /// Its share of [`Server::saved_results`].
    saved_results: Arc<Semaphore>,
    /// Its share of the jobs of [`Server::reads`].
    read_jobs: Arc<Semaphore>,
    /// The one message of its own that is read again whole, or whose outline
    /// is kept.
    whole_message: Arc<Semaphore>,
    /// Its share of [`Server::appends`].
    appends: Arc<Semaphore>,
    /// The pieces of the memory of the spool its messages may take.
    spool_pieces: Arc<Semaphore>,
}

impl Default for OfAccount {
    fn default() -> Self {
        Self {
            open: 0,
            long_commands: Arc::new(Semaphore::new(IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX)),
            order_search: Arc::new(Semaphore::new(1)),
            selected_messages: Arc::new(Semaphore::new(IMAP_SELECTED_MESSAGES_PER_ACCOUNT_MAX)),
            saved_results: Arc::new(Semaphore::new(IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES)),
            read_jobs: Arc::new(Semaphore::new(IMAP_READ_JOBS_PER_ACCOUNT_MAX)),
            whole_message: Arc::new(Semaphore::new(1)),
            appends: Arc::new(Semaphore::new(IMAP_APPENDS_PER_ACCOUNT_MAX)),
            spool_pieces: Arc::new(Semaphore::new(
                IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES / SPOOL_PIECE_BYTES,
            )),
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
            order_search: Arc::clone(&of_account.order_search),
            selected_messages: Arc::clone(&of_account.selected_messages),
            saved_results: Arc::clone(&of_account.saved_results),
            read_jobs: Arc::clone(&of_account.read_jobs),
            whole_message: Arc::clone(&of_account.whole_message),
            appends: Arc::clone(&of_account.appends),
            spool_pieces: Arc::clone(&of_account.spool_pieces),
        })
    }
}

/// One session of an account, until this is dropped.
pub(crate) struct AccountPlace {
    sessions: Arc<AccountSessions>,
    pub(crate) account: AccountId,
    /// The share of the account in [`Server::long_commands`].
    pub(crate) long_commands: Arc<Semaphore>,
    /// The turn of its searches for an order.
    pub(crate) order_search: Arc<Semaphore>,
    /// Its share of [`Server::selected_messages`].
    pub(crate) selected_messages: Arc<Semaphore>,
    /// Its share of [`Server::saved_results`].
    pub(crate) saved_results: Arc<Semaphore>,
    /// Its share of the jobs of [`Server::reads`].
    pub(crate) read_jobs: Arc<Semaphore>,
    /// The one message of its own that is read again whole, or whose outline
    /// is kept.
    pub(crate) whole_message: Arc<Semaphore>,
    /// Its share of [`Server::appends`].
    pub(crate) appends: Arc<Semaphore>,
    /// The pieces of [`IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES`].
    pub(crate) spool_pieces: Arc<Semaphore>,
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
    /// A session was closed for a command too long, or a message far too
    /// large, whose end nobody waits for.
    CommandTooLong,
    /// A session was closed for a bare CR or LF: what follows could be taken
    /// for commands.
    InvalidFraming,
    /// A session was closed for bytes found after `STARTTLS` before its
    /// answer. Those a socket did not have yet when it was looked at make the
    /// handshake fail instead.
    BytesBeforeTls,
    /// A session was closed because its peer ended `IDLE` with something else
    /// than `DONE`: what follows could be anything.
    IdleBroken,
    /// A session was closed for the time its peer took: to sign in, to send a
    /// command or the next one, or to read an answer.
    TimedOut,
    /// A session was closed because what its peer signed in with was taken
    /// back, or its account is no longer active.
    SignedOut,
    /// The store could not read or change the mail of an account.
    MailUnavailable,
    /// A message could not be given: its bytes are damaged or missing.
    MessageLost,
    /// The selected Mailboxes had no room for the messages of one more, or for
    /// those that arrived.
    TooManySelected,
    /// An `APPEND` was refused because too many large messages were coming.
    TooManyAppends,
    /// A `LIST` or `LSUB` was refused for what its patterns cost.
    ListTooCostly,
    /// A `SEARCH` was refused for what it asks, or stopped for the time it
    /// took.
    SearchTooCostly,
    /// A session ended because the code failed.
    SessionPanicked,
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;

    /// How many permits can be had at once.
    fn free(share: &Arc<Semaphore>) -> usize {
        share.available_permits()
    }

    #[tokio::test(start_paused = true)]
    async fn each_kind_of_failure_is_logged_once_in_a_while() {
        let faults = LoggedFaults::default();
        let closed = Fault::from(&StoreError::Closed);
        let other = Fault::from(&StoreError::RunningUser);
        let wrapped = Fault::from(&DeliveryError::NotStored(StoreError::Closed));
        assert_eq!(closed, wrapped);
        let almost = Duration::from_secs(1);
        for (elapsed, expected) in [
            (Duration::ZERO, true),
            (IMAP_FAULT_LOG_INTERVAL - almost, false),
            (almost, true),
        ] {
            tokio::time::advance(elapsed).await;
            for fault in [closed, other, Fault::Message] {
                assert_eq!(faults.is_to_log(fault), expected);
                assert!(!faults.is_to_log(fault));
            }
        }
    }

    #[test]
    fn the_sessions_of_an_account_have_one_share_of_the_reads() {
        let account = |n| AccountId::from_allocated(NonZeroU64::new(n).expect("a number"));
        let sessions = Arc::new(AccountSessions::default());
        let first = sessions.enter(account(7)).expect("room");
        let second = sessions.enter(account(7)).expect("room");
        let other = sessions.enter(account(8)).expect("room");
        let most = u32::try_from(IMAP_READ_JOBS_PER_ACCOUNT_MAX).expect("few");
        let jobs = Arc::clone(&first.read_jobs).try_acquire_many_owned(most);
        let whole = Arc::clone(&first.whole_message).try_acquire_owned();
        assert!(jobs.is_ok() && whole.is_ok());
        assert_eq!(
            (free(&second.read_jobs), free(&second.whole_message)),
            (0, 0)
        );
        assert_eq!(free(&other.read_jobs), IMAP_READ_JOBS_PER_ACCOUNT_MAX);
        assert_eq!(free(&other.whole_message), 1);
    }
}
