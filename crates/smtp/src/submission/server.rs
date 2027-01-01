//! What a session that submits needs from the server it runs in, and what it
//! gives.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_directory::Resolution;
use tabellarius_identity::SendingIdentity;
use tabellarius_queue::{NoPlaces, SendingPeriod, SuppressedBy, SuppressedRecipient};
use tabellarius_store::Spool;
use tabellarius_tls::{ServerTls, TlsProof};
use tabellarius_types::Clock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{OUTGOING_HEADERS_BYTES, SUBMISSION_SESSIONS_PER_IDENTITY_MAX};
use tabellarius_types::peer::Peer;
use tabellarius_types::sending::{SendingIdentityType, SendingLimits};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::header::SubmittedText;
use crate::guesses::Guesses;
use crate::server::events;
use crate::session::SharedEvent;

/// What the sessions that submit share: one for the process.
pub struct SubmissionServer {
    pub(super) site: Arc<dyn SubmissionSite>,
    pub(super) spool: Spool,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) tls: Arc<ServerTls>,
    pub(super) guesses: Arc<Guesses>,
    pub(super) sessions: Sessions,
    /// The bytes the headers being written again may take.
    pub(super) headers: Arc<Semaphore>,
}

impl SubmissionServer {
    /// One that asks `site`, keeps what comes in in `spool`, dates it by
    /// `clock` and makes its handshakes with `tls`. `guesses` are those of port
    /// 25: whoever guesses recipients does on the port that answers.
    pub fn new(
        site: Arc<dyn SubmissionSite>,
        spool: Spool,
        clock: Arc<dyn Clock>,
        tls: Arc<ServerTls>,
        guesses: Arc<Guesses>,
    ) -> Self {
        Self {
            site,
            spool,
            clock,
            tls,
            guesses,
            sessions: Sessions::default(),
            headers: Arc::new(Semaphore::new(OUTGOING_HEADERS_BYTES)),
        }
    }
}

/// The sessions each Sending identity has.
#[derive(Clone, Default)]
pub(super) struct Sessions(Arc<Mutex<HashMap<SendingIdentityId, usize>>>);

/// The place of a session among those of its identity, until this is dropped.
pub(super) struct SessionPlace {
    sessions: Sessions,
    identity: SendingIdentityId,
}

impl Sessions {
    /// A place for one more of `identity`, unless it has
    /// [`SUBMISSION_SESSIONS_PER_IDENTITY_MAX`].
    pub(super) fn enter(&self, identity: SendingIdentityId) -> Option<SessionPlace> {
        let mut open = self.lock();
        let count = open.entry(identity).or_default();
        if *count >= SUBMISSION_SESSIONS_PER_IDENTITY_MAX {
            return None;
        }
        *count += 1;
        Some(SessionPlace {
            sessions: self.clone(),
            identity,
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<SendingIdentityId, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for SessionPlace {
    fn drop(&mut self) {
        let mut open = self.sessions.lock();
        if let Some(count) = open.get_mut(&self.identity) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.identity);
            }
        }
    }
}

/// What a session asks of the server it runs in. It keeps no answer but the
/// identity, which it reads once for a message. No method may block.
pub trait SubmissionSite: Send + Sync {
    /// The name the server gives itself.
    fn mail_host(&self) -> DomainName;

    /// The largest message taken now, in bytes.
    fn max_message_size(&self) -> usize;

    /// Who signs in with `credential` from `peer`, over the TLS `proof` tells
    /// of.
    fn sign_in<'a>(
        &'a self,
        credential: SubmissionCredential,
        peer: &'a Peer,
        proof: &'a TlsProof,
    ) -> Pin<Box<dyn Future<Output = Result<SubmissionAccess, SubmissionRefusal>> + Send + 'a>>;

    /// The Sending identity `identity` as it is now; none when it is gone.
    fn identity(&self, identity: SendingIdentityId) -> Option<Arc<SendingIdentity>>;

    /// What `local_part@domain` leads to, the domain in the form the DNS has.
    fn resolve(&self, local_part: &str, domain: &str) -> Resolution;

    /// Whether mail leaves for other servers.
    fn is_sending(&self) -> bool;

    /// What keeps `identity` from writing to `recipient` now, if its Suppression
    /// list has it. For one in a domain of this server (`is_local`) a list counts
    /// as [`Outbound::suppression`](tabellarius_queue::Outbound::suppression) says.
    fn suppression<'a>(
        &'a self,
        identity: SendingIdentityId,
        recipient: &'a AddressKey,
        is_local: bool,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SuppressedBy>, SuppressionUnread>> + Send + 'a>>;

    /// Records `recipients`, each address once, which were refused to `identity`
    /// for its Suppression list in a transaction that ended at `at_unix_ms`
    /// without a message. Returns at once.
    fn note_suppressed(
        &self,
        identity: SendingIdentityId,
        at_unix_ms: i64,
        recipients: Vec<SuppressedRecipient>,
    );

    /// Whether `identity` may write to `recipients` more now. Nothing is taken.
    fn look(
        &self,
        identity: SendingIdentityId,
        limits: &SendingLimits,
        recipients: u32,
    ) -> Result<(), NoPlaces>;

    /// Queues `submission` for all its recipients or for none.
    /// [`Submitted::Stored`] means that it is on stable storage, and the
    /// implementation then has the line of the message in the logs. So it has
    /// when the session is dropped before the answer. What did not come to its
    /// commit at [`Submission::given_up_at`] is not stored any more.
    fn submit(
        &self,
        submission: Submission,
    ) -> Pin<Box<dyn Future<Output = Submitted> + Send + '_>>;

    /// Counts what happened in a session.
    fn count(&self, event: SubmissionEvent);
}

/// What a client signs in with. It is wiped when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct SubmissionCredential {
    /// As the client sent it.
    pub login: Zeroizing<String>,
    /// As the client sent it.
    pub secret: Zeroizing<String>,
}

/// Shows nothing of it.
impl fmt::Debug for SubmissionCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SubmissionCredential")
            .finish_non_exhaustive()
    }
}

/// What a right credential opens.
pub struct SubmissionAccess {
    /// Who submits.
    pub identity: SendingIdentityId,
    /// Until when.
    pub until: Box<dyn AccessEnd>,
}

/// Tells when an access is over: its credential was revoked, or its identity
/// suspended, deleted or restricted to other sources.
pub trait AccessEnd: Send + Sync {
    /// Whether it is.
    fn is_over(&self) -> bool;

    /// Returns once it is.
    fn over(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Why nobody is signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionRefusal {
    /// The credential opens nothing here, whatever the reason: the client is not
    /// told which.
    Refused,
    /// Too many came before it. It was not looked at.
    Limited {
        /// Until the next one is.
        wait: Duration,
    },
    /// The server cannot tell now.
    Unavailable,
}

/// A Suppression list cannot be read now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the Suppression list cannot be read")]
pub struct SuppressionUnread;

/// A message to be queued, with what the client said of it.
pub struct Submission {
    /// Names the message in the reply, in its `Received` header and in the
    /// logs. No other message has it.
    pub id: String,
    /// Who submits it.
    pub identity: SendingIdentityId,
    /// What sort of mail they send.
    pub kind: SendingIdentityType,
    /// What they may send, as it was when the message began.
    pub limits: SendingLimits,
    /// Where they are. It is in no header.
    pub peer: Peer,
    /// The name the client gave itself, as one word. It is in no header.
    pub hello: String,
    /// The sender, as the client wrote it.
    pub sender: String,
    /// Whether the client said `SMTPUTF8`.
    pub smtputf8: bool,
    /// The recipients, at least one and each address once, as the client wrote
    /// them.
    pub recipients: Vec<String>,
    /// Those the Suppression list of the identity refused, each address once. The
    /// message does not go to them: they are recorded with it.
    pub suppressed: Vec<SuppressedRecipient>,
    /// The lines of the value of the `Received` header to put above it.
    pub received: [String; 2],
    /// When its end was read, in UTC Unix milliseconds.
    pub submitted_at_unix_ms: i64,
    /// When it is too late to store it:
    /// [`SMTP_DELIVERY_TIMEOUT`](tabellarius_types::limits::SMTP_DELIVERY_TIMEOUT)
    /// after its end, the time it waited in the session included.
    pub given_up_at: Instant,
    /// The message to send.
    pub text: SubmittedText,
}

/// Shows nothing of what the client said.
impl fmt::Debug for Submission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Submission")
            .field("identity", &self.identity)
            .field("recipients", &self.recipients.len())
            .field("size", &self.text.size())
            .finish_non_exhaustive()
    }
}

/// What became of a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// It is on stable storage.
    Stored,
    /// Others took the places its identity had left. Nothing of it is stored.
    NoPlaces(NoPlaces),
    /// One of its recipients cannot be served any more. Nothing of it is stored.
    RecipientGone,
    /// It is not stored for a reason that may pass, or nobody can tell.
    NotStored,
}

events! {
    /// What happened in a session that submits, to be counted. None says of whom.
    SubmissionEvent:
    /// A message was acknowledged.
    MessageStored,
    /// A message was refused for good.
    MessageRefused,
    /// A message was refused for now.
    MessageDeferred,
    /// A sender was refused in `MAIL`: its identity may not send as it, or it
    /// is the null one.
    SenderRefused,
    /// A message was refused for its `From`, which its identity may not send as.
    /// It counts as [`SubmissionEvent::MessageRefused`] too.
    FromRefused,
    /// A message was refused for its header: malformed, too long, or without one
    /// author. It counts as [`SubmissionEvent::MessageRefused`] too.
    HeaderRefused,
    /// A message was refused for the recipients its identity has in a minute. It
    /// counts as [`SubmissionEvent::MessageRefused`] or
    /// [`SubmissionEvent::MessageDeferred`] too, as the next two do.
    MinuteLimit,
    /// The same for those of an hour.
    HourLimit,
    /// The same for those of a day.
    DayLimit,
    /// A recipient was refused for good.
    RecipientRefused,
    /// A recipient was refused for the Suppression list of its identity. It
    /// counts as [`SubmissionEvent::RecipientRefused`] too.
    RecipientSuppressed,
    /// A recipient was refused for now.
    RecipientDeferred,
    /// A recipient was one more than a message of its identity may have. It
    /// counts as [`SubmissionEvent::RecipientDeferred`] too.
    MessageLimit,
    /// A recipient of another server was refused while no mail leaves. It counts
    /// as [`SubmissionEvent::RecipientDeferred`] too.
    SendingOff,
    /// Somebody signed in.
    SignedIn,
    /// A sign-in was refused.
    SignInRefused,
    /// A sign-in was not looked at, for those before it.
    SignInLimited,
    /// A sign-in could not be judged.
    SignInUnavailable,
    /// An identity that signed in had as many sessions as it may.
    TooManySessions,
    /// A session was closed for the sign-ins that failed.
    TooManyFailedSignIns,
    /// A connection was closed that did not sign in in time.
    SignInTimedOut,
    /// A session was closed because its access was over.
    AccessEnded,
    /// A session ended because the code failed.
    SessionPanicked,
    /// A session was closed for the time its client took once it had signed in.
    TimedOut,
    /// A session was closed for the commands that brought no message.
    TooManyCommands,
    /// The refusal of an unknown recipient had to wait, for those the address
    /// of the client named before ([`Guesses`]).
    TooManyUnknownRecipients,
    /// A session was closed for the bytes sent past the largest message, or in
    /// chunks nobody asked for.
    TooManyBytes,
    /// A session was closed for a bare CR or LF, or for a `BDAT` nobody can
    /// read.
    InvalidFraming,
    /// A session was closed for bytes found after `STARTTLS` before its reply.
    BytesBeforeTls,
    /// A TLS handshake failed, and the connection with it.
    HandshakeFailed,
}

impl SubmissionEvent {
    /// That of a message with more recipients than its identity has places for.
    pub(super) const fn of_limit(period: SendingPeriod) -> Self {
        match period {
            SendingPeriod::Minute => Self::MinuteLimit,
            SendingPeriod::Hour => Self::HourLimit,
            SendingPeriod::Day => Self::DayLimit,
        }
    }
}

impl From<SharedEvent> for SubmissionEvent {
    fn from(event: SharedEvent) -> Self {
        match event {
            SharedEvent::RecipientRefused => Self::RecipientRefused,
            SharedEvent::RecipientDeferred => Self::RecipientDeferred,
            SharedEvent::SessionPanicked => Self::SessionPanicked,
            SharedEvent::TimedOut => Self::TimedOut,
            SharedEvent::TooManyCommands => Self::TooManyCommands,
            SharedEvent::TooManyBytes => Self::TooManyBytes,
            SharedEvent::InvalidFraming => Self::InvalidFraming,
            SharedEvent::BytesBeforeTls => Self::BytesBeforeTls,
            SharedEvent::HandshakeFailed => Self::HandshakeFailed,
        }
    }
}
