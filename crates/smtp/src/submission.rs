//! The rules of submission, on ports 465 and 587: who may send, as whom and how
//! much.

mod addresses;
mod header;
mod reply;
mod server;
mod sign_in;
mod suppressed;

use std::any::Any;
use std::future::pending;
use std::slice::Iter;
use std::sync::Arc;
use std::time::Duration;

use smtp_proto_tab::request::receiver::RequestReceiver;
use smtp_proto_tab::{
    EhloResponse, Error, MAIL_BODY_7BIT, MAIL_BODY_8BITMIME, MAIL_SMTPUTF8, MailFrom, RcptTo,
    Request,
};
use tabellarius_directory::{Recipients, Resolution};
use tabellarius_identity::SendingIdentity;
use tabellarius_queue::{NoPlaces, SuppressedBy};
use tabellarius_store::Spool;
use tabellarius_tls::{ServerTls, Serves, TlsProof};
use tabellarius_types::Clock;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{
    SMTP_DELIVERY_TIMEOUT, SUBMISSION_SIGN_IN_TIMEOUT, SUBMISSION_SIGN_INS_FAILED_MAX,
    SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX,
};
use tabellarius_types::peer::Peer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

pub use header::{SubmittedReader, SubmittedText};
pub use server::{
    AccessEnd, Submission, SubmissionAccess, SubmissionCredential, SubmissionEvent,
    SubmissionRefusal, SubmissionServer, SubmissionSite, Submitted, SuppressionUnread,
};

use crate::connection::{self, Start, Stop};
use crate::extension::{LONGEST_SUBMISSION_LINE, submission_capabilities};
use crate::inbound::takes_mail;
use crate::reply::Reply;
use crate::session::{self, End, Policy, PolicyRequest, Received, Transaction, discard};
use crate::trace;
use addresses::Addresses;
use header::Came;
use server::SessionPlace;
use sign_in::{Asked, Step};
use suppressed::Suppressed;

/// How a connection that submits comes to be protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionStart {
    /// It starts with a handshake: port 465 (RFC 8314, section 3.3).
    Tls,
    /// It starts in plaintext, where a client can do nothing but `STARTTLS`:
    /// port 587.
    StartTls,
}

/// A client that comes to submit.
pub struct SubmissionClient {
    /// Where it is.
    pub peer: Peer,
    /// How its connection starts.
    pub start: SubmissionStart,
    /// What it holds until it signs in: dropped then, or with the session.
    pub stranger: Box<dyn Any + Send + Sync>,
}

/// Serves the session of `client` over `stream`, as [`serve`](crate::serve)
/// does one of port 25: what is said there of `goodbye`, of `cut`, of a panic
/// and of a caller that goes away holds here. A client that has not signed in
/// within [`SUBMISSION_SIGN_IN_TIMEOUT`] is told so and loses its connection.
///
/// The session holds
/// [`SUBMISSION_SESSION_BYTES`](tabellarius_types::limits::SUBMISSION_SESSION_BYTES)
/// at most, the text of its message and what the server shares aside.
pub async fn serve_submission<S>(
    stream: S,
    client: SubmissionClient,
    server: Arc<SubmissionServer>,
    goodbye: CancellationToken,
    cut: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    server.guesses.forget();
    let start = match client.start {
        SubmissionStart::Tls => Start::Tls,
        SubmissionStart::StartTls => Start::Plaintext,
    };
    let session = Session::of(Submitting {
        server,
        peer: client.peer,
        stranger: Some(client.stranger),
        proof: None,
        sign_in: SignIn::None,
        failed_sign_ins: 0,
        signed_in: None,
        named: None,
        excused: 0,
    });
    connection::serve(stream, session, start, Stop { goodbye, cut }).await;
}

type Session = session::Session<Submitting>;
type Turn = session::Turn<SubmissionEvent>;

/// What a session knows of its client.
pub(crate) struct Submitting {
    server: Arc<SubmissionServer>,
    peer: Peer,
    stranger: Option<Box<dyn Any + Send + Sync>>,
    /// Once the session is encrypted.
    proof: Option<TlsProof>,
    sign_in: SignIn,
    failed_sign_ins: usize,
    signed_in: Option<SignedIn>,
    /// The recipient whose place on a Suppression list is to be looked up.
    named: Option<Named>,
    /// The transactions since the last message that were excused
    /// ([`Policy::is_excused`]).
    excused: usize,
}

/// A recipient at another server that may be written to, unless its identity may
/// not.
struct Named {
    address: String,
    key: AddressKey,
}

/// Where a sign-in is.
enum SignIn {
    /// None is under way.
    None,
    /// The client was asked for more.
    Asked(Asked),
    /// It said all, and waits for the answer.
    Presented(SubmissionCredential),
}

/// Who signed in.
struct SignedIn {
    identity: SendingIdentityId,
    until: Box<dyn AccessEnd>,
    _place: SessionPlace,
}

/// What the client said of a message.
pub(crate) struct Mail {
    /// The identity as it was at `MAIL`: a change is for the next message.
    identity: Arc<SendingIdentity>,
    id: SendingIdentityId,
    sender: String,
    smtputf8: bool,
    recipients: Addresses,
    suppressed: Suppressed,
}

impl Mail {
    fn count(&self) -> u32 {
        u32::try_from(self.recipients.len()).unwrap_or(u32::MAX)
    }
}

impl Policy for Submitting {
    type Event = SubmissionEvent;
    type Mail = Mail;

    const FIRST_TIMEOUT: Duration = SUBMISSION_SIGN_IN_TIMEOUT;
    /// The mail of a shop would stop at its stale recipients. Whoever guesses
    /// with a stolen secret waits all the same ([`Guesses`](crate::Guesses)).
    const REFUSED_RECIPIENTS: Option<(usize, SubmissionEvent)> = None;
    const TAKES_SECRETS: bool = true;

    fn receiver() -> RequestReceiver {
        RequestReceiver::with_credentials(LONGEST_SUBMISSION_LINE, sign_in::LONGEST_LINE)
    }

    fn serves(mail_host: &DomainName) -> Serves<'_> {
        Serves::Submission { mail_host }
    }

    fn mail_host(&self) -> DomainName {
        self.server.site.mail_host()
    }

    fn max_message_size(&self) -> usize {
        self.server.site.max_message_size()
    }

    fn spool(&self) -> &Spool {
        &self.server.spool
    }

    fn clock(&self) -> &dyn Clock {
        &*self.server.clock
    }

    fn tls(&self) -> &ServerTls {
        &self.server.tls
    }

    fn count(&self, event: SubmissionEvent) {
        let is_late_to_sign_in = event == SubmissionEvent::TimedOut && self.signed_in.is_none();
        self.server.site.count(match is_late_to_sign_in {
            true => SubmissionEvent::SignInTimedOut,
            false => event,
        });
    }

    /// A valid one: a client that signs in is not to get used to another.
    fn has_certificate(&self) -> bool {
        let mail_host = self.mail_host();
        self.server.tls.has_valid_certificate(&mail_host)
    }

    fn encrypted(&mut self, proof: TlsProof) {
        self.proof = Some(proof);
    }

    fn ending(&self) -> Option<(Reply, SubmissionEvent)> {
        let is_over = self
            .signed_in
            .as_ref()
            .is_some_and(|signed_in| signed_in.until.is_over());
        is_over.then_some((reply::ACCESS_ENDED, SubmissionEvent::AccessEnded))
    }

    async fn ended(&self) {
        match &self.signed_in {
            Some(signed_in) => signed_in.until.over().await,
            None => pending().await,
        }
    }

    fn offer(session: &Session, reply: &mut EhloResponse<&str>) {
        let is_signed_in = session.policy.signed_in.is_some();
        let is_encrypted = session.is_encrypted();
        reply.capabilities =
            submission_capabilities(is_encrypted, session.may_start_tls(), is_signed_in);
        reply.auth_mechanisms = sign_in::MECHANISMS;
    }

    fn refuse(session: &Session, request: &Request<String>) -> Option<Reply> {
        let is_encrypted = session.is_encrypted();
        let is_signed_in = session.policy.signed_in.is_some();
        match request {
            Request::Auth { .. } if !is_encrypted => Some(reply::TLS_FOR_CREDENTIALS),
            Request::Mail { .. }
            | Request::Rcpt { .. }
            | Request::Data
            | Request::Bdat { .. }
            | Request::Vrfy { .. }
                if !is_encrypted =>
            {
                Some(reply::START_TLS_FIRST)
            }
            Request::Mail { .. } | Request::Rcpt { .. } | Request::Data | Request::Bdat { .. }
                if !is_signed_in =>
            {
                Some(reply::SIGN_IN_FIRST)
            }
            _ => None,
        }
    }

    fn answer(session: &mut Session, request: PolicyRequest) -> Turn {
        match request {
            PolicyRequest::Mail(from) => Turn::Reply(session.mail(from)),
            PolicyRequest::Rcpt(to) => session.rcpt(to),
            PolicyRequest::Xclient(_) | PolicyRequest::Xforward(_) => {
                Turn::ReplyNow(Reply::NOT_IMPLEMENTED)
            }
            PolicyRequest::Auth {
                mechanism,
                initial_response,
            } => {
                let hello = session.introduction.as_ref();
                let was_offered = hello.is_some_and(|hello| hello.is_extended);
                let is_signed_in = session.policy.signed_in.is_some();
                if !was_offered || is_signed_in || session.transaction.is_some() {
                    return Turn::ReplyNow(Reply::OUT_OF_ORDER);
                }
                if session.policy.failed_sign_ins >= SUBMISSION_SIGN_INS_FAILED_MAX {
                    let event = SubmissionEvent::TooManyFailedSignIns;
                    return Turn::Close(reply::TOO_MANY_FAILED, event);
                }
                let step = sign_in::start(mechanism, initial_response.as_ref());
                session.policy.go_on(step)
            }
        }
    }

    fn take_response(
        session: &mut Session,
        receiver: &mut RequestReceiver,
        bytes: &mut Iter<'_, u8>,
    ) -> Option<Turn> {
        let SignIn::Asked(_) = session.policy.sign_in else {
            return None;
        };
        let response = match receiver.ingest_response(bytes) {
            // The end of such a line may never come.
            Err(Error::NeedsMoreData) => match receiver.refusal() {
                Some(Error::InvalidFraming) => Err(Error::InvalidFraming),
                _ => return Some(Turn::Quiet),
            },
            response => response,
        };
        let asked = std::mem::replace(&mut session.policy.sign_in, SignIn::None);
        Some(match (response, asked) {
            (Ok(response), SignIn::Asked(asked)) => session.policy.go_on(asked.answered(&response)),
            (Err(Error::InvalidFraming), _) => {
                Turn::Close(Reply::UNREADABLE_LINE, SubmissionEvent::InvalidFraming)
            }
            _ => Turn::ReplyNow(Reply::CREDENTIALS_TOO_LONG),
        })
    }

    /// Has the recipient or the credential looked at. A credential the client
    /// waits for when the session ends is not counted: nobody knows what came of
    /// it.
    async fn settle(session: &mut Session) -> Turn {
        if let Some(named) = session.policy.named.take() {
            return session.settle_recipient(named).await;
        }
        let policy = &mut session.policy;
        let sign_in = std::mem::replace(&mut policy.sign_in, SignIn::None);
        let (SignIn::Presented(credential), Some(proof)) = (sign_in, &policy.proof) else {
            return Turn::ReplyNow(Reply::OUT_OF_ORDER);
        };
        let signed_in = policy.server.site.sign_in(credential, &policy.peer, proof);
        match signed_in.await {
            Ok(access) => policy.let_in(access),
            Err(SubmissionRefusal::Refused) => policy.refuse_sign_in(),
            Err(SubmissionRefusal::Limited { wait }) => {
                policy.failed_sign_ins += 1;
                policy.count(SubmissionEvent::SignInLimited);
                Turn::ReplyNow(Reply::sign_in_limited(wait))
            }
            Err(SubmissionRefusal::Unavailable) => {
                policy.count(SubmissionEvent::SignInUnavailable);
                Turn::ReplyNow(reply::CANNOT_SIGN_IN_NOW)
            }
        }
    }

    /// One whose every recipient the Suppression list refused: an application that
    /// sends a message to each address of an old list has many in a row, and
    /// each is told why. [`SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX`] of them are.
    fn is_excused(&mut self, mail: &Mail, recipient_commands: usize) -> bool {
        let is_excused = recipient_commands > 0
            && mail.suppressed.named() == recipient_commands
            && self.excused < SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX;
        self.excused += usize::from(is_excused);
        is_excused
    }

    fn has_recipient(mail: &Mail) -> bool {
        !mail.recipients.is_empty()
    }

    /// Looks whether there are places, so that no message is sent for nothing.
    /// It takes none: a message may come in for an hour, or never whole.
    fn start_message(session: &mut Session) -> Result<(), Reply> {
        let policy = &session.policy;
        let mail = session.transaction.as_ref().map(|started| &started.mail);
        let mail = mail.ok_or(Reply::OUT_OF_ORDER)?;
        let limits = &mail.identity.attributes.limits;
        let looked = policy.server.site.look(mail.id, limits, mail.count());
        looked.map_err(|none| policy.without_places(none))
    }

    fn message_refused(&self, _: Option<&Mail>, reply: &Reply) {
        self.count(match reply.code {
            ..500 => SubmissionEvent::MessageDeferred,
            _ => SubmissionEvent::MessageRefused,
        });
    }

    async fn deliver(session: &mut Session, mail: Mail, received: Received) -> Turn {
        let (id, text) = (received.id.clone(), received.text.clone());
        let turn = session.submit(mail, received).await;
        discard(&id, text).await;
        turn
    }

    fn log_end(&self, id: Option<&str>, end: &End<'_>) {
        let identity = self.signed_in.as_ref();
        let identity = identity.map(|signed_in| tracing::field::display(signed_in.identity));
        match end {
            End::Refused(Reply { code, text, .. }) => {
                tracing::info!(id, identity, code, reason = %text, "submission refused");
            }
            End::GivenUp => tracing::info!(id, identity, "submission given up without a reply"),
            End::Failed => {
                tracing::error!(id, identity, "a session of submission failed and is closed");
            }
        }
    }
}

impl Submitting {
    /// Goes on with a sign-in.
    fn go_on(&mut self, step: Step) -> Turn {
        match step {
            Step::Ask(asked) => {
                let challenge = asked.challenge();
                self.sign_in = SignIn::Asked(asked);
                Turn::ReplyNow(challenge)
            }
            Step::Done(credential) => {
                self.sign_in = SignIn::Presented(credential);
                Turn::Wait
            }
            Step::Hopeless => self.refuse_sign_in(),
            Step::Refused(reply) => Turn::ReplyNow(reply),
        }
    }

    fn refuse_sign_in(&mut self) -> Turn {
        self.failed_sign_ins += 1;
        self.count(SubmissionEvent::SignInRefused);
        Turn::ReplyNow(reply::WRONG_CREDENTIALS)
    }

    fn let_in(&mut self, access: SubmissionAccess) -> Turn {
        let SubmissionAccess { identity, until } = access;
        let Some(place) = self.server.sessions.enter(identity) else {
            self.count(SubmissionEvent::TooManySessions);
            return Turn::ReplyNow(reply::TOO_MANY_SESSIONS);
        };
        self.signed_in = Some(SignedIn {
            identity,
            until,
            _place: place,
        });
        self.stranger = None;
        self.count(SubmissionEvent::SignedIn);
        Turn::Renewed(reply::SIGNED_IN)
    }

    fn without_places(&self, none: NoPlaces) -> Reply {
        self.count(SubmissionEvent::of_limit(none.period()));
        Reply::no_places(none)
    }
}

impl Session {
    fn mail(&mut self, from: MailFrom<String>) -> Reply {
        self.refused_chunks = None;
        if self.introduction.is_none() || self.transaction.is_some() {
            return Reply::OUT_OF_ORDER;
        }
        let Some(signed_in) = &self.policy.signed_in else {
            return reply::SIGN_IN_FIRST;
        };
        // Taken apart whole: a parameter the parser learns has to be thought
        // about here.
        let MailFrom {
            address,
            flags,
            size,
            trans_id,
            // It comes with a flag.
            by: _,
            env_id,
            solicit,
            mtrk,
            // Who wrote the message, if it is somebody else than who signed in:
            // nobody is told (RFC 4954, section 5).
            auth: _,
            hold_for,
            hold_until,
            mt_priority,
        } = from;
        let offered = MAIL_BODY_7BIT | MAIL_BODY_8BITMIME | MAIL_SMTPUTF8;
        if flags & !offered != 0
            || trans_id.is_some()
            || env_id.is_some()
            || solicit.is_some()
            || mtrk.is_some()
            || hold_for != 0
            || hold_until != 0
            || mt_priority != 0
        {
            return Reply::PARAMETER_NOT_OFFERED;
        }
        let smtputf8 = flags & MAIL_SMTPUTF8 != 0;
        if !address.is_ascii() && !smtputf8 {
            return Reply::SENDER_NEEDS_SMTPUTF8;
        }
        let max_size = self.policy.max_message_size();
        if size > max_size {
            self.policy.count(SubmissionEvent::MessageRefused);
            return Reply::TOO_LARGE;
        }
        // Its access ends with it.
        let Some(identity) = self.policy.server.site.identity(signed_in.identity) else {
            return Reply::NOT_NOW;
        };
        let senders = &identity.attributes.senders;
        if !senders.iter().any(|sender| sender.allows(&address)) {
            self.policy.count(SubmissionEvent::SenderRefused);
            return match address.is_empty() {
                true => reply::NULL_SENDER,
                false => reply::SENDER_NOT_ALLOWED,
            };
        }
        let mail = Mail {
            identity,
            id: signed_in.identity,
            sender: address,
            smtputf8,
            recipients: Addresses::default(),
            suppressed: Suppressed::new(Arc::clone(&self.policy.server), signed_in.identity),
        };
        self.transaction = Some(Transaction::new(mail, max_size));
        Reply::SENDER_TAKEN
    }

    fn rcpt(&mut self, to: RcptTo<String>) -> Turn {
        let RcptTo {
            address,
            orcpt,
            // It comes with a flag.
            rrvs: _,
            flags,
        } = to;
        let mail = match self.next_recipient() {
            Ok(transaction) => &transaction.mail,
            Err(turn) => return turn,
        };
        let smtputf8 = mail.smtputf8;
        if flags != 0 || orcpt.is_some() {
            self.note_refused_recipient();
            return Turn::Reply(Reply::PARAMETER_NOT_OFFERED);
        }
        if !address.is_ascii() && !smtputf8 {
            return self.refuse_recipient(Reply::RECIPIENT_NEEDS_SMTPUTF8);
        }
        let Some(key) = AddressKey::of(&address) else {
            return self.refuse_recipient(reply::NO_DOMAIN);
        };
        // The last one: an earlier one is in a quoted local part.
        let local_part = address.rsplit_once('@').map_or("", |(local, _)| local);
        let server = Arc::clone(&self.policy.server);
        // Every answer named: one the directory learns to give has to be
        // thought about here.
        let is_local = match server.site.resolve(local_part, key.domain()) {
            Resolution::NotLocal if server.site.is_sending() => false,
            Resolution::NotLocal => {
                self.policy.count(SubmissionEvent::SendingOff);
                return self.defer_recipient(reply::SENDING_IS_OFF);
            }
            Resolution::Unknown => {
                if server.guesses.note(&self.policy.peer) {
                    self.policy.count(SubmissionEvent::TooManyUnknownRecipients);
                    self.has_to_wait = true;
                }
                return self.refuse_recipient(Reply::NO_SUCH_RECIPIENT);
            }
            Resolution::NoPostmaster => return self.defer_recipient(Reply::RECIPIENT_NOT_NOW),
            Resolution::Found(Recipients {
                step: _,
                tag: _,
                accounts,
            }) => {
                if !accounts.iter().any(|account| takes_mail(account.state)) {
                    return self.refuse_recipient(Reply::RECIPIENT_CLOSED);
                }
                true
            }
        };
        let mail = self.transaction.as_ref().map(|started| &started.mail);
        if mail.is_some_and(|mail| mail.recipients.contains(&key)) {
            return Turn::Reply(Reply::RECIPIENT_TAKEN);
        }
        // The directory knows better than a list what is here: another server had
        // the domain when it said that the address is none.
        if is_local {
            return self.take_recipient(address, key);
        }
        self.policy.named = Some(Named { address, key });
        Turn::Wait
    }

    /// Takes the recipient `named`, unless the Suppression list of the identity
    /// has it or the message is full.
    async fn settle_recipient(&mut self, named: Named) -> Turn {
        let Named { address, key } = named;
        let server = Arc::clone(&self.policy.server);
        let Some(Transaction { mail, .. }) = &self.transaction else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        match server.site.suppression(mail.id, &key).await {
            Ok(None) => self.take_recipient(address, key),
            Ok(Some(by)) => self.refuse_suppressed(address, key, by),
            Err(SuppressionUnread) => self.defer_recipient(Reply::RECIPIENT_NOT_NOW),
        }
    }

    /// Takes a recipient, unless the message is full.
    fn take_recipient(&mut self, address: String, key: AddressKey) -> Turn {
        let Some(Transaction { mail, .. }) = &mut self.transaction else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        let limit = mail.identity.attributes.limits.per_message;
        if mail.count() >= limit {
            self.policy.count(SubmissionEvent::MessageLimit);
            return self.defer_recipient(Reply::past_the_message(limit));
        }
        mail.recipients.push(&key, address);
        Turn::Reply(Reply::RECIPIENT_TAKEN)
    }

    /// Refuses a recipient of the Suppression list. It is no guess, and counts
    /// in no limit: an application with an old list sends to the others.
    fn refuse_suppressed(&mut self, address: String, key: AddressKey, by: SuppressedBy) -> Turn {
        let Some(Transaction { mail, .. }) = &mut self.transaction else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        if !mail.suppressed.note(&key, address, by) {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        self.note_refused_recipient();
        self.policy.count(SubmissionEvent::RecipientSuppressed);
        self.policy.count(SubmissionEvent::RecipientRefused);
        Turn::Reply(Reply::suppressed(by))
    }

    /// Checks the message received, has it queued, and gives the verdict.
    async fn submit(&mut self, mut mail: Mail, received: Received) -> Turn {
        // One for all its waits: the client counts from the end of its message.
        let given_up_at = sleep(SMTP_DELIVERY_TIMEOUT).deadline();
        let server = Arc::clone(&self.policy.server);
        let Received {
            id,
            at_unix_ms,
            text,
            ends_with_line,
        } = received;
        let came = Came {
            id: &id,
            at_unix_ms,
            message: &text,
            ends_with_line,
            client: self.policy.peer.address(),
            given_up_at,
        };
        let text = match header::rewritten(came, &mail.identity, &server.headers).await {
            Ok(text) => text,
            Err((reply, event)) => {
                if let Some(event) = event {
                    self.policy.count(event);
                }
                return self.refuse_now(reply);
            }
        };
        // It may have ended while the message waited to be read.
        if let Some((reply, event)) = self.policy.ending() {
            self.refuse_now(reply.clone());
            return Turn::Close(reply, event);
        }
        let mail_host = server.site.mail_host();
        let received = trace::submitted(
            mail_host.as_str(),
            mail.smtputf8,
            self.tls.as_ref(),
            &id,
            at_unix_ms,
        );
        let hello = self.introduction.as_ref();
        let submission = Submission {
            id: id.clone(),
            identity: mail.id,
            limits: mail.identity.attributes.limits,
            peer: self.policy.peer.clone(),
            hello: hello.map_or_else(String::new, |hello| hello.name.clone()),
            sender: mail.sender,
            smtputf8: mail.smtputf8,
            recipients: mail.recipients.into_written(),
            suppressed: mail.suppressed.list(),
            received,
            submitted_at_unix_ms: at_unix_ms,
            given_up_at,
            text,
        };
        self.is_with_the_delivery = true;
        let submitted = server.site.submit(submission).await;
        self.is_with_the_delivery = false;
        match submitted {
            Submitted::Stored => {
                mail.suppressed.stored();
                self.policy.excused = 0;
                self.brought_a_message();
                self.policy.count(SubmissionEvent::MessageStored);
                // Its line is there already.
                self.message_id = None;
                Turn::Renewed(Reply::stored(&id))
            }
            Submitted::NoPlaces(none) => {
                let reply = self.policy.without_places(none);
                self.refuse_now(reply)
            }
            Submitted::RecipientGone => self.refuse_now(reply::RECIPIENT_GONE),
            Submitted::NotStored => self.refuse_now(Reply::NOT_NOW),
        }
    }
}
