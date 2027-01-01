//! What the commands of a peer do on every port: the state of a session, and
//! what it does with a message that comes in. What one port does and the other
//! does not is its [`Policy`]. Reading and writing are in `connection.rs`.

use std::future::{Future, pending};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice::Iter;
use std::time::Duration;

use smtp_proto_tab::request::receiver::RequestReceiver;
use smtp_proto_tab::{
    ClientResponse, EhloResponse, Error, ForwardedClient, MailFrom, RcptTo, Request,
};
use tabellarius_crypto::CryptoError;
use tabellarius_store::{Spool, SpoolWriter, Spooled};
use tabellarius_tls::{Negotiated, ServerTls, Serves, TlsProof};
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::QueueBlobId;
use tabellarius_types::limits::{
    SMTP_EXCESS_BYTES_MAX, SMTP_IDLE_COMMANDS_MAX, SMTP_MESSAGE_SIZE_MAX_BYTES,
    SMTP_RECIPIENT_COMMANDS_MAX,
};

use crate::incoming::{Incoming, Progress};
use crate::reply::Reply;
use crate::trace;

/// The random letters of the id of a message: 80 bits.
const MESSAGE_ID_LETTERS: usize = 16;

/// The bytes of chunks sent where none was asked for that a session reads
/// since its last message: one of the largest, sent for nothing.
const UNWANTED_BYTES_MAX: usize = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;

/// What happens in a session whatever its port, to be counted. Each port has
/// an event of its own for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SharedEvent {
    RecipientRefused,
    RecipientDeferred,
    SessionPanicked,
    TimedOut,
    TooManyCommands,
    TooManyBytes,
    InvalidFraming,
    BytesBeforeTls,
    HandshakeFailed,
}

/// The rules of a port: who its peers are, what they may say, and what becomes
/// of their messages. A session has those of one port for good, so nothing of
/// the other is in it.
pub(crate) trait Policy: Sized + Send {
    /// What its sessions count.
    type Event: From<SharedEvent> + Send;

    /// What the peer said of a message, its recipients included.
    type Mail: Send;

    /// How long the peer has from its connection on to bring a message, or
    /// to have the time of a session.
    const FIRST_TIMEOUT: Duration;

    /// How many recipients may be refused for good in a session, and what it
    /// counts as when one more closes it. None when the peer says who it is: it
    /// has its answer for each one, however old its list.
    const REFUSED_RECIPIENTS: Option<(usize, Self::Event)>;

    /// Whether what the peer sends may hold a secret, to be wiped once read.
    const TAKES_SECRETS: bool = false;

    /// What cuts its command lines, whose longest is that of its extensions.
    fn receiver() -> RequestReceiver;

    /// What the handshakes of its sessions are for.
    fn serves(mail_host: &DomainName) -> Serves<'_>;

    fn mail_host(&self) -> DomainName;
    fn max_message_size(&self) -> usize;
    fn spool(&self) -> &Spool;
    fn clock(&self) -> &dyn Clock;
    fn tls(&self) -> &ServerTls;
    fn count(&self, event: Self::Event);

    /// Whether a handshake has a certificate to show.
    fn has_certificate(&self) -> bool;

    /// Whether the peer waits for its greeting, to see if it talks before.
    fn is_to_wait_for_talk(&self) -> bool {
        false
    }

    /// The peer talked before it was greeted.
    fn talked_early(&mut self) {}

    /// The session is encrypted from now on: nothing the peer said before
    /// holds any more.
    fn encrypted(&mut self, proof: TlsProof);

    /// The peer starts afresh, or gives its message up.
    fn forget_message(&mut self) {}

    /// Ends the session of a peer that may not go on: the last reply, and what
    /// it counts as. Looked at before each command.
    fn ending(&self) -> Option<(Reply, Self::Event)> {
        None
    }

    /// Returns once [`Policy::ending`] has something to say.
    fn ended(&self) -> impl Future<Output = ()> + Send {
        pending()
    }

    /// Whether the commands of a transaction that the peer gives up, which had
    /// `mail` and so many `RCPT`, are not counted as commands that brought
    /// nothing ([`SMTP_IDLE_COMMANDS_MAX`]).
    fn is_excused(&mut self, _: &Self::Mail, _recipient_commands: usize) -> bool {
        false
    }

    /// Says in the reply to `EHLO` what this session offers.
    fn offer(session: &Session<Self>, reply: &mut EhloResponse<&str>);

    /// Why `request` is not for a peer where it stands, whatever it says.
    fn refuse(_: &Session<Self>, _: &Request<String>) -> Option<Reply> {
        None
    }

    /// Answers a command that is not the same on every port.
    fn answer(session: &mut Session<Self>, request: PolicyRequest) -> Turn<Self::Event>;

    /// Takes the line the peer was asked for from `bytes`, when that is what
    /// comes next and not a command.
    fn take_response(
        _: &mut Session<Self>,
        _: &mut RequestReceiver,
        _: &mut Iter<'_, u8>,
    ) -> Option<Turn<Self::Event>> {
        None
    }

    /// Waits for what [`Turn::Wait`] is about, and gives the reply.
    fn settle(session: &mut Session<Self>) -> impl Future<Output = Turn<Self::Event>> + Send;

    /// Whether a recipient was taken.
    fn has_recipient(mail: &Self::Mail) -> bool;

    /// How many bytes of the message are kept, in memory alone, when what comes
    /// after them is dropped.
    fn kept_at_most(_: &Self::Mail) -> Option<usize> {
        None
    }

    /// The peer wants to send the message of the transaction: why it may not,
    /// if so.
    fn start_message(session: &mut Session<Self>) -> Result<(), Reply>;

    /// Counts a message refused with `reply`: of `mail`, unless
    /// [`Policy::deliver`] had it by then.
    fn message_refused(&self, mail: Option<&Self::Mail>, reply: &Reply);

    /// Takes the `received` message of `mail`, and gives the reply.
    fn deliver(
        session: &mut Session<Self>,
        mail: Self::Mail,
        received: Received,
    ) -> impl Future<Output = Turn<Self::Event>> + Send;

    /// Writes the one line the logs have of the message `id`.
    fn log_end(&self, id: Option<&str>, end: &End<'_>);
}

/// The commands a [`Policy`] answers. The others are the same on every port.
pub(crate) enum PolicyRequest {
    Mail(MailFrom<String>),
    Rcpt(RcptTo<String>),
    Xclient(Result<ForwardedClient<String>, Error>),
    Xforward(Result<ForwardedClient<String>, Error>),
    Auth {
        /// Its bit; 0 for one the parser does not know.
        mechanism: u64,
        initial_response: Option<ClientResponse>,
    },
}

/// A message received whole.
pub(crate) struct Received {
    pub(crate) id: String,
    /// When its end was read.
    pub(crate) at_unix_ms: i64,
    pub(crate) text: Spooled,
    /// Whether its last line has an end, which a chunk need not give it.
    pub(crate) ends_with_line: bool,
}

/// What the next bytes of the peer are.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// A command line.
    Command,
    /// The message after `DATA`.
    Data,
    /// A chunk of a message.
    Chunk { is_last: bool },
    /// A chunk nobody asked for: so many bytes, then the reply to its
    /// command.
    Unwanted { left: usize, reply: Reply },
}

/// What follows a command or a message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Turn<Event> {
    /// Nothing to say yet.
    Quiet,
    /// A reply that may wait for those to the next commands.
    Reply(Reply),
    /// A reply the peer waits for (RFC 2920, section 3.2).
    ReplyNow(Reply),
    /// The same, and the reply is in the output already.
    Written,
    /// The same, for what gives the session its whole time again, such as a
    /// message that was stored.
    Renewed(Reply),
    /// The last reply: the server closes the session, for what the event
    /// counts.
    Close(Reply, Event),
    /// `STARTTLS` is accepted: the handshake follows its reply.
    StartTls,
    /// The reply to `QUIT`.
    Quit,
    /// The reply is that of [`Session::settle`], once it is known.
    Wait,
}

/// How the peer introduced itself.
pub(crate) struct Introduction {
    /// Its name, as a word.
    pub(crate) name: String,
    pub(crate) is_extended: bool,
}

/// What a client says for a message none of whose recipients is taken, beside
/// `RCPT`: `MAIL`, `DATA` and `RSET`.
const COMMANDS_WITHOUT_RECIPIENT: usize = 3;

/// What came since `MAIL`.
pub(crate) struct Transaction<Mail> {
    pub(crate) mail: Mail,
    max_size: usize,
    /// The `RCPT` commands, whatever came of them.
    recipient_commands: usize,
    /// The commands since `MAIL`, and that one, that count as idle.
    idle_commands: usize,
    is_recipient_refused: bool,
    is_recipient_deferred: bool,
    incoming: Option<Incoming>,
}

impl<Mail> Transaction<Mail> {
    /// One for a message of `max_size` bytes at most.
    pub(crate) fn new(mail: Mail, max_size: usize) -> Self {
        Self {
            mail,
            max_size,
            recipient_commands: 0,
            idle_commands: 1,
            is_recipient_refused: false,
            is_recipient_deferred: false,
            incoming: None,
        }
    }
}

/// What became of a message that is not stored, for its line in the logs.
pub(crate) enum End<'end> {
    Refused(&'end Reply),
    GivenUp,
    Failed,
}

/// The state of a session.
pub(crate) struct Session<P: Policy> {
    pub(crate) policy: P,
    /// Once the session is encrypted.
    pub(crate) tls: Option<Negotiated>,
    pub(crate) place: Place,
    pub(crate) introduction: Option<Introduction>,
    pub(crate) transaction: Option<Transaction<P::Mail>>,
    /// What a message sent in chunks was refused with. A peer that did not
    /// wait for the reply sends the rest: it gets the same answer, since
    /// another one would tell it something else of its message.
    pub(crate) refused_chunks: Option<Reply>,
    pub(crate) make_id: fn() -> Result<QueueBlobId, CryptoError>,
    /// The id of the message whose reception started, until its line is in
    /// the logs.
    pub(crate) message_id: Option<String>,
    /// Whether the delivery has the message: what becomes of it is not known
    /// here if the session is dropped then.
    pub(crate) is_with_the_delivery: bool,
    /// The commands since the last message that brought nothing.
    idle_commands: usize,
    /// The recipients refused for good in the session, as far as its policy
    /// does not start the count again.
    pub(crate) refused_recipients: usize,
    unwanted_left: usize,
    /// Whether the peer waits for [`SMTP_GUESS_WAIT`] before it has the reply
    /// to its last command. Who writes the reply takes it.
    ///
    /// [`SMTP_GUESS_WAIT`]: tabellarius_types::limits::SMTP_GUESS_WAIT
    pub(crate) has_to_wait: bool,
}

impl<P: Policy> Session<P> {
    pub(crate) fn of(policy: P) -> Self {
        Self {
            policy,
            tls: None,
            place: Place::Command,
            introduction: None,
            transaction: None,
            refused_chunks: None,
            make_id: tabellarius_crypto::new_queue_blob_id,
            message_id: None,
            is_with_the_delivery: false,
            idle_commands: 0,
            refused_recipients: 0,
            unwanted_left: UNWANTED_BYTES_MAX,
            has_to_wait: false,
        }
    }

    pub(crate) fn greeting(&self) -> Reply {
        Reply::greeting(self.policy.mail_host().as_str())
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.tls.is_some()
    }

    pub(crate) fn count(&self, event: SharedEvent) {
        self.policy.count(event.into());
    }

    /// Starts the session again after a handshake, without anything the peer
    /// said before it, which somebody else may have written (RFC 3207,
    /// section 4.2). What limits the peer goes on.
    pub(crate) fn encrypt(&mut self, tls: Negotiated, proof: TlsProof) {
        self.start_afresh();
        self.policy.encrypted(proof);
        self.tls = Some(tls);
    }

    /// Leaves nothing of what the peer said of itself and of a message.
    pub(crate) fn start_afresh(&mut self) {
        self.give_up();
        self.introduction = None;
    }

    /// Whether a message is under way, between two of its chunks too.
    pub(crate) fn is_receiving(&self) -> bool {
        self.incoming().is_some()
    }

    /// The last reply to a peer whose message does not come to its end: `421`,
    /// as `reply` has it. When the message is refused already, that is what the
    /// peer has to know: `421` would have it send the message again.
    pub(crate) fn last_reply(&mut self, reply: Reply) -> Reply {
        self.refuse_at_once().unwrap_or(reply)
    }

    /// Ends the message that comes in, if it is refused already, and gives the
    /// reply the peer would have had at its end.
    pub(crate) fn refuse_at_once(&mut self) -> Option<Reply> {
        let reply = self.incoming().and_then(Incoming::refusal_so_far)?;
        self.refuse_message(&reply);
        Some(reply)
    }

    fn incoming(&self) -> Option<&Incoming> {
        self.transaction.as_ref()?.incoming.as_ref()
    }

    /// Waits for what [`Turn::Wait`] is about, and gives the reply.
    pub(crate) async fn settle(&mut self) -> Turn<P::Event> {
        P::settle(self).await
    }

    /// Answers a command line. `EHLO` writes its own reply to `output`.
    pub(crate) fn answer(
        &mut self,
        line: Result<Request<String>, Error>,
        output: &mut Vec<u8>,
    ) -> io::Result<Turn<P::Event>> {
        if self.is_idle(&line) {
            self.idle_commands += 1;
            if let Some(transaction) = &mut self.transaction {
                transaction.idle_commands += 1;
            }
            if self.idle_commands > SMTP_IDLE_COMMANDS_MAX {
                return Ok(Turn::Close(
                    Reply::TOO_MANY_COMMANDS,
                    SharedEvent::TooManyCommands.into(),
                ));
            }
        }
        let request = match line {
            Ok(request) => request,
            Err(error) => return Ok(self.answer_unread(&error)),
        };
        if let Some(reply) = P::refuse(self, &request) {
            return Ok(match request {
                // The peer sends its chunk all the same.
                Request::Bdat { chunk_size, .. } => self.throw_away(chunk_size, reply),
                _ => Turn::ReplyNow(reply),
            });
        }
        Ok(match request {
            Request::Ehlo { host } => {
                self.introduce(&host, true);
                let mail_host = self.policy.mail_host();
                let mut reply = EhloResponse::new(mail_host.as_str());
                P::offer(self, &mut reply);
                reply.size = self.policy.max_message_size();
                reply.write(&mut *output)?;
                Turn::Written
            }
            Request::Helo { host } => {
                self.introduce(&host, false);
                Turn::ReplyNow(Reply::hello(self.policy.mail_host().as_str()))
            }
            Request::Mail { from } => P::answer(self, PolicyRequest::Mail(from)),
            Request::Rcpt { to } => P::answer(self, PolicyRequest::Rcpt(to)),
            Request::Data => self.data(),
            Request::Bdat {
                chunk_size,
                is_last,
            } => self.bdat(chunk_size, is_last),
            Request::Rset => {
                self.give_up();
                Turn::Reply(Reply::RESET)
            }
            Request::Noop { .. } => Turn::ReplyNow(Reply::NOTHING_DONE),
            Request::Vrfy { .. } => Turn::ReplyNow(Reply::NOT_VERIFIED),
            Request::Quit => Turn::Quit,
            Request::StartTls => self.start_tls(),
            Request::Xclient { client } => P::answer(self, PolicyRequest::Xclient(client)),
            Request::Xforward { client } => P::answer(self, PolicyRequest::Xforward(client)),
            Request::Auth {
                mechanism,
                initial_response,
            } => {
                let request = PolicyRequest::Auth {
                    mechanism,
                    initial_response,
                };
                P::answer(self, request)
            }
            // Named one by one: a command the parser learns has to be
            // thought about here.
            Request::Expn { .. }
            | Request::Help { .. }
            | Request::Lhlo { .. }
            | Request::Etrn { .. }
            | Request::Atrn { .. }
            | Request::Burl { .. } => Turn::ReplyNow(Reply::NOT_IMPLEMENTED),
        })
    }

    /// Whether a command brings a message no nearer. The recipients of a
    /// transaction and the bytes of a message have limits of their own, those
    /// of a message that was refused included.
    fn is_idle(&self, line: &Result<Request<String>, Error>) -> bool {
        match line {
            Ok(Request::Rcpt { .. }) => self.transaction.is_none() || self.is_receiving(),
            Ok(Request::Bdat { chunk_size, .. }) => {
                let finds_none = self.refused_chunks.is_none() && self.cannot_receive().is_some();
                *chunk_size == 0 || finds_none
            }
            Ok(Request::Quit) => false,
            _ => true,
        }
    }

    /// Answers a line that is no command.
    fn answer_unread(&mut self, error: &Error) -> Turn<P::Event> {
        let is_of_recipient = match error {
            // In a transaction, those are the parameters of `RCPT`.
            Error::UnsupportedParameter { .. }
            | Error::InvalidParameter { .. }
            | Error::RepeatedParameter { .. } => true,
            Error::SyntaxError { syntax } => syntax.starts_with("RCPT"),
            _ => false,
        };
        if is_of_recipient {
            self.note_refused_recipient();
        }
        match error {
            Error::InvalidFraming => {
                Turn::Close(Reply::UNREADABLE_LINE, SharedEvent::InvalidFraming.into())
            }
            Error::InvalidChunk => {
                Turn::Close(Reply::INVALID_CHUNK, SharedEvent::InvalidFraming.into())
            }
            Error::LineTooLong => Turn::Reply(Reply::LINE_TOO_LONG),
            Error::CredentialsTooLong => Turn::Reply(Reply::CREDENTIALS_TOO_LONG),
            Error::InvalidCharacter => Turn::Reply(Reply::INVALID_CHARACTER),
            Error::InvalidSenderAddress => Turn::Reply(Reply::INVALID_SENDER),
            Error::InvalidRecipientAddress => self.refuse_recipient(Reply::INVALID_RECIPIENT),
            Error::UnsupportedParameter { .. } => Turn::Reply(Reply::PARAMETER_NOT_OFFERED),
            Error::SyntaxError { .. }
            | Error::InvalidParameter { .. }
            | Error::RepeatedParameter { .. } => Turn::Reply(Reply::INVALID_ARGUMENT),
            Error::UnknownCommand
            // These are not about a command.
            | Error::NeedsMoreData
            | Error::ResponseTooLong
            | Error::InvalidResponse { .. } => Turn::Reply(Reply::UNKNOWN),
        }
    }

    /// `EHLO` and `HELO` start the session afresh.
    fn introduce(&mut self, name: &str, is_extended: bool) {
        self.give_up();
        self.introduction = Some(Introduction {
            name: trace::word(name),
            is_extended,
        });
    }

    /// Whether `STARTTLS` can be accepted now, whatever was said.
    pub(crate) fn may_start_tls(&self) -> bool {
        !self.is_encrypted() && self.policy.has_certificate()
    }

    /// Without `EHLO` nothing was offered, and after `HELO` nothing is.
    fn start_tls(&self) -> Turn<P::Event> {
        let is_extended = self
            .introduction
            .as_ref()
            .is_some_and(|introduction| introduction.is_extended);
        if !is_extended || self.is_encrypted() || self.transaction.is_some() {
            Turn::ReplyNow(Reply::OUT_OF_ORDER)
        } else if self.policy.has_certificate() {
            Turn::StartTls
        } else {
            Turn::ReplyNow(Reply::NO_TLS_NOW)
        }
    }

    /// The transaction of one more `RCPT`, or the answer to one that comes
    /// where there is none, or after too many.
    pub(crate) fn next_recipient(&mut self) -> Result<&mut Transaction<P::Mail>, Turn<P::Event>> {
        let Some(transaction) = &mut self.transaction else {
            return Err(Turn::Reply(Reply::OUT_OF_ORDER));
        };
        if transaction.incoming.is_some() {
            return Err(Turn::Reply(Reply::OUT_OF_ORDER));
        }
        transaction.recipient_commands += 1;
        if transaction.recipient_commands > SMTP_RECIPIENT_COMMANDS_MAX {
            let event = SharedEvent::TooManyCommands.into();
            return Err(Turn::Close(Reply::TOO_MANY_COMMANDS, event));
        }
        Ok(transaction)
    }

    /// Refuses a recipient for good, or closes the session of a peer that
    /// named too many of them ([`Policy::REFUSED_RECIPIENTS`]).
    pub(crate) fn refuse_recipient(&mut self, reply: Reply) -> Turn<P::Event> {
        if let Some((most, event)) = P::REFUSED_RECIPIENTS
            && self.refused_recipients == most
        {
            return Turn::Close(Reply::TOO_MANY_REFUSED, event);
        }
        self.refused_recipients += 1;
        self.note_refused_recipient();
        self.count(SharedEvent::RecipientRefused);
        Turn::Reply(reply)
    }

    pub(crate) fn note_refused_recipient(&mut self) {
        if let Some(transaction) = &mut self.transaction {
            transaction.is_recipient_refused = true;
        }
    }

    pub(crate) fn defer_recipient(&mut self, reply: Reply) -> Turn<P::Event> {
        if let Some(transaction) = &mut self.transaction {
            transaction.is_recipient_deferred = true;
        }
        self.count(SharedEvent::RecipientDeferred);
        Turn::Reply(reply)
    }

    /// Why no message can come now, if so. A sender that hears of a permanent
    /// refusal gives its message up, so one recipient that may be served
    /// later makes it a temporary one.
    fn cannot_receive(&self) -> Option<Reply> {
        match &self.transaction {
            None => Some(Reply::OUT_OF_ORDER),
            Some(transaction) if P::has_recipient(&transaction.mail) => None,
            Some(transaction) if transaction.is_recipient_deferred => Some(Reply::NO_RECIPIENT_NOW),
            Some(transaction) if transaction.is_recipient_refused => Some(Reply::NO_RECIPIENT_LEFT),
            Some(_) => Some(Reply::OUT_OF_ORDER),
        }
    }

    fn data(&mut self) -> Turn<P::Event> {
        if let Some(reply) = self.cannot_receive() {
            return Turn::ReplyNow(reply);
        }
        if self.is_receiving() {
            return Turn::ReplyNow(Reply::OUT_OF_ORDER);
        }
        if let Err(reply) = self.start(Incoming::dotted) {
            self.refuse_message(&reply);
            return Turn::ReplyNow(reply);
        }
        self.place = Place::Data;
        Turn::ReplyNow(Reply::SEND_MESSAGE)
    }

    fn bdat(&mut self, size: usize, is_last: bool) -> Turn<P::Event> {
        let refusal = self.refused_chunks.clone();
        if let Some(reply) = refusal.or_else(|| self.cannot_receive()) {
            return self.throw_away(size, reply);
        }
        self.place = Place::Chunk { is_last };
        if !self.is_receiving()
            && let Err(reply) = self.start(Incoming::chunks)
        {
            self.refuse_message(&reply);
            return self.throw_away(size, reply);
        }
        let incoming = self
            .transaction
            .as_mut()
            .and_then(|transaction| transaction.incoming.as_mut());
        if let Some(Err(reply)) = incoming.map(|incoming| incoming.start_chunk(size, is_last)) {
            self.refuse_message(&reply);
            return Turn::Close(reply, SharedEvent::TooManyBytes.into());
        }
        Turn::Quiet
    }

    /// Reads the chunk of a `BDAT` that is refused with `reply`: the peer
    /// sends it without waiting for the reply.
    fn throw_away(&mut self, size: usize, reply: Reply) -> Turn<P::Event> {
        let Some(left) = self.unwanted_left.checked_sub(size) else {
            return Turn::Close(reply, SharedEvent::TooManyBytes.into());
        };
        self.unwanted_left = left;
        self.place = Place::Unwanted { left: size, reply };
        Turn::Quiet
    }

    /// Starts to receive the message of the transaction, under a new id.
    fn start(&mut self, incoming: fn(String, usize, SpoolWriter) -> Incoming) -> Result<(), Reply> {
        P::start_message(self)?;
        let Some(transaction) = &mut self.transaction else {
            return Err(Reply::OUT_OF_ORDER);
        };
        let id = (self.make_id)().map_err(|error| {
            tracing::error!(%error, "no id could be made for a message");
            Reply::NOT_NOW
        })?;
        let id: String = id.to_string().chars().take(MESSAGE_ID_LETTERS).collect();
        self.message_id = Some(id.clone());
        let (spool, most) = (self.policy.spool(), P::kept_at_most(&transaction.mail));
        let writer = match most {
            None => spool.receive(),
            Some(_) => spool.receive_without_a_file(),
        };
        let mut incoming = incoming(id, transaction.max_size, writer);
        if let Some(most) = most {
            incoming.keep_at_most(most);
        }
        transaction.incoming = Some(incoming);
        Ok(())
    }

    /// Takes what the peer sends of a message, or of a chunk, from `bytes`,
    /// and answers once it is over.
    pub(crate) async fn receive(&mut self, bytes: &mut Iter<'_, u8>) -> Turn<P::Event> {
        if let Place::Unwanted { left, reply } = &mut self.place {
            let (chunk, rest) = bytes.as_slice().split_at(bytes.len().min(*left));
            *left -= chunk.len();
            *bytes = rest.iter();
            if *left > 0 {
                return Turn::Quiet;
            }
            let reply = reply.clone();
            self.place = Place::Command;
            return Turn::Reply(reply);
        }
        let incoming = self
            .transaction
            .as_mut()
            .and_then(|transaction| transaction.incoming.as_mut());
        let Some(incoming) = incoming else {
            return Turn::Quiet;
        };
        match incoming.take(bytes).await {
            Progress::More => return Turn::Quiet,
            Progress::Closed(reply, event) => {
                self.refuse_message(&reply);
                return Turn::Close(reply, event.into());
            }
            // The transaction ends with its message, and with a chunk that
            // is refused.
            Progress::Ended(Some(reply)) => {
                self.refuse_message(&reply);
                self.place = Place::Command;
                return Turn::ReplyNow(reply);
            }
            Progress::Ended(None) => {}
        }
        if self.place == (Place::Chunk { is_last: false }) {
            self.place = Place::Command;
            return Turn::Reply(Reply::CHUNK_TAKEN);
        }
        let turn = self.deliver().await;
        self.place = Place::Command;
        turn
    }

    /// Hands the message received to the policy, and gives its verdict.
    async fn deliver(&mut self) -> Turn<P::Event> {
        let at_unix_ms = self.policy.clock().now_unix_ms();
        let Some(Transaction {
            mail,
            incoming: Some(incoming),
            ..
        }) = self.transaction.take()
        else {
            return Turn::ReplyNow(Reply::OUT_OF_ORDER);
        };
        let id = incoming.id.clone();
        let ends_with_line = incoming.ends_with_line();
        match incoming.finish().await {
            Ok(text) => {
                let received = Received {
                    id,
                    at_unix_ms,
                    text,
                    ends_with_line,
                };
                P::deliver(self, mail, received).await
            }
            Err(reply) => {
                self.refuse_mail(Some(mail), &reply);
                Turn::ReplyNow(reply)
            }
        }
    }

    /// What limits the peer until it brings a message starts again.
    pub(crate) fn brought_a_message(&mut self) {
        self.idle_commands = 0;
        self.unwanted_left = UNWANTED_BYTES_MAX;
    }

    pub(crate) fn refuse_now(&mut self, reply: Reply) -> Turn<P::Event> {
        self.refuse_message(&reply);
        Turn::ReplyNow(reply)
    }

    /// Ends the transaction, its message refused with `reply`.
    fn refuse_message(&mut self, reply: &Reply) {
        let mail = self.transaction.take().map(|transaction| transaction.mail);
        self.refuse_mail(mail, reply);
    }

    /// Refuses with `reply` the message of `mail`, whose transaction is over.
    fn refuse_mail(&mut self, mail: Option<P::Mail>, reply: &Reply) {
        if matches!(self.place, Place::Chunk { .. }) {
            self.refused_chunks = Some(reply.clone());
        }
        self.policy.message_refused(mail.as_ref(), reply);
        self.log_end(&End::Refused(reply));
    }

    /// Leaves nothing of the transaction, if there is one.
    pub(crate) fn give_up(&mut self) {
        if let Some(transaction) = self.transaction.take()
            && self
                .policy
                .is_excused(&transaction.mail, transaction.recipient_commands)
        {
            let spent = transaction.idle_commands.min(COMMANDS_WITHOUT_RECIPIENT);
            self.idle_commands = self.idle_commands.saturating_sub(spent);
        }
        self.policy.forget_message();
        self.refused_chunks = None;
        if self.message_id.is_some() && !self.is_with_the_delivery {
            self.log_end(&End::GivenUp);
        }
    }

    /// Logs that the code failed in this session.
    pub(crate) fn panicked(&mut self) {
        self.transaction = None;
        self.log_end(&End::Failed);
    }

    fn log_end(&mut self, end: &End<'_>) {
        self.policy.log_end(self.message_id.as_deref(), end);
        self.message_id = None;
    }
}

/// A session may be dropped anywhere, in the middle of a message too.
impl<P: Policy> Drop for Session<P> {
    fn drop(&mut self) {
        contain(|| self.give_up());
    }
}

/// Lets go of the `text` of the message `id`.
pub(crate) async fn discard(id: &str, text: Spooled) {
    if let Err(error) = text.discard().await {
        tracing::warn!(id, %error, "the file of a message stays until the next start");
    }
}

/// What `call` gives, or `None` if it panics. What it left half done belongs
/// to a session that ends.
pub(crate) fn contain<T>(call: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(call)).ok()
}
