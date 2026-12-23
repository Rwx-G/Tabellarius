//! What the commands of a peer do: the state of a session, and the reply to
//! each command. Reading and writing are in `connection.rs`.

use std::io;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use smtp_proto_tab::{
    EhloResponse, Error, MAIL_BODY_7BIT, MAIL_BODY_8BITMIME, MAIL_RET_FULL, MAIL_RET_HDRS,
    MAIL_SMTPUTF8, MailFrom, RCPT_NOTIFY_DELAY, RCPT_NOTIFY_FAILURE, RCPT_NOTIFY_NEVER,
    RCPT_NOTIFY_SUCCESS, RcptTo, Request,
};
use tabellarius_crypto::CryptoError;
use tabellarius_directory::{AccountState, Recipients, Resolution};
use tabellarius_types::id::{AccountId, QueueBlobId};
use tabellarius_types::limits::{
    SMTP_EXCESS_BYTES_MAX, SMTP_IDLE_COMMANDS_MAX, SMTP_MESSAGE_SIZE_MAX_BYTES,
    SMTP_RECIPIENT_COMMANDS_MAX, SMTP_RECIPIENTS_MAX, SMTP_RECIPIENTS_REFUSED_MAX,
};

use crate::extension::CAPABILITIES;
use crate::incoming::{Incoming, Progress};
use crate::reply::Reply;
use crate::server::{
    Envelope, Event, Message, Notify, OriginalRecipient, Outcome, Recipient, Returned, Server,
};
use crate::trace::{self, Transport};

/// The random letters of the id of a message: 80 bits.
const MESSAGE_ID_LETTERS: usize = 16;

/// The bytes of chunks sent where none was asked for that a session reads
/// since its last message: one of the largest, sent for nothing.
const UNWANTED_BYTES_MAX: usize = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;

/// Whether mail arrives in an account in `state`.
const fn takes_mail(state: AccountState) -> bool {
    match state {
        AccountState::Active | AccountState::Suspended => true,
        AccountState::Closed => false,
    }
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
pub(crate) enum Turn {
    /// Nothing to say yet.
    Quiet,
    /// A reply that may wait for those to the next commands.
    Reply(Reply),
    /// A reply the peer waits for (RFC 2920, section 3.2).
    ReplyNow(Reply),
    /// The same, and the reply is in the output already.
    Written,
    /// The same, for a message that was stored.
    Stored(Reply),
    /// The last reply: the server closes the session.
    Close(Reply),
    /// The reply to `QUIT`.
    Quit,
}

/// How the peer introduced itself.
struct Introduction {
    /// Its name, as a word.
    name: String,
    is_extended: bool,
}

/// What came since `MAIL`.
struct Transaction {
    sender: Option<String>,
    needs_utf8: bool,
    returned: Option<Returned>,
    id: Option<String>,
    max_size: usize,
    /// The account of the recipients taken, once there is one.
    account: Option<AccountId>,
    recipients: Vec<Recipient>,
    /// The `RCPT` commands, whatever came of them.
    recipient_commands: usize,
    is_recipient_refused: bool,
    is_recipient_deferred: bool,
    incoming: Option<Incoming>,
}

/// What became of a message, for its line in the logs.
enum End<'end> {
    Stored { account: AccountId, size: usize },
    Refused(&'end Reply),
    GivenUp,
    Failed,
}

/// The state of a session.
pub(crate) struct Session {
    pub(crate) server: Arc<Server>,
    peer: IpAddr,
    pub(crate) place: Place,
    introduction: Option<Introduction>,
    transaction: Option<Transaction>,
    /// What a message sent in chunks was refused with. A peer that did not
    /// wait for the reply sends the rest: it gets the same answer, since
    /// another one would tell it something else of its message.
    refused_chunks: Option<Reply>,
    make_id: fn() -> Result<QueueBlobId, CryptoError>,
    /// The id of the message whose reception started, until its line is in
    /// the logs.
    message_id: Option<String>,
    /// The commands since the last message that brought nothing.
    idle_commands: usize,
    refused_recipients: usize,
    unwanted_left: usize,
}

impl Session {
    pub(crate) fn new(server: Arc<Server>, peer: IpAddr) -> Self {
        Self {
            server,
            peer,
            place: Place::Command,
            introduction: None,
            transaction: None,
            refused_chunks: None,
            make_id: tabellarius_crypto::new_queue_blob_id,
            message_id: None,
            idle_commands: 0,
            refused_recipients: 0,
            unwanted_left: UNWANTED_BYTES_MAX,
        }
    }

    pub(crate) fn greeting(&self) -> Reply {
        Reply::greeting(self.server.site.mail_host().as_str())
    }

    /// Whether a message is under way, between two of its chunks too.
    pub(crate) fn is_receiving(&self) -> bool {
        self.incoming().is_some()
    }

    /// The last reply to a peer that took too long. When its
    /// message is refused already, that is what it has to know: it may have
    /// sent an end that is none, and wait.
    pub(crate) fn time_out(&mut self) -> Reply {
        match self.incoming().and_then(Incoming::refusal_so_far) {
            Some(reply) => {
                self.refuse_message(&reply);
                reply
            }
            None => Reply::TIMED_OUT,
        }
    }

    fn incoming(&self) -> Option<&Incoming> {
        self.transaction.as_ref()?.incoming.as_ref()
    }

    /// Answers a command line. `EHLO` writes its own reply to `output`.
    pub(crate) fn answer(
        &mut self,
        line: Result<Request<String>, Error>,
        output: &mut Vec<u8>,
    ) -> io::Result<Turn> {
        if self.is_idle(&line) {
            self.idle_commands += 1;
            if self.idle_commands > SMTP_IDLE_COMMANDS_MAX {
                return Ok(Turn::Close(Reply::TOO_MANY_COMMANDS));
            }
        }
        let request = match line {
            Ok(request) => request,
            Err(error) => return Ok(self.answer_unread(&error)),
        };
        Ok(match request {
            Request::Ehlo { host } => {
                self.introduce(&host, true);
                let mail_host = self.server.site.mail_host();
                let mut reply = EhloResponse::new(mail_host.as_str());
                reply.capabilities = CAPABILITIES;
                reply.size = self.server.site.max_message_size();
                reply.write(&mut *output)?;
                Turn::Written
            }
            Request::Helo { host } => {
                self.introduce(&host, false);
                Turn::ReplyNow(Reply::hello(self.server.site.mail_host().as_str()))
            }
            Request::Mail { from } => Turn::Reply(self.mail(from)),
            Request::Rcpt { to } => self.rcpt(to),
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
            // Named one by one: a command the parser learns has to be
            // thought about here.
            Request::Expn { .. }
            | Request::Help { .. }
            | Request::Lhlo { .. }
            | Request::Auth { .. }
            | Request::Etrn { .. }
            | Request::Atrn { .. }
            | Request::Burl { .. }
            | Request::StartTls
            | Request::Xclient { .. }
            | Request::Xforward { .. } => Turn::ReplyNow(Reply::NOT_IMPLEMENTED),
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
    fn answer_unread(&mut self, error: &Error) -> Turn {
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
            Error::InvalidFraming => Turn::Close(Reply::UNREADABLE_LINE),
            Error::InvalidChunk => Turn::Close(Reply::INVALID_CHUNK),
            Error::LineTooLong => Turn::Reply(Reply::LINE_TOO_LONG),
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

    fn mail(&mut self, from: MailFrom<String>) -> Reply {
        self.refused_chunks = None;
        if self.introduction.is_none() || self.transaction.is_some() {
            return Reply::OUT_OF_ORDER;
        }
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
            auth,
            hold_for,
            hold_until,
            mt_priority,
        } = from;
        let offered =
            MAIL_BODY_7BIT | MAIL_BODY_8BITMIME | MAIL_SMTPUTF8 | MAIL_RET_FULL | MAIL_RET_HDRS;
        if flags & !offered != 0
            || trans_id.is_some()
            || solicit.is_some()
            || mtrk.is_some()
            || auth.is_some()
            || hold_for != 0
            || hold_until != 0
            || mt_priority != 0
        {
            return Reply::PARAMETER_NOT_OFFERED;
        }
        let needs_utf8 = flags & MAIL_SMTPUTF8 != 0;
        if !address.is_ascii() && !needs_utf8 {
            return Reply::SENDER_NEEDS_SMTPUTF8;
        }
        let max_size = self.server.site.max_message_size();
        if size > max_size {
            self.server.site.count(Event::MessageRefused);
            return Reply::TOO_LARGE;
        }
        self.transaction = Some(Transaction {
            sender: Some(address).filter(|address| !address.is_empty()),
            needs_utf8,
            returned: if flags & MAIL_RET_FULL != 0 {
                Some(Returned::Full)
            } else if flags & MAIL_RET_HDRS != 0 {
                Some(Returned::Headers)
            } else {
                None
            },
            id: env_id,
            max_size,
            account: None,
            recipients: Vec::new(),
            recipient_commands: 0,
            is_recipient_refused: false,
            is_recipient_deferred: false,
            incoming: None,
        });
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
        let Some(transaction) = &mut self.transaction else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        if transaction.incoming.is_some() {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        }
        transaction.recipient_commands += 1;
        if transaction.recipient_commands > SMTP_RECIPIENT_COMMANDS_MAX {
            return Turn::Close(Reply::TOO_MANY_COMMANDS);
        }
        let notify = RCPT_NOTIFY_SUCCESS | RCPT_NOTIFY_FAILURE | RCPT_NOTIFY_DELAY;
        if flags & !(notify | RCPT_NOTIFY_NEVER) != 0 {
            self.note_refused_recipient();
            return Turn::Reply(Reply::PARAMETER_NOT_OFFERED);
        }
        if transaction.recipients.len() >= SMTP_RECIPIENTS_MAX {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        if !address.is_ascii() && !transaction.needs_utf8 {
            return self.refuse_recipient(Reply::RECIPIENT_NEEDS_SMTPUTF8);
        }
        // The last one: an earlier one is in a quoted local part.
        let (local_part, domain) = match address.rsplit_once('@') {
            Some((local_part, domain)) => (local_part, Some(domain)),
            None => (address.as_str(), None),
        };
        // Every answer named: one the directory learns to give has to be
        // thought about here.
        let (accounts, tag) = match self.server.site.resolve(local_part, domain) {
            Resolution::NotLocal => return self.refuse_recipient(Reply::NO_RELAY),
            Resolution::Unknown => return self.refuse_recipient(Reply::NO_SUCH_RECIPIENT),
            Resolution::NoPostmaster => return self.defer_recipient(Reply::RECIPIENT_NOT_NOW),
            Resolution::Found(Recipients {
                step: _,
                tag,
                accounts,
            }) => (accounts, tag),
        };
        let taking: Vec<_> = accounts
            .iter()
            .filter(|account| takes_mail(account.state))
            .map(|account| account.id)
            .collect();
        let account = match taking.as_slice() {
            [] => return self.refuse_recipient(Reply::RECIPIENT_CLOSED),
            [account] => *account,
            // A copy for each of several accounts is not delivered at once
            // yet: the sender would think that all of them have the message
            // once the first has it.
            [_, _, ..] => return self.defer_recipient(Reply::RECIPIENT_NOT_NOW),
        };
        if transaction.account.is_some_and(|taken| taken != account) {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        transaction.account = Some(account);
        transaction.recipients.push(Recipient {
            address,
            tag,
            notify: (flags != 0).then_some(Notify {
                success: flags & RCPT_NOTIFY_SUCCESS != 0,
                failure: flags & RCPT_NOTIFY_FAILURE != 0,
                delay: flags & RCPT_NOTIFY_DELAY != 0,
            }),
            original: orcpt.map(|original| OriginalRecipient {
                kind: original.kind,
                address: original.address,
            }),
        });
        Turn::Reply(Reply::RECIPIENT_TAKEN)
    }

    /// Refuses a recipient for good, or closes the session of a peer that
    /// named too many of them.
    fn refuse_recipient(&mut self, reply: Reply) -> Turn {
        if self.refused_recipients == SMTP_RECIPIENTS_REFUSED_MAX {
            return Turn::Close(Reply::TOO_MANY_REFUSED);
        }
        self.refused_recipients += 1;
        self.note_refused_recipient();
        self.server.site.count(Event::RecipientRefused);
        Turn::Reply(reply)
    }

    fn note_refused_recipient(&mut self) {
        if let Some(transaction) = &mut self.transaction {
            transaction.is_recipient_refused = true;
        }
    }

    fn defer_recipient(&mut self, reply: Reply) -> Turn {
        if let Some(transaction) = &mut self.transaction {
            transaction.is_recipient_deferred = true;
        }
        self.server.site.count(Event::RecipientDeferred);
        Turn::Reply(reply)
    }

    /// Why no message can come now, if so. A sender that hears of a permanent
    /// refusal gives its message up, so one recipient that may be served
    /// later makes it a temporary one.
    fn cannot_receive(&self) -> Option<Reply> {
        match &self.transaction {
            None => Some(Reply::OUT_OF_ORDER),
            Some(transaction) if !transaction.recipients.is_empty() => None,
            Some(transaction) if transaction.is_recipient_deferred => Some(Reply::NO_RECIPIENT_NOW),
            Some(transaction) if transaction.is_recipient_refused => Some(Reply::NO_RECIPIENT_LEFT),
            Some(_) => Some(Reply::OUT_OF_ORDER),
        }
    }

    fn data(&mut self) -> Turn {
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

    fn bdat(&mut self, size: usize, is_last: bool) -> Turn {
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
            return Turn::Close(reply);
        }
        Turn::Quiet
    }

    /// Reads the chunk of a `BDAT` that is refused with `reply`: the peer
    /// sends it without waiting for the reply.
    fn throw_away(&mut self, size: usize, reply: Reply) -> Turn {
        let Some(left) = self.unwanted_left.checked_sub(size) else {
            return Turn::Close(reply);
        };
        self.unwanted_left = left;
        self.place = Place::Unwanted { left: size, reply };
        Turn::Quiet
    }

    /// Starts to receive the message of the transaction, under a new id.
    fn start(
        &mut self,
        incoming: fn(String, usize, tabellarius_store::SpoolWriter) -> Incoming,
    ) -> Result<(), Reply> {
        let Some(transaction) = &mut self.transaction else {
            return Err(Reply::OUT_OF_ORDER);
        };
        let id = (self.make_id)().map_err(|error| {
            tracing::error!(%error, "no id could be made for a message");
            Reply::NOT_NOW
        })?;
        let id: String = id.to_string().chars().take(MESSAGE_ID_LETTERS).collect();
        let writer = self.server.spool.receive();
        self.message_id = Some(id.clone());
        transaction.incoming = Some(incoming(id, transaction.max_size, writer));
        Ok(())
    }

    /// Takes what the peer sends of a message, or of a chunk, from `bytes`,
    /// and answers once it is over.
    pub(crate) async fn receive(&mut self, bytes: &mut std::slice::Iter<'_, u8>) -> Turn {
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
            Progress::Endless(reply) => {
                self.refuse_message(&reply);
                return Turn::Close(reply);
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

    /// Hands the message received to the delivery, and gives its verdict.
    async fn deliver(&mut self) -> Turn {
        let received_at_unix_ms = self.server.clock.now_unix_ms();
        let Some(Transaction {
            sender,
            needs_utf8,
            returned,
            id: envelope_id,
            account: Some(account),
            recipients,
            incoming: Some(incoming),
            ..
        }) = self.transaction.take()
        else {
            return Turn::ReplyNow(Reply::OUT_OF_ORDER);
        };
        let id = incoming.id.clone();
        let text = match incoming.finish().await {
            Ok(text) => text,
            Err(reply) => {
                self.refuse_message(&reply);
                return Turn::ReplyNow(reply);
            }
        };
        let (hello, is_extended) = match &self.introduction {
            Some(introduction) => (introduction.name.as_str(), introduction.is_extended),
            None => return Turn::ReplyNow(Reply::OUT_OF_ORDER),
        };
        let transport = match (is_extended, needs_utf8) {
            (_, true) => Transport::Utf8Smtp,
            (true, false) => Transport::Esmtp,
            (false, false) => Transport::Smtp,
        };
        let message = Message {
            id: id.clone(),
            received_at_unix_ms,
            received: trace::received(
                hello,
                self.peer,
                self.server.site.mail_host().as_str(),
                transport,
                &id,
                received_at_unix_ms,
            ),
            envelope: Envelope {
                peer: self.peer,
                hello: hello.to_owned(),
                sender,
                smtputf8: needs_utf8,
                returned,
                id: envelope_id,
                account,
                recipients,
            },
            text: text.clone(),
        };
        let size = text.size();
        // Not given up when the peer leaves: the message is stored whole or
        // not at all, and a peer that did not wait sends another copy.
        let outcome = self.server.delivery.deliver(message).await;
        // Before anything else is waited for: what ends the session from here
        // on changes nothing for the message.
        let turn = match outcome {
            Outcome::Stored => {
                self.idle_commands = 0;
                self.unwanted_left = UNWANTED_BYTES_MAX;
                self.server.site.count(Event::MessageStored);
                self.log_end(&End::Stored { account, size });
                Turn::Stored(Reply::stored(&id))
            }
            Outcome::Refused => self.refuse_now(Reply::RECIPIENT_CLOSED),
            Outcome::Temporary => self.refuse_now(Reply::NOT_NOW),
        };
        if let Err(error) = text.discard().await {
            tracing::warn!(id, %error, "the file of a message stays until the next start");
        }
        turn
    }

    fn refuse_now(&mut self, reply: Reply) -> Turn {
        self.refuse_message(&reply);
        Turn::ReplyNow(reply)
    }

    /// Ends the transaction, its message refused with `reply`.
    fn refuse_message(&mut self, reply: &Reply) {
        self.transaction = None;
        if matches!(self.place, Place::Chunk { .. }) {
            self.refused_chunks = Some(reply.clone());
        }
        self.server.site.count(if reply.code < 500 {
            Event::MessageDeferred
        } else {
            Event::MessageRefused
        });
        self.log_end(&End::Refused(reply));
    }

    /// Leaves nothing of the transaction, if there is one.
    pub(crate) fn give_up(&mut self) {
        self.transaction = None;
        self.refused_chunks = None;
        if self.message_id.is_some() {
            self.log_end(&End::GivenUp);
        }
    }

    /// Logs that the code failed in this session.
    pub(crate) fn panicked(&mut self) {
        self.transaction = None;
        self.log_end(&End::Failed);
    }

    /// Writes the one line the logs have of a message.
    fn log_end(&mut self, end: &End<'_>) {
        let site = &self.server.site;
        let name = || site.peer_pseudonym(self.peer);
        let peer = match end {
            // It may be what failed.
            End::Failed => contain(name),
            _ => Some(name()),
        };
        let account = match end {
            End::Stored { account, .. } => Some(site.account_pseudonym(*account)),
            _ => None,
        };
        let id = self.message_id.take();
        match end {
            End::Stored { size, .. } => {
                tracing::info!(id, peer, account, size, "message stored");
            }
            End::Refused(Reply { code, text, .. }) => {
                tracing::info!(id, peer, code, reason = %text, "message refused");
            }
            End::GivenUp => tracing::info!(id, peer, "message given up without a reply"),
            End::Failed => {
                tracing::error!(id, peer, "a session of SMTP failed and is closed");
            }
        }
    }
}

/// A session may be dropped anywhere, in the middle of a message too.
impl Drop for Session {
    fn drop(&mut self) {
        contain(|| self.give_up());
    }
}

/// What `call` gives, or `None` if it panics. What it left half done belongs
/// to a session that ends.
pub(crate) fn contain<T>(call: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(call)).ok()
}

#[cfg(test)]
mod tests {
    use smtp_proto_tab::{MailFrom, RcptTo};

    use super::*;
    use crate::scratch::Scratch;
    use crate::support::{PEER, Stage};

    /// A session that has taken a recipient, and can make no id.
    fn without_ids(stage: &Stage) -> Session {
        let mut session = Session::new(stage.server.clone(), PEER);
        session.make_id = || Err(CryptoError::SealCeilingReached { ceiling: 0 });
        let host = "a".to_owned();
        answer(&mut session, Request::Helo { host });
        let from = MailFrom::default();
        answer(&mut session, Request::Mail { from });
        let address = "user01@example.org".to_owned();
        let to = RcptTo {
            address,
            ..RcptTo::default()
        };
        let taken = answer(&mut session, Request::Rcpt { to });
        assert_eq!(taken, Turn::Reply(Reply::RECIPIENT_TAKEN));
        session
    }

    fn answer(session: &mut Session, request: Request<String>) -> Turn {
        let turn = session.answer(Ok(request), &mut Vec::new());
        turn.expect("written in memory")
    }

    /// The next chunk would start another message, and a message without its
    /// start would be acknowledged.
    #[tokio::test]
    async fn a_message_that_cannot_start_is_refused_with_all_its_chunks() {
        let scratch = Scratch::open("no-id").await;
        let stage = Stage::new(scratch.store.spool().clone());
        let mut session = without_ids(&stage);
        for is_last in [false, true] {
            let chunk_size = 3;
            let bdat = Request::Bdat {
                chunk_size,
                is_last,
            };
            assert_eq!(answer(&mut session, bdat), Turn::Quiet);
            let turn = session.receive(&mut b"abc".iter()).await;
            assert_eq!(turn, Turn::Reply(Reply::NOT_NOW));
            assert_eq!(session.place, Place::Command);
            session.make_id = tabellarius_crypto::new_queue_blob_id;
        }
        let counted = std::mem::take(&mut *stage.site.events.lock().unwrap());
        assert_eq!(counted, [Event::MessageDeferred]);

        let mut session = without_ids(&stage);
        let refused = answer(&mut session, Request::Data);
        assert_eq!(refused, Turn::ReplyNow(Reply::NOT_NOW));
        let again = answer(&mut session, Request::Data);
        assert_eq!(again, Turn::ReplyNow(Reply::OUT_OF_ORDER));
        let counted = std::mem::take(&mut *stage.site.events.lock().unwrap());
        assert_eq!(counted, [Event::MessageDeferred]);
        assert!(stage.delivery.delivered.lock().unwrap().is_empty());
    }
}
