//! What the commands of a peer do: the state of a session, and the reply to
//! each command. Reading and writing are in `connection.rs`.

use std::io;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use smtp_proto_tab::{
    EhloResponse, Error, Forwarded, ForwardedClient, MAIL_BODY_7BIT, MAIL_BODY_8BITMIME,
    MAIL_RET_FULL, MAIL_RET_HDRS, MAIL_SMTPUTF8, MailFrom, RCPT_NOTIFY_DELAY, RCPT_NOTIFY_FAILURE,
    RCPT_NOTIFY_NEVER, RCPT_NOTIFY_SUCCESS, RcptTo, Request,
};
use tabellarius_crypto::CryptoError;
use tabellarius_directory::{AccountState, Recipients, Resolution};
use tabellarius_spam::{
    ClientCheck, Greylisting, HardSignal, RefusalReason, Refusals, Session as Judged,
};
use tabellarius_store::Spooled;
use tabellarius_tls::Negotiated;
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::id::{AccountId, QueueBlobId};
use tabellarius_types::limits::{
    SMTP_EXCESS_BYTES_MAX, SMTP_IDLE_COMMANDS_MAX, SMTP_MESSAGE_SIZE_MAX_BYTES,
    SMTP_RECIPIENT_COMMANDS_MAX, SMTP_RECIPIENTS_MAX, SMTP_RECIPIENTS_REFUSED_MAX,
    SMTP_SESSION_TIMEOUT,
};
use tabellarius_types::peer::{OriginalClient, Peer, SendingClient};
use tabellarius_types::shadow::unmarked;
use tokio::time::{Instant, sleep};

use crate::extension::capabilities;
use crate::incoming::{Incoming, Progress};
use crate::reply::Reply;
use crate::server::{
    CopiedRecipient, CopyOutcome, Envelope, Event, Message, Notify, OriginalRecipient, Outcome,
    Recipient, RefusedRecipients, Returned, Server, ShadowCopy, Site,
};
use crate::trace::{self, Transport};

/// The random letters of the id of a message: 80 bits.
const MESSAGE_ID_LETTERS: usize = 16;

/// The bytes of chunks sent where none was asked for that a session reads
/// since its last message: one of the largest, sent for nothing.
const UNWANTED_BYTES_MAX: usize = SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX;

/// Adds to `known` what a relay says of its client in one command.
fn learn(known: &mut OriginalClient, said: ForwardedClient<String>) {
    fn learn_one<T>(known: &mut Option<T>, said: Forwarded<T>) {
        match said {
            Forwarded::NotGiven => {}
            Forwarded::Unavailable => *known = None,
            Forwarded::Known(value) => *known = Some(value),
        }
    }
    let ForwardedClient { address, helo } = said;
    learn_one(&mut known.address, address);
    learn_one(&mut known.helo, helo);
}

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
    /// The last reply: the server closes the session, for what the event
    /// counts.
    Close(Reply, Event),
    /// `STARTTLS` is accepted: the handshake follows its reply.
    StartTls,
    /// The reply to `QUIT`.
    Quit,
    /// The reply is that of [`Session::go_on`], once the lists had their time to
    /// say whether they have the client.
    WaitForLists,
}

/// How the peer introduced itself.
struct Introduction {
    /// Its name, as a word.
    name: String,
    is_extended: bool,
}

/// What came since `MAIL`.
struct Transaction {
    /// The peer of the session, speaking for the client it named for this
    /// message.
    peer: Peer,
    sender: Option<String>,
    needs_utf8: bool,
    returned: Option<Returned>,
    id: Option<String>,
    max_size: usize,
    recipients: Vec<Recipient>,
    /// The recipients of a copy: a transaction has those or the others.
    copied: Vec<CopiedRecipient>,
    /// Set by the first recipient taken.
    refusals: Option<Refusals>,
    /// Set with it: the check of the sender is under way from then on.
    judged: Option<Judged>,
    /// The recipient that waits for the lists.
    waiting: Option<Named>,
    /// Those refused for a list, whose row is written when this is dropped.
    refused_for_a_list: Option<RefusedForAList>,
    /// The `RCPT` commands, whatever came of them.
    recipient_commands: usize,
    is_recipient_refused: bool,
    is_recipient_deferred: bool,
    incoming: Option<Incoming>,
}

fn now() -> Instant {
    sleep(Duration::ZERO).deadline()
}

/// The address of a client, and whether a Trusted relay told it.
type Client = (IpAddr, bool);

/// The client `peer` speaks for, none when nobody knows it.
fn client_of(peer: &Peer) -> Option<Client> {
    match peer.sending_client() {
        SendingClient::Direct(address) => Some((address, false)),
        SendingClient::Relayed { address, .. } => Some((address, true)),
        SendingClient::Unknown { .. } => None,
    }
}

/// What the site was asked about a client, at the first recipient that leads to an
/// account. It serves every message of that client in the session: a peer that
/// sends many costs the lists and the DNS what one message does. What had no
/// answer is asked again for the next message.
struct AskedAbout {
    client: Option<Client>,
    at: Instant,
    /// The check, if there was anything to ask.
    check: Option<ClientCheck>,
    /// Whether a recipient waited for the lists, or could not: no other one does.
    has_waited: bool,
}

impl AskedAbout {
    /// Whether it tells of `client` now. A session that goes on for as long as
    /// messages come has it asked again.
    fn is_of(&self, client: Option<Client>) -> bool {
        self.client == client && now() - self.at < SMTP_SESSION_TIMEOUT
    }

    /// Whether some of it had no answer: one that was lost would have a listed
    /// client taken for as long as its session lasts.
    fn is_to_ask_again(&self) -> bool {
        let check = self.check.as_ref();
        check.is_some_and(ClientCheck::is_to_begin_again)
    }
}

/// A recipient that leads to accounts, before it is taken.
struct Named {
    recipient: Recipient,
    refusals: Refusals,
}

/// The recipients a transaction was refused for a list. However it ends, its row
/// is written then.
struct RefusedForAList {
    site: Arc<dyn Site>,
    refused: Option<RefusedRecipients>,
}

impl Drop for RefusedForAList {
    fn drop(&mut self) {
        if let Some(refused) = self.refused.take() {
            contain(|| self.site.note_refused(refused));
        }
    }
}

/// What became of a message, for its line in the logs.
enum End<'end> {
    /// With the account, unless there are several.
    Stored {
        account: Option<AccountId>,
        size: usize,
    },
    /// A copy was, and nothing of it is delivered.
    Judged {
        size: usize,
    },
    Refused(&'end Reply),
    GivenUp,
    Failed,
}

/// The state of a session.
pub(crate) struct Session {
    pub(crate) server: Arc<Server>,
    /// The peer, speaking for the client of its last `XCLIENT`.
    peer: Peer,
    /// What the peer said in `XFORWARD` of the client of the next message.
    forwarded: Option<OriginalClient>,
    /// Once the session is encrypted.
    tls: Option<Negotiated>,
    pub(crate) place: Place,
    introduction: Option<Introduction>,
    transaction: Option<Transaction>,
    /// The client of the last message that had one asked about.
    asked_about: Option<AskedAbout>,
    /// What a message sent in chunks was refused with. A peer that did not
    /// wait for the reply sends the rest: it gets the same answer, since
    /// another one would tell it something else of its message.
    refused_chunks: Option<Reply>,
    make_id: fn() -> Result<QueueBlobId, CryptoError>,
    /// The id of the message whose reception started, until its line is in
    /// the logs.
    message_id: Option<String>,
    /// Whether the delivery has the message: what becomes of it is not known
    /// here if the session is dropped then.
    is_with_the_delivery: bool,
    /// Whether the last message that was to be received is a copy.
    is_copy: bool,
    /// The commands since the last message that brought nothing.
    idle_commands: usize,
    /// The recipients refused for good in the session; for a Trusted relay,
    /// since its last message.
    refused_recipients: usize,
    unwanted_left: usize,
    /// Whether the peer talked before it was greeted.
    talked_early: bool,
    /// Whether the peer waits for [`SMTP_GUESS_WAIT`] before it has the reply
    /// to its last command. Who writes the reply takes it.
    ///
    /// [`SMTP_GUESS_WAIT`]: tabellarius_types::limits::SMTP_GUESS_WAIT
    pub(crate) has_to_wait: bool,
}

impl Session {
    pub(crate) fn new(server: Arc<Server>, peer: Peer) -> Self {
        Self {
            server,
            peer,
            forwarded: None,
            tls: None,
            place: Place::Command,
            introduction: None,
            transaction: None,
            asked_about: None,
            refused_chunks: None,
            make_id: tabellarius_crypto::new_queue_blob_id,
            message_id: None,
            is_with_the_delivery: false,
            is_copy: false,
            idle_commands: 0,
            refused_recipients: 0,
            unwanted_left: UNWANTED_BYTES_MAX,
            talked_early: false,
            has_to_wait: false,
        }
    }

    /// Whether the peer has to wait for its greeting, to see if it talks before:
    /// one that speaks for itself, and whose client the site judges.
    pub(crate) fn is_to_wait_for_talk(&self) -> bool {
        !self.peer.is_trusted_relay() && self.server.site.can_judge(&self.peer) && self.may_wait()
    }

    pub(crate) fn talked_early(&mut self) {
        self.talked_early = true;
    }

    /// Whether there is room for a wait. One that is left out is counted.
    fn may_wait(&self) -> bool {
        let may_wait = self.server.open.may_wait();
        if !may_wait {
            self.server.site.count(Event::WaitLeftOut);
        }
        may_wait
    }

    /// The check of the client of the transaction, once a recipient led to an
    /// account.
    pub(crate) fn client_check(&self) -> Option<ClientCheck> {
        self.asked_about.as_ref()?.check.clone()
    }

    pub(crate) fn greeting(&self) -> Reply {
        Reply::greeting(self.server.site.mail_host().as_str())
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.tls.is_some()
    }

    /// Starts the session again after a handshake, without anything the peer
    /// said before it, which somebody else may have written (RFC 3207,
    /// section 4.2). What limits the peer goes on.
    pub(crate) fn encrypt(&mut self, tls: Negotiated) {
        self.start_afresh(OriginalClient::default());
        self.tls = Some(tls);
    }

    /// Leaves nothing of what the peer said but the client it speaks for.
    fn start_afresh(&mut self, client: OriginalClient) {
        self.give_up();
        self.introduction = None;
        self.peer.speak_for(client);
    }

    /// Whether a message is under way, between two of its chunks too.
    pub(crate) fn is_receiving(&self) -> bool {
        self.incoming().is_some()
    }

    /// The last reply to a peer whose message does not come to its end: `421`,
    /// as `reply` has it. When the message is refused already, that is what the
    /// peer has to know: `421` would have it send the message again.
    pub(crate) fn last_reply(&mut self, reply: Reply) -> Reply {
        match self.incoming().and_then(Incoming::refusal_so_far) {
            Some(reply) => {
                self.refuse_message(&reply);
                reply
            }
            None => reply,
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
                return Ok(Turn::Close(
                    Reply::TOO_MANY_COMMANDS,
                    Event::TooManyCommands,
                ));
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
                let may_start_tls = !self.is_encrypted() && self.has_certificate();
                reply.capabilities = capabilities(may_start_tls, self.peer.is_trusted_relay());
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
            Request::StartTls => self.start_tls(),
            Request::Xclient { client } => self.xclient(client),
            Request::Xforward { client } => self.xforward(client),
            // Named one by one: a command the parser learns has to be
            // thought about here.
            Request::Expn { .. }
            | Request::Help { .. }
            | Request::Lhlo { .. }
            | Request::Auth { .. }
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
            Error::InvalidFraming => Turn::Close(Reply::UNREADABLE_LINE, Event::InvalidFraming),
            Error::InvalidChunk => Turn::Close(Reply::INVALID_CHUNK, Event::InvalidFraming),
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

    /// Whether a handshake has a certificate to show.
    fn has_certificate(&self) -> bool {
        let mail_host = self.server.site.mail_host();
        self.server
            .tls
            .has_certificate_whatever_its_dates(&mail_host)
    }

    /// Without `EHLO` nothing was offered, and after `HELO` nothing is.
    fn start_tls(&self) -> Turn {
        let is_extended = self
            .introduction
            .as_ref()
            .is_some_and(|introduction| introduction.is_extended);
        if !is_extended || self.is_encrypted() || self.transaction.is_some() {
            Turn::ReplyNow(Reply::OUT_OF_ORDER)
        } else if self.has_certificate() {
            Turn::StartTls
        } else {
            Turn::ReplyNow(Reply::NO_TLS_NOW)
        }
    }

    /// The refusal of a command that says for whom the peer speaks, if it may
    /// not say it, or not now.
    fn refuse_relay_command(&self) -> Option<Reply> {
        if !self.peer.is_trusted_relay() {
            self.server.site.count(Event::RelayCommandRefused);
            Some(Reply::NOT_IMPLEMENTED)
        } else if self.transaction.is_some() {
            Some(Reply::OUT_OF_ORDER)
        } else {
            None
        }
    }

    /// The relay starts afresh as another client would, but for the TLS
    /// session, which cannot be undone, and for what limits it.
    fn xclient(&mut self, client: Result<ForwardedClient<String>, Error>) -> Turn {
        if let Some(refusal) = self.refuse_relay_command() {
            return Turn::ReplyNow(refusal);
        }
        let Ok(client) = client else {
            return Turn::ReplyNow(Reply::INVALID_ARGUMENT);
        };
        let mut original = OriginalClient::default();
        learn(&mut original, client);
        self.start_afresh(original);
        Turn::ReplyNow(self.greeting())
    }

    /// Several of them add up until the next message takes them with it.
    fn xforward(&mut self, client: Result<ForwardedClient<String>, Error>) -> Turn {
        if let Some(refusal) = self.refuse_relay_command() {
            return Turn::Reply(refusal);
        }
        let Ok(client) = client else {
            return Turn::Reply(Reply::INVALID_ARGUMENT);
        };
        learn(self.forwarded.get_or_insert_default(), client);
        Turn::Reply(Reply::CLIENT_NOTED)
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
        let mut peer = self.peer.clone();
        // In place of the client of `XCLIENT`: the two are never mixed.
        if let Some(client) = self.forwarded.take() {
            peer.speak_for(client);
        }
        self.transaction = Some(Transaction {
            peer,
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
            recipients: Vec::new(),
            copied: Vec::new(),
            refusals: None,
            judged: None,
            waiting: None,
            refused_for_a_list: None,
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
            return Turn::Close(Reply::TOO_MANY_COMMANDS, Event::TooManyCommands);
        }
        let notify = RCPT_NOTIFY_SUCCESS | RCPT_NOTIFY_FAILURE | RCPT_NOTIFY_DELAY;
        if flags & !(notify | RCPT_NOTIFY_NEVER) != 0 {
            self.note_refused_recipient();
            return Turn::Reply(Reply::PARAMETER_NOT_OFFERED);
        }
        if transaction.recipients.len() + transaction.copied.len() >= SMTP_RECIPIENTS_MAX {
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
        if let Some(domain) = domain.and_then(unmarked) {
            let address = format!("{local_part}@{domain}");
            return self.rcpt_of_a_copy(address);
        }
        if !transaction.copied.is_empty() {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        // Every answer named: one the directory learns to give has to be
        // thought about here.
        let resolution = self.server.site.resolve(local_part, domain);
        let refusals = match resolution.exempt_from_content_refusal() {
            true => Refusals::Withheld,
            false => Refusals::Made,
        };
        let (accounts, tag) = match resolution {
            Resolution::NotLocal => return self.refuse_recipient(Reply::NO_RELAY),
            Resolution::Unknown => {
                if self.server.guesses.note(&transaction.peer) {
                    self.server.site.count(Event::TooManyUnknownRecipients);
                    self.has_to_wait = true;
                }
                return self.refuse_recipient(Reply::NO_SUCH_RECIPIENT);
            }
            Resolution::NoPostmaster => return self.defer_recipient(Reply::RECIPIENT_NOT_NOW),
            Resolution::Found(Recipients {
                step: _,
                tag,
                accounts,
            }) => (accounts, tag),
        };
        let mut taking = Vec::with_capacity(accounts.len());
        taking.extend(
            accounts
                .iter()
                .filter(|account| takes_mail(account.state))
                .map(|account| account.id),
        );
        if taking.is_empty() {
            return self.refuse_recipient(Reply::RECIPIENT_CLOSED);
        }
        let recipient = Recipient {
            address,
            tag,
            accounts: taking,
            notify: (flags != 0).then_some(Notify {
                success: flags & RCPT_NOTIFY_SUCCESS != 0,
                failure: flags & RCPT_NOTIFY_FAILURE != 0,
                delay: flags & RCPT_NOTIFY_DELAY != 0,
            }),
            original: orcpt.map(|original| OriginalRecipient {
                kind: original.kind,
                address: original.address,
            }),
        };
        // What was asked for the recipient before stays as it is.
        if transaction.recipients.is_empty() {
            self.ask_about_the_client();
        }
        self.consider(Named {
            recipient,
            refusals,
        })
    }

    /// Takes the recipient `address` of a copy, whose mark is taken off already,
    /// whatever it leads to. Nobody waits for the lists.
    fn rcpt_of_a_copy(&mut self, address: String) -> Turn {
        if !self.server.site.takes_copies(&self.peer) {
            self.server.site.count(Event::CopyRefused);
            return self.refuse_recipient(Reply::NO_COPY);
        }
        let (is_mail, is_first) = match &self.transaction {
            Some(transaction) => (
                !transaction.recipients.is_empty(),
                transaction.copied.is_empty(),
            ),
            None => return Turn::Reply(Reply::OUT_OF_ORDER),
        };
        if is_mail {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        let (local_part, domain) = match address.rsplit_once('@') {
            Some((local_part, domain)) => (local_part, Some(domain)),
            None => (address.as_str(), None),
        };
        let resolution = self.server.site.resolve(local_part, domain);
        let is_exempt = resolution.exempt_from_content_refusal();
        let (accounts, tag) = match resolution {
            Resolution::NotLocal | Resolution::Unknown | Resolution::NoPostmaster => {
                (Vec::new(), None)
            }
            Resolution::Found(found) => {
                let accounts = found.accounts.iter();
                let taking = accounts.filter(|account| takes_mail(account.state));
                (taking.map(|account| account.id).collect(), found.tag)
            }
        };
        if is_first {
            self.ask_about_the_client();
        }
        self.start_judging();
        if let Some(transaction) = &mut self.transaction {
            transaction.copied.push(CopiedRecipient {
                address,
                tag,
                accounts,
                is_exempt,
            });
        }
        Turn::Reply(Reply::RECIPIENT_TAKEN)
    }

    /// Has the site look up the client of the transaction, unless it was asked
    /// about it already and had its answers.
    fn ask_about_the_client(&mut self) {
        let Some(transaction) = &self.transaction else {
            return;
        };
        let client = client_of(&transaction.peer);
        // One that is not kept ends before the next begins.
        let kept = self.asked_about.take().filter(|asked| asked.is_of(client));
        self.asked_about = Some(match kept {
            Some(asked) if !asked.is_to_ask_again() => asked,
            kept => AskedAbout {
                client,
                at: kept.as_ref().map_or_else(now, |asked| asked.at),
                check: self.server.site.check_client(
                    &transaction.peer,
                    kept.as_ref().and_then(|asked| asked.check.as_ref()),
                ),
                has_waited: false,
            },
        });
    }

    /// Goes on with the recipient that waited for the lists.
    pub(crate) fn go_on(&mut self) -> Turn {
        let transaction = self.transaction.as_mut();
        match transaction.and_then(|transaction| transaction.waiting.take()) {
            Some(named) => self.consider(named),
            None => Turn::Reply(Reply::OUT_OF_ORDER),
        }
    }

    /// Takes a recipient that leads to accounts, unless a list refuses the client
    /// or its message is to be sent apart.
    fn consider(&mut self, named: Named) -> Turn {
        let may_be_refused = named.refusals == Refusals::Made;
        let check = self.client_check();
        let list = check.as_ref().and_then(ClientCheck::refused_by);
        if may_be_refused && let Some(service) = list {
            return self.refuse_for_a_list(named.recipient.address, service);
        }
        let Some(transaction) = &mut self.transaction else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        // One reply after the message is for all its recipients.
        let refusals = transaction.refusals.unwrap_or(named.refusals);
        if refusals != named.refusals {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        let is_worth_it = check.is_some_and(|check| check.is_worth_waiting_for());
        if may_be_refused
            && is_worth_it
            && let Some(asked_about) = &mut self.asked_about
            && !asked_about.has_waited
        {
            asked_about.has_waited = true;
            if self.may_wait() {
                if let Some(transaction) = &mut self.transaction {
                    transaction.waiting = Some(named);
                }
                return Turn::WaitForLists;
            }
        }
        self.take_recipient(named.recipient, refusals)
    }

    fn take_recipient(&mut self, recipient: Recipient, refusals: Refusals) -> Turn {
        self.start_judging();
        let Some(transaction) = &mut self.transaction else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        transaction.refusals = Some(refusals);
        transaction.recipients.push(recipient);
        Turn::Reply(Reply::RECIPIENT_TAKEN)
    }

    /// Notes what the spam filter is told of the session, at the first recipient
    /// taken, and has the check of the sender begin.
    fn start_judging(&mut self) {
        let Some(transaction) = &mut self.transaction else {
            return;
        };
        if transaction.judged.is_none() {
            let hello = self.introduction.as_ref();
            let hello = hello.map_or("", |introduction| introduction.name.as_str());
            let client = transaction.peer.original_client(hello);
            let sender = transaction.sender.as_deref();
            let site = &self.server.site;
            let mail_host = site.mail_host();
            transaction.judged = Some(Judged {
                sender_check: site.check_sender(&client, sender, &mail_host),
                client_check: self
                    .asked_about
                    .as_ref()
                    .and_then(|asked| asked.check.clone()),
                talked_early: self.talked_early,
                greylisting: Greylisting::default(),
                tls_version: self.tls.as_ref().map(|tls| tls.version),
                mail_host,
            });
        }
    }

    /// Refuses the recipient `address`, for the client is on the list of
    /// `service`.
    fn refuse_for_a_list(&mut self, address: String, service: &'static Service) -> Turn {
        let turn = self.refuse_recipient(Reply::listed(service));
        if matches!(turn, Turn::Close(..)) {
            return turn;
        }
        self.server.site.count(Event::ListedClientRefused);
        if let Some(transaction) = &mut self.transaction {
            let refused = &mut transaction.refused_for_a_list;
            let refused = refused.get_or_insert_with(|| RefusedForAList {
                site: Arc::clone(&self.server.site),
                refused: Some(RefusedRecipients {
                    peer: transaction.peer.clone(),
                    list: service.name(),
                    sender: transaction.sender.clone(),
                    recipients: Vec::new(),
                    at_unix_ms: self.server.clock.now_unix_ms(),
                }),
            });
            if let Some(refused) = &mut refused.refused {
                refused.recipients.push(address);
            }
        }
        turn
    }

    /// Refuses a recipient for good, or closes the session of a peer that
    /// named too many of them.
    fn refuse_recipient(&mut self, reply: Reply) -> Turn {
        if self.refused_recipients == SMTP_RECIPIENTS_REFUSED_MAX {
            return Turn::Close(Reply::TOO_MANY_REFUSED, Event::TooManyRefusedRecipients);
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
            Some(Transaction {
                recipients, copied, ..
            }) if !(recipients.is_empty() && copied.is_empty()) => None,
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
            return Turn::Close(reply, Event::TooManyBytes);
        }
        Turn::Quiet
    }

    /// Reads the chunk of a `BDAT` that is refused with `reply`: the peer
    /// sends it without waiting for the reply.
    fn throw_away(&mut self, size: usize, reply: Reply) -> Turn {
        let Some(left) = self.unwanted_left.checked_sub(size) else {
            return Turn::Close(reply, Event::TooManyBytes);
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
        self.is_copy = !transaction.copied.is_empty();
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
            Progress::Closed(reply, event) => {
                self.refuse_message(&reply);
                return Turn::Close(reply, event);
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
            peer,
            sender,
            needs_utf8,
            returned,
            id: envelope_id,
            recipients,
            copied,
            refusals,
            judged: Some(session),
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
        let received = trace::received(
            hello,
            peer.address(),
            self.server.site.mail_host().as_str(),
            transport,
            self.tls.as_ref(),
            &id,
            received_at_unix_ms,
        );
        if !copied.is_empty() {
            let copy = ShadowCopy {
                id,
                received_at_unix_ms,
                received,
                peer,
                hello: hello.to_owned(),
                sender,
                smtputf8: needs_utf8,
                recipients: copied,
                session,
                text,
            };
            return self.judge(copy).await;
        }
        let Some(refusals) = refusals else {
            return Turn::ReplyNow(Reply::OUT_OF_ORDER);
        };
        let envelope = Envelope {
            peer,
            hello: hello.to_owned(),
            sender,
            smtputf8: needs_utf8,
            returned,
            id: envelope_id,
            recipients,
            refusals,
        };
        let account = envelope.only_account();
        let client_check = session.client_check.clone();
        let message = Message {
            id: id.clone(),
            received_at_unix_ms,
            received,
            envelope,
            session,
            text: text.clone(),
        };
        let size = text.size();
        // Not given up when the peer leaves: the message is stored whole or
        // not at all, and a peer that did not wait sends another copy.
        self.is_with_the_delivery = true;
        let outcome = self.server.delivery.deliver(message).await;
        self.is_with_the_delivery = false;
        // Before anything else is waited for: what ends the session from here
        // on changes nothing for the message.
        let turn = match outcome {
            Outcome::Stored => {
                self.brought_a_message();
                self.server.site.count(Event::MessageStored);
                self.log_end(&End::Stored { account, size });
                Turn::Stored(Reply::stored(&id))
            }
            Outcome::Refused => self.refuse_now(Reply::RECIPIENT_CLOSED),
            Outcome::Rejected(reason) => {
                let list = match reason {
                    RefusalReason::Hard(HardSignal::HighConfidenceListing) => {
                        client_check.and_then(|check| check.listed_by())
                    }
                    _ => None,
                };
                self.refuse_now(list.map_or_else(|| Reply::rejected(reason), Reply::listed))
            }
            Outcome::RejectedForFile(file) => self.refuse_now(Reply::rejected_for(file)),
            Outcome::Deferred => self.refuse_now(Reply::DEFERRED),
            Outcome::Temporary => self.refuse_now(Reply::NOT_NOW),
        };
        discard(&id, text).await;
        turn
    }

    /// Has a copy judged, and gives the answer, which says nothing of what was
    /// found.
    async fn judge(&mut self, copy: ShadowCopy) -> Turn {
        let (id, text) = (copy.id.clone(), copy.text.clone());
        self.is_with_the_delivery = true;
        let outcome = self.server.delivery.judge(copy).await;
        self.is_with_the_delivery = false;
        let turn = match outcome {
            CopyOutcome::Judged => {
                self.brought_a_message();
                self.log_end(&End::Judged { size: text.size() });
                Turn::Stored(Reply::judged(&id))
            }
            CopyOutcome::NotJudged => self.refuse_now(Reply::NOT_NOW),
        };
        discard(&id, text).await;
        turn
    }

    /// What limits the peer until it brings a message starts again.
    fn brought_a_message(&mut self) {
        self.idle_commands = 0;
        self.unwanted_left = UNWANTED_BYTES_MAX;
        // Strangers named them, in as many messages. A relay that keeps its
        // session would lose it to them, with the mail of everybody.
        if self.peer.is_trusted_relay() {
            self.refused_recipients = 0;
        }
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
        self.server.site.count(if self.is_copy {
            Event::CopyNotJudged
        } else if reply.code < 500 {
            Event::MessageDeferred
        } else {
            Event::MessageRefused
        });
        self.log_end(&End::Refused(reply));
    }

    /// Leaves nothing of the transaction, if there is one.
    pub(crate) fn give_up(&mut self) {
        self.transaction = None;
        self.forwarded = None;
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

    /// Writes the one line the logs have of a message.
    fn log_end(&mut self, end: &End<'_>) {
        let site = &self.server.site;
        let name = || site.peer_pseudonym(self.peer.address());
        let peer = match end {
            // It may be what failed.
            End::Failed => contain(name),
            _ => Some(name()),
        };
        let account = match end {
            End::Stored { account, .. } => account.map(|account| site.account_pseudonym(account)),
            _ => None,
        };
        let id = self.message_id.take();
        match end {
            End::Stored { size, .. } => {
                tracing::info!(id, peer, account, size, "message stored");
            }
            End::Judged { size } => tracing::info!(id, peer, size, "copy judged"),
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

/// Lets go of the `text` of the message `id`.
async fn discard(id: &str, text: Spooled) {
    if let Err(error) = text.discard().await {
        tracing::warn!(id, %error, "the file of a message stays until the next start");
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
        let mut session = Session::new(stage.server.clone(), Peer::direct(PEER));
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
