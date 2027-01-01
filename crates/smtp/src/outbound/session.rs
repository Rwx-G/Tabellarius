//! A session with the server of another: what is said to it, and what each of
//! its replies is worth. Nothing here chooses a server or tries again.

use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::Duration;

use smtp_proto_tab::response::parser::ResponseReceiver;
use smtp_proto_tab::{
    EXT_8BIT_MIME, EXT_DSN, EXT_PIPELINING, EXT_SIZE, EXT_SMTP_UTF8, EXT_START_TLS, EhloResponse,
    Error, Response,
};
use tabellarius_queue::{
    Answer, AnsweredCommand, Downgrade, EnhancedCode, OwnCause, Protection, Reply, TlsFailure,
    TlsFailureKind,
};
use tabellarius_store::StoreError;
use tabellarius_tls::{
    CertificateCheck, CertificateFault, ClientStream, ClientTls, ConnectError, Groups, MailStream,
    Negotiated, versions_offered_to_mail_servers,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    OUTBOUND_ANSWER_TEXT_MAX_BYTES, OUTBOUND_BLOCK_TIMEOUT, OUTBOUND_DATA_TIMEOUT,
    OUTBOUND_HANDSHAKE_TIMEOUT, OUTBOUND_PIECE_BYTES, OUTBOUND_QUIT_TIMEOUT,
    OUTBOUND_REMOTE_ID_MAX_BYTES, OUTBOUND_REPLY_TIMEOUT, OUTBOUND_TRANSACTION_TIMEOUT,
    SMTP_SENDER_PATIENCE,
};
use tabellarius_types::text::one_line;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Sleep, sleep};

use super::command;
use super::order::Fault;
use super::signing::Outgoing;
use super::transport::Transport;

/// What is read of the replies at a time.
const READ_BYTES: usize = 4 * 1024;

/// The time left to one attempt ([`OUTBOUND_TRANSACTION_TIMEOUT`]), whatever
/// each of its steps may take.
pub struct Deadline(Pin<Box<Sleep>>);

impl Deadline {
    /// It begins now.
    pub fn start() -> Self {
        Self(Box::pin(sleep(OUTBOUND_TRANSACTION_TIMEOUT)))
    }

    /// What `step` gives, or `None` when it takes longer than `limit`, or than
    /// what is left.
    pub(super) async fn within<T>(
        &mut self,
        limit: Duration,
        step: impl Future<Output = T>,
    ) -> Option<T> {
        tokio::select! {
            biased;
            done = step => Some(done),
            () = sleep(limit) => None,
            () = &mut self.0 => None,
        }
    }

    pub(super) fn is_over(&self) -> bool {
        self.0.is_elapsed()
    }
}

/// Why a session goes no further.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The server refused, for now or for good.
    Refused(Arc<Reply>),
    /// The connection ended.
    Lost,
    /// The server took too long.
    Silent,
    /// What it sent is no reply, or none to what it was told.
    Malformed,
    /// The handshake failed, or the server has no TLS and the message must not
    /// leave without.
    Tls,
    /// The server greets with the name of this one.
    Ourselves,
    /// The message cannot be read any more.
    Unreadable,
}

impl Failure {
    /// What the Delivery history says of it.
    pub(super) fn into_answer(self) -> Answer {
        Answer::Own(match self {
            Self::Refused(reply) => return Answer::Reply(reply),
            Self::Lost | Self::Silent | Self::Malformed => OwnCause::ConnectionLost,
            Self::Tls => OwnCause::TlsFailed,
            Self::Ourselves => OwnCause::OnlyOurselves,
            Self::Unreadable => OwnCause::Internal,
        })
    }
}

/// What a transaction gave for one recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The server took the message.
    Delivered(Arc<Reply>),
    /// Not now.
    Later(Failure),
    /// It refused for good.
    Refused(Answer),
    /// It has room for this recipient in another transaction.
    InAnother(Arc<Reply>),
    /// It lacks the extension that the message needs for this recipient; nothing
    /// was sent.
    Lacks(OwnCause),
}

/// What came of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// What it gave for each recipient it was for, in their order.
    pub verdicts: Vec<Verdict>,
    /// Whether the server took the sender, at least.
    pub took_sender: bool,
    /// Whether the end of the message was sent: the server may have it.
    pub was_sent: bool,
    /// Why the connection is good for nothing any more, if so.
    pub broken: Option<Failure>,
}

impl Transaction {
    /// Whether the connection ended before the server said anything of the
    /// message or a recipient: to a new one it may say what it likes.
    pub(super) fn said_nothing(&self) -> bool {
        let Some(broken) = &self.broken else {
            return false;
        };
        let is_open = |verdict: &Verdict| match verdict {
            Verdict::Later(failure) => failure == broken,
            Verdict::Lacks(_) => true,
            Verdict::Delivered(_) | Verdict::Refused(_) | Verdict::InAnother(_) => false,
        };
        !self.was_sent && self.verdicts.iter().all(is_open)
    }
}

/// What a session begins with.
#[derive(Clone, Copy)]
pub struct Opening<'a> {
    /// The name this server gives itself.
    pub mail_host: &'a DomainName,
    /// The name of the server.
    pub server: &'a DomainName,
    /// What the connection has to be.
    pub transport: &'a Transport,
    /// The groups of the handshake. Without any there is none, whatever the
    /// server offers: TLS with it failed before.
    pub groups: Option<Groups>,
    /// What makes the handshake.
    pub tls: &'a ClientTls,
    /// Whether the server may be this one, which then takes the mail of a
    /// domain it hosts.
    pub may_be_ourselves: bool,
}

enum Wire<S> {
    Plain(S),
    Tls(Box<ClientStream<S>>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Wire<S> {
    async fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buffer).await,
            Self::Tls(stream) => stream.read(buffer).await,
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(stream) => {
                stream.write_all(bytes).await?;
                stream.flush().await
            }
            Self::Tls(stream) => {
                stream.write_all(bytes).await?;
                stream.flush().await
            }
        }
    }

    async fn close(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.shutdown().await,
            Self::Tls(stream) => stream.shutdown().await,
        }
    }
}

/// The replies of a server, in the order they come.
#[derive(Default)]
struct Replies {
    receiver: ResponseReceiver,
    input: Vec<u8>,
    /// How much of `input` was read.
    read: usize,
    /// Whether a part of a reply was read.
    is_begun: bool,
}

impl Replies {
    /// The next reply among what came, if it is whole.
    fn next(&mut self) -> Result<Option<Response<String>>, Failure> {
        let mut bytes = self.input.get(self.read..).unwrap_or_default().iter();
        if bytes.as_slice().is_empty() {
            return Ok(None);
        }
        let parsed = self.receiver.parse(&mut bytes);
        self.read = self.input.len() - bytes.as_slice().len();
        match parsed {
            Ok(reply) if (200..600).contains(&reply.code) => {
                self.is_begun = false;
                Ok(Some(reply))
            }
            Err(Error::NeedsMoreData) => {
                self.is_begun = true;
                Ok(None)
            }
            Ok(_) | Err(_) => Err(Failure::Malformed),
        }
    }

    /// Whether nothing came past the replies given.
    fn is_empty(&self) -> bool {
        self.read == self.input.len() && !self.is_begun
    }
}

/// A session that did not begin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotOpened {
    /// Why not.
    pub failure: Failure,
    /// How far the protection of the connection came.
    pub protection: Protection,
    /// What of TLS the session ended for, or what would have ended it under a
    /// policy that is not enforced.
    pub tls: Option<TlsFailure>,
    /// Why the handshake failed, where another connection may do better. It is
    /// over once the server answered over TLS: what it says then is of SMTP.
    pub fault: Option<Fault>,
}

impl NotOpened {
    fn new(failure: Failure, protection: Protection) -> Box<Self> {
        Box::new(Self {
            failure,
            protection,
            tls: None,
            fault: None,
        })
    }

    /// One whose handshake came to nothing, or was not begun.
    fn without_tls(failure: Failure, protection: Protection, tls: TlsFailure) -> Box<Self> {
        Box::new(Self {
            failure,
            protection,
            tls: Some(tls),
            fault: None,
        })
    }

    /// The same, where the handshake failed by `fault`.
    fn by(mut self: Box<Self>, fault: Fault) -> Box<Self> {
        self.fault = Some(fault);
        self
    }
}

/// What is recorded of a handshake that ended with `error`, or would have.
fn tls_failure(error: &ConnectError) -> TlsFailure {
    let kind = match (error, error.certificate_fault()) {
        (_, Some(CertificateFault::Name)) => TlsFailureKind::CertificateHostMismatch,
        (_, Some(CertificateFault::Expired)) => TlsFailureKind::CertificateExpired,
        (_, Some(CertificateFault::Untrusted)) => TlsFailureKind::CertificateNotTrusted,
        (_, Some(CertificateFault::Other)) => TlsFailureKind::ValidationFailure,
        (ConnectError::Policy(_), None) => TlsFailureKind::Local,
        (
            ConnectError::NotAName | ConnectError::Certificate(_) | ConnectError::Handshake(_),
            None,
        ) => TlsFailureKind::ValidationFailure,
    };
    TlsFailure::new(kind, &error.to_string())
}

/// Why the handshake ended with `error`, where its certificate was checked as
/// `check` says. None for a fault of this server, and for a certificate that is
/// refused. Where none is, the server showed none at all.
fn fault_of(error: &ConnectError, check: &CertificateCheck) -> Option<Fault> {
    let is_checked = match check {
        CertificateCheck::Authorities(_) | CertificateCheck::Records { .. } => true,
        CertificateCheck::Nothing | CertificateCheck::Reported(_) => false,
    };
    match error {
        ConnectError::Policy(_) | ConnectError::NotAName => None,
        ConnectError::Certificate(_) => (!is_checked).then_some(Fault::Broken),
        ConnectError::Handshake(_) if error.refuses_version() => Some(Fault::Version),
        ConnectError::Handshake(_) => Some(Fault::Broken),
    }
}

/// What a policy that is not enforced has recorded of a connection without TLS
/// that no TLS was tried for.
fn no_tls_tried() -> TlsFailure {
    let reason = "no TLS is tried, for a handshake with the server failed before";
    TlsFailure::new(TlsFailureKind::ValidationFailure, reason)
}

fn no_starttls() -> TlsFailure {
    let reason = "the server does not offer STARTTLS";
    TlsFailure::new(TlsFailureKind::StartTlsNotSupported, reason)
}

/// A session, past its greeting and, where there is one, its handshake.
pub struct ClientSession<S> {
    wire: Wire<S>,
    replies: Replies,
    server: Arc<str>,
    capabilities: u32,
    size_max: usize,
    protection: Protection,
    /// What a policy that is not enforced would have ended the session for.
    shortfall: Option<TlsFailure>,
    /// Whether the server has a transaction open that came to nothing.
    is_dirty: bool,
    /// Whether the server took a sender, in any transaction.
    has_taken_sender: bool,
}

/// Shows neither the server nor what it said.
impl<S> std::fmt::Debug for ClientSession<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientSession")
            .field("protection", &self.protection)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ClientSession<S> {
    /// Waits for the greeting over `stream`, says hello, and makes the
    /// handshake where the server offers it, unless `opening` has no groups.
    ///
    /// A handshake that fails ends the session: nothing goes on in plaintext over
    /// the same connection.
    pub async fn open(
        stream: S,
        opening: Opening<'_>,
        deadline: &mut Deadline,
    ) -> Result<Self, Box<NotOpened>> {
        let mut session = Self {
            wire: Wire::Plain(stream),
            replies: Replies::default(),
            server: opening.server.as_str().into(),
            capabilities: 0,
            size_max: 0,
            protection: match opening.groups {
                Some(_) => Protection::Undecided,
                None => Protection::Plaintext(Downgrade::Fallback),
            },
            shortfall: None,
            is_dirty: false,
            has_taken_sender: false,
        };
        if let Err(failure) = session.greet(opening, deadline).await {
            return Err(NotOpened::new(failure, session.protection));
        }
        let Some(groups) = opening.groups else {
            session.shortfall = Some(no_tls_tried());
            return Ok(session);
        };
        if session.offers(EXT_START_TLS) {
            return session.encrypt(opening, groups, deadline).await;
        }
        if !opening.transport.allows_plaintext {
            let (failure, protection) = (Failure::Tls, session.protection);
            return Err(NotOpened::without_tls(failure, protection, no_starttls()));
        }
        session.shortfall = Some(no_starttls());
        Ok(session)
    }

    async fn greet(
        &mut self,
        opening: Opening<'_>,
        deadline: &mut Deadline,
    ) -> Result<(), Failure> {
        let greeting = self.reply(OUTBOUND_REPLY_TIMEOUT, deadline).await?;
        let greeting = self.expect(2, AnsweredCommand::Connect, greeting)?;
        let named = greeting.message.split_whitespace().next();
        opening.check_name(named)?;
        let knows_extensions = self.hello(opening, deadline).await?;
        if opening.groups.is_none() {
            return Ok(());
        }
        self.protection = match knows_extensions {
            true => Protection::Plaintext(Downgrade::NotOffered),
            false => Protection::Plaintext(Downgrade::NoExtensions),
        };
        if self.offers(EXT_START_TLS) {
            self.protection = Protection::Undecided;
        }
        Ok(())
    }

    /// Says `EHLO`, and `HELO` to a server that does not know it. Returns
    /// whether it did. One that offered `STARTTLS` before does, so it refuses a
    /// session without TLS.
    async fn hello(
        &mut self,
        opening: Opening<'_>,
        deadline: &mut Deadline,
    ) -> Result<bool, Failure> {
        (self.capabilities, self.size_max) = (0, 0);
        let mail_host = opening.mail_host;
        let hello = format!("EHLO {mail_host}\r\n");
        let reply = self.ask(&hello, OUTBOUND_REPLY_TIMEOUT, deadline).await?;
        if reply.code / 100 == 5 && opening.groups.is_some() {
            let hello = format!("HELO {mail_host}\r\n");
            let reply = self.ask(&hello, OUTBOUND_REPLY_TIMEOUT, deadline).await?;
            let reply = self.expect(2, AnsweredCommand::Hello, reply)?;
            opening.check_name(reply.message.split_whitespace().next())?;
            return Ok(false);
        }
        let reply = self.expect(2, AnsweredCommand::Hello, reply)?;
        let offer = EhloResponse::from_response(&reply).map_err(|_| Failure::Malformed)?;
        opening.check_name(Some(&offer.hostname))?;
        (self.capabilities, self.size_max) = (offer.capabilities, offer.size);
        Ok(true)
    }

    async fn encrypt(
        mut self,
        opening: Opening<'_>,
        groups: Groups,
        deadline: &mut Deadline,
    ) -> Result<Self, Box<NotOpened>> {
        let asked = match self
            .ask("STARTTLS\r\n", OUTBOUND_REPLY_TIMEOUT, deadline)
            .await
        {
            Ok(reply) => self.expect(2, AnsweredCommand::StartTls, reply),
            Err(failure) => Err(failure),
        };
        if let Err(Failure::Refused(reply)) = &asked {
            let reason = format!("STARTTLS is answered {} {}", reply.code, reply.text);
            let tls = TlsFailure::new(TlsFailureKind::StartTlsNotSupported, &reason);
            let failure = Failure::Refused(Arc::clone(reply));
            let not_opened = NotOpened::without_tls(failure, self.protection, tls);
            return Err(not_opened.by(Fault::StartTlsRefused));
        }
        // What came with the reply would be taken for replies over TLS.
        if let Err(failure) = asked.and_then(|_| match self.replies.is_empty() {
            true => Ok(()),
            false => Err(Failure::Malformed),
        }) {
            return Err(NotOpened::new(failure, self.protection));
        }
        let Wire::Plain(stream) = self.wire else {
            return Err(NotOpened::new(Failure::Malformed, self.protection));
        };
        let failed = |tls| {
            let offered = versions_offered_to_mail_servers();
            let offered = offered.into_iter().map(str::to_owned).collect();
            NotOpened::without_tls(Failure::Tls, Protection::Failed { offered }, tls)
        };
        let invalid = |reason| TlsFailure::new(TlsFailureKind::ValidationFailure, reason);
        let check = &opening.transport.certificate;
        let or_plaintext = opening.transport.allows_plaintext;
        let offer = match opening.tls.offer(groups, or_plaintext) {
            Ok(offer) => offer,
            Err(error) => return Err(failed(tls_failure(&error.into()))),
        };
        let server = opening.server.as_str();
        // That of the first answer over TLS too, which is a part of it.
        let mut limit = pin!(sleep(OUTBOUND_HANDSHAKE_TIMEOUT));
        let connecting = opening
            .tls
            .connect_to_mail_server(&offer, check, server, stream);
        let connected = deadline
            .within(OUTBOUND_HANDSHAKE_TIMEOUT, connecting)
            .await;
        let MailStream { stream, refused } = match connected {
            Some(Ok(connected)) => connected,
            Some(Err(error)) => {
                let mut not_opened = failed(tls_failure(&error));
                not_opened.fault = fault_of(&error, check);
                return Err(not_opened);
            }
            None => {
                let late = failed(invalid("the handshake took too long"));
                return Err(late.by(Fault::Broken));
            }
        };
        let Some(negotiated) = Negotiated::of_client(&stream) else {
            return Err(failed(invalid("the handshake is not over")));
        };
        let mut session = Self {
            wire: Wire::Tls(Box::new(stream)),
            replies: Replies::default(),
            protection: Protection::Tls {
                version: negotiated.version.to_owned(),
                group: negotiated.group.map(str::to_owned),
            },
            shortfall: refused.as_ref().map(tls_failure),
            ..self
        };
        let answered = tokio::select! {
            biased;
            answered = session.hello(opening, deadline) => answered,
            () = &mut limit => Err(Failure::Silent),
        };
        match answered {
            Ok(_) => Ok(session),
            // A server of TLS 1.3 may say only then that it takes nothing of it.
            Err(Failure::Lost | Failure::Silent) => {
                let unanswered = failed(invalid("nothing is answered over TLS"));
                Err(unanswered.by(Fault::Broken))
            }
            Err(failure) => Err(Box::new(NotOpened {
                failure,
                protection: session.protection,
                tls: session.shortfall,
                fault: None,
            })),
        }
    }

    /// How the connection is protected.
    pub fn protection(&self) -> &Protection {
        &self.protection
    }

    /// What a policy in the mode `testing` has recorded of it.
    pub(super) fn shortfall(&self) -> Option<&TlsFailure> {
        self.shortfall.as_ref()
    }

    fn offers(&self, extension: u32) -> bool {
        self.capabilities & extension != 0
    }

    /// Sends `message` to those of its recipients that `chosen` has the places
    /// of, which share a return path, as far as the server takes it. What is
    /// refused before anything was sent leaves the connection as it is.
    pub async fn send(
        &mut self,
        message: &Outgoing<'_>,
        chosen: &[usize],
        deadline: &mut Deadline,
    ) -> Transaction {
        let mut verdicts = Verdicts::of(message, chosen, self);
        if verdicts.open().is_empty() {
            return verdicts.into_transaction(false, None);
        }
        let taken = match self.name_recipients(message, &mut verdicts, deadline).await {
            Ok(taken) => taken,
            Err(failure) => return verdicts.broken(failure, false),
        };
        if !taken {
            return verdicts.into_transaction(false, None);
        }
        let asked = self.ask("DATA\r\n", OUTBOUND_DATA_TIMEOUT, deadline).await;
        let refusal = match asked {
            Ok(reply) if is_closing(&reply) => {
                let failure = Failure::Refused(self.answer(AnsweredCommand::Data, &reply));
                return verdicts.broken(failure, false);
            }
            Ok(reply) => self.expect(3, AnsweredCommand::Data, reply).err(),
            Err(failure) => Some(failure),
        };
        match refusal {
            None => {}
            Some(Failure::Refused(reply)) => {
                verdicts.refuse_open(reply);
                return verdicts.into_transaction(false, None);
            }
            Some(failure) => return verdicts.broken(failure, false),
        }
        let reply = match self.write_text(message, deadline).await {
            Ok(()) => self.reply(SMTP_SENDER_PATIENCE, deadline).await,
            Err(Failure::Lost) => {
                // A server that has enough says so before it closes.
                let said = self.reply(OUTBOUND_QUIT_TIMEOUT, deadline).await;
                let failure = match said {
                    Ok(reply) if reply.code >= 400 => {
                        let reply = self.answer(AnsweredCommand::EndOfData, &reply);
                        if reply.code / 100 == 5 {
                            verdicts.refuse_open(reply);
                            return verdicts.into_transaction(false, Some(Failure::Lost));
                        }
                        Failure::Refused(reply)
                    }
                    Ok(_) | Err(_) => Failure::Lost,
                };
                return verdicts.broken(failure, false);
            }
            Err(failure) => return verdicts.broken(failure, false),
        };
        self.is_dirty = false;
        let reply = match reply {
            Ok(reply) => reply,
            Err(failure) => return verdicts.broken(failure, true),
        };
        let broken = is_closing(&reply).then_some(Failure::Lost);
        match self.expect(2, AnsweredCommand::EndOfData, reply) {
            Ok(reply) => verdicts.deliver_open(self.answer(AnsweredCommand::EndOfData, &reply)),
            Err(Failure::Refused(reply)) => verdicts.refuse_open(reply),
            Err(failure) => return verdicts.broken(failure, true),
        }
        verdicts.into_transaction(true, broken)
    }

    /// Says `MAIL` and a `RCPT` for each recipient that has no verdict, many at
    /// once to a server that takes them so. Returns whether it takes the message
    /// for one of them.
    async fn name_recipients(
        &mut self,
        message: &Outgoing<'_>,
        verdicts: &mut Verdicts,
        deadline: &mut Deadline,
    ) -> Result<bool, Failure> {
        let open = verdicts.open();
        let Some(&(_, first)) = open.first() else {
            return Ok(false);
        };
        let return_path = &message.recipients[first].return_path;
        let offers = command::Offers {
            size: self.offers(EXT_SIZE),
            eight_bit: self.offers(EXT_8BIT_MIME),
            utf8: self.offers(EXT_SMTP_UTF8),
            dsn: self.offers(EXT_DSN),
        };
        let is_pipelined = self.offers(EXT_PIPELINING);
        let (mut left, mut is_first, mut is_taken) = (&open[..], true, false);
        while is_first || !left.is_empty() {
            // A part of them at a time, then its replies: a server that cannot
            // get rid of them reads no more, and both would wait.
            let (mut lines, mut asked) = (String::new(), Vec::new());
            if std::mem::take(&mut is_first) {
                let recipients = left.iter().map(|&(_, place)| &message.recipients[place]);
                lines = command::mail(message, return_path, recipients, offers);
                asked.push(None);
            }
            while let Some((&(slot, place), rest)) = left.split_first()
                && (asked.is_empty() || (is_pipelined && lines.len() < OUTBOUND_PIECE_BYTES))
            {
                lines += &command::rcpt(&message.recipients[place], offers);
                asked.push(Some(slot));
                left = rest;
            }
            self.write(lines.as_bytes(), OUTBOUND_REPLY_TIMEOUT, deadline)
                .await?;
            drop(lines);
            let mut refused = None;
            for slot in asked {
                let reply = match self.reply(OUTBOUND_REPLY_TIMEOUT, deadline).await {
                    Ok(reply) => reply,
                    Err(failure) => {
                        // What the server said of the sender holds.
                        if let Some(reply) = refused {
                            verdicts.refuse_open(reply);
                        }
                        return Err(failure);
                    }
                };
                let command = match slot {
                    None => AnsweredCommand::MailFrom,
                    Some(_) => AnsweredCommand::RcptTo,
                };
                if is_closing(&reply) {
                    let closing = self.answer(command, &reply);
                    if let Some(reply) = refused {
                        verdicts.refuse_open(reply);
                    }
                    return Err(Failure::Refused(closing));
                }
                // The server answers the recipients that came with a sender it
                // refused too.
                if refused.is_some() {
                    continue;
                }
                let is_full = matches!(reply.code, 452 | 552) && is_taken;
                match (slot, self.expect(2, command, reply)) {
                    (None, Ok(_)) => {
                        self.is_dirty = true;
                        self.has_taken_sender = true;
                        verdicts.took_sender = true;
                    }
                    (Some(_), Ok(_)) => is_taken = true,
                    (None, Err(Failure::Refused(reply))) => refused = Some(reply),
                    (Some(slot), Err(Failure::Refused(reply))) => {
                        let verdict = match is_full {
                            true => Verdict::InAnother(reply),
                            false => refusal(reply),
                        };
                        verdicts.set(slot, verdict);
                    }
                    (_, Err(failure)) => return Err(failure),
                }
            }
            if let Some(reply) = refused {
                verdicts.refuse_open(reply);
                return Ok(false);
            }
        }
        Ok(is_taken)
    }

    /// Sends the text of `message` with its end. A line that starts with a dot
    /// gets another one (RFC 5321, section 4.5.2).
    async fn write_text(
        &mut self,
        message: &Outgoing<'_>,
        deadline: &mut Deadline,
    ) -> Result<(), Failure> {
        let mut text = Stuffed::default();
        text.push(&message.head);
        let mut reader = message.text.reader();
        loop {
            let read: Result<_, StoreError> = reader.piece(OUTBOUND_PIECE_BYTES, ()).await;
            let (rest, piece, ()) = read.map_err(|error| {
                tracing::error!(%error, "an outbound message cannot be read while it is sent");
                Failure::Unreadable
            })?;
            reader = rest;
            if piece.is_empty() {
                break;
            }
            text.push(&piece);
            drop(piece);
            self.write(&text.bytes, OUTBOUND_BLOCK_TIMEOUT, deadline)
                .await?;
            text.bytes.clear();
        }
        text.end();
        self.write(&text.bytes, OUTBOUND_BLOCK_TIMEOUT, deadline)
            .await
    }

    /// Whether the server took a sender since the session began.
    pub(super) fn has_taken_sender(&self) -> bool {
        self.has_taken_sender
    }

    /// Whether the server took a sender, and the transaction came to no end.
    pub(super) fn is_in_transaction(&self) -> bool {
        self.is_dirty
    }

    /// Has the server forget a transaction that came to nothing, so that the
    /// connection can be used again. Returns whether it can.
    pub(super) async fn reset(&mut self, deadline: &mut Deadline) -> bool {
        if !self.is_dirty {
            return self.replies.is_empty();
        }
        self.is_dirty = false;
        let reply = self.ask("RSET\r\n", OUTBOUND_REPLY_TIMEOUT, deadline).await;
        reply.is_ok_and(|reply| reply.code / 100 == 2) && self.replies.is_empty()
    }

    /// Lets go of the memory that only a transaction needs.
    pub(super) fn rest(&mut self) {
        self.replies = Replies::default();
    }

    /// Says goodbye, and waits for no longer than [`OUTBOUND_QUIT_TIMEOUT`].
    pub async fn quit(mut self) {
        let goodbye = async {
            self.wire.write(b"QUIT\r\n").await?;
            // Whatever the server says: a socket closed before it does may cut
            // the command short.
            self.wire.read(&mut [0; 64]).await?;
            self.wire.close().await
        };
        let _ = tokio::time::timeout(OUTBOUND_QUIT_TIMEOUT, goodbye).await;
    }

    async fn ask(
        &mut self,
        line: &str,
        limit: Duration,
        deadline: &mut Deadline,
    ) -> Result<Response<String>, Failure> {
        self.write(line.as_bytes(), limit, deadline).await?;
        self.reply(limit, deadline).await
    }

    async fn write(
        &mut self,
        bytes: &[u8],
        limit: Duration,
        deadline: &mut Deadline,
    ) -> Result<(), Failure> {
        match deadline.within(limit, self.wire.write(bytes)).await {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) => Err(Failure::Lost),
            None => Err(Failure::Silent),
        }
    }

    /// The next reply, whole within `limit`: one that comes byte by byte has no
    /// more time than another.
    async fn reply(
        &mut self,
        limit: Duration,
        deadline: &mut Deadline,
    ) -> Result<Response<String>, Failure> {
        let (wire, replies) = (&mut self.wire, &mut self.replies);
        let reading = async {
            loop {
                if let Some(reply) = replies.next()? {
                    return Ok(reply);
                }
                replies.input.resize(READ_BYTES, 0);
                replies.read = 0;
                let read = wire.read(&mut replies.input).await;
                replies.input.truncate(*read.as_ref().unwrap_or(&0));
                match read {
                    Ok(0) | Err(_) => return Err(Failure::Lost),
                    Ok(_) => {}
                }
            }
        };
        deadline
            .within(limit, reading)
            .await
            .unwrap_or(Err(Failure::Silent))
    }

    /// `reply`, the answer to `command`, if it has the class `class`; a refusal
    /// is an error, and any other is none to that command.
    fn expect(
        &self,
        class: u16,
        command: AnsweredCommand,
        reply: Response<String>,
    ) -> Result<Response<String>, Failure> {
        match reply.code / 100 {
            found if found == class => Ok(reply),
            4 | 5 => Err(Failure::Refused(self.answer(command, &reply))),
            _ => Err(Failure::Malformed),
        }
    }

    /// What is kept of `reply`, the answer to `command`. A server may say much
    /// more, and an attempt holds one for each recipient.
    fn answer(&self, command: AnsweredCommand, reply: &Response<String>) -> Arc<Reply> {
        let [class, subject, detail] = reply.esc;
        let text = one_line(&reply.message);
        let enhanced = match u8::try_from(class) {
            Ok(class) if class != 0 => Some(EnhancedCode {
                class,
                subject,
                detail,
            }),
            _ => None,
        };
        let is_taken = command == AnsweredCommand::EndOfData && reply.code / 100 == 2;
        let remote_id = is_taken.then(|| remote_id(&text)).flatten();
        Arc::new(Reply {
            host: Arc::clone(&self.server),
            command,
            code: reply.code,
            enhanced,
            remote_id,
            text: cut(&text, OUTBOUND_ANSWER_TEXT_MAX_BYTES).to_owned(),
        })
    }
}

/// The first `most` bytes of `text`, or a few less.
fn cut(text: &str, most: usize) -> &str {
    &text[..text.floor_char_boundary(most)]
}

impl Opening<'_> {
    fn check_name(&self, named: Option<&str>) -> Result<(), Failure> {
        let named = named.map(|name| name.strip_suffix('.').unwrap_or(name));
        let is_ours = named.is_some_and(|name| name.eq_ignore_ascii_case(self.mail_host.as_str()));
        match is_ours && !self.may_be_ourselves {
            true => Err(Failure::Ourselves),
            false => Ok(()),
        }
    }
}

/// Whether the server closes the connection after `reply` (RFC 5321, section
/// 3.8).
fn is_closing(reply: &Response<String>) -> bool {
    reply.code == 421
}

/// What a refusal of `MAIL`, of a recipient or of the message is worth.
fn refusal(reply: Arc<Reply>) -> Verdict {
    match reply.code / 100 {
        5 => Verdict::Refused(Answer::Reply(reply)),
        _ => Verdict::Later(Failure::Refused(reply)),
    }
}

/// The id a server says it gave a message, in the words of those that tell:
/// `queued as <id>` or `id=<id>`.
fn remote_id(text: &str) -> Option<String> {
    let after = |mark: &str| text.find(mark).map(|at| &text[at + mark.len()..]);
    let rest = after("queued as ").or_else(|| after("id="))?;
    let id = rest.split(|end: char| end.is_whitespace() || matches!(end, ';' | ',' | ')'));
    let id = id
        .into_iter()
        .next()?
        .trim_matches(|edge| matches!(edge, '<' | '>' | '.'));
    (!id.is_empty()).then(|| cut(id, OUTBOUND_REMOTE_ID_MAX_BYTES).to_owned())
}

/// A text with its dots doubled where a line starts.
struct Stuffed {
    bytes: Vec<u8>,
    is_at_start: bool,
    /// The last two bytes of the text.
    last: [u8; 2],
}

impl Default for Stuffed {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            is_at_start: true,
            last: *b"\r\n",
        }
    }
}

impl Stuffed {
    fn push(&mut self, text: &[u8]) {
        // At most one dot for each line: most have none.
        self.bytes.reserve(text.len() + text.len() / 32);
        for &byte in text {
            if self.is_at_start && byte == b'.' {
                self.bytes.push(b'.');
            }
            self.bytes.push(byte);
            // After a bare LF too: some servers end a line there.
            self.is_at_start = byte == b'\n';
            self.last = [self.last[1], byte];
        }
    }

    fn end(&mut self) {
        if self.last != *b"\r\n" {
            self.bytes.extend_from_slice(b"\r\n");
        }
        self.bytes.extend_from_slice(b".\r\n");
    }
}

/// The verdicts of a transaction, as they come.
struct Verdicts {
    places: Vec<usize>,
    verdicts: Vec<Option<Verdict>>,
    took_sender: bool,
}

impl Verdicts {
    /// Those of `chosen` recipients that `session` tells before anything is
    /// sent.
    fn of<S: AsyncRead + AsyncWrite + Unpin>(
        message: &Outgoing<'_>,
        chosen: &[usize],
        session: &ClientSession<S>,
    ) -> Self {
        let has_utf8 = session.offers(EXT_SMTP_UTF8);
        let for_all = if session.offers(EXT_SIZE)
            && session.size_max > 0
            && message.size() > session.size_max
        {
            Some(Verdict::Refused(Answer::Own(OwnCause::MessageTooLarge)))
        } else if message.has_utf8_header && !has_utf8 {
            Some(Verdict::Lacks(OwnCause::Utf8Missing))
        } else if message.has_eight_bit && !session.offers(EXT_8BIT_MIME) {
            Some(Verdict::Lacks(OwnCause::ExtensionMissing))
        } else {
            None
        };
        let verdicts = chosen.iter().map(|&place| {
            let needs_utf8 = message.recipients[place].needs_utf8();
            let lacks_it = needs_utf8 && !has_utf8;
            for_all
                .clone()
                .or_else(|| lacks_it.then_some(Verdict::Lacks(OwnCause::Utf8Missing)))
        });
        Self {
            places: chosen.to_vec(),
            verdicts: verdicts.collect(),
            took_sender: false,
        }
    }

    /// Where the recipients without a verdict are here, and in the message.
    fn open(&self) -> Vec<(usize, usize)> {
        let each = self.verdicts.iter().zip(&self.places).enumerate();
        each.filter(|(_, (verdict, _))| verdict.is_none())
            .map(|(slot, (_, place))| (slot, *place))
            .collect()
    }

    fn set(&mut self, slot: usize, verdict: Verdict) {
        if let Some(known) = self.verdicts.get_mut(slot) {
            *known = Some(verdict);
        }
    }

    fn set_open(&mut self, verdict: &Verdict) {
        for known in &mut self.verdicts {
            known.get_or_insert_with(|| verdict.clone());
        }
    }

    fn deliver_open(&mut self, reply: Arc<Reply>) {
        self.set_open(&Verdict::Delivered(reply));
    }

    fn refuse_open(&mut self, reply: Arc<Reply>) {
        self.set_open(&refusal(reply));
    }

    /// The connection ended with `failure`: those the server had room for in
    /// another transaction have none.
    fn broken(mut self, failure: Failure, was_sent: bool) -> Transaction {
        self.set_open(&Verdict::Later(failure.clone()));
        self.into_transaction(was_sent, Some(failure))
    }

    fn into_transaction(self, was_sent: bool, broken: Option<Failure>) -> Transaction {
        let verdicts = self.verdicts.into_iter().map(|verdict| match verdict {
            Some(Verdict::InAnother(reply)) if broken.is_some() => {
                Verdict::Later(Failure::Refused(reply))
            }
            Some(verdict) => verdict,
            // `open` was empty, or `set_open` was called.
            None => Verdict::Later(Failure::Lost),
        });
        Transaction {
            verdicts: verdicts.collect(),
            took_sender: self.took_sender,
            was_sent,
            broken,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dot_at_the_start_of_a_line_is_doubled_however_the_text_is_cut() {
        for (text, sent) in [
            ("a\r\n.b\r\n", "a\r\n..b\r\n.\r\n"),
            (".\r\n..\r\na.\r\n", "..\r\n...\r\na.\r\n.\r\n"),
            ("no end", "no end\r\n.\r\n"),
            ("a\n.\r\n", "a\n..\r\n.\r\n"),
            ("", ".\r\n"),
        ] {
            for cut in 0..=text.len() {
                let mut stuffed = Stuffed::default();
                stuffed.push(&text.as_bytes()[..cut]);
                stuffed.push(&text.as_bytes()[cut..]);
                stuffed.end();
                assert_eq!(stuffed.bytes, sent.as_bytes(), "{text:?} cut at {cut}");
            }
        }
    }

    #[test]
    fn the_id_a_server_tells_is_found() {
        for (text, id) in [
            ("Ok: queued as 4f1A2b", Some("4f1A2b")),
            ("OK id=1tA2bC-000000001", Some("1tA2bC-000000001")),
            ("Ok: queued as <x@example.net>.", Some("x@example.net")),
            ("OK 1766222222 a1-b2.33 - gsmtp", None),
            ("queued as ", None),
        ] {
            assert_eq!(remote_id(text).as_deref(), id, "{text}");
        }
        let long = "a".repeat(OUTBOUND_REMOTE_ID_MAX_BYTES);
        let kept = remote_id(&format!("queued as {long}aaa")).expect("an id");
        assert_eq!((&kept, kept.capacity()), (&long, long.len()));
    }
}
