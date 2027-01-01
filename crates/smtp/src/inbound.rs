//! The rules of port 25: whom mail is taken for, from strangers and from the
//! Trusted relays that speak for them.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use smtp_proto_tab::request::receiver::RequestReceiver;
use smtp_proto_tab::{
    EhloResponse, Error, Forwarded, ForwardedClient, MAIL_BODY_7BIT, MAIL_BODY_8BITMIME,
    MAIL_RET_FULL, MAIL_RET_HDRS, MAIL_SMTPUTF8, MailFrom, RCPT_NOTIFY_DELAY, RCPT_NOTIFY_FAILURE,
    RCPT_NOTIFY_NEVER, RCPT_NOTIFY_SUCCESS, RcptTo,
};
use tabellarius_directory::{AccountState, Recipients, Resolution};
use tabellarius_spam::{
    ClientCheck, Greylisting, HardSignal, RefusalReason, Refusals, Session as Judged,
};
use tabellarius_store::{Spool, Spooled};
use tabellarius_tls::{ServerTls, Serves, TlsProof};
use tabellarius_types::Clock;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, DeliveryId};
use tabellarius_types::limits::{
    DELIVERY_REPORT_SOURCE_MAX_BYTES, SMTP_LISTING_WAIT_MAX, SMTP_RECIPIENTS_MAX,
    SMTP_RECIPIENTS_REFUSED_MAX, SMTP_SESSION_TIMEOUT,
};
use tabellarius_types::peer::{OriginalClient, Peer, SendingClient};
use tabellarius_types::shadow::unmarked;
use tabellarius_types::unsubscribe::{UnsubscribeToken, Unsubscriber};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::bounces::{BounceMail, BounceRefusal, BounceTaken, Bounced};
use crate::connection::{self, Start, Stop};
use crate::extension::{LONGEST_COMMAND_LINE, capabilities};
use crate::reply::Reply;
use crate::server::{
    CopiedRecipient, CopyOutcome, Envelope, Event, Message, Notify, OriginalRecipient, Outcome,
    Recipient, RefusedRecipients, Returned, Server, ShadowCopy, Site,
};
use crate::session::{self, End, Policy, PolicyRequest, Received, Transaction, contain, discard};
use crate::trace::{self, Transport};

/// Serves the session of `peer` over `stream` until one of them ends it, or
/// `goodbye` is cancelled: a message under way is then received and answered
/// first, nothing else is, and the peer is told. A TLS handshake under way is
/// dropped.
///
/// `cut` is cancelled after `goodbye`, when the caller waits for no peer any
/// more. A message whose end did not come is then given up, and the peer told
/// so by one write that waits for nothing: one that has bytes under way may
/// find the connection closed instead. A message handed to the delivery still
/// gets the answer of the delivery, so whoever cancels `cut` sees to it that
/// the deliveries end.
///
/// `stream` is the connection in plaintext. After `STARTTLS` the session goes
/// on over TLS on it, for the whole of what is left; a handshake that fails
/// ends it.
///
/// `peer` is what [`TrustedRelays::peer`] says of the address of the
/// connection with the list in force when it opened. The caps on connections
/// are looked at before; the session holds every other limit.
///
/// The caller counts the connection until this returns, not until the peer
/// leaves: a peer whose refusal waits ([`SMTP_GUESS_WAIT`]) keeps its place to
/// the end of the wait, there or not. Guessing would else cost it a
/// connection and no time.
///
/// It returns for a panic too, once the peer has a `421`: only this session
/// ends. When the future is dropped, a message under way is not stored,
/// unless its delivery had come to its commit.
///
/// The session holds [`SMTP_SESSION_BYTES`] at most, the text of its message
/// aside.
///
/// [`SMTP_GUESS_WAIT`]: tabellarius_types::limits::SMTP_GUESS_WAIT
/// [`SMTP_SESSION_BYTES`]: tabellarius_types::limits::SMTP_SESSION_BYTES
/// [`TrustedRelays::peer`]: tabellarius_types::peer::TrustedRelays::peer
pub async fn serve<S>(
    stream: S,
    peer: Peer,
    server: Arc<Server>,
    goodbye: CancellationToken,
    cut: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    server.guesses.forget();
    let _place = server.open.enter();
    let session = Session::new(Arc::clone(&server), peer);
    connection::serve(stream, session, Start::Plaintext, Stop { goodbye, cut }).await;
}

/// A session of port 25.
pub(crate) type Session = session::Session<Inbound>;

type Turn = session::Turn<Event>;

/// What a session of port 25 knows of its peer.
pub(crate) struct Inbound {
    server: Arc<Server>,
    /// The peer, speaking for the client of its last `XCLIENT`.
    peer: Peer,
    /// What the peer said in `XFORWARD` of the client of the next message.
    forwarded: Option<OriginalClient>,
    /// The client of the last message that had one asked about.
    asked_about: Option<AskedAbout>,
    /// Whether the last message that was to be received is a copy.
    is_copy: bool,
    /// Whether the peer talked before it was greeted.
    talked_early: bool,
}

/// A recipient with the structure of a token this server makes.
enum Token {
    Bounce(BounceToken),
    Unsubscribe(UnsubscribeToken),
}

impl Token {
    fn read(local_part: &str) -> Option<Self> {
        let bounce = BounceToken::read(local_part).map(Self::Bounce);
        bounce.or_else(|| UnsubscribeToken::read_local_part(local_part).map(Self::Unsubscribe))
    }
}

/// What the peer said of a message.
pub(crate) struct Mail {
    /// The peer of the session, speaking for the client it named for this
    /// message.
    peer: Peer,
    sender: Option<String>,
    needs_utf8: bool,
    returned: Option<Returned>,
    id: Option<String>,
    recipients: Vec<Recipient>,
    /// The recipients of a copy: a transaction has those or the others.
    copied: Vec<CopiedRecipient>,
    /// The delivery whose bounce it is: the transaction has no recipient but that
    /// one.
    bounced: Option<Bounced>,
    /// Who unsubscribes by it: the same.
    unsubscriber: Option<Unsubscriber>,
    /// What is looked up for the last recipient.
    sought: Option<Sought>,
    /// Set by the first recipient taken.
    refusals: Option<Refusals>,
    /// Set with it: the check of the sender is under way from then on.
    judged: Option<Judged>,
    /// The recipient that waits for the lists.
    waiting: Option<Named>,
    /// Those refused for a list, whose row is written when this is dropped.
    refused_for_a_list: Option<RefusedForAList>,
}

impl Mail {
    fn is_without_recipient(&self) -> bool {
        self.recipients.is_empty() && self.copied.is_empty() && !self.is_for_a_token()
    }

    /// Whether its one recipient is an address this server made.
    fn is_for_a_token(&self) -> bool {
        self.bounced.is_some() || self.unsubscriber.is_some()
    }
}

/// What is looked up of the token of a recipient.
#[derive(Clone, Copy)]
enum Sought {
    /// It is the return path of this delivery: that is verified.
    Bounced(DeliveryId),
    /// Whom this one is of, which verifies it.
    Unsubscriber(UnsubscribeToken),
}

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
pub(crate) const fn takes_mail(state: AccountState) -> bool {
    match state {
        AccountState::Active | AccountState::Suspended => true,
        AccountState::Closed => false,
    }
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

/// What became of a message that was taken, for its line in the logs.
enum Taken {
    /// With the account, unless there are several.
    Stored {
        account: Option<AccountId>,
        size: usize,
    },
    /// A copy was, and nothing of it is delivered.
    Judged { size: usize },
}

impl Policy for Inbound {
    type Event = Event;
    type Mail = Mail;

    const FIRST_TIMEOUT: Duration = SMTP_SESSION_TIMEOUT;
    const REFUSED_RECIPIENTS: Option<(usize, Event)> =
        Some((SMTP_RECIPIENTS_REFUSED_MAX, Event::TooManyRefusedRecipients));

    fn receiver() -> RequestReceiver {
        RequestReceiver::new(LONGEST_COMMAND_LINE)
    }

    fn serves(mail_host: &DomainName) -> Serves<'_> {
        Serves::Smtp { mail_host }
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

    fn count(&self, event: Event) {
        self.server.site.count(event);
    }

    /// An expired one too: a sender that is refused TLS sends in plaintext.
    fn has_certificate(&self) -> bool {
        let mail_host = self.mail_host();
        self.server
            .tls
            .has_certificate_whatever_its_dates(&mail_host)
    }

    /// One that speaks for itself, and whose client the site judges.
    fn is_to_wait_for_talk(&self) -> bool {
        !self.peer.is_trusted_relay() && self.server.site.can_judge(&self.peer) && self.may_wait()
    }

    fn talked_early(&mut self) {
        self.talked_early = true;
    }

    fn encrypted(&mut self, _: TlsProof) {
        self.peer.speak_for(OriginalClient::default());
    }

    fn forget_message(&mut self) {
        self.forwarded = None;
    }

    fn offer(session: &Session, reply: &mut EhloResponse<&str>) {
        let is_trusted_relay = session.policy.peer.is_trusted_relay();
        reply.capabilities = capabilities(session.may_start_tls(), is_trusted_relay);
    }

    fn answer(session: &mut Session, request: PolicyRequest) -> Turn {
        match request {
            PolicyRequest::Mail(from) => Turn::Reply(session.mail(from)),
            PolicyRequest::Rcpt(to) => session.rcpt(to),
            PolicyRequest::Xclient(client) => session.xclient(client),
            PolicyRequest::Xforward(client) => session.xforward(client),
            PolicyRequest::Auth { .. } => Turn::ReplyNow(Reply::NOT_IMPLEMENTED),
        }
    }

    /// Looks up what the token of a recipient names. Otherwise lets the lists that refuse
    /// clients answer, for [`SMTP_LISTING_WAIT_MAX`] at most, and goes on with the
    /// recipient that waited.
    async fn settle(session: &mut Session) -> Turn {
        if let Some(sought) = session.mail_of().and_then(|mail| mail.sought.take()) {
            return session.find_sought(sought).await;
        }
        if let Some(check) = session.client_check() {
            // What is late is for who judges the message.
            let _ = timeout(SMTP_LISTING_WAIT_MAX, check.wait_for_lists()).await;
        }
        let transaction = session.transaction.as_mut();
        match transaction.and_then(|transaction| transaction.mail.waiting.take()) {
            Some(named) => session.consider(named),
            None => Turn::Reply(Reply::OUT_OF_ORDER),
        }
    }

    fn has_recipient(mail: &Mail) -> bool {
        !mail.is_without_recipient()
    }

    fn kept_at_most(mail: &Mail) -> Option<usize> {
        if mail.unsubscriber.is_some() {
            return Some(0);
        }
        let bounced = mail.bounced.as_ref();
        bounced.map(|_| DELIVERY_REPORT_SOURCE_MAX_BYTES)
    }

    fn start_message(session: &mut Session) -> Result<(), Reply> {
        let transaction = session.transaction.as_ref();
        session.policy.is_copy =
            transaction.is_some_and(|transaction| !transaction.mail.copied.is_empty());
        Ok(())
    }

    fn message_refused(&self, mail: Option<&Mail>, reply: &Reply) {
        if let Some(bounced) = mail.and_then(|mail| mail.bounced.as_ref()) {
            self.server.bounces.not_received(bounced);
        }
        if let Some(of) = mail.and_then(|mail| mail.unsubscriber) {
            self.server.unsubscribes.not_received(of);
        }
        self.count(if self.is_copy {
            Event::CopyNotJudged
        } else if reply.code < 500 {
            Event::MessageDeferred
        } else {
            Event::MessageRefused
        });
    }

    async fn deliver(session: &mut Session, mail: Mail, received: Received) -> Turn {
        session.deliver_mail(mail, received).await
    }

    fn log_end(&self, id: Option<&str>, end: &End<'_>) {
        let site = &self.server.site;
        let name = || site.peer_pseudonym(self.peer.address());
        let peer = match end {
            // It may be what failed.
            End::Failed => contain(name),
            End::Refused(_) | End::GivenUp => Some(name()),
        };
        match end {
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

impl Inbound {
    /// Whether there is room for a wait. One that is left out is counted.
    fn may_wait(&self) -> bool {
        let may_wait = self.server.open.may_wait();
        if !may_wait {
            self.count(Event::WaitLeftOut);
        }
        may_wait
    }

    /// The refusal of a command that says for whom the peer speaks, if it may
    /// not say it.
    fn refuse_relay_command(&self) -> Option<Reply> {
        if self.peer.is_trusted_relay() {
            return None;
        }
        self.count(Event::RelayCommandRefused);
        Some(Reply::NOT_IMPLEMENTED)
    }
}

impl Session {
    pub(crate) fn new(server: Arc<Server>, peer: Peer) -> Self {
        Self::of(Inbound {
            server,
            peer,
            forwarded: None,
            asked_about: None,
            is_copy: false,
            talked_early: false,
        })
    }

    /// The check of the client of the transaction, once a recipient led to an
    /// account.
    fn client_check(&self) -> Option<ClientCheck> {
        self.policy.asked_about.as_ref()?.check.clone()
    }

    fn mail_of(&mut self) -> Option<&mut Mail> {
        self.transaction
            .as_mut()
            .map(|transaction| &mut transaction.mail)
    }

    /// The refusal of a command that says for whom the peer speaks, if it may
    /// not say it, or not now.
    fn refuse_relay_command(&self) -> Option<Reply> {
        let is_within_a_message = self.transaction.is_some();
        self.policy
            .refuse_relay_command()
            .or_else(|| is_within_a_message.then_some(Reply::OUT_OF_ORDER))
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
        self.start_afresh();
        self.policy.peer.speak_for(original);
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
        learn(self.policy.forwarded.get_or_insert_default(), client);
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
        let max_size = self.policy.max_message_size();
        if size > max_size {
            self.policy.count(Event::MessageRefused);
            return Reply::TOO_LARGE;
        }
        let mut peer = self.policy.peer.clone();
        // In place of the client of `XCLIENT`: the two are never mixed.
        if let Some(client) = self.policy.forwarded.take() {
            peer.speak_for(client);
        }
        let mail = Mail {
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
            recipients: Vec::new(),
            copied: Vec::new(),
            bounced: None,
            unsubscriber: None,
            sought: None,
            refusals: None,
            judged: None,
            waiting: None,
            refused_for_a_list: None,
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
        let (named, needs_utf8) = (mail.recipients.len() + mail.copied.len(), mail.needs_utf8);
        let is_of_others = !mail.copied.is_empty() || mail.is_for_a_token();
        let notify = RCPT_NOTIFY_SUCCESS | RCPT_NOTIFY_FAILURE | RCPT_NOTIFY_DELAY;
        if flags & !(notify | RCPT_NOTIFY_NEVER) != 0 {
            self.note_refused_recipient();
            return Turn::Reply(Reply::PARAMETER_NOT_OFFERED);
        }
        if named >= SMTP_RECIPIENTS_MAX {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        if !address.is_ascii() && !needs_utf8 {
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
        if let (Some(domain), Some(token)) = (domain, Token::read(local_part))
            && let Ok(domain) = DomainName::parse_typed(domain)
            && self.policy.server.site.hosts(&domain)
        {
            return self.rcpt_of_a_token(&token);
        }
        if is_of_others {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        // Every answer named: one the directory learns to give has to be
        // thought about here.
        let resolution = self.policy.server.site.resolve(local_part, domain);
        let refusals = match resolution.exempt_from_content_refusal() {
            true => Refusals::Withheld,
            false => Refusals::Made,
        };
        let (accounts, tag) = match resolution {
            Resolution::NotLocal => return self.refuse_recipient(Reply::NO_RELAY),
            Resolution::Unknown => return self.refuse_unknown_recipient(),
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
        if named == 0 {
            self.ask_about_the_client();
        }
        self.consider(Named {
            recipient,
            refusals,
        })
    }

    /// Refuses a recipient there is not, which may be a guess.
    fn refuse_unknown_recipient(&mut self) -> Turn {
        let server = &self.policy.server;
        let transaction = self.transaction.as_ref();
        if transaction.is_some_and(|named| server.guesses.note(&named.mail.peer)) {
            self.policy.count(Event::TooManyUnknownRecipients);
            self.has_to_wait = true;
        }
        self.refuse_recipient(Reply::NO_SUCH_RECIPIENT)
    }

    /// Looks at a recipient that has the structure of `token`. Only one this
    /// server made learns that it has to be alone. To tell so of an unsubscribe
    /// takes a row, by its key; a bounce that is forged takes none.
    fn rcpt_of_a_token(&mut self, token: &Token) -> Turn {
        let server = &self.policy.server;
        let sought = match token {
            Token::Bounce(token) => match server.bounces.check(token) {
                Ok(delivery) => Sought::Bounced(delivery),
                Err(refusal) => return self.refuse_token(refusal),
            },
            Token::Unsubscribe(token) => Sought::Unsubscriber(*token),
        };
        let Some(mail) = self.mail_of() else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        if matches!(sought, Sought::Bounced(_)) && !mail.is_without_recipient() {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        mail.sought = Some(sought);
        Turn::Wait
    }

    async fn find_sought(&mut self, sought: Sought) -> Turn {
        let server = &self.policy.server;
        let found = match sought {
            Sought::Bounced(delivery) => {
                let bounced = server.bounces.find(delivery).await;
                bounced.map(|bounced| (Some(bounced), None))
            }
            Sought::Unsubscriber(token) => {
                let of = server.unsubscribes.find(token).await;
                of.map(|of| (None, Some(of)))
            }
        };
        let (bounced, unsubscriber) = match found {
            Ok(found) => found,
            Err(refusal) => return self.refuse_token(refusal),
        };
        let Some(mail) = self.mail_of() else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        if !mail.is_without_recipient() {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        mail.bounced = bounced;
        mail.unsubscriber = unsubscriber;
        Turn::Reply(Reply::RECIPIENT_TAKEN)
    }

    fn refuse_token(&mut self, refusal: BounceRefusal) -> Turn {
        match refusal {
            BounceRefusal::Unknown => self.refuse_unknown_recipient(),
            BounceRefusal::NotNow => self.defer_recipient(Reply::RECIPIENT_NOT_NOW),
        }
    }

    /// Takes the recipient `address` of a copy, whose mark is taken off already,
    /// whatever it leads to. Nobody waits for the lists.
    fn rcpt_of_a_copy(&mut self, address: String) -> Turn {
        if !self.policy.server.site.takes_copies(&self.policy.peer) {
            self.policy.count(Event::CopyRefused);
            return self.refuse_recipient(Reply::NO_COPY);
        }
        let (is_mail, is_first) = match self.mail_of() {
            Some(mail) => {
                let is_first = mail.copied.is_empty();
                (is_first && !mail.is_without_recipient(), is_first)
            }
            None => return Turn::Reply(Reply::OUT_OF_ORDER),
        };
        if is_mail {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        let (local_part, domain) = match address.rsplit_once('@') {
            Some((local_part, domain)) => (local_part, Some(domain)),
            None => (address.as_str(), None),
        };
        let resolution = self.policy.server.site.resolve(local_part, domain);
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
        if let Some(mail) = self.mail_of() {
            mail.copied.push(CopiedRecipient {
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
        let Some(Transaction { mail, .. }) = &self.transaction else {
            return;
        };
        let client = client_of(&mail.peer);
        // One that is not kept ends before the next begins.
        let asked_about = self.policy.asked_about.take();
        let kept = asked_about.filter(|asked| asked.is_of(client));
        self.policy.asked_about = Some(match kept {
            Some(asked) if !asked.is_to_ask_again() => asked,
            kept => AskedAbout {
                client,
                at: kept.as_ref().map_or_else(now, |asked| asked.at),
                check: self.policy.server.site.check_client(
                    &mail.peer,
                    kept.as_ref().and_then(|asked| asked.check.as_ref()),
                ),
                has_waited: false,
            },
        });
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
        let Some(mail) = self.mail_of() else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        // One reply after the message is for all its recipients.
        let refusals = mail.refusals.unwrap_or(named.refusals);
        if refusals != named.refusals {
            return self.defer_recipient(Reply::TOO_MANY_RECIPIENTS);
        }
        let is_worth_it = check.is_some_and(|check| check.is_worth_waiting_for());
        if may_be_refused
            && is_worth_it
            && let Some(asked_about) = &mut self.policy.asked_about
            && !asked_about.has_waited
        {
            asked_about.has_waited = true;
            if self.policy.may_wait() {
                if let Some(mail) = self.mail_of() {
                    mail.waiting = Some(named);
                }
                return Turn::Wait;
            }
        }
        self.take_recipient(named.recipient, refusals)
    }

    fn take_recipient(&mut self, recipient: Recipient, refusals: Refusals) -> Turn {
        self.start_judging();
        let Some(mail) = self.mail_of() else {
            return Turn::Reply(Reply::OUT_OF_ORDER);
        };
        mail.refusals = Some(refusals);
        mail.recipients.push(recipient);
        Turn::Reply(Reply::RECIPIENT_TAKEN)
    }

    /// Notes what the spam filter is told of the session, at the first recipient
    /// taken, and has the check of the sender begin.
    fn start_judging(&mut self) {
        let Some(Transaction { mail, .. }) = &mut self.transaction else {
            return;
        };
        if mail.judged.is_none() {
            let hello = self.introduction.as_ref();
            let hello = hello.map_or("", |introduction| introduction.name.as_str());
            let client = mail.peer.original_client(hello);
            let sender = mail.sender.as_deref();
            let site = &self.policy.server.site;
            let mail_host = site.mail_host();
            mail.judged = Some(Judged {
                sender_check: site.check_sender(&client, sender, &mail_host),
                client_check: self
                    .policy
                    .asked_about
                    .as_ref()
                    .and_then(|asked| asked.check.clone()),
                talked_early: self.policy.talked_early,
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
        self.policy.count(Event::ListedClientRefused);
        let server = Arc::clone(&self.policy.server);
        if let Some(mail) = self.mail_of() {
            let (peer, sender) = (&mail.peer, &mail.sender);
            let refused = &mut mail.refused_for_a_list;
            let refused = refused.get_or_insert_with(|| RefusedForAList {
                site: Arc::clone(&server.site),
                refused: Some(RefusedRecipients {
                    peer: peer.clone(),
                    list: service.name(),
                    sender: sender.clone(),
                    recipients: Vec::new(),
                    at_unix_ms: server.clock.now_unix_ms(),
                }),
            });
            if let Some(refused) = &mut refused.refused {
                refused.recipients.push(address);
            }
        }
        turn
    }

    /// Hands the message received to the delivery, and gives its verdict.
    async fn deliver_mail(&mut self, mail: Mail, received: Received) -> Turn {
        if let Some(bounced) = mail.bounced {
            return self
                .take_bounce(bounced, mail.sender.is_some(), received)
                .await;
        }
        if let Some(of) = mail.unsubscriber {
            return self.take_unsubscribe(of, received).await;
        }
        let Mail {
            peer,
            sender,
            needs_utf8,
            returned,
            id: envelope_id,
            recipients,
            copied,
            bounced: _,
            unsubscriber: _,
            sought: _,
            refusals,
            judged: Some(session),
            waiting: _,
            refused_for_a_list,
        } = mail
        else {
            return Turn::ReplyNow(Reply::OUT_OF_ORDER);
        };
        drop(refused_for_a_list);
        let Received {
            id,
            at_unix_ms: received_at_unix_ms,
            text,
            // The message is stored as it came.
            ends_with_line: _,
        } = received;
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
            self.policy.mail_host().as_str(),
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
        let outcome = self.policy.server.delivery.deliver(message).await;
        self.is_with_the_delivery = false;
        // Before anything else is waited for: what ends the session from here
        // on changes nothing for the message.
        let turn = match outcome {
            Outcome::Stored => {
                self.served_its_peer();
                self.policy.count(Event::MessageStored);
                self.log_taken(&Taken::Stored { account, size });
                Turn::Renewed(Reply::stored(&id))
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
        let outcome = self.policy.server.delivery.judge(copy).await;
        self.is_with_the_delivery = false;
        let turn = match outcome {
            CopyOutcome::Judged => {
                self.served_its_peer();
                self.log_taken(&Taken::Judged { size: text.size() });
                Turn::Renewed(Reply::judged(&id))
            }
            CopyOutcome::NotJudged => self.refuse_now(Reply::NOT_NOW),
        };
        discard(&id, text).await;
        turn
    }

    /// Has the report of a failure taken. The peer learns nothing of what it came
    /// to, unless it has to send it again.
    async fn take_bounce(
        &mut self,
        bounced: Bounced,
        has_sender: bool,
        received: Received,
    ) -> Turn {
        let Received {
            id,
            at_unix_ms: received_at_unix_ms,
            text,
            ends_with_line: _,
        } = received;
        let mail = BounceMail {
            id: id.clone(),
            bounced,
            has_sender,
            received_at_unix_ms,
            text: text.clone(),
        };
        self.is_with_the_delivery = true;
        let taken = self.policy.server.bounces.take(mail).await;
        self.is_with_the_delivery = false;
        self.answer_taken(taken, &id, text).await
    }

    /// Unsubscribes `of`, whose message is there whole. Nothing of it is looked at.
    async fn take_unsubscribe(&mut self, of: Unsubscriber, received: Received) -> Turn {
        let unsubscribes = Arc::clone(&self.policy.server.unsubscribes);
        self.is_with_the_delivery = true;
        let taken = unsubscribes.take(of, received.at_unix_ms).await;
        self.is_with_the_delivery = false;
        self.answer_taken(taken, &received.id, received.text).await
    }

    async fn answer_taken(&mut self, taken: BounceTaken, id: &str, text: Spooled) -> Turn {
        let turn = match taken {
            BounceTaken::Taken => {
                self.served_its_peer();
                // Its line is that of who took it.
                self.message_id = None;
                Turn::Renewed(Reply::taken(id))
            }
            BounceTaken::NotNow => self.refuse_now(Reply::NOT_NOW),
        };
        discard(id, text).await;
        turn
    }

    /// The peer brought a message that is taken.
    fn served_its_peer(&mut self) {
        self.brought_a_message();
        // Strangers named them, in as many messages. A relay that keeps its
        // session would lose it to them, with the mail of everybody.
        if self.policy.peer.is_trusted_relay() {
            self.refused_recipients = 0;
        }
    }

    /// Writes the one line the logs have of a message that was taken.
    fn log_taken(&mut self, taken: &Taken) {
        let site = &self.policy.server.site;
        let peer = site.peer_pseudonym(self.policy.peer.address());
        let id = self.message_id.as_deref();
        match taken {
            Taken::Stored { account, size } => {
                let account = account.map(|account| site.account_pseudonym(account));
                tracing::info!(id, peer, account, size, "message stored");
            }
            Taken::Judged { size } => tracing::info!(id, peer, size, "copy judged"),
        }
        self.message_id = None;
    }
}

#[cfg(test)]
mod tests {
    use smtp_proto_tab::{MailFrom, RcptTo, Request};
    use tabellarius_crypto::CryptoError;

    use super::*;
    use crate::scratch::Scratch;
    use crate::session::Place;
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
