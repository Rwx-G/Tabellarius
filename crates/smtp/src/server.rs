//! What a session needs from the server it runs in, and what it gives.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tabellarius_directory::{Resolution, Snapshot};
use tabellarius_spam::{ClientCheck, DangerousFile, RefusalReason, Refusals, SenderCheck, Session};
use tabellarius_store::{Spool, Spooled};
use tabellarius_tls::ServerTls;
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::SMTP_WAITING_CONNECTIONS_MAX;
use tabellarius_types::peer::{OriginalClient, Peer};

use crate::bounces::TakeBounces;
use crate::guesses::Guesses;
use crate::session::SharedEvent;
use crate::unsubscribes::TakeUnsubscribes;

/// What the sessions of a server share.
pub struct Server {
    /// The names, the recipients and the settings, asked for each time.
    pub site: Arc<dyn Site>,
    /// Takes each message received whole.
    pub delivery: Arc<dyn Deliver>,
    /// Takes the bounces of what this server sent.
    pub bounces: Arc<dyn TakeBounces>,
    /// Takes the mail of those who unsubscribe from what it sent.
    pub unsubscribes: Arc<dyn TakeUnsubscribes>,
    /// Where a message waits until then.
    pub spool: Spool,
    /// Dates the messages.
    pub clock: Arc<dyn Clock>,
    /// Makes the handshakes. `STARTTLS` is offered while it has a certificate
    /// for [`Site::mail_host`].
    pub tls: Arc<ServerTls>,
    /// Who guesses recipients: one for the process.
    pub guesses: Arc<Guesses>,
    /// The sessions that are open: one for the process.
    pub open: OpenSessions,
}

/// Counts the sessions, all those of the process together.
#[derive(Debug, Default)]
pub struct OpenSessions(AtomicUsize);

/// The place of a session, until this is dropped.
pub(crate) struct Place<'a>(&'a OpenSessions);

impl OpenSessions {
    /// Counts one more.
    pub(crate) fn enter(&self) -> Place<'_> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Place(self)
    }

    /// Whether a session may wait: with more than
    /// [`SMTP_WAITING_CONNECTIONS_MAX`] of them open, one that does takes the
    /// place of another peer.
    pub(crate) fn may_wait(&self) -> bool {
        self.0.load(Ordering::Relaxed) <= SMTP_WAITING_CONNECTIONS_MAX
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a session asks of the server it runs in. It keeps no answer: a
/// change is seen by the next command. No method may block.
pub trait Site: Send + Sync {
    /// The name the server gives itself.
    fn mail_host(&self) -> DomainName;

    /// What the address `local_part@domain` leads to, both parts as the peer
    /// wrote them. Without a domain it is the `postmaster` that RFC 5321
    /// (section 4.5.1) has every server know. The function [`resolve`]
    /// answers from the directory in use.
    fn resolve(&self, local_part: &str, domain: Option<&str>) -> Resolution;

    /// Whether this server hosts `domain` now.
    fn hosts(&self, domain: &DomainName) -> bool;

    /// The largest message taken now, in bytes.
    fn max_message_size(&self) -> usize;

    /// Starts the lookups that tell whether `client` may send mail for
    /// `sender`, in the name of `mail_host`. It is asked once for a message,
    /// at the first recipient taken: a peer that has none to name learns
    /// nothing from the DNS and costs nothing. `None` when nobody checks.
    fn check_sender(
        &self,
        client: &OriginalClient,
        sender: Option<&str>,
        mail_host: &DomainName,
    ) -> Option<SenderCheck>;

    /// Whether [`Site::check_client`] has anything to find out about the client
    /// of `peer`. A peer it has nothing to say of is greeted at once.
    fn can_judge(&self, peer: &Peer) -> bool;

    /// Asks the lists and the reverse zone about the client of `peer`. It is
    /// asked once for a client of a session, at the first recipient that leads
    /// to an account, and again for what `earlier`, its check so far, had no
    /// answer to. `None` when there is nothing to ask.
    fn check_client(&self, peer: &Peer, earlier: Option<&ClientCheck>) -> Option<ClientCheck>;

    /// Has a row written of the recipients a client was refused for a list. It is
    /// told once for a transaction that has any, when it ends.
    fn note_refused(&self, refused: RefusedRecipients);

    /// Whether `peer` may bring copies for the Shadow mode now. It is asked for
    /// each recipient with the [mark](tabellarius_types::shadow::COPY_SUFFIX) of
    /// a copy.
    fn takes_copies(&self, peer: &Peer) -> bool;

    /// The name of a peer in the logs.
    fn peer_pseudonym(&self, peer: IpAddr) -> String;

    /// The name of an account in the logs.
    fn account_pseudonym(&self, account: AccountId) -> String;

    /// Counts what happened in a session.
    fn count(&self, event: Event);
}

/// What the recipient `local_part@domain` leads to in `snapshot`, for
/// [`Site::resolve`]. Without a domain it is the `postmaster` of the server:
/// that of [`postmaster_domain`], or none now when there is no Hosted domain.
pub fn resolve(snapshot: &Snapshot, local_part: &str, domain: Option<&str>) -> Resolution {
    if let Some(domain) = domain {
        return snapshot.resolve(local_part, domain);
    }
    let mail_host = snapshot.hosts().mail_host();
    postmaster_domain(mail_host, snapshot.domains().keys())
        .map_or(Resolution::NoPostmaster, |domain| {
            snapshot.resolve(local_part, domain.as_str())
        })
}

/// The Hosted domain whose postmaster is that of the whole server: the one
/// the name of the server is in, the longest if there are several, else the
/// first of `hosted`.
///
/// ```
/// use tabellarius_smtp::postmaster_domain;
/// use tabellarius_types::host::DomainName;
///
/// let name = |text| DomainName::parse(text).expect("a domain name");
/// let hosted = [name("a.example"), name("example.org")];
/// let of = |mail_host| postmaster_domain(&name(mail_host), &hosted);
/// assert_eq!(of("mail.example.org"), Some(&hosted[1]));
/// assert_eq!(of("mail.example.net"), Some(&hosted[0]));
/// ```
pub fn postmaster_domain<'hosted>(
    mail_host: &DomainName,
    hosted: impl IntoIterator<Item = &'hosted DomainName>,
) -> Option<&'hosted DomainName> {
    let mut hosted = hosted.into_iter();
    let first = hosted.next()?;
    let holds = |domain: &DomainName| domain == mail_host || mail_host.is_below(domain);
    std::iter::once(first)
        .chain(hosted)
        .filter(|domain| holds(domain))
        .max_by_key(|domain| domain.as_str().len())
        .or(Some(first))
}

/// Declares the events of a port with the list of them, which cannot miss one.
macro_rules! events {
    ($(#[$of_all:meta])* $name:ident: $($(#[$about:meta])* $event:ident,)*) => {
        $(#[$of_all])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$about])* $event,)*
        }

        impl $name {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$event,)*];
        }
    };
}

pub(crate) use events;

events! {
    /// What happened in a session of port 25, to be counted. None says of whom.
    Event:
    /// A message was acknowledged.
    MessageStored,
    /// A message was refused for good.
    MessageRefused,
    /// A message was refused for now.
    MessageDeferred,
    /// A recipient was refused for good.
    RecipientRefused,
    /// A recipient was refused for a list that has the client. It counts as
    /// [`Event::RecipientRefused`] too.
    ListedClientRefused,
    /// A recipient was refused for now.
    RecipientDeferred,
    /// A session ended because the code failed.
    SessionPanicked,
    /// A session was closed for the time its peer took: over a command, a
    /// message, a handshake, a reply it did not read, or without a message.
    TimedOut,
    /// A session was closed for the commands that brought no message.
    TooManyCommands,
    /// A session was closed for the recipients it named that were refused.
    TooManyRefusedRecipients,
    /// The refusal of an unknown recipient had to wait, for those the
    /// address of the peer named before, over its sessions ([`Guesses`]).
    TooManyUnknownRecipients,
    /// A session did not wait for its peer to talk early, or for a list to
    /// answer: more than [`SMTP_WAITING_CONNECTIONS_MAX`] were open.
    WaitLeftOut,
    /// A session was closed for the bytes sent past the largest message, or
    /// in chunks nobody asked for.
    TooManyBytes,
    /// A session was closed for a bare CR or LF, or for a `BDAT` nobody can
    /// read: what follows could be taken for commands.
    InvalidFraming,
    /// A session was closed for bytes found after `STARTTLS` before its
    /// reply. Those a socket did not have yet when it was looked at make the
    /// handshake fail instead ([`Event::HandshakeFailed`]).
    BytesBeforeTls,
    /// A TLS handshake failed, and the connection with it.
    HandshakeFailed,
    /// `XCLIENT` or `XFORWARD` was refused to a peer that is no Trusted
    /// relay.
    RelayCommandRefused,
    /// A recipient with the mark of a copy was refused: its peer may bring none,
    /// or none now. It counts as [`Event::RecipientRefused`] too.
    CopyRefused,
    /// A copy was not judged, for its message was refused or nobody could judge
    /// it. It counts as no other message does.
    CopyNotJudged,
}

impl From<SharedEvent> for Event {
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

/// Takes the messages received whole.
///
/// Every session may call it at once, and none of them reads its peer until
/// it has the answer. So an implementation:
///
/// - answers well within the ten minutes a sender waits after the end of a
///   message (RFC 5321, section 4.5.3.2.6): past them the sender leaves and
///   sends the message again, one that was stored too. A delivery that takes
///   longer is [`Outcome::Temporary`], and must not be stored afterwards;
/// - bounds the memory its deliveries hold together, whatever the number of
///   sessions: the text of a message may be in a file for being too large;
/// - answers [`Outcome::Temporary`] when the text cannot be read to its end,
///   and stores nothing of it: a file of the spool that changed says so in
///   the middle ([`Spooled::reader`]).
///
/// The session waits for the answer as long as it takes: the time limit is the
/// implementation's. Whoever drops the session drops the future with it, and
/// the message is then stored whole or not at all. The session says nothing
/// more of it: its line in the logs, and its [`Event`] if it was stored, are
/// the implementation's then.
pub trait Deliver: Send + Sync {
    /// Stores `message` for the accounts its recipients lead to, each of
    /// which gets one copy, and says what became of it. The peer is told only
    /// then: [`Outcome::Stored`] means that the message is on stable storage,
    /// and that one of the accounts at least took mail when it was about to be
    /// stored. Each of them has its copy or will have it, whatever stops the
    /// server, unless it is closed before.
    fn deliver(&self, message: Message) -> Pin<Box<dyn Future<Output = Outcome> + Send + '_>>;

    /// Has `copy` judged and counted for the Shadow mode. Nothing of it is
    /// delivered, and what [`Deliver::deliver`] says of the time, the memory and
    /// a session that is dropped holds here too. The implementation counts what
    /// it judged.
    fn judge(&self, copy: ShadowCopy) -> Pin<Box<dyn Future<Output = CopyOutcome> + Send + '_>>;
}

/// What became of a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyOutcome {
    /// It was judged, and nobody has to send it again: a copy is worth nothing
    /// to its sender.
    Judged,
    /// It was not judged.
    NotJudged,
}

/// What became of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is on stable storage.
    Stored,
    /// Every account it is for was closed since its recipients were named.
    Refused,
    /// The spam filter refuses it: nothing of it is stored, and nobody writes
    /// to its sender, who may be forged. The peer is told the reason and
    /// nothing of what was found.
    Rejected(RefusalReason),
    /// The same, for a file of a kind that is not taken: the peer is told which,
    /// for its sender to know what to send otherwise.
    RejectedForFile(DangerousFile),
    /// The spam filter has its sender try again in some minutes, which a server
    /// does and a sender of spam seldom. Nothing of it is stored.
    Deferred,
    /// It is not stored, for a reason that may pass or that is no fault of
    /// its sender: the sender keeps it and tries again.
    Temporary,
}

/// The recipients of one transaction that were refused, for a list has the
/// client.
#[derive(Clone, PartialEq, Eq)]
pub struct RefusedRecipients {
    /// The peer, which speaks for itself.
    pub peer: Peer,
    /// The name of the first list that has it.
    pub list: &'static str,
    /// The sender, as the peer wrote it; `None` for the null reverse path.
    pub sender: Option<String>,
    /// The recipients, as the peer wrote them: at least one.
    pub recipients: Vec<String>,
    /// When the first was refused, UTC Unix milliseconds.
    pub at_unix_ms: i64,
}

/// Shows nothing of what the peer said.
impl fmt::Debug for RefusedRecipients {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefusedRecipients")
            .field("list", &self.list)
            .field("recipients", &self.recipients.len())
            .finish_non_exhaustive()
    }
}

/// A message received whole, with its envelope.
///
/// `Debug` shows nothing of what the peer said, here and in every part of the
/// [`Envelope`]: the logs name nobody.
pub struct Message {
    /// Names the message in the reply, in its `Received` header and in the
    /// logs. No other message has it.
    pub id: String,
    /// When its end was read, in UTC Unix milliseconds.
    pub received_at_unix_ms: i64,
    /// The lines of the value of the `Received` header to put above it: one
    /// line of printable ASCII each, whatever the peer said.
    pub received: [String; 3],
    /// What the peer said of it.
    pub envelope: Envelope,
    /// What the spam filter is told of the session.
    pub session: Session,
    /// The message as it came.
    pub text: Spooled,
}

/// A copy of a message another server delivers, for the Shadow mode. It is no
/// [`Message`], and nothing makes one of it:
///
/// ```compile_fail,E0308
/// # use tabellarius_smtp::{Deliver, ShadowCopy};
/// async fn hand_over(delivery: &dyn Deliver, copy: ShadowCopy) {
///     delivery.deliver(copy).await;
/// }
/// ```
///
/// ```
/// # use tabellarius_smtp::{Deliver, ShadowCopy};
/// async fn hand_over(delivery: &dyn Deliver, copy: ShadowCopy) {
///     delivery.judge(copy).await;
/// }
/// ```
pub struct ShadowCopy {
    /// As for a [`Message`].
    pub id: String,
    /// As for a [`Message`].
    pub received_at_unix_ms: i64,
    /// As for a [`Message`].
    pub received: [String; 3],
    /// The live server, speaking for the client it had the message from.
    pub peer: Peer,
    /// The name the live server gave itself.
    pub hello: String,
    /// The sender, as [`Envelope::sender`].
    pub sender: Option<String>,
    /// Whether the peer said `SMTPUTF8`.
    pub smtputf8: bool,
    /// The recipients, at least one, in the order they were named.
    pub recipients: Vec<CopiedRecipient>,
    /// What the spam filter is told of the session.
    pub session: Session,
    /// The message as it came.
    pub text: Spooled,
}

/// A recipient of a copy.
#[derive(Clone, PartialEq, Eq)]
pub struct CopiedRecipient {
    /// The address, as the peer wrote it but for the mark of the copy.
    pub address: String,
    /// The tag of a plus-address.
    pub tag: Option<String>,
    /// The accounts it leads to that take mail: none for an address this server
    /// does not have.
    pub accounts: Vec<AccountId>,
    /// Whether mail to it is taken whatever it holds.
    pub is_exempt: bool,
}

/// Shows nothing of what the peer said.
impl fmt::Debug for ShadowCopy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowCopy")
            .field("size", &self.text.size())
            .field("recipients", &self.recipients)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CopiedRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CopiedRecipient")
            .field("accounts", &self.accounts.len())
            .field("is_exempt", &self.is_exempt)
            .finish_non_exhaustive()
    }
}

/// What the commands before a message said of it: plain values, each no
/// longer than what a command line holds, and as many recipients as
/// [`SMTP_RECIPIENTS_MAX`](tabellarius_types::limits::SMTP_RECIPIENTS_MAX) at
/// most.
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The peer and, when it is a Trusted relay, the client it spoke for:
    /// [`Peer::sending_client`] says whom to judge as the sender.
    pub peer: Peer,
    /// The name the peer gave itself, as it stands in the `Received` header:
    /// that of the relay, for a message that came through one.
    pub hello: String,
    /// The sender, as the peer wrote it between the angle brackets; `None`
    /// for the null reverse path, that of a message nobody wants a report
    /// about.
    pub sender: Option<String>,
    /// Whether the peer said `SMTPUTF8`: who sends the message on has to say
    /// it too (RFC 6531, section 3.6).
    pub smtputf8: bool,
    /// How much of the message a report returns (RFC 3461, section 4.3).
    pub returned: Option<Returned>,
    /// What a report calls the message (RFC 3461, section 4.4), decoded.
    pub id: Option<String>,
    /// The recipients taken, at least one, in the order they were named.
    /// Several may lead to one account, which gets one copy.
    pub recipients: Vec<Recipient>,
    /// Whether the spam filter may refuse the message. The first recipient
    /// taken decides, and the ones for whom the answer is another are asked
    /// for again: a message is refused for all its recipients or for none.
    pub refusals: Refusals,
}

impl Envelope {
    /// The account every recipient leads to, or `None` when they lead to
    /// several.
    pub fn only_account(&self) -> Option<AccountId> {
        let mut accounts = self.recipients.iter().flat_map(|to| &to.accounts);
        let first = accounts.next()?;
        accounts.all(|other| other == first).then_some(*first)
    }
}

/// How much of a message a report about it returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returned {
    /// All of it.
    Full,
    /// Its headers.
    Headers,
}

/// A recipient taken.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The address, as the peer wrote it.
    pub address: String,
    /// The tag of a plus-address.
    pub tag: Option<String>,
    /// The accounts the address leads to that take mail: at least one, each
    /// once, several for an Alias.
    pub accounts: Vec<AccountId>,
    /// When the sender wants a report (RFC 3461, section 4.1), if it said.
    pub notify: Option<Notify>,
    /// The recipient as the first sender wrote it (RFC 3461, section 4.2).
    pub original: Option<OriginalRecipient>,
}

/// When a report is wanted; never when all are `false`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notify {
    /// Once the message is delivered.
    pub success: bool,
    /// Once it cannot be.
    pub failure: bool,
    /// While it is late.
    pub delay: bool,
}

/// The value of `ORCPT`.
#[derive(Clone, PartialEq, Eq)]
pub struct OriginalRecipient {
    /// The type of the address, as the peer wrote it.
    pub kind: String,
    /// The address, decoded.
    pub address: String,
}

impl fmt::Debug for Message {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Message")
            .field("size", &self.text.size())
            .field("envelope", &self.envelope)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Envelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Envelope")
            .field("has_sender", &self.sender.is_some())
            .field("smtputf8", &self.smtputf8)
            .field("returned", &self.returned)
            .field("has_id", &self.id.is_some())
            .field("recipients", &self.recipients.len())
            .field("refusals", &self.refusals)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Recipient")
            .field("has_tag", &self.tag.is_some())
            .field("accounts", &self.accounts.len())
            .field("notify", &self.notify)
            .field("has_original", &self.original.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for OriginalRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OriginalRecipient")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_postmaster_of_the_server_is_that_of_one_domain() {
        let name = |text: &str| DomainName::parse(text).expect("a domain name");
        for (mail_host, hosted, expected) in [
            ("mail.example.org", vec![], None),
            ("mail.example.org", vec!["a.example"], Some("a.example")),
            (
                "mail.example.org",
                vec!["a.example", "example.org", "mail.example.org"],
                Some("mail.example.org"),
            ),
            (
                "mx.mail.example.org",
                vec!["example.org", "mail.example.org"],
                Some("mail.example.org"),
            ),
            (
                "mailexample.org",
                vec!["b.example", "example.org"],
                Some("b.example"),
            ),
        ] {
            let hosted: Vec<_> = hosted.into_iter().map(name).collect();
            let found = postmaster_domain(&name(mail_host), &hosted);
            assert_eq!(found.map(DomainName::as_str), expected);
        }
    }
}
