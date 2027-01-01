//! A peer that says what it is told to, and a server that has a few
//! addresses. Shared by the tests of `crates/smtp` and by a fuzz target of
//! `fuzz/`.

pub mod certificate;

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tabellarius_directory::{AccountState, Recipient, Recipients, Resolution, Step};
use tabellarius_smtp::{
    BounceMail, BounceRefusal, BounceTaken, Bounced, CopiedRecipient, CopyOutcome, Deliver,
    Envelope, Event, Guesses, Message, OpenSessions, Outcome, RefusedRecipients, Server,
    ShadowCopy, Site, TakeBounces, TakeUnsubscribes, serve,
};
use tabellarius_spam::{ClientCheck, SenderCheck};
use tabellarius_store::Spool;
use tabellarius_tls::{Certificates, PolicyText, ServerTls};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{
    AccountId, AllocatedId, DeliveryId, SendingIdentityId, SendingRecipientId,
};
use tabellarius_types::limits::SMTP_GUESSES_MAX;
use tabellarius_types::peer::{OriginalClient, Peer, TrustedRelays};
use tabellarius_types::shadow::unmarked;
use tabellarius_types::unsubscribe::{IdHolder, UnsubscribeToken, Unsubscriber};
use tabellarius_types::{Clock, ManualClock};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

pub const MAIL_HOST: &str = "mail.example.org";
pub const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
/// The Trusted relay of a [`Stage`].
pub const RELAY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 25));
/// 2026-12-06 00:00:00 UTC.
pub const NOW_UNIX_MS: i64 = 1_796_515_200_000;
/// The largest message a [`Stage`] takes, unless told otherwise.
pub const MAX_SIZE: usize = 1_000;
/// What stands for the id of a message where two sessions are compared.
const SOME_ID: &str = "<id>";

/// Sessions, each with what it is about: the replies to them do not depend
/// on how they are cut.
pub const DIALOGUES: &[(&str, &str)] = &[
    (
        "data",
        "EHLO client.example.net\r\nMAIL FROM:<sender@example.net> SIZE=20 BODY=8BITMIME\r\n\
         RCPT TO:<user01@example.org>\r\nDATA\r\nSubject: a\r\n\r\n..dot\r\n.\r\nQUIT\r\n",
    ),
    (
        "bdat",
        "EHLO client.example.net\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n\
         BDAT 10\r\nSubject: aBDAT 0\r\nBDAT 7\r\n\r\n\r\nabcBDAT 0 LAST\r\nQUIT\r\n",
    ),
    (
        "several-messages",
        "HELO client\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n\
         MAIL FROM:<>\r\nRCPT TO:<user02@example.org>\r\nBDAT 3 LAST\r\na\r\nNOOP\r\n",
    ),
    (
        "out-of-order",
        "MAIL FROM:<>\r\nEHLO a b\r\nRCPT TO:<user01@example.org>\r\nDATA\r\nBDAT 6\r\nQUIT\r\n\
         MAIL FROM:<>\r\nMAIL FROM:<>\r\nBDAT 6 LAST\r\nRSET\r\n\
         RCPT TO:<user01@example.org>\r\nBDAT 2\r\n\r\nDATA\r\nRCPT TO:<user02@example.org>\r\n\
         BDAT 0 LAST\r\nWHAT\r\nSTARTTLS\r\nVRFY user01\r\nEXPN team\r\nQUIT\r\n",
    ),
    (
        "refused-recipients",
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<a@elsewhere.example>\r\nRCPT TO:<b@example.org>\r\n\
         RCPT TO:<closed@example.org>\r\nRCPT TO:<team@example.org>\r\nDATA\r\nBDAT 3 LAST\r\n\
         abcNOOP\r\n",
    ),
    (
        "malformed-message",
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\na\nb\r\n.\r\n\
         NOOP\r\n",
    ),
    (
        "malformed-chunk",
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nBDAT 2\r\na\rBDAT 2\r\nbc\
         BDAT 0 LAST\r\nNOOP\r\n",
    ),
    ("malformed-line", "EHLO a\r\nNOOP\nQUIT\r\nNOOP\r\n"),
    (
        "starttls",
        "STARTTLS\r\nEHLO a\r\nMAIL FROM:<>\r\nSTARTTLS\r\nRSET\r\nSTARTTLS now\r\nSTARTTLS\r\n",
    ),
    (
        "starttls-injected",
        "EHLO a\r\nSTARTTLS\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n",
    ),
    (
        "xclient",
        "EHLO a\r\nXCLIENT ADDR=198.51.100.7 HELO=client.example\r\nEHLO a\r\nMAIL FROM:<>\r\n\
         XCLIENT ADDR=198.51.100.8\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n\
         XCLIENT ADDR=client.example\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n\
         BDAT 0 LAST\r\nXCLIENT HELO=[UNAVAILABLE]\r\nMAIL FROM:<>\r\n",
    ),
    (
        "xforward",
        "EHLO a\r\nXFORWARD NAME=client.example ADDR=IPV6:2001:db8::7 PORT=25\r\n\
         XFORWARD PROTO=ESMTP HELO=client.example IDENT=1 SOURCE=REMOTE\r\nMAIL FROM:<>\r\n\
         XFORWARD ADDR=198.51.100.8\r\nRCPT TO:<user01@example.org>\r\nDATA\r\n.\r\n\
         XFORWARD\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nBDAT 0 LAST\r\n",
    ),
    (
        "smuggled",
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\nDATA\r\na\n.\nMAIL FROM:<>\r\n\
         \r\n.\r\nNOOP\nQUIT\r\nNOOP\r\n",
    ),
    (
        "smtputf8",
        "EHLO a\r\nMAIL FROM:<caf\u{e9}@example.net>\r\n\
         MAIL FROM:<caf\u{e9}@example.net> SMTPUTF8 RET=HDRS ENVID=a+20b\r\n\
         RCPT TO:<user01@caf\u{e9}.example> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;a@example.net\r\n\
         DATA\r\ncaf\u{e9}\r\n.\r\n",
    ),
    (
        "copies",
        "EHLO a\r\nXFORWARD ADDR=198.51.100.7 HELO=client.example\r\nMAIL FROM:<a@example.net>\r\n\
         RCPT TO:<user01@example.org.shadow.invalid>\r\n\
         RCPT TO:<nobody@elsewhere.example.Shadow.Invalid>\r\nRCPT TO:<user01@example.org>\r\n\
         DATA\r\nSubject: a\r\n\r\nb\r\n.\r\nMAIL FROM:<>\r\nRCPT TO:<user01@example.org>\r\n\
         RCPT TO:<user01@example.org.shadow.invalid>\r\nRCPT TO:<user01@shadow.invalid>\r\n\
         BDAT 3 LAST\r\na\r\nQUIT\r\n",
    ),
    (
        "parameters",
        "EHLO a\r\nMAIL FROM:<> BODY=BINARYMIME\r\nMAIL FROM:<> SIZE=1001\r\nMAIL FROM:<> X=1\r\n\
         MAIL FROM:<> REQUIRETLS\r\nMAIL FROM:<> SIZE=1000\r\nMAIL FROM:<a\r\n\
         RCPT TO:<user01@example.org> X=1\r\nRCPT TO:<a b>\r\nBDAT x\r\nNOOP\r\n",
    ),
    (
        "bounces",
        "EHLO a\r\nMAIL FROM:<>\r\n\
         RCPT TO:<b+aeaacaaaaaaaaaaaags2ljnfuws2ljnfuws2ljnfuwsq@example.org>\r\n\
         RCPT TO:<b+aeaacaaaaaaaaaaaags2ljnfuws2ljnfuws2ljnfuwsq@example.org>\r\n\
         RCPT TO:<user01@example.org>\r\nRCPT TO:<user01@example.org.shadow.invalid>\r\n\
         DATA\r\nSubject: a\r\n\r\nb\r\n.\r\nMAIL FROM:<a@example.net>\r\n\
         RCPT TO:<user01@example.org>\r\n\
         RCPT TO:<b+aeaacaaaaaaaaaaaags2ljnfuws2ljnfuws2ljnfuwsq@example.org>\r\nBDAT 3 LAST\r\na\r\n\
         MAIL FROM:<>\r\nRCPT TO:<b+aeaacaaaaaaaaaaaass2ljnfuws2ljnfuws2ljnfuwsq@example.org>\r\n\
         BDAT 3 LAST\r\na\r\nQUIT\r\n",
    ),
    (
        "refused-bounces",
        "EHLO a\r\nMAIL FROM:<>\r\n\
         RCPT TO:<b+aeaacaaaaaaaaaaaaeaaaaaaaaaaaaaaaaaaaaaaaaaa@example.org>\r\n\
         RCPT TO:<b+aeaacaaaaaaaaaaaaks2ljnfuws2ljnfuws2ljnfuwsq@example.org>\r\n\
         RCPT TO:<b+aeaacaaaaaaaaaaaaos2ljnfuws2ljnfuws2ljnfuwsq@example.org>\r\n\
         RCPT TO:<b+aeaaeaaaaaaaaaaaags2ljnfuws2ljnfuws2ljnfuwsq@example.org>\r\n\
         RCPT TO:<b+news@example.org>\r\nDATA\r\nQUIT\r\n",
    ),
    (
        "unsubscribes",
        "EHLO a\r\nMAIL FROM:<>\r\n\
         RCPT TO:<u+aeaacaaaaaaaaaaabeaaaaaaaaaaaanfuws2ljnfuws2ljnfuws2ljnf@example.org>\r\n\
         RCPT TO:<u+aeaacaaaaaaaaaaabeaaaaaaaaaaaanfuws2ljnfuws2ljnfuws2ljnf@example.org>\r\n\
         RCPT TO:<user01@example.org>\r\nRCPT TO:<user01@example.org.shadow.invalid>\r\n\
         DATA\r\n.\r\nMAIL FROM:<a@example.net>\r\n\
         RCPT TO:<user01@example.org>\r\n\
         RCPT TO:<u+aeaacaaaaaaaaaaabeaaaaaaaaaaaanfuws2ljnfuws2ljnfuws2ljnf@example.org>\r\nBDAT 3 LAST\r\na\r\n\
         MAIL FROM:<>\r\nRCPT TO:<u+aeaacaaaaaaaaaaabeaaaaaaaaaaabffuws2ljnfuws2ljnfuws2ljnf@example.org>\r\n\
         BDAT 3 LAST\r\na\r\nQUIT\r\n",
    ),
    (
        "refused-unsubscribes",
        "EHLO a\r\nMAIL FROM:<>\r\n\
         RCPT TO:<u+aeaacaaaaaaaaaaabeaaaaaaaaaaaaiaaaaaaaaaaaaaaaaaaaaaaaaa@example.org>\r\n\
         RCPT TO:<u+aeaacaaaaaaaaaaabeaaaaaaaaaaaavfuws2ljnfuws2ljnfuws2ljnf@example.org>\r\n\
         RCPT TO:<u+aeaacaaaaaaaaaaabeaaaaaaaaaaaa5fuws2ljnfuws2ljnfuws2ljnf@example.org>\r\n\
         RCPT TO:<u+aeaasaaaaaaaaaaabeaaaaaaaaaaaanfuws2ljnfuws2ljnfuws2ljnf@example.org>\r\n\
         RCPT TO:<u+news@example.org>\r\nDATA\r\nQUIT\r\n",
    ),
];

/// The key of the tokens of a [`Stage`] has this version, and this MAC for each.
const KEY_VERSION: u16 = 1;
const MAC: [u8; BounceToken::MAC_BYTES] = [0xa5; BounceToken::MAC_BYTES];

/// The deliveries of a [`Stage`]: one that bounces, one without a record, one
/// that cannot be looked up now, and one whose bounces come too early. There is
/// no other.
pub const SENT: u64 = 1;
pub const NO_RECORD: u64 = 2;
pub const NOT_FOUND_NOW: u64 = 3;
pub const EARLY: u64 = 4;

/// The return path of the delivery `number` of a [`Stage`].
pub fn return_path(number: u64) -> String {
    let delivery = NonZeroU64::new(number).expect("not 0");
    let token = BounceToken::signed(KEY_VERSION, DeliveryId::from_allocated(delivery), |_| MAC);
    format!("{token}@example.org")
}

/// The address by which the recipient of the delivery `number` of a [`Stage`]
/// unsubscribes.
pub fn unsubscribe_address(number: u64) -> String {
    let of = Unsubscriber {
        recipient: SendingRecipientId::from_allocated(NonZeroU64::new(9).expect("not 0")),
        delivery: DeliveryId::from_allocated(NonZeroU64::new(number).expect("not 0")),
    };
    let token = UnsubscribeToken::signed(KEY_VERSION, of, id_holder(&listed()), |_| MAC);
    format!("{}@example.org", token.local_part())
}

/// Who gets the List mail of a [`Stage`].
fn listed() -> AddressKey {
    AddressKey::of("user01@example.net").expect("an address")
}

/// Who has the id of the recipient in each token.
pub fn id_holder(address: &AddressKey) -> IdHolder<'_> {
    IdHolder {
        identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
        address,
    }
}

/// The account `number`.
pub fn account(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not 0"))
}

/// What leads to the accounts `numbers`, all of them in `state`.
pub fn found(numbers: &[u64], state: AccountState, tag: Option<&str>) -> Resolution {
    let recipient = |&number| Recipient {
        id: account(number),
        state,
    };
    Resolution::Found(Recipients {
        step: Step::Account,
        tag: tag.map(str::to_owned),
        accounts: numbers.iter().map(recipient).collect(),
    })
}

type Resolve = Box<dyn Fn(&str, Option<&str>) -> Resolution + Send + Sync>;
type CheckClient = Box<dyn Fn() -> ClientCheck + Send + Sync>;

/// The addresses of a server, and what its sessions counted.
pub struct FakeSite {
    /// What each address leads to, by its local part without quotes, then
    /// its domain; the `postmaster` of the server has none.
    pub addresses: Mutex<BTreeMap<(String, Option<String>), Resolution>>,
    /// Answers in place of `addresses`, once given.
    resolve: Mutex<Option<Resolve>>,
    pub max_message_size: Mutex<usize>,
    pub events: Mutex<Vec<Event>>,
    /// The clients and the senders it was asked to check.
    pub checked: Mutex<Vec<(OriginalClient, Option<String>)>>,
    /// Gives the checks of clients, once given: none can be judged before.
    client_checks: Mutex<Option<CheckClient>>,
    /// The peers whose client it was asked to check.
    pub looked_up: Mutex<Vec<Peer>>,
    /// What it was told to write of the recipients refused for a list.
    pub refused: Mutex<Vec<RefusedRecipients>>,
    /// Who may bring copies: the relay, unless told otherwise.
    pub copies_from: Mutex<Option<IpAddr>>,
    /// Has every call panic, once `true`.
    pub is_broken: AtomicBool,
}

impl FakeSite {
    fn new() -> Self {
        let closed = found(&[3], AccountState::Closed, None);
        let found = |numbers, tag| found(numbers, AccountState::Active, tag);
        let addresses = [
            ("user01", "example.org", found(&[1], None)),
            ("user 01", "example.org", found(&[1], None)),
            ("user01+Shop", "example.org", found(&[1], Some("Shop"))),
            ("user01", "caf\u{e9}.example", found(&[1], None)),
            ("user02", "example.org", found(&[2], None)),
            ("info", "example.org", found(&[2], None)),
            ("team", "example.org", found(&[1, 2], None)),
            ("closed", "example.org", closed),
            ("abuse", "example.org", Resolution::NoPostmaster),
        ];
        let addresses = addresses.into_iter().map(|(local_part, domain, found)| {
            ((local_part.to_owned(), Some(domain.to_owned())), found)
        });
        Self {
            addresses: Mutex::new(addresses.collect()),
            resolve: Mutex::new(None),
            max_message_size: Mutex::new(MAX_SIZE),
            events: Mutex::new(Vec::new()),
            checked: Mutex::new(Vec::new()),
            client_checks: Mutex::new(None),
            looked_up: Mutex::new(Vec::new()),
            refused: Mutex::new(Vec::new()),
            copies_from: Mutex::new(Some(RELAY)),
            is_broken: AtomicBool::new(false),
        }
    }

    fn check(&self) {
        assert!(!self.is_broken.load(Ordering::Relaxed), "a broken site");
    }

    pub fn set(&self, local_part: &str, domain: Option<&str>, found: Resolution) {
        let address = (local_part.to_owned(), domain.map(str::to_owned));
        self.addresses.lock().unwrap().insert(address, found);
    }
}

impl Site for FakeSite {
    fn mail_host(&self) -> DomainName {
        self.check();
        DomainName::parse(MAIL_HOST).expect("a domain name")
    }

    fn resolve(&self, local_part: &str, domain: Option<&str>) -> Resolution {
        self.check();
        if let Some(resolve) = &*self.resolve.lock().unwrap() {
            return resolve(local_part, domain);
        }
        let addresses = self.addresses.lock().unwrap();
        let domain = domain.map(str::to_lowercase);
        let is_hosted = addresses.keys().any(|(_, hosted)| *hosted == domain);
        let address = (local_part.trim_matches('"').to_owned(), domain);
        match addresses.get(&address) {
            Some(found) => found.clone(),
            None if address.1.is_none() => Resolution::NoPostmaster,
            None if is_hosted => Resolution::Unknown,
            None => Resolution::NotLocal,
        }
    }

    fn hosts(&self, domain: &DomainName) -> bool {
        self.check();
        let addresses = self.addresses.lock().unwrap();
        let mut hosted = addresses.keys().filter_map(|(_, hosted)| hosted.as_deref());
        hosted.any(|hosted| DomainName::parse_typed(hosted).as_ref() == Ok(domain))
    }

    fn max_message_size(&self) -> usize {
        self.check();
        *self.max_message_size.lock().unwrap()
    }

    fn check_sender(
        &self,
        client: &OriginalClient,
        sender: Option<&str>,
        mail_host: &DomainName,
    ) -> Option<SenderCheck> {
        assert_eq!(*mail_host, self.mail_host());
        let asked = (client.clone(), sender.map(str::to_owned));
        self.checked.lock().unwrap().push(asked);
        None
    }

    fn can_judge(&self, _: &Peer) -> bool {
        self.check();
        self.client_checks.lock().unwrap().is_some()
    }

    fn check_client(&self, peer: &Peer, _: Option<&ClientCheck>) -> Option<ClientCheck> {
        let checks = self.client_checks.lock().unwrap();
        let check = checks.as_ref()?;
        self.looked_up.lock().unwrap().push(peer.clone());
        Some(check())
    }

    fn note_refused(&self, refused: RefusedRecipients) {
        self.refused.lock().unwrap().push(refused);
    }

    fn takes_copies(&self, peer: &Peer) -> bool {
        self.check();
        peer.is_trusted_relay() && *self.copies_from.lock().unwrap() == Some(peer.address())
    }

    /// Tells whom it was asked about.
    fn peer_pseudonym(&self, peer: IpAddr) -> String {
        self.check();
        let name = match peer {
            PEER => "pseudonym-of-peer",
            RELAY => "pseudonym-of-relay",
            _ => "pseudonym-of-another",
        };
        name.to_owned()
    }

    fn account_pseudonym(&self, _: AccountId) -> String {
        self.check();
        "account-pseudonym".to_owned()
    }

    fn count(&self, event: Event) {
        self.check();
        self.events.lock().unwrap().push(event);
    }
}

/// A message as the delivery got it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivered {
    pub id: String,
    pub received_at_unix_ms: i64,
    pub received: [String; 3],
    pub envelope: Envelope,
    pub tls_version: Option<&'static str>,
    pub text: Vec<u8>,
}

/// A copy as it was judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copied {
    pub id: String,
    pub received: [String; 3],
    pub peer: Peer,
    pub sender: Option<String>,
    pub recipients: Vec<CopiedRecipient>,
    pub text: Vec<u8>,
}

type Answer = Arc<dyn Fn(&Message) -> Outcome + Send + Sync>;

/// A delivery that keeps in memory what it is told to store.
pub struct FakeDelivery {
    pub delivered: Mutex<Vec<Delivered>>,
    /// What it answers, before the message is read.
    pub answer: Mutex<Answer>,
    /// Holds each delivery back until it is cancelled.
    pub gate: Mutex<Option<CancellationToken>>,
    /// How many deliveries came to the gate.
    pub waiting: AtomicUsize,
    pub judged: Mutex<Vec<Copied>>,
    /// What becomes of a copy.
    pub copy_outcome: Mutex<CopyOutcome>,
}

impl Deliver for FakeDelivery {
    fn deliver(&self, message: Message) -> Pin<Box<dyn Future<Output = Outcome> + Send + '_>> {
        Box::pin(async move {
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                self.waiting.fetch_add(1, Ordering::Relaxed);
                gate.cancelled().await;
            }
            let answer = self.answer.lock().unwrap().clone();
            let outcome = answer(&message);
            if outcome != Outcome::Stored {
                return outcome;
            }
            let mut text = Vec::new();
            if message.text.reader().read_to_end(&mut text).is_err() {
                return Outcome::Temporary;
            }
            assert_eq!(text.len(), message.text.size());
            self.delivered.lock().unwrap().push(Delivered {
                id: message.id,
                received_at_unix_ms: message.received_at_unix_ms,
                received: message.received,
                envelope: message.envelope,
                tls_version: message.session.tls_version,
                text,
            });
            Outcome::Stored
        })
    }

    fn judge(&self, copy: ShadowCopy) -> Pin<Box<dyn Future<Output = CopyOutcome> + Send + '_>> {
        Box::pin(async move {
            let outcome = *self.copy_outcome.lock().unwrap();
            let mut text = Vec::new();
            if outcome == CopyOutcome::NotJudged
                || copy.text.reader().read_to_end(&mut text).is_err()
            {
                return CopyOutcome::NotJudged;
            }
            self.judged.lock().unwrap().push(Copied {
                id: copy.id,
                received: copy.received,
                peer: copy.peer,
                sender: copy.sender,
                recipients: copy.recipients,
                text,
            });
            outcome
        })
    }
}

/// A message to the return path of a delivery, as it was taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakenBounce {
    pub id: String,
    pub bounced: Bounced,
    pub has_sender: bool,
    pub received_at_unix_ms: i64,
    pub text: Vec<u8>,
}

/// Takes the bounces of the deliveries of a [`Stage`], and keeps them.
#[derive(Default)]
pub struct FakeBounces {
    pub taken: Mutex<Vec<TakenBounce>>,
    /// The deliveries that were looked up.
    pub sought: Mutex<Vec<u64>>,
    /// Those a message was refused for before it was there.
    pub not_received: Mutex<Vec<u64>>,
}

impl TakeBounces for FakeBounces {
    fn check(&self, token: &BounceToken) -> Result<DeliveryId, BounceRefusal> {
        let verified = token.verified(|_, mac| token.key_version() == KEY_VERSION && *mac == MAC);
        verified.ok_or(BounceRefusal::Unknown)
    }

    fn find(
        &self,
        delivery: DeliveryId,
    ) -> Pin<Box<dyn Future<Output = Result<Bounced, BounceRefusal>> + Send + '_>> {
        Box::pin(async move {
            let number = delivery.allocated().get();
            self.sought.lock().unwrap().push(number);
            tokio::task::yield_now().await;
            match number {
                SENT | EARLY => Ok(Bounced {
                    delivery,
                    recipient: AddressKey::of("user@example.net").expect("an address"),
                }),
                NOT_FOUND_NOW => Err(BounceRefusal::NotNow),
                _ => Err(BounceRefusal::Unknown),
            }
        })
    }

    fn not_received(&self, bounced: &Bounced) {
        let number = bounced.delivery.allocated().get();
        self.not_received.lock().unwrap().push(number);
    }

    fn take(&self, mail: BounceMail) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>> {
        Box::pin(async move {
            if mail.bounced.delivery.allocated().get() == EARLY {
                return BounceTaken::NotNow;
            }
            let mut text = Vec::new();
            let read = mail.text.reader().read_to_end(&mut text);
            read.expect("it is in memory");
            self.taken.lock().unwrap().push(TakenBounce {
                id: mail.id,
                bounced: mail.bounced,
                has_sender: mail.has_sender,
                received_at_unix_ms: mail.received_at_unix_ms,
                text,
            });
            BounceTaken::Taken
        })
    }
}

/// Unsubscribes those whose address a peer of a [`Stage`] writes to, and keeps
/// them. The number of a delivery says what is known of it, as for the bounces.
#[derive(Default)]
pub struct FakeUnsubscribes {
    pub taken: Mutex<Vec<(u64, i64)>>,
    /// The tokens that were looked up.
    pub sought: Mutex<Vec<String>>,
    /// Those whose message was refused before it was there.
    pub not_received: Mutex<Vec<u64>>,
}

impl TakeUnsubscribes for FakeUnsubscribes {
    fn find(
        &self,
        token: UnsubscribeToken,
    ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, BounceRefusal>> + Send + '_>> {
        Box::pin(async move {
            self.sought.lock().unwrap().push(token.to_string());
            tokio::task::yield_now().await;
            let is_right = |_: &[u8], mac: &_| token.key_version() == KEY_VERSION && *mac == MAC;
            let of = token.verified(Some(id_holder(&listed())), is_right);
            let of = of.ok_or(BounceRefusal::Unknown)?;
            match of.delivery.allocated().get() {
                SENT | EARLY => Ok(of),
                NOT_FOUND_NOW => Err(BounceRefusal::NotNow),
                _ => Err(BounceRefusal::Unknown),
            }
        })
    }

    fn not_received(&self, of: Unsubscriber) {
        let number = of.delivery.allocated().get();
        self.not_received.lock().unwrap().push(number);
    }

    fn take(
        &self,
        of: Unsubscriber,
        at_unix_ms: i64,
    ) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>> {
        Box::pin(async move {
            let number = of.delivery.allocated().get();
            if number == EARLY {
                return BounceTaken::NotNow;
            }
            self.taken.lock().unwrap().push((number, at_unix_ms));
            BounceTaken::Taken
        })
    }
}

/// What a peer heard of a session, and what the session left.
#[derive(Debug, PartialEq, Eq)]
pub struct Heard {
    /// The lines of the replies, without their CRLF, and with ids masked.
    pub lines: Vec<String>,
    /// The messages stored, with ids masked.
    pub delivered: Vec<Delivered>,
    /// The copies judged, with ids masked.
    pub judged: Vec<Copied>,
    /// The bounces taken, with ids masked.
    pub bounced: Vec<TakenBounce>,
    /// The deliveries whose recipients unsubscribed, and when.
    pub unsubscribed: Vec<(u64, i64)>,
    /// What was counted.
    pub events: Vec<Event>,
}

impl Heard {
    /// The code each reply starts with, and its enhanced one if it has one.
    pub fn codes(&self) -> Vec<String> {
        codes(&self.lines)
    }
}

/// The code each reply of `lines` starts with, and its enhanced one if it has
/// one.
pub fn codes(lines: &[String]) -> Vec<String> {
    let replies = lines.iter().filter(|line| &line[3..4] == " ");
    replies
        .map(|line| {
            let mut words = line.split(' ');
            let code = words.next().expect("a code");
            match words.next() {
                Some(word) if word.split('.').all(|part| part.parse::<u16>().is_ok()) => {
                    format!("{code} {word}")
                }
                _ => code.to_owned(),
            }
        })
        .collect()
}

/// A server and what is around it.
pub struct Stage {
    pub site: Arc<FakeSite>,
    pub delivery: Arc<FakeDelivery>,
    pub bounces: Arc<FakeBounces>,
    pub unsubscribes: Arc<FakeUnsubscribes>,
    pub clock: Arc<ManualClock>,
    /// What the server has: one for [`MAIL_HOST`], that of `certificate`.
    pub certificates: Arc<Certificates>,
    /// In PEM.
    pub certificate: String,
    pub relays: TrustedRelays,
    pub server: Arc<Server>,
    pub goodbye: CancellationToken,
    pub cut: CancellationToken,
}

impl Stage {
    pub fn new(spool: Spool) -> Self {
        let site = Arc::new(FakeSite::new());
        let delivery = Arc::new(FakeDelivery {
            delivered: Mutex::new(Vec::new()),
            answer: Mutex::new(Arc::new(|_| Outcome::Stored)),
            gate: Mutex::new(None),
            waiting: AtomicUsize::new(0),
            judged: Mutex::new(Vec::new()),
            copy_outcome: Mutex::new(CopyOutcome::Judged),
        });
        let bounces = Arc::new(FakeBounces::default());
        let unsubscribes = Arc::new(FakeUnsubscribes::default());
        let clock = Arc::new(ManualClock::new(NOW_UNIX_MS));
        let certificates = Arc::new(Certificates::default());
        let mail_host = DomainName::parse(MAIL_HOST).expect("a domain name");
        let (issued, certificate) = certificate::issue(&mail_host);
        certificates.replace([(mail_host, issued)]);
        let server = Arc::new(Server {
            site: site.clone(),
            delivery: delivery.clone(),
            bounces: bounces.clone(),
            unsubscribes: unsubscribes.clone(),
            spool,
            clock: clock.clone(),
            tls: Arc::new(ServerTls::new(
                Arc::new(PolicyText::default),
                clock.clone(),
                certificates.clone(),
            )),
            guesses: Arc::new(Guesses::new(clock.clone())),
            open: OpenSessions::default(),
        });
        Self {
            site,
            delivery,
            bounces,
            unsubscribes,
            clock,
            certificates,
            certificate,
            relays: TrustedRelays::parse(&RELAY.to_string()).expect("a list"),
            server,
            goodbye: CancellationToken::new(),
            cut: CancellationToken::new(),
        }
    }

    pub fn answer_with(&self, answer: impl Fn(&Message) -> Outcome + Send + Sync + 'static) {
        *self.delivery.answer.lock().unwrap() = Arc::new(answer);
    }

    /// Has every client judged, with what `check` gives.
    pub fn check_clients_with(&self, check: impl Fn() -> ClientCheck + Send + Sync + 'static) {
        *self.site.client_checks.lock().unwrap() = Some(Box::new(check));
    }

    /// Has recipients resolved by `resolve`.
    pub fn resolve_with(
        &self,
        resolve: impl Fn(&str, Option<&str>) -> Resolution + Send + Sync + 'static,
    ) {
        *self.site.resolve.lock().unwrap() = Some(Box::new(resolve));
    }

    /// The session over `stream` of a peer at the address `peer`.
    pub async fn serve(&self, stream: impl AsyncRead + AsyncWrite + Unpin, peer: IpAddr) {
        let peer = self.relays.peer(peer);
        let (goodbye, cut) = (self.goodbye.clone(), self.cut.clone());
        serve(stream, peer, self.server.clone(), goodbye, cut).await;
    }

    /// Has a session with a peer that sends `reads` and leaves, or stays
    /// without a word if `stays`. Takes what the stage gathered.
    pub async fn hear(&self, reads: &[&[u8]], stays: bool) -> Heard {
        self.hear_from(PEER, reads, stays).await
    }

    /// The same with a peer at the address `peer`.
    pub async fn hear_from(&self, peer: IpAddr, reads: &[&[u8]], stays: bool) -> Heard {
        let script = Script::new(reads, stays);
        let writes = script.writes.clone();
        self.serve(script, peer).await;
        let written = writes.lock().unwrap().concat();
        self.gather(written)
    }

    /// The same for a peer that sends `stream` at once and leaves.
    pub async fn say(&self, stream: &str) -> Heard {
        self.hear(&[stream.as_bytes()], false).await
    }

    /// Has the peer at the address `peer` name unknown recipients, up to
    /// where the next one waits. Leaves nothing else.
    pub async fn use_up_guesses(&self, peer: IpAddr) {
        let guess = b"EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<nobody@example.org>\r\n";
        for _ in 0..SMTP_GUESSES_MAX {
            self.hear_from(peer, &[guess], false).await;
        }
    }

    /// What the peer read of the server, and what the stage gathered.
    pub fn gather(&self, written: Vec<u8>) -> Heard {
        let written = String::from_utf8(written).expect("replies are text");
        let mut delivered = std::mem::take(&mut *self.delivery.delivered.lock().unwrap());
        let mut lines: Vec<_> = written.split("\r\n").map(str::to_owned).collect();
        assert_eq!(lines.pop().as_deref(), Some(""), "a reply is cut");
        for message in &mut delivered {
            for line in lines.iter_mut().chain(&mut message.received) {
                *line = line.replace(&message.id, SOME_ID);
            }
            message.id = SOME_ID.to_owned();
        }
        let mut judged = std::mem::take(&mut *self.delivery.judged.lock().unwrap());
        for copy in &mut judged {
            for line in lines.iter_mut().chain(&mut copy.received) {
                *line = line.replace(&copy.id, SOME_ID);
            }
            copy.id = SOME_ID.to_owned();
        }
        let mut bounced = std::mem::take(&mut *self.bounces.taken.lock().unwrap());
        for bounce in &mut bounced {
            for line in &mut lines {
                *line = line.replace(&bounce.id, SOME_ID);
            }
            bounce.id = SOME_ID.to_owned();
        }
        // What takes them is not told the id of their message.
        let unsubscribed = std::mem::take(&mut *self.unsubscribes.taken.lock().unwrap());
        for line in &mut lines {
            let id = line
                .strip_prefix("250 2.0.0 Message ")
                .and_then(|rest| rest.strip_suffix(" taken"));
            if let Some(id) = id.map(str::to_owned) {
                *line = line.replace(&id, SOME_ID);
            }
        }
        Heard {
            lines,
            delivered,
            judged,
            bounced,
            unsubscribed,
            events: std::mem::take(&mut *self.site.events.lock().unwrap()),
        }
    }

    /// Has a session with a peer that leaves, on a server that counted
    /// nobody's guesses yet.
    async fn hear_anew(&self, peer: IpAddr, reads: &[&[u8]]) -> Heard {
        let server = Arc::new(Server {
            site: self.server.site.clone(),
            delivery: self.server.delivery.clone(),
            bounces: self.server.bounces.clone(),
            unsubscribes: self.server.unsubscribes.clone(),
            spool: self.server.spool.clone(),
            clock: self.server.clock.clone(),
            tls: self.server.tls.clone(),
            guesses: Arc::new(Guesses::new(self.server.clock.clone())),
            open: OpenSessions::default(),
        });
        let script = Script::new(reads, false);
        let writes = script.writes.clone();
        let peer = self.relays.peer(peer);
        let (goodbye, cut) = (self.goodbye.clone(), self.cut.clone());
        serve(script, peer, server, goodbye, cut).await;
        let written = writes.lock().unwrap().concat();
        self.gather(written)
    }

    /// Fails unless the session `stream` of the peer at the address `peer` is
    /// the same whole and as `reads`, and one no peer can take advantage of.
    pub async fn assert_sound(&self, peer: IpAddr, stream: &[u8], reads: &[&[u8]]) -> Heard {
        let heard = self.hear_anew(peer, &[stream]).await;
        let shown = stream.escape_ascii();
        assert_eq!(self.hear_anew(peer, reads).await, heard, "{shown}");
        assert!(!heard.events.contains(&Event::SessionPanicked), "{shown}");
        for line in &heard.lines {
            assert!(line.len() <= 510, "{line}");
            assert!(line.bytes().all(|byte| (b' '..=b'~').contains(&byte)));
            let is_reply = matches!(
                line.as_bytes(),
                [b'2'..=b'5', b'0'..=b'9', b'0'..=b'9', b' ' | b'-', ..]
            );
            assert!(is_reply, "{line}");
        }
        let acknowledged = heard.lines.iter().filter(|line| line.contains(SOME_ID));
        let taken = heard.delivered.len()
            + heard.judged.len()
            + heard.bounced.len()
            + heard.unsubscribed.len();
        assert_eq!(acknowledged.count(), taken, "{shown}");
        if peer != RELAY {
            assert_eq!(heard.judged, [], "{shown}");
        }
        for recipient in heard.judged.iter().flat_map(|copy| &copy.recipients) {
            let (_, domain) = recipient.address.rsplit_once('@').expect("a domain");
            assert!(!domain.is_empty(), "{shown}");
        }
        for bounce in &heard.bounced {
            assert_eq!(bounce.bounced.delivery.allocated().get(), SENT, "{shown}");
            assert!(bounce.text.len() <= self.site.max_message_size());
        }
        for (number, _) in &heard.unsubscribed {
            assert_eq!(*number, SENT, "{shown}");
        }
        for message in &heard.delivered {
            // Whatever a relay says, and nothing anybody else does.
            let sender = &message.envelope.peer;
            assert_eq!(sender.address(), peer, "{shown}");
            if peer != RELAY {
                assert_eq!(*sender, Peer::direct(peer), "{shown}");
            }
            let named = format!("([{peer}])");
            assert!(message.received[0].ends_with(&named), "{shown}");
            assert!(message.text.len() <= self.site.max_message_size());
            let lines = message.text.split(|&byte| byte == b'\n');
            let mut lines: Vec<_> = lines.collect();
            let last = lines.pop().expect("a line");
            assert!(!last.contains(&b'\r'), "a bare CR: {shown}");
            for line in lines {
                let bare = line.iter().position(|&byte| byte == b'\r');
                assert_eq!(bare.map(|at| at + 1), Some(line.len()), "{shown}");
            }
            for recipient in &message.envelope.recipients {
                let (local_part, domain) = recipient.address.rsplit_once('@').expect("a domain");
                let Resolution::Found(found) = self.site.resolve(local_part, Some(domain)) else {
                    panic!("taken for {}: {shown}", recipient.address);
                };
                let taking = found.accounts.iter();
                let taking = taking.filter(|account| account.state != AccountState::Closed);
                let taking: Vec<_> = taking.map(|account| account.id).collect();
                assert!(!taking.is_empty(), "{shown}");
                assert_eq!(unmarked(domain), None, "a copy is delivered: {shown}");
                assert_eq!(recipient.accounts, taking, "{shown}");
            }
        }
        heard
    }
}

/// What `talk` gives, and how long it takes in the time of the tests, which
/// has to be paused.
pub async fn timed<T>(stage: &Stage, talk: impl Future<Output = T>) -> (T, Duration) {
    let time = stage.clock.clone();
    let ticks = async {
        // The time of the tests moves on when nothing else can.
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            time.elapse(Duration::from_secs(1));
        }
    };
    let start = stage.clock.monotonic();
    let heard = tokio::select! {
        heard = talk => heard,
        () = ticks => unreachable!("it has no end"),
    };
    let end = stage.clock.monotonic();
    (heard, end - start)
}

/// A peer that sends what it was told to, whatever it is answered.
pub struct Script {
    reads: VecDeque<Vec<u8>>,
    stays: bool,
    /// What each write of the server held.
    pub writes: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Script {
    pub fn new(reads: &[&[u8]], stays: bool) -> Self {
        Self {
            reads: reads.iter().map(|read| read.to_vec()).collect(),
            stays,
            writes: Arc::default(),
        }
    }
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(mut read) = self.reads.pop_front() else {
            // Nothing wakes the session but its own timers.
            return if self.stays {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            };
        };
        let rest = read.split_off(read.len().min(buffer.remaining()));
        buffer.put_slice(&read);
        if !rest.is_empty() {
            self.reads.push_front(rest);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.lock().unwrap().push(bytes.to_vec());
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
