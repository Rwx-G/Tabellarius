//! What `deliver` promises, one test or more for each promise. The one
//! about forced kills is in `durability.rs`.

#![forbid(unsafe_code)]

use std::future::poll_fn;
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::time::Duration;

use tabellarius_delivery::{
    Delivered, Delivery, DeliveryError, IncomingMessage, Recipient, ReturnPath, TraceHeader,
};
use tabellarius_directory::{AccountChange, Directory};
use tabellarius_store::{
    AddressGroup, BlobRefusal, Correspondent, DatabaseName, MessageDetails, MessageFields,
    MessagePart, PartContent, PartSource, Partial, PausePoint, SentDate, Store, StoreError,
    StoredMessage, WalSync,
};
use tabellarius_types::ManualClock;
use tabellarius_types::address::Address;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    DELIVERIES_READ_AT_ONCE, DELIVERY_BLOB_WRITES_MAX, INBOUND_HELLO_MAX_BYTES,
    MESSAGE_METADATA_MAX_BYTES, MIME_ADDRESSES_MAX, MIME_ENCODED_NESTING_MAX,
    MIME_HEADER_FIELDS_MAX, mime_read_memory_max_bytes,
};
use tabellarius_types::peer::OriginalClient;

#[path = "../../mime/tests/support/shapes.rs"]
#[expect(dead_code, reason = "not every shape is of use here")]
mod shapes;
mod support;

use support::{Rng, add_account, domain, start, system};

const AT: i64 = 1_796_515_200_000;
/// What a delivery puts before a message with no other trace header.
const NULL_RETURN_PATH: &[u8] = b"Return-Path: <>\r\n";
/// How long a test waits for what must come. It is no measure of speed.
const WAIT: Duration = Duration::from_secs(120);

/// A server with the account of one User.
struct Site {
    root: PathBuf,
    clock: Arc<ManualClock>,
    store: Arc<Store>,
    directory: Arc<Directory>,
    delivery: Arc<Delivery>,
    user: AccountId,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new(label: &str) -> Self {
        Self::new_in(&std::env::temp_dir(), label).await
    }

    async fn new_in(parent: &Path, label: &str) -> Self {
        let name = format!("tabellarius-delivery-{label}-{}", std::process::id());
        let root = parent.join(name);
        let _ = std::fs::remove_dir_all(&root);
        let clock = Arc::new(ManualClock::new(AT));
        let (store, directory) = start(&root, clock.clone()).await;
        let user = add_account(&store, &directory, AT, "user01").await;
        Self {
            root,
            clock: Arc::clone(&clock),
            store,
            directory: Arc::new(directory),
            delivery: Arc::new(Delivery::new(clock)),
            user,
        }
    }

    async fn deliver_to(
        &self,
        message: IncomingMessage,
        recipients: &[Recipient],
    ) -> Result<Delivered, DeliveryError> {
        self.delivery
            .deliver(&self.store, &self.directory, message, recipients)
            .await
    }

    async fn try_deliver(&self, received: &[u8]) -> Result<Delivered, DeliveryError> {
        self.deliver_to(incoming(received), &[to(self.user)]).await
    }

    async fn deliver(&self, received: &[u8]) -> Delivered {
        self.try_deliver(received).await.expect("delivered")
    }

    /// The delivery in a task of its own, so that the test can stop it at a
    /// seam of the store.
    fn deliver_aside(
        &self,
        received: &[u8],
    ) -> tokio::task::JoinHandle<Result<Delivered, DeliveryError>> {
        self.spawn(incoming(received), self.user)
    }

    fn spawn(
        &self,
        message: IncomingMessage,
        account: AccountId,
    ) -> tokio::task::JoinHandle<Result<Delivered, DeliveryError>> {
        let (store, directory) = (Arc::clone(&self.store), Arc::clone(&self.directory));
        let delivery = Arc::clone(&self.delivery);
        tokio::spawn(async move {
            delivery
                .deliver(&store, &directory, message, &[to(account)])
                .await
        })
    }

    fn arm(&self, point: PausePoint) {
        self.store.arm_pause(point).expect("open");
    }

    fn release(&self, point: PausePoint) {
        self.store.release_pause(point).expect("open");
    }

    async fn wait_paused(&self, point: PausePoint) {
        let store = Arc::clone(&self.store);
        let paused = tokio::task::spawn_blocking(move || store.wait_paused(point, WAIT));
        assert!(paused.await.expect("waited").expect("open"), "{point:?}");
    }

    async fn row(&self, delivered: &Delivered) -> StoredMessage {
        let message = self.store.message(self.user, delivered.place.id).await;
        message.expect("read").expect("a row")
    }

    async fn body(&self, row: &StoredMessage) -> Vec<u8> {
        let (length, body) = self
            .store
            .open_account_blob(self.user, row.blob, Vec::new())
            .await
            .expect("opened");
        assert_eq!(length, row.size);
        assert_eq!(length, body.len() as u64);
        body
    }

    /// The rows that `sql` gives, of integers only.
    async fn rows(&self, sql: &'static str) -> Vec<Vec<i64>> {
        self.store
            .read(DatabaseName::Account(self.user), move |connection| {
                let mut statement = connection.prepare(sql)?;
                let columns = statement.column_count();
                statement
                    .query_map([], |row| (0..columns).map(|index| row.get(index)).collect())?
                    .collect()
            })
            .await
            .expect("read")
    }

    async fn messages(&self) -> i64 {
        self.rows("SELECT count(*) FROM messages").await[0][0]
    }

    /// The files of the blobs of the User.
    fn blobs(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut open = vec![self.root.join("data").join("accounts")];
        while let Some(directory) = open.pop() {
            for entry in std::fs::read_dir(directory).expect("listed") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    open.push(path);
                } else if path.iter().any(|name| name == "blobs") {
                    found.push(path);
                }
            }
        }
        found
    }

    /// Checks that a refused delivery left nothing in the account.
    async fn assert_untouched(&self) {
        assert_eq!(self.messages().await, 0);
        assert!(self.blobs().is_empty(), "{:?}", self.blobs());
    }

    /// Waits until no delivery holds memory: the work a dropped one left on
    /// the pool is over.
    async fn wait_idle(&self) {
        tokio::time::timeout(WAIT, async {
            while self.delivery.memory_in_use() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the memory is given back");
    }
}

fn to(account: AccountId) -> Recipient {
    Recipient { account, tag: None }
}

/// The client of a message, whom a relay spoke for perhaps.
fn client() -> OriginalClient {
    OriginalClient {
        address: Some("192.0.2.7".parse().expect("an address")),
        helo: Some("client.example.net".to_owned()),
    }
}

/// `size` bytes from `received`, with a null sender, and a client with the
/// longest name.
fn read_from(size: usize, received: impl io::Read + Send + 'static) -> IncomingMessage {
    let client = OriginalClient {
        helo: Some("a".repeat(INBOUND_HELLO_MAX_BYTES)),
        ..client()
    };
    IncomingMessage::mail(&ReturnPath::null(), &[], client, AT, size, received)
}

fn incoming(received: &[u8]) -> IncomingMessage {
    read_from(received.len(), io::Cursor::new(received.to_vec()))
}

fn assert_temporary(outcome: Result<Delivered, DeliveryError>) -> StoreError {
    let error = outcome.expect_err("not delivered");
    assert!(error.is_temporary(), "{error}");
    match error {
        DeliveryError::NotStored(error) => error,
        other => panic!("another failure: {other}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_in_the_inbox_with_the_next_uid_and_its_bytes() {
    let site = Site::new("inbox").await;
    let received = b"Return-Path: <forged@example.com>\r\nFrom: Ann <user02@example.org>\r\n\
        Subject: Lunch\r\nMessage-ID: <1@example.org>\r\n\r\nAt noon\n.\r\n\0\xff";
    let trace = TraceHeader::new("Received", &["from a", "by b"]).expect("two lines");
    let sender = ReturnPath::to("user02@example.org").expect("an address");
    let size = received.len();
    let message = IncomingMessage::mail(&sender, &[trace], client(), AT - 7, size, &received[..]);
    let delivered = site
        .deliver_to(message, &[to(site.user)])
        .await
        .expect("delivered");
    assert_eq!(delivered.account, site.user);
    assert_eq!(delivered.place.uid, 1);

    let row = site.row(&delivered).await;
    let mut stored =
        b"Return-Path: <user02@example.org>\r\nReceived: from a\r\n\tby b\r\n".to_vec();
    stored.extend_from_slice(received);
    assert_eq!(site.body(&row).await, stored);
    assert_eq!(row.received_at_unix_ms, AT - 7);
    assert!(row.client == client());
    assert_eq!(row.thread, delivered.place.thread);
    assert_eq!(row.fields.message_id.as_deref(), Some("1@example.org"));
    assert_eq!(row.fields.details.subject, "Lunch");
    assert!(row.fields.details.preview.starts_with("At noon"));
    assert_eq!(row.fields.details.partial, []);
    // The ranges of the parts are those of the bytes stored.
    let body = &row.fields.details.parts[0].body;
    assert!(stored[body.start as usize..].starts_with(b"At noon"));

    let inbox = site
        .rows(
            "SELECT id, uid_next, highest_modseq FROM mailboxes
             WHERE id IN (SELECT mailbox_id FROM memberships) AND role = 'inbox'",
        )
        .await;
    let id = |value: NonZeroU64| value.get().cast_signed();
    let modseq = delivered.place.modseq.cast_signed();
    assert_eq!(
        inbox,
        [[id(delivered.place.mailbox.allocated()), 2, modseq]]
    );
    let memberships = site
        .rows("SELECT message_id, uid, modseq, received_at, deleted FROM memberships")
        .await;
    assert_eq!(
        memberships,
        [[id(delivered.place.id.allocated()), 1, modseq, AT - 7, 0]]
    );
}

fn some(text: &str) -> Option<String> {
    Some(text.to_owned())
}

/// What `fields` hold, one line for each: their debug form has sizes alone.
fn lines_of(fields: &MessageFields) -> Vec<String> {
    let details = &fields.details;
    let mut lines = vec![
        format!("message_id {:?}", fields.message_id),
        format!("base_subject {:?}", fields.base_subject),
        format!("subject {:?}", details.subject),
        format!("sent {:?}", details.sent),
        format!("in_reply_to {:?}", details.in_reply_to),
        format!("preview {:?}", details.preview),
        format!("has_attachment {}", details.has_attachment),
        format!("partial {:?}", details.partial),
    ];
    for (list, groups) in [
        ("from", &details.from),
        ("sender", &details.sender),
        ("reply_to", &details.reply_to),
        ("to", &details.to),
        ("cc", &details.cc),
        ("bcc", &details.bcc),
    ] {
        for group in groups {
            let members = group.members.iter();
            let members: Vec<_> = members.map(|one| (&one.name, &one.address)).collect();
            lines.push(format!("{list} {:?} {members:?}", group.name));
        }
    }
    for part in &details.parts {
        lines.push(format!(
            "part {:?} {:?} {}/{} {:?} {} {:?} {:?} {:?} {:?} {:?} {:?}",
            part.parent,
            part.content,
            part.media_type,
            part.media_subtype,
            part.charset,
            part.encoding,
            part.disposition,
            part.file_name,
            part.content_id,
            part.source,
            part.header,
            part.body
        ));
    }
    lines
}

/// Every field a message can fill, each with a value of its own.
#[tokio::test(flavor = "multi_thread")]
async fn the_row_holds_what_the_message_says() {
    let site = Site::new("fields").await;
    let inner = "Subject: inner\r\nContent-Type: text/plain; charset=koi8-r\r\n\r\nInner text";
    let encoded = shapes::base64(inner.as_bytes());
    let received = format!(
        "From: Ann <ann@example.org>\r\n\
         Sender: Sam <sam@example.org>\r\n\
         Reply-To: Ria <ria@example.org>\r\n\
         To: Tom <tom@example.org>, crew: Una <una@example.org>, vic@example.org;\r\n\
         Cc: Cid <cid@example.org>\r\n\
         Bcc: Bea <bea@example.org>\r\n\
         Subject: Re: The Plan\r\n\
         Date: Tue, 22 Dec 2026 10:00:00 +0130\r\n\
         Message-ID: <3@example.org>\r\n\
         In-Reply-To: <1@example.org> <2@example.org>\r\n\
         References: <0@example.org>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\nContent-Type: text/plain; charset=UTF-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\nOuter text\r\n\
         --b\r\nContent-Type: application/pdf\r\n\
         Content-Disposition: attachment; filename=\"plan.pdf\"\r\n\
         Content-ID: <file@example.org>\r\n\
         Content-Transfer-Encoding: base64\r\n\r\nAAAA\r\n\
         --b\r\nContent-Type: message/rfc822\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--b--\r\n"
    );
    let row = site.row(&site.deliver(received.as_bytes()).await).await;
    let stored = String::from_utf8(site.body(&row).await).expect("text");

    /// Where `part` is in `whole`, once.
    fn range(whole: &str, part: &str) -> std::ops::Range<u64> {
        assert_eq!(whole.matches(part).count(), 1, "{part}");
        let start = whole.find(part).expect("it is there") as u64;
        start..start + part.len() as u64
    }
    let header_of = |start: &str| {
        let rest = &stored[stored.find(start).expect("it is there")..];
        let end = rest.find("\r\n\r\n").expect("an empty line") + 4;
        range(&stored, &rest[..end])
    };
    let one = |name: &str| {
        let correspondent = Correspondent {
            name: some(name),
            address: Some(format!("{}@example.org", name.to_lowercase())),
        };
        AddressGroup {
            name: None,
            members: vec![correspondent],
        }
    };
    let crew = AddressGroup {
        name: some("crew"),
        members: vec![
            one("Una").members.remove(0),
            Correspondent {
                name: None,
                address: some("vic@example.org"),
            },
        ],
    };
    let top = header_of("Return-Path");
    let part = |media: (&str, &str), header, body| MessagePart {
        parent: Some(0),
        content: PartContent::Leaf,
        media_type: media.0.to_owned(),
        media_subtype: media.1.to_owned(),
        charset: None,
        encoding: "base64".to_owned(),
        disposition: None,
        file_name: None,
        content_id: None,
        source: PartSource::Blob,
        header,
        body,
    };
    let inner_header = &inner[..inner.len() - "Inner text".len()];
    let expected = MessageFields {
        message_id: some("3@example.org"),
        base_subject: "the plan".to_owned(),
        details: MessageDetails {
            subject: "Re: The Plan".to_owned(),
            sent: Some(SentDate {
                unix_seconds: 1_797_928_200, // 2026-12-22T08:30:00Z
                offset_minutes: 90,
            }),
            from: vec![one("Ann")],
            sender: vec![one("Sam")],
            reply_to: vec![one("Ria")],
            in_reply_to: vec!["1@example.org".to_owned(), "2@example.org".to_owned()],
            to: vec![one("Tom"), crew],
            cc: vec![one("Cid")],
            bcc: vec![one("Bea")],
            preview: "Outer text".to_owned(),
            has_attachment: true,
            parts: vec![
                MessagePart {
                    parent: None,
                    content: PartContent::Multipart,
                    encoding: "7bit".to_owned(),
                    body: top.end..stored.len() as u64,
                    ..part(("multipart", "mixed"), top.clone(), 0..0)
                },
                MessagePart {
                    charset: some("UTF-8"),
                    encoding: "8bit".to_owned(),
                    ..part(
                        ("text", "plain"),
                        header_of("Content-Type: text/plain"),
                        range(&stored, "Outer text"),
                    )
                },
                MessagePart {
                    disposition: some("attachment"),
                    file_name: some("plan.pdf"),
                    content_id: some("file@example.org"),
                    ..part(
                        ("application", "pdf"),
                        header_of("Content-Type: application/pdf"),
                        range(&stored, "AAAA"),
                    )
                },
                MessagePart {
                    content: PartContent::Message,
                    ..part(
                        ("message", "rfc822"),
                        header_of("Content-Type: message/rfc822"),
                        range(&stored, &encoded),
                    )
                },
                MessagePart {
                    parent: Some(3),
                    charset: some("koi8-r"),
                    encoding: "7bit".to_owned(),
                    source: PartSource::DecodedBody(3),
                    ..part(
                        ("text", "plain"),
                        range(inner, inner_header),
                        range(inner, "Inner text"),
                    )
                },
            ],
            partial: vec![],
        },
    };
    assert_eq!(lines_of(&row.fields), lines_of(&expected));
    // And whatever the lines do not show.
    assert!(row.fields == expected);
}

/// The codes the op log keeps for ever (AD-5).
#[tokio::test(flavor = "multi_thread")]
async fn the_op_log_tells_where_a_message_comes_from() {
    let site = Site::new("origins").await;
    let received = b"Subject: x\r\n\r\ny";
    let size = received.len();
    let sender = ReturnPath::to("user02@example.org").expect("an address");
    let below = |trace: &str| [trace.as_bytes(), received].concat();
    for (message, code, stored) in [
        (
            IncomingMessage::mail(&sender, &[], client(), AT, size, &received[..]),
            3,
            below("Return-Path: <user02@example.org>\r\n"),
        ),
        (
            IncomingMessage::notification(AT, size, &received[..]),
            5,
            below("Return-Path: <>\r\n"),
        ),
        (
            IncomingMessage::import(AT, size, &received[..]),
            4,
            received.to_vec(),
        ),
    ] {
        let delivered = site
            .deliver_to(message, &[to(site.user)])
            .await
            .expect("delivered");
        let last = site
            .rows("SELECT seq, origin FROM oplog ORDER BY seq DESC LIMIT 1")
            .await;
        assert_eq!(last, [[delivered.place.modseq.cast_signed(), code]]);
        assert_eq!(site.body(&site.row(&delivered).await).await, stored);
    }
    let origins = site.rows("SELECT DISTINCT origin FROM oplog").await;
    assert!(origins.len() >= tabellarius_delivery::Origin::ALL.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_bytes_twice_are_two_messages_and_one_blob() {
    let site = Site::new("twice").await;
    let first = site.deliver(b"Message-ID: <1@example.org>\r\n\r\nx").await;
    let second = site.deliver(b"Message-ID: <1@example.org>\r\n\r\nx").await;
    assert_ne!(first.place.id, second.place.id);
    assert_eq!((first.place.uid, second.place.uid), (1, 2));
    assert_eq!(site.row(&first).await.blob, site.row(&second).await.blob);
    assert_eq!(site.blobs().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_at_once_get_uids_that_grow_with_their_modseqs() {
    let site = Site::new("at-once").await;
    let deliveries: Vec<_> = (0..12)
        .map(|number| {
            let received = format!("Subject: {number}\r\n\r\n").into_bytes();
            (site.deliver_aside(&received), received)
        })
        .collect();
    let mut places = Vec::new();
    for (delivery, received) in deliveries {
        let delivered = delivery.await.expect("ran").expect("delivered");
        places.push((delivered.place.uid, delivered.place.modseq));
        let body = site.body(&site.row(&delivered).await).await;
        assert_eq!(body, [NULL_RETURN_PATH, &received].concat());
    }
    places.sort_unstable();
    let uids: Vec<u32> = places.iter().map(|place| place.0).collect();
    assert_eq!(uids, (1..=12).collect::<Vec<u32>>());
    assert!(
        places.is_sorted_by(|one, next| one.1 < next.1),
        "{places:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_past_a_limit_is_stored_whole_and_its_row_says_so() {
    let site = Site::new("limits").await;
    let line = "a line of an ordinary length, repeated often enough\r\n";
    let mut decoded = format!("Subject: x\r\n\r\n{}", line.repeat(1_000));
    for _ in 0..MIME_ENCODED_NESTING_MAX {
        decoded = format!(
            "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{}",
            shapes::quoted_printable(decoded.as_bytes())
        );
    }
    let recipients = "a@example.org, ".repeat(MIME_ADDRESSES_MAX + 1);
    // `Partial::Size` needs a message of gigabytes, far over the largest one
    // that is accepted.
    for (received, limits) in [
        (
            "a:\r\n".repeat(MIME_HEADER_FIELDS_MAX + 1).into_bytes(),
            &[Partial::HeaderFields][..],
        ),
        (shapes::nested(1_000), &[Partial::Depth]),
        (shapes::message_chain(4_096), &[Partial::Depth]),
        (shapes::wide(100_000), &[Partial::Parts, Partial::Row]),
        (
            shapes::encoded_chain(12, "base64", shapes::base64),
            &[Partial::EncodedNesting],
        ),
        (decoded.into_bytes(), &[Partial::DecodedBytes]),
        (
            format!("To: {recipients}\r\n\r\n").into_bytes(),
            &[Partial::HeaderValues, Partial::Row],
        ),
    ] {
        let row = site.row(&site.deliver(&received).await).await;
        assert_eq!(row.fields.details.partial, limits);
        let body = site.body(&row).await;
        assert!(body == [NULL_RETURN_PATH, &received].concat(), "{limits:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_without_a_header_or_a_body_is_stored() {
    let site = Site::new("empty").await;
    for received in [&b""[..], b"\r\n", b"no header at all", b"\r\nbody", b"\0"] {
        let row = site.row(&site.deliver(received).await).await;
        assert_eq!(site.body(&row).await, [NULL_RETURN_PATH, received].concat());
        assert_eq!(row.fields.message_id, None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_account_refuses_and_a_suspended_one_receives() {
    let site = Site::new("states").await;
    let change = async |change| {
        let address = Address::new("user01", domain()).expect("an address");
        site.directory
            .change_account(&site.store, system(), AT, address, change)
            .await
            .expect("changed");
    };
    change(AccountChange::Delete).await;
    let refused = site.try_deliver(b"x").await.expect_err("closed");
    assert!(matches!(refused, DeliveryError::AccountClosed));
    assert!(!refused.is_temporary());
    site.assert_untouched().await;

    change(AccountChange::Undelete).await;
    change(AccountChange::Suspend).await;
    site.deliver(b"x").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_nobody_has_any_more_refuses() {
    let site = Site::new("unknown").await;
    let gone = AccountId::from_allocated(NonZeroU64::new(99).expect("not zero"));
    let refused = site.deliver_to(incoming(b"x"), &[to(gone)]).await;
    let refused = refused.expect_err("unknown");
    assert!(matches!(refused, DeliveryError::NoSuchAccount));
    assert!(!refused.is_temporary());
    site.assert_untouched().await;
}

/// One byte, which comes when the test sends it.
struct Held {
    started: mpsc::Sender<()>,
    bytes: mpsc::Receiver<u8>,
}

impl io::Read for Held {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let _ = self.started.send(());
        // The second time, the sender is gone.
        match self.bytes.recv_timeout(WAIT) {
            Ok(byte) => {
                buffer[0] = byte;
                Ok(1)
            }
            Err(_) => Ok(0),
        }
    }
}

impl Site {
    /// Starts `count` deliveries whose bytes do not come yet, and returns
    /// once each is read: each has a place then. One byte sent to each lets
    /// it end.
    async fn hold_places(&self, count: usize) -> Vec<HeldDelivery> {
        let (started, starts) = mpsc::channel();
        let held = (0..count)
            .map(|_| {
                let (sender, bytes) = mpsc::channel();
                let started = started.clone();
                let message = read_from(1, Held { started, bytes });
                (sender, self.spawn(message, self.user))
            })
            .collect();
        tokio::task::spawn_blocking(move || {
            for _ in 0..count {
                starts.recv_timeout(WAIT).expect("it is read");
            }
        })
        .await
        .expect("each has a place");
        held
    }
}

type HeldDelivery = (
    mpsc::Sender<u8>,
    tokio::task::JoinHandle<Result<Delivered, DeliveryError>>,
);

async fn let_go(held: Vec<HeldDelivery>) {
    // All at once: each needs a place again once it is judged.
    let mut deliveries = Vec::new();
    for (sender, delivery) in held {
        sender.send(b'x').expect("it waits");
        deliveries.push(delivery);
    }
    for delivery in deliveries {
        delivery.await.expect("ran").expect("delivered");
    }
}

/// Asserts that `future` has nothing to give yet.
async fn assert_waits<T>(future: std::pin::Pin<&mut impl Future<Output = T>>) {
    let mut future = Some(future);
    poll_fn(|context| {
        let future = future.take().expect("polled once");
        assert!(future.poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
}

/// What bounds the deliveries holds for as long as a message is in memory,
/// and as long as a blob is being written.
#[tokio::test(flavor = "multi_thread")]
async fn a_delivery_keeps_its_place_until_its_blob_is_synced_and_its_memory_until_the_commit() {
    let site = Site::new("bounds").await;
    let identifiers: String = (100..200)
        .map(|number| format!("<{number}{}@a>\r\n ", "x".repeat(900)))
        .collect();
    let received = format!("References: {identifiers}\r\nSubject: x\r\n\r\ny").into_bytes();
    let size = received.len() as u64;
    site.arm(PausePoint::AccountBlobSealed);
    let sealed = site.deliver_aside(&received);
    site.wait_paused(PausePoint::AccountBlobSealed).await;
    assert!(site.delivery.memory_in_use() >= size);

    let others = site.hold_places(DELIVERIES_READ_AT_ONCE - 1).await;
    let (started, starts) = mpsc::channel();
    let (byte, bytes) = mpsc::channel();
    byte.send(b'x').expect("kept");
    drop(byte);
    let further = site.spawn(read_from(1, Held { started, bytes }), site.user);
    // However slow the machine is, it is not read. One that would be read
    // has this long to show it.
    let is_read = tokio::task::spawn_blocking(move || {
        starts.recv_timeout(Duration::from_millis(500)).is_ok()
    });
    assert!(!is_read.await.expect("waited"), "there was a place left");
    site.release(PausePoint::AccountBlobSealed);
    sealed.await.expect("ran").expect("delivered");
    // The others still hold their places.
    further.await.expect("ran").expect("delivered");
    let_go(others).await;
    site.wait_idle().await;

    site.arm(PausePoint::AccountWriterCommit);
    let committing = site.deliver_aside(&received);
    site.wait_paused(PausePoint::AccountWriterCommit).await;
    let held = site.delivery.memory_in_use();
    let answered = 100 * 900;
    assert!(held >= size + answered, "{held}: the identifiers count too");
    let reading = mime_read_memory_max_bytes(size as usize) as u64;
    assert!(held < reading, "{held}: that of the reading was given back");
    site.release(PausePoint::AccountWriterCommit);
    committing.await.expect("ran").expect("delivered");
    site.wait_idle().await;
}

/// The row and its op each have it.
#[tokio::test(flavor = "multi_thread")]
async fn the_name_of_the_client_counts_in_the_memory_of_a_delivery() {
    const NAME: u64 = 64 * 1024;
    let site = Site::new("client-name").await;
    let mut held = Vec::new();
    for helo in [None, Some("a".repeat(NAME as usize))] {
        let client = OriginalClient {
            address: None,
            helo,
        };
        let path = ReturnPath::null();
        let message = IncomingMessage::mail(&path, &[], client, AT, 1, io::Cursor::new(b"x"));
        site.arm(PausePoint::AccountWriterCommit);
        let committing = site.spawn(message, site.user);
        site.wait_paused(PausePoint::AccountWriterCommit).await;
        held.push(site.delivery.memory_in_use());
        site.release(PausePoint::AccountWriterCommit);
        committing.await.expect("ran").expect("delivered");
        site.wait_idle().await;
    }
    assert_eq!(held[1] - held[0], 2 * NAME);
}

/// The state that counts is the one at the time of the delivery, not the one
/// when the caller asked.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_closed_while_the_delivery_waits_refuses() {
    let site = Site::new("closed-meanwhile").await;
    let other = add_account(&site.store, &site.directory, AT, "user02").await;
    let others = site.hold_places(DELIVERIES_READ_AT_ONCE).await;
    let recipients = [to(other)];
    let mut waiting = pin!(site.deliver_to(incoming(b"x"), &recipients));
    assert_waits(waiting.as_mut()).await;

    let address = Address::new("user02", domain()).expect("an address");
    site.directory
        .change_account(&site.store, system(), AT, address, AccountChange::Delete)
        .await
        .expect("changed");
    let_go(others).await;
    let refused = waiting.await.expect_err("closed");
    assert!(matches!(refused, DeliveryError::AccountClosed));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_named_twice_gets_one_copy_and_two_accounts_get_none() {
    let site = Site::new("recipients").await;
    let other = add_account(&site.store, &site.directory, AT, "user02").await;
    let refused = site
        .deliver_to(incoming(b"x"), &[to(site.user), to(other)])
        .await
        .expect_err("two databases");
    assert!(matches!(refused, DeliveryError::SeveralAccounts));
    assert!(!refused.is_temporary());
    let refused = site.deliver_to(incoming(b"x"), &[]).await;
    assert!(matches!(refused, Err(DeliveryError::NoRecipient)));
    site.assert_untouched().await;

    let tagged = Recipient {
        account: site.user,
        tag: Some("shop".into()),
    };
    site.deliver_to(incoming(b"x"), &[to(site.user), tagged])
        .await
        .expect("delivered");
    assert_eq!(site.messages().await, 1);
}

/// Collects the blobs of the User between the writing of one and the commit
/// of the op that names it, `times` times, then lets the delivery go on.
async fn deliver_while_collecting(site: &Site, times: usize) -> Result<Delivered, DeliveryError> {
    site.arm(PausePoint::AccountWriterCommit);
    let delivery = site.deliver_aside(b"collected");
    for time in 1..=times {
        site.wait_paused(PausePoint::AccountWriterCommit).await;
        let blobs = site.blobs();
        assert_eq!(blobs.len(), 1);
        std::fs::remove_file(&blobs[0]).expect("removed");
        if time == times {
            site.release(PausePoint::AccountWriterCommit);
            break;
        }
        // Both points in turn, so that the delivery cannot go past one while
        // the test arms it.
        site.arm(PausePoint::AccountBlobSealed);
        site.release(PausePoint::AccountWriterCommit);
        site.wait_paused(PausePoint::AccountBlobSealed).await;
        site.arm(PausePoint::AccountWriterCommit);
        site.release(PausePoint::AccountBlobSealed);
    }
    delivery.await.expect("ran")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_collected_before_the_commit_is_written_again() {
    let site = Site::new("collected").await;
    let delivered = deliver_while_collecting(&site, DELIVERY_BLOB_WRITES_MAX - 1)
        .await
        .expect("delivered");
    assert_eq!(site.messages().await, 1);
    let row = site.row(&delivered).await;
    assert!(site.body(&row).await.ends_with(b"collected"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_collected_each_time_is_a_temporary_failure() {
    let site = Site::new("collected-always").await;
    let error = assert_temporary(deliver_while_collecting(&site, DELIVERY_BLOB_WRITES_MAX).await);
    assert!(
        matches!(
            error,
            StoreError::BlobRefused {
                refusal: BlobRefusal::Missing { .. },
                ..
            }
        ),
        "{error}"
    );
    site.assert_untouched().await;
    site.deliver(b"collected").await;
}

/// The key a blob was sealed under may retire before the blob is published:
/// it is sealed again under the newest one.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_retires_during_the_writing_does_not_fail_the_delivery() {
    let site = Site::new("retired").await;
    site.arm(PausePoint::AccountBlobSealed);
    let delivery = site.deliver_aside(b"x");
    site.wait_paused(PausePoint::AccountBlobSealed).await;
    let system_origin = tabellarius_types::actor::Origin::System;
    site.store
        .rotate_account_dek(site.user, system(), system_origin, AT)
        .await
        .expect("rotated");
    let (never, day) = (u64::MAX, Duration::from_secs(24 * 60 * 60));
    let report = site
        .store
        .maintain_for_tests(&NoAlerts, never, day, Duration::ZERO)
        .await
        .expect("maintained");
    let retired: Vec<AccountId> = report
        .retired_account_deks
        .iter()
        .map(|retired| retired.0)
        .collect();
    assert_eq!(retired, [site.user], "{report:?}");
    site.release(PausePoint::AccountBlobSealed);
    let delivered = delivery.await.expect("ran").expect("delivered");
    let row = site.row(&delivered).await;
    assert!(site.body(&row).await.ends_with(b"x"));
}

/// A reader that gives its error.
struct Failing(io::Error);

impl io::Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(std::mem::replace(
            &mut self.0,
            io::ErrorKind::BrokenPipe.into(),
        ))
    }
}

/// Whoever logs an error of a delivery logs nothing of its message.
#[tokio::test(flavor = "multi_thread")]
async fn no_error_tells_anything_of_the_message() {
    const TOLD: &str = "whisper";
    let site = Site::new("errors").await;
    let other = add_account(&site.store, &site.directory, AT, "user02").await;
    let gone = AccountId::from_allocated(NonZeroU64::new(99).expect("not zero"));
    let recipient = |account| Recipient {
        account,
        tag: Some(TOLD.into()),
    };
    let message = |missing: usize| {
        let received = format!(
            "From: {TOLD}@example.org\r\nSubject: {TOLD}\r\nMessage-ID: <{TOLD}@a>\r\n\
             Content-Disposition: attachment; filename={TOLD}.pdf\r\n\r\n{TOLD}"
        );
        let sender = ReturnPath::to(&format!("{TOLD}@example.org")).expect("an address");
        let size = received.len() + missing;
        let client = OriginalClient {
            address: None,
            helo: Some(TOLD.to_owned()),
        };
        IncomingMessage::mail(&sender, &[], client, AT, size, io::Cursor::new(received))
    };
    let failing = Failing(io::Error::other(TOLD));
    let mut errors = Vec::new();
    for (missing, recipients) in [
        (0, vec![]),
        (0, vec![recipient(gone)]),
        (0, vec![recipient(site.user), recipient(other)]),
        (1, vec![recipient(site.user)]),
    ] {
        let outcome = site.deliver_to(message(missing), &recipients).await;
        errors.push(outcome.expect_err("not delivered"));
    }
    let outcome = site
        .deliver_to(read_from(1, failing), &[recipient(site.user)])
        .await;
    errors.push(outcome.expect_err("not delivered"));
    let account = DatabaseName::Account(site.user);
    site.store.stop_writer(account, "a test").expect("open");
    let outcome = site.deliver_to(message(0), &[recipient(site.user)]).await;
    errors.push(outcome.expect_err("not delivered"));
    for error in errors {
        let told = format!("{error} {error:?}");
        assert!(!told.contains(TOLD), "{told}");
    }
    assert!(!format!("{:?}", recipient(gone)).contains(TOLD));
}

#[tokio::test(flavor = "multi_thread")]
async fn bytes_that_do_not_come_are_a_temporary_failure() {
    let site = Site::new("unreadable").await;
    let short = read_from(2, &b"x"[..]);
    let error = site.deliver_to(short, &[to(site.user)]).await;
    let error = error.expect_err("not delivered");
    assert!(matches!(
        error,
        DeliveryError::Unreadable(io::ErrorKind::UnexpectedEof)
    ));
    assert!(error.is_temporary());
    site.assert_untouched().await;
    assert_eq!(site.delivery.memory_in_use(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_writer_that_stopped_is_a_temporary_failure() {
    let site = Site::new("stopped").await;
    let account = DatabaseName::Account(site.user);
    site.arm(PausePoint::AccountBlobSealed);
    let delivery = site.deliver_aside(b"x");
    site.wait_paused(PausePoint::AccountBlobSealed).await;
    site.store.stop_writer(account, "a test").expect("open");
    site.release(PausePoint::AccountBlobSealed);
    assert_temporary(delivery.await.expect("ran"));
    assert_eq!(site.messages().await, 0);
    assert_temporary(site.try_deliver(b"y").await);
    assert_eq!(site.messages().await, 0);
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("created");
    let mode = std::fs::metadata(from).expect("read").permissions();
    std::fs::set_permissions(to, mode).expect("set");
    for entry in std::fs::read_dir(from).expect("listed") {
        let from = entry.expect("an entry").path();
        let to = to.join(from.file_name().expect("a name"));
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copied");
        }
    }
}

/// The one failure that does not say whether the message is there. What the
/// kernel did with bytes it failed to sync is unknown: here it kept them.
#[tokio::test(flavor = "multi_thread")]
async fn a_commit_that_is_not_synced_stops_the_account_until_the_next_start() {
    let mut site = Site::new("unsynced").await;
    site.deliver(b"first").await;
    let account = DatabaseName::Account(site.user);
    site.store
        .fail_wal_sync(account, WalSync::File)
        .expect("open");
    let error = assert_temporary(site.try_deliver(b"second").await);
    assert!(matches!(error, StoreError::CommitUnknown { .. }), "{error}");
    assert_eq!(site.messages().await, 1, "nobody reads it meanwhile");
    // Otherwise the next one would take its place in the WAL, and its UID.
    assert_temporary(site.try_deliver(b"third").await);
    let stopped = site.store.stopped_writer().await.expect("open");
    assert_eq!(stopped.database, account);

    // The power fails.
    let after = site.root.with_extension("after");
    let _ = std::fs::remove_dir_all(&after);
    copy_tree(&site.root, &after);
    let (store, directory) = start(&after, site.clock.clone()).await;
    site.store = store;
    site.directory = Arc::new(directory);
    let _ = std::fs::remove_dir_all(std::mem::replace(&mut site.root, after));
    assert_eq!(site.messages().await, 2, "it was whole in the WAL");
    // The sender tried again: a second copy, under a UID of its own.
    assert_eq!(site.deliver(b"second").await.place.uid, 3);
}

/// Writes `file` until its file system has no space left.
fn fill(file: &Path) {
    let mut filler = std::fs::File::create(file).expect("created");
    for block in [64 * 1024, 512, 1] {
        let bytes = vec![0x5a; block];
        loop {
            match io::Write::write(&mut filler, &bytes) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::StorageFull => break,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

const SMALL_FS: &str = "TABELLARIUS_SMALL_FS";
const REQUIRE_SMALL_FS: &str = "TABELLARIUS_REQUIRE_SMALL_FS";

#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_is_a_temporary_failure_at_the_blob_and_at_the_commit() {
    let Some(small) = std::env::var_os(SMALL_FS).map(PathBuf::from) else {
        let required =
            std::env::var_os(REQUIRE_SMALL_FS).is_some() || std::env::var_os("CI").is_some();
        assert!(!required, "{SMALL_FS} must name a size-capped file system");
        eprintln!("skipped: {SMALL_FS} is not set; scripts/check.sh runs this test");
        return;
    };
    let filler = small.join(format!("delivery-filler-{}", std::process::id()));
    let received = Rng(1).text(2_000_000);

    let site = Site::new_in(&small, "full-blob").await;
    fill(&filler);
    let outcome = site.try_deliver(&received).await;
    std::fs::remove_file(&filler).expect("space back");
    assert_temporary(outcome);
    site.assert_untouched().await;
    // The caller tries again.
    site.deliver(&received).await;
    drop(site);

    let site = Site::new_in(&small, "full-commit").await;
    site.arm(PausePoint::AccountWriterCommit);
    let delivery = site.deliver_aside(&received);
    site.wait_paused(PausePoint::AccountWriterCommit).await;
    fill(&filler);
    site.release(PausePoint::AccountWriterCommit);
    let outcome = delivery.await.expect("ran");
    std::fs::remove_file(&filler).expect("space back");
    assert_temporary(outcome);
    assert_eq!(site.messages().await, 0);
    assert_eq!(site.blobs().len(), 1, "left to the collection");
    // The first pass marks it, the next one finds the mark.
    for expected in [0, 1] {
        let name = DatabaseName::Account(site.user);
        let pass = (site.store).collect_blobs_for_tests(name, Duration::ZERO, Duration::ZERO);
        assert_eq!(pass.await.expect("collected"), expected);
    }
    assert!(site.blobs().is_empty());
    site.deliver(&received).await;
}

/// A message of a thread test: its `Message-ID`, `References`,
/// `In-Reply-To`, subject, and the earlier message of the test whose thread
/// it joins, if any.
type InThread = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Option<usize>,
);

/// A thread test: what it is about, and its messages in order.
const THREADS: &[(&str, &[InThread])] = &[
    (
        "a reply, and a reply to it",
        &[
            ("<1@a>", "", "", "Lunch", None),
            ("<2@a>", "<1@a>", "<1@a>", "Re: Lunch", Some(0)),
            ("<3@a>", "<1@a> <2@a>", "<2@a>", "RE: re: lunch", Some(0)),
            ("<4@a>", "", "<3@a>", "Re: Lunch", Some(0)),
        ],
    ),
    (
        "a reply with another subject",
        &[
            ("<1@a>", "", "", "Lunch", None),
            ("<2@a>", "<1@a>", "", "Dinner", None),
            ("<3@a>", "<1@a> <2@a>", "", "Re: Dinner", Some(1)),
            // The latest one with an equal subject, not the latest one.
            ("<4@a>", "<1@a> <2@a>", "", "Re: Lunch", Some(0)),
        ],
    ),
    (
        "a reply before the original",
        &[
            ("<2@a>", "<1@a>", "", "Re: Lunch", None),
            ("<1@a>", "", "", "Lunch", None),
            ("<3@a>", "<1@a>", "", "Re: Lunch", Some(1)),
            ("<4@a>", "<1@a> <2@a>", "", "Re: Lunch", Some(0)),
        ],
    ),
    (
        "two parents in two threads",
        &[
            ("<1@a>", "", "", "Lunch", None),
            ("<2@a>", "", "", "Lunch", None),
            ("<3@a>", "<1@a> <2@a>", "<1@a>", "Re: Lunch", Some(1)),
            ("<4@a>", "<2@a> <1@a>", "<2@a>", "Re: Lunch", Some(0)),
            ("<5@a>", "<9@a>", "<1@a>", "Re: Lunch", Some(0)),
        ],
    ),
    (
        "the same Message-ID twice",
        &[
            ("<1@a>", "", "", "Lunch", None),
            ("<1@a>", "", "", "Lunch", None),
            ("<2@a>", "<1@a>", "", "Re: Lunch", Some(0)),
            // A message is not an answer to itself.
            ("<3@a>", "<3@a>", "", "Lunch", None),
        ],
    ),
    (
        "messages that say nothing",
        &[
            ("", "", "", "", None),
            ("", "", "", "", None),
            ("<1@a>", "", "", "", None),
            ("", "<1@a>", "", "Re:", Some(2)),
        ],
    ),
];

fn in_thread(message: &InThread) -> String {
    let (id, references, in_reply_to, subject, _) = message;
    [
        ("Message-ID", id),
        ("References", references),
        ("In-Reply-To", in_reply_to),
        ("Subject", subject),
    ]
    .iter()
    .filter(|(_, value)| !value.is_empty())
    .map(|(name, value)| format!("{name}: {value}\r\n"))
    .collect::<String>()
        + "\r\n"
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_joins_the_thread_of_the_latest_message_it_names() {
    for (index, (about, messages)) in THREADS.iter().enumerate() {
        let site = Site::new(&format!("threads-{index}")).await;
        let mut delivered = Vec::new();
        for message in *messages {
            delivered.push(site.deliver(in_thread(message).as_bytes()).await);
        }
        for (number, message) in messages.iter().enumerate() {
            let thread = delivered[number].place.thread;
            // Nothing moved it since.
            assert_eq!(site.row(&delivered[number]).await.thread, thread);
            let first = delivered.iter().position(|one| one.place.thread == thread);
            assert_eq!(
                first,
                Some(message.4.unwrap_or(number)),
                "{about}: message {number}"
            );
        }
        let threads = messages.iter().filter(|message| message.4.is_none());
        assert_eq!(
            site.rows("SELECT count(*) FROM threads").await[0][0],
            threads.count() as i64
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_naming_a_thousand_others_joins_the_latest_one_there_is() {
    let site = Site::new("references").await;
    let name = |number: usize| format!("<{number}@example.org>");
    let first = site
        .deliver(format!("Message-ID: {}\r\nSubject: a\r\n\r\n", name(0)).as_bytes())
        .await;
    let latest = site
        .deliver(format!("Message-ID: {}\r\nSubject: a\r\n\r\n", name(990)).as_bytes())
        .await;
    let references: Vec<String> = (0..1_000).map(name).collect();
    let naming = |references: &[String]| {
        let references = references.join("\r\n ");
        format!("Subject: Re: a\r\nReferences: {references}\r\n\r\n")
    };
    let reply = site.deliver(naming(&references).as_bytes()).await;
    assert_eq!(reply.place.thread, latest.place.thread);
    // The first one is the start of the thread: it is kept too.
    let reply = site.deliver(naming(&references[..900]).as_bytes()).await;
    assert_eq!(reply.place.thread, first.place.thread);
}

#[tokio::test(flavor = "multi_thread")]
async fn uids_and_modseqs_grow_when_the_clock_goes_back() {
    let site = Site::new("clock").await;
    let mut last = site.deliver(b"0").await.place;
    for hours in 1..4 {
        let earlier = AT - hours * 3_600_000;
        site.clock.set(earlier);
        let (path, client) = (ReturnPath::null(), OriginalClient::default());
        let message = IncomingMessage::mail(&path, &[], client, earlier, 1, &b"x"[..]);
        let delivered = site
            .deliver_to(message, &[to(site.user)])
            .await
            .expect("delivered");
        assert_eq!(site.row(&delivered).await.received_at_unix_ms, earlier);
        assert_eq!(delivered.place.uid, last.uid + 1);
        assert!(delivered.place.modseq > last.modseq);
        last = delivered.place;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_that_goes_away_leaves_a_whole_message_or_none() {
    let site = Site::new("dropped").await;
    // While the blob is sealed: the op is never submitted.
    site.arm(PausePoint::AccountBlobSealed);
    let delivery = site.deliver_aside(b"first");
    site.wait_paused(PausePoint::AccountBlobSealed).await;
    delivery.abort();
    assert!(delivery.await.expect_err("stopped").is_cancelled());
    site.release(PausePoint::AccountBlobSealed);
    site.wait_idle().await;
    assert_eq!(site.messages().await, 0);

    // While the op waits for its commit: it goes on.
    site.arm(PausePoint::AccountWriterCommit);
    let delivery = site.deliver_aside(b"second");
    site.wait_paused(PausePoint::AccountWriterCommit).await;
    delivery.abort();
    assert!(delivery.await.expect_err("stopped").is_cancelled());
    site.release(PausePoint::AccountWriterCommit);
    // Committed after it.
    let third = site.deliver(b"third").await;
    assert_eq!(third.place.uid, 2);
    let memberships = site
        .rows("SELECT uid FROM memberships JOIN messages ON id = message_id ORDER BY uid")
        .await;
    assert_eq!(memberships, [[1], [2]]);
    site.wait_idle().await;
}

/// A message made of pieces that mean something to a reader of mail, and of
/// bytes that mean nothing.
fn any_message(rng: &mut Rng) -> Vec<u8> {
    const PIECES: &[&[u8]] = &[
        b"\r\n",
        b"\n",
        b"\r",
        b"\0",
        b"\xff\xfe",
        b"\r\n\r\n",
        b"Subject: ",
        b"From: a <a@example.org>\r\n",
        b"To: ",
        b"Message-ID: <1@example.org>\r\n",
        b"References: <1@example.org>\r\n",
        b"Content-Type: multipart/mixed; boundary=b\r\n",
        b"Content-Type: message/rfc822\r\n",
        b"Content-Disposition: attachment; filename=\"a.pdf\"\r\n",
        b"Content-Transfer-Encoding: base64\r\n",
        b"--b\r\n",
        b"--b--\r\n",
        b"Return-Path: <>\r\n",
        b"=?utf-8?q?=C3=A9?=",
        b".",
    ];
    let mut message = Vec::new();
    for _ in 0..rng.below(60) {
        match rng.below(8) {
            0 => message.push(rng.next() as u8),
            1 => {
                let length = rng.below(3_000);
                message.extend(rng.text(length));
            }
            _ => message.extend_from_slice(PIECES[rng.below(PIECES.len())]),
        }
    }
    message
}

/// The seed of [`any_message`], printed so that a failure can be replayed.
const SEED: &str = "TABELLARIUS_DELIVERY_SEED";

fn seed() -> u64 {
    match std::env::var(SEED) {
        Ok(seed) => seed
            .parse()
            .unwrap_or_else(|error| panic!("{SEED}={seed:?} is not a seed: {error}")),
        Err(std::env::VarError::NotPresent) => {
            std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), SEED)
        }
        Err(error) => panic!("{SEED} is not a seed: {error}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn any_bytes_delivered_are_read_back_and_their_row_is_small() {
    let seed = seed();
    println!("rerun with {SEED}={seed}");
    let mut rng = Rng(seed);
    let site = Site::new("any").await;
    let mut given = Vec::new();
    for _ in 0..200 {
        let received = any_message(&mut rng);
        given.push((site.deliver(&received).await, received));
    }
    for (delivered, received) in &given {
        let row = site.row(delivered).await;
        let between: &[u8] = match received.first() {
            Some(b' ' | b'\t') => b"\r\n",
            _ => b"",
        };
        let stored = [NULL_RETURN_PATH, between, received].concat();
        assert_eq!(site.body(&row).await, stored);
    }
    assert_rows_fit(&site).await;
}

async fn row_sizes(site: &Site) -> Vec<usize> {
    let sizes = site
        .rows(
            "SELECT length(details) + length(base_subject)
                    + coalesce(length(CAST(header_message_id AS BLOB)), 0)
             FROM messages ORDER BY id",
        )
        .await;
    let sizes = sizes.into_iter().map(|row| row[0].cast_unsigned() as usize);
    sizes.collect()
}

async fn assert_rows_fit(site: &Site) {
    let largest = row_sizes(site).await.into_iter().max().expect("rows");
    assert!(largest <= MESSAGE_METADATA_MAX_BYTES, "{largest}");
}

/// What the limit is for: a hostile message has a row that is large, not one
/// that grows with it, and an honest one loses nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_row_of_a_message_stays_within_its_limit() {
    let site = Site::new("rows").await;
    let ordinary = "From: Ann <user02@example.org>\r\nTo: user01@example.org\r\n\
        Subject: Lunch on Tuesday\r\nMessage-ID: <c0ffee-1@mail.example.org>\r\n\
        Date: Tue, 22 Dec 2026 10:00:00 +0100\r\n\
        Content-Type: multipart/alternative; boundary=b\r\n\r\n\
        --b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nAt noon, as usual?\r\n\
        --b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>At noon, as usual?</p>\r\n\
        --b--\r\n";
    let recipients: Vec<String> = (0..100)
        .map(|number| format!("Colleague {number} <colleague{number}@example.org>"))
        .collect();
    let file = "--b\r\nContent-Type: application/pdf\r\n\
        Content-Disposition: attachment; filename=\"a report of the month.pdf\"\r\n\r\nx\r\n";
    let large = format!(
        "To: {}\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n",
        recipients.join(",\r\n "),
        file.repeat(50)
    );
    for received in [ordinary, &large] {
        let row = site.row(&site.deliver(received.as_bytes()).await).await;
        assert_eq!(row.fields.details.partial, []);
    }
    let sizes = row_sizes(&site).await;
    println!(
        "an ordinary row: {} bytes, a large one: {}",
        sizes[0], sizes[1]
    );
    assert!(sizes[0] <= MESSAGE_METADATA_MAX_BYTES / 30, "{sizes:?}");

    let long = "\u{e9}".repeat(200_000);
    let wide = "Content-Type: a/b; name=\"\u{e9}\u{e9}\u{e9}\u{e9}.txt\"\r\n\r\n\r\n--b\r\n";
    for received in [
        format!("Subject: {long}\r\nMessage-ID: <{long}@a>\r\n\r\n{long}"),
        format!("To: {}\r\n\r\n", "\u{e9}@example.org,".repeat(5_000)),
        format!("To: {}\r\n\r\n", "g:a@a;".repeat(5_000)),
        format!(
            "In-Reply-To: {}\r\n\r\n",
            format!("<{}@a>", "x".repeat(900)).repeat(200)
        ),
        format!(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n{}",
            wide.repeat(2_000)
        ),
    ] {
        let row = site.row(&site.deliver(received.as_bytes()).await).await;
        let name = row.client.helo.as_ref().expect("it has one");
        assert_eq!(name.len(), INBOUND_HELLO_MAX_BYTES);
        assert!(row.fields.details.partial.contains(&Partial::Row));
        assert!(site.body(&row).await.ends_with(received.as_bytes()));
    }
    println!("hostile rows: {:?} bytes", &row_sizes(&site).await[2..]);
    assert_rows_fit(&site).await;
}
