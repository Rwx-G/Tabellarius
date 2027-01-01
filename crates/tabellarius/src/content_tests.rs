//! What the Content origin answers, on a store that has mail.

use std::future::poll_fn;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hyper::body::{Body as _, Bytes};
use tabellarius_content::{
    Awaited, Content, ContentUrl, ContentUrls, Memory, SampleReader, SampleReads, SentWithin,
    Share, Site, shown_parts,
};
use tabellarius_delivery::{
    CopiedRecipient, Delivery, IncomingMessage, Recipient, ReturnPath, ShadowCopy,
};
use tabellarius_directory::{AccountChange, Directory};
use tabellarius_http::{ConnectionError, ConnectionLimits, SecureWeb, serve_connection};
use tabellarius_spam::{
    Cause, Compute, Filter, Greylisting, Layers, Mail, ServerFindings, ServerLayer, ServerReport,
    ServerRound, Session, Thresholds, shadow,
};
use tabellarius_store::{DatabaseName, DeliveredMessage, MailboxOp, MailboxRole, Store};
use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::{
    CONTENT_ANSWERS_PER_PRINCIPAL_MAX, CONTENT_FAULT_LOG_INTERVAL, CONTENT_FILE_BYTES,
    CONTENT_FILE_START_BYTES, CONTENT_IMAGE_PIXELS_MAX, CONTENT_PAGE_BYTES,
    CONTENT_PAGE_IN_MEMORY_BYTES, CONTENT_PAGE_MAX_BYTES, CONTENT_PAGE_READ_MIN,
    CONTENT_PAGES_AT_ONCE, CONTENT_PIECE_BYTES, CONTENT_SENT_MORE_MAX, CONTENT_URL_LIFE,
    HTML_SOURCE_MAX_BYTES, MESSAGE_SIZE_MAX_DEFAULT_BYTES, SPAM_LAYER_TIME_MAX,
    WEB_CONNECTION_LIFE, time_over_the_slowest_link,
};
use tabellarius_types::origin::WebOrigin;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, ManualClock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::content::ContentSite;
use crate::inbound::tests::capture;

#[path = "../../delivery/tests/support/mod.rs"]
mod support;

use support::{Rng, add_account, change, domain, mailbox_of, start, system};

const AT: i64 = 1_796_515_200_000;
const HOST: &str = "content.mail.example.com";
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
/// Of the pages that frame those of the sample.
const ADMIN_PORTS: [u16; 2] = [325, 8725];
/// The longest wait of a test. It is no measure of speed.
const PATIENCE: Duration = Duration::from_secs(120);

/// A server with the account of one User.
struct Stage {
    root: PathBuf,
    clock: Arc<ManualClock>,
    store: Arc<Store>,
    directory: Arc<Directory>,
    delivery: Arc<Delivery>,
    user: AccountId,
    content: Content,
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Stage {
    async fn new(label: &str) -> Self {
        let name = format!("tabellarius-content-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        Self::on(root).await
    }

    /// Opens what is under `root`, with the account it has or a first one.
    async fn on(root: PathBuf) -> Self {
        let clock = Arc::new(ManualClock::new(AT));
        let (store, directory) = start(&root, clock.clone()).await;
        let address = Address::new("user01", domain()).expect("an address");
        let snapshot = directory.snapshot();
        let user = match snapshot.account_at(&address) {
            Some((account, _)) => account,
            None => add_account(&store, &directory, AT, "user01").await,
        };
        let directory = Arc::new(directory);
        let delivery = Arc::new(Delivery::new(clock.clone()));
        let site = ContentSite {
            directory: Arc::clone(&directory),
            delivery: Arc::clone(&delivery),
        };
        let hosts = directory.hosts().borrow().clone();
        let admin = ADMIN_PORTS.map(WebOrigin::loopback);
        let site = Arc::new(site);
        let content = Content::new(Arc::clone(&store), clock.clone(), &hosts, &admin, site);
        Self {
            root,
            clock,
            store,
            directory,
            delivery,
            user,
            content,
        }
    }

    fn site(&self) -> ContentSite {
        ContentSite {
            directory: Arc::clone(&self.directory),
            delivery: Arc::clone(&self.delivery),
        }
    }

    /// Watches what the content asks of the server from now on.
    fn watch(&mut self) -> Arc<Watched> {
        let watched = Arc::new(Watched {
            site: self.site(),
            spool: self.root.join("data").join("spool"),
            told: Arc::default(),
            keeps_the_large: AtomicBool::new(false),
            looks: AtomicUsize::new(0),
            at_look: Mutex::new(None),
        });
        let hosts = self.directory.hosts().borrow().clone();
        let store = Arc::clone(&self.store);
        let site = Arc::clone(&watched) as Arc<dyn Site>;
        self.content = Content::new(store, self.clock.clone(), &hosts, &[], site);
        watched
    }

    /// Another account, whose messages are none of the User's.
    async fn other(&self, name: &str) -> AccountId {
        add_account(&self.store, &self.directory, AT, name).await
    }

    async fn suspend(&self) {
        let address = Address::new("user01", domain()).expect("an address");
        let suspend = AccountChange::Suspend;
        let changed = self
            .directory
            .change_account(&self.store, system(), AT, address, suspend);
        changed.await.expect("changed");
    }

    /// Serves the content on `connection`.
    fn serve<S>(&self, connection: S) -> JoinHandle<Result<(), ConnectionError>>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let router = axum::Router::new().fallback({
            let content = self.content.clone();
            async move |request: Request<Body>| content.answer(request).await
        });
        let limits = ConnectionLimits {
            header_bytes: 1 << 14,
            headers: 16,
            body_bytes: 0,
            header_timeout: PATIENCE,
            request_timeout: PATIENCE,
            write_stall: PATIENCE,
        };
        let goodbye = CancellationToken::new();
        tokio::spawn(serve_connection(connection, router, limits, goodbye))
    }

    /// Ends once nothing holds memory any more.
    async fn is_idle(&self) {
        let idle = async {
            while self.delivery.memory_in_use() > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let idle = tokio::time::timeout(PATIENCE, idle).await;
        idle.expect("all the memory was given back");
    }

    async fn deliver_to(&self, account: AccountId, message: &[u8]) -> DeliveredMessage {
        let message = message.to_vec();
        let message = IncomingMessage::import(AT, message.len(), std::io::Cursor::new(message));
        let to = [Recipient { account, tag: None }];
        let delivered = self
            .delivery
            .deliver(&self.store, &self.directory, message, &to);
        delivered.await.expect("delivered").place
    }

    async fn deliver(&self, message: &[u8]) -> DeliveredMessage {
        self.deliver_to(self.user, message).await
    }

    /// What signs the URLs that the content answers.
    fn urls(&self) -> ContentUrls {
        let host = self.directory.hosts().borrow().content_host().clone();
        ContentUrls::new(Arc::clone(&self.store), self.clock.clone(), host)
    }

    fn page(&self, message: &DeliveredMessage) -> ContentUrl {
        let urls = self.urls();
        let url = urls.page(self.user, message.id, CONTENT_URL_LIFE);
        url.expect("signed")
    }

    fn image(&self, message: &DeliveredMessage, part: u32) -> ContentUrl {
        let urls = self.urls();
        let url = urls.image(self.user, message.id, part, CONTENT_URL_LIFE);
        url.expect("signed")
    }

    fn download(&self, message: &DeliveredMessage, part: Option<u32>) -> ContentUrl {
        let urls = self.urls();
        let url = urls.download(self.user, message.id, part, CONTENT_URL_LIFE);
        url.expect("signed")
    }

    /// The answer to a request of `url` as a frame of the webmail makes it.
    async fn get(&self, url: &str) -> Response {
        self.ask(Method::GET, url, Some("iframe")).await
    }

    /// The answer to a request of `url` as what it names is asked for.
    async fn get_as_shown(&self, url: &str) -> Response {
        let framed = self.get(url).await;
        if framed.status() == StatusCode::FORBIDDEN {
            return self.ask(Method::GET, url, Some("image")).await;
        }
        framed
    }

    async fn ask(&self, method: Method, url: &str, dest: Option<&str>) -> Response {
        let path = url.strip_prefix(&format!("https://{HOST}"));
        let mut request = Request::builder().method(method);
        request = request.uri(path.expect("a URL of the content host"));
        if let Some(dest) = dest {
            request = request.header("sec-fetch-dest", dest);
        }
        let request = request.body(Body::empty()).expect("a request");
        self.content.answer(request).await
    }

    /// The files of the blobs of the accounts.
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
}

type Act = Box<dyn FnOnce() + Send>;

/// A site that says what is asked of it.
struct Watched {
    site: ContentSite,
    spool: PathBuf,
    told: Arc<Mutex<Told>>,
    /// Whether nothing of the memory of the large messages is given.
    keeps_the_large: AtomicBool,
    looks: AtomicUsize,
    /// Run when the right of an account is asked for once more after as many
    /// times: its message was found, and is not read yet.
    at_look: Mutex<Option<(usize, Act)>>,
}

#[derive(Debug, Default)]
struct Told {
    asked: Vec<(Share, u64)>,
    held: Vec<(Share, u64)>,
    /// The files of the spool when the memory of a page was given back.
    kept: Vec<usize>,
}

impl Told {
    fn held(&self, share: Share) -> u64 {
        let of_it = self.held.iter().filter(|(of, _)| *of == share);
        of_it.map(|(_, bytes)| bytes).sum()
    }
}

impl Watched {
    fn told(&self) -> std::sync::MutexGuard<'_, Told> {
        self.told.lock().expect("unpoisoned")
    }
}

struct Counted {
    memory: Box<dyn Memory>,
    share: Share,
    bytes: u64,
    spool: PathBuf,
    told: Arc<Mutex<Told>>,
}

impl Counted {
    fn change(&mut self, bytes: Option<u64>) {
        // A test that fails drops this with the lock poisoned: its own words are
        // the ones to read.
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = (self.share, self.bytes);
        let place = told.held.iter().position(|held| *held == mine);
        told.held.remove(place.expect("held"));
        if let Some(bytes) = bytes {
            self.bytes = bytes;
            told.held.push((self.share, bytes));
        } else if self.share == Share::Making {
            let files = std::fs::read_dir(&self.spool).expect("listed").count();
            told.kept.push(files);
        }
    }
}

impl Memory for Counted {
    fn shrink_to(&mut self, bytes: u64) {
        self.memory.shrink_to(bytes);
        self.change(Some(bytes));
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.change(None);
    }
}

impl Site for Watched {
    fn may_read(&self, account: AccountId) -> bool {
        let looks = self.looks.fetch_add(1, Ordering::Relaxed);
        let act = self
            .at_look
            .lock()
            .expect("unpoisoned")
            .take_if(|(at, _)| *at == looks);
        if let Some((_, act)) = act {
            act();
        }
        self.site.may_read(account)
    }

    fn memory(&self, share: Share, bytes: u64) -> Awaited<'_> {
        self.told().asked.push((share, bytes));
        Box::pin(async move {
            while share == Share::Making && self.keeps_the_large.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let memory = self.site.memory(share, bytes).await?;
            self.told().held.push((share, bytes));
            Some(Box::new(Counted {
                memory,
                share,
                bytes,
                spool: self.spool.clone(),
                told: Arc::clone(&self.told),
            }) as Box<dyn Memory>)
        })
    }
}

async fn read(response: Response) -> Vec<u8> {
    let body = to_bytes(response.into_body(), usize::MAX).await;
    body.expect("whole").to_vec()
}

/// The next bytes of `response`, which are no more than one piece.
async fn next(response: &mut Response) -> Option<Result<Bytes, axum::Error>> {
    let body = response.body_mut();
    let frame = poll_fn(|context| Pin::new(&mut *body).poll_frame(context)).await?;
    Some(frame.map(|frame| frame.into_data().expect("bytes")))
}

fn text<'x>(headers: &'x HeaderMap, name: &str) -> &'x str {
    let mut values = headers.get_all(name).iter();
    let value = values.next().unwrap_or_else(|| panic!("no {name}"));
    assert!(values.next().is_none(), "{name} is there twice");
    value.to_str().expect("text")
}

/// What every answer has, whatever it says.
#[track_caller]
fn assert_protected(response: &Response) {
    let headers = response.headers();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        assert_eq!(text(headers, name), value);
    }
    let policy = text(headers, "content-security-policy");
    let page = "text/html; charset=utf-8";
    if response.status() == StatusCode::OK && text(headers, "content-type") == page {
        assert!(policy.starts_with("default-src 'none'; img-src "));
    } else {
        assert_eq!(policy, "default-src 'none'; sandbox");
    }
    assert!(headers.get(header::SET_COOKIE).is_none());
}

async fn assert_refused(response: Response, status: StatusCode) {
    assert_eq!(response.status(), status);
    assert_protected(&response);
    assert!(read(response).await.is_empty(), "a refusal says something");
}

/// A PNG of one row, or what says it is as large as `width` by `height`.
fn png(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    bytes.extend(width.to_be_bytes());
    bytes.extend(height.to_be_bytes());
    bytes.extend([8, 2, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend(b"\0\0\0\0IDAT\0\0\0\0");
    bytes
}

/// A part with `body` in base64.
fn encoded(head: &str, body: &[u8]) -> Vec<u8> {
    let mut part = format!("{head}Content-Transfer-Encoding: base64\r\n\r\n").into_bytes();
    for line in STANDARD.encode(body).as_bytes().chunks(76) {
        part.extend(line);
        part.extend(b"\r\n");
    }
    part
}

fn multipart(subtype: &str, parts: &[Vec<u8>]) -> Vec<u8> {
    let head = format!(
        "From: a@example.net\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/{subtype}; boundary=b\r\n\r\n"
    );
    let mut message = head.into_bytes();
    for part in parts {
        message.extend(b"--b\r\n");
        message.extend(part);
        message.extend(b"\r\n");
    }
    message.extend(b"--b--\r\n");
    message
}

const FILE: &str = "Content-Type: application/pdf\r\n\
                    Content-Disposition: attachment; filename=\"a.pdf\"\r\n";

/// A page with a picture of the message, the picture, and a file.
fn letter(file: &[u8]) -> Vec<u8> {
    let html = b"Content-Type: text/html\r\n\r\n<p>Hello</p><img src=\"cid:p@x\">\
                 <script>alert(1)</script>"
        .to_vec();
    let picture = "Content-Type: image/png\r\nContent-ID: <p@x>\r\n";
    multipart(
        "related",
        &[html, encoded(picture, &png(2, 1)), encoded(FILE, file)],
    )
}

/// The parts of [`letter`].
const PICTURE: u32 = 2;
const PDF: u32 = 3;

#[tokio::test]
async fn a_message_is_read_by_its_urls() {
    let stage = Stage::new("read").await;
    let file: Vec<u8> = (0..200_000_u32).flat_map(u32::to_le_bytes).collect();
    let letter = letter(&file);
    let message = stage.deliver(&letter).await;

    let response = stage.get(stage.page(&message).as_str()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_protected(&response);
    let headers = response.headers().clone();
    assert_eq!(text(&headers, "content-type"), "text/html; charset=utf-8");
    assert_eq!(text(&headers, "x-dns-prefetch-control"), "off");
    assert_eq!(
        text(&headers, "cross-origin-resource-policy"),
        "same-origin"
    );
    assert_eq!(
        text(&headers, "content-security-policy"),
        format!(
            "default-src 'none'; img-src https://{HOST}; style-src 'unsafe-inline'; \
             base-uri 'none'; form-action 'none'; frame-ancestors https://mail.example.com; \
             sandbox allow-popups allow-popups-to-escape-sandbox"
        )
    );
    let page = String::from_utf8(read(response).await).expect("UTF-8");
    assert_eq!(text(&headers, "content-length"), page.len().to_string());
    assert!(page.contains("<p>Hello</p>"), "{page}");
    assert!(!page.contains("alert"), "{page}");

    // The picture, by the URL the page has for it.
    let start = page.find(&format!("https://{HOST}/")).expect("a picture");
    let picture = page[start..].split('"').next().expect("its end");
    let response = stage.ask(Method::GET, picture, Some("image")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_protected(&response);
    assert_eq!(text(response.headers(), "content-type"), "image/png");
    let shared = text(response.headers(), "cross-origin-resource-policy");
    assert_eq!(shared, "cross-origin");
    assert_eq!(read(response).await, png(2, 1));

    // The files, and the whole message.
    let all = stage.download(&message, None);
    let pdf = stage.download(&message, Some(PDF));
    for (url, name, bytes, length) in [
        (&pdf, "a.pdf", &file, None),
        (&all, "message.eml", &letter, Some(letter.len())),
    ] {
        // As often as it is asked for.
        for _ in 0..2 {
            let response = stage.ask(Method::GET, url.as_str(), None).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_protected(&response);
            let headers = response.headers();
            assert_eq!(text(headers, "content-type"), "application/octet-stream");
            let disposition = format!("attachment; filename=\"{name}\"; filename*=UTF-8''{name}");
            assert_eq!(text(headers, "content-disposition"), disposition);
            let told = headers.get(header::CONTENT_LENGTH);
            let told = told.map(|length| length.to_str().expect("text").to_owned());
            assert_eq!(told, length.map(|length| length.to_string()));
            assert!(response.extensions().get::<SentWithin>().is_some());
            assert!(read(response).await == *bytes, "{name} has other bytes");
        }
    }
    let shown = format!("{pdf:?} {:?}", stage.page(&message));
    assert!(!shown.contains(HOST), "{shown}");
}

#[tokio::test]
async fn what_no_url_names_is_refused_without_a_word() {
    let stage = Stage::new("refused").await;
    let message = stage.deliver(&letter(b"pdf")).await;
    let page = stage.page(&message);
    let page = page.as_str();
    let (start, token) = page.rsplit_once('/').expect("a path");

    // Another letter at each place.
    for place in [0, 10, token.len() / 2, token.len() - 1] {
        let mut altered = token.as_bytes().to_vec();
        altered[place] = if altered[place] == b'A' { b'B' } else { b'A' };
        let altered = String::from_utf8(altered).expect("ASCII");
        let response = stage.get(&format!("{start}/{altered}")).await;
        assert_refused(response, StatusCode::FORBIDDEN).await;
    }
    for path in [
        "/",
        "/favicon.ico",
        "/robots.txt",
        "//",
        &format!("/{token}/"),
        &format!("/{token}%20"),
        &format!("/a/{token}"),
    ] {
        let response = stage.get(&format!("https://{HOST}{path}")).await;
        assert_refused(response, StatusCode::FORBIDDEN).await;
    }

    // A page is for a frame alone, for a browser that says so. A picture and a
    // file are not pages.
    for dest in [None, Some("document"), Some("embed"), Some("IFRAME")] {
        let response = stage.ask(Method::GET, page, dest).await;
        assert_refused(response, StatusCode::FORBIDDEN).await;
        let file = stage.download(&message, Some(PDF));
        let response = stage.ask(Method::GET, file.as_str(), dest).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    for method in [Method::POST, Method::PUT, Method::OPTIONS, Method::DELETE] {
        let response = stage.ask(method, page, Some("iframe")).await;
        assert_eq!(text(response.headers(), "allow"), "GET,HEAD");
        assert_refused(response, StatusCode::METHOD_NOT_ALLOWED).await;
    }
    // A picture belongs in a page, which a browser too old to say so asks for
    // it too.
    let picture = stage.image(&message, PICTURE);
    let picture = picture.as_str();
    for dest in [
        "document", "iframe", "frame", "embed", "object", "empty", "Image",
    ] {
        let response = stage.ask(Method::GET, picture, Some(dest)).await;
        assert_refused(response, StatusCode::FORBIDDEN).await;
    }
    for dest in [None, Some("image")] {
        let response = stage.ask(Method::GET, picture, dest).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    for (url, dest) in [(page, "iframe"), (picture, "image")] {
        let headers = stage.ask(Method::GET, url, Some(dest)).await;
        let headers = headers.headers().clone();
        let head = stage.ask(Method::HEAD, url, Some(dest)).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(*head.headers(), headers);
        assert!(read(head).await.is_empty());
    }

    // No such part, and the one that holds the others.
    for part in [0, 99, u32::MAX - 1] {
        let url = stage.download(&message, Some(part));
        let response = stage.get(url.as_str()).await;
        assert_refused(response, StatusCode::NOT_FOUND).await;
    }

    // Its time.
    stage.clock.elapse(CONTENT_URL_LIFE);
    assert_eq!(stage.get(page).await.status(), StatusCode::OK);
    stage.clock.elapse(Duration::from_millis(1));
    assert_refused(stage.get(page).await, StatusCode::FORBIDDEN).await;
    let urls = stage.urls();
    let long = urls.page(stage.user, message.id, 2 * CONTENT_URL_LIFE);
    let long = long.expect("signed");
    assert_eq!(stage.get(long.as_str()).await.status(), StatusCode::OK);
    stage
        .clock
        .elapse(CONTENT_URL_LIFE + Duration::from_millis(1));
    let response = stage.get(long.as_str()).await;
    assert_refused(response, StatusCode::FORBIDDEN).await;
}

#[tokio::test]
async fn a_message_that_is_gone_and_an_account_that_stopped_are_not_read() {
    let stage = Stage::new("gone").await;
    let message = stage.deliver(&letter(b"pdf")).await;
    let urls = [
        (stage.page(&message), "iframe"),
        (stage.image(&message, PICTURE), "image"),
        (stage.download(&message, None), "document"),
    ];
    let get = async |(url, dest): &(ContentUrl, &str)| {
        stage.ask(Method::GET, url.as_str(), Some(dest)).await
    };
    let address = || Address::new("user01", domain()).expect("an address");
    let change_account = async |change| {
        let changed = stage
            .directory
            .change_account(&stage.store, system(), AT, address(), change);
        changed.await.expect("changed");
    };
    for (stop, go_on) in [
        (AccountChange::Suspend, AccountChange::Resume),
        (AccountChange::Delete, AccountChange::Undelete),
    ] {
        change_account(stop).await;
        for url in &urls {
            assert_refused(get(url).await, StatusCode::FORBIDDEN).await;
        }
        change_account(go_on).await;
        for url in &urls {
            assert_eq!(get(url).await.status(), StatusCode::OK);
        }
    }

    // It goes to Trash, where it is read as before, and is destroyed there.
    let removal = MailboxOp::remove_messages(message.mailbox, vec![message.uid]);
    change(&stage.store, stage.user, AT, removal).await;
    for url in &urls {
        assert_eq!(get(url).await.status(), StatusCode::OK);
    }
    let trash = mailbox_of(&stage.store, stage.user, MailboxRole::Trash).await;
    let removal = MailboxOp::remove_messages(trash, vec![1]);
    change(&stage.store, stage.user, AT, removal).await;
    for url in &urls {
        assert_refused(get(url).await, StatusCode::NOT_FOUND).await;
    }
}

/// A name of a sender is no header, no path, and no other extension.
#[tokio::test]
async fn a_hostile_file_name_is_harmless() {
    let stage = Stage::new("names").await;
    for (written, header) in [
        (
            "filename=\"..\\\\..\\\\a;b.exe\"",
            "attachment; filename=\"a_b.exe\"; filename*=UTF-8''a%3Bb.exe",
        ),
        (
            "filename*=UTF-8''a%22%0D%0ASet-Cookie%3A%20b%3Dc",
            "attachment; filename=\"a_ Set-Cookie_ b=c\"; \
             filename*=UTF-8''a_%20Set-Cookie_%20b%3Dc",
        ),
        (
            "filename=\"CON.pdf\"",
            "attachment; filename=\"_CON.pdf\"; filename*=UTF-8''_CON.pdf",
        ),
        (
            "filename=\"invoice.pdf                                        .exe\"",
            "attachment; filename=\"invoice.pdf.exe\"; filename*=UTF-8''invoice.pdf.exe",
        ),
        (
            "filename*=UTF-8''a%2A%3Cb%3E%3Fc%7C",
            "attachment; filename=\"a__b__c_\"; filename*=UTF-8''a__b__c_",
        ),
        (
            "filename*=UTF-8''photo%E2%80%AEgpj.exe",
            "attachment; filename=\"photo_gpj.exe\"; filename*=UTF-8''photo%EF%BF%BDgpj.exe",
        ),
        ("filename=\"../\"", "attachment"),
    ] {
        let part = format!(
            "Content-Type: text/html\r\nContent-Disposition: attachment; {written}\r\n\r\n\
             <script>alert(1)</script>"
        );
        let message = stage
            .deliver(&multipart("mixed", &[part.into_bytes()]))
            .await;
        let url = stage.download(&message, Some(1));
        let response = stage.get(url.as_str()).await;
        assert_protected(&response);
        let headers = response.headers();
        assert_eq!(
            text(headers, "content-disposition"),
            header,
            "for {written}"
        );
        assert_eq!(text(headers, "content-type"), "application/octet-stream");
    }
}

#[tokio::test]
async fn only_a_picture_of_a_known_type_and_size_is_shown() {
    let stage = Stage::new("pictures").await;
    let side = u32::try_from(CONTENT_IMAGE_PIXELS_MAX.isqrt()).expect("small");
    // The size of this one comes after more than one piece, as in a photo with
    // a colour profile.
    let mut photo = b"\xff\xd8".to_vec();
    for _ in 0..2 {
        photo.extend(b"\xff\xe2\xff\xff");
        photo.resize(photo.len() + 0xfffd, 0x20);
    }
    photo.extend(b"\xff\xc0\0\x11\x08\0\x10\0\x20\x03\x01\x22\0\x02\x11\x01\x03\x11\x01");
    photo.resize(photo.len() + 100_000, 0x42);
    assert!(photo.len() > 2 * CONTENT_PIECE_BYTES);
    for (body, shown) in [
        (png(side, side), Some("image/png")),
        (png(side, side + 1), None),
        (photo, Some("image/jpeg")),
        (b"<svg onload='alert(1)'/>".to_vec(), None),
        (b"<html><script>alert(1)</script>".to_vec(), None),
        (b"\x89PNG\r\n\x1a\n".to_vec(), None),
        (Vec::new(), None),
    ] {
        // What the sender says it is counts for nothing.
        for head in [
            "Content-Type: image/svg+xml\r\n",
            "Content-Type: text/html\r\n",
        ] {
            let message = multipart("mixed", &[encoded(head, &body)]);
            let message = stage.deliver(&message).await;
            let url = stage.image(&message, 1);
            let response = stage.ask(Method::GET, url.as_str(), Some("image")).await;
            let Some(media_type) = shown else {
                assert_refused(response, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
                continue;
            };
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(text(response.headers(), "content-type"), media_type);
            assert!(read(response).await == body, "{media_type}");
        }
    }
}

/// A GIF of frames of these sizes, with `between` bytes of a comment before the
/// last.
fn gif(frames: &[(u16, u16)], between: usize) -> Vec<u8> {
    let mut bytes = b"GIF89a\x01\0\x01\0\0\0\0".to_vec();
    for (place, (width, height)) in frames.iter().enumerate() {
        if place + 1 == frames.len() {
            bytes.extend(b"!\xfe");
            for _ in 0..between / 256 {
                bytes.push(255);
                bytes.extend([b' '; 255]);
            }
            bytes.push(0);
        }
        bytes.extend(b",\0\0\0\0");
        bytes.extend(width.to_le_bytes());
        bytes.extend(height.to_le_bytes());
        bytes.extend(b"\0\x02\x02\x4c\x01\0");
    }
    bytes.push(b';');
    bytes
}

/// Every frame of a GIF says its size, and no browser is given one that is too
/// large, wherever it is.
#[tokio::test]
async fn a_gif_is_shown_up_to_a_frame_that_is_too_large() {
    let stage = Stage::new("frames").await;
    let shown = async |gif: &[u8]| {
        let message = multipart("mixed", &[encoded("Content-Type: image/gif\r\n", gif)]);
        let message = stage.deliver(&message).await;
        let url = stage.image(&message, 1);
        stage.ask(Method::GET, url.as_str(), Some("image")).await
    };
    const LARGE: (u16, u16) = (u16::MAX, u16::MAX);
    let refused = shown(&gif(&[(1, 1), (1, 1), LARGE], 0)).await;
    assert_refused(refused, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;

    let far = 3 * CONTENT_PIECE_BYTES;
    let whole = gif(&[(1, 1), (8, 8)], far);
    assert!(read(shown(&whole).await).await == whole);
    let hostile = gif(&[(1, 1), LARGE], far);
    let mut response = shown(&hostile).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut sent = Vec::new();
    while let Some(Ok(piece)) = next(&mut response).await {
        sent.extend(piece);
    }
    assert!(!sent.is_empty() && hostile.starts_with(&sent));
    assert!(!sent.windows(4).any(|size| size == [0xff; 4]));
}

/// No byte that did not authenticate is sent, and a file that ends early never
/// looks whole.
#[tokio::test]
async fn a_damaged_file_is_cut_and_said_once() {
    let (captured, _guard) = capture();
    let stage = Stage::new("damaged").await;
    let mut body = Rng(1).text(3 << 20);
    let head = b"Subject: s\r\n\r\n";
    body.splice(..head.len(), *head);
    let message = stage.deliver(&body).await;
    let blobs = stage.blobs();
    let [blob] = &blobs[..] else {
        panic!("{blobs:?}");
    };
    let sealed = std::fs::read(blob).expect("read");
    let damage = |place: usize| {
        let mut damaged = sealed.clone();
        damaged[place] ^= 1;
        std::fs::write(blob, damaged).expect("written");
    };
    let faults = || {
        let log = captured.text();
        let is_told = |line: &&str| line.contains("the content of a message cannot be read");
        log.lines().filter(is_told).count()
    };

    // Towards the end: what comes before is sent.
    damage(sealed.len() - 100);
    let whole = stage.download(&message, None);
    let mut response = stage.get(whole.as_str()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut sent = Vec::new();
    let failed = loop {
        match next(&mut response).await {
            Some(Ok(piece)) => sent.extend(piece),
            Some(Err(_)) => break true,
            None => break false,
        }
    };
    assert!(failed, "it ended as if it were whole");
    assert!(!sent.is_empty() && body.starts_with(&sent));
    assert!(sent.len() < body.len());
    assert_eq!(faults(), 1);

    // The same on a connection: it closes before the length it said.
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let served = stage.serve(server);
    let path = whole.as_str().rsplit('/').next().expect("a token");
    let asked = format!("GET /{path} HTTP/1.1\r\nhost: {HOST}\r\n\r\n");
    let mut received = Vec::new();
    let talk = async {
        client.write_all(asked.as_bytes()).await.expect("sent");
        client.read_to_end(&mut received).await.expect("read");
    };
    tokio::time::timeout(PATIENCE, talk).await.expect("closed");
    assert!(served.await.expect("ran").is_err());
    let length = format!("content-length: {}\r\n", body.len());
    let received_head = String::from_utf8_lossy(&received[..1_000]).into_owned();
    assert!(received_head.contains(&length), "{received_head}");
    assert!(received.len() < body.len());

    // At the start: nothing is sent, neither as a file nor as a page.
    damage(sealed.len() / 100);
    for url in [&whole, &stage.page(&message)] {
        let response = stage.get(url.as_str()).await;
        assert_refused(response, StatusCode::INTERNAL_SERVER_ERROR).await;
    }
    assert_eq!(faults(), 1, "it was told already");
    std::fs::rename(blob, blob.with_extension("away")).expect("moved");
    stage.clock.elapse(CONTENT_FAULT_LOG_INTERVAL);
    let whole = stage.download(&message, None);
    let response = stage.get(whole.as_str()).await;
    assert_refused(response, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert_eq!(faults(), 2);
    let log = captured.text();
    let token = whole.as_str().rsplit('/').next().expect("a token");
    assert!(!log.contains(token) && !log.contains(path), "{log}");
}

/// A URL holds as long as its key does.
#[tokio::test]
async fn a_url_outlives_a_new_key_and_not_the_end_of_its_own() {
    let stage = Stage::new("keys").await;
    let message = stage.deliver(&letter(b"pdf")).await;
    // The first one is named by what was audited since the store was made.
    let generation = stage.store.rotate_server_dek().await.expect("rotated");
    let before = stage.page(&message);
    stage.store.rotate_server_dek().await.expect("rotated");
    let after = stage.page(&message);
    for url in [&before, &after] {
        assert_eq!(stage.get(url.as_str()).await.status(), StatusCode::OK);
    }
    let retired = stage.store.retire_server_dek(generation).await;
    retired.expect("nothing is under it");
    let response = stage.get(before.as_str()).await;
    assert_refused(response, StatusCode::FORBIDDEN).await;
    assert_eq!(stage.get(after.as_str()).await.status(), StatusCode::OK);
}

/// Whoever reads slowly, or asks for much at once, keeps nobody else waiting,
/// and gives back what they had.
#[tokio::test]
async fn a_few_accounts_take_no_more_than_their_share() {
    let stage = Stage::new("shares").await;
    let message = stage.deliver(&letter(b"pdf")).await;
    let urls = stage.urls();
    let mut held = Vec::new();
    for number in 0..3 {
        let greedy = stage.other(&format!("greedy{number}")).await;
        let theirs = stage.deliver_to(greedy, &long_text()).await;
        let page = urls.page(greedy, theirs.id, CONTENT_URL_LIFE);
        let file = urls.download(greedy, theirs.id, None, CONTENT_URL_LIFE);
        let mut taken = 0;
        for url in [page, file].iter().cycle() {
            let url = url.as_ref().expect("signed");
            let response = stage.get(url.as_str()).await;
            if response.status() != StatusCode::OK {
                assert_eq!(text(response.headers(), "retry-after"), "5");
                assert_refused(response, StatusCode::SERVICE_UNAVAILABLE).await;
                break;
            }
            held.push(response);
            taken += 1;
        }
        // The last one has what the others left.
        let left = CONTENT_SENT_MORE_MAX + 3 - (held.len() - taken) - (2 - number);
        assert_eq!(taken, left.min(CONTENT_ANSWERS_PER_PRINCIPAL_MAX));
    }
    assert_eq!(held.len(), CONTENT_SENT_MORE_MAX + 3);
    // However long their pages and files are.
    let in_use = stage.delivery.memory_in_use();
    assert_eq!(in_use, held.len() as u64 * CONTENT_FILE_BYTES);

    // One that waited would be told to come back.
    let started = tokio::time::timeout(PATIENCE, async {
        for url in [stage.page(&message), stage.image(&message, PICTURE)] {
            let response = stage.get_as_shown(url.as_str()).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
    });
    started.await.expect("they wait for nobody");
    drop(held);
    stage.is_idle().await;
}

/// A text whose page is as long as one may be.
fn long_text() -> Vec<u8> {
    let mut message = b"Content-Type: text/plain\r\n\r\n".to_vec();
    message.resize(HTML_SOURCE_MAX_BYTES, b'&');
    message
}

/// Reception comes before reading: a page that is read slowly, and as many
/// other answers as there may be that nobody reads, delay no message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_comes_in_beside_what_nobody_reads() {
    let stage = Stage::new("slow").await;
    let message = stage.deliver(&long_text()).await;
    let urls = stage.urls();
    let mut held = Vec::new();
    for number in 0..4 {
        let slow = stage.other(&format!("slow{number}")).await;
        let theirs = stage.deliver_to(slow, &long_text()).await;
        let page = urls.page(slow, theirs.id, CONTENT_URL_LIFE);
        let page = page.expect("signed");
        for _ in 0..3 {
            let response = stage.get(page.as_str()).await;
            assert_eq!(response.status(), StatusCode::OK);
            held.push(response);
        }
    }

    // One over a connection that holds next to nothing by itself.
    let (mut client, server) = tokio::io::duplex(4_096);
    let served = stage.serve(server);
    let page = stage.page(&message);
    let path = page.as_str().rsplit('/').next().expect("a token");
    let asked = format!("GET /{path} HTTP/1.1\r\nhost: {HOST}\r\nsec-fetch-dest: iframe\r\n\r\n");
    client.write_all(asked.as_bytes()).await.expect("sent");
    let mut piece = [0; 1_024];
    let read = client.read(&mut piece).await.expect("read");
    assert!(piece[..read].starts_with(b"HTTP/1.1 200 "));
    let reader = tokio::spawn(async move {
        while client.read(&mut piece).await.is_ok_and(|read| read > 0) {
            tokio::time::sleep(Duration::from_millis(70)).await;
        }
    });

    let incoming = async |size: usize| {
        let mut message = b"Subject: s\r\n\r\n".to_vec();
        message.extend(Rng(9).text(size - message.len()));
        stage.deliver(&message).await;
    };
    let mail = async {
        tokio::join!(incoming(MESSAGE_SIZE_MAX_DEFAULT_BYTES), async {
            // Behind it.
            tokio::time::sleep(Duration::from_millis(500)).await;
            incoming(1_000_000).await;
        })
    };
    let delivered = tokio::time::timeout(PATIENCE, mail).await;
    delivered.expect("they wait for no reader");
    assert!(!served.is_finished(), "the page was read before");
    assert!(!reader.is_finished());
    drop(held);
    reader.abort();
}

/// Making a page takes much for a moment, reading any answer takes little.
#[tokio::test]
async fn what_an_answer_takes_is_given_back_as_it_goes() {
    let mut stage = Stage::new("given-back").await;
    let long = stage.deliver(&long_text()).await;
    let short = stage.deliver(&letter(&vec![7; 1 << 20])).await;
    let watched = stage.watch();
    let most = (Share::Sent, CONTENT_FILE_BYTES + CONTENT_FILE_START_BYTES);
    for (url, asked, in_spool) in [
        (stage.page(&long), vec![most], vec![1]),
        (stage.page(&short), vec![most], vec![0]),
        (stage.download(&short, Some(PDF)), vec![most], vec![]),
        (stage.image(&short, PICTURE), vec![most], vec![]),
    ] {
        *watched.told() = Told::default();
        let mut response = stage.get_as_shown(url.as_str()).await;
        assert_eq!(response.status(), StatusCode::OK);
        {
            let mut told = watched.told();
            if !in_spool.is_empty() {
                // By its text, which is most of one and little of the other.
                let (share, making) = told.asked.pop().expect("asked");
                assert_eq!(share, Share::Making);
                let few = if in_spool == [1] { 2 } else { 4 };
                assert!(making < CONTENT_PAGE_BYTES / few, "{making}");
            }
            assert_eq!(told.asked, asked);
            assert_eq!(told.held, [(Share::Sent, CONTENT_FILE_BYTES)]);
            // Not before the page is where it waits for its reader.
            assert_eq!(told.kept, in_spool);
        }
        let told = response.headers().get(header::CONTENT_LENGTH).cloned();
        let mut read = Vec::new();
        while let Some(piece) = next(&mut response).await {
            read.extend(piece.expect("whole"));
            assert_eq!(watched.told().held(Share::Sent), CONTENT_FILE_BYTES);
        }
        assert!(told.is_none_or(|told| told == read.len().to_string()));
        if !in_spool.is_empty() {
            assert!(read.starts_with(b"<!DOCTYPE html>") && read.ends_with(b"</html>\n"));
        }
        drop(response);
        stage.is_idle().await;
        assert_eq!(watched.told().held, []);
    }
    let spool = std::fs::read_dir(&watched.spool).expect("listed");
    assert_eq!(spool.count(), 0, "a page is left");
}

/// One page of each account is made at once. How many of all of them, the
/// memory says.
#[tokio::test]
async fn a_page_is_made_when_its_turn_comes() {
    let mut stage = Stage::new("turns").await;
    let mut accounts = vec![stage.user, stage.user];
    for number in 0..CONTENT_PAGES_AT_ONCE + 1 {
        accounts.push(stage.other(&format!("other{number}")).await);
    }
    let watched = stage.watch();
    watched.keeps_the_large.store(true, Ordering::Relaxed);
    let making = || {
        let told = watched.told();
        let making = told.asked.iter().filter(|(of, _)| *of == Share::Making);
        making.count()
    };
    let mut answers = Vec::new();
    for (asked, account) in accounts.iter().enumerate() {
        let message = stage.deliver_to(*account, &letter(b"pdf")).await;
        let url = stage.urls();
        let url = url.page(*account, message.id, CONTENT_URL_LIFE);
        let path = url.expect("signed").as_str().to_owned();
        let path = path.rsplit('/').next().expect("a token").to_owned();
        let content = stage.content.clone();
        answers.push(tokio::spawn(async move {
            let request = Request::builder()
                .uri(format!("/{path}"))
                .header("sec-fetch-dest", "iframe");
            let request = request.body(Body::empty()).expect("a request");
            content.answer(request).await.status()
        }));
        // The second is of the same account as the first.
        let is_to_wait = asked == 1;
        let begins = async {
            while making() < asked.max(1) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let begins = tokio::time::timeout(PATIENCE, begins).await;
        begins.expect("the page is made");
        if is_to_wait {
            // For one that did not to be seen.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(making(), asked.max(1));
    }
    watched.keeps_the_large.store(false, Ordering::Relaxed);
    for answer in answers {
        assert_eq!(answer.await.expect("ran"), StatusCode::OK);
    }
    assert_eq!(making(), accounts.len());
}

/// An answer is cut after the time its bytes take over a slow link.
#[tokio::test]
async fn an_answer_has_the_time_of_its_bytes() {
    let stage = Stage::new("times").await;
    let long = stage.deliver(&long_text()).await;
    let mut largest = Rng(5).text(MESSAGE_SIZE_MAX_DEFAULT_BYTES);
    let head = b"Subject: s\r\n\r\n";
    largest.splice(..head.len(), *head);
    let size = largest.len() as u64;
    let largest = stage.deliver(&largest).await;
    let time = |response: &Response| {
        let time = response.extensions().get::<SentWithin>();
        time.expect("one").0
    };
    let response = stage.get(stage.page(&long).as_str()).await;
    let length = text(response.headers(), "content-length").parse::<u64>();
    let length = length.expect("a number");
    assert!(length > CONTENT_PAGE_MAX_BYTES as u64 * 9 / 10);
    let of_page = CONTENT_PAGE_READ_MIN + time_over_the_slowest_link(length);
    assert_eq!(time(&response), of_page);
    let of_file = time_over_the_slowest_link(size);
    assert!(of_file > WEB_CONNECTION_LIFE);
    let response = stage.get(stage.download(&largest, None).as_str()).await;
    assert_eq!(time(&response), of_file);
    let response = stage.get(stage.download(&long, None).as_str()).await;
    assert_eq!(time(&response), WEB_CONNECTION_LIFE);
}

/// An account that is suspended reads no more, not even what it has begun to
/// read. That is no fault of the server.
#[tokio::test]
async fn a_suspension_ends_what_is_under_way() {
    let (captured, _guard) = capture();
    let stage = Stage::new("suspended").await;
    let long = stage.deliver(&long_text()).await;
    let mut held = Vec::new();
    for url in [stage.page(&long), stage.download(&long, None)] {
        let mut response = stage.get(url.as_str()).await;
        let first = next(&mut response).await.expect("more").expect("read");
        assert!(first.len() <= CONTENT_PIECE_BYTES);
        held.push(response);
    }
    // One that is in memory, of which nothing was sent yet.
    let mut short = b"Content-Type: text/plain\r\n\r\n".to_vec();
    short.resize(CONTENT_PAGE_IN_MEMORY_BYTES - 1_000, b'a');
    let short = stage.deliver(&short).await;
    let mut begun = stage.get(stage.page(&short).as_str()).await;
    let first = next(&mut begun).await.expect("more").expect("read");
    assert_eq!(first.len(), CONTENT_PIECE_BYTES, "one piece of it");
    held.push(begun);
    held.push(stage.get(stage.page(&short).as_str()).await);
    stage.suspend().await;
    for mut response in held {
        assert!(matches!(next(&mut response).await, Some(Err(_))));
        assert!(next(&mut response).await.is_none());
    }
    assert!(!captured.text().contains("ERROR"), "{}", captured.text());
}

/// A message that is destroyed after it was found is gone, and nothing failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_destroyed_while_it_is_opened_is_gone() {
    let (captured, _guard) = capture();
    let mut stage = Stage::new("destroyed").await;
    let watched = stage.watch();
    // A page is looked for before it waits for its turn, and again after.
    for (nth, (page, look)) in (1..).zip([(true, 1), (true, 2), (false, 1)]) {
        let message = stage.deliver(&letter(b"pdf")).await;
        let url = match page {
            true => stage.page(&message),
            false => stage.download(&message, Some(PDF)),
        };
        let removal = MailboxOp::remove_messages(message.mailbox, vec![message.uid]);
        change(&stage.store, stage.user, AT, removal).await;
        let trash = mailbox_of(&stage.store, stage.user, MailboxRole::Trash).await;
        let (store, user) = (Arc::clone(&stage.store), stage.user);
        let blobs = stage.blobs();
        assert!(!blobs.is_empty());
        let destroy = move || {
            let runtime = tokio::runtime::Handle::current();
            let removal = MailboxOp::remove_messages(trash, vec![nth]);
            tokio::task::block_in_place(|| {
                runtime.block_on(change(&store, user, AT, removal));
            });
            for blob in blobs {
                let _ = std::fs::remove_file(blob);
            }
        };
        watched.looks.store(0, Ordering::Relaxed);
        *watched.at_look.lock().expect("unpoisoned") = Some((look, Box::new(destroy)));
        let response = stage.get(url.as_str()).await;
        assert_refused(response, StatusCode::NOT_FOUND).await;
        let left = watched.at_look.lock().expect("unpoisoned");
        assert!(left.is_none(), "it was gone before");
    }
    assert!(!captured.text().contains("ERROR"), "{}", captured.text());
}

impl Stage {
    /// Has `text` judged as a copy of the Shadow mode, and gives the id it has in
    /// the sample.
    async fn sample(&self, text: &[u8]) -> MessageId {
        let origin = tabellarius_types::actor::Origin::System;
        let begun = self.store.begin_shadow(system(), origin, AT);
        begun.await.expect("begun");
        let bytes = text.to_vec();
        let copy = ShadowCopy {
            client: OriginalClient::default(),
            sender: Some("sender@example.net".to_owned()),
            smtputf8: false,
            recipients: vec![CopiedRecipient {
                address: "user01@example.org".to_owned(),
                tag: None,
                accounts: vec![self.user],
                is_exempt: false,
            }],
            received: ["from a", "by b", "today"].map(str::to_owned).into(),
            received_at_unix_ms: AT,
            size: bytes.len() as u64,
            text: move || Cursor::new(bytes),
            session: Session {
                mail_host: DomainName::parse("mail.example.com").expect("a name"),
                tls_version: None,
                sender_check: None,
                client_check: None,
                talked_early: false,
                greylisting: Greylisting::default(),
            },
        };
        let judged = self.delivery.judge_copy(&self.store, copy).await;
        let judged = judged.expect("judged");
        let kept = shadow::keep(
            &self.store,
            shadow::Judged {
                at_unix_ms: AT,
                size: (judged.above.len() + text.len()) as u64,
                server_version: "0.1.0",
                sender: None,
                client: None,
                findings: &judged.findings,
                refusal: judged.refusal,
                withheld: judged.withheld,
                verdicts: judged.verdicts,
                said: &judged.said,
            },
            Read::chain(Cursor::new(judged.above), Cursor::new(text.to_vec())),
        );
        let shadow::Kept::InTheSample(id) = kept.await.expect("counted") else {
            panic!("it is kept");
        };
        let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
        MessageId::from_allocated(id)
    }

    /// The page of a message of the sample, for who labels it.
    async fn page_of_sample(&self, id: MessageId) -> ContentUrl {
        let host = DomainName::parse(HOST).expect("a name");
        let reads = SampleReads::new(Arc::clone(&self.store), self.clock.clone(), host);
        let reader = SampleReader {
            actor: system(),
            session: 1,
        };
        let id = i64::try_from(id.allocated().get()).expect("small");
        reads.page(&reader, id).await.expect("signed")
    }

    async fn end_the_shadow_mode(&self) {
        let origin = tabellarius_types::actor::Origin::System;
        let batch = tabellarius_store::Batch::new(system(), origin, AT);
        let ended = shadow::end(&self.store, batch, AT, false).await;
        assert!(ended.expect("ended").files_left.is_none());
    }
}

/// A message of the sample is shown as the mail of an account is, its page and its
/// pictures, but for who may frame it. No account has it.
#[tokio::test]
async fn a_message_of_the_sample_is_read_as_mail_is() {
    let stage = Stage::new("sampled").await;
    let letter = letter(b"pdf");
    let id = stage.sample(&letter).await;
    let urls = stage.urls();
    let page = stage.page_of_sample(id).await;
    let reads = stage.store.read(DatabaseName::Global, |connection| {
        connection.query_row(
            "SELECT count(*) FROM audit_entries WHERE action = 'shadow.sample.read'",
            [],
            |row| row.get::<_, i64>(0),
        )
    });
    assert_eq!(reads.await.expect("read"), 1, "nobody gets a page unseen");
    let mail = stage.deliver(&letter).await;
    let of_mail = stage.get(stage.page(&mail).as_str()).await;
    let shown = stage.get(page.as_str()).await;
    assert_eq!(shown.status(), StatusCode::OK);
    assert_protected(&shown);
    let mut headers = shown.headers().clone();
    let policy = text(&headers, "content-security-policy").to_owned();
    let mail_host = "frame-ancestors https://mail.example.com;";
    let [one, other] = ADMIN_PORTS.map(|port| format!("http://127.0.0.1:{port}"));
    let admin = format!("frame-ancestors {one} {other};");
    assert!(policy.contains(&admin), "{policy}");
    let policy = policy.replace(&admin, mail_host).parse().expect("a value");
    headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    // The page that frames it learns that it came, which a refusal does not say.
    let told = headers.remove("timing-allow-origin").expect("an origin");
    assert_eq!(told, format!("{one}, {other}"));
    assert_eq!(&headers, of_mail.headers());
    let shown = String::from_utf8(read(shown).await).expect("text");
    let picture = shown.split("src=\"").nth(1).expect("a picture");
    let picture = picture.split('"').next().expect("its URL");
    let picture = stage.ask(Method::GET, picture, Some("image")).await;
    assert_eq!(picture.status(), StatusCode::OK);
    assert_eq!(text(picture.headers(), "content-type"), "image/png");

    // An account and the sample do not have each other's messages.
    let other = stage.sample(b"Subject: other\r\n\r\nThe text.\r\n").await;
    let missed = urls.page(stage.user, other, CONTENT_URL_LIFE);
    let missed = stage.get(missed.expect("signed").as_str()).await;
    assert!(!missed.headers().contains_key("timing-allow-origin"));
    assert_refused(missed, StatusCode::NOT_FOUND).await;
}

/// The end of the mode is the end of all that shows its sample, what is under way
/// included, and no fault of the server.
#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_the_shadow_mode_ends_what_shows_its_sample() {
    let (captured, _guard) = capture();
    let stage = Stage::new("unsampled").await;
    let long = stage.sample(&long_text()).await;
    let mut short = b"Content-Type: text/plain\r\n\r\n".to_vec();
    short.resize(CONTENT_PAGE_IN_MEMORY_BYTES - 1_000, b'a');
    let short = stage.sample(&short).await;
    let urls = [
        stage.page_of_sample(long).await,
        stage.page_of_sample(short).await,
    ];
    let mut held = Vec::new();
    for url in &urls {
        let mut response = stage.get(url.as_str()).await;
        next(&mut response).await.expect("more").expect("read");
        held.push(response);
    }
    stage.end_the_shadow_mode().await;
    for url in &urls {
        let gone = stage.get(url.as_str()).await;
        assert_refused(gone, StatusCode::NOT_FOUND).await;
    }
    // Another mode does not have them go on.
    stage.sample(b"Subject: new\r\n\r\nThe text.\r\n").await;
    for mut response in held {
        assert!(matches!(next(&mut response).await, Some(Err(_))));
        assert!(next(&mut response).await.is_none());
    }
    assert!(!captured.text().contains("ERROR"), "{}", captured.text());
}

/// A connection serves the content for the content host alone, and refuses
/// the rest as every answer of that host is given.
#[tokio::test]
async fn no_other_name_serves_the_content() {
    let stage = Stage::new("hosts").await;
    let message = stage.deliver(&letter(b"pdf")).await;
    let web = SecureWeb::new(stage.directory.hosts(), Arc::new(|_: &DomainName| None))
        .with_content(stage.content.clone());
    let url = stage.download(&message, Some(PDF));
    let path = url.as_str().strip_prefix(&format!("https://{HOST}"));
    let path = path.expect("its path");
    let ask = async |handshake: &str, hosts: &[&str]| {
        let mut request = Request::builder().uri(path);
        for host in hosts {
            request = request.header(header::HOST, *host);
        }
        let request = request.body(Body::empty()).expect("a request");
        let router = web.after_handshake(Some(handshake), CLIENT);
        router.oneshot(request).await.expect("answered")
    };
    let response = ask(HOST, &[HOST]).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_protected(&response);
    assert_eq!(read(response).await, b"pdf");

    let mail_host = "mail.example.com";
    let misdirected = StatusCode::MISDIRECTED_REQUEST;
    assert_refused(ask(HOST, &[mail_host]).await, misdirected).await;
    assert_refused(ask(HOST, &[]).await, StatusCode::BAD_REQUEST).await;
    let twice = ask(HOST, &[HOST, HOST]).await;
    assert_refused(twice, StatusCode::BAD_REQUEST).await;
    for (handshake, host, status) in [
        (mail_host, HOST, misdirected),
        (mail_host, mail_host, StatusCode::NOT_FOUND),
        ("mta-sts.example.org", HOST, misdirected),
    ] {
        let response = ask(handshake, &[host]).await;
        assert_eq!(response.status(), status, "{handshake} {host}");
    }

    // Under another name, that one alone.
    let hosts = HostSet::new(DomainName::parse(mail_host).expect("a name"));
    let other = DomainName::parse("usercontent.example.net").expect("a name");
    let hosts = hosts.expect("short").with_content_host(other);
    let hosts = tokio::sync::watch::Sender::new(Arc::new(hosts.expect("free")));
    let web = SecureWeb::new(hosts.subscribe(), Arc::new(|_: &DomainName| None))
        .with_content(stage.content.clone());
    for (host, status) in [
        ("usercontent.example.net", StatusCode::OK),
        (HOST, misdirected),
    ] {
        let request = Request::builder().uri(path).header(header::HOST, host);
        let request = request.body(Body::empty()).expect("a request");
        let router = web.after_handshake(Some(host), CLIENT);
        let response = router.oneshot(request).await.expect("answered");
        assert_eq!(response.status(), status, "{host}");
    }
}

/// Names what the process of [`child`] does, on the files it is given.
const CHILD_VARIABLE: &str = "TABELLARIUS_CONTENT_TEST_CHILD";
const ROOT_VARIABLE: &str = "TABELLARIUS_CONTENT_TEST_ROOT";
const SERVES: &str = "serves until it is killed";
const MEASURES: &str = "measures its memory";

/// Not a test: the process the tests below start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the child process of the other tests; does nothing by itself"]
async fn child() {
    let Some(role) = std::env::var_os(CHILD_VARIABLE) else {
        return;
    };
    let root = std::env::var_os(ROOT_VARIABLE).expect("the files");
    let mut stage = Stage::on(root.into()).await;
    if role == MEASURES {
        return measure(&mut stage).await;
    }
    let message = stage.deliver(&letter(&file_of_the_child())).await;
    println!();
    for url in [
        stage.page(&message),
        stage.image(&message, PICTURE),
        stage.download(&message, Some(PDF)),
        stage.download(&message, None),
    ] {
        let read = read(stage.get_as_shown(url.as_str()).await).await;
        println!("{} {}", url.as_str(), STANDARD.encode(read));
    }
    println!("{SERVES}");
    std::future::pending().await
}

fn file_of_the_child() -> Vec<u8> {
    Rng(3).text(200_000)
}

fn child_command(root: &std::path::Path, role: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("this executable"));
    command
        .args([
            "--exact",
            "content_tests::child",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_VARIABLE, role)
        .env(ROOT_VARIABLE, root);
    command
}

/// The same URL gives the same bytes after a kill: neither what it opens nor
/// the pages are kept in memory alone.
#[tokio::test]
async fn a_url_gives_the_same_bytes_after_a_kill() {
    let name = format!("tabellarius-content-kill-{}", std::process::id());
    let root = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&root);
    let mut child = child_command(&root, SERVES)
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut lines = BufReader::new(child.stdout.take().expect("piped")).lines();
    let mut given = Vec::new();
    loop {
        let line = lines.next().expect("it goes on").expect("read");
        if line == SERVES {
            break;
        }
        if let Some((url, bytes)) = line.split_once(' ')
            && url.starts_with("https://")
        {
            let bytes = STANDARD.decode(bytes).expect("base64");
            given.push((url.to_owned(), bytes));
        }
    }
    child.kill().expect("killed");
    child.wait().expect("ended");

    let stage = Stage::on(root).await;
    assert_eq!(given.len(), 4);
    for (url, before) in &given {
        assert!(!before.is_empty());
        let response = stage.get_as_shown(url).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(read(response).await == *before, "other bytes");
    }
    assert!(given[2].1 == file_of_the_child());
}

/// The most private memory this process had since it was last asked, and what
/// it has now.
fn peak_and_now() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let of = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
        1_024 * kib.expect("a size").trim().parse::<u64>().expect("KiB")
    };
    let read = (of("VmHWM:"), of("VmRSS:"));
    let mut clear = std::fs::File::options()
        .write(true)
        .open("/proc/self/clear_refs")
        .expect("Linux");
    // Resets the peak (proc_pid_clear_refs(5)).
    clear.write_all(b"5").expect("reset");
    read
}

/// What the process that measures says of what is more than it may be.
const TOO_MUCH: &str = "more was taken than there may be";

#[track_caller]
fn assert_at_most(taken: u64, most: u64) {
    if taken > most {
        println!("{TOO_MUCH}: {taken}, not {most}");
    }
    assert!(taken <= most, "{taken}");
}

/// The worst file and the worst pages, read slowly, in a process that does
/// nothing else.
async fn measure(stage: &mut Stage) {
    let mut largest = Rng(5).text(MESSAGE_SIZE_MAX_DEFAULT_BYTES);
    let head = b"Subject: s\r\n\r\n";
    largest.splice(..head.len(), *head);
    let size = largest.len();
    let message = stage.deliver(&largest).await;
    drop(largest);
    // What the store and the runtime take once and for all.
    let url = stage.download(&message, None);
    let small = stage.deliver(&letter(b"pdf")).await;
    read(stage.get(stage.page(&small).as_str()).await).await;
    drop(stage.get(url.as_str()).await);

    let (_, before) = peak_and_now();
    let mut response = stage.get(url.as_str()).await;
    let mut length = 0;
    while let Some(piece) = next(&mut response).await {
        length += piece.expect("read").len();
    }
    assert_eq!(length, size);
    let (peak, _) = peak_and_now();
    let taken = peak.saturating_sub(before);
    println!("a file of {size} bytes takes {taken}");
    // The allocator of glibc keeps some pages of each thread of the pool.
    assert_at_most(taken, 8 * CONTENT_FILE_BYTES);

    let watched = stage.watch();
    let sources: [(&str, &[u8]); 4] = [
        ("text/html", b"<b><i><p>a"),
        ("text/html", b"<style>.a{color:red}</style><p class=a>x"),
        ("text/plain; charset=gb18030", b"\x81\x30\x81\x30"),
        ("text/plain", b"&"),
    ];
    let sizes = [HTML_SOURCE_MAX_BYTES, HTML_SOURCE_MAX_BYTES / 32];
    for (size, (kind, pattern)) in sizes
        .into_iter()
        .flat_map(|size| sources.map(|source| (size, source)))
    {
        let mut body = format!("Content-Type: {kind}\r\n\r\n").into_bytes();
        body.extend(pattern.iter().cycle().take(size));
        let message = stage.deliver(&body).await;
        peak_and_now();
        let (_, before) = peak_and_now();
        let response = stage.get(stage.page(&message).as_str()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let (peak, _) = peak_and_now();
        let taken = peak.saturating_sub(before);
        let (share, asked) = *watched.told().asked.last().expect("asked");
        assert_eq!(share, Share::Making);
        println!("a page of {size} bytes of {kind} takes {taken} of {asked}");
        assert!(asked <= CONTENT_PAGE_BYTES, "{kind}: {asked}");
        assert_at_most(taken, asked);
        assert!(!read(response).await.is_empty());
    }
}

#[test]
fn the_largest_file_and_the_worst_pages_stay_in_their_memory() {
    let (mut is_success, mut told) = measured();
    // On a busy machine the threads of the pool take turns otherwise, and more of
    // them have pages of the allocator. An answer that takes too much does so in each
    // process.
    for _ in 0..3 {
        if is_success || !told.contains(TOO_MUCH) {
            break;
        }
        (is_success, told) = measured();
    }
    assert!(is_success, "{told}");
    assert!(told.contains("a page of"), "nothing was measured: {told}");
}

/// Whether a process that measures had nothing against it, and what it told.
fn measured() -> (bool, String) {
    let name = format!("tabellarius-content-memory-{}", std::process::id());
    let root = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&root);
    let mut child = child_command(&root, MEASURES)
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut told = String::new();
    let mut output = child.stdout.take().expect("piped");
    output.read_to_string(&mut told).expect("read");
    let status = child.wait().expect("ended");
    let _ = std::fs::remove_dir_all(&root);
    println!("{told}");
    (status.success(), told)
}

/// The longest page that is kept in memory, and the next one.
#[tokio::test]
async fn a_page_is_in_memory_up_to_a_length() {
    let stage = Stage::new("bound").await;
    let mut size = CONTENT_PAGE_IN_MEMORY_BYTES / 2;
    // What is around the text is known from a first page.
    for wanted in [None, Some(0), Some(1)] {
        let mut message = b"Content-Type: text/plain\r\n\r\n".to_vec();
        message.resize(message.len() + size, b'a');
        let message = stage.deliver(&message).await;
        let response = stage.get(stage.page(&message).as_str()).await;
        let length = text(response.headers(), "content-length").parse::<usize>();
        let length = length.expect("a number");
        let spool = std::fs::read_dir(stage.root.join("data").join("spool"));
        let files = spool.expect("listed").count();
        if let Some(over) = wanted {
            assert_eq!(length, CONTENT_PAGE_IN_MEMORY_BYTES + over);
            assert_eq!(files, over);
        }
        assert_eq!(read(response).await.len(), length);
        stage.is_idle().await;
        let next = wanted.map_or(0, |over| over + 1);
        size = size + CONTENT_PAGE_IN_MEMORY_BYTES + next - length;
    }
}

/// A long page that finds no room on the disk is asked for again later. The log
/// says that of the disk, and still says what is damaged.
#[tokio::test]
async fn a_full_disk_is_no_damage() {
    let Some(small) = std::env::var_os("TABELLARIUS_SMALL_FS").map(PathBuf::from) else {
        let required = ["TABELLARIUS_REQUIRE_SMALL_FS", "CI"].map(std::env::var_os);
        assert!(required == [None, None], "TABELLARIUS_SMALL_FS is not set");
        eprintln!("skipped: scripts/check.sh runs this test");
        return;
    };
    let (captured, _guard) = capture();
    let root = small.join(format!("content-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let stage = Stage::on(root).await;
    let long = stage.deliver(&long_text()).await;
    let short = stage.deliver(&letter(b"pdf")).await;
    let filler = small.join(format!("content-filler-{}", std::process::id()));
    let mut file = std::fs::File::create(&filler).expect("created");
    for block in [64 * 1024, 512, 1] {
        while file.write_all(&vec![0x5a; block]).is_ok() {}
    }
    let faults = |what: &str| captured.text().matches(what).count();
    for _ in 0..2 {
        let response = stage.get(stage.page(&long).as_str()).await;
        assert_eq!(text(response.headers(), "retry-after"), "5");
        assert_refused(response, StatusCode::SERVICE_UNAVAILABLE).await;
    }
    assert_eq!(faults("the disk has no room for the pages"), 1);
    for url in [stage.page(&short), stage.download(&long, None)] {
        assert_eq!(stage.get(url.as_str()).await.status(), StatusCode::OK);
    }
    // Emptied, not only removed: a process that another test starts has the
    // file open for a moment.
    file.set_len(0).expect("space back");
    std::fs::remove_file(&filler).expect("removed");
    let response = stage.get(stage.page(&long).as_str()).await;
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    assert_eq!(faults("the content of a message cannot be read"), 0);
    for blob in stage.blobs() {
        std::fs::remove_file(blob).expect("removed");
    }
    let response = stage.get(stage.page(&long).as_str()).await;
    assert_refused(response, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert_eq!(faults("the content of a message cannot be read"), 1);
}

/// A layer of the spam filter that never answers, so takes all of its time.
struct Silent<const SECOND: bool>;

impl<const SECOND: bool> ServerLayer for Silent<SECOND> {
    const NAME: &'static str = if SECOND { "silent-2" } else { "silent-1" };
    const TIME: Duration = SPAM_LAYER_TIME_MAX;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        std::future::pending().await
    }
}

/// Mail that keeps coming.
#[derive(Clone, Copy, Debug)]
struct Flood {
    senders: usize,
    /// The bytes of each message.
    size: usize,
    /// Whether the filter takes all the time it has for each.
    is_judged: bool,
}

/// Asks for a page and a file for `time` beside `flood`. Each is served, and the
/// mail goes on.
async fn read_beside(flood: Flood, time: Duration) {
    let label = format!("flood-{}-{}-{}", flood.senders, flood.size, flood.is_judged);
    let mut stage = Stage::new(&label).await;
    let message = stage.deliver(&letter(b"pdf")).await;
    if flood.is_judged {
        let layers = Layers::none()
            .then_server(ServerRound::new().with(Silent::<false>))
            .then_server(ServerRound::new().with(Silent::<true>));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let delivery = Delivery::with_filter(stage.clock.clone(), filter, Arc::new(()));
        stage.delivery = Arc::new(delivery);
        let hosts = stage.directory.hosts().borrow().clone();
        let (store, site) = (Arc::clone(&stage.store), Arc::new(stage.site()));
        stage.content = Content::new(store, stage.clock.clone(), &hosts, &[], site);
    }
    let sink = stage.other("sink").await;
    let stage = Arc::new(stage);
    let mut body = b"Subject: s\r\n\r\n".to_vec();
    body.extend(Rng(9).text(flood.size));
    let body = Arc::new(body);
    let stored = Arc::new(AtomicUsize::new(0));
    let senders: Vec<_> = (0..flood.senders)
        .map(|_| {
            let (stage, body, stored) =
                (Arc::clone(&stage), Arc::clone(&body), Arc::clone(&stored));
            tokio::spawn(async move {
                loop {
                    let bytes = std::io::Cursor::new(Vec::clone(&body));
                    let message = if flood.is_judged {
                        let client = OriginalClient::default();
                        let from = ReturnPath::null();
                        IncomingMessage::mail(&from, &[], client, AT, body.len(), bytes)
                    } else {
                        IncomingMessage::import(AT, body.len(), bytes)
                    };
                    let to = [Recipient {
                        account: sink,
                        tag: None,
                    }];
                    let delivered =
                        stage
                            .delivery
                            .deliver(&stage.store, &stage.directory, message, &to);
                    delivered.await.expect("delivered");
                    stored.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (page, file) = (stage.page(&message), stage.download(&message, Some(PDF)));
    let ask = async |url: &ContentUrl| {
        let (mut served, mut refused) = (0, 0);
        let asks = async {
            loop {
                match stage.get(url.as_str()).await.status() {
                    StatusCode::OK => served += 1,
                    status => {
                        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                        refused += 1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        };
        let _ = tokio::time::timeout(time, asks).await;
        (served, refused)
    };
    let (pages, files) = tokio::join!(ask(&page), ask(&file));
    let mails = stored.load(Ordering::Relaxed);
    for sender in &senders {
        sender.abort();
    }
    for sender in senders {
        let _ = sender.await;
    }
    println!(
        "{flood:?}: served and refused: pages {pages:?}, files {files:?}; {mails} messages stored"
    );
    assert!(pages.0 > 1 && files.0 > 1, "{flood:?}");
    assert_eq!((pages.1, files.1), (0, 0), "{flood:?}");
    assert!(mails > 0, "{flood:?}");
}

/// Large messages come one after the other: a page has its turn among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_opens_while_large_mail_keeps_coming() {
    let flood = Flood {
        senders: 3,
        size: 20_000_000,
        is_judged: false,
    };
    read_beside(flood, Duration::from_secs(8)).await;
}

/// The same with more of the mail that may come, judged for as long as the
/// filter allows or not at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes some minutes: scripts/check.sh burst runs it"]
async fn what_is_read_is_served_whatever_mail_keeps_coming() {
    const LARGEST: usize = MESSAGE_SIZE_MAX_DEFAULT_BYTES - 100_000;
    for (is_judged, senders, size) in [
        (false, 1, LARGEST),
        (false, 2, LARGEST),
        (false, 3, 20_000_000),
        (false, 5, 1_000_000),
        (false, 20, 1_000_000),
        (false, 20, 400_000),
        (true, 1, LARGEST),
        (true, 2, LARGEST),
        (true, 5, 20_000_000),
        (true, 20, 1_000_000),
        (true, 40, 1_000_000),
        (true, 20, 400_000),
        (true, 20, 280_000),
        (true, 60, 280_000),
        (true, 100, 280_000),
        (true, 100, 1_000),
    ] {
        let flood = Flood {
            senders,
            size,
            is_judged,
        };
        read_beside(flood, Duration::from_secs(25)).await;
    }
}

/// The order of the body is the one its page follows.
#[tokio::test]
async fn the_page_shows_the_parts_of_the_body() {
    let stage = Stage::new("body").await;
    let part = |head: &str, body: &str| format!("{head}\r\n\r\n{body}").into_bytes();
    let message = multipart(
        "mixed",
        &[
            part("Content-Type: text/plain", "first & last"),
            part("Content-Type: text/plain; name=a.txt", "of a file"),
            part("Content-Type: text/html", "<b>second</b>"),
        ],
    );
    let message = stage.deliver(&message).await;
    let stored = stage.store.message(stage.user, message.id).await;
    let parts = stored.expect("read").expect("there").fields.details.parts;
    assert_eq!(shown_parts(&parts), [1, 3]);
    let page = read(stage.get(stage.page(&message).as_str()).await).await;
    let page = String::from_utf8(page).expect("UTF-8");
    assert!(page.find("first &amp; last") < page.find("<b>second</b>"));
    assert!(page.contains("<b>second</b>") && !page.contains("of a file"));
    assert_eq!(stage.clock.now_unix_ms(), AT);
}
