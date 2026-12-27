//! The answers of the Content origin.

use std::fmt::Display;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tabellarius_crypto::BlobId;
use tabellarius_mime::{Decoding, GifFrames, PictureHeader, PictureType};
use tabellarius_spam::shadow;
use tabellarius_store::{MessageDetails, PartContent, ShadowMark, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::host::HostSet;
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::limits::{
    CONTENT_ANSWER_TIMEOUT, CONTENT_FAULT_LOG_INTERVAL, CONTENT_FILE_BYTES,
    CONTENT_FILE_START_BYTES, CONTENT_IMAGE_PIXELS_MAX, CONTENT_PAGE_CLEANED_IN,
    CONTENT_PAGE_IN_MEMORY_BYTES, CONTENT_PAGE_READ_MIN, CONTENT_PIECE_BYTES, CONTENT_WAIT,
    IMAGE_HEADER_MAX_BYTES, WEB_CONNECTION_LIFE, time_over_the_slowest_link,
};
use tabellarius_types::origin::WebOrigin;
use tokio::time::timeout;

use crate::disposition::attachment;
use crate::files::{AnswerMemory, FileBody, Reader, Source, Watch};
use crate::page::{self, Subject};
use crate::reads::{Blob, decoding, look_at};
use crate::shares::{Share, Shares, Site};
use crate::token::{self, Object, Principal, Purpose, SCOPE};
use crate::urls::ContentUrls;

/// How long a browser is told to wait before it asks again.
const RETRY_AFTER: HeaderValue = HeaderValue::from_static("5");

const FETCH_DEST: HeaderName = HeaderName::from_static("sec-fetch-dest");
const RESOURCE_POLICY: HeaderName = HeaderName::from_static("cross-origin-resource-policy");
/// What has a browser say to an origin that a page it frames came: a frame loads
/// all the same when its host cannot be reached.
const TIMING: HeaderName = HeaderName::from_static("timing-allow-origin");
const SAME_ORIGIN: HeaderValue = HeaderValue::from_static("same-origin");

/// The policy of what is no page: should a browser show it as one, it does
/// nothing.
const FILE_POLICY: HeaderValue = HeaderValue::from_static("default-src 'none'; sandbox");

/// A year, for this name alone: what is below it is not of this server.
const TRANSPORT_SECURITY: HeaderValue = HeaderValue::from_static("max-age=31536000");

/// How long an answer may take to be sent: whoever serves its connection cuts it
/// after that, and not before, though the longest life of the connection ends.
/// It is an extension of the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentWithin(pub Duration);

/// Serves what the signed URLs name, and refuses every other request.
#[derive(Clone)]
pub struct Content(Arc<Inner>);

struct Inner {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    site: Arc<dyn Site>,
    urls: ContentUrls,
    /// That of a page of an account, whose pictures and frame are of these hosts.
    page_policy: HeaderValue,
    /// That of a page of the sample, whose frame is of an admin origin.
    sample_policy: HeaderValue,
    /// The admin origins, when there are any.
    admin: Option<HeaderValue>,
    shares: Shares,
    /// The last message whose bytes were missed, and when.
    fault: Mutex<Option<(MessageId, Duration)>>,
    /// When the log had last that the disk has no room.
    full: Mutex<Option<Duration>>,
}

/// Why a request is refused. The answer has no body: whoever has no right to
/// an object learns nothing of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// The URL is none of this server, or its time is over.
    Forbidden,
    /// What it names is gone.
    Gone,
    /// It is no picture that is shown.
    NoPicture,
    /// Its bytes cannot be read.
    Damaged,
    /// Too much is asked for at once.
    Busy,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Forbidden => StatusCode::FORBIDDEN.into_response(),
            Self::Gone => StatusCode::NOT_FOUND.into_response(),
            Self::NoPicture => StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response(),
            Self::Damaged => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            Self::Busy => {
                let retry = [(header::RETRY_AFTER, RETRY_AFTER)];
                (StatusCode::SERVICE_UNAVAILABLE, retry).into_response()
            }
        }
    }
}

/// `response` as every answer of the Content origin is, those the server gives
/// before it knows what is asked for included: kept nowhere, telling nobody
/// where it was, read as what it says it is, and without a body when it is a
/// refusal.
pub fn protected(response: Response) -> Response {
    let (mut head, mut body) = response.into_parts();
    if head.status.is_client_error() || head.status.is_server_error() {
        body = Body::empty();
        head.headers.remove(header::CONTENT_TYPE);
        head.headers.remove(header::CONTENT_LENGTH);
    }
    for (name, value) in [
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (header::STRICT_TRANSPORT_SECURITY, TRANSPORT_SECURITY),
    ] {
        head.headers.insert(name, value);
    }
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, FILE_POLICY),
        (RESOURCE_POLICY, SAME_ORIGIN),
    ] {
        head.headers.entry(name).or_insert(value);
    }
    Response::from_parts(head, body)
}

impl Content {
    /// The one of a server, for the names of `hosts`: the pages may be framed
    /// by its web host, which is the mail host, and by nothing else. Those of the
    /// sample of the Shadow mode may be by the origins `admin` alone, and by nothing
    /// when there are none.
    pub fn new(
        store: Arc<Store>,
        clock: Arc<dyn Clock>,
        hosts: &HostSet,
        admin: &[WebOrigin],
        site: Arc<dyn Site>,
    ) -> Self {
        // `'self'` would be the origin of the page, and a page in a sandbox has
        // none of its own: browsers do not agree on what it matches.
        let policy = |framed_by: &str| {
            let policy = format!(
                "default-src 'none'; img-src https://{}; style-src 'unsafe-inline'; \
                 base-uri 'none'; form-action 'none'; frame-ancestors {framed_by}; \
                 sandbox allow-popups allow-popups-to-escape-sandbox",
                hosts.content_host(),
            );
            // The name of a host is letters, digits, hyphens and dots.
            HeaderValue::try_from(policy).unwrap_or(FILE_POLICY)
        };
        let admin: Vec<_> = admin.iter().map(WebOrigin::as_str).collect();
        let framed_by = if admin.is_empty() {
            "'none'".to_owned()
        } else {
            admin.join(" ")
        };
        let told = HeaderValue::try_from(admin.join(", ")).ok();
        let urls = ContentUrls::new(
            Arc::clone(&store),
            Arc::clone(&clock),
            hosts.content_host().clone(),
        );
        Self(Arc::new(Inner {
            store,
            clock,
            site,
            urls,
            page_policy: policy(&format!("https://{}", hosts.mail_host())),
            sample_policy: policy(&framed_by),
            admin: told.filter(|_| !admin.is_empty()),
            shares: Shares::default(),
            fault: Mutex::new(None),
            full: Mutex::new(None),
        }))
    }

    /// The answer to `request`, whose host is the content host. It has the
    /// headers of [`protected`].
    pub async fn answer(&self, request: Request) -> Response {
        let method = request.method();
        if method != Method::GET && method != Method::HEAD {
            let allow = [(header::ALLOW, "GET,HEAD")];
            return protected((StatusCode::METHOD_NOT_ALLOWED, allow).into_response());
        }
        let is_head = method == Method::HEAD;
        let answered = timeout(
            CONTENT_ANSWER_TIMEOUT,
            self.0.answer(request.uri().path(), request.headers()),
        );
        let answered = answered.await.unwrap_or(Err(Refusal::Busy));
        let mut response = protected(answered.unwrap_or_else(Refusal::into_response));
        if is_head {
            *response.body_mut() = Body::empty();
        }
        response
    }
}

/// A message that is served.
struct Shown {
    blob: BlobId,
    size: u64,
    details: MessageDetails,
    /// The sample it is in, for one of the Shadow mode.
    sample: Option<ShadowMark>,
}

/// Watches the sending of a message.
struct Sending {
    inner: Arc<Inner>,
    principal: Principal,
    message: MessageId,
    /// [`Shown::sample`].
    sample: Option<ShadowMark>,
}

impl Sending {
    /// Whether the message was in a sample that was destroyed since, though
    /// another one may be there. A page is sent from what was made of it, so
    /// nothing but this tells.
    fn is_destroyed(&self) -> bool {
        self.sample.is_some() && self.inner.store.shadow_mark() != self.sample
    }
}

impl Watch for Sending {
    fn may_go_on(&self) -> bool {
        self.inner.may_read(self.principal) && !self.is_destroyed()
    }

    fn failed(&self, error: &StoreError) {
        if !self.is_destroyed() {
            self.inner.failed(self.message, error);
        }
    }
}

impl Inner {
    async fn answer(
        self: &Arc<Self>,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<Response, Refusal> {
        let token = path.strip_prefix('/').ok_or(Refusal::Forbidden)?;
        let is_signed = |generation, signed: &[u8], tag: &[u8]| {
            let key = self.store.url_key(generation, SCOPE);
            key.is_ok_and(|key| key.verify(signed, tag).is_ok())
        };
        let opened = token::open(token, self.clock.now_unix_ms(), is_signed);
        let (object, expires_at) = opened.ok_or(Refusal::Forbidden)?;
        if !self.may_read(object.principal) {
            return Err(Refusal::Forbidden);
        }
        match object.purpose {
            Purpose::Page => {
                // As the page of a window, it would show what a User wrote to
                // themself under the name of the server. A browser too old to
                // say where it opens a page is refused too.
                let is_framed = headers
                    .get(FETCH_DEST)
                    .is_some_and(|dest| dest.as_bytes() == b"iframe");
                if !is_framed {
                    return Err(Refusal::Forbidden);
                }
                self.page(&object, expires_at).await
            }
            Purpose::Image => {
                // A window would show it under the name of the server too.
                let is_shown = headers
                    .get(FETCH_DEST)
                    .is_none_or(|dest| dest.as_bytes() == b"image");
                if !is_shown {
                    return Err(Refusal::Forbidden);
                }
                self.file(&object).await
            }
            Purpose::Download => self.file(&object).await,
        }
    }

    /// Whether the messages of `principal` may be read now. Those of the sample
    /// may as long as it is there: its URLs are signed for an Administrator.
    fn may_read(&self, principal: Principal) -> bool {
        match principal {
            Principal::Account(account) => self.site.may_read(account),
            Principal::ShadowSample => true,
        }
    }

    async fn message(&self, principal: Principal, message: MessageId) -> Result<Shown, Refusal> {
        let found = match principal {
            Principal::Account(account) => {
                let found = self.store.message(account, message).await;
                found.map(|found| {
                    found.map(|found| Shown {
                        blob: found.blob,
                        size: found.size,
                        details: found.fields.details,
                        sample: None,
                    })
                })
            }
            Principal::ShadowSample => self.sampled(message).await,
        };
        let found = found
            .map_err(|error| self.failed(message, &error))?
            .ok_or(Refusal::Gone)?;
        // It may have waited for its turn since that was asked.
        if !self.may_read(principal) {
            return Err(Refusal::Forbidden);
        }
        Ok(found)
    }

    /// The message of the sample of the Shadow mode, if it is there. One whose
    /// details this build cannot read counts as gone.
    async fn sampled(&self, message: MessageId) -> Result<Option<Shown>, StoreError> {
        let Ok(id) = i64::try_from(message.allocated().get()) else {
            return Ok(None);
        };
        let found = match shadow::message(&self.store, id).await {
            Ok(found) => found,
            Err(StoreError::NoShadowSample) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(found.and_then(|found| {
            let known = found.verdict.ok()?;
            Some(Shown {
                blob: found.blob.parse().ok()?,
                size: known.length,
                details: known.said,
                sample: Some(self.store.shadow_mark()?),
            })
        }))
    }

    /// The refusal for `error`, which the reading of `message` met.
    fn failed(&self, message: MessageId, error: &StoreError) -> Refusal {
        let now = self.clock.monotonic();
        if error.is_disk_full() {
            // No message is damaged, and the next one meets the same.
            let mut last = self.full.lock().unwrap_or_else(PoisonError::into_inner);
            if last.is_none_or(|at| now.saturating_sub(at) >= CONTENT_FAULT_LOG_INTERVAL) {
                *last = Some(now);
                tracing::error!(
                    "the disk has no room for the pages of messages: {}",
                    Causes(error)
                );
            }
            return Refusal::Busy;
        }
        // What is missed for one message is often missed again at once.
        let mut last = self.fault.lock().unwrap_or_else(PoisonError::into_inner);
        let is_told = last.is_some_and(|(told, at)| {
            told == message && now.saturating_sub(at) < CONTENT_FAULT_LOG_INTERVAL
        });
        if !is_told {
            *last = Some((message, now));
            tracing::error!(
                message_id = %message,
                "the content of a message cannot be read: {}",
                Causes(error)
            );
        }
        Refusal::Damaged
    }

    /// The refusal for `error`, which the bytes of `message` met: it may have
    /// been destroyed since its row was read.
    async fn missed(
        &self,
        principal: Principal,
        message: MessageId,
        error: &StoreError,
    ) -> Refusal {
        if matches!(error, StoreError::NoShadowSample) {
            return Refusal::Gone;
        }
        if error.is_blob_lost()
            && let Err(refusal) = self.message(principal, message).await
        {
            return refusal;
        }
        self.failed(message, error)
    }

    async fn page(self: &Arc<Self>, object: &Object, expires_at: i64) -> Result<Response, Refusal> {
        let principal = object.principal;
        // What the reader holds comes first, and what makes the page last: that
        // one never waits for a reader.
        let places = timeout(CONTENT_WAIT, async {
            let memory = self.places(principal).await.ok_or(Refusal::Busy)?;
            let page = self.shares.page(principal).await.ok_or(Refusal::Busy)?;
            let message = self.message(principal, object.message).await?;
            let needed = page::memory_of(&message.details);
            drop(message);
            memory.is_started();
            let making = self.site.memory(Share::Making, needed).await;
            Ok((memory, (making.ok_or(Refusal::Busy)?, page)))
        });
        let (memory, making) = places.await.unwrap_or(Err(Refusal::Busy))?;
        // It may be gone by now.
        let message = self.message(principal, object.message).await?;
        let signer = self.urls.signer();
        let signer = signer.map_err(|error| self.failed(object.message, &error))?;
        let id = object.message;
        let details = message.details;
        let clock = Arc::clone(&self.clock);
        let made = look_at(
            &self.store,
            principal,
            (message.blob, message.size),
            making,
            move |bytes, making| {
                let subject = Subject {
                    principal,
                    message: id,
                    details: &details,
                    expires_at,
                };
                let ends_at = clock.monotonic() + CONTENT_PAGE_CLEANED_IN;
                let mut is_in_time = || clock.monotonic() < ends_at;
                let page = page::make(&subject, &signer, &mut Blob(bytes), &mut is_in_time)?;
                Ok((page, making))
            },
        );
        let (page, making) = match made.await {
            Ok(made) => made,
            Err(error) => return Err(self.missed(principal, id, &error).await),
        };
        let length = page.len();
        let page = if length <= CONTENT_PAGE_IN_MEMORY_BYTES {
            let page = page.pieces.concat();
            drop(making);
            Source::Made(page.into(), memory)
        } else {
            let spool = self.store.spool();
            let (kept, making) = match spool.keep_in_a_file(page.pieces, making).await {
                Ok(kept) => kept,
                Err(error) => return Err(self.failed(id, &error)),
            };
            drop(making);
            Source::Page(kept.reader(), memory)
        };
        let watch = Sending {
            inner: Arc::clone(self),
            principal,
            message: id,
            sample: message.sample,
        };
        let body = FileBody::of_a_page(page, length as u64, watch);

        let mut response = Response::new(Body::new(body));
        let headers = response.headers_mut();
        let html = HeaderValue::from_static("text/html; charset=utf-8");
        headers.insert(header::CONTENT_TYPE, html);
        headers.insert(header::CONTENT_LENGTH, length.into());
        let (policy, told) = match principal {
            Principal::Account(_) => (&self.page_policy, None),
            Principal::ShadowSample => (&self.sample_policy, self.admin.clone()),
        };
        headers.insert(header::CONTENT_SECURITY_POLICY, policy.clone());
        if let Some(admin) = told {
            headers.insert(TIMING, admin);
        }
        headers.insert(
            header::X_DNS_PREFETCH_CONTROL,
            HeaderValue::from_static("off"),
        );
        let time = CONTENT_PAGE_READ_MIN + time_over_the_slowest_link(length as u64);
        response.extensions_mut().insert(SentWithin(time));
        Ok(response)
    }

    /// Waits for the places of an answer to `principal`, and for the memory it
    /// is sent from.
    async fn places(&self, principal: Principal) -> Option<Arc<AnswerMemory>> {
        const MOST: u64 = CONTENT_FILE_BYTES + CONTENT_FILE_START_BYTES;
        let answer = self.shares.answer(principal).await?;
        let sent = self.shares.sent(principal).await?;
        let memory = self.site.memory(Share::Sent, MOST).await?;
        Some(Arc::new(AnswerMemory::new(memory, sent, answer)))
    }

    async fn file(self: &Arc<Self>, object: &Object) -> Result<Response, Refusal> {
        let (principal, id) = (object.principal, object.message);
        let memory = timeout(CONTENT_WAIT, self.places(principal));
        let memory = memory.await.ok().flatten().ok_or(Refusal::Busy)?;
        let message = self.message(principal, id).await?;
        let is_image = object.purpose == Purpose::Image;
        let named = File::of(&message, object.part).ok_or(Refusal::Gone)?;
        let mut reader = Reader {
            store: Arc::clone(&self.store),
            principal,
            blob: message.blob,
            size: message.size,
            decoding: named.decoding,
            memory,
        };
        let sample = message.sample;
        let first = match reader.read(CONTENT_PIECE_BYTES).await {
            Ok(first) => first,
            Err(error) => return Err(self.missed(principal, id, &error).await),
        };
        let picture = if is_image {
            let picture = self.picture(&first, &reader).await;
            match picture {
                Ok(picture) => Some(picture.ok_or(Refusal::NoPicture)?),
                Err(error) => return Err(self.missed(principal, id, &error).await),
            }
        } else {
            None
        };

        let is_gif = picture.is_some_and(|picture| picture.kind == PictureType::Gif);
        let watch = Sending {
            inner: Arc::clone(self),
            principal,
            message: id,
            sample,
        };
        let body = FileBody::of_a_part(first, reader, named.length, is_gif, watch);
        let mut response = Response::new(Body::new(body));
        let headers = response.headers_mut();
        if let Some(length) = named.length {
            headers.insert(header::CONTENT_LENGTH, length.into());
        }
        let media_type = match picture {
            // A page in a sandbox is of no origin, so its pictures are of
            // another one than itself.
            Some(picture) => {
                let anybody = HeaderValue::from_static("cross-origin");
                headers.insert(RESOURCE_POLICY, anybody);
                picture.kind.media_type()
            }
            None => {
                // Its bytes are letters of ASCII.
                if let Ok(attached) = HeaderValue::try_from(attachment(named.name.as_deref())) {
                    headers.insert(header::CONTENT_DISPOSITION, attached);
                }
                "application/octet-stream"
            }
        };
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
        // A small one has the life of any connection.
        let time = time_over_the_slowest_link(named.stored).max(WEB_CONNECTION_LIFE);
        response.extensions_mut().insert(SentWithin(time));
        Ok(response)
    }

    /// What the picture that starts with `first` says of itself, when it is one
    /// that is shown. What is read to know it is not kept.
    async fn picture(
        &self,
        first: &[u8],
        reader: &Reader,
    ) -> Result<Option<PictureHeader>, StoreError> {
        // The frames of the first bytes, before anything is sent. The body looks
        // at those that follow.
        let kind = PictureType::of(first);
        if kind == Some(PictureType::Gif) {
            let mut frames = GifFrames::default();
            frames.read(first);
            if frames.pixels() > CONTENT_IMAGE_PIXELS_MAX {
                return Ok(None);
            }
        }
        let mut header = PictureHeader::read(first);
        let may_say_more = header.is_some_and(|header| header.size.is_none());
        if may_say_more && first.len() == CONTENT_PIECE_BYTES {
            let mut start = first.to_vec();
            let more = IMAGE_HEADER_MAX_BYTES - start.len();
            start.extend(reader.clone().read(more).await?);
            header = PictureHeader::read(&start);
        }
        let is_shown = |header: &PictureHeader| {
            header
                .pixels()
                .is_some_and(|pixels| pixels <= CONTENT_IMAGE_PIXELS_MAX)
        };
        Ok(header.filter(is_shown))
    }
}

/// What a URL names of a message.
struct File {
    decoding: Decoding,
    /// Its bytes in the blob.
    stored: u64,
    /// Its bytes once decoded, when that is known before.
    length: Option<u64>,
    name: Option<String>,
}

impl File {
    /// The part of `message` at the place `part`, or all of it. `None` when
    /// there is no such part, or when it is several others.
    fn of(message: &Shown, part: Option<u32>) -> Option<Self> {
        /// A message has no name of its own.
        const MESSAGE: &str = "message.eml";
        let Some(place) = part else {
            return Some(Self {
                decoding: Decoding::raw(0..message.size),
                stored: message.size,
                length: Some(message.size),
                name: Some(MESSAGE.to_owned()),
            });
        };
        let part = message.details.parts.get(place as usize)?;
        if part.content == PartContent::Multipart {
            return None;
        }
        let decoding = decoding(part)?;
        let stored = part.body.end.saturating_sub(part.body.start);
        let name = part.file_name.clone();
        let is_message = part.content == PartContent::Message;
        Some(Self {
            decoding,
            stored,
            length: (decoding == Decoding::raw(part.body.clone())).then_some(stored),
            name: name.or_else(|| is_message.then(|| MESSAGE.to_owned())),
        })
    }
}

/// An error with those it comes from.
struct Causes<'x>(&'x StoreError);

impl Display for Causes<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)?;
        let mut source = std::error::Error::source(self.0);
        while let Some(cause) = source {
            write!(formatter, ": {cause}")?;
            source = cause.source();
        }
        Ok(())
    }
}
