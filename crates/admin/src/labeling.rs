//! The view in which the sample of the Shadow mode is labeled.
//!
//! Its routes are not those of [`router`](crate::router): a browser asks for them,
//! on the admin listener, with the session that a link of the command line opened
//! ([`Labelings`]). They are behind the guard of [`GuardedRoutes`].
//!
//! No id of a message, sender or subject is in an address, which a log, a history
//! or a title would have: they are in bodies alone. And no answer about a message
//! without a label says, or lets anybody guess, what the filter decided of it.

use std::num::ParseIntError;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Json;
use axum::extract::{Extension, FromRequest, FromRequestParts, Path, Request, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, NotRecorded, Target};
use tabellarius_auth::{LabelingSession, Labelings, Unavailable, page_nonce};
use tabellarius_content::{NotShown, SampleReader, SampleReads};
use tabellarius_http::{GuardedRoutes, Pages, RouteClass, problem, problem_with};
use tabellarius_spam::shadow::{self, Label, Relabel, Sampled, SampledVerdict, Waits};
use tabellarius_store::{AddressGroup, PartContent, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{SHADOW_PROOF_LABELS, SHADOW_PROOF_SPAM, SHADOW_SAMPLE_PER_PAGE};
use tabellarius_types::origin::WebOrigin;

use crate::activation::SecretText;
use crate::domains::Body;
use crate::failure::{Refused, store_failure};
use crate::principal::actor;
use crate::shadow::ShadowFound;
use crate::spam::Verdict;
use crate::{Admin, LocalPeer};

/// The path of the view on the admin origin. The token of the link comes after it
/// as a fragment, which a browser sends to nobody.
pub const LABELING_PATH: &str = "/shadow";

/// The command that makes a link, for whoever has none that works.
const COMMAND: &str = "tabellarius admin shadow label";

/// The prefix has a browser refuse the cookie from any other host, and for a part
/// of this one.
const COOKIE_NAME: &str = "__Host-tabellarius-labeling";

const CLEAR_SITE_DATA: HeaderName = HeaderName::from_static("clear-site-data");

/// The member of a problem that says which one it is, where the view does something
/// about it.
pub const PROBLEM_CODE: &str = "code";
/// The [`PROBLEM_CODE`] of a mode that ended, with its sample.
pub const MODE_ENDED: &str = "mode_ended";
/// The [`PROBLEM_CODE`] of a message that left the sample.
pub const MESSAGE_GONE: &str = "message_gone";
/// The [`PROBLEM_CODE`] of a decision that is asked for before the label.
pub const NOT_LABELED: &str = "not_labeled";

/// The port that `ssh` has on the computer of an Administrator, where nobody binds
/// one below 1024 without being its root.
const TUNNEL_PORT: u16 = 8725;

/// Whether any user of the host can listen on `port`, as Linux has it by default.
/// Whoever did while the server was down may have left a service worker in the
/// browser that came then, and it would answer the next link in the place of the
/// server: an origin of loopback is one that a browser takes them from.
pub const fn any_user_can_take(port: u16) -> bool {
    port >= 1024
}

/// Where a browser finds the view.
#[derive(Clone, Debug)]
pub struct ViewAddress {
    /// The port of its listener, on 127.0.0.1.
    pub port: u16,
    /// The origin of its pages when they are behind a proxy, and the only one then.
    pub behind: Option<WebOrigin>,
    /// Whether its listener is open. While it is not, something else may have its
    /// port, and would be sent the token of a link.
    pub is_open: Arc<AtomicBool>,
}

impl ViewAddress {
    /// The origin of its pages, for a browser that reaches the listener itself or
    /// the proxy.
    fn origin(&self) -> WebOrigin {
        let own = || WebOrigin::loopback(self.port);
        self.behind.clone().unwrap_or_else(own)
    }

    /// The port that leads to the listener from another computer, by `ssh`. No
    /// proxy needs one.
    fn tunnel_port(&self) -> Option<u16> {
        let port = if any_user_can_take(self.port) {
            self.port
        } else {
            TUNNEL_PORT
        };
        self.behind.is_none().then_some(port)
    }

    /// Every origin that a browser may have the pages from.
    pub fn origins(&self) -> Vec<WebOrigin> {
        let mut origins = vec![self.origin()];
        let tunnel = self.tunnel_port().filter(|port| *port != self.port);
        origins.extend(tunnel.map(WebOrigin::loopback));
        origins
    }
}

/// The labeling of the sample: the session, and what is shown in it.
pub struct Labeling {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    sessions: Labelings,
    reads: SampleReads,
    content_host: DomainName,
    /// None when no listener is to serve the view.
    address: Option<ViewAddress>,
    /// The pages of the view: none in a build that has none.
    pages: Option<&'static Pages>,
}

impl Labeling {
    /// The one of a server whose messages are shown on `content_host`.
    pub fn new(
        store: Arc<Store>,
        clock: Arc<dyn Clock>,
        content_host: DomainName,
        address: Option<ViewAddress>,
        pages: Option<&'static Pages>,
    ) -> Result<Self, Unavailable> {
        Ok(Self {
            sessions: Labelings::new(Arc::clone(&clock))?,
            reads: SampleReads::new(Arc::clone(&store), Arc::clone(&clock), content_host.clone()),
            store,
            clock,
            content_host,
            address,
            pages,
        })
    }

    /// The routes of the view, for a listener that is reached as `origins`.
    pub fn routes(self: &Arc<Self>, origins: Vec<WebOrigin>) -> GuardedRoutes<Arc<Self>> {
        use RouteClass::{PreSession, Public, Session};
        let labeling = Arc::clone(self);
        let find = move |headers: &HeaderMap, extensions: &mut Extensions| {
            extensions.insert(labeling.session(headers)?);
            Ok(())
        };
        GuardedRoutes::new(origins, Arc::new(find))
            .get(LABELING_PATH, Public, shell)
            .get("/assets/{name}", Public, asset)
            .post("/shadow/session", PreSession, open)
            .get("/shadow/session", Session, session)
            .post("/shadow/activity", Session, activity)
            .post("/shadow/next", Session, next)
            .post("/shadow/message", Session, message)
            .post("/shadow/labels", Session, labels)
            .post("/shadow/week", Session, week)
            .post("/shadow/details", Session, details)
            .post("/shadow/differences", Session, differences)
            .post("/shadow/report", Session, report)
            .get("/shadow/weeks", Session, weeks)
    }

    /// The session of a request with `headers`, or the refusal.
    fn session(&self, headers: &HeaderMap) -> Result<LabelingSession, Response> {
        let session = token_of(headers).and_then(|token| self.sessions.session(token));
        let session = session.ok_or_else(no_session)?;
        // It stays until nobody asks any more, for each answer to say why.
        if self.store.shadow_mark().as_ref() != Some(&session.sample) {
            return Err(mode_ended());
        }
        Ok(session)
    }

    async fn progress(&self) -> Result<ProgressView, StoreError> {
        let progress = shadow::progress(&self.store).await?;
        Ok(ProgressView {
            labeled: progress.labeled,
            labels_needed: SHADOW_PROOF_LABELS,
            spam: progress.spam,
            spam_needed: SHADOW_PROOF_SPAM,
        })
    }

    /// The messages `ids`, once the audit log has that `gesture` reads them. One
    /// that is not in the sample is not among them, and nobody read it.
    async fn read(
        &self,
        gesture: &Gesture,
        ids: &[i64],
    ) -> Result<Vec<(Sampled, SampledVerdict)>, Response> {
        let mut found = Vec::with_capacity(ids.len());
        for id in ids {
            let message = shadow::message(&self.store, *id).await;
            let message = message.map_err(|error| failed(&error, NOT_READ))?;
            if let Some(message) = message {
                let verdict = message.verdict.map_err(|error| {
                    tracing::error!(
                        error = &error as &dyn std::error::Error,
                        "what is kept of a message of the sample cannot be read"
                    );
                    problem(StatusCode::INTERNAL_SERVER_ERROR, Some(NOT_READ))
                })?;
                found.push((message.sampled, verdict));
            }
        }
        let there: Vec<_> = found.iter().map(|(message, _)| message.id).collect();
        let recorded = self.reads.record(&gesture.reader, &there).await;
        recorded.map_err(|why| not_shown(&why))?;
        Ok(found)
    }
}

const NOT_RECORDED: &str = "the audit log did not record the reading, so nothing is shown";
const NOT_READ: &str = "the message cannot be read";
const NOT_LISTED: &str = "the sample cannot be read";

fn coded(status: StatusCode, code: &str, detail: &str) -> Response {
    let member = (PROBLEM_CODE.to_owned(), code.into());
    problem_with(status, Some(detail), [member].into_iter().collect())
}

fn no_session() -> Response {
    let detail = format!("the session is over: `{COMMAND}` opens another one");
    problem(StatusCode::UNAUTHORIZED, Some(&detail))
}

fn mode_ended() -> Response {
    let detail = "the Shadow mode ended, and its sample is destroyed: \
                  `tabellarius admin shadow report` shows what is kept of it";
    coded(StatusCode::NOT_FOUND, MODE_ENDED, detail)
}

/// The answer to a request that the sample failed with `error`.
fn failed(error: &StoreError, what: &str) -> Response {
    if matches!(error, StoreError::NoShadowSample) {
        return mode_ended();
    }
    store_failure(error, what)
}

/// The answer when nothing may be shown.
fn not_shown(why: &NotShown) -> Response {
    match why {
        NotShown::NotRecorded(NotRecorded(error)) => store_failure(error, NOT_RECORDED),
        NotShown::NotSigned(error) => failed(error, NOT_READ),
        NotShown::NoMessage => gone(),
    }
}

fn gone() -> Response {
    let detail = "the message left the sample, whose room is limited";
    coded(StatusCode::NOT_FOUND, MESSAGE_GONE, detail)
}

/// The token of the session a request with `headers` shows.
fn token_of(headers: &HeaderMap) -> Option<&str> {
    let mut cookies = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='));
    cookies
        .find(|(name, _)| *name == COOKIE_NAME)
        .map(|(_, token)| token)
}

/// Something somebody did in the view, which has the session go on. Asking for a
/// page does not.
struct Gesture {
    session: LabelingSession,
    reader: SampleReader,
}

impl FromRequestParts<Arc<Labeling>> for Gesture {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        labeling: &Arc<Labeling>,
    ) -> Result<Self, Response> {
        // The guard found it, or the route has another class.
        let session = parts.extensions.get::<LabelingSession>();
        let session = session.and_then(|session| labeling.sessions.used(session.number));
        let session = session.ok_or_else(no_session)?;
        let actor = acting(&session, &parts.headers)?;
        Ok(Self {
            reader: SampleReader {
                actor,
                session: session.number,
            },
            session,
        })
    }
}

/// A gesture and what it asks for, once all of that came: the session or the mode
/// may have ended while it did.
struct Asked<T>(Gesture, T);

impl<T: serde::de::DeserializeOwned + Send> FromRequest<Arc<Labeling>> for Asked<T> {
    type Rejection = Response;

    async fn from_request(request: Request, labeling: &Arc<Labeling>) -> Result<Self, Response> {
        let (mut parts, body) = request.into_parts();
        let whole = Request::from_parts(parts.clone(), body);
        let Body(asked) = Body::from_request(whole, labeling)
            .await
            .map_err(IntoResponse::into_response)?;
        parts.extensions.insert(labeling.session(&parts.headers)?);
        let gesture = Gesture::from_request_parts(&mut parts, labeling).await?;
        Ok(Self(gesture, asked))
    }
}

fn acting(session: &LabelingSession, headers: &HeaderMap) -> Result<Actor, Response> {
    actor(session.principal, headers, None)
        .map_err(|why| problem(StatusCode::UNPROCESSABLE_ENTITY, Some(&why)))
}

/// The link that opens the view. No other answer ever holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelingLinkMade {
    /// The link, which works once: for a browser of the host itself when there is
    /// a [`Tunnel`].
    pub url: SecretText,
    /// When it stops working (UTC Unix milliseconds).
    pub expires_at_unix_ms: i64,
    /// What a browser on another computer needs to reach it, when the view is
    /// served on the loopback address alone.
    pub tunnel: Option<Tunnel>,
    /// What will not work, in words.
    pub warnings: Vec<String>,
}

/// A forwarded port. The two may differ, and the origin of the pages has the one
/// of the browser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tunnel {
    /// The port of the listener, on the server.
    pub port: u16,
    /// The port on the computer of the browser.
    pub local_port: u16,
    /// The name of the server.
    pub mail_host: String,
    /// The link for a browser that comes through it.
    pub url: SecretText,
}

/// The body that asks for a [`LabelingLinkMade`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelingLinkRequest {}

/// Makes a link, for the command line. It says first what would keep it from
/// working.
pub(crate) async fn make_link(
    LocalPeer(principal): LocalPeer,
    State(admin): State<Arc<Admin>>,
    Body(LabelingLinkRequest {}): Body<LabelingLinkRequest>,
) -> Response {
    let labeling = &admin.labeling;
    let refused = |detail: &str| problem(StatusCode::CONFLICT, Some(detail));
    let Some(address) = &labeling.address else {
        return refused(
            "no listener serves the view: add one with the protocol `admin` to the bootstrap \
             file, on 127.0.0.1, and restart the server",
        );
    };
    if !address.is_open.load(Ordering::Acquire) {
        return refused(
            "the listener of the view is not open, which the log of the server explains: \
             something else may have its port. The server tries again by itself",
        );
    }
    if labeling.pages.is_none() {
        return refused(
            "this build has no pages: it was compiled without the web interface, which the \
             packages have",
        );
    }
    // It opens the sample too, which has a mark from then on.
    match shadow::span(&admin.store).await {
        Ok(_) => {}
        Err(StoreError::NoShadowSample) => {
            return problem(
                StatusCode::NOT_FOUND,
                Some("the Shadow mode has no sample, so there is nothing to label"),
            );
        }
        Err(error) => return store_failure(&error, NOT_LISTED),
    }
    let Some(sample) = admin.store.shadow_mark() else {
        return refused("the Shadow mode ended meanwhile");
    };
    let link = match labeling.sessions.issue(principal, sample) {
        Ok(link) => link,
        Err(error) => return unavailable(&error),
    };
    let mut warnings = Vec::new();
    let host = &labeling.content_host;
    let groups = admin.certificates.groups();
    let is_covered = groups.iter().any(|(_, group)| {
        let certificate = group.certificate.as_ref();
        certificate.is_some_and(|certificate| {
            !certificate.expired && certificate.names.iter().any(|name| name == host.as_str())
        })
    });
    if !is_covered {
        warnings.push(format!(
            "no certificate covers {host}, which shows the text of the messages: a browser will \
             show none of it"
        ));
    }
    if any_user_can_take(address.port) {
        warnings.push(format!(
            "any user of this host can take port {} while the server is down, and leave in a \
             browser that comes then what reads the messages later: have the listener `admin` \
             on a port below 1024, such as the 325 of the packaged file",
            address.port
        ));
    }
    let snapshot = admin.directory.snapshot();
    let at = |origin: WebOrigin| format!("{origin}{LABELING_PATH}#{}", link.token()).into();
    Json(LabelingLinkMade {
        url: at(address.origin()),
        expires_at_unix_ms: link.expires_at_unix_ms,
        tunnel: address.tunnel_port().map(|local_port| Tunnel {
            port: address.port,
            local_port,
            mail_host: snapshot.hosts().mail_host().to_string(),
            url: at(WebOrigin::loopback(local_port)),
        }),
        warnings,
    })
    .into_response()
}

fn unavailable(error: &Unavailable) -> Response {
    tracing::error!(
        error = error as &dyn std::error::Error,
        "no session can be opened to label the sample"
    );
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        Some("no random bytes can be had; the log of the server says why"),
    )
}

async fn shell(State(labeling): State<Arc<Labeling>>) -> Response {
    let Some(pages) = labeling.pages else {
        return problem(StatusCode::NOT_FOUND, Some("this build has no pages"));
    };
    match page_nonce() {
        Ok(nonce) => pages.shell(&nonce, &labeling.content_host),
        Err(error) => unavailable(&error),
    }
}

async fn asset(
    State(labeling): State<Arc<Labeling>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    match labeling.pages {
        Some(pages) => pages.file(&name, &headers),
        None => problem(StatusCode::NOT_FOUND, None),
    }
}

/// The body that opens a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redemption {
    /// The token of a link.
    pub token: SecretText,
}

async fn open(
    State(labeling): State<Arc<Labeling>>,
    headers: HeaderMap,
    Body(Redemption { token }): Body<Redemption>,
) -> Response {
    // One answer for all, or it would tell which token was one.
    let refused = || {
        let detail = format!("this link does not work any more: `{COMMAND}` makes another one");
        problem(StatusCode::FORBIDDEN, Some(&detail))
    };
    let opened = match labeling.sessions.redeem(token.expose()) {
        Ok(Some(opened)) => opened,
        Ok(None) => return refused(),
        Err(error) => return unavailable(&error),
    };
    let session = &opened.session;
    if labeling.store.shadow_mark().as_ref() != Some(&session.sample) {
        labeling.sessions.end(session.number);
        return refused();
    }
    let actor = match acting(session, &headers) {
        Ok(actor) => actor,
        Err(refusal) => return refusal,
    };
    let recorded = tabellarius_audit::record(
        &labeling.store,
        actor,
        Origin::Administrator,
        labeling.clock.now_unix_ms(),
        Action::ShadowLabelingOpen,
        Target::ShadowSample,
    );
    if let Err(NotRecorded(error)) = recorded.await {
        labeling.sessions.end(session.number);
        let what = "the audit log did not record the use of the link, so nothing is opened";
        return store_failure(&error, what);
    }
    let cookie = format!(
        "{COOKIE_NAME}={}; Secure; HttpOnly; SameSite=Strict; Path=/",
        opened.token()
    );
    let Ok(mut cookie) = HeaderValue::try_from(cookie) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, None);
    };
    cookie.set_sensitive(true);
    // What another server left there while it had the port goes, in the browsers
    // that do as asked. A second line only: a service worker may hide this.
    let nothing_kept = HeaderValue::from_static("\"cache\", \"storage\"");
    let headers = [(SET_COOKIE, cookie), (CLEAR_SITE_DATA, nothing_kept)];
    (StatusCode::NO_CONTENT, headers).into_response()
}

/// How long the session lasts, for the view to say so in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionView {
    /// The milliseconds until it ends if nothing is done.
    pub idle_left_ms: u64,
    /// The milliseconds until it ends whatever is done.
    pub left_ms: u64,
}

impl From<&LabelingSession> for SessionView {
    fn from(session: &LabelingSession) -> Self {
        let ms = |left: std::time::Duration| u64::try_from(left.as_millis()).unwrap_or(u64::MAX);
        Self {
            idle_left_ms: ms(session.idle_left),
            left_ms: ms(session.left),
        }
    }
}

async fn session(Extension(session): Extension<LabelingSession>) -> Json<SessionView> {
    Json((&session).into())
}

async fn activity(gesture: Gesture) -> Json<SessionView> {
    Json((&gesture.session).into())
}

/// How far the labeling is, and how far it has to go.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressView {
    /// The labels.
    pub labeled: u64,
    /// How many show something of the filter.
    pub labels_needed: u64,
    /// Those that say spam.
    pub spam: u64,
    /// How many of these do.
    pub spam_needed: u64,
}

/// The id of a message in the sample. It is an order of nothing. It is text on the
/// way, since a browser rounds the larger numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct SampleId(pub i64);

impl From<SampleId> for String {
    fn from(id: SampleId) -> Self {
        id.0.to_string()
    }
}

impl TryFrom<String> for SampleId {
    type Error = ParseIntError;

    fn try_from(text: String) -> Result<Self, ParseIntError> {
        text.parse().map(Self)
    }
}

/// The body that asks for what follows a message: a [`NextView`], or a
/// [`DifferencesView`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct After {
    /// The message; none for the beginning.
    pub after: Option<SampleId>,
}

/// The next message to label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextView {
    /// Its id; none when each has a label.
    pub message: Option<SampleId>,
    /// How far the labeling is.
    pub progress: ProgressView,
}

async fn next(
    State(labeling): State<Arc<Labeling>>,
    Asked(_, After { after }): Asked<After>,
) -> Response {
    let next = async {
        Ok(NextView {
            message: shadow::next_to_label(&labeling.store, after.map(|id| id.0))
                .await?
                .map(SampleId),
            progress: labeling.progress().await?,
        })
    };
    match next.await {
        Ok(next) => Json(next).into_response(),
        Err(error) => failed(&error, NOT_LISTED),
    }
}

/// The body that names a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhichSampled {
    /// Its id in the sample.
    pub message: SampleId,
}

/// Somebody a message names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrespondentView {
    /// The name, as the sender wrote it.
    pub name: Option<String>,
    /// The address, as the sender wrote it.
    pub address: Option<String>,
}

/// A file of a message. It is named, and never offered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileView {
    /// Its name, as the sender wrote it.
    pub name: Option<String>,
    /// Its media type, as the sender wrote it.
    pub media_type: String,
}

/// A message to label. Nothing here tells what the filter decided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageView {
    /// Its id in the sample.
    pub message: SampleId,
    /// When its copy came (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// Whom it says it is from.
    pub from: Vec<CorrespondentView>,
    /// The address it was sent from; none when that was empty.
    pub envelope_sender: Option<String>,
    /// Everybody it was for, by address.
    pub recipients: Vec<String>,
    /// Its subject.
    pub subject: String,
    /// The first words of its text.
    pub preview: String,
    /// Its files.
    pub files: Vec<FileView>,
    /// The address of its text, for a frame.
    pub frame: String,
    /// The name of its label, when it has one.
    pub label: Option<String>,
}

fn correspondents(groups: Vec<AddressGroup>) -> Vec<CorrespondentView> {
    let members = groups.into_iter().flat_map(|group| group.members);
    members
        .map(|member| CorrespondentView {
            name: member.name,
            address: member.address,
        })
        .collect()
}

async fn message(
    State(labeling): State<Arc<Labeling>>,
    Asked(
        gesture,
        WhichSampled {
            message: SampleId(id),
        },
    ): Asked<WhichSampled>,
) -> Response {
    let found = match labeling.read(&gesture, &[id]).await {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let Some((message, known)) = found.into_iter().next() else {
        return gone();
    };
    let frame = match labeling.reads.page(&gesture.reader, id).await {
        Ok(frame) => frame,
        Err(why) => return not_shown(&why),
    };
    // Before it is shown: from then on it was.
    match shadow::opened(&labeling.store, id).await {
        Ok(true) => {}
        Ok(false) => return gone(),
        Err(error) => return failed(&error, NOT_READ),
    }
    let recipients = known.verdicts.into_iter();
    let mut recipients: Vec<_> = recipients.flat_map(|verdict| verdict.recipients).collect();
    // They are kept by what was decided for them.
    recipients.sort_unstable();
    let parts = known.said.parts.into_iter();
    let files = parts.filter(|part| {
        let is_attached = part.disposition.as_deref() == Some("attachment");
        part.content != PartContent::Multipart && (part.file_name.is_some() || is_attached)
    });
    Json(MessageView {
        message: SampleId(id),
        received_at_unix_ms: message.at_unix_ms,
        from: correspondents(known.said.from),
        envelope_sender: known.sender,
        recipients,
        subject: known.said.subject,
        preview: known.said.preview,
        files: files
            .map(|part| FileView {
                media_type: format!("{}/{}", part.media_type, part.media_subtype),
                name: part.file_name,
            })
            .collect(),
        frame: frame.as_str().to_owned(),
        label: message.label.map(|label| label.name().to_owned()),
    })
    .into_response()
}

/// The body that labels messages, all at once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    /// Each message with its label, [`SHADOW_SAMPLE_PER_PAGE`] at most: those that
    /// are on the screen of whoever labels them.
    pub labels: Vec<LabelChange>,
}

/// The label of one message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelChange {
    /// The id of the message.
    pub message: SampleId,
    /// The name of the one it has, as far as the page knows; none when it has none.
    /// Another one is not replaced: whoever gave it is told of nothing.
    pub before: Option<String>,
    /// The name of its [`Label`]; none to take it away.
    pub label: Option<String>,
}

/// What became of labels: they are on the disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Labeled {
    /// The messages that left the sample meanwhile, and have no label.
    pub gone: Vec<SampleId>,
    /// Those that were given another label meanwhile, in another window. It stays.
    pub changed: Vec<LabelNow>,
    /// How far the labeling is now.
    pub progress: ProgressView,
}

/// The label a message has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelNow {
    /// The id of the message.
    pub message: SampleId,
    /// The name of its [`Label`]; none when it was taken away.
    pub label: Option<String>,
}

async fn labels(
    State(labeling): State<Arc<Labeling>>,
    Asked(_, Labels { labels }): Asked<Labels>,
) -> Result<Response, Refused> {
    let refused = |why: String| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why);
    if labels.len() > SHADOW_SAMPLE_PER_PAGE {
        return Err(refused(format!(
            "at most {SHADOW_SAMPLE_PER_PAGE} messages are labeled at once"
        )));
    }
    let named = |label: Option<String>| {
        let label = label.map(|name| {
            Label::from_name(&name)
                .ok_or_else(|| refused(format!("no label is `{}`", name.escape_debug())))
        });
        label.transpose()
    };
    let named = labels.into_iter().map(|change| {
        Ok(Relabel {
            id: change.message.0,
            before: named(change.before)?,
            label: named(change.label)?,
        })
    });
    let named = named.collect::<Result<Vec<_>, Refused>>()?;
    let labeled = async {
        let not = shadow::label_all(&labeling.store, named).await?;
        let changed = not.changed.into_iter().map(|(id, label)| LabelNow {
            message: SampleId(id),
            label: label.map(|label| label.name().to_owned()),
        });
        Ok(Labeled {
            gone: not.gone.into_iter().map(SampleId).collect(),
            changed: changed.collect(),
            progress: labeling.progress().await?,
        })
    };
    Ok(match labeled.await {
        Ok(labeled) => Json(labeled).into_response(),
        Err(error) => failed(&error, "the labels were not saved"),
    })
}

/// The body that asks for the messages of a week that have no label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhichWeek {
    /// When the week began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
}

/// The messages of a week that would have reached the Inbox of somebody, by
/// sender: those that come first in the draw. The list tells what the filter
/// decided, so it [waits](Waits).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeekView {
    /// The messages, none when each has a label.
    pub messages: Vec<RowView>,
    /// Why there is no list yet.
    pub waits: Option<Waits>,
}

/// A message in a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowView {
    /// Its id in the sample.
    pub message: SampleId,
    /// Whom it says it is from.
    pub from: Vec<CorrespondentView>,
    /// The address it was sent from; none when that was empty.
    pub envelope_sender: Option<String>,
    /// Its subject.
    pub subject: String,
    /// The first words of its text.
    pub preview: String,
}

impl RowView {
    fn new(message: &Sampled, known: &SampledVerdict) -> Self {
        Self {
            message: SampleId(message.id),
            from: correspondents(known.said.from.clone()),
            envelope_sender: known.sender.clone(),
            subject: known.said.subject.clone(),
            preview: known.said.preview.clone(),
        }
    }

    /// What has those of one sender together.
    fn sender(&self) -> String {
        let from = self.from.first().and_then(|from| from.address.as_deref());
        let sender = from.or(self.envelope_sender.as_deref());
        sender.unwrap_or_default().to_lowercase()
    }
}

async fn week(
    State(labeling): State<Arc<Labeling>>,
    Asked(gesture, WhichWeek { week_unix_ms }): Asked<WhichWeek>,
) -> Response {
    let now = labeling.clock.now_unix_ms();
    let left = match shadow::left_of_week(&labeling.store, week_unix_ms, now).await {
        Ok(left) => left,
        Err(error) => return failed(&error, NOT_LISTED),
    };
    match labeling.read(&gesture, &left.messages).await {
        Ok(found) => {
            let rows = found.iter();
            let mut messages: Vec<_> = rows
                .map(|(message, known)| RowView::new(message, known))
                .collect();
            messages.sort_by_cached_key(RowView::sender);
            Json(WeekView {
                messages,
                waits: left.waits,
            })
            .into_response()
        }
        Err(refusal) => refusal,
    }
}

/// What the filter decided of a message that has a label, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailsView {
    /// The id of the message.
    pub message: SampleId,
    /// The name of its label.
    pub label: Option<String>,
    /// What was decided, for the recipients of each account.
    pub verdicts: Vec<DecidedView>,
}

/// What the filter decided for some recipients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecidedView {
    /// The recipients.
    pub recipients: Vec<String>,
    /// The name of the [`Outcome`](tabellarius_spam::shadow::Outcome).
    pub outcome: String,
    /// Why.
    pub verdict: Verdict,
}

impl DetailsView {
    fn new(message: &Sampled, known: SampledVerdict) -> Self {
        let verdicts = known.verdicts.into_iter().map(|verdict| DecidedView {
            recipients: verdict.recipients,
            outcome: verdict.outcome.name().to_owned(),
            verdict: Ok(verdict.record).into(),
        });
        Self {
            message: SampleId(message.id),
            label: message.label.map(|label| label.name().to_owned()),
            verdicts: verdicts.collect(),
        }
    }
}

async fn details(
    State(labeling): State<Arc<Labeling>>,
    Asked(
        gesture,
        WhichSampled {
            message: SampleId(id),
        },
    ): Asked<WhichSampled>,
) -> Response {
    let found = match labeling.read(&gesture, &[id]).await {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let Some((message, known)) = found.into_iter().next() else {
        return gone();
    };
    match shadow::told(&labeling.store, vec![id]).await {
        Ok(not_labeled) if not_labeled.is_empty() => {
            Json(DetailsView::new(&message, known)).into_response()
        }
        Ok(_) => coded(
            StatusCode::CONFLICT,
            NOT_LABELED,
            "label the message first: whoever knows what the filter decided would agree with it",
        ),
        Err(error) => failed(&error, NOT_READ),
    }
}

/// Where the labels and the filter differ, in the weeks whose numbers are told.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferencesView {
    /// How many labels these weeks have, whatever they say.
    pub labeled: u64,
    /// Some of the messages, in the order they came.
    pub messages: Vec<DifferenceView>,
    /// What the next ones come after; none at the end.
    pub next: Option<SampleId>,
}

/// A message whose label is not what the filter decided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferenceView {
    /// The message.
    pub row: RowView,
    /// Its label, and what was decided.
    pub details: DetailsView,
}

/// The differences one answer has: each has the reasons of the filter with it.
const DIFFERENCES_PER_PAGE: usize = 20;

async fn differences(
    State(labeling): State<Arc<Labeling>>,
    Asked(gesture, After { after }): Asked<After>,
) -> Response {
    let now = labeling.clock.now_unix_ms();
    let ids = shadow::differences(&labeling.store, after.map(|id| id.0), now).await;
    let shadow::Differences {
        labeled,
        messages: mut ids,
    } = match ids {
        Ok(found) => found,
        Err(error) => return failed(&error, NOT_LISTED),
    };
    let has_more = ids.len() > DIFFERENCES_PER_PAGE;
    ids.truncate(DIFFERENCES_PER_PAGE);
    let next = ids.last().copied().filter(|_| has_more).map(SampleId);
    let found = match labeling.read(&gesture, &ids).await {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let not_labeled = match shadow::told(&labeling.store, ids).await {
        Ok(not_labeled) => not_labeled,
        Err(error) => return failed(&error, NOT_READ),
    };
    let messages = found
        .into_iter()
        .filter(|(message, _)| !not_labeled.contains(&message.id))
        .map(|(message, known)| DifferenceView {
            row: RowView::new(&message, &known),
            details: DetailsView::new(&message, known),
        });
    Json(DifferencesView {
        labeled,
        messages: messages.collect(),
        next,
    })
    .into_response()
}

/// A week that has messages without a label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeekLeftView {
    /// When the week began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// The messages without a label.
    pub messages: u64,
    /// Why there is no list of them yet.
    pub waits: Option<Waits>,
}

/// The weeks to choose from for a list, the oldest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeeksView {
    /// The weeks.
    pub weeks: Vec<WeekLeftView>,
}

async fn weeks(State(labeling): State<Arc<Labeling>>) -> Response {
    match shadow::weeks_left(&labeling.store, labeling.clock.now_unix_ms()).await {
        Ok(weeks) => {
            let weeks = weeks.into_iter().map(|week| WeekLeftView {
                week_unix_ms: week.week_unix_ms,
                messages: week.messages,
                waits: week.waits,
            });
            Json(WeeksView {
                weeks: weeks.collect(),
            })
            .into_response()
        }
        Err(error) => failed(&error, NOT_LISTED),
    }
}

/// It is no `GET`: the sample keeps that its numbers were shown.
async fn report(State(labeling): State<Arc<Labeling>>, _: Gesture) -> Response {
    match shadow::tell(&labeling.store, labeling.clock.now_unix_ms()).await {
        Ok(report) => Json(ShadowFound::from(report)).into_response(),
        Err(error) => failed(&error, NOT_LISTED),
    }
}
