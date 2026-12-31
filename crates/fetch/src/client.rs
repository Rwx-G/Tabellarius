//! One request to a URL from outside.

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{CONTENT_TYPE, HOST, LOCATION, USER_AGENT};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use tabellarius_dns::{Dns, LookupError};
use tabellarius_tls::{ClientTls, ConnectError, TrustAnchors, TrustAnchorsError};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    FETCH_ADDRESSES_MAX, FETCH_ANSWER_MAX_BYTES, FETCH_BODY_MAX_BYTES, FETCH_CONNECT_TIMEOUT,
    FETCH_HEADER_MAX_BYTES, FETCH_REDIRECTS_MAX, FETCH_TIME_MAX, FETCHES_AT_ONCE,
};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;

use crate::address::{PublicAddress, RefusedAddress};
use crate::bounded::{Bounded, is_exceeded};
use crate::url::{PORT, RefusedUrl, Url};

/// How the server names itself. A version would tell what it is open to.
const AGENT: &str = "Tabellarius";

pub(crate) type Pending<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Finds the addresses of a host.
pub(crate) type Lookup =
    Box<dyn Fn(DomainName) -> Pending<Result<Vec<IpAddr>, LookupError>> + Send + Sync>;

/// Connects to an address that was checked.
pub(crate) type Dial = Box<dyn Fn(PublicAddress) -> Pending<io::Result<TcpStream>> + Send + Sync>;

/// What is done with an answer that is a redirect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Redirects {
    /// It is a failure.
    Refused,
    /// The URL it leads to is asked, checked as the first one.
    Followed,
}

/// Why a URL gave nothing.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// Nothing is asked of it.
    #[error("the URL is refused: {0}")]
    Url(#[source] RefusedUrl),
    /// Nothing is asked of the one a redirect leads to.
    #[error("the URL of a redirect is refused: {0}")]
    Location(#[source] RefusedUrl),
    /// Its host has no address.
    #[error("the host {host}: {reason}")]
    NoAddress {
        /// The host.
        host: DomainName,
        /// Why.
        reason: LookupError,
    },
    /// An address of its host is refused.
    #[error("the host {host}: {refused}")]
    Address {
        /// The host.
        host: DomainName,
        /// Which, and why.
        refused: RefusedAddress,
    },
    /// No address of its host answers.
    #[error("cannot connect to {host}: {source}")]
    Connect {
        /// The host.
        host: DomainName,
        /// What the last address gave.
        #[source]
        source: io::Error,
    },
    /// There is no certification authority to trust.
    #[error(transparent)]
    Anchors(#[from] TrustAnchorsError),
    /// The handshake with its host failed.
    #[error("cannot connect to {host}: {source}")]
    Tls {
        /// The host.
        host: DomainName,
        /// Why.
        #[source]
        source: ConnectError,
    },
    /// The exchange broke off, or was not HTTP.
    #[error("the exchange failed: {0}")]
    Http(#[source] hyper::Error),
    /// The header of the answer is too long, or has too many fields.
    #[error(
        "the header of the answer is longer than {FETCH_HEADER_MAX_BYTES} bytes, or has too many fields"
    )]
    HeaderTooLong,
    /// The body of the answer is too long.
    #[error("the answer is longer than {FETCH_BODY_MAX_BYTES} bytes")]
    BodyTooLong,
    /// The answer is too long with all that frames and precedes it.
    #[error("the answer is longer than {FETCH_ANSWER_MAX_BYTES} bytes, all in all")]
    AnswerTooLong,
    /// The answer is a redirect, and the request follows none.
    #[error("the answer is a redirect, {0}, which is not followed")]
    Redirected(StatusCode),
    /// It leads from one redirect to the next.
    #[error("more than {FETCH_REDIRECTS_MAX} redirects")]
    TooManyRedirects,
    /// It took too long, all together.
    #[error("no whole answer within {} seconds", FETCH_TIME_MAX.as_secs())]
    TimedOut,
}

impl From<hyper::Error> for FetchError {
    fn from(error: hyper::Error) -> Self {
        if error.is_parse_too_large() {
            FetchError::HeaderTooLong
        } else if is_exceeded(&error) {
            FetchError::AnswerTooLong
        } else {
            FetchError::Http(error)
        }
    }
}

/// An answer that is no redirect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// Its status.
    pub status: StatusCode,
    /// The header `Content-Type`, when it is there and in ASCII.
    pub content_type: Option<String>,
    /// All of its body.
    pub body: Bytes,
}

/// The client.
pub struct Fetcher {
    pub(crate) lookup: Lookup,
    pub(crate) dial: Dial,
    pub(crate) tls: ClientTls,
    /// The file of trust anchors; none for those of the operating system.
    pub(crate) anchors_file: Option<PathBuf>,
    pub(crate) shared: Shared,
}

/// What the requests under way have in common.
pub(crate) struct Shared {
    turns: Semaphore,
    /// Read again once no request has them: the operating system updates them.
    anchors: Mutex<Weak<TrustAnchors>>,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            turns: Semaphore::new(FETCHES_AT_ONCE),
            anchors: Mutex::default(),
        }
    }
}

impl Fetcher {
    /// A client that finds the hosts through `dns` and connects through
    /// `tls`, with the trust anchors of the operating system.
    pub fn new(dns: Arc<Dns>, tls: ClientTls) -> Self {
        Self {
            lookup: Box::new(move |host| {
                let dns = Arc::clone(&dns);
                Box::pin(async move { dns.addresses(&host).await })
            }),
            dial: Box::new(|address| Box::pin(dial(address))),
            tls,
            anchors_file: None,
            shared: Shared::default(),
        }
    }

    /// What `url` answers to a GET. Its time begins with its turn: how many
    /// others there are says nothing of the host.
    pub async fn get(&self, url: &str, redirects: Redirects) -> Result<Reply, FetchError> {
        // Never closed.
        let _turn = self.shared.turns.acquire().await;
        timeout(FETCH_TIME_MAX, self.follow(url, redirects))
            .await
            .unwrap_or(Err(FetchError::TimedOut))
    }

    async fn follow(&self, url: &str, redirects: Redirects) -> Result<Reply, FetchError> {
        let mut url = Url::parse(url).map_err(FetchError::Url)?;
        let anchors = self.anchors().await?;
        for _ in 0..=FETCH_REDIRECTS_MAX {
            url = match self.ask(&url, &anchors).await? {
                Answer::Reply(reply) => return Ok(reply),
                Answer::Redirect(status, _) if redirects == Redirects::Refused => {
                    return Err(FetchError::Redirected(status));
                }
                Answer::Redirect(_, location) => {
                    url.redirected(&location).map_err(FetchError::Location)?
                }
            };
        }
        Err(FetchError::TooManyRedirects)
    }

    async fn anchors(&self) -> Result<Arc<TrustAnchors>, TrustAnchorsError> {
        let mut shared = self.shared.anchors.lock().await;
        if let Some(anchors) = shared.upgrade() {
            return Ok(anchors);
        }
        let anchors = match &self.anchors_file {
            Some(file) => TrustAnchors::read(file).await,
            None => TrustAnchors::of_system().await,
        };
        let anchors = Arc::new(anchors?);
        *shared = Arc::downgrade(&anchors);
        Ok(anchors)
    }

    async fn ask(&self, url: &Url, anchors: &TrustAnchors) -> Result<Answer, FetchError> {
        let host = &url.host;
        let stream = self.connect(host).await?;
        let connected = self.tls.connect(anchors, host.as_str(), stream).await;
        let stream = connected.map_err(|source| FetchError::Tls {
            host: host.clone(),
            source,
        })?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the one client for URLs from outside (AD-14)"
        )]
        let handshake = hyper::client::conn::http1::Builder::new()
            .max_buf_size(FETCH_HEADER_MAX_BYTES)
            .handshake(TokioIo::new(Bounded::new(stream, FETCH_ANSWER_MAX_BYTES)));
        let (mut sender, connection) = handshake.await?;
        let mut request = Request::new(String::new());
        *request.uri_mut() = url.path.clone().into();
        let headers = request.headers_mut();
        let named = host.as_str().parse();
        headers.insert(HOST, named.map_err(|_| FetchError::Url(RefusedUrl::Host))?);
        headers.insert(USER_AGENT, hyper::header::HeaderValue::from_static(AGENT));
        // The connection ends with the exchange.
        let mut exchange = std::pin::pin!(async {
            let (parts, body) = sender.send_request(request).await?.into_parts();
            if parts.status.is_redirection() {
                let location = parts.headers.get(LOCATION);
                let location = location.map_or_else(Vec::new, |url| url.as_bytes().to_vec());
                return Ok(Answer::Redirect(parts.status, location));
            }
            let content_type = parts.headers.get(CONTENT_TYPE);
            Ok(Answer::Reply(Reply {
                status: parts.status,
                content_type: content_type.and_then(|value| Some(value.to_str().ok()?.to_owned())),
                body: collect(body).await?,
            }))
        });
        let mut connection = std::pin::pin!(connection);
        tokio::select! {
            biased;
            answer = &mut exchange => answer,
            ended = &mut connection => {
                ended?;
                // What it received before it ended is still to be read.
                exchange.await
            }
        }
    }

    /// A connection to the first address of `host` that answers, of the first
    /// [`FETCH_ADDRESSES_MAX`], when none of all is refused.
    async fn connect(&self, host: &DomainName) -> Result<TcpStream, FetchError> {
        let found = (self.lookup)(host.clone()).await;
        let addresses = found.map_err(|reason| FetchError::NoAddress {
            host: host.clone(),
            reason,
        })?;
        let checked: Result<Vec<_>, _> = addresses.into_iter().map(PublicAddress::check).collect();
        let checked = checked.map_err(|refused| FetchError::Address {
            host: host.clone(),
            refused,
        })?;
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in in_turn(checked).take(FETCH_ADDRESSES_MAX) {
            match timeout(FETCH_CONNECT_TIMEOUT, (self.dial)(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last = error,
                Err(_) => last = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(FetchError::Connect {
            host: host.clone(),
            source: last,
        })
    }
}

enum Answer {
    Reply(Reply),
    /// With its status and its header `Location`, empty when it has none.
    Redirect(StatusCode, Vec<u8>),
}

/// `addresses` with the two families in turn, so that a server that has only
/// one of them reaches a host with many addresses of the other.
fn in_turn(addresses: Vec<PublicAddress>) -> impl Iterator<Item = PublicAddress> {
    let is_v4 = |address: &PublicAddress| address.get().is_ipv4();
    let (v4, v6): (Vec<_>, Vec<_>) = addresses.into_iter().partition(is_v4);
    let (mut v4, mut v6) = (v4.into_iter(), v6.into_iter());
    std::iter::from_fn(move || Some([v4.next(), v6.next()]))
        .take_while(|pair| pair.iter().any(Option::is_some))
        .flat_map(|pair| pair.into_iter().flatten())
}

async fn dial(address: PublicAddress) -> io::Result<TcpStream> {
    let address = SocketAddr::new(address.get(), PORT);
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }?;
    socket.connect(address).await
}

/// The whole of `body`, unless it is too long.
async fn collect(mut body: Incoming) -> Result<Bytes, FetchError> {
    // All at once: one that grows takes twice as much while it is copied.
    let mut collected = Vec::with_capacity(FETCH_BODY_MAX_BYTES);
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        if let Ok(data) = frame?.into_data() {
            if collected.len() + data.len() > FETCH_BODY_MAX_BYTES {
                return Err(FetchError::BodyTooLong);
            }
            collected.extend_from_slice(&data);
        }
    }
    Ok(collected.into())
}
