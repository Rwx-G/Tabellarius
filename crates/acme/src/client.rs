//! The HTTP client of the certification authority: HTTPS alone, to
//! addresses `dns` resolved, no redirect, and bounds on what comes back.

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{CONTENT_TYPE, HOST, RETRY_AFTER};
use hyper::http::HeaderValue;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use tabellarius_dns::{Answer, Dns, Found, RData, RecordType};
use tabellarius_tls::{ClientTls, ConnectError, TrustAnchors, TrustAnchorsError};
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ACME_ATTEMPT_TIMEOUT, ACME_REPLY_HEADER_MAX_BYTES, ACME_REPLY_MAX_BYTES, ACME_REQUEST_TIMEOUT,
};
use tokio::net::TcpSocket;
use tokio::time::timeout;

use crate::retry::retry_after;
use crate::settings::host_of;

/// How long one address may take to answer, when the host has others.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The content of a problem document (RFC 7807), which alone tells why a
/// request was refused.
const PROBLEM: &str = "application/problem+json";

type Resolving = Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, LookupError>> + Send>>;

/// Why a host has no address to go to.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    /// The DNS says that it has none.
    #[error("it has no address in the DNS")]
    Absent,
    /// The DNS says nothing of it now, for the reason held.
    #[error("{0}")]
    NoAnswer(String),
}

/// Finds the addresses of a host, never none.
pub type Lookup = Arc<dyn Fn(DomainName) -> Resolving + Send + Sync>;

/// The addresses `dns` finds, those of IPv4 first.
pub fn addresses_through(dns: Arc<Dns>) -> Lookup {
    Arc::new(move |name| {
        let dns = Arc::clone(&dns);
        Box::pin(async move {
            let (v4, v6) = tokio::join!(
                dns.lookup(name.as_str(), RecordType::A),
                dns.lookup(name.as_str(), RecordType::AAAA),
            );
            addresses_of([v4, v6])
        })
    })
}

/// The addresses of `answers`, in their order. One family without an answer
/// does not cost the other its addresses, but none is only said absent when
/// both answered.
fn addresses_of(answers: [Answer; 2]) -> Result<Vec<IpAddr>, LookupError> {
    let mut addresses = Vec::new();
    let mut error = LookupError::Absent;
    for answer in answers {
        match answer {
            Answer::Secure(Found::Records(records)) | Answer::Insecure(Found::Records(records)) => {
                addresses.extend(records.iter().filter_map(address));
            }
            Answer::Secure(Found::Absent(_)) | Answer::Insecure(Found::Absent(_)) => {}
            Answer::Bogus => {
                let reason = "its signatures in the DNS do not hold";
                error = LookupError::NoAnswer(reason.to_owned());
            }
            Answer::Unavailable { reason } => {
                error = LookupError::NoAnswer(format!("the DNS gives no answer: {reason}"));
            }
        }
    }
    if addresses.is_empty() {
        Err(error)
    } else {
        Ok(addresses)
    }
}

fn address(record: &RData) -> Option<IpAddr> {
    match record {
        RData::A(address) => Some(address.0.into()),
        RData::AAAA(address) => Some(address.0.into()),
        _ => None,
    }
}

/// Why a request got no answer to go by.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RequestError {
    #[error("the URL is not one of HTTPS with a named host")]
    Url,
    #[error("the directory of the certification authority is not one: {0}")]
    Directory(&'static str),
    #[error("the host {host}: {reason}")]
    NoAddress {
        host: DomainName,
        reason: LookupError,
    },
    #[error("cannot connect to {host}: {source}")]
    Connect {
        host: DomainName,
        #[source]
        source: io::Error,
    },
    #[error("cannot connect to {host}: {source}")]
    Tls {
        host: DomainName,
        #[source]
        source: ConnectError,
    },
    #[error("the exchange with the certification authority failed: {0}")]
    Http(#[from] hyper::Error),
    #[error(
        "the answer of the certification authority is longer than {ACME_REPLY_MAX_BYTES} bytes"
    )]
    TooLong,
    #[error("the certification authority answers with a redirection, which is not followed")]
    Redirection,
    #[error("the certification authority answers {0}")]
    Status(StatusCode),
    #[error("the certification authority does not answer in time")]
    TimedOut,
    #[error("the attempt takes too long and is given up")]
    AttemptOver,
}

impl RequestError {
    /// Whether the same request may be answered later.
    pub(crate) fn is_passing(&self) -> bool {
        match self {
            RequestError::NoAddress { .. }
            | RequestError::Connect { .. }
            | RequestError::Tls { .. }
            | RequestError::Http(_)
            | RequestError::TimedOut
            | RequestError::AttemptOver => true,
            RequestError::Status(status) => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
            RequestError::Url
            | RequestError::Directory(_)
            | RequestError::TooLong
            | RequestError::Redirection => false,
        }
    }
}

/// The client, whose copies are one.
#[derive(Clone)]
pub(crate) struct CaClient(Arc<Inner>);

struct Inner {
    lookup: Lookup,
    tls: ClientTls,
    clock: Arc<dyn Clock>,
    /// The file of trust anchors; none for those of the operating system.
    anchors_file: Option<PathBuf>,
    now: Mutex<Now>,
}

/// What an attempt changes.
#[derive(Default)]
struct Now {
    anchors: Option<TrustAnchors>,
    /// When it makes no request any more, on the monotonic clock.
    until: Duration,
    /// How long the answer to its last request asked to wait.
    asked: Option<Duration>,
    /// Whether that answer said that there were too many requests.
    limited: bool,
}

impl CaClient {
    pub(crate) fn new(
        lookup: Lookup,
        tls: ClientTls,
        clock: Arc<dyn Clock>,
        anchors_file: Option<PathBuf>,
    ) -> Self {
        Self(Arc::new(Inner {
            lookup,
            tls,
            clock,
            anchors_file,
            now: Mutex::default(),
        }))
    }

    /// Begins an attempt: nothing of the one before is left, and the
    /// requests that follow trust the trust anchors of now.
    pub(crate) async fn start(&self) -> Result<(), TrustAnchorsError> {
        *self.0.now() = Now {
            until: self.0.clock.monotonic() + ACME_ATTEMPT_TIMEOUT,
            ..Now::default()
        };
        let anchors = match &self.0.anchors_file {
            Some(file) => TrustAnchors::read(file).await,
            None => TrustAnchors::of_system().await,
        }?;
        self.0.now().anchors = Some(anchors);
        Ok(())
    }

    /// How long the answer to the last request asked to wait. Nothing since
    /// [`CaClient::start`], or when that request had no answer.
    pub(crate) fn asked_wait(&self) -> Option<Duration> {
        self.0.now().asked
    }

    /// Whether the answer to the last request was that there were too many.
    pub(crate) fn is_limited(&self) -> bool {
        self.0.now().limited
    }
}

impl HttpClient for CaClient {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let inner = Arc::clone(&self.0);
        Box::pin(async move {
            timeout(ACME_REQUEST_TIMEOUT, inner.exchange(request))
                .await
                .unwrap_or(Err(RequestError::TimedOut))
                .map_err(|error| instant_acme::Error::Other(Box::new(error)))
        })
    }
}

impl Inner {
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn exchange(
        &self,
        mut request: Request<BodyWrapper<Bytes>>,
    ) -> Result<BytesResponse, RequestError> {
        let anchors = {
            let mut now = self.now();
            now.asked = None;
            now.limited = false;
            if self.clock.monotonic() >= now.until {
                return Err(RequestError::AttemptOver);
            }
            now.anchors.clone()
        };
        // The library reads the directory this way, and nothing else.
        let is_directory = request.method() == Method::GET;
        let (host, port) = host_of(request.uri()).ok_or(RequestError::Url)?;
        let authority = request.uri().authority().map(|named| named.as_str());
        let named = authority.and_then(|named| HeaderValue::from_str(named).ok());
        request
            .headers_mut()
            .insert(HOST, named.ok_or(RequestError::Url)?);
        // The form of a request to the server itself (RFC 9112, section 3.2).
        let path = request.uri().path_and_query().cloned();
        *request.uri_mut() = path.map_or_else(Uri::default, Uri::from);

        let anchors = anchors.ok_or(RequestError::Url)?;
        let stream = self.connect(&host, port).await?;
        let stream = self
            .tls
            .connect(&anchors, host.as_str(), stream)
            .await
            .map_err(|source| RequestError::Tls { host, source })?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the one HTTP client of the server, to the destination Egress::ACME_CA (AD-14)"
        )]
        let handshake = hyper::client::conn::http1::Builder::new()
            .max_buf_size(ACME_REPLY_HEADER_MAX_BYTES)
            .handshake(TokioIo::new(stream));
        let (mut sender, connection) = handshake.await?;
        // The connection ends with the exchange.
        let mut exchange = std::pin::pin!(async {
            let (parts, body) = sender.send_request(request).await?.into_parts();
            let body = collect(body).await?;
            Ok::<_, RequestError>(Response::from_parts(parts, body))
        });
        let mut connection = std::pin::pin!(connection);
        let response = tokio::select! {
            biased;
            response = &mut exchange => response?,
            ended = &mut connection => {
                ended?;
                // What it received before it ended is still to be read.
                exchange.await?
            }
        };
        let response = self.accept(response)?;
        if is_directory && response.status().is_success() {
            check_directory(response.body())?;
        }
        let (parts, body) = response.into_parts();
        Ok(BytesResponse {
            parts,
            body: Box::new(body),
        })
    }

    async fn connect(
        &self,
        host: &DomainName,
        port: u16,
    ) -> Result<tokio::net::TcpStream, RequestError> {
        let addresses =
            (self.lookup)(host.clone())
                .await
                .map_err(|reason| RequestError::NoAddress {
                    host: host.clone(),
                    reason,
                })?;
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let connecting = async {
                let socket = match address {
                    IpAddr::V4(_) => TcpSocket::new_v4(),
                    IpAddr::V6(_) => TcpSocket::new_v6(),
                }?;
                socket.connect(SocketAddr::new(address, port)).await
            };
            match timeout(CONNECT_TIMEOUT, connecting).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => last = error,
                Err(_) => last = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(RequestError::Connect {
            host: host.clone(),
            source: last,
        })
    }

    /// `response`, unless it cannot be one of an ACME server. The library
    /// does not get to see the header `Retry-After`: it panics on some
    /// values, and the waits are made here.
    fn accept(&self, mut response: Response<Bytes>) -> Result<Response<Bytes>, RequestError> {
        let status = response.status();
        let asked = response
            .headers_mut()
            .remove(RETRY_AFTER)
            .and_then(|value| retry_after(value.to_str().ok()?, self.clock.now_unix_ms()));
        {
            let mut now = self.now();
            now.asked = asked;
            now.limited = status == StatusCode::TOO_MANY_REQUESTS;
        }
        if status.is_client_error() || status.is_server_error() {
            let explained = response
                .headers()
                .get(CONTENT_TYPE)
                .is_some_and(|content| content.as_bytes().starts_with(PROBLEM.as_bytes()));
            if !explained {
                return Err(RequestError::Status(status));
            }
        } else if status.is_redirection() {
            return Err(RequestError::Redirection);
        }
        Ok(response)
    }
}

/// The members of a directory that are URLs (RFC 8555, section 9.7.5, and
/// RFC 9773). Another one is an extension, which nothing reads.
const DIRECTORY_URLS: &[&str] = &[
    "keyChange",
    "newAccount",
    "newAuthz",
    "newNonce",
    "newOrder",
    "renewalInfo",
    "revokeCert",
];

/// Checks that `body` is a directory whose every URL is one the server may
/// go to: the library panics on some that are none.
fn check_directory(body: &[u8]) -> Result<(), RequestError> {
    let read: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(body)
        .map_err(|_| RequestError::Directory("it is no JSON object"))?;
    for url in DIRECTORY_URLS
        .iter()
        .filter_map(|&url| read.get(url)?.as_str())
    {
        if url.parse().ok().as_ref().and_then(host_of).is_none() {
            let reason = "it has a URL that is not one of HTTPS with a named host";
            return Err(RequestError::Directory(reason));
        }
    }
    Ok(())
}

/// The whole of `body`, unless it is longer than an answer can be.
async fn collect(mut body: Incoming) -> Result<Bytes, RequestError> {
    let mut collected = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        if let Ok(data) = frame?.into_data() {
            if collected.len() + data.len() > ACME_REPLY_MAX_BYTES {
                return Err(RequestError::TooLong);
            }
            collected.extend_from_slice(&data);
        }
    }
    Ok(collected.into())
}

#[cfg(test)]
mod tests {
    use tabellarius_dns::{Absence, rdata};

    use super::*;

    #[test]
    fn the_addresses_are_those_of_every_family_that_answered() {
        let (v4, v6) = ([192, 0, 2, 10], [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let a = || Answer::Insecure(Found::Records(vec![RData::A(rdata::A(v4.into()))]));
        let aaaa = || Answer::Secure(Found::Records(vec![RData::AAAA(rdata::AAAA(v6.into()))]));
        let absent = || Answer::Insecure(Found::Absent(Absence::Records));
        let unavailable = || Answer::Unavailable {
            reason: "timed out".to_owned(),
        };
        let (v4, v6) = (IpAddr::from(v4), IpAddr::from(v6));
        let silent = |reason: &str| Err(LookupError::NoAnswer(reason.to_owned()));
        let (bogus, late) = (
            "its signatures in the DNS do not hold",
            "the DNS gives no answer: timed out",
        );
        for (answers, expected) in [
            ([a(), aaaa()], Ok(vec![v4, v6])),
            ([absent(), aaaa()], Ok(vec![v6])),
            ([a(), absent()], Ok(vec![v4])),
            ([absent(), absent()], Err(LookupError::Absent)),
            // One family is enough, and none is not proven without both.
            ([unavailable(), aaaa()], Ok(vec![v6])),
            ([a(), Answer::Bogus], Ok(vec![v4])),
            ([absent(), unavailable()], silent(late)),
            ([Answer::Bogus, absent()], silent(bogus)),
            ([unavailable(), unavailable()], silent(late)),
        ] {
            assert_eq!(addresses_of(answers.clone()), expected, "{answers:?}");
        }
    }

    #[test]
    fn an_extension_of_a_directory_is_not_read() {
        let extended = r#"{"newNonce":"https://a.example/n","aRandomKey":"no URL","meta":{}}"#;
        check_directory(extended.as_bytes()).expect("accepted");
    }
}
