//! The network listeners of the bootstrap file, opened before the server
//! says it is ready. A listener whose protocol this build does not serve is
//! refused alone and in the log; one that cannot be opened stops the start, but
//! for `admin`: its port may be one that any user of the host can take, and that
//! must not keep the mail from coming.
//!
//! The web listeners, `https` and `http`, share their limits, and those of
//! `smtp` have others: the connections open at once, and those of one address
//! or network ([`Admission`]). The listener `admin` is one of the web too, with
//! limits of its own, and is served on the loopback address of IPv4 alone. A web
//! connection past one of them is closed unanswered and counted, and each has a
//! longest life. What becomes of a connection to `smtp` is in
//! [`crate::inbound`], to `submissions` and `submission` in
//! [`crate::submission`], and to `imaps` and `imap` in [`crate::imap`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};
use tabellarius_admin::any_user_can_take;
use tabellarius_http::{
    AnswerTime, ConnectionLimits, GuardedRouter, SecureWeb, Served, serve_long_answers,
};
use tabellarius_tls::{Accepted, ServerTls, Serves};
use tabellarius_types::limits::{
    ADMIN_BODY_MAX_BYTES, ADMIN_WEB_CONNECTIONS_MAX, WEB_BODY_MAX_BYTES, WEB_CONNECTION_LIFE,
    WEB_CONNECTIONS_MAX, WEB_CONNECTIONS_PER_ADDRESS_MAX, WEB_CONNECTIONS_PER_NETWORK_MAX,
    WEB_DRAIN_PATIENCE, WEB_HEADER_MAX_BYTES, WEB_HEADERS_MAX, WEB_IDLE_TIMEOUT,
    WEB_REQUEST_TIMEOUT,
};
use tabellarius_types::peer::{link, subscriber};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::bootstrap::Listener;
use crate::imap::Imap;
use crate::inbound::Smtp;
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::submission::SubmissionPorts;

/// How long accepting pauses after the system refused it, for lack of file
/// descriptors for instance.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// How long the listener `admin` waits before it tries again to take its port.
const ADMIN_LISTEN_RETRY: Duration = Duration::from_secs(5);

/// The connections the system keeps for a listener that has yet to accept
/// them, and shortens to its own limit.
const BACKLOG: i32 = 1024;

const LIMITS: ConnectionLimits = ConnectionLimits {
    header_bytes: WEB_HEADER_MAX_BYTES,
    headers: WEB_HEADERS_MAX,
    body_bytes: WEB_BODY_MAX_BYTES,
    header_timeout: WEB_IDLE_TIMEOUT,
    request_timeout: WEB_REQUEST_TIMEOUT,
    write_stall: WEB_IDLE_TIMEOUT,
};

/// Its bodies name a page of messages.
const ADMIN_LIMITS: ConnectionLimits = ConnectionLimits {
    body_bytes: ADMIN_BODY_MAX_BYTES,
    ..LIMITS
};

/// Every connection comes from the host itself.
const ADMIN_CAPS: Caps = Caps {
    all: ADMIN_WEB_CONNECTIONS_MAX,
    per_address: ADMIN_WEB_CONNECTIONS_MAX,
    per_network: ADMIN_WEB_CONNECTIONS_MAX,
};

const WEB_CAPS: Caps = Caps {
    all: WEB_CONNECTIONS_MAX,
    per_address: WEB_CONNECTIONS_PER_ADDRESS_MAX,
    per_network: WEB_CONNECTIONS_PER_NETWORK_MAX,
};

/// A protocol a network listener has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    Web(Scheme),
    /// The mail that comes from other servers.
    Smtp,
    /// The mail of the applications that have a Sending identity.
    Submission(SubmissionPort),
    /// The mail clients of the accounts.
    Imap(ImapPort),
}

/// How a connection of IMAP comes to be protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImapPort {
    /// It starts with a handshake.
    Tls,
    /// It starts in plaintext, up to `STARTTLS`.
    StartTls,
}

/// How a connection of submission comes to be protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubmissionPort {
    /// It starts with a handshake.
    Tls,
    /// It starts in plaintext, up to `STARTTLS`.
    StartTls,
}

/// A protocol of the web listeners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheme {
    Https,
    Http,
    /// What an Administrator opens in a browser, without TLS: the host itself, or
    /// a tunnel to it, or a proxy on it.
    Admin,
}

impl Protocol {
    /// Every one of them.
    pub(crate) const ALL: [Self; 8] = [
        Self::Web(Scheme::Https),
        Self::Web(Scheme::Http),
        Self::Web(Scheme::Admin),
        Self::Smtp,
        Self::Submission(SubmissionPort::Tls),
        Self::Submission(SubmissionPort::StartTls),
        Self::Imap(ImapPort::Tls),
        Self::Imap(ImapPort::StartTls),
    ];

    /// Its name in the bootstrap file and in the logs.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Web(Scheme::Https) => "https",
            Self::Web(Scheme::Http) => "http",
            Self::Web(Scheme::Admin) => "admin",
            Self::Smtp => "smtp",
            Self::Submission(SubmissionPort::Tls) => "submissions",
            Self::Submission(SubmissionPort::StartTls) => "submission",
            Self::Imap(ImapPort::Tls) => "imaps",
            Self::Imap(ImapPort::StartTls) => "imap",
        }
    }

    /// The port whoever has to reach it from outside connects to, and what
    /// is lost when it is not reached there: a certification authority
    /// verifies its challenge on this port alone (RFC 8737, section 3, and
    /// RFC 8555, section 8.3), and mail comes to port 25 alone. None for one that
    /// nobody reaches from outside.
    pub(crate) const fn public_port(self) -> Option<(u16, &'static str)> {
        const CHALLENGE: &str = "a certification authority verifies the names of the server";
        const CLIENTS: &str = "the mail clients of the accounts read their mail";
        const APPLICATIONS: &str = "the applications send their mail";
        Some(match self {
            Self::Web(Scheme::Https) => (443, CHALLENGE),
            Self::Web(Scheme::Http) => (80, CHALLENGE),
            Self::Web(Scheme::Admin) => return None,
            Self::Smtp => (25, "the other mail servers bring their mail"),
            Self::Submission(SubmissionPort::Tls) => (465, APPLICATIONS),
            Self::Submission(SubmissionPort::StartTls) => (587, APPLICATIONS),
            Self::Imap(ImapPort::Tls) => (993, CLIENTS),
            Self::Imap(ImapPort::StartTls) => (143, CLIENTS),
        })
    }

    /// The port outside of which a listener on `address` is reached only behind
    /// something that forwards to it, and what is lost then; none when it is
    /// reached, or is not to be.
    fn missed_on(self, address: &SocketAddr) -> Option<(u16, &'static str)> {
        self.public_port().filter(|(port, _)| {
            address.port() != *port || address.ip().to_canonical().is_loopback()
        })
    }
}

/// Listens on `address`; on that alone when it is of IPv6, so that the same
/// port can be listed for IPv4 beside it, whatever the system defaults to.
fn listen(address: SocketAddr) -> io::Result<TcpListener> {
    let family = if address.is_ipv6() {
        AddressFamily::INET6
    } else {
        AddressFamily::INET
    };
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let socket = rustix::net::socket_with(family, SocketType::STREAM, flags, None)?;
    // A restart must not wait for the connections of the server before it.
    sockopt::set_socket_reuseaddr(&socket, true)?;
    if address.is_ipv6() {
        sockopt::set_ipv6_v6only(&socket, true)?;
    }
    rustix::net::bind(&socket, &address)?;
    rustix::net::listen(&socket, BACKLOG)?;
    TcpListener::from_std(socket.into())
}

/// The listeners of a server, open.
pub(crate) struct Listeners {
    open: Vec<(Protocol, TcpListener)>,
    /// How many are not served.
    pub(crate) refused: usize,
    /// The listener `admin`, if there is one.
    pub(crate) admin: Option<AdminListener>,
}

/// The listener `admin`, open or not.
pub(crate) struct AdminListener {
    pub(crate) address: SocketAddr,
    /// Whether it is open: until then, something else may have its port.
    pub(crate) is_open: Arc<AtomicBool>,
}

impl Listeners {
    /// Opens each of `listeners` this build serves and logs the others.
    pub(crate) fn open(listeners: &[Listener]) -> Result<Self, String> {
        let mut opened = Self {
            open: Vec::new(),
            refused: 0,
            admin: None,
        };
        for Listener { protocol, address } in listeners {
            let served = Protocol::ALL
                .into_iter()
                .find(|served| served.name() == protocol);
            let Some(served) = served else {
                tracing::error!(
                    %protocol,
                    %address,
                    "listener refused: this build does not serve its protocol"
                );
                opened.refused += 1;
                continue;
            };
            if served == Protocol::Web(Scheme::Admin) {
                let why = if address.ip() != Ipv4Addr::LOCALHOST {
                    Some("it is served without TLS, on 127.0.0.1 alone")
                } else if opened.admin.is_some() {
                    Some("there is one already, and its pages have one origin")
                } else {
                    None
                };
                if let Some(why) = why {
                    tracing::error!(%protocol, %address, "listener refused: {why}");
                    opened.refused += 1;
                    continue;
                }
                if any_user_can_take(address.port()) {
                    tracing::warn!(
                        %protocol,
                        %address,
                        "any user of the host can take this port while the server is down, and leave in a browser that comes then what reads the messages later: use one below 1024"
                    );
                }
                let listened = listen(*address);
                opened.admin = Some(AdminListener {
                    address: *address,
                    is_open: Arc::new(AtomicBool::new(listened.is_ok())),
                });
                match listened {
                    Ok(listener) => opened.open.push((served, listener)),
                    Err(error) => {
                        tracing::error!(
                            %protocol,
                            %address,
                            %error,
                            "listener refused: it cannot be opened, and is tried again until it can"
                        );
                        opened.refused += 1;
                    }
                }
                continue;
            }
            let listener = listen(*address).map_err(|error| {
                format!("cannot open the listener {protocol} on {address}: {error}")
            })?;
            if let Some((port, what)) = served.missed_on(address) {
                tracing::warn!(
                    %protocol,
                    %address,
                    "{what} on port {port} of its public addresses: this listener is reached only behind a forward from there"
                );
            }
            opened.open.push((served, listener));
        }
        Ok(opened)
    }

    /// Whether one of them serves `protocol`.
    pub(crate) fn serve(&self, protocol: Protocol) -> bool {
        self.open.iter().any(|(served, _)| *served == protocol)
    }

    /// Serves each of them, in a task of `tasks`, until `stop`.
    pub(crate) fn start(
        self,
        web: Web,
        smtp: Smtp,
        submission: SubmissionPorts,
        imap: Imap,
        tasks: &mut JoinSet<()>,
        stop: &CancellationToken,
    ) {
        let (web, smtp, imap) = (Arc::new(web), Arc::new(smtp), Arc::new(imap));
        let submission = Arc::new(submission);
        if let Some(admin) = self.admin
            && !admin.is_open.load(Ordering::Acquire)
        {
            let stop = stop.child_token();
            tasks.spawn(Arc::clone(&web).run_once_open(admin, stop));
        }
        for (protocol, listener) in self.open {
            let stop = stop.child_token();
            match protocol {
                Protocol::Web(scheme) => {
                    tasks.spawn(Arc::clone(&web).run(scheme, listener, stop));
                }
                Protocol::Smtp => {
                    tasks.spawn(Arc::clone(&smtp).run(listener, stop));
                }
                Protocol::Submission(port) => {
                    tasks.spawn(Arc::clone(&submission).run(port, listener, stop));
                }
                Protocol::Imap(port) => {
                    tasks.spawn(Arc::clone(&imap).run(port, listener, stop));
                }
            }
        }
    }
}

/// Hands each connection of `listener` to `admit`, which may serve it in a
/// task of the set, until `stop`. The listener is closed by then; the tasks
/// are given back.
pub(crate) async fn accept(
    protocol: Protocol,
    listener: TcpListener,
    stop: &CancellationToken,
    mut admit: impl FnMut(TcpStream, SocketAddr, &mut JoinSet<()>),
) -> JoinSet<()> {
    let mut connections = JoinSet::new();
    let mut refused = false;
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            // The panic hook counted and logged one that panicked.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    if std::mem::take(&mut refused) {
                        tracing::info!(protocol = protocol.name(), "the listener accepts again");
                    }
                    admit(stream, peer, &mut connections);
                }
                // The peer left before its connection was accepted.
                Err(error) if is_of_the_peer(&error) => {}
                Err(error) => {
                    if !std::mem::replace(&mut refused, true) {
                        tracing::error!(protocol = protocol.name(), %error, "the listener cannot accept");
                    }
                    tokio::select! {
                        () = stop.cancelled() => break,
                        () = sleep(ACCEPT_RETRY) => {}
                    }
                }
            },
        }
    }
    connections
}

/// Gives `connections` as long as `patience` to end, then cuts those left.
pub(crate) async fn end_within(connections: &mut JoinSet<()>, patience: Duration) {
    let ended = timeout(patience, async {
        while connections.join_next().await.is_some() {}
    });
    if ended.await.is_err() {
        connections.shutdown().await;
    }
}

/// The span of a new connection of `peer`. It is at the level of an error, so
/// every line of the connection carries it whatever the configured level.
pub(crate) fn connection_span(
    pseudonyms: &Pseudonyms,
    protocol: Protocol,
    peer: SocketAddr,
) -> tracing::Span {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let conn_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let peer = pseudonyms.of(Kind::Peer, &peer.ip().to_canonical().to_string());
    tracing::error_span!(
        "connection",
        conn_id,
        protocol = protocol.name(),
        %peer
    )
}

/// What serving the web listeners needs.
pub(crate) struct Web {
    /// What `https` serves.
    pub(crate) secure: SecureWeb,
    /// What `http` serves.
    pub(crate) plain: Router,
    /// What `admin` serves, if there is one.
    pub(crate) admin: Option<GuardedRouter>,
    pub(crate) tls: Arc<ServerTls>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) pseudonyms: Arc<Pseudonyms>,
    /// That of `https` and `http`.
    pub(crate) admission: Admission,
    /// That of `admin`.
    pub(crate) admin_admission: Admission,
}

impl Web {
    /// Serves the connections of `listener` until `stop`, then gives those
    /// left [`WEB_DRAIN_PATIENCE`] to end: a peer that sends its request
    /// slowly does not hold the drain.
    async fn run(self: Arc<Self>, scheme: Scheme, listener: TcpListener, stop: CancellationToken) {
        let mut connections = accept(
            Protocol::Web(scheme),
            listener,
            &stop,
            |stream, peer, connections| {
                self.admit(scheme, stream, peer, connections, &stop);
            },
        )
        .await;
        end_within(&mut connections, WEB_DRAIN_PATIENCE).await;
    }

    /// Serves `admin` until `stop`, from when its port can be taken.
    async fn run_once_open(self: Arc<Self>, admin: AdminListener, stop: CancellationToken) {
        let listener = loop {
            tokio::select! {
                () = stop.cancelled() => return,
                () = sleep(ADMIN_LISTEN_RETRY) => {}
            }
            if let Ok(listener) = listen(admin.address) {
                break listener;
            }
        };
        admin.is_open.store(true, Ordering::Release);
        tracing::info!(address = %admin.address, "the listener admin is open now");
        self.run(Scheme::Admin, listener, stop).await;
    }

    /// Starts serving `stream`, whose peer is at `peer`, unless too many
    /// connections are open.
    fn admit(
        self: &Arc<Self>,
        scheme: Scheme,
        stream: TcpStream,
        peer: SocketAddr,
        connections: &mut JoinSet<()>,
        stop: &CancellationToken,
    ) {
        let admission = match scheme {
            Scheme::Https | Scheme::Http => &self.admission,
            Scheme::Admin => &self.admin_admission,
        };
        let Some(admitted) = admission.admit(peer.ip()) else {
            self.metrics.refused_web_connections.inc();
            return;
        };
        let span = connection_span(&self.pseudonyms, Protocol::Web(scheme), peer);
        let web = Arc::clone(self);
        let goodbye = stop.child_token();
        connections.spawn(
            async move {
                let time = AnswerTime::default();
                let served = web.serve(scheme, stream, peer, goodbye.clone(), time.clone());
                for_a_life(served, goodbye, &time).await;
                drop(admitted);
            }
            .instrument(span),
        );
    }

    async fn serve(
        &self,
        scheme: Scheme,
        stream: TcpStream,
        peer: SocketAddr,
        goodbye: CancellationToken,
        time: AnswerTime,
    ) {
        tracing::debug!("connection accepted");
        match scheme {
            Scheme::Http => converse(stream, self.plain.clone(), LIMITS, goodbye, time).await,
            Scheme::Admin => {
                if let Some(admin) = self.admin.clone() {
                    converse(stream, admin, ADMIN_LIMITS, goodbye, time).await;
                }
            }
            Scheme::Https => {
                let accepted = tokio::select! {
                    () = goodbye.cancelled() => return,
                    accepted = self.tls.accept(stream, Serves::Https) => accepted,
                };
                match accepted {
                    Ok(Accepted::Stream(stream)) => {
                        let secure = self
                            .secure
                            .after_handshake(stream.get_ref().1.server_name(), peer.ip());
                        converse(stream, secure, LIMITS, goodbye, time).await;
                    }
                    Ok(Accepted::Challenge) => {
                        tracing::info!("a TLS-ALPN-01 challenge was answered")
                    }
                    Err(error) => {
                        self.metrics.failed_tls_handshakes.inc();
                        if self.tls.is_fault_to_log(Serves::Https, &error) {
                            tracing::error!(
                                %error,
                                "a TLS handshake of HTTPS cannot be made; for a while, the metric of the failed handshakes alone counts the next ones"
                            );
                        } else {
                            tracing::debug!(%error, "handshake refused");
                        }
                    }
                }
            }
        }
    }
}

/// Lets `connection` last [`WEB_CONNECTION_LIFE`], then tells it `goodbye`
/// and cuts it when it does not end, once the answer under way had its `time`.
async fn for_a_life(
    connection: impl Future<Output = ()>,
    goodbye: CancellationToken,
    time: &AnswerTime,
) {
    let mut connection = pin!(connection);
    if timeout(WEB_CONNECTION_LIFE, &mut connection).await.is_err() {
        goodbye.cancel();
        let mut ends = pin!(sleep(WEB_REQUEST_TIMEOUT));
        loop {
            tokio::select! {
                () = &mut connection => return,
                () = &mut ends => {}
            }
            // That of the last answer, which may have started since.
            match time.until() {
                Some(until) if until > ends.deadline() => ends.as_mut().reset(until),
                _ => break,
            }
        }
        tracing::debug!("connection cut at the end of its longest life");
    }
}

async fn converse<S>(
    stream: S,
    served: impl Into<Served>,
    limits: ConnectionLimits,
    goodbye: CancellationToken,
    time: AnswerTime,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match serve_long_answers(stream, served, limits, goodbye, time).await {
        Ok(()) => tracing::debug!("connection closed"),
        Err(error) => tracing::debug!(%error, "connection ended"),
    }
}

/// The errors of accept(2) that are of the connection it would have given:
/// those of its network, which Linux passes on, and those of a firewall.
/// The next connection may do.
const ERRORS_OF_THE_PEER: &[Errno] = &[
    Errno::CONNABORTED,
    Errno::CONNREFUSED,
    Errno::CONNRESET,
    Errno::HOSTDOWN,
    Errno::HOSTUNREACH,
    Errno::INTR,
    Errno::NETDOWN,
    Errno::NETUNREACH,
    Errno::NONET,
    Errno::NOPROTOOPT,
    Errno::OPNOTSUPP,
    Errno::PERM,
    Errno::PROTO,
    Errno::TIMEDOUT,
];

/// Whether accepting failed for the connection alone, not for the listener.
fn is_of_the_peer(error: &io::Error) -> bool {
    Errno::from_io_error(error).is_some_and(|error| ERRORS_OF_THE_PEER.contains(&error))
}

/// How many connections may be open at once.
#[derive(Clone, Copy)]
pub(crate) struct Caps {
    pub(crate) all: usize,
    /// From one address, as [`link`] counts them.
    pub(crate) per_address: usize,
    /// From one network, as [`subscriber`] counts them.
    pub(crate) per_network: usize,
}

/// The connections open, by address: one place for each, given back when its
/// [`Admitted`] is dropped.
#[derive(Clone)]
pub(crate) struct Admission {
    caps: Caps,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Admission {
    pub(crate) fn new(caps: Caps) -> Self {
        Self {
            caps,
            open: Arc::default(),
        }
    }

    /// That of the web listeners.
    pub(crate) fn of_the_web() -> Self {
        Self::new(WEB_CAPS)
    }

    /// That of the listener `admin`.
    pub(crate) fn of_the_admin() -> Self {
        Self::new(ADMIN_CAPS)
    }

    /// A place for a connection from `peer`, if there is one.
    pub(crate) fn admit(&self, peer: IpAddr) -> Option<Admitted> {
        let origin = link(peer);
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let here = open.get(&origin).copied().unwrap_or_default();
        let network = subscriber(origin);
        let nearby = open
            .iter()
            .filter(|(other, _)| subscriber(**other) == network)
            .map(|(_, connections)| connections)
            .sum::<usize>();
        if here >= self.caps.per_address
            || nearby >= self.caps.per_network
            || open.values().sum::<usize>() >= self.caps.all
        {
            return None;
        }
        open.insert(origin, here + 1);
        Some(Admitted {
            admission: self.clone(),
            origin,
        })
    }
}

/// The place of one connection.
pub(crate) struct Admitted {
    admission: Admission,
    origin: IpAddr,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut open = self
            .admission
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(here) = open.get_mut(&self.origin) {
            *here -= 1;
            if *here == 0 {
                open.remove(&self.origin);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use axum::body::Body;
    use axum::response::Response;
    use hyper::body::{Bytes, Frame};
    use tabellarius_content::SentWithin;
    use tabellarius_tls::verifier::connect_to_go_on_with_handshakes;
    use tabellarius_tls::{PolicySource, PolicyText};
    use tabellarius_types::host::{DomainName, HostSet};
    use tabellarius_types::limits::TLS_FAULT_LOG_INTERVAL;
    use tabellarius_types::{Clock, ManualClock, SystemClock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::watch;

    use super::*;
    use crate::inbound::tests::capture;

    const MAIL_HOST: &str = "mail.example.com";

    /// The web listeners of a server without a certificate.
    fn web(policy: PolicySource, clock: Arc<dyn Clock>) -> Web {
        let mail_host = DomainName::parse(MAIL_HOST).expect("a name");
        let hosts = Arc::new(HostSet::new(mail_host).expect("short"));
        Web {
            secure: SecureWeb::new(watch::Sender::new(hosts).subscribe(), Arc::new(|_| None)),
            plain: Router::new(),
            admin: None,
            tls: Arc::new(ServerTls::new(policy, Arc::clone(&clock), Arc::default())),
            metrics: Arc::new(Metrics::new()),
            pseudonyms: Arc::new(Pseudonyms::new(clock)),
            admission: Admission::of_the_web(),
            admin_admission: Admission::of_the_admin(),
        }
    }

    /// A body without an end.
    struct Endless;

    impl hyper::body::Body for Endless {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&[b'a'; 1_000])))))
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "connects to an address, which resolves no name"
    )]
    async fn a_failed_handshake_and_a_refused_connection_are_counted() {
        let web = web(Arc::new(PolicyText::default), Arc::new(SystemClock));
        let metrics = Arc::clone(&web.metrics);
        let admission = web.admission.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let at = listener.local_addr().expect("an address");
        let stop = CancellationToken::new();
        let serving = tokio::spawn(Arc::new(web).run(Scheme::Https, listener, stop.clone()));
        let counted = || {
            (
                metrics.failed_tls_handshakes.get(),
                metrics.refused_web_connections.get(),
            )
        };
        let speak = async || {
            let mut stream = TcpStream::connect(at).await.expect("connected");
            // The server may have closed it already.
            let _ = stream.write_all(b"not a handshake\r\n").await;
            let _ = stream.read_to_end(&mut Vec::new()).await;
        };

        assert_eq!(counted(), (0, 0));
        speak().await;
        assert_eq!(counted(), (1, 0));
        let places: Vec<_> = std::iter::from_fn(|| admission.admit(at.ip())).collect();
        assert!(!places.is_empty());
        speak().await;
        assert_eq!(counted(), (1, 1));
        stop.cancel();
        serving.await.expect("ended");
    }

    /// Whoever connects again and again does not fill the log with it.
    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "connects to an address, which resolves no name"
    )]
    async fn a_policy_that_is_none_is_an_error_logged_once_in_a_while() {
        let (captured, _guard) = capture();
        let clock = Arc::new(ManualClock::new(0));
        let policy = || PolicyText {
            groups: "none".to_owned(),
            ..PolicyText::default()
        };
        let web = Arc::new(web(Arc::new(policy), clock.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let at = listener.local_addr().expect("an address");

        for (elapsed, expected) in [(Duration::ZERO, 1), (TLS_FAULT_LOG_INTERVAL, 2)] {
            clock.elapse(elapsed);
            for _ in 0..3 {
                let connect = async {
                    let stream = TcpStream::connect(at).await.expect("connected");
                    connect_to_go_on_with_handshakes(MAIL_HOST, stream)
                        .await
                        .is_ok()
                };
                let serve = async {
                    let (stream, peer) = listener.accept().await.expect("accepted");
                    let time = AnswerTime::default();
                    web.serve(Scheme::Https, stream, peer, CancellationToken::new(), time)
                        .await;
                };
                let (is_connected, ()) = tokio::join!(connect, serve);
                assert!(!is_connected, "there is no policy");
            }
            let log = captured.text();
            let logged = log.lines().filter(|line| line.contains("ERROR")).count();
            assert_eq!(logged, expected, "{log}");
        }
        assert_eq!(web.metrics.failed_tls_handshakes.get(), 6);
    }

    #[test]
    fn one_address_has_its_share_of_the_connections_and_gives_it_back() {
        let admission = Admission::of_the_web();
        for (one, same, other) in [
            ("192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2"),
            ("2001:db8::1", "2001:db8::ffff:0:0:1", "2001:db8:0:1::1"),
        ] {
            let mut open: Vec<_> = (0..WEB_CONNECTIONS_PER_ADDRESS_MAX)
                .map(|_| admission.admit(address(one)).expect("a place"))
                .collect();
            assert!(admission.admit(address(one)).is_none(), "{one}");
            assert!(admission.admit(address(same)).is_none(), "{same}");
            assert!(admission.admit(address(other)).is_some(), "{other}");
            open.pop();
            assert!(admission.admit(address(same)).is_some(), "{same}");
        }
        assert!(admission.open.lock().expect("unpoisoned").is_empty());
    }

    #[test]
    fn the_networks_of_one_subscriber_share_a_limit() {
        let admission = Admission::of_the_web();
        let peer = |link: usize| address(&format!("2001:db8:1:{link:x}::1"));
        let mut open: Vec<_> = (0..WEB_CONNECTIONS_PER_NETWORK_MAX)
            .map(|link| admission.admit(peer(link)).expect("a place"))
            .collect();
        assert!(
            admission
                .admit(peer(WEB_CONNECTIONS_PER_NETWORK_MAX))
                .is_none()
        );
        for other in ["2001:db8:2::1", "192.0.2.1"] {
            assert!(admission.admit(address(other)).is_some(), "{other}");
        }
        open.pop();
        assert!(admission.admit(peer(0)).is_some());
    }

    /// Linux lets one socket have a port for both families, unless each is
    /// told to keep to its own.
    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "connects to an address, which resolves no name"
    )]
    async fn one_port_is_listened_on_for_each_family_apart() {
        let listen = |on: &str, port| listen(SocketAddr::new(address(on), port));
        let v6 = listen("::", 0).expect("IPv6");
        let port = v6.local_addr().expect("bound").port();
        let v4 = listen("0.0.0.0", port).expect("IPv4 beside it");
        let connect = async |to: &str| TcpStream::connect((address(to), port)).await;
        for (listener, to) in [(&v4, "127.0.0.1"), (&v6, "::1")] {
            let (connected, accepted) = tokio::join!(connect(to), listener.accept());
            connected.expect("connected");
            let (_, peer) = accepted.expect("accepted");
            assert_eq!(peer.ip(), address(to));
        }
        drop(v4);
        // On an address of its own: another test may have the port by now,
        // on that of the others. And a program that another test starts keeps
        // the socket open until it runs.
        let refused = async {
            while connect("127.200.0.1").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), refused)
            .await
            .expect("nothing of IPv4 is left");
    }

    #[test]
    fn a_listener_is_reached_on_its_port_of_a_public_address() {
        for (protocol, at, is_reached) in [
            (Protocol::Web(Scheme::Https), "0.0.0.0:443", true),
            (Protocol::Web(Scheme::Https), "[::]:443", true),
            (Protocol::Web(Scheme::Http), "192.0.2.1:80", true),
            (Protocol::Web(Scheme::Https), "0.0.0.0:80", false),
            (Protocol::Web(Scheme::Http), "0.0.0.0:8080", false),
            (Protocol::Web(Scheme::Https), "127.0.0.1:443", false),
            (Protocol::Web(Scheme::Http), "[::1]:80", false),
            (Protocol::Smtp, "[::]:25", true),
            (Protocol::Smtp, "0.0.0.0:2525", false),
            (
                Protocol::Submission(SubmissionPort::Tls),
                "0.0.0.0:465",
                true,
            ),
            (
                Protocol::Submission(SubmissionPort::StartTls),
                "[::]:587",
                true,
            ),
            (
                Protocol::Submission(SubmissionPort::StartTls),
                "[::]:465",
                false,
            ),
            (Protocol::Imap(ImapPort::Tls), "0.0.0.0:993", true),
            (Protocol::Imap(ImapPort::Tls), "0.0.0.0:143", false),
            (Protocol::Imap(ImapPort::StartTls), "[::]:143", true),
            // Nobody is to reach it.
            (Protocol::Web(Scheme::Admin), "127.0.0.1:325", true),
        ] {
            let at: SocketAddr = at.parse().expect("an address");
            assert_eq!(protocol.missed_on(&at).is_none(), is_reached, "{at}");
        }
    }

    #[test]
    fn an_error_of_one_connection_is_not_one_of_the_listener() {
        for error in ERRORS_OF_THE_PEER {
            assert!(is_of_the_peer(&(*error).into()), "{error:?}");
        }
        for error in [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM] {
            assert!(!is_of_the_peer(&error.into()), "{error:?}");
        }
        assert!(!is_of_the_peer(&io::Error::other("of no call")));
    }

    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::disallowed_methods,
        reason = "reads the paused time of the test, which is that of the timers"
    )]
    async fn a_connection_ends_after_its_longest_life() {
        let started = tokio::time::Instant::now();
        let goodbye = CancellationToken::new();
        // One that says goodbye, then one that does not listen.
        let time = AnswerTime::default();
        for_a_life(goodbye.clone().cancelled_owned(), goodbye, &time).await;
        assert_eq!(started.elapsed(), WEB_CONNECTION_LIFE);
        for_a_life(std::future::pending(), CancellationToken::new(), &time).await;
        let both = WEB_CONNECTION_LIFE * 2 + WEB_REQUEST_TIMEOUT;
        assert_eq!(started.elapsed(), both);
        for_a_life(async {}, CancellationToken::new(), &time).await;
        assert_eq!(started.elapsed(), both);
    }

    /// A long download goes on after the longest life of its connection, for
    /// the time it was given and no more, and nothing else starts. A short one is
    /// cut long before that life ends.
    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::disallowed_methods,
        reason = "reads the paused time of the test, which is that of the timers"
    )]
    async fn a_long_answer_outlives_its_connection_for_its_time() {
        const PIECE: usize = 1_000;
        for granted in [WEB_CONNECTION_LIFE * 3, WEB_CONNECTION_LIFE / 10] {
            let router = Router::new().fallback(async move || {
                let mut response = Response::new(Body::new(Endless));
                response.extensions_mut().insert(SentWithin(granted));
                response
            });
            let (mut client, server) = tokio::io::duplex(PIECE);
            let started = tokio::time::Instant::now();
            let (goodbye, time) = (CancellationToken::new(), AnswerTime::default());
            let connection = converse(server, router, LIMITS, goodbye.clone(), time.clone());
            let served = tokio::spawn(async move {
                for_a_life(connection, goodbye, &time).await;
                started.elapsed()
            });
            tokio::time::sleep(WEB_IDLE_TIMEOUT / 2).await;
            let asked = started.elapsed();
            client
                .write_all(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
                .await
                .expect("sent");
            // Read slowly, and never to its end.
            let mut piece = [0; PIECE];
            while client.read(&mut piece).await.is_ok_and(|read| read > 0) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let ended = served.await.expect("ran");
            let least = asked + granted;
            assert!(ended >= least, "{ended:?} {least:?}");
            assert!(ended < least + Duration::from_secs(1), "{ended:?}");
        }
    }

    #[test]
    fn the_connections_of_all_addresses_have_a_limit() {
        let admission = Admission::of_the_web();
        let peer = |index: usize| {
            let index = u32::try_from(index).expect("small");
            IpAddr::from((u32::from_be_bytes([192, 0, 2, 0]) + index).to_be_bytes())
        };
        let mut open: Vec<_> = (0..WEB_CONNECTIONS_MAX)
            .map(|index| admission.admit(peer(index)).expect("a place"))
            .collect();
        assert!(admission.admit(peer(WEB_CONNECTIONS_MAX)).is_none());
        open.pop();
        assert!(admission.admit(peer(WEB_CONNECTIONS_MAX)).is_some());
    }

    #[tokio::test]
    async fn every_protocol_has_its_listener_opened() {
        for protocol in Protocol::ALL {
            let listener = Listener {
                protocol: protocol.name().to_owned(),
                address: "127.0.0.1:0".parse().expect("an address"),
            };
            let opened = Listeners::open(&[listener]).expect("no failure");
            assert!(opened.serve(protocol));
            assert_eq!(opened.refused, 0);
        }
    }

    /// Whoever reaches it needs no password to be shown the page, and its cookie
    /// would go over the network in the clear.
    #[tokio::test]
    async fn the_admin_listener_is_on_the_loopback_address_once() {
        let admin = |address: &str| Listener {
            protocol: "admin".to_owned(),
            address: address.parse().expect("an address"),
        };
        let elsewhere = [
            "0.0.0.0:0",
            "[::1]:0",
            "127.0.0.2:0",
            "[::ffff:127.0.0.1]:0",
        ];
        let opened = Listeners::open(&elsewhere.map(admin)).expect("no failure");
        assert_eq!(opened.refused, elsewhere.len());
        assert!(opened.open.is_empty() && opened.admin.is_none());

        let twice = ["127.0.0.1:0", "127.0.0.1:0"].map(admin);
        let opened = Listeners::open(&twice).expect("no failure");
        assert_eq!((opened.open.len(), opened.refused), (1, 1));
        let admin_one = opened.admin.expect("one of them");
        assert!(admin_one.is_open.load(Ordering::Acquire));

        // Any user of the host can take the port: the rest is served all the same.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        let address = taken.local_addr().expect("an address").to_string();
        let opened = Listeners::open(&[admin(&address)]).expect("no failure");
        assert_eq!((opened.open.len(), opened.refused), (0, 1));
        let closed = opened.admin.expect("it is tried again");
        assert!(!closed.is_open.load(Ordering::Acquire));
    }

    #[test]
    fn every_protocol_has_a_name_of_its_own() {
        for (index, protocol) in Protocol::ALL.iter().enumerate() {
            for other in &Protocol::ALL[..index] {
                assert_ne!(protocol.name(), other.name());
            }
        }
    }
}
