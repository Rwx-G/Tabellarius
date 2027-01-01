//! The mail clients of the accounts, on ports 993 and 143: the listeners the
//! sessions of `imap` are served on, their TLS handshakes, and what they ask
//! of this server.
//!
//! Every connection has a place among all of them, and until its peer signs
//! in one among far fewer: whoever has no account leaves the rest to those
//! who have one.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tabellarius_auth::{Auth, Authenticated, Holder, Password, SignInError, TlsProof};
use tabellarius_delivery::Delivery;
use tabellarius_directory::Directory;
use tabellarius_imap::{
    Credential, Event, Server, SignIn, SignInFailure, SignedIn, SigningIn, Site, TURNED_AWAY,
    Visit, serve, serve_plaintext,
};
use tabellarius_store::Store;
use tabellarius_tls::{Accepted, ServerStream, ServerTls, Serves};
use tabellarius_types::Clock;
use tabellarius_types::host::HostSet;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    IMAP_CONNECTIONS_MAX, IMAP_CONNECTIONS_PER_ADDRESS_MAX, IMAP_STRANGERS_MAX,
    IMAP_STRANGERS_PER_ADDRESS_MAX, SIGN_IN_FAULT_LOG_INTERVAL,
};
use tabellarius_types::peer::Peer;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::listeners::{Admission, Caps, ImapPort, Protocol, accept, connection_span};
use crate::logging::describe;
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::settings::SmtpInboundSettings;

const CAPS: Caps = Caps {
    all: IMAP_CONNECTIONS_MAX,
    per_address: IMAP_CONNECTIONS_PER_ADDRESS_MAX,
    per_network: IMAP_CONNECTIONS_PER_ADDRESS_MAX,
};

/// Those of the peers that did not sign in.
const STRANGER_CAPS: Caps = Caps {
    all: IMAP_STRANGERS_MAX,
    per_address: IMAP_STRANGERS_PER_ADDRESS_MAX,
    per_network: IMAP_STRANGERS_PER_ADDRESS_MAX,
};

/// The mail the sessions give.
pub(crate) struct Mail {
    pub(crate) store: Arc<Store>,
    /// The one of the server.
    pub(crate) delivery: Arc<Delivery>,
    /// Whose the mail is, with their quotas.
    pub(crate) directory: Arc<Directory>,
    /// What says how large a message may be, wherever it comes from.
    pub(crate) settings: SmtpInboundSettings,
}

/// What the sessions ask of this server.
struct ImapSite {
    directory: Arc<Directory>,
    settings: SmtpInboundSettings,
    metrics: Arc<Metrics>,
    pseudonyms: Arc<Pseudonyms>,
}

impl Site for ImapSite {
    fn account_pseudonym(&self, account: AccountId) -> String {
        self.pseudonyms.of(Kind::Account, &account.to_string())
    }

    fn quota_bytes(&self, account: AccountId) -> Option<u64> {
        self.directory.snapshot().account(account)?.quota_bytes
    }

    fn max_message_size(&self) -> usize {
        self.settings.largest_message()
    }

    fn count(&self, event: Event) {
        self.metrics.count_imap(event);
    }
}

/// Signs in the peer of one connection with the credentials of the store.
pub(crate) struct StoredCredentials {
    pub(crate) auth: Arc<Auth>,
    pub(crate) store: Arc<Store>,
    /// That of the connection.
    pub(crate) over_tls: TlsProof,
    /// Shared by all of them.
    pub(crate) faults: Arc<SignInFaults>,
}

/// When a sign-in that could not be judged was last logged. Any peer can have
/// one, as often as it likes, for as long as the store does not answer.
pub(crate) struct SignInFaults {
    clock: Arc<dyn Clock>,
    logged_at: Mutex<Option<Duration>>,
}

impl SignInFaults {
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            logged_at: Mutex::default(),
        }
    }

    /// Whether to log one now: none was for [`SIGN_IN_FAULT_LOG_INTERVAL`].
    /// The caller does it when this says so, since it is not said twice.
    pub(crate) fn is_to_log(&self) -> bool {
        let now = self.clock.monotonic();
        let mut logged_at = self
            .logged_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let is_due =
            logged_at.is_none_or(|at| now.saturating_sub(at) >= SIGN_IN_FAULT_LOG_INTERVAL);
        if is_due {
            *logged_at = Some(now);
        }
        is_due
    }
}

impl SignIn for StoredCredentials {
    fn sign_in(&self, mut credential: Credential, peer: Peer) -> SigningIn<'_> {
        Box::pin(async move {
            // Moved, not copied: what is taken is wiped by whoever has it.
            let password = Password::new(std::mem::take(&mut *credential.password));
            let presented = tabellarius_auth::Credential {
                login: &credential.username,
                password,
            };
            let protocol = tabellarius_auth::Protocol::Imap;
            let asked =
                self.auth
                    .authenticate(&self.store, presented, protocol, &peer, &self.over_tls);
            match asked.await {
                Ok(Authenticated {
                    holder: Holder::Account { account, .. },
                    grant,
                }) => Ok(SignedIn {
                    account,
                    until: Box::pin(async move { grant.ended().await }),
                }),
                // Nothing but an account has a mailbox.
                Ok(Authenticated {
                    holder: Holder::SendingIdentity(_),
                    ..
                })
                | Err(SignInError::Refused) => Err(SignInFailure::Refused),
                Err(SignInError::Limited { wait }) => Err(SignInFailure::Limited { wait }),
                Err(SignInError::Unavailable(error)) => {
                    if self.faults.is_to_log() {
                        tracing::error!(
                            "a sign-in cannot be judged: {}; for a while, the metric of the events of IMAP alone counts the next ones",
                            describe(&error)
                        );
                    }
                    Err(SignInFailure::Unavailable)
                }
            }
        })
    }
}

/// Makes what the peer of an encrypted connection signs in through.
type SignInOver = Box<dyn Fn(TlsProof) -> Box<dyn SignIn> + Send + Sync>;

/// What serving the ports of IMAP needs.
pub(crate) struct Imap {
    server: Arc<Server>,
    sign_in_over: SignInOver,
    tls: Arc<ServerTls>,
    hosts: watch::Receiver<Arc<HostSet>>,
    metrics: Arc<Metrics>,
    pseudonyms: Arc<Pseudonyms>,
    connections: Admission,
    strangers: Admission,
    /// How long the sign-ins under way at a stop have, asked for when it
    /// comes.
    patience: Box<dyn Fn() -> Duration + Send + Sync>,
    /// When that is over. The first listener that stops sets it, for all.
    cut_at: OnceLock<Instant>,
}

impl Imap {
    pub(crate) fn new(
        mail: Mail,
        sign_in_over: impl Fn(TlsProof) -> Box<dyn SignIn> + Send + Sync + 'static,
        tls: Arc<ServerTls>,
        hosts: watch::Receiver<Arc<HostSet>>,
        metrics: Arc<Metrics>,
        pseudonyms: Arc<Pseudonyms>,
        patience: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Self {
        let site = ImapSite {
            directory: Arc::clone(&mail.directory),
            settings: mail.settings,
            metrics: Arc::clone(&metrics),
            pseudonyms: Arc::clone(&pseudonyms),
        };
        Self {
            server: Arc::new(Server::new(
                Arc::new(site),
                mail.store,
                mail.directory,
                mail.delivery,
            )),
            sign_in_over: Box::new(sign_in_over),
            tls,
            hosts,
            metrics,
            pseudonyms,
            connections: Admission::new(CAPS),
            strangers: Admission::new(STRANGER_CAPS),
            patience: Box::new(patience),
            cut_at: OnceLock::new(),
        }
    }

    /// Serves the connections of `listener` until `stop`. The sessions are
    /// then told and end, but for the sign-ins under way, which have the
    /// patience of the drain to be answered, the same moment for every
    /// listener.
    pub(crate) async fn run(
        self: Arc<Self>,
        port: ImapPort,
        listener: TcpListener,
        stop: CancellationToken,
    ) {
        let cut = CancellationToken::new();
        let mut connections = accept(
            Protocol::Imap(port),
            listener,
            &stop,
            |stream, peer, connections| {
                self.admit(port, stream, peer, connections, &stop, &cut);
            },
        )
        .await;
        let patience = || sleep((self.patience)()).deadline();
        let cut_at = *self.cut_at.get_or_init(patience);
        let ended = timeout_at(cut_at, nothing_under_way(&mut connections));
        if ended.await.is_err() {
            cut.cancel();
            nothing_under_way(&mut connections).await;
        }
    }

    /// Starts the session of `peer`, unless too many are open. It is told so
    /// where it reads plaintext, without waiting for it.
    fn admit(
        self: &Arc<Self>,
        port: ImapPort,
        stream: TcpStream,
        peer: SocketAddr,
        connections: &mut JoinSet<()>,
        stop: &CancellationToken,
        cut: &CancellationToken,
    ) {
        let places = self.connections.admit(peer.ip());
        let places = places.and_then(|place| Some((place, self.strangers.admit(peer.ip())?)));
        let Some((connection, stranger)) = places else {
            self.metrics.refused_imap_connections.inc();
            if port == ImapPort::StartTls {
                // One write into a buffer that is empty still. A peer that
                // does not get it finds the connection closed, which says the
                // same.
                let _ = stream
                    .into_std()
                    .and_then(|mut stream| stream.write_all(TURNED_AWAY));
            }
            return;
        };
        let span = connection_span(&self.pseudonyms, Protocol::Imap(port), peer);
        let peer = Peer::direct(peer.ip());
        let visit = Visit::new(peer, stranger, stop.child_token(), cut.clone());
        let imap = Arc::clone(self);
        connections.spawn(
            async move {
                imap.serve(port, stream, visit).await;
                drop(connection);
            }
            .instrument(span),
        );
    }

    async fn serve(&self, port: ImapPort, stream: TcpStream, visit: Visit) {
        let (stream, mut visit) = match port {
            ImapPort::Tls => (stream, visit),
            ImapPort::StartTls => match serve_plaintext(stream, visit, &self.server).await {
                Some(given_back) => given_back,
                None => return,
            },
        };
        let Some(stream) = self.encrypt(stream, &mut visit).await else {
            return;
        };
        // There is one for every stream whose handshake is over.
        if let Some(proof) = TlsProof::of(&stream) {
            let sign_in = (self.sign_in_over)(proof);
            serve(stream, visit, &self.server, &*sign_in).await;
        }
    }

    /// Makes the handshake, within the time `visit` has to sign in. One that
    /// fails is counted, and one under way when the server stops is dropped.
    async fn encrypt(
        &self,
        stream: TcpStream,
        visit: &mut Visit,
    ) -> Option<Box<ServerStream<TcpStream>>> {
        let hosts = Arc::clone(&self.hosts.borrow());
        let serves = Serves::Imap {
            mail_host: hosts.mail_host(),
        };
        let handshake = self.tls.accept(stream, serves);
        match visit.encrypt(&self.server, handshake).await? {
            Ok(Accepted::Stream(stream)) => return Some(stream),
            // A certification authority has no reason to come here.
            Ok(Accepted::Challenge) => {}
            Err(error) if self.tls.is_fault_to_log(serves, &error) => {
                tracing::error!(
                    %error,
                    "a TLS handshake of IMAP cannot be made; for a while, the metric of the failed handshakes alone counts the next ones"
                );
            }
            Err(error) => tracing::debug!(%error, "handshake refused"),
        }
        self.metrics.failed_tls_handshakes.inc();
        None
    }
}

/// Waits until `connections` have ended.
async fn nothing_under_way(connections: &mut JoinSet<()>) {
    while connections.join_next().await.is_some() {}
}

#[cfg(test)]
pub(crate) mod tests;
