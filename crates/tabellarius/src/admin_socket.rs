//! The admin Unix socket: `/api/v1/admin` for the local commands of root and
//! the service user (AD-30, AD-31).
//!
//! Two guards keep other users out. The socket file is readable and
//! writable by its owner alone; and the user on the other end, read from
//! the socket's credentials when the connection is accepted, must be root
//! or the user of this process, before a byte of the connection is read.

use std::fs::Permissions;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use tabellarius_http::{ConnectionLimits, serve_connection};
use tabellarius_types::limits::{
    ADMIN_BODY_MAX_BYTES, ADMIN_CONNECTIONS_MAX, ADMIN_HEADER_MAX_BYTES, ADMIN_HEADERS_MAX,
    ADMIN_IDLE_TIMEOUT, ADMIN_REQUEST_TIMEOUT,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use tracing::field::Empty;

use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};

const FILE_NAME: &str = "admin.sock";
const RUNTIME_DIRECTORY_VARIABLE: &str = "RUNTIME_DIRECTORY";
pub(crate) const DEFAULT_RUNTIME_DIRECTORY: &str = "/run/tabellarius";

/// The name of the protocol in the logs.
const PROTOCOL: &str = "admin";

/// How long accepting pauses after the system refused it, for lack of file
/// descriptors for instance.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

const LIMITS: ConnectionLimits = ConnectionLimits {
    header_bytes: ADMIN_HEADER_MAX_BYTES,
    headers: ADMIN_HEADERS_MAX,
    body_bytes: ADMIN_BODY_MAX_BYTES,
    header_timeout: ADMIN_IDLE_TIMEOUT,
    request_timeout: ADMIN_REQUEST_TIMEOUT,
    write_stall: ADMIN_IDLE_TIMEOUT,
};

/// Where the admin socket is: in the runtime directory systemd gives the
/// service.
pub(crate) fn path() -> PathBuf {
    in_runtime_directory(std::env::var(RUNTIME_DIRECTORY_VARIABLE).ok().as_deref())
}

/// systemd joins the directories of a unit that has several with colons.
fn in_runtime_directory(variable: Option<&str>) -> PathBuf {
    let directory = variable
        .and_then(|directories| directories.split(':').next())
        .filter(|directory| !directory.is_empty())
        .unwrap_or(DEFAULT_RUNTIME_DIRECTORY);
    Path::new(directory).join(FILE_NAME)
}

/// Why the admin socket did not open.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SocketError {
    #[error("the admin socket {} is in use: another server answers on it", .0.display())]
    InUse(PathBuf),
    #[error("{} is in the place of the admin socket and is not a socket", .0.display())]
    NotASocket(PathBuf),
    #[error("cannot open the admin socket {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// The listening socket and its file.
pub(crate) struct AdminSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl AdminSocket {
    /// Binds the socket at `path`. A socket file nothing answers on was left
    /// by a killed server, and is replaced: the caller holds the lock of the
    /// data directory, so it is not that of a server about to listen.
    pub(crate) fn bind(path: PathBuf) -> Result<Self, SocketError> {
        let failed = |source| SocketError::Io {
            path: path.clone(),
            source,
        };
        match std::fs::symlink_metadata(&path) {
            Ok(found) if !found.file_type().is_socket() => {
                return Err(SocketError::NotASocket(path));
            }
            Ok(_) => match std::os::unix::net::UnixStream::connect(&path) {
                Err(refused) if refused.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(&path).map_err(failed)?;
                }
                Ok(_) => return Err(SocketError::InUse(path)),
                Err(error) => return Err(failed(error)),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(failed(error)),
        }
        // The process umask already keeps other users out between the two
        // calls.
        let listener = UnixListener::bind(&path).map_err(failed)?;
        std::fs::set_permissions(&path, Permissions::from_mode(0o600)).map_err(failed)?;
        Ok(Self { listener, path })
    }
}

/// What serving the socket needs.
pub(crate) struct Service {
    pub(crate) api: Router,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) pseudonyms: Arc<Pseudonyms>,
    /// The user of this process.
    pub(crate) uid: u32,
}

impl Service {
    /// Serves `socket` until `stop`, then says goodbye to each connection
    /// and returns once all ended, cutting those left after `patience`, which
    /// is asked for when `stop` comes.
    pub(crate) async fn run(
        self,
        socket: AdminSocket,
        stop: CancellationToken,
        patience: impl FnOnce() -> Duration,
    ) {
        let AdminSocket { listener, path } = socket;
        let mut connections = JoinSet::new();
        let mut refused = false;
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                // The panic hook counted and logged one that panicked.
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept(), if connections.len() < ADMIN_CONNECTIONS_MAX => {
                    match accepted {
                        Ok((stream, _)) => {
                            if std::mem::take(&mut refused) {
                                tracing::info!("the admin socket accepts again");
                            }
                            self.admit(stream, &mut connections, &stop);
                        }
                        Err(error) => {
                            if !std::mem::replace(&mut refused, true) {
                                tracing::error!(%error, "the admin socket cannot accept");
                            }
                            tokio::select! {
                                () = stop.cancelled() => break,
                                () = sleep(ACCEPT_RETRY) => {}
                            }
                        }
                    }
                }
            }
        }
        // The file first: once the socket is closed, another server may put
        // its own there.
        if let Err(error) = std::fs::remove_file(&path) {
            tracing::warn!(%error, "the admin socket file stays behind");
        }
        drop(listener);
        let ended = timeout(patience(), async {
            while connections.join_next().await.is_some() {}
        });
        if ended.await.is_err() {
            tracing::warn!(
                connections = connections.len(),
                "connections cut at the drain deadline"
            );
            connections.shutdown().await;
        }
    }

    /// Starts serving `stream` when the user on its other end may
    /// administer the server; closes it unread otherwise.
    fn admit(&self, stream: UnixStream, connections: &mut JoinSet<()>, stop: &CancellationToken) {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let conn_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        // At the level of an error, so every line of the connection carries
        // it whatever the configured level.
        let span = tracing::error_span!("connection", conn_id, protocol = PROTOCOL, peer = Empty);
        let uid = match stream.peer_cred() {
            Ok(credentials) => credentials.uid(),
            Err(error) => {
                span.in_scope(|| {
                    tracing::error!(%error, "connection refused: its user cannot be read");
                });
                return;
            }
        };
        let peer = self.pseudonyms.of(Kind::Peer, &format!("uid {uid}"));
        span.record("peer", tracing::field::display(peer));
        if !may_administer(uid, self.uid) {
            self.metrics.refused_admin_peers.inc();
            span.in_scope(|| {
                tracing::warn!("connection refused: neither root nor the service user");
            });
            return;
        }
        let api = tabellarius_admin::for_local_peer(self.api.clone(), uid);
        let goodbye = stop.child_token();
        connections.spawn(
            async move {
                tracing::debug!("connection accepted");
                match serve_connection(stream, api, LIMITS, goodbye).await {
                    Ok(()) => tracing::debug!("connection closed"),
                    Err(error) => tracing::debug!(%error, "connection ended"),
                }
            }
            .instrument(span),
        );
    }
}

fn may_administer(uid: u32, own: u32) -> bool {
    uid == 0 || uid == own
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_is_in_the_first_runtime_directory() {
        for (variable, expected) in [
            (None, "/run/tabellarius/admin.sock"),
            (Some(""), "/run/tabellarius/admin.sock"),
            (Some("/run/other"), "/run/other/admin.sock"),
            (Some("/run/one:/run/two"), "/run/one/admin.sock"),
        ] {
            assert_eq!(in_runtime_directory(variable), Path::new(expected));
        }
    }

    #[test]
    fn only_root_and_the_service_user_may_administer() {
        assert!(may_administer(0, 990));
        assert!(may_administer(990, 990));
        for other in [1, 989, 991, 65_534, u32::MAX] {
            assert!(!may_administer(other, 990));
        }
    }
}
