//! The client side of the admin socket: what `tabellarius admin` runs. It
//! talks to the server and never opens a store.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tabellarius_admin::{API_PREFIX, STATUS_PATH, Status, WriterState};
use tabellarius_types::limits::ADMIN_REQUEST_TIMEOUT;
use tokio::net::UnixStream;

/// The largest reply read.
const REPLY_MAX_BYTES: usize = 1 << 20;

/// How much longer than the server's own limit the command waits.
const GRACE: Duration = Duration::from_secs(5);

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ClientError {
    #[error("server not running: nothing answers on {}", .0.display())]
    NotRunning(PathBuf),
    #[error("cannot reach the server on {}: {source}; run this as root or the service user", path.display())]
    Unreachable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "the server closed the connection without an answer: it is stopping, it failed, or this user is neither root nor the service user"
    )]
    Closed(#[source] hyper::Error),
    #[error("the server answered {status}: {detail}")]
    Refused { status: StatusCode, detail: String },
    #[error("the server did not answer in time")]
    TimedOut,
    #[error("the answer of the server is not one this version knows")]
    Unreadable,
    #[error("cannot start: {0}")]
    Runtime(#[source] io::Error),
}

/// Asks the server on `socket` for its status.
pub(crate) fn status(socket: &Path) -> Result<Status, ClientError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?;
    let body = runtime.block_on(async {
        tokio::time::timeout(ADMIN_REQUEST_TIMEOUT + GRACE, get(socket, STATUS_PATH))
            .await
            .map_err(|_| ClientError::TimedOut)?
    })?;
    serde_json::from_slice(&body).map_err(|_| ClientError::Unreadable)
}

async fn get(socket: &Path, path: &str) -> Result<Vec<u8>, ClientError> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|source| match source.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                ClientError::NotRunning(socket.to_path_buf())
            }
            _ => ClientError::Unreachable {
                path: socket.to_path_buf(),
                source,
            },
        })?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the CLI socket client, one of the two HTTP clients outside fetch (AD-14)"
    )]
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(ClientError::Closed)?;
    let request = Request::get(format!("{API_PREFIX}{path}"))
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close")
        .body(Body::empty())
        .map_err(|_| ClientError::Unreadable)?;
    let exchange = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(ClientError::Closed)?;
        let status = response.status();
        let body = to_bytes(Body::new(response.into_body()), REPLY_MAX_BYTES)
            .await
            .map_err(|_| ClientError::Unreadable)?;
        if status.is_success() {
            return Ok(body.to_vec());
        }
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        Err(ClientError::Refused {
            status,
            detail: problem["detail"].as_str().unwrap_or("no detail").to_owned(),
        })
    };
    // The connection moves the bytes of the exchange, whose outcome tells
    // of its failure too.
    let (answer, _) = tokio::join!(exchange, connection);
    answer
}

/// A status as the command prints it.
pub(crate) struct Report<'a>(pub(crate) &'a Status);

impl fmt::Display for Report<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.0;
        writeln!(formatter, "version            {}", status.version)?;
        writeln!(
            formatter,
            "uptime             {}",
            Uptime(status.uptime_seconds)
        )?;
        for database in &status.databases {
            let writer = match database.writer {
                WriterState::Serving => "open",
                WriterState::Stopped => "writer stopped",
            };
            writeln!(formatter, "{:<18} {writer}", database.name)?;
        }
        writeln!(
            formatter,
            "account databases  {} open",
            status.open_account_databases
        )?;
        writeln!(formatter, "open intents       {}", status.open_intents)?;
        writeln!(formatter, "internal failures  {}", status.internal_failures)
    }
}

struct Uptime(u64);

impl fmt::Display for Uptime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (days, seconds) = (self.0 / 86_400, self.0 % 86_400);
        if days > 0 {
            write!(formatter, "{days}d ")?;
        }
        write!(
            formatter,
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        )
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_admin::DatabaseStatus;

    use super::*;

    #[test]
    fn a_report_shows_every_field() {
        let status = Status {
            version: "1.2.3".to_owned(),
            uptime_seconds: 2 * 86_400 + 3 * 3600 + 4 * 60 + 5,
            databases: vec![
                DatabaseStatus {
                    name: "global.db".to_owned(),
                    writer: WriterState::Serving,
                },
                DatabaseStatus {
                    name: "queue.db".to_owned(),
                    writer: WriterState::Stopped,
                },
            ],
            open_account_databases: 6,
            open_intents: 7,
            internal_failures: 8,
        };
        assert_eq!(
            Report(&status).to_string(),
            "version            1.2.3\n\
             uptime             2d 03:04:05\n\
             global.db          open\n\
             queue.db           writer stopped\n\
             account databases  6 open\n\
             open intents       7\n\
             internal failures  8\n"
        );
    }
}
