//! The client side of the admin socket: what `tabellarius admin` runs. It
//! talks to the server and never opens a store.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use tabellarius_admin::{
    ALERTS_PATH, API_PREFIX, AUDIT_VERIFY_PATH, AlertList, AuditVerification, SETTINGS_PATH,
    STATUS_PATH, SettingChange, SettingChanged, SettingView, Status, WriterState,
};
use tabellarius_types::limits::ADMIN_REQUEST_TIMEOUT;
use tokio::net::UnixStream;

use crate::dns_status::{DNS_STATUS_PATH, DnsStatus, DnsValidation};
use crate::utc::Utc;

/// The largest reply read.
const REPLY_MAX_BYTES: usize = 1 << 20;

/// What the server knows this client as: the audit log keeps it.
const USER_AGENT: &str = concat!("tabellarius/", env!("CARGO_PKG_VERSION"));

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
    #[error("there is no setting `{0}`")]
    NoSuchSetting(String),
    #[error("the server answered {status}: {detail}")]
    Refused { status: StatusCode, detail: String },
    #[error("the server did not answer in time")]
    TimedOut,
    #[error("the answer of the server is not one this version knows")]
    Unreadable,
    #[error("cannot start: {0}")]
    Runtime(#[source] io::Error),
}

/// The commands of the server on one admin socket, each on a connection of
/// its own.
pub(crate) struct AdminClient {
    socket: PathBuf,
}

impl AdminClient {
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// The status of the server.
    pub(crate) fn status(&self) -> Result<Status, ClientError> {
        self.call(Method::GET, STATUS_PATH, String::new())
    }

    /// Every setting of the server.
    pub(crate) fn settings(&self) -> Result<Vec<SettingView>, ClientError> {
        self.call(Method::GET, SETTINGS_PATH, String::new())
    }

    /// The setting `key`.
    pub(crate) fn setting(&self, key: &str) -> Result<SettingView, ClientError> {
        self.settings()?
            .into_iter()
            .find(|setting| setting.key == key)
            .ok_or_else(|| ClientError::NoSuchSetting(key.escape_debug().to_string()))
    }

    /// Changes the setting `key` to `value` for `reason`.
    pub(crate) fn change_setting(
        &self,
        key: &str,
        value: &str,
        reason: Option<&str>,
    ) -> Result<SettingChanged, ClientError> {
        let change = SettingChange {
            value: value.to_owned(),
            reason: reason.map(str::to_owned),
        };
        let body = serde_json::to_string(&change).map_err(|_| ClientError::Unreadable)?;
        let path = format!("{SETTINGS_PATH}/{}", path_segment(key));
        self.call(Method::PUT, &path, body)
    }

    /// Has the server verify its audit log.
    pub(crate) fn verify_audit_log(&self) -> Result<AuditVerification, ClientError> {
        self.call(Method::GET, AUDIT_VERIFY_PATH, String::new())
    }

    /// The alerts of the server.
    pub(crate) fn alerts(&self) -> Result<AlertList, ClientError> {
        self.call(Method::GET, ALERTS_PATH, String::new())
    }

    /// How the server resolves names.
    pub(crate) fn dns_status(&self) -> Result<DnsStatus, ClientError> {
        self.call(Method::GET, DNS_STATUS_PATH, String::new())
    }

    /// Sends one request with the JSON `body` and reads the answer.
    fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: String,
    ) -> Result<T, ClientError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(ClientError::Runtime)?;
        let answer = runtime.block_on(async {
            tokio::time::timeout(
                ADMIN_REQUEST_TIMEOUT + GRACE,
                exchange(&self.socket, method, path, body),
            )
            .await
            .map_err(|_| ClientError::TimedOut)?
        })?;
        serde_json::from_slice(&answer).map_err(|_| ClientError::Unreadable)
    }
}

/// `text` as one segment of a URL path: a key somebody mistyped reaches the
/// server as it was typed.
fn path_segment(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

async fn exchange(
    socket: &Path,
    method: Method,
    path: &str,
    body: String,
) -> Result<Vec<u8>, ClientError> {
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
    let request = Request::builder()
        .method(method)
        .uri(format!("{API_PREFIX}{path}"))
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close")
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .map_err(|_| ClientError::Unreadable)?;
    let answered = async {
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
    let (answer, _) = tokio::join!(answered, connection);
    answer
}

/// The alerts as the command prints them: a line of dates, then what each
/// says.
pub(crate) struct AlertReport<'a>(pub(crate) &'a AlertList);

impl fmt::Display for AlertReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.alerts.is_empty() {
            return writeln!(formatter, "no alerts");
        }
        for alert in &self.0.alerts {
            let raised = Utc(alert.raised_at_unix_ms);
            match alert.cleared_at_unix_ms {
                None => writeln!(formatter, "open     raised {raised}")?,
                Some(cleared) => writeln!(
                    formatter,
                    "cleared  raised {raised}  cleared {}",
                    Utc(cleared)
                )?,
            }
            writeln!(formatter, "         {}", OneLine(&alert.text))?;
        }
        if self.0.omitted > 0 {
            writeln!(
                formatter,
                "{} older cleared alerts not shown",
                self.0.omitted
            )?;
        }
        Ok(())
    }
}

/// The state of DNS as the command prints it.
pub(crate) struct DnsReport<'a>(pub(crate) &'a DnsStatus);

impl fmt::Display for DnsReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0.validation {
            DnsValidation::Available => writeln!(formatter, "DNSSEC validation  available")?,
            DnsValidation::Unavailable { reason } => {
                writeln!(
                    formatter,
                    "DNSSEC validation  unavailable, DANE is disabled"
                )?;
                writeln!(formatter, "reason             {}", OneLine(reason))?;
            }
        }
        match self.0.checked_at_unix_ms {
            Some(at) => writeln!(formatter, "last check         {}", Utc(at)),
            None => writeln!(formatter, "last check         none yet"),
        }
    }
}

/// Text from outside on one line of a terminal, its control characters
/// escaped.
struct OneLine<'a>(&'a str);

impl fmt::Display for OneLine<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for character in self.0.chars() {
            if character.is_control() {
                write!(formatter, "{}", character.escape_default())?;
            } else {
                write!(formatter, "{character}")?;
            }
        }
        Ok(())
    }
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

/// The settings as the command lists them.
pub(crate) struct Settings<'a>(pub(crate) &'a [SettingView]);

impl fmt::Display for Settings<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for setting in self.0 {
            writeln!(formatter, "{} = {}", setting.key, setting.value)?;
            writeln!(formatter, "    {}", setting.reason)?;
            writeln!(
                formatter,
                "    {}, {}, default {}",
                setting.kind, setting.bounds, setting.default
            )?;
            for note in notes(setting) {
                writeln!(formatter, "    {note}")?;
            }
            if setting.needs_restart {
                writeln!(formatter, "    a change applies at the next start")?;
            }
            if setting.weakens_security {
                writeln!(
                    formatter,
                    "    a change can weaken the security of the server"
                )?;
            }
            if setting.public {
                writeln!(formatter, "    shown to visitors who are not signed in")?;
            }
        }
        Ok(())
    }
}

/// What the value of `setting` in use does not tell by itself.
pub(crate) fn notes(setting: &SettingView) -> Vec<String> {
    let refused = setting.refused.iter().map(|refusal| {
        format!(
            "the default is in use, because the value set before the start was refused: {refusal}"
        )
    });
    let pending = setting
        .at_next_start
        .iter()
        .map(|value| format!("the value set, {value}, applies at the next start"));
    refused.chain(pending).collect()
}

/// The answer to a change of the setting `key`.
pub(crate) struct Changed<'a> {
    pub(crate) key: &'a str,
    pub(crate) changed: SettingChanged,
}

impl fmt::Display for Changed<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key = self.key;
        let at_next_start = match &self.changed {
            SettingChanged::Unchanged {
                value,
                at_next_start,
            } => {
                writeln!(formatter, "{key} is unchanged: {value}")?;
                at_next_start
            }
            SettingChanged::Changed {
                old,
                new,
                at_next_start,
            } => {
                writeln!(formatter, "{key}: {old} -> {new}")?;
                at_next_start
            }
        };
        if *at_next_start {
            writeln!(formatter, "it applies at the next start of the server")?;
        }
        Ok(())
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
    use tabellarius_admin::{Alert, DatabaseStatus, SettingSource};

    use super::*;

    #[test]
    fn a_key_is_one_path_segment_whatever_was_typed() {
        for (key, segment) in [
            ("server.drain_deadline", "server.drain_deadline"),
            ("a/../b?c", "a%2F..%2Fb%3Fc"),
            ("\u{e9} %", "%C3%A9%20%25"),
        ] {
            assert_eq!(path_segment(key), segment);
        }
    }

    #[test]
    fn a_list_shows_what_each_setting_entails() {
        let plain = SettingView {
            key: "a.plain".to_owned(),
            reason: "the tests".to_owned(),
            kind: "duration".to_owned(),
            value: "3s".to_owned(),
            default: "1500ms".to_owned(),
            bounds: "from 1s to 30s".to_owned(),
            source: SettingSource::Stored,
            refused: None,
            at_next_start: None,
            needs_restart: false,
            weakens_security: false,
            public: false,
        };
        let marked = SettingView {
            key: "a.marked".to_owned(),
            source: SettingSource::Default,
            at_next_start: Some("9s".to_owned()),
            needs_restart: true,
            weakens_security: true,
            public: true,
            ..plain.clone()
        };
        let refused = SettingView {
            key: "a.refused".to_owned(),
            source: SettingSource::DefaultForRefused,
            refused: Some("why".to_owned()),
            ..plain.clone()
        };
        let described = "\x20   the tests\n\x20   duration, from 1s to 30s, default 1500ms\n";
        assert_eq!(
            Settings(&[plain, marked, refused]).to_string(),
            format!(
                "a.plain = 3s\n{described}\
                 a.marked = 3s\n{described}\
                 \x20   the value set, 9s, applies at the next start\n\
                 \x20   a change applies at the next start\n\
                 \x20   a change can weaken the security of the server\n\
                 \x20   shown to visitors who are not signed in\n\
                 a.refused = 3s\n{described}\
                 \x20   the default is in use, because the value set before the start was \
                 refused: why\n"
            )
        );
    }

    #[test]
    fn a_change_tells_when_it_applies() {
        let shown = |changed| {
            Changed {
                key: "a.key",
                changed,
            }
            .to_string()
        };
        let changed = |at_next_start| SettingChanged::Changed {
            old: "1".to_owned(),
            new: "2".to_owned(),
            at_next_start,
        };
        assert_eq!(shown(changed(false)), "a.key: 1 -> 2\n");
        assert_eq!(
            shown(changed(true)),
            "a.key: 1 -> 2\nit applies at the next start of the server\n"
        );
        let unchanged = |at_next_start| SettingChanged::Unchanged {
            value: "2".to_owned(),
            at_next_start,
        };
        assert_eq!(shown(unchanged(false)), "a.key is unchanged: 2\n");
        assert_eq!(
            shown(unchanged(true)),
            "a.key is unchanged: 2\nit applies at the next start of the server\n"
        );
    }

    #[test]
    fn alerts_are_printed_with_their_times() {
        let alert = |text: &str, cleared_at_unix_ms| Alert {
            kind: "op-log-growth".to_owned(),
            subject: "global.db".to_owned(),
            text: text.to_owned(),
            raised_at_unix_ms: 1_796_515_200_000,
            cleared_at_unix_ms,
        };
        let list = AlertList {
            alerts: vec![
                alert("it lasts\nopen", None),
                alert("it ended", Some(1_796_518_861_000)),
            ],
            omitted: 3,
        };
        assert_eq!(
            AlertReport(&list).to_string(),
            "open     raised 2026-12-06 00:00:00 UTC\n\
             \x20        it lasts\\nopen\n\
             cleared  raised 2026-12-06 00:00:00 UTC  cleared 2026-12-06 01:01:01 UTC\n\
             \x20        it ended\n\
             3 older cleared alerts not shown\n"
        );
        let none = AlertList {
            alerts: Vec::new(),
            omitted: 0,
        };
        assert_eq!(AlertReport(&none).to_string(), "no alerts\n");
    }

    #[test]
    fn the_dns_report_says_why_validation_is_unavailable() {
        let unavailable = DnsStatus {
            validation: DnsValidation::Unavailable {
                reason: "no nameserver".to_owned(),
            },
            checked_at_unix_ms: None,
        };
        assert_eq!(
            DnsReport(&unavailable).to_string(),
            "DNSSEC validation  unavailable, DANE is disabled\n\
             reason             no nameserver\n\
             last check         none yet\n"
        );
        let available = DnsStatus {
            validation: DnsValidation::Available,
            checked_at_unix_ms: Some(1_796_515_200_000),
        };
        assert_eq!(
            DnsReport(&available).to_string(),
            "DNSSEC validation  available\n\
             last check         2026-12-06 00:00:00 UTC\n"
        );
    }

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
