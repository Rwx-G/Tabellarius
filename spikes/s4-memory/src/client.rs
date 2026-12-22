//! The load client: opens the TLS sessions, spread evenly over the
//! implicit-TLS ports (465, 993, 443) and the STARTTLS ports (25, 587, 143),
//! brings each to the idle state of its protocol, then keeps them idle
//! until the harness creates the release file. It then checks that every
//! session still answers (SMTP NOOP, IMAP DONE or NOOP, a line on the HTTP
//! event stream answered by a comment) and reports.
//!
//! With accounts, IMAP sessions log in to accounts in turn, select their
//! INBOX and IDLE; without (`accounts=0`, a run with no stores) they stay
//! unauthenticated after the greeting. HTTP sessions subscribe to the event
//! stream of accounts in turn. Before connecting, the client writes its
//! plan (`plan=`): the sessions per protocol, so the harness knows how many
//! mailboxes the server must report selected.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::conn::{self, Conn};
use crate::json::Json;
use crate::{Args, tls};

const SERVER_NAME: &str = "s4.example";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Smtp,
    Imap,
    Http,
}

/// (port, protocol, STARTTLS): the session ports, in the order sessions
/// are spread over them.
const PORTS: [(u16, Kind, bool); 6] = [
    (25, Kind::Smtp, true),
    (465, Kind::Smtp, false),
    (587, Kind::Smtp, true),
    (143, Kind::Imap, true),
    (993, Kind::Imap, false),
    (443, Kind::Http, false),
];

type ClientConn = Conn<TlsStream<TcpStream>>;

struct Plan {
    port: u16,
    kind: Kind,
    starttls: bool,
    /// The account to log in to or subscribe to; `None` without accounts.
    account: Option<usize>,
}

struct Outcome {
    port: u16,
    established: bool,
    alive: bool,
    error: Option<String>,
    version: Option<String>,
    group: Option<String>,
}

pub fn run(args: &Args) -> Result<Json, String> {
    let server = args.text("server")?.to_owned();
    let sessions: usize = args.number("sessions")?;
    let accounts: usize = args.number("accounts")?;
    let release = args.path("release")?;
    let plan_path = args.path("plan")?;
    let imap_logins = plans(sessions, accounts)
        .iter()
        .filter(|plan| plan.kind == Kind::Imap && plan.account.is_some())
        .count();
    std::fs::write(
        &plan_path,
        Json::obj()
            .with("sessions", sessions)
            .with("imap_logins", imap_logins)
            .render(),
    )
    .map_err(|error| format!("{}: {error}", plan_path.display()))?;
    let config = Arc::new(tls::client_config(args.text("ca")?)?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| format!("runtime: {error}"))?;
    runtime.block_on(drive(server, sessions, accounts, release, config))
}

fn plans(sessions: usize, accounts: usize) -> Vec<Plan> {
    let mut imap = 0;
    let mut http = 0;
    (0..sessions)
        .map(|index| {
            let (port, kind, starttls) = PORTS[index % PORTS.len()];
            let turn = match kind {
                Kind::Imap => {
                    imap += 1;
                    imap - 1
                }
                Kind::Http => {
                    http += 1;
                    http - 1
                }
                Kind::Smtp => 0,
            };
            let account = (accounts > 0).then(|| turn % accounts);
            Plan {
                port,
                kind,
                starttls,
                account,
            }
        })
        .collect()
}

async fn drive(
    server: String,
    sessions: usize,
    accounts: usize,
    release: PathBuf,
    config: Arc<rustls::ClientConfig>,
) -> Result<Json, String> {
    let connector = TlsConnector::from(config);
    let (released, on_release) = watch::channel(false);
    let established = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    let mut tasks = Vec::new();
    for plan in plans(sessions, accounts) {
        let server = server.clone();
        let connector = connector.clone();
        let on_release = on_release.clone();
        let established = Arc::clone(&established);
        tasks.push(tokio::spawn(async move {
            session(&server, &connector, &plan, on_release, &established).await
        }));
    }
    tokio::spawn(wait_for_release(release, released));
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(
            task.await
                .map_err(|error| format!("session task: {error}"))?,
        );
    }
    let held_seconds = started.elapsed().as_secs_f64();
    let established = outcomes
        .iter()
        .filter(|outcome| outcome.established)
        .count();
    let alive = outcomes.iter().filter(|outcome| outcome.alive).count();
    let mut per_port = Json::obj();
    for (port, _, _) in PORTS {
        let of_port: Vec<&Outcome> = outcomes.iter().filter(|o| o.port == port).collect();
        let sample = of_port.iter().find(|outcome| outcome.version.is_some());
        per_port.set(
            &port.to_string(),
            Json::obj()
                .with("sessions", of_port.len())
                .with(
                    "established",
                    of_port.iter().filter(|o| o.established).count(),
                )
                .with(
                    "alive_at_release",
                    of_port.iter().filter(|o| o.alive).count(),
                )
                .with("version", sample.and_then(|o| o.version.clone()))
                .with("group", sample.and_then(|o| o.group.clone())),
        );
    }
    let errors: Vec<Json> = outcomes
        .iter()
        .filter_map(|outcome| {
            outcome.error.as_ref().map(|error| {
                Json::obj()
                    .with("port", u64::from(outcome.port))
                    .with("error", error.clone())
            })
        })
        .collect();
    Ok(Json::obj()
        .with("pass", alive == sessions)
        .with("sessions", sessions)
        .with("established", established)
        .with("alive_at_release", alive)
        .with("seconds_from_start_to_release", held_seconds)
        .with("per_port", per_port)
        .with("errors", Json::Arr(errors)))
}

async fn wait_for_release(release: PathBuf, released: watch::Sender<bool>) {
    while !Path::new(&release).exists() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let _ = released.send(true);
}

async fn session(
    server: &str,
    connector: &TlsConnector,
    plan: &Plan,
    mut on_release: watch::Receiver<bool>,
    established: &AtomicUsize,
) -> Outcome {
    let mut outcome = Outcome {
        port: plan.port,
        established: false,
        alive: false,
        error: None,
        version: None,
        group: None,
    };
    let mut conn = match establish(server, connector, plan).await {
        Ok(conn) => conn,
        Err(error) => {
            outcome.error = Some(format!("establishing: {error}"));
            return outcome;
        }
    };
    outcome.established = true;
    established.fetch_add(1, Ordering::Relaxed);
    if let Some(stream) = conn.tls_stream() {
        let (_, connection) = stream.get_ref();
        outcome.version = connection
            .protocol_version()
            .map(|version| format!("{version:?}"));
        outcome.group = connection
            .negotiated_key_exchange_group()
            .map(|group| format!("{:?}", group.name()));
    }
    let mut line = String::new();
    loop {
        tokio::select! {
            changed = on_release.changed() => {
                if changed.is_err() || *on_release.borrow() {
                    break;
                }
            }
            read = conn.read_line(&mut line) => match read {
                // Notifications (IMAP untagged responses, event-stream data).
                Ok(Some(())) => {}
                Ok(None) => {
                    outcome.error = Some("closed by the server while idle".into());
                    return outcome;
                }
                Err(error) => {
                    outcome.error = Some(format!("while idle: {error}"));
                    return outcome;
                }
            },
        }
    }
    match check_alive(&mut conn, plan).await {
        Ok(()) => outcome.alive = true,
        Err(error) => outcome.error = Some(format!("at release: {error}")),
    }
    outcome
}

async fn expect(conn: &mut ClientConn, prefix: &str) -> Result<(), String> {
    let mut line = String::new();
    loop {
        match conn.read_line(&mut line).await {
            Ok(Some(())) if line.starts_with(prefix) => return Ok(()),
            Ok(Some(())) => {}
            Ok(None) => return Err(format!("closed while waiting for {prefix:?}")),
            Err(error) => return Err(format!("waiting for {prefix:?}: {error}")),
        }
    }
}

async fn send(conn: &mut ClientConn, text: &str) -> Result<(), String> {
    conn.send(text)
        .await
        .map_err(|error| format!("sending {:?}: {error}", text.trim_end()))
}

async fn wrap(connector: &TlsConnector, tcp: TcpStream) -> Result<TlsStream<TcpStream>, String> {
    let name = ServerName::try_from(SERVER_NAME).map_err(|error| error.to_string())?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|error| format!("handshake: {error}"))
}

async fn establish(
    server: &str,
    connector: &TlsConnector,
    plan: &Plan,
) -> Result<ClientConn, String> {
    let tcp = TcpStream::connect((server, plan.port))
        .await
        .map_err(|error| format!("connect {}: {error}", plan.port))?;
    let _ = tcp.set_nodelay(true);
    let mut conn: ClientConn = if plan.starttls {
        conn::plain(tcp)
    } else {
        conn::tls(wrap(connector, tcp).await?)
    };
    match plan.kind {
        Kind::Smtp => {
            expect(&mut conn, "220 ").await?;
            send(&mut conn, "EHLO client.s4.example\r\n").await?;
            expect(&mut conn, "250 ").await?;
            if plan.starttls {
                send(&mut conn, "STARTTLS\r\n").await?;
                expect(&mut conn, "220 ").await?;
                conn = upgrade(connector, conn).await?;
                send(&mut conn, "EHLO client.s4.example\r\n").await?;
                expect(&mut conn, "250 ").await?;
            }
        }
        Kind::Imap => {
            expect(&mut conn, "* OK").await?;
            if plan.starttls {
                send(&mut conn, "a0 STARTTLS\r\n").await?;
                expect(&mut conn, "a0 OK").await?;
                conn = upgrade(connector, conn).await?;
            }
            if let Some(account) = plan.account {
                send(&mut conn, &format!("a1 LOGIN user{account} secret\r\n")).await?;
                expect(&mut conn, "a1 OK").await?;
                send(&mut conn, "a2 SELECT INBOX\r\n").await?;
                expect(&mut conn, "a2 OK").await?;
                send(&mut conn, "a3 IDLE\r\n").await?;
                expect(&mut conn, "+ ").await?;
            }
        }
        Kind::Http => {
            send(
                &mut conn,
                &format!(
                    "GET /events?account={} HTTP/1.1\r\nHost: {SERVER_NAME}\r\nAccept: text/event-stream\r\n\r\n",
                    plan.account.unwrap_or(0)
                ),
            )
            .await?;
            expect(&mut conn, "HTTP/1.1 200").await?;
            let mut line = String::new();
            loop {
                match conn.read_line(&mut line).await {
                    Ok(Some(())) if line.is_empty() => break,
                    Ok(Some(())) => {}
                    Ok(None) => return Err("closed in the response head".into()),
                    Err(error) => return Err(format!("response head: {error}")),
                }
            }
        }
    }
    Ok(conn)
}

async fn upgrade(connector: &TlsConnector, conn: ClientConn) -> Result<ClientConn, String> {
    let tcp = conn
        .into_tcp()
        .ok_or_else(|| "STARTTLS inside TLS".to_owned())?;
    Ok(conn::tls(wrap(connector, tcp).await?))
}

async fn check_alive(conn: &mut ClientConn, plan: &Plan) -> Result<(), String> {
    match plan.kind {
        Kind::Smtp => {
            send(conn, "NOOP\r\n").await?;
            expect(conn, "250 ").await
        }
        Kind::Imap if plan.account.is_some() => {
            send(conn, "DONE\r\n").await?;
            expect(conn, "a3 OK").await
        }
        Kind::Imap => {
            send(conn, "a9 NOOP\r\n").await?;
            expect(conn, "a9 OK").await
        }
        Kind::Http => {
            send(conn, "ping\n").await?;
            expect(conn, ": alive").await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_spread_evenly_over_the_ports() {
        let sessions = PORTS.len() * 25;
        let plans = plans(sessions, 50);
        for (port, _, _) in PORTS {
            assert_eq!(plans.iter().filter(|plan| plan.port == port).count(), 25);
        }
    }

    #[test]
    fn imap_sessions_take_each_account_once_before_any_twice() {
        let plans = plans(PORTS.len() * 25, 50);
        let mut accounts: Vec<usize> = plans
            .iter()
            .filter(|plan| plan.kind == Kind::Imap)
            .filter_map(|plan| plan.account)
            .collect();
        accounts.sort_unstable();
        assert_eq!(accounts, (0..50).collect::<Vec<_>>());
    }

    #[test]
    fn without_accounts_no_session_logs_in() {
        assert!(
            plans(PORTS.len() * 25, 0)
                .iter()
                .all(|plan| plan.account.is_none())
        );
    }
}
