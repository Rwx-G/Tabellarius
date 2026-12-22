//! The skeleton of `tabellarius serve`: one multi-thread Tokio runtime with
//! the AD-1 sizes, every listener of the server, one task per connection,
//! the hash semaphore, and (optionally) the account stores of `accounts`.
//!
//! Each session speaks just enough of its protocol to reach the state a
//! real idle session sits in: SMTP after EHLO (STARTTLS on 25 and 587), IMAP
//! in IDLE on a selected INBOX (STARTTLS on 143), HTTP on an event stream
//! (JMAP push). Implicit TLS on 465, 993 and 443. Port 80 and the loopback
//! admin listener are plaintext HTTP; the admin listener also serves the
//! harness's `/status`.
//!
//! Every session reads with the NFR-9 IMAP idle timeout, so a session the
//! run keeps idle holds one timer, as it would in the server.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::accounts::{self, Account, Depths, Event, Settings, Touch};
use crate::conn::{self, Conn};
use crate::json::Json;
use crate::{ALLOCATOR, Args, tls};

/// AD-1: `min(cores, 4)` worker threads.
const MAX_WORKERS: usize = 4;
/// AD-1: bounded blocking pool.
const BLOCKING_THREADS: usize = 16;
/// AD-1: concurrent password hashes.
const HASH_PERMITS: usize = 2;
/// NFR-9: IMAP idle timeout (30 minutes), longer than any run.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const HOSTNAME: &str = "s4.example";
/// Pause after a failed accept (descriptor exhaustion), so the loop does
/// not spin.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol {
    Smtp,
    Imap,
    Http,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Transport {
    /// TLS from the first byte.
    Implicit,
    /// Plaintext, upgraded by STARTTLS.
    StartTls,
    Plain,
}

/// Every public listener of the server.
const LISTENERS: [(u16, Protocol, Transport); 7] = [
    (25, Protocol::Smtp, Transport::StartTls),
    (465, Protocol::Smtp, Transport::Implicit),
    (587, Protocol::Smtp, Transport::StartTls),
    (143, Protocol::Imap, Transport::StartTls),
    (993, Protocol::Imap, Transport::Implicit),
    (80, Protocol::Http, Transport::Plain),
    (443, Protocol::Http, Transport::Implicit),
];

#[derive(Default)]
struct Stats {
    tls_open: [AtomicUsize; LISTENERS.len()],
    tls_closed: AtomicUsize,
    tls_failed: AtomicUsize,
    uid_map_bytes: AtomicUsize,
    selected_mailboxes: AtomicUsize,
}

struct State {
    acceptor: TlsAcceptor,
    accounts: Vec<Arc<Account>>,
    stats: Stats,
    /// Held as the server holds it; nothing hashes during an idle run.
    hashes: Arc<Semaphore>,
    config: Json,
}

/// Counts a TLS session from its handshake to its end.
struct TlsGuard<'a> {
    stats: &'a Stats,
    listener: usize,
}

impl<'a> TlsGuard<'a> {
    fn new(stats: &'a Stats, listener: usize) -> Self {
        stats.tls_open[listener].fetch_add(1, Ordering::Relaxed);
        Self { stats, listener }
    }
}

impl Drop for TlsGuard<'_> {
    fn drop(&mut self) {
        self.stats.tls_open[self.listener].fetch_sub(1, Ordering::Relaxed);
        self.stats.tls_closed.fetch_add(1, Ordering::Relaxed);
    }
}

/// The UID map of a selected mailbox, counted while it is held.
struct Selected<'a> {
    stats: &'a Stats,
    uids: Vec<u32>,
}

impl<'a> Selected<'a> {
    fn new(stats: &'a Stats, uids: Vec<u32>) -> Self {
        stats
            .uid_map_bytes
            .fetch_add(uids.capacity() * 4, Ordering::Relaxed);
        stats.selected_mailboxes.fetch_add(1, Ordering::Relaxed);
        Self { stats, uids }
    }
}

impl Drop for Selected<'_> {
    fn drop(&mut self) {
        self.stats
            .uid_map_bytes
            .fetch_sub(self.uids.capacity() * 4, Ordering::Relaxed);
        self.stats
            .selected_mailboxes
            .fetch_sub(1, Ordering::Relaxed);
    }
}

type ServerConn = Conn<TlsStream<TcpStream>>;

pub fn run(args: &Args) -> Result<(), String> {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let workers = cores.min(MAX_WORKERS);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(BLOCKING_THREADS)
        .thread_name("s4-runtime")
        .enable_all()
        .build()
        .map_err(|error| format!("runtime: {error}"))?;
    runtime.block_on(serve(args, cores, workers))
}

fn settings(args: &Args) -> Result<Option<Settings>, String> {
    let components: Vec<&str> = args.text_or("components", "").split(',').collect();
    if !components.contains(&"stores") {
        return Ok(None);
    }
    let channels = if components.contains(&"channels") {
        Some(Depths {
            submissions: args.number("submission_depth")?,
            events: args.number("event_depth")?,
        })
    } else {
        None
    };
    Ok(Some(Settings {
        data: args.path("data")?,
        accounts: args.number("accounts")?,
        readers: if components.contains(&"pools") {
            args.number("readers")?
        } else {
            1
        },
        touch: Touch::parse(args.text_or("touch", "light"))?,
        channels,
    }))
}

async fn serve(args: &Args, cores: usize, workers: usize) -> Result<(), String> {
    let tls_config = tls::server_config(args.text("chain")?, args.text("key")?)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    let settings = settings(args)?;
    let cache_kib: i64 = args.number("cache_kib")?;
    crate::sqlite::set_cache_kib(cache_kib);
    let accounts = match &settings {
        Some(settings) => accounts::open_all(settings).await?,
        None => Vec::new(),
    };
    let mut config = Json::obj()
        .with("allocator", ALLOCATOR)
        .with("malloc_arena_max", std::env::var("MALLOC_ARENA_MAX").ok())
        .with("components", args.text_or("components", ""))
        .with("cores_seen", cores)
        .with("worker_threads", workers)
        .with("max_blocking_threads", BLOCKING_THREADS)
        .with("hash_permits", HASH_PERMITS)
        .with("session_read_buffer_bytes", conn::READ_BUFFER)
        .with("session_write_buffer_bytes", conn::WRITE_BUFFER)
        .with("sqlite_cache_kib_per_connection", cache_kib);
    if let Some(settings) = &settings {
        config.set("accounts", u64::from(settings.accounts));
        config.set("read_connections_per_account", settings.readers);
        config.set("write_connections_per_account", 1u64);
        config.set("touch", settings.touch.name());
        config.set(
            "submission_channel_depth",
            settings.channels.map(|depths| depths.submissions),
        );
        config.set(
            "event_channel_depth",
            settings.channels.map(|depths| depths.events),
        );
    }
    let state = Arc::new(State {
        acceptor,
        accounts,
        stats: Stats::default(),
        hashes: Arc::new(Semaphore::new(HASH_PERMITS)),
        config,
    });
    for (index, (port, protocol, transport)) in LISTENERS.iter().copied().enumerate() {
        let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port)))
            .await
            .map_err(|error| format!("binding port {port}: {error}"))?;
        tokio::spawn(accept_loop(
            Arc::clone(&state),
            listener,
            index,
            protocol,
            transport,
        ));
    }
    let admin_address: SocketAddr = args
        .text("admin")?
        .parse()
        .map_err(|error| format!("admin=: {error}"))?;
    let admin = TcpListener::bind(admin_address)
        .await
        .map_err(|error| format!("binding the admin listener: {error}"))?;
    tokio::spawn(admin_loop(Arc::clone(&state), admin));
    let ready = PathBuf::from(args.text("ready")?);
    std::fs::write(&ready, format!("{}\n", std::process::id()))
        .map_err(|error| format!("{}: {error}", ready.display()))?;
    eprintln!("s4-memory serve: ready, pid {}", std::process::id());
    wait_for_stop().await;
    Ok(())
}

async fn wait_for_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn accept_loop(
    state: Arc<State>,
    listener: TcpListener,
    index: usize,
    protocol: Protocol,
    transport: Transport,
) {
    loop {
        let Ok((tcp, _peer)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = session(&state, tcp, index, protocol, transport).await;
        });
    }
}

async fn session(
    state: &State,
    tcp: TcpStream,
    index: usize,
    protocol: Protocol,
    transport: Transport,
) -> io::Result<()> {
    let mut guard = None;
    let mut conn: ServerConn = match transport {
        Transport::Implicit => {
            let stream = handshake(state, tcp).await?;
            guard = Some(TlsGuard::new(&state.stats, index));
            conn::tls(stream)
        }
        Transport::StartTls | Transport::Plain => conn::plain(tcp),
    };
    let starttls = transport == Transport::StartTls;
    match protocol {
        Protocol::Smtp => smtp(state, &mut conn, &mut guard, index, starttls).await,
        Protocol::Imap => imap(state, &mut conn, &mut guard, index, starttls).await,
        Protocol::Http => http(state, &mut conn).await,
    }
}

async fn handshake(state: &State, tcp: TcpStream) -> io::Result<TlsStream<TcpStream>> {
    state.acceptor.accept(tcp).await.inspect_err(|_| {
        state.stats.tls_failed.fetch_add(1, Ordering::Relaxed);
    })
}

/// STARTTLS: the plaintext buffers are dropped with whatever they held.
async fn upgrade<'a>(
    state: &'a State,
    conn: &mut ServerConn,
    guard: &mut Option<TlsGuard<'a>>,
    index: usize,
) -> io::Result<()> {
    let tcp = std::mem::replace(conn, Conn::Upgrading)
        .into_tcp()
        .ok_or_else(|| io::Error::other("STARTTLS inside TLS"))?;
    *conn = conn::tls(handshake(state, tcp).await?);
    *guard = Some(TlsGuard::new(&state.stats, index));
    Ok(())
}

/// The next line, or a commit notification while subscribed.
enum Next {
    Line,
    Event(u64),
    Closed,
}

/// `conn.read_line` keeps a partly read line across a cancelled read, so a
/// commit notification arriving mid-line loses nothing.
async fn next(
    conn: &mut ServerConn,
    line: &mut String,
    events: &mut Option<broadcast::Receiver<Event>>,
    account: Option<&Account>,
) -> io::Result<Next> {
    let read = async {
        match tokio::time::timeout(IDLE_TIMEOUT, conn.read_line(line)).await {
            Ok(Ok(Some(()))) => Ok(Next::Line),
            Ok(Ok(None)) => Ok(Next::Closed),
            Ok(Err(error)) => Err(error),
            Err(_) => Ok(Next::Closed),
        }
    };
    match events {
        None => read.await,
        Some(receiver) => {
            tokio::select! {
                result = read => result,
                event = receiver.recv() => match event {
                    Ok(event) => Ok(Next::Event(event.seq)),
                    // Skipped notifications: announce the latest state.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        Ok(Next::Event(account.map_or(0, Account::last_seq)))
                    }
                    Err(broadcast::error::RecvError::Closed) => Ok(Next::Closed),
                },
            }
        }
    }
}

async fn smtp<'a>(
    state: &'a State,
    conn: &mut ServerConn,
    guard: &mut Option<TlsGuard<'a>>,
    index: usize,
    starttls: bool,
) -> io::Result<()> {
    conn.send(&format!("220 {HOSTNAME} ESMTP s4-memory\r\n"))
        .await?;
    let mut line = String::new();
    let mut events = None;
    loop {
        match next(conn, &mut line, &mut events, None).await? {
            Next::Closed => return Ok(()),
            Next::Event(_) => {}
            Next::Line => {
                let verb = line
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                match verb.as_str() {
                    "EHLO" | "HELO" => {
                        let offer = if starttls && !conn.is_tls() {
                            "250-STARTTLS\r\n"
                        } else {
                            ""
                        };
                        conn.send(&format!(
                            "250-{HOSTNAME}\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n{offer}250 8BITMIME\r\n"
                        ))
                        .await?;
                    }
                    "STARTTLS" if starttls && !conn.is_tls() => {
                        conn.send("220 2.0.0 ready to start TLS\r\n").await?;
                        upgrade(state, conn, guard, index).await?;
                    }
                    "NOOP" => conn.send("250 2.0.0 OK\r\n").await?,
                    "QUIT" => {
                        conn.send("221 2.0.0 bye\r\n").await?;
                        return Ok(());
                    }
                    _ => conn.send("502 5.5.2 not implemented\r\n").await?,
                }
            }
        }
    }
}

fn account_of(state: &State, user: &str) -> Option<Arc<Account>> {
    let number: usize = user.strip_prefix("user")?.parse().ok()?;
    state.accounts.get(number).cloned()
}

async fn imap<'a>(
    state: &'a State,
    conn: &mut ServerConn,
    guard: &mut Option<TlsGuard<'a>>,
    index: usize,
    starttls: bool,
) -> io::Result<()> {
    conn.send("* OK [CAPABILITY IMAP4rev2 STARTTLS IDLE] s4-memory ready\r\n")
        .await?;
    let mut line = String::new();
    let mut account: Option<Arc<Account>> = None;
    let mut selected: Option<Selected<'_>> = None;
    let mut events = None;
    let mut idle_tag: Option<String> = None;
    loop {
        match next(conn, &mut line, &mut events, account.as_deref()).await? {
            Next::Closed => return Ok(()),
            Next::Event(seq) => {
                let exists = selected.as_ref().map_or(0, |mailbox| mailbox.uids.len());
                conn.send(&format!(
                    "* {exists} EXISTS\r\n* OK [HIGHESTMODSEQ {seq}]\r\n"
                ))
                .await?;
            }
            Next::Line => {
                if let Some(tag) = &idle_tag {
                    if line.eq_ignore_ascii_case("DONE") {
                        conn.send(&format!("{tag} OK IDLE terminated\r\n")).await?;
                        idle_tag = None;
                        events = None;
                    }
                    continue;
                }
                let mut words = line.split_whitespace();
                let tag = words.next().unwrap_or("*").to_owned();
                let command = words.next().unwrap_or("").to_ascii_uppercase();
                match command.as_str() {
                    "CAPABILITY" => {
                        conn.send(&format!(
                            "* CAPABILITY IMAP4rev2 STARTTLS IDLE\r\n{tag} OK done\r\n"
                        ))
                        .await?;
                    }
                    "STARTTLS" if starttls && !conn.is_tls() => {
                        conn.send(&format!("{tag} OK begin TLS\r\n")).await?;
                        upgrade(state, conn, guard, index).await?;
                    }
                    "LOGIN" => match words.next().and_then(|user| account_of(state, user)) {
                        Some(known) => {
                            account = Some(known);
                            conn.send(&format!("{tag} OK logged in\r\n")).await?;
                        }
                        None => {
                            conn.send(&format!("{tag} NO [AUTHENTICATIONFAILED] unknown user\r\n"))
                                .await?;
                        }
                    },
                    "SELECT" => {
                        drop(selected.take());
                        let uids = match &account {
                            Some(account) => accounts::select_inbox(account)
                                .await
                                .map_err(io::Error::other)?,
                            None => Vec::new(),
                        };
                        let exists = uids.len();
                        selected = Some(Selected::new(&state.stats, uids));
                        conn.send(&format!(
                            "* {exists} EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\n{tag} OK [READ-WRITE] selected\r\n"
                        ))
                        .await?;
                    }
                    "IDLE" => {
                        events = account.as_ref().and_then(|account| account.subscribe());
                        idle_tag = Some(tag);
                        conn.send("+ idling\r\n").await?;
                    }
                    "NOOP" => conn.send(&format!("{tag} OK done\r\n")).await?,
                    "LOGOUT" => {
                        conn.send(&format!("* BYE\r\n{tag} OK done\r\n")).await?;
                        return Ok(());
                    }
                    _ => conn.send(&format!("{tag} BAD unknown command\r\n")).await?,
                }
            }
        }
    }
}

/// Reads the rest of an HTTP request head; `false` at end of stream.
async fn read_head(conn: &mut ServerConn, line: &mut String) -> io::Result<bool> {
    loop {
        match tokio::time::timeout(IDLE_TIMEOUT, conn.read_line(line)).await {
            Ok(Ok(Some(()))) if line.is_empty() => return Ok(true),
            Ok(Ok(Some(()))) => {}
            Ok(Ok(None)) | Err(_) => return Ok(false),
            Ok(Err(error)) => return Err(error),
        }
    }
}

async fn http(state: &State, conn: &mut ServerConn) -> io::Result<()> {
    let mut request = String::new();
    let mut header = String::new();
    loop {
        match tokio::time::timeout(IDLE_TIMEOUT, conn.read_line(&mut request)).await {
            Ok(Ok(Some(()))) => {}
            Ok(Ok(None)) | Err(_) => return Ok(()),
            Ok(Err(error)) => return Err(error),
        }
        if !read_head(conn, &mut header).await? {
            return Ok(());
        }
        let target = request.split_whitespace().nth(1).unwrap_or("/");
        if let Some(number) = target.strip_prefix("/events?account=") {
            let account = account_of(state, &format!("user{number}"));
            conn.send("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n\r\n")
                .await?;
            let mut events = account.as_ref().and_then(|account| account.subscribe());
            let mut line = String::new();
            loop {
                match next(conn, &mut line, &mut events, account.as_deref()).await? {
                    Next::Closed => return Ok(()),
                    // The harness's liveness probe: any line gets a comment.
                    Next::Line => conn.send(": alive\n\n").await?,
                    Next::Event(seq) => conn.send(&format!("data: {seq}\n\n")).await?,
                }
            }
        }
        conn.send("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
            .await?;
    }
}

async fn admin_loop(state: Arc<State>, listener: TcpListener) {
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            continue;
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = admin(&state, tcp).await;
        });
    }
}

async fn admin(state: &State, tcp: TcpStream) -> io::Result<()> {
    let mut conn: ServerConn = conn::plain(tcp);
    let mut request = String::new();
    if conn.read_line(&mut request).await?.is_none() {
        return Ok(());
    }
    let mut header = String::new();
    loop {
        match conn.read_line(&mut header).await? {
            Some(()) if header.is_empty() => break,
            Some(()) => {}
            None => return Ok(()),
        }
    }
    let body = match request.split_whitespace().nth(1) {
        Some("/status") => status(state).render(),
        Some("/health/ready") => "ready\n".to_owned(),
        _ => "not found\n".to_owned(),
    };
    conn.send(&format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ))
    .await
}

fn status(state: &State) -> Json {
    let mut by_port = Json::obj();
    let mut open = 0;
    for (index, (port, _, _)) in LISTENERS.iter().enumerate() {
        let count = state.stats.tls_open[index].load(Ordering::Relaxed);
        open += count;
        by_port.set(&port.to_string(), count);
    }
    Json::obj()
        .with("pid", u64::from(std::process::id()))
        .with("config", state.config.clone())
        .with("tls_sessions_open", open)
        .with("tls_sessions_open_by_port", by_port)
        .with(
            "tls_sessions_closed",
            state.stats.tls_closed.load(Ordering::Relaxed),
        )
        .with(
            "tls_handshakes_failed",
            state.stats.tls_failed.load(Ordering::Relaxed),
        )
        .with("accounts_open", state.accounts.len())
        .with(
            "selected_mailboxes",
            state.stats.selected_mailboxes.load(Ordering::Relaxed),
        )
        .with(
            "uid_map_bytes",
            state.stats.uid_map_bytes.load(Ordering::Relaxed),
        )
        .with("hash_permits_available", state.hashes.available_permits())
        .with("proc_status", proc_status())
        .with("glibc_mallinfo2", mallinfo())
}

/// The memory and thread lines of `/proc/self/status`.
fn proc_status() -> Json {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut json = Json::obj();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':')
            && (key.starts_with("Rss") || key.starts_with("Vm") || key == "Threads")
        {
            json.set(key, value.trim().to_owned());
        }
    }
    json
}

#[repr(C)]
struct MallInfo2 {
    arena: usize,
    ordblks: usize,
    smblks: usize,
    hblks: usize,
    hblkhd: usize,
    usmblks: usize,
    fsmblks: usize,
    uordblks: usize,
    fordblks: usize,
    keepcost: usize,
}

unsafe extern "C" {
    fn mallinfo2() -> MallInfo2;
}

/// glibc's own allocator statistics: with an alternative allocator that
/// replaces malloc for the whole process, they stay near zero, which shows
/// the replacement took.
fn mallinfo() -> Json {
    // SAFETY: mallinfo2 takes no argument and returns a plain struct by
    // value (glibc 2.33 and later; the image has 2.36).
    let info = unsafe { mallinfo2() };
    Json::obj()
        .with("arena_bytes", info.arena)
        .with("mmapped_bytes", info.hblkhd)
        .with("in_use_bytes", info.uordblks)
        .with("free_in_arena_bytes", info.fordblks)
        .with("free_chunks", info.ordblks)
        .with("releasable_top_bytes", info.keepcost)
        .with("fastbin_free_bytes", info.fsmblks)
        .with("mmapped_chunks", info.hblks)
        .with("unused_smblks", info.smblks)
        .with("unused_usmblks", info.usmblks)
}
