//! Process-level tests: a server is started as a process, as another user,
//! under a service manager of the tests, and watched from outside.
//!
//! What the shipped binary can show is tested on it. What needs an invalid
//! registry, a writer to break or a handler that panics runs in this test
//! executable started again on [`child`], so the binary carries no switch
//! for it: the child runs the binary's own code with injected registries
//! and routes.

mod clock;
mod content;
mod harness;
mod imap;
pub(crate) mod inbound;
mod labeling;
mod outbound;
mod pruning;
mod reputation;
mod sandbox;
mod submission;

use std::ffi::OsString;
use std::future::poll_fn;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::num::NonZeroU64;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::{Next, from_fn};
use axum::response::Response;
use axum::routing::{get, post};
use rustix::process::Signal;
use tabellarius_acme::{AcmeFamily, AcmeOp, StoreCertificate};
use tabellarius_admin::{
    ACCOUNTS_PATH, ALERTS_PATH, API_PREFIX, DOMAINS_PATH, SETTINGS_PATH, STATUS_PATH, Status,
    VERIFICATION_SEGMENT,
};
use tabellarius_alert::Alerts;
use tabellarius_config::{Range, SetError, Setting, Settings, Value};
use tabellarius_crypto::{CREDENTIAL_NAME, CredentialName, MasterKeys, SigningKey, SigningKeyType};
use tabellarius_delivery::{Delivery, FanOut, IncomingMessage, Recipient, ReturnPath};
use tabellarius_directory::Directory;
use tabellarius_queue::{
    Envelope, Findings, InboundId, InboundMessage, Outcome, Recipient as EnvelopeRecipient,
    Target as InboundTarget,
};
use tabellarius_spam::{Layers, ServerRound};
use tabellarius_store::test_families::{
    Alpha, AlphaOp, Beta, CrashWidget, CreateWidget, FlakyNotes, Gamma, NoteFanOut, RunStatement,
    Zeta, create_test_account, test_master_keys,
};
use tabellarius_store::{
    ACCOUNT_IDLE_CLOSE, Batch, DatabaseName, Hanging, IntentId, IntentRegistry,
    JOURNAL_COMMIT_INTERVAL, KeyringFamily, LifecycleRegistry, MailboxRole, OpenPause, PausePoint,
    Registry, Store,
};
use tabellarius_tls::{ClientTls, PolicyText, TrustAnchors};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::address::Address;
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ACCOUNTS_PER_PAGE_MAX, ADMIN_BODY_MAX_BYTES, ADMIN_CONNECTIONS_MAX, ALIAS_TARGETS_MAX,
    ALIASES_PER_PAGE_MAX, DOMAINS_PER_PAGE_MAX, DRAIN_DEADLINE_DEFAULT, DRAIN_DEADLINE_MAX,
    DRAIN_DEADLINE_MIN, MTA_STS_MAX_AGE_DEFAULT, PREFLIGHT_OPTIONS_MAX, REFERENCE_ACCOUNTS,
    REFERENCE_LARGEST_MAILBOX_MESSAGES, REJECTION_LOG_RETENTION, SMTP_MESSAGE_SIZE_MAX_BYTES,
    SMTP_MESSAGE_SIZE_MIN_BYTES, STARTUP_DEADLINE, WEB_CONNECTIONS_PER_ADDRESS_MAX,
    WEB_IDLE_TIMEOUT,
};
use tabellarius_types::mta_sts::MtaStsMode;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use self::harness::{
    ADDRESS, ADDRESS_VARIABLE, FOREIGN_UID, PANIC_PAYLOAD, RELEASE_FILE, SERVICE_UID, Server, Site,
    assert_no_personal_data, now, wait_for, wait_until,
};
use crate::admin_socket::{AdminSocket, Service};
use crate::bootstrap::{Bootstrap, LogLevel};
use crate::dns_status::DNS_STATUS_PATH;
use crate::logging::tests::{Captured, scrubber};
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::registry::{InvalidRegistry, Registries, families, handlers, lifecycle};
use crate::settings::{Sections, ServerSettings};
use crate::test_nameserver::{Nameserver, Reply};
use crate::{exit_status, logging, settings};

/// Tells [`child`] what to be.
const CHILD_VARIABLE: &str = "TABELLARIUS_TEST_CHILD";

/// The roles of [`child`]; `invalid <registry>` is one more.
const BREAKABLE: &str = "breakable";
const HELD_OPEN: &str = "held-open";
/// Its spam filter never ends with some messages: [`inbound::endless`].
const ENDLESS: &str = "endless";
const EXTRA_SETTING: &str = "extra-setting";

/// The name of the server in the bootstrap files of the tests.
const MAIL_HOST: &str = "mail.example.com";

/// The table of a listener for `protocol`.
fn listener(protocol: &str, address: SocketAddr) -> String {
    format!("[[listeners]]\nprotocol = \"{protocol}\"\naddress = \"{address}\"\n")
}

/// An address of this host nothing listens on, nor will: each call has an IP
/// address of its own, so no other test can take the port before the server
/// does.
fn free_address() -> SocketAddr {
    static CALLS: AtomicU8 = AtomicU8::new(1);
    let own = Ipv4Addr::new(127, 100, 0, CALLS.fetch_add(1, Ordering::Relaxed));
    std::net::TcpListener::bind((own, 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
}

/// The account the tests create.
fn account() -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(7).expect("not zero"))
}

fn status_path() -> String {
    format!("{API_PREFIX}{STATUS_PATH}")
}

fn status_of(answer: Option<(u16, String)>) -> Status {
    let (code, body) = answer.expect("an answer");
    assert_eq!(code, 200, "{body}");
    serde_json::from_str(&body).expect("a status")
}

// ---------------------------------------------------------------------------
// The child process

/// The setting [`EXTRA_SETTING`] has beside those of this build: it needs a
/// restart and may weaken something.
const LAX: Setting<i64> = Setting {
    key: "test.lax",
    reason: "the tests need one",
    default: 1,
    bounds: Range { min: 0, max: 9 },
    needs_restart: true,
    weakens_security: true,
    public: false,
    personal: false,
};

/// The registries of this build with [`LAX`].
fn extra_setting() -> Result<Registries, InvalidRegistry> {
    let registries = Registries::assemble()?;
    Ok(Registries {
        settings: Sections::with(|settings| {
            settings.register(LAX);
        })?,
        ..registries
    })
}

/// The registries of this build with the test families, to break things
/// with, and one kind of intent whose handler always fails.
fn test_registries() -> Result<Registries, InvalidRegistry> {
    let ops = families(Registry::builder())
        .family::<Alpha>()
        .family::<Beta>()
        .family::<Gamma>()
        .family::<Zeta>()
        .build();
    let failing = FlakyNotes {
        failing: Arc::new(AtomicBool::new(true)),
        ..FlakyNotes::default()
    };
    let intents = handlers(IntentRegistry::builder()).handler(failing).build();
    Registries::checked(ops, lifecycle, intents, settings::assemble())
}

fn invalid_registries(kind: &str) -> Result<Registries, InvalidRegistry> {
    let ops = || Registry::builder().family::<KeyringFamily>();
    match kind {
        "op" => Registries::checked(
            ops().family::<KeyringFamily>().build(),
            lifecycle,
            IntentRegistry::builder().build(),
            settings::assemble(),
        ),
        "lifecycle" => Registries::checked(
            ops().build(),
            |registry| {
                LifecycleRegistry::builder(registry)
                    .log_stream(logging::SERVICE_LOG)
                    .log_stream(logging::SERVICE_LOG)
                    .build()
            },
            IntentRegistry::builder().build(),
            settings::assemble(),
        ),
        "intent" => Registries::checked(
            ops().build(),
            lifecycle,
            IntentRegistry::builder()
                .handler(tabellarius_store::test_families::GlobalNotes)
                .handler(tabellarius_store::test_families::GlobalNotes)
                .build(),
            settings::assemble(),
        ),
        "settings" => Registries::checked(
            ops().build(),
            lifecycle,
            IntentRegistry::builder().build(),
            Sections::with(|settings| {
                ServerSettings::register(settings);
            }),
        ),
        other => panic!("no such registry: {other}"),
    }
}

fn batch_of(op: AlphaOp) -> Batch {
    let actor = Actor {
        principal: Principal::System,
        reason: None,
        client: None,
    };
    let mut batch = Batch::new(actor, Origin::System, 0);
    batch.push::<Alpha>(op);
    batch
}

fn new_widget(label: &str) -> AlphaOp {
    AlphaOp::CreateWidget(CreateWidget {
        id: None,
        label: label.to_owned(),
    })
}

/// Commits `op` in `global.db` and says so in the log.
async fn commit(store: Arc<Store>, op: AlphaOp) -> StatusCode {
    tracing::info!("committing");
    match store.submit(DatabaseName::Global, batch_of(op)).await {
        Ok(_) => {
            tracing::info!("committed");
            StatusCode::OK
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Commits a widget its writer holds until [`Site::release_commit`].
async fn commit_held(store: Arc<Store>) -> StatusCode {
    const POINT: PausePoint = PausePoint::WriterCommit;
    store.arm_pause(POINT).expect("armed");
    let holding = async {
        while !store.wait_paused(POINT, Duration::ZERO).expect("open") {
            sleep(Duration::from_millis(1)).await;
        }
        tracing::info!("holding the commit");
        let release = crate::admin_socket::path().with_file_name(RELEASE_FILE);
        while !release.exists() {
            sleep(Duration::from_millis(1)).await;
        }
        store.release_pause(POINT).expect("open");
    };
    tokio::join!(commit(Arc::clone(&store), new_widget("held")), holding).0
}

/// An op that counts for as long as the process lives, in the middle of its
/// transaction, before it adds a widget.
fn endless_op() -> AlphaOp {
    AlphaOp::RunStatement(RunStatement {
        sql: "INSERT INTO alpha_widgets (label)
              WITH RECURSIVE counter(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM counter)
              SELECT 'endless' FROM counter WHERE n < 0;"
            .to_owned(),
        during_prepare: false,
    })
}

/// The API with one route per way to break the server.
fn breakable(
    api: Router,
    store: &Arc<Store>,
    alerts: &Arc<Alerts>,
    metrics: &Arc<Metrics>,
    background: &mut JoinSet<()>,
) -> Router {
    // Ends on a request, or with the API when the server drains.
    let (end, mut ending) = mpsc::channel::<()>(1);
    background.spawn(async move {
        ending.recv().await;
    });
    let held = Arc::clone(store);
    let committing = |op: fn() -> AlphaOp| {
        let store = Arc::clone(store);
        post(move || commit(Arc::clone(&store), op()))
    };
    let stopping = |name: DatabaseName| {
        let store = Arc::clone(store);
        post(move || async move {
            if let DatabaseName::Account(account) = name {
                create_test_account(&store, account).await.expect("created");
            }
            store
                .stop_writer(name, &format!("the writer panicked: {PANIC_PAYLOAD}"))
                .expect("stopped");
            StatusCode::OK
        })
    };
    let crash = || {
        AlphaOp::CrashWidget(CrashWidget {
            message: PANIC_PAYLOAD.to_owned(),
        })
    };
    let (raising, clearing) = (Arc::clone(alerts), Arc::clone(alerts));
    let metrics = Arc::clone(metrics);
    let hang = |part| {
        let store = Arc::clone(store);
        post(move || async move { store.hang(part).expect("open") })
    };
    let hung = |part| {
        let store = Arc::clone(store);
        get(move || async move { store.stopped(part).expect("open").to_string() })
    };
    let growth = || Alert::OpLogGrowthWithoutSnapshot {
        database: DatabaseName::Queue.to_string(),
        entries: 11,
        threshold: 10,
    };
    api.route("/commit-held", post(move || commit_held(Arc::clone(&held))))
        .route(
            "/raise",
            post(move || async move { raising.raise(growth()) }),
        )
        .route(
            "/clear",
            post(move || async move {
                clearing.clear(&AlertKey::op_log_growth(&DatabaseName::Queue.to_string()));
            }),
        )
        .route("/commit-forever", committing(endless_op))
        .route("/crash-op", committing(crash))
        .route(
            "/end-background",
            post(move || async move { end.try_send(()).expect("still running") }),
        )
        .route("/stop-global", stopping(DatabaseName::Global))
        .route("/stop-account", stopping(DatabaseName::Account(account())))
        .route("/panic", get(panicking))
        .route("/metrics", get(move || async move { metrics.exposed() }))
        .route("/hang/first-reading", hang(Hanging::Spool))
        .route("/hung/first-reading", hung(Hanging::Spool))
        .route("/hang/second-reading", hang(Hanging::SpoolReadAgain))
        .route("/hung/second-reading", hung(Hanging::SpoolReadAgain))
        .layer(from_fn(tell_a_waiting_change))
}

/// What the log says once a change waits for the writer.
const CHANGE_WAITS: &str = "a change waits";

/// Logs [`CHANGE_WAITS`] when a change the API makes, whose body is there
/// already, does not answer at once: what is left to wait for is its commit.
async fn tell_a_waiting_change(request: Request, next: Next) -> Response {
    if request.method() == Method::GET || !request.uri().path().starts_with(API_PREFIX) {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, ADMIN_BODY_MAX_BYTES).await.expect("a body");
    let mut answer = pin!(next.run(Request::from_parts(parts, Body::from(body))));
    let first = poll_fn(|context| Poll::Ready(answer.as_mut().poll(context))).await;
    if let Poll::Ready(answer) = first {
        return answer;
    }
    tracing::info!("{CHANGE_WAITS}");
    answer.await
}

async fn panicking() -> StatusCode {
    panic!("{PANIC_PAYLOAD}")
}

/// Not a test: the process the tests below start, told what to be by
/// [`CHILD_VARIABLE`].
#[test]
#[ignore = "the child process of the other tests; does nothing by itself"]
fn child() {
    let Some(role) = std::env::var_os(CHILD_VARIABLE) else {
        return;
    };
    let role = role.to_str().expect("text");
    let config = std::env::var_os("TABELLARIUS_TEST_CONFIG").expect("the bootstrap file");
    let status = match role.split_once(' ') {
        None => {
            if role == HELD_OPEN {
                hold_the_open(config.as_ref());
            }
            let registries = if role == EXTRA_SETTING {
                extra_setting()
            } else {
                test_registries()
            };
            let registries = registries.unwrap_or_else(|error| panic!("{error}"));
            // Beside the bootstrap file, where a test may write one.
            let resolv_conf = Path::new(&config).with_file_name("resolv.conf");
            if role == content::ISSUING {
                let extend = content::issuing;
                crate::supervisor::serve(config.as_ref(), &resolv_conf, registries, extend)
            } else {
                crate::supervisor::serve(config.as_ref(), &resolv_conf, registries, breakable)
            }
        }
        Some((_, kind)) => {
            let arguments = ["tabellarius", "serve", "--config"].map(OsString::from);
            crate::run(arguments.into_iter().chain([config]), || {
                invalid_registries(kind)
            })
        }
    };
    std::process::exit(i32::from(status));
}

/// `layers`, and in the [`child`] whose role is that, the one whose work never ends.
pub(crate) fn with_endless_work(layers: Layers) -> Layers {
    let role = std::env::var(CHILD_VARIABLE);
    match role.is_ok_and(|role| role == ENDLESS) {
        true => layers.then_server(ServerRound::new().with(inbound::endless::Endless)),
        false => layers,
    }
}

/// Holds the open of the store for as long as the process lives, and says
/// so once it is under way.
fn hold_the_open(config: &Path) {
    let bootstrap = Bootstrap::load(config).unwrap_or_else(|error| panic!("{error}"));
    let pause = OpenPause::arm(&bootstrap.data_directory);
    std::thread::spawn(move || {
        assert!(pause.wait(harness::PATIENCE), "the store does not open");
        tracing::info!("holding the open");
        std::mem::forget(pause);
    });
}

fn start_child(site: &Site, role: &str, watchdog: Option<Duration>) -> Server {
    site.start(child_command(site, role, watchdog))
}

fn child_command(site: &Site, role: &str, watchdog: Option<Duration>) -> Command {
    let own = std::env::current_exe().expect("this executable");
    let mut command = site.command(own, SERVICE_UID);
    command
        .args([
            "--exact",
            "process_tests::child",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_VARIABLE, role)
        .env("TABELLARIUS_TEST_CONFIG", site.config());
    if let Some(period) = watchdog {
        command.env("WATCHDOG_USEC", period.as_micros().to_string());
    }
    command
}

/// A child serving with [`breakable`], ready.
fn breakable_server(site: &Site, watchdog: Option<Duration>) -> Server {
    let mut server = start_child(site, BREAKABLE, watchdog);
    server.wait_ready();
    server
}

/// Opens the store of `site` in this process: its data directory is still
/// empty, or a copy.
async fn open_store(
    site: &Site,
    registries: Result<Registries, InvalidRegistry>,
    clock: Arc<dyn Clock>,
) -> Store {
    let keys = test_master_keys(&site.credentials()).expect("the test KEK");
    open_store_under(keys, site, registries, clock).await
}

/// [`open_store`], for data under other Master keys than those of the tests.
async fn open_store_under(
    keys: Arc<MasterKeys>,
    site: &Site,
    registries: Result<Registries, InvalidRegistry>,
    clock: Arc<dyn Clock>,
) -> Store {
    site.take_over_data();
    let registries = registries.unwrap_or_else(|error| panic!("{error}"));
    Store::open_with_intents(
        site.data(),
        keys,
        Arc::new(registries.ops),
        Arc::new(registries.intents),
        clock,
    )
    .await
    .expect("opened")
}

/// A site with a copy of the data of `site`, whose server ended, for this
/// process to open: the store refuses files of another user than the one
/// opening it.
fn copy_of(site: &Site) -> Site {
    let copy = Site::new();
    copy_files(&site.data(), &copy.data());
    copy
}

fn copy_files(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).expect("listed") {
        let path = entry.expect("entry").path();
        let to = to.join(path.file_name().expect("a name"));
        if path.is_file() {
            std::fs::copy(&path, &to).expect("copied");
        } else if path.is_dir() {
            if !to.exists() {
                std::fs::create_dir(&to).expect("created");
                let mode = path.metadata().expect("read").permissions();
                std::fs::set_permissions(&to, mode).expect("mode");
            }
            copy_files(&path, &to);
        }
    }
}

/// The labels of the widgets in the store of `site`, whose server ended.
fn widgets(site: &Site) -> Vec<String> {
    let copy = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&copy, test_registries(), Arc::new(SystemClock)).await;
        let labels = store
            .read(DatabaseName::Global, |reader| {
                reader
                    .prepare("SELECT label FROM alpha_widgets")?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<Vec<String>, _>>()
            })
            .await
            .expect("read");
        store.close().await.expect("closed");
        labels
    })
}

/// A site whose store is that of `site`, whose server ended, after `sql`
/// changed `global.db` behind the ops' back.
fn tampered(site: &Site, sql: &str) -> Site {
    let copy = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&copy, Registries::assemble(), Arc::new(SystemClock)).await;
        store
            .tamper(DatabaseName::Global, sql)
            .await
            .expect("tampered");
        store.close().await.expect("closed");
    });
    copy.hand_over();
    copy
}

fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

// ---------------------------------------------------------------------------
// The shipped binary

#[test]
fn a_server_is_ready_once_its_store_is_open_and_its_socket_answers() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();

    assert!(site.data().join("server.keys").is_file());
    let socket = std::fs::symlink_metadata(site.socket()).expect("the socket");
    assert!(socket.file_type().is_socket());
    assert_eq!(socket.permissions().mode() & 0o777, 0o600);
    assert_eq!(socket.uid(), SERVICE_UID);

    let status = status_of(server.request("GET", &status_path()));
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));

    for uid in [0, SERVICE_UID] {
        let output = site.admin_status(uid);
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "uid {uid}: {output:?}");
        for shown in [
            env!("CARGO_PKG_VERSION"),
            "global.db",
            "queue.db",
            "open intents",
        ] {
            assert!(printed.contains(shown), "{printed}");
        }
    }

    // A status that is not written is not a success.
    let full = std::fs::File::options()
        .write(true)
        .open("/dev/full")
        .expect("a full device");
    let output = site
        .command(harness::server_binary(), SERVICE_UID)
        .args(["admin", "status"])
        .stdout(full)
        .output()
        .expect("runs");
    assert!(!output.status.success(), "{output:?}");

    server.signal(Signal::INT);
    let (status, log) = server.wait_exit();
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(!site.socket().exists());
}

#[test]
fn the_credential_name_and_the_log_level_of_the_file_are_used() {
    let site = Site::new();
    std::fs::rename(
        site.credentials().join(CREDENTIAL_NAME),
        site.credentials().join("other-key"),
    )
    .expect("renamed");
    site.configure("log_level = \"debug\"\nmaster_key_credential = \"other-key\"\n");
    let mut command = site.serve_command();
    command.env("JOURNAL_STREAM", "8:1");
    let mut server = site.start(command);
    server.wait_ready();
    status_of(server.request("GET", &status_path()));
    let log = server.stop();
    let line = log
        .lines()
        .find(|line| line.contains("connection accepted"))
        .unwrap_or_else(|| panic!("no debug line: {log}"));
    assert!(line.starts_with("<7>DEBUG"), "{line}");
}

#[test]
fn a_store_with_an_op_this_build_does_not_know_exits_with_its_own_status() {
    let site = Site::new();
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::new(SystemClock)).await;
        store
            .submit(DatabaseName::Global, batch_of(new_widget("unknown")))
            .await
            .expect("committed");
        store.close().await.expect("closed");
    });
    site.hand_over();
    let (status, log) = site.serve().wait_exit();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::UNKNOWN_OP)),
        "{log}"
    );
}

#[test]
fn a_ready_message_that_cannot_be_sent_stops_the_start() {
    let site = Site::new();
    let mut command = site.serve_command();
    command.env("NOTIFY_SOCKET", site.runtime().join("nobody-listens"));
    let (status, log) = site.start(command).wait_exit();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    assert!(log.contains("not started"), "{log}");
    assert!(!site.socket().exists());
}

#[test]
fn a_bad_bootstrap_file_stops_the_start_and_names_the_key() {
    let site = Site::new();
    for (more, key) in [
        ("hostname = \"mail.example.com\"\n", "hostname"),
        (
            "[[listeners]]\nprotocol = \"smtp\"\n",
            "listeners[0].address",
        ),
        (
            "[[listeners]]\nprotocol = \"smtp\"\naddress = \"nowhere\"\n",
            "listeners[0].address",
        ),
    ] {
        site.configure(more);
        assert_file_refused(&site, key);
    }
    let long = format!("{}com", "a.".repeat(125));
    for name in ["mail", "a_b.example", &long] {
        site.configure("");
        let text = std::fs::read_to_string(site.config()).expect("read");
        site.write_config(&text.replace("mail.example.com", name));
        assert_file_refused(&site, "host_name");
    }
}

/// The server of `site` does not start, and names the key `key` of its
/// bootstrap file.
#[track_caller]
fn assert_file_refused(site: &Site, key: &str) {
    let server = site.serve();
    let (status, log) = server.wait_exit();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    assert!(log.contains(&site.config().display().to_string()), "{log}");
    assert!(log.contains(&format!("`{key}`")), "{log}");
    assert_eq!(site.data_files(), Vec::<std::path::PathBuf>::new());
    assert!(!site.socket().exists());
}

#[test]
fn a_listener_of_an_unserved_protocol_is_refused_alone() {
    let site = Site::new();
    site.configure(&listener("pop3", free_address()));
    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("listener refused: this build does not serve its protocol");
    status_of(server.request("GET", &status_path()));
    server.stop();
}

/// A connection to `address`.
fn dial(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&address, harness::PATIENCE).expect("connected");
    stream
        .set_read_timeout(Some(harness::PATIENCE))
        .expect("read timeout");
    stream
}

/// What the server answers to a request of `path` for `host`.
fn asked(address: SocketAddr, path: &str, host: &str) -> String {
    let mut stream = dial(address);
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("answered");
    answer
}

#[test]
fn the_web_listeners_are_open_when_the_server_is_ready() {
    let site = Site::new();
    let (https, http) = (free_address(), free_address());
    site.configure(&(listener("https", https) + &listener("http", http)));
    let mut server = site.serve();
    server.wait_ready();

    let redirected = asked(http, "/a/page", MAIL_HOST);
    assert!(redirected.starts_with("HTTP/1.1 308 "), "{redirected}");
    let location = format!("location: https://{MAIL_HOST}/a/page\r\n");
    assert!(redirected.contains(&location), "{redirected}");
    let foreign = asked(http, "/a/page", "other.example.net");
    assert!(foreign.starts_with("HTTP/1.1 421 "), "{foreign}");
    let token = asked(http, "/.well-known/acme-challenge/token", MAIL_HOST);
    assert!(token.starts_with("HTTP/1.1 404 "), "{token}");
    // Nothing is served there without TLS: an alert, or the end.
    let mut stream = dial(https);
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").expect("sent");
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    assert!(!answer.starts_with(b"HTTP"), "{answer:?}");

    let listed = site.administer(&["certificates", "list"]);
    for shown in [MAIL_HOST, "waiting: ", "acme.contact", "last attempt  none"] {
        assert!(listed.contains(shown), "{shown}: {listed}");
    }
    let settings = site.administer(&["config", "list"]);
    assert!(
        settings.contains("accepts the terms of service"),
        "{settings}"
    );
    let log = server.stop();
    for (address, port) in [(https, 443), (http, 80)] {
        let warned = |line: &&str| {
            line.contains(&format!("on port {port} of its public addresses"))
                && line.contains(&address.to_string())
        };
        assert_eq!(log.lines().filter(warned).count(), 1, "{port}: {log}");
    }
}

/// A key of `crypto` as rcgen takes it.
struct Held(SigningKey);

impl rcgen::PublicKeyData for Held {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for Held {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature = self.0.sign(message);
        signature.map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// `der` as a PEM certificate.
fn pem(der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in der.chunks(48) {
        for part in line.chunks(3) {
            let bits = part
                .iter()
                .chain(&[0, 0])
                .take(3)
                .fold(0, |bits, byte| bits << 8 | usize::from(*byte));
            for digit in 0..4 {
                text.push(if digit <= part.len() {
                    char::from(DIGITS[bits >> (18 - 6 * digit) & 63])
                } else {
                    '='
                });
            }
        }
        text.push('\n');
    }
    text + "-----END CERTIFICATE-----\n"
}

/// A certification authority of the tests.
struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    anchors: PathBuf,
}

impl Authority {
    /// One whose own certificate is in a file of `site`.
    fn of(site: &Site) -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("no names");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("generated");
        let certificate = params.self_signed(&key).expect("signed");
        let anchors = site.runtime().join("anchors.pem");
        std::fs::write(&anchors, pem(certificate.der())).expect("written");
        Self {
            issuer: rcgen::Issuer::new(params, key),
            anchors,
        }
    }

    /// Stores in `store` a certificate for `names`, those of the server or
    /// of the Hosted domain `domain`, as issuance does.
    async fn store_one(&self, store: &Store, domain: Option<&str>, names: &[&str]) {
        self.store_until(store, domain, names, None).await;
    }

    /// The same for one of ninety days that expires in `left`, if it says so.
    async fn store_until(
        &self,
        store: &Store,
        domain: Option<&str>,
        names: &[&str],
        left: Option<Duration>,
    ) {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let key = Held(SigningKey::generate(SigningKeyType::EcdsaP256).expect("generated"));
        let mut params = rcgen::CertificateParams::new(names.clone()).expect("names");
        let mut issued_at_unix_ms = SystemClock.now_unix_ms();
        if let Some(left) = left {
            let lifetime = Duration::from_secs(90 * 86_400);
            let age = i64::try_from((lifetime - left).as_millis()).expect("short");
            issued_at_unix_ms -= age;
            let since = u64::try_from(issued_at_unix_ms).expect("after 1970");
            params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_millis(since);
            params.not_after = params.not_before + lifetime;
        }
        let certificate = params.signed_by(&key, &self.issuer).expect("signed");
        let context = format!("acme_certificates\0{}\0{}", domain.unwrap_or_default(), 0);
        let sealed = store
            .seal_signing_key(&key.0, context.as_bytes())
            .expect("sealed");
        let actor = Actor::new(Principal::System);
        let mut batch = Batch::new(actor, Origin::System, SystemClock.now_unix_ms());
        batch.push::<AcmeFamily>(AcmeOp::StoreCertificate(StoreCertificate {
            domain: domain.map(str::to_owned),
            part: 0,
            names,
            key_type: SigningKeyType::EcdsaP256.name().to_owned(),
            key_generation: sealed.generation.get(),
            sealed_key: sealed.sealed,
            chain: pem(certificate.der()),
            directory: "https://ca.example.com/directory".to_owned(),
            issued_at_unix_ms,
        }));
        store
            .submit(DatabaseName::Global, batch)
            .await
            .expect("committed");
    }

    /// What the server at `address` answers to a request of `/` for `host`
    /// under a certificate of this authority; nothing when it has none.
    fn asked(&self, address: SocketAddr, host: &str) -> Option<String> {
        self.asked_for(address, host, host, "/")
    }

    /// What it answers to a request of `path` for `host` after a handshake
    /// for `server_name`.
    fn asked_for(
        &self,
        address: SocketAddr,
        server_name: &str,
        host: &str,
        path: &str,
    ) -> Option<String> {
        self.asked_by("GET", address, server_name, host, path)
    }

    /// The same by another method, without a body.
    fn asked_by(
        &self,
        method: &str,
        address: SocketAddr,
        server_name: &str,
        host: &str,
        path: &str,
    ) -> Option<String> {
        let stream = dial(address);
        stream.set_nonblocking(true).expect("set");
        current_thread().block_on(async {
            let anchors = TrustAnchors::read(&self.anchors).await.expect("anchors");
            let stream = tokio::net::TcpStream::from_std(stream).expect("a stream");
            let mut stream = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock))
                .connect(&anchors, server_name, stream)
                .await
                .ok()?;
            let request =
                format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.expect("sent");
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.expect("read");
            Some(answer)
        })
    }
}

/// The whole of the shipped wiring, from the row to the handshake: the
/// certificate a server before it stored is served as soon as the server is
/// ready, without any order.
#[test]
fn a_stored_certificate_is_served_as_soon_as_the_server_is_ready() {
    let site = Site::new();
    let https = free_address();
    site.configure(&listener("https", https));
    let authority = Authority::of(&site);
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        authority.store_one(&store, None, &[MAIL_HOST]).await;
        store.close().await.expect("closed");
    });
    site.hand_over();

    let mut server = site.serve();
    server.wait_ready();
    let answer = authority.asked(https, MAIL_HOST).expect("a handshake");
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    let listed = site.administer(&["certificates", "list"]);
    assert!(
        listed.contains("https://ca.example.com/directory"),
        "{listed}"
    );
    server.stop();
}

// ---------------------------------------------------------------------------
// The names of the Hosted domains: port 80 and certificates

/// The line of `certificates list` with the names of the group `group`, when
/// there is one.
fn names_listed(site: &Site, group: &str) -> Option<String> {
    let listed = site.administer(&["certificates", "list"]);
    let mut lines = listed.lines().skip_while(|line| *line != group);
    let names = lines.nth(1)?.trim_start().strip_prefix("names")?;
    Some(names.trim_start().to_owned())
}

/// Whether port 80 of the server at `address` redirects a request for
/// `host`, rather than say that it is no name of the server.
fn redirects(address: SocketAddr, host: &str) -> bool {
    let answer = asked(address, "/", host);
    let redirected = answer.starts_with("HTTP/1.1 308 ");
    assert!(
        redirected || answer.starts_with("HTTP/1.1 421 "),
        "{answer}"
    );
    redirected
}

#[test]
fn the_names_of_a_domain_are_followed_while_the_server_runs() {
    const CLIENT: &str = "imap.example.org";
    /// Its names are looked up after those of [`DOMAIN`].
    const LATER_DOMAIN: &str = "zone.example";
    let site = Site::new();
    let nameserver = Nameserver::on("127.0.53.2", |_| Reply::Failure);
    nameserver.name_in(&site.config().with_file_name("resolv.conf"));
    let http = free_address();
    site.configure(&listener("http", http));
    let server = breakable_server(&site, None);
    site.administer(&["config", "set", "acme.contact", ADDRESS]);
    wait_until("the names of the server are looked up", || {
        nameserver.was_asked(MAIL_HOST)
    });
    let derived = [format!("mta-sts.{DOMAIN}"), format!("autoconfig.{DOMAIN}")];
    for name in &derived {
        assert!(!redirects(http, name), "{name}");
        assert!(!nameserver.was_asked(name), "{name}");
    }

    // Port 80 is asked at once after each command, without a wait.
    site.administer(&["domain", "add", DOMAIN]);
    for name in &derived {
        assert!(redirects(http, name), "{name}");
        wait_until("the names of the domain are looked up", || {
            nameserver.was_asked(name)
        });
    }
    // The domain itself is no host of the server.
    assert!(!redirects(http, DOMAIN));
    assert!(!redirects(http, CLIENT));
    site.administer(&["domain", "host-name", "add", DOMAIN, CLIENT]);
    assert!(redirects(http, CLIENT));
    wait_until("the client host name is looked up", || {
        nameserver.was_asked(CLIENT)
    });
    let names = format!("autoconfig.{DOMAIN}, {CLIENT}, mta-sts.{DOMAIN}");
    assert_eq!(names_listed(&site, DOMAIN), Some(names));
    site.administer(&["domain", "host-name", "remove", DOMAIN, CLIENT]);
    assert!(!redirects(http, CLIENT));

    site.administer(&["domain", "remove", DOMAIN]);
    for name in &derived {
        assert!(!redirects(http, name), "{name}");
    }
    assert!(redirects(http, MAIL_HOST));
    wait_until("the domain has no certificate to get", || {
        names_listed(&site, DOMAIN).is_none()
    });
    // A change of the names has all of them looked up again.
    nameserver.forget();
    site.administer(&["domain", "add", LATER_DOMAIN]);
    wait_until("the names of the next domain are looked up", || {
        nameserver.was_asked(&format!("mta-sts.{LATER_DOMAIN}"))
    });
    for name in derived.iter().map(String::as_str).chain([CLIENT]) {
        assert!(!nameserver.was_asked(name), "{name}");
    }
    server.stop();
}

/// Adds [`DOMAIN`] with the client host name `client` to the empty store of
/// `site`, a certificate of `authority` for all its names and one for
/// [`MAIL_HOST`].
fn store_a_domain(site: &Site, authority: &Authority, client: &str) {
    store_a_domain_until(site, authority, client, None);
}

/// The same, the certificate of the domain being one that expires in `left`.
fn store_a_domain_until(site: &Site, authority: &Authority, client: &str, left: Option<Duration>) {
    let name = |text: &str| DomainName::parse(text).expect("a name");
    current_thread().block_on(async {
        let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let hosts = Bootstrap::load(&site.config()).expect("valid").hosts;
        let directory = Directory::load(hosts, Vec::new(), &store)
            .await
            .expect("loaded");
        let actor = Actor::new(Principal::System);
        directory
            .create_domain(&store, actor.clone(), 0, name(DOMAIN), None)
            .await
            .expect("added");
        directory
            .add_host_name(&store, actor, 0, name(DOMAIN), name(client))
            .await
            .expect("added");
        directory.finish().await;
        let names = [
            &format!("autoconfig.{DOMAIN}"),
            client,
            &format!("mta-sts.{DOMAIN}"),
        ];
        authority
            .store_until(&store, Some(DOMAIN), &names, left)
            .await;
        authority.store_one(&store, None, &[MAIL_HOST]).await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
    site.hand_over();
}

/// The groups with a certificate in the store of `site`, stopped.
fn groups_stored(site: &Site) -> String {
    stored(
        site,
        "SELECT group_concat(CASE domain WHEN '' THEN 'server' ELSE domain END, ' ' ORDER BY domain)
         FROM acme_certificates",
    )
}

#[test]
fn the_certificate_of_a_domain_outlives_restarts_and_goes_with_the_domain() {
    let site = Site::new();
    let https = free_address();
    site.configure(&listener("https", https));
    let authority = Authority::of(&site);
    let client = "imap.example.org";
    store_a_domain(&site, &authority, client);
    let of_domain = [client, "autoconfig.example.org", "mta-sts.example.org"];
    for _ in 0..2 {
        let mut server = site.serve();
        server.wait_ready();
        for name in of_domain.into_iter().chain([MAIL_HOST]) {
            assert!(authority.asked(https, name).is_some(), "{name}");
        }
        server.stop();
        assert_eq!(groups_stored(&site), format!("server {DOMAIN}"));
    }

    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "remove", DOMAIN]);
    for name in of_domain {
        wait_until("the certificate is out of use", || {
            authority.asked(https, name).is_none()
        });
    }
    assert!(authority.asked(https, MAIL_HOST).is_some());
    wait_until("the domain has no certificate", || {
        names_listed(&site, DOMAIN).is_none()
    });
    server.stop();
    assert_eq!(groups_stored(&site), "server");
}

/// The alert about a certificate, from the job to the list the Operator
/// reads: nothing is ordered without a contact.
#[test]
fn a_certificate_near_its_end_has_one_alert_which_goes_with_its_domain() {
    let site = Site::new();
    site.configure(&listener("https", free_address()));
    let authority = Authority::of(&site);
    let left = Duration::from_secs(10 * 86_400);
    store_a_domain_until(&site, &authority, "imap.example.org", Some(left));
    let told = format!("the certificate {DOMAIN} of ");
    // Its dates and its text. An alert about the DNS of the machine the test
    // runs on may stand beside it.
    let listed = || {
        let shown = site.administer(&["alerts", "list"]);
        let entries = shown.lines().zip(shown.lines().skip(1));
        let mut about = entries.filter(|(_, text)| text.contains("the certificate "));
        let entry = about.next().map(|(dates, text)| format!("{dates}\n{text}"));
        assert!(about.next().is_none(), "{shown}");
        entry.unwrap_or_default()
    };
    let mut first = None;
    for _ in 0..2 {
        let mut server = site.serve();
        server.wait_ready();
        wait_until("the alert", || listed().contains(&told));
        let listed = listed();
        assert!(listed.contains("acme.contact"), "{listed}");
        // The date it was raised at included.
        assert_eq!(first.get_or_insert_with(|| listed.clone()), &listed);
        server.stop();
        let count = "SELECT count(*) || ' ' || count(cleared_at) FROM alerts
                     WHERE kind = 'certificate-expiry'";
        assert_eq!(stored(&site, count), "1 0");
    }

    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "remove", DOMAIN]);
    wait_until("the alert is closed", || listed().starts_with("cleared "));
    server.stop();
    let count = "SELECT count(*) || ' ' || count(cleared_at) FROM alerts
                 WHERE kind = 'certificate-expiry'";
    assert_eq!(stored(&site, count), "1 1");
}

/// The policy of a domain as another mail server reads it, from the command
/// that sets its mode to the document.
#[test]
fn the_mta_sts_policy_of_a_domain_follows_the_commands() {
    const PATH: &str = "/.well-known/mta-sts.txt";
    let site = Site::new();
    let https = free_address();
    site.configure(&listener("https", https));
    let authority = Authority::of(&site);
    store_a_domain(&site, &authority, "imap.example.org");
    let mut server = site.serve();
    server.wait_ready();
    let host = format!("mta-sts.{DOMAIN}");
    let policy = |mode: &str, max_age: u64| {
        let answer = authority.asked_for(https, &host, &host, PATH);
        let answer = answer.expect("a handshake");
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        let (_, document) = answer.split_once("\r\n\r\n").expect("a body");
        let expected =
            format!("version: STSv1\r\nmode: {mode}\r\nmx: {MAIL_HOST}\r\nmax_age: {max_age}\r\n");
        assert_eq!(document, expected);
    };
    policy("testing", MTA_STS_MAX_AGE_DEFAULT.as_secs());
    for mode in MtaStsMode::ALL {
        let printed = site.administer(&["domain", "set-mta-sts", DOMAIN, mode.name()]);
        assert!(printed.contains(mode.name()), "{printed}");
        policy(mode.name(), MTA_STS_MAX_AGE_DEFAULT.as_secs());
    }
    site.administer(&["config", "set", "mta_sts.max_age", "24h"]);
    policy(MtaStsMode::Enforce.name(), 86_400);

    for (server_name, host, status) in [
        (host.as_str(), MAIL_HOST, 421),
        (MAIL_HOST, &host, 421),
        (MAIL_HOST, MAIL_HOST, 404),
    ] {
        let answer = authority.asked_for(https, server_name, host, PATH);
        let answer = answer.expect("a handshake");
        let expected = format!("HTTP/1.1 {status} ");
        assert!(answer.starts_with(&expected), "{server_name}: {answer}");
    }
    server.stop();
}

/// The mail host of the bootstrap file becomes a client host name a domain
/// has already: the name is the server's from then on, and is served by the
/// certificate of the domain, the only one that has it, even once the domain
/// is gone.
#[test]
fn a_name_the_server_takes_from_a_domain_stays_served() {
    let site = Site::new();
    let (https, http) = (free_address(), free_address());
    let listeners = listener("https", https) + &listener("http", http);
    site.configure(&listeners);
    let authority = Authority::of(&site);
    let shared = "imap.example.org";
    store_a_domain(&site, &authority, shared);
    site.write_config(&format!(
        "data_directory = \"{}\"\nhost_name = \"{shared}\"\n{listeners}",
        site.data().display()
    ));

    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("is a name of the server itself");
    let of_domain = "autoconfig.example.org, mta-sts.example.org".to_owned();
    let of_server = format!("{shared}, content.{shared}");
    assert_eq!(names_listed(&site, DOMAIN), Some(of_domain));
    assert_eq!(names_listed(&site, "server"), Some(of_server));
    assert!(authority.asked(https, shared).is_some());
    assert!(authority.asked(https, "mta-sts.example.org").is_some());
    assert!(redirects(http, shared));
    assert!(!redirects(http, MAIL_HOST));
    assert!(authority.asked(https, MAIL_HOST).is_none());

    site.administer(&["domain", "remove", DOMAIN]);
    wait_until("the names of the domain are out of use", || {
        authority.asked(https, "mta-sts.example.org").is_none()
    });
    assert!(!redirects(http, "mta-sts.example.org"));
    assert!(authority.asked(https, shared).is_some());
    assert!(redirects(http, shared));
    server.stop();
    // Again after a start, which reads the row of the domain that is gone.
    let mut server = site.serve();
    server.wait_ready();
    assert!(authority.asked(https, shared).is_some());
    server.stop();
}

#[test]
fn a_listener_that_cannot_be_opened_stops_the_start_with_the_reason() {
    let site = Site::new();
    let taken = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bound");
    let address = taken.local_addr().expect("an address");
    for protocol in ["https", "http"] {
        site.configure(&listener(protocol, address));
        let server = site.serve();
        let (status, log) = server.wait_exit();
        assert_eq!(
            status.code(),
            Some(i32::from(exit_status::FAILURE)),
            "{log}"
        );
        for part in ["not started", protocol, &address.to_string()] {
            assert!(log.contains(part), "{part}: {log}");
        }
        assert!(!log.contains("INFO ready"), "{log}");
    }
}

/// The peers past the share of an address are turned away at once, and those
/// that never finish their request do not hold the drain.
#[test]
fn one_peer_cannot_take_the_web_listeners() {
    let site = Site::new();
    let (https, http) = (free_address(), free_address());
    site.configure(&(listener("https", https) + &listener("http", http)));
    let mut server = site.serve();
    server.wait_ready();
    let mut held: Vec<_> = (0..WEB_CONNECTIONS_PER_ADDRESS_MAX)
        .map(|index| {
            let (address, start) = if index % 2 == 0 {
                (https, &b"\x16\x03\x01"[..])
            } else {
                (http, &b"GET / HTTP/1.1\r\n"[..])
            };
            let mut stream = dial(address);
            stream.write_all(start).expect("sent");
            stream
        })
        .collect();
    wait_until("a refusal", || {
        let mut asked = dial(http);
        asked
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("read timeout");
        let refused = matches!(asked.read(&mut [0]), Ok(0));
        // The listeners accept side by side: this one may have the place of
        // one dialed before it, and keeps it.
        held.push(asked);
        refused
    });
    site.administer(&["config", "set", DRAIN, "20s"]);
    let signalled = now();
    let log = server.stop();
    // Well before a deadline of the connections would end them.
    assert!(now() - signalled < WEB_IDLE_TIMEOUT / 2, "{log}");
    drop(held);
}

/// What `tls` and `acme` read at each use is what was set last, and the
/// audit log holds each change, that of the contact without its value.
#[test]
fn the_tls_and_acme_settings_are_followed_and_audited() {
    const TRUSTED_RELAYS: &str = "smtp.inbound.trusted_relays";
    const TRUSTED_FORWARDERS: &str = "spam.trusted_forwarders";
    let site = Site::new();
    site.take_over_data();
    current_thread().block_on(async {
        let sections = settings::assemble().expect("settings");
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let (settings, _) = Settings::load(sections.registry, &store)
            .await
            .expect("loaded");
        let (tls, acme) = (sections.tls.source(), sections.acme.source());
        let changes = settings.changes();
        assert_eq!(acme().contact, "");
        let states = settings.list();
        let relays = states.iter().find(|state| state.key == TRUSTED_RELAYS);
        assert_eq!(
            relays.expect("registered").value,
            Value::Text(String::new())
        );
        let forwarders = sections.spam.trusted_forwarders();
        let nobody = tabellarius_spam::TrustedForwarders::default();
        assert_eq!(forwarders(), nobody);
        // A network. The audit log below does not have it.
        let actor = Actor::new(Principal::System);
        let refused = settings
            .set(&store, actor, 0, TRUSTED_RELAYS, "192.0.2.0/24")
            .await;
        assert!(
            matches!(refused, Err(SetError::Refused { key, .. }) if key == TRUSTED_RELAYS),
            "{refused:?}"
        );
        for (key, value) in [
            ("tls.floor", "1.3"),
            ("tls.groups", "X25519"),
            ("tls.suites", "TLS13_AES_256_GCM_SHA384"),
            ("acme.contact", ADDRESS),
            ("acme.directory", "https://ca.example.com/directory"),
            ("acme.key_type", "ecdsa-p384"),
            ("acme.dns_names", "imap.example.org"),
            ("mta_sts.max_age", "0s"),
            (TRUSTED_RELAYS, "192.0.2.1, 2001:db8::1"),
            (TRUSTED_FORWARDERS, "lists.example.net"),
        ] {
            let actor = Actor::new(Principal::System);
            settings
                .set(&store, actor, 0, key, value)
                .await
                .unwrap_or_else(|error| panic!("{key}: {error}"));
        }
        assert!(changes.has_changed().expect("open"));
        let policy = tls();
        assert_eq!(policy.floor, "1.3");
        assert_eq!(policy.groups, "X25519");
        assert_eq!(policy.suites, "TLS13_AES_256_GCM_SHA384");
        let source = acme();
        assert_eq!(source.contact, ADDRESS);
        assert_eq!(source.directory, "https://ca.example.com/directory");
        assert_eq!(source.key_type, "ecdsa-p384");
        assert_eq!(source.dns_names, "imap.example.org");
        let believed = DomainName::parse("lists.example.net").expect("a name");
        assert!(forwarders().contains(&believed));
        settings.finish().await;

        let audited: Vec<(String, Option<String>, bool)> = store
            .read(DatabaseName::Global, |reader| {
                let sql = "SELECT target, new_value, weakens_security
                           FROM audit_entries ORDER BY position";
                let mut entries = reader.prepare(sql)?;
                let entries =
                    entries.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
                entries.collect()
            })
            .await
            .expect("read");
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
        let expected = [
            ("tls.floor", Some("1.3"), true),
            ("tls.groups", Some("X25519"), true),
            ("tls.suites", Some("TLS13_AES_256_GCM_SHA384"), true),
            ("acme.contact", None, false),
            (
                "acme.directory",
                Some("https://ca.example.com/directory"),
                true,
            ),
            ("acme.key_type", Some("ecdsa-p384"), false),
            ("acme.dns_names", Some("imap.example.org"), false),
            ("mta_sts.max_age", Some("0s"), true),
            (TRUSTED_RELAYS, Some("192.0.2.1, 2001:db8::1"), true),
            (TRUSTED_FORWARDERS, Some("lists.example.net"), true),
        ];
        let audited: Vec<_> = audited
            .iter()
            .map(|(target, new, weakens)| (target.as_str(), new.as_deref(), *weakens))
            .collect();
        assert_eq!(audited, expected);
    });
}

/// The memory of a delivery is reserved for a message of the upper bound.
#[test]
fn the_largest_message_is_set_between_its_bounds_alone() {
    let site = Site::new();
    site.take_over_data();
    current_thread().block_on(async {
        let sections = settings::assemble().expect("settings");
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let (settings, _) = Settings::load(sections.registry, &store)
            .await
            .expect("loaded");
        for (size, is_taken) in [
            (SMTP_MESSAGE_SIZE_MIN_BYTES - 1, false),
            (SMTP_MESSAGE_SIZE_MIN_BYTES, true),
            (SMTP_MESSAGE_SIZE_MAX_BYTES, true),
            (SMTP_MESSAGE_SIZE_MAX_BYTES + 1, false),
        ] {
            let actor = Actor::new(Principal::System);
            let key = "smtp.inbound.max_message_size";
            let value = size.to_string();
            let set = settings.set(&store, actor, 0, key, &value).await;
            assert_eq!(set.is_ok(), is_taken, "{size}: {set:?}");
        }
        settings.finish().await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
}

#[test]
fn a_second_server_on_a_data_directory_is_refused_and_the_first_keeps_serving() {
    let site = Site::new();
    let mut first = site.serve();
    first.wait_ready();
    let (status, log) = site.serve().wait_exit();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    assert!(log.contains("lock"), "{log}");
    status_of(first.request("GET", &status_path()));
    first.stop();
}

#[test]
fn a_second_server_on_a_runtime_directory_is_refused_and_the_first_keeps_serving() {
    let (site, other) = (Site::new(), Site::new());
    let mut first = site.serve();
    first.wait_ready();
    let mut command = other.serve_command();
    command.env("RUNTIME_DIRECTORY", site.runtime());
    let (status, log) = other.start(command).wait_exit();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    let line = log
        .lines()
        .find(|line| line.contains("not started"))
        .unwrap_or_else(|| panic!("not logged: {log}"));
    assert!(line.contains("admin.sock is in use"), "{line}");
    status_of(first.request("GET", &status_path()));
    first.stop();
}

/// Here a directory of root, which the service user cannot empty.
#[test]
fn a_server_starts_with_a_spool_it_cannot_empty_and_says_so() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    let log = server.stop();
    assert!(!log.contains("cannot be removed"), "{log}");

    let spool = site.data().join("spool");
    let kept = spool.join("not-to-be-named");
    std::fs::create_dir(&kept).expect("made");
    std::fs::write(kept.join("file"), "left").expect("written");
    std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o700)).expect("mode");
    // On both sides of it, whatever the order the directory is read in.
    for name in 0..100 {
        std::fs::write(spool.join(name.to_string()), "left").expect("written");
    }
    let mut server = site.serve();
    server.wait_ready();
    let left: Vec<_> = std::fs::read_dir(&spool)
        .expect("listed")
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert_eq!(left, [kept], "the rest goes");
    let log = server.stop();
    let line = log.lines().find(|line| line.contains("cannot be removed"));
    let line = line.expect("a line in the log");
    assert!(line.contains("left=1"), "{line}");
    assert!(!line.contains("not-to-be-named"), "{line}");
}

#[test]
fn the_socket_of_a_killed_server_is_replaced() {
    let site = Site::new();
    let mut killed = site.serve();
    killed.wait_ready();
    killed.signal(Signal::KILL);
    killed.wait_exit();
    assert!(site.socket().exists(), "a killed server leaves its socket");

    let mut server = site.serve();
    server.wait_ready();
    status_of(server.request("GET", &status_path()));
    server.stop();
}

#[test]
fn a_socket_that_cannot_be_bound_stops_the_start() {
    let site = Site::new();
    std::fs::write(site.socket(), "not a socket").expect("written");
    let mut server = site.serve();
    let (status, log) = server.wait_end();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    assert!(log.contains("admin.sock"), "{log}");
    while let Some(message) = server.notified(Duration::from_millis(1)) {
        assert_ne!(message, "READY=1");
    }
    assert!(site.socket().is_file(), "what is there is not deleted");
}

#[test]
fn root_does_not_serve_and_leaves_the_data_directory_alone() {
    let site = Site::new();
    let mut command = site.command(harness::server_binary(), 0);
    command.args(["serve", "--config"]).arg(site.config());
    let (status, log) = site.start(command).wait_exit();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    assert!(log.contains("service user"), "{log}");
    assert_eq!(site.data_files(), Vec::<std::path::PathBuf>::new());
}

/// What the shipped binary answers to `arguments`, run as `uid`.
fn told(site: &Site, uid: u32, arguments: &[&str]) -> (Option<i32>, String) {
    let output = site
        .command(harness::server_binary(), uid)
        .args(arguments)
        .output()
        .expect("runs");
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.code(), said)
}

const FAILED: Option<i32> = Some(exit_status::FAILURE as i32);

#[test]
fn no_other_user_than_root_creates_a_master_key() {
    let site = Site::new();
    let config = site.config().display().to_string();
    for uid in [SERVICE_UID, FOREIGN_UID] {
        // Refused before the file is read, which this one could not be.
        for config in [config.as_str(), "/nonexistent"] {
            let (status, said) = told(&site, uid, &["keys", "init", "--config", config]);
            assert_eq!(status, FAILED, "{said}");
            assert!(said.contains("only root"), "{said}");
        }
    }
    assert_eq!(site.data_files(), Vec::<std::path::PathBuf>::new());
}

/// Neither command goes further than the file: no network, no credential.
#[test]
fn the_commands_that_prepare_a_host_refuse_the_file_the_server_refuses() {
    let site = Site::new();
    site.configure("hostname = \"mail.example.com\"\n");
    let config = site.config().display().to_string();
    let (_, of_the_server) = told(&site, SERVICE_UID, &["serve", "--config", &config]);
    let problem = format!("{config}: unknown key `hostname`");
    assert!(of_the_server.contains(&problem), "{of_the_server}");
    for command in [&["preflight"][..], &["keys", "init"]] {
        let arguments = [command, &["--config", &config]].concat();
        let (status, said) = told(&site, 0, &arguments);
        assert_eq!(status, FAILED, "{said}");
        assert!(said.contains(&problem), "{said}");
        let (status, said) = told(&site, 0, &[command, &["--config", "/nonexistent"]].concat());
        assert_eq!(status, FAILED, "{said}");
        assert!(said.contains("cannot be read"), "{said}");
    }
}

#[test]
fn the_checks_of_a_host_take_so_many_options_and_no_more() {
    let site = Site::new();
    for option in ["--address=192.0.2.25", "--blocklist=bl.example.org"] {
        // The file is read once the options are counted.
        for (count, expected) in [
            (PREFLIGHT_OPTIONS_MAX, "cannot be read"),
            (PREFLIGHT_OPTIONS_MAX + 1, "is the most"),
        ] {
            let mut arguments = vec!["preflight", "--config", "/nonexistent"];
            arguments.extend(vec![option; count]);
            let (status, said) = told(&site, SERVICE_UID, &arguments);
            assert_eq!(status, FAILED, "{said}");
            assert!(said.contains(expected), "{said}");
        }
    }
}

#[test]
fn the_command_line_reports_a_server_that_does_not_run() {
    let site = Site::new();
    let refused_status = || {
        let output = site.admin_status(SERVICE_UID);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let absent = refused_status();
    assert!(absent.contains("server not running"), "{absent}");

    // Bound, then closed: the file stays and refuses connections.
    drop(UnixListener::bind(site.socket()).expect("bound"));
    site.hand_over();
    let refusing = refused_status();
    assert!(refusing.contains("server not running"), "{refusing}");
    assert_eq!(site.data_files(), Vec::<std::path::PathBuf>::new());
}

#[test]
fn another_user_is_kept_out_by_the_file_mode_then_by_its_uid() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    let refused = site.admin_status(FOREIGN_UID);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        !server.log().contains("connection refused"),
        "{}",
        server.log()
    );

    std::fs::set_permissions(site.socket(), std::fs::Permissions::from_mode(0o666)).expect("mode");
    let refused = site.admin_status(FOREIGN_UID);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");
    server.wait_for_log("connection refused");
    let log = server.stop();
    let line = log
        .lines()
        .find(|line| line.contains("connection refused"))
        .expect("logged");
    for field in ["conn_id=", "protocol=\"admin\"", "peer=peer-"] {
        assert!(line.contains(field), "{line}");
    }
    assert!(!line.contains("peer-withheld"), "{line}");
    assert!(!line.contains(&FOREIGN_UID.to_string()), "{line}");
}

/// The inbound records of the reference data set, one in
/// [`REFERENCE_OPEN_EVERY`] of them open.
const REFERENCE_INBOUND_RECORDS: u64 = 2_000;
const REFERENCE_OPEN_EVERY: u64 = 20;

/// The closed messages that left, in the same data set.
const REFERENCE_OUTBOUND_MESSAGES: u64 = 100_000;

/// Stores that many closed messages, each with the record of one recipient
/// and its events.
async fn store_closed_messages(store: &Store) {
    let now = SystemClock.now_unix_ms();
    let rows = format!(
        "WITH RECURSIVE n(i) AS
             (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {REFERENCE_OUTBOUND_MESSAGES})
         INSERT INTO outbound_messages (id, origin, submitter, received_id, size, tls,
                submitted_at, expires_at, closed_at)
         SELECT 'closed-' || i, 1, 1, 'a2b3c4d5e6f7', 1000, 1, {now}, {now}, {now} FROM n;
         INSERT INTO delivery_records (message, origin, submitter, recipient, recipient_key,
                submitted_at, status, status_at)
         SELECT position, 1, 1, 'user03@example.net', 'user03@example.net', {now}, 4, {now}
         FROM outbound_messages;
         INSERT INTO delivery_events (delivery, number, kind, at)
         SELECT id, value, value, {now}
         FROM delivery_records CROSS JOIN
                (SELECT 1 AS value UNION ALL SELECT 2 UNION ALL SELECT 4) AS event"
    );
    let inserted = store.tamper(DatabaseName::Queue, rows).await;
    inserted.expect("inserted");
}

/// Accepts a message for two accounts, whose copies are delivered at once if
/// it `is_closed`.
async fn store_inbound_record(store: &Store, is_closed: bool) {
    let system = || Actor::new(Principal::System);
    let accounts = [1, 2].map(|number| {
        let number = NonZeroU64::new(number).expect("not zero");
        AccountId::from_allocated(number)
    });
    let at = SystemClock.now_unix_ms();
    let message = InboundMessage {
        envelope: Envelope {
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            hello: "mx.example.net".to_owned(),
            client: OriginalClient::default(),
            received_id: "a2b3c4d5e6f7".to_owned(),
            received: vec!["from mx.example.net".to_owned()],
            size: 1_000,
            sender: Some("user03@example.net".to_owned()),
            smtputf8: false,
            returned: None,
            id: None,
            recipients: vec![EnvelopeRecipient {
                address: "team@example.org".to_owned(),
                notify: None,
                original: None,
            }],
        },
        findings: Findings::default(),
        targets: accounts
            .iter()
            .map(|&account| InboundTarget { account, tag: None })
            .collect(),
        accepted_at_unix_ms: at,
        body: || std::io::Cursor::new([b'x'; 1_000]),
    };
    let flow_of = |record: InboundId| IntentId::new(record.to_string()).expect("an id");
    let (record, _) =
        tabellarius_queue::accept(store, system(), message, |record, batch| async move {
            let flow = flow_of(record);
            store.start_owned::<FanOut>(flow, &record, batch).await
        })
        .await
        .expect("accepted");
    if is_closed {
        let outcomes = accounts.map(|account| (account, Outcome::Delivered));
        let closed = tabellarius_queue::set_outcomes(store, system(), at, record, outcomes).await;
        assert!(closed.expect("set"));
        let flow = store.owned_flow::<FanOut>(&flow_of(record)).await;
        let flow = flow.expect("read").expect("open");
        store.complete_owned(&flow).await.expect("completed");
    }
}

/// Has an earlier run of the server leave the record of a message for two
/// accounts, and returns these.
fn leave_a_record(site: &Site) -> [AccountId; 2] {
    let accounts =
        [1, 2].map(|number| AccountId::from_allocated(NonZeroU64::new(number).expect("not zero")));
    current_thread().block_on(async {
        let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let mail_host = DomainName::parse("mail.example.com").expect("a name");
        let server = HostSet::new(mail_host).expect("short enough");
        let directory = Directory::load(server, Vec::new(), &store).await;
        let directory = directory.expect("loaded");
        let system = || Actor::new(Principal::System);
        let domain = DomainName::parse("example.org").expect("a name");
        directory
            .create_domain(&store, system(), 0, domain.clone(), None)
            .await
            .expect("added");
        for (local_part, account) in ["user01", "user02"].into_iter().zip(accounts) {
            let address = Address::new(local_part, domain.clone()).expect("an address");
            let created = directory
                .create_account(&store, system(), 0, address, |_, _| Ok(()))
                .await;
            assert_eq!(created.expect("created").id, account);
        }
        directory.finish().await;
        store_inbound_record(&store, false).await;
        assert_eq!(copies(&store, accounts).await, [0, 0]);
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
    site.hand_over();
    accounts
}

/// How many messages each of `accounts` has.
async fn copies(store: &Store, accounts: [AccountId; 2]) -> Vec<i64> {
    let mut copies = Vec::new();
    for account in accounts {
        let count: i64 = store
            .read(DatabaseName::Account(account), |reader| {
                reader.query_row("SELECT count(*) FROM messages", [], |row| row.get(0))
            })
            .await
            .expect("read");
        copies.push(count);
    }
    copies
}

/// The start goes on with it.
#[test]
fn a_message_recorded_before_the_start_reaches_its_accounts() {
    let site = Site::new();
    let accounts = leave_a_record(&site);
    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("inbound record done");
    server.stop();
    current_thread().block_on(async {
        let copy = copy_of(&site);
        let store = open_store(&copy, test_registries(), Arc::new(SystemClock)).await;
        assert_eq!(copies(&store, accounts).await, [1, 1]);
        store.close().await.expect("closed");
    });
}

#[test]
fn a_record_without_its_body_has_an_alert_the_administrator_reads() {
    let site = Site::new();
    leave_a_record(&site);
    let bodies = std::fs::read_dir(site.data().join("queue/blobs")).expect("listed");
    let bodies: Vec<_> = bodies.map(|body| body.expect("an entry").path()).collect();
    assert_eq!(bodies.len(), 1);
    let record = bodies[0].file_name().expect("a name").to_str();
    let record = record.expect("text").to_owned();
    std::fs::remove_file(&bodies[0]).expect("removed");
    let mut server = site.serve();
    server.wait_ready();
    let alerts = || site.administer(&["alerts", "list"]);
    wait_until("the alert", || alerts().contains("its body is missing"));
    let shown = alerts();
    assert!(shown.contains(&record), "{shown}");
    assert_no_personal_data(&shown);
    let log = server.stop();
    let line = log
        .lines()
        .find(|line| line.contains("inbound record left open"))
        .expect("logged");
    assert!(line.contains(&record), "{line}");
    assert_no_personal_data(line);
}

/// The messages of each account of the startup gate but one, which has
/// [`REFERENCE_LARGEST_MAILBOX_MESSAGES`].
const MESSAGES: u64 = 10_000;
/// The deliveries that fill the data set at once.
const FILLING_AT_ONCE: usize = 32;

/// Delivers their messages to `accounts`, the first of which is the largest.
async fn fill(store: &Arc<Store>, directory: &Arc<Directory>, accounts: Vec<AccountId>) {
    let delivery = Arc::new(Delivery::new(Arc::new(SystemClock)));
    let count_of = |index| {
        if index == 0 {
            REFERENCE_LARGEST_MAILBOX_MESSAGES
        } else {
            MESSAGES
        }
    };
    let messages: Vec<(AccountId, u64)> = accounts
        .iter()
        .enumerate()
        .flat_map(|(index, &account)| (0..count_of(index)).map(move |number| (account, number)))
        .collect();
    let messages = Arc::new(Mutex::new(messages.into_iter()));
    let mut fillers = JoinSet::new();
    for _ in 0..FILLING_AT_ONCE {
        let (store, directory) = (Arc::clone(store), Arc::clone(directory));
        let (delivery, messages) = (Arc::clone(&delivery), Arc::clone(&messages));
        fillers.spawn(async move {
            loop {
                let next = messages.lock().expect("no filler panicked").next();
                let Some((account, number)) = next else { break };
                let received = format!(
                    "From: Ann <user02@example.org>\r\nTo: user01@example.org\r\n\
                     Subject: Message {number}\r\nMessage-ID: <{number}@mail.example.org>\r\n\
                     References: <{}@mail.example.org>\r\n\r\nThe text of a message.\r\n",
                    number / 2
                );
                let message = IncomingMessage::mail(
                    &ReturnPath::null(),
                    &[],
                    OriginalClient::default(),
                    0,
                    received.len(),
                    std::io::Cursor::new(received),
                );
                let recipient = Recipient { account, tag: None };
                delivery
                    .deliver(&store, &directory, message, &[recipient])
                    .await
                    .expect("delivered");
            }
        });
    }
    while let Some(filler) = fillers.join_next().await {
        filler.expect("a filler");
    }
}

/// The startup gate (NFR-7), on the reference number of accounts. It gives
/// each its keys, its database, a Hosted domain and messages, and stores a
/// setting, each change with its audit entry, inbound records and the history of
/// messages that left; what later stories store joins the data set with them.
#[test]
#[ignore = "timed on a release build: sh scripts/check.sh startup"]
fn the_server_accepts_in_time_on_the_reference_data_set() {
    let site = Site::new();
    let filling = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let begun = now();
    filling.block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let registry = settings::assemble().expect("settings").registry;
        let (settings, _) = Settings::load(registry, &store).await.expect("loaded");
        settings
            .set(&store, Actor::new(Principal::System), 0, DRAIN, "2s")
            .await
            .expect("set");
        settings.finish().await;
        let hosts = Bootstrap::load(&site.config()).expect("valid").hosts;
        let directory = Directory::load(hosts, Vec::new(), &store)
            .await
            .expect("loaded");
        let mut accounts = Vec::new();
        for number in 1..=REFERENCE_ACCOUNTS {
            let domain = DomainName::parse(&format!("d{number}.example")).expect("a name");
            let actor = || Actor::new(Principal::System);
            directory
                .create_domain(&store, actor(), 0, domain.clone(), None)
                .await
                .expect("added");
            let address = Address::new("user01", domain).expect("an address");
            let created = directory
                .create_account(&store, actor(), 0, address, |_, _| Ok(()))
                .await
                .expect("created");
            assert!(created.store_ready);
            accounts.push(created.id);
        }
        let directory = Arc::new(directory);
        fill(&store, &directory, accounts).await;
        let directory = Arc::into_inner(directory).expect("the last holder");
        directory.finish().await;
        for number in 0..REFERENCE_INBOUND_RECORDS {
            store_inbound_record(&store, number % REFERENCE_OPEN_EVERY != 0).await;
        }
        store_closed_messages(&store).await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
    println!("the data set was built in {:?}", now() - begun);
    site.hand_over();

    let command = site.serve_command();
    let started = now();
    let mut server = site.start(command);
    while std::os::unix::net::UnixStream::connect(site.socket()).is_err() {
        assert!(now() - started < harness::PATIENCE, "{}", server.log());
        std::thread::sleep(Duration::from_millis(1));
    }
    let accepted = now() - started;
    println!("accepted after {accepted:?}, for a limit of {STARTUP_DEADLINE:?}");
    server.wait_ready();
    server.stop();
    assert!(accepted < STARTUP_DEADLINE, "accepted after {accepted:?}");
}

// ---------------------------------------------------------------------------
// Settings and the audit log

const DRAIN: &str = "server.drain_deadline";
const VERIFY: &[&str] = &["audit", "verify"];

/// The value of a setting nothing more is to be said of.
#[track_caller]
fn value_of(site: &Site, key: &str) -> String {
    let (value, notes) = site.setting(key);
    assert_eq!(notes, "", "{key}");
    value
}

fn text_of(duration: Duration) -> String {
    tabellarius_config::Value::Duration(duration).to_string()
}

#[test]
fn a_setting_is_changed_and_audited_from_the_command_line() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    let default = text_of(DRAIN_DEADLINE_DEFAULT);
    assert_eq!(value_of(&site, DRAIN), default);
    assert!(site.administer(VERIFY).contains("intact: 0 entries"));

    let set = ["config", "set", DRAIN, "3s", "--reason", "a test"];
    let printed = site.administer(&set);
    assert!(
        printed.contains(&format!("{DRAIN}: {default} -> 3s")),
        "{printed}"
    );
    assert_eq!(value_of(&site, DRAIN), "3s");
    let listed = site.administer(&["config", "list"]);
    assert!(listed.contains(&format!("{DRAIN} = 3s")), "{listed}");
    assert!(site.administer(VERIFY).contains("intact: 1 entries"));

    let printed = site.administer(&set);
    assert!(printed.contains("unchanged"), "{printed}");
    for (key, value, named) in [
        ("nope", "1", &["nope"][..]),
        (DRAIN, "soon", &[DRAIN, "soon", "duration"]),
        (DRAIN, "45s", &[DRAIN, "45s", "from 1s to 30s"]),
    ] {
        let complaint = site.administer_refused(&["config", "set", key, value]);
        for part in named {
            assert!(complaint.contains(part), "{part}: {complaint}");
        }
    }
    let complaint = site.administer_refused(&["config", "get", "nope"]);
    assert!(complaint.contains("`nope`"), "{complaint}");
    let long = "x".repeat(tabellarius_types::limits::ACTOR_TEXT_MAX_BYTES + 1);
    let complaint = site.administer_refused(&["config", "set", DRAIN, "4s", "--reason", &long]);
    assert!(complaint.contains("reason"), "{complaint}");
    assert_eq!(value_of(&site, DRAIN), "3s");
    assert!(site.administer(VERIFY).contains("intact: 1 entries"));
    let log = server.stop();
    assert!(!log.contains("audit log"), "{log}");

    let audited = current_thread().block_on(async {
        let copy = copy_of(&site);
        let store = open_store(&copy, test_registries(), Arc::new(SystemClock)).await;
        let audited: (String, String, String, String, Option<String>, String) = store
            .read(DatabaseName::Global, |reader| {
                reader.query_row(
                    "SELECT actor_kind || ' ' || actor, reason, client, target, old_value,
                         new_value
                     FROM audit_entries",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ))
                    },
                )
            })
            .await
            .expect("read");
        store.close().await.expect("closed");
        audited
    });
    let expected = (
        format!("local_peer {SERVICE_UID}"),
        "a test".to_owned(),
        concat!("tabellarius/", env!("CARGO_PKG_VERSION")).to_owned(),
        DRAIN.to_owned(),
        None,
        "3s".to_owned(),
    );
    assert_eq!(audited, expected);
}

#[test]
fn the_drain_deadline_takes_both_its_bounds() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    for bound in [DRAIN_DEADLINE_MAX, DRAIN_DEADLINE_MIN] {
        let bound = text_of(bound);
        site.administer(&["config", "set", DRAIN, &bound]);
        assert_eq!(value_of(&site, DRAIN), bound);
    }
    server.stop();
}

/// A request whose body never comes keeps its connection until the drain
/// cuts it, so the drain lasts what the setting allows.
#[test]
fn a_drain_lasts_what_the_setting_says_when_it_begins() {
    const LONGER: Duration = Duration::from_secs(3);
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    let mut client = server.connect();
    client.send_text(&format!(
        "PUT {API_PREFIX}{SETTINGS_PATH}/{DRAIN} HTTP/1.1\r\nHost: localhost\r\n\
         Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{"
    ));
    site.administer(&["config", "set", DRAIN, &format!("{}s", LONGER.as_secs())]);
    let signalled = now();
    server.signal(Signal::TERM);
    let (status, log) = server.wait_exit();
    let elapsed = now() - signalled;
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(log.contains("connections cut"), "{log}");
    // On a loaded machine the end of the process takes its time, too.
    assert!(
        elapsed > DRAIN_DEADLINE_DEFAULT && elapsed < 2 * LONGER,
        "drained in {elapsed:?}"
    );
}

#[test]
fn a_change_answered_before_a_kill_is_in_use_after_it() {
    let site = Site::new();
    let mut killed = site.serve();
    killed.wait_ready();
    site.administer(&["config", "set", DRAIN, "2s"]);
    killed.signal(Signal::KILL);
    killed.wait_exit();

    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(value_of(&site, DRAIN), "2s");
    assert!(site.administer(VERIFY).contains("intact: 1 entries"));
    server.stop();
}

#[test]
fn an_altered_audit_log_fails_its_verification_at_the_entry() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    for value in ["2s", "3s", "4s"] {
        site.administer(&["config", "set", DRAIN, value]);
    }
    server.stop();
    for (sql, named) in [
        (
            "UPDATE audit_entries SET new_value = '9s' WHERE position = 2",
            "entry 2 was altered",
        ),
        (
            "DELETE FROM audit_entries WHERE position = 3",
            "entry 3 is missing",
        ),
    ] {
        let altered = tampered(&site, sql);
        let mut server = altered.serve();
        server.wait_ready();
        let complaint = altered.administer_failed(VERIFY, exit_status::AUDIT_LOG_ALTERED);
        assert!(complaint.contains(named), "{complaint}");
        let log = server.stop();
        assert!(log.contains(named), "{log}");
    }
}

/// As on a disk that is full when a server starts for the first time with these
/// keys.
#[test]
fn a_server_whose_store_takes_no_bounce_key_starts_and_has_one_later() {
    const MISSING: &str = "the first key of the bounce tokens cannot be made";
    const SHOW: &[&str] = &["bounce-key", "show"];
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    server.stop();

    let full = "DELETE FROM bounce_keys;
                CREATE TRIGGER full BEFORE INSERT ON bounce_keys
                BEGIN SELECT RAISE(ABORT, 'no room'); END";
    let without = tampered(&site, full);
    let mut server = without.serve();
    server.wait_ready();
    server.wait_for_log(MISSING);
    let shown = without.administer(SHOW);
    assert!(shown.starts_with("no key signs: "), "{shown}");
    server.stop();

    let with_room = tampered(&without, "DROP TRIGGER full");
    let mut server = with_room.serve();
    server.wait_ready();
    assert!(with_room.administer(SHOW).contains(": signs"));
    let log = server.stop();
    assert!(!log.contains(MISSING), "{log}");
}

#[test]
fn an_altered_end_of_the_audit_log_is_told_at_the_start_and_to_who_changes_something() {
    const ADVICE: &str = "`tabellarius admin audit verify`";
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["config", "set", DRAIN, "2s"]);
    server.stop();

    let altered = tampered(&site, "UPDATE audit_end SET entry_mac = zeroblob(32)");
    let mut server = altered.serve();
    server.wait_ready();
    server.wait_for_log(ADVICE);
    let log = server.log();
    assert!(
        log.lines()
            .any(|line| line.contains(ADVICE) && line.contains("ERROR")),
        "{log}"
    );
    assert_eq!(value_of(&altered, DRAIN), "2s");
    let complaint = altered.administer_refused(&["config", "set", DRAIN, "3s"]);
    assert!(complaint.contains(ADVICE), "{complaint}");
    assert_eq!(value_of(&altered, DRAIN), "2s");
    altered.administer_failed(VERIFY, exit_status::AUDIT_LOG_ALTERED);
    server.stop();
}

/// What `sql` reads as one text in the `global.db` of `site`, whose server
/// ended.
fn stored(site: &Site, sql: &'static str) -> String {
    let copy = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&copy, test_registries(), Arc::new(SystemClock)).await;
        let stored = store
            .read(DatabaseName::Global, |reader| {
                reader.query_row(sql, [], |row| row.get(0))
            })
            .await
            .expect("read");
        store.close().await.expect("closed");
        stored
    })
}

/// Has the server of a site that `prepare` made stop while the change that
/// `method` on `path` asks for waits behind a commit the writer holds, and
/// nobody waits for the change any more: the stop does. Gives the site.
///
/// A loaded machine leaves the store no time to close before the deadline now and
/// then, and the server ends as it has to: such a run says nothing of the change.
/// One in four has to come to its end, as for a drain that is cut.
#[track_caller]
fn stop_with_a_change_nobody_waits_for(
    prepare: impl Fn() -> Site,
    method: &str,
    path: &str,
    body: &str,
) -> Site {
    let mut cut = Vec::new();
    for _ in 0..DRAIN_RUNS {
        let site = prepare();
        let log = log_of_a_stop_with_a_change(&site, method, path, body);
        if !log.contains("drain deadline") {
            assert!(log.contains("stopped"), "{log}");
            assert!(!log.contains("did not close"), "{log}");
            return site;
        }
        cut.push(log);
    }
    panic!("each drain was cut: {cut:?}");
}

/// What the server of `site` logs of that stop.
#[track_caller]
fn log_of_a_stop_with_a_change(site: &Site, method: &str, path: &str, body: &str) -> String {
    // The end of a connection is a debug line.
    site.configure("log_level = \"debug\"\n");
    let server = breakable_server(site, None);
    let mut holding = server.connect();
    holding.send("POST", "/commit-held");
    server.wait_for_log("holding the commit");

    let mut client = server.connect();
    client.send_text(&format!(
        "{method} {API_PREFIX}{path} HTTP/1.1\r\nHost: localhost\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    server.wait_for_log(CHANGE_WAITS);
    drop(client);
    server.wait_for_log("connection ended");

    server.signal(Signal::TERM);
    server.wait_for_log("stopping");
    site.release_commit();
    assert_eq!(holding.answer().map(|(code, _)| code), Some(200));
    let (status, log) = server.wait_exit();
    assert_eq!(status.code(), Some(0), "{log}");
    log
}

#[test]
fn a_change_whose_client_left_is_stored_before_the_store_closes() {
    let path = format!("{SETTINGS_PATH}/{DRAIN}");
    let site =
        stop_with_a_change_nobody_waits_for(Site::in_memory, "PUT", &path, r#"{"value":"3s"}"#);
    assert_eq!(stored(&site, "SELECT value FROM settings"), "3s");
}

#[test]
fn a_setting_that_needs_a_restart_says_so_and_is_flagged() {
    let site = Site::new();
    let extra_server = || {
        let mut server = start_child(&site, EXTRA_SETTING, None);
        server.wait_ready();
        server
    };
    let server = extra_server();
    let printed = site.administer(&["config", "set", LAX.key, "5"]);
    assert!(printed.contains("at the next start"), "{printed}");
    let (value, notes) = site.setting(LAX.key);
    assert_eq!(value, "1");
    assert!(
        notes.contains("the value set, 5, applies at the next start"),
        "{notes}"
    );
    let printed = site.administer(&["config", "set", LAX.key, "5"]);
    for part in ["unchanged", "at the next start"] {
        assert!(printed.contains(part), "{printed}");
    }
    let listed = site.administer(&["config", "list"]);
    let lax = &listed[listed.find(LAX.key).expect("listed")..];
    for part in [
        "test.lax = 1",
        "the value set, 5, applies at the next start",
        "a change applies at the next start",
        "can weaken the security",
    ] {
        assert!(lax.contains(part), "{lax}");
    }
    server.stop();

    let server = extra_server();
    assert_eq!(value_of(&site, LAX.key), "5");
    server.stop();

    // A build without the setting keeps it and says so.
    let mut server = site.serve();
    server.wait_ready();
    let log = server.stop();
    let line = log
        .lines()
        .find(|line| line.contains(LAX.key))
        .unwrap_or_else(|| panic!("not logged: {log}"));
    assert!(line.contains("ignored"), "{line}");
    let server = extra_server();
    assert_eq!(value_of(&site, LAX.key), "5");
    server.stop();
}

#[test]
fn a_stored_value_this_build_refuses_is_logged_and_shown() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["config", "set", DRAIN, "2s"]);
    server.stop();
    let refused = tampered(&site, "UPDATE settings SET value = '45s'");
    let mut server = refused.serve();
    server.wait_ready();
    let (value, notes) = refused.setting(DRAIN);
    assert_eq!(value, text_of(DRAIN_DEADLINE_DEFAULT));
    let listed = refused.administer(&["config", "list"]);
    for shown in [notes, listed] {
        for part in ["was refused", "45s"] {
            assert!(shown.contains(part), "{shown}");
        }
    }
    let log = server.stop();
    let line = log
        .lines()
        .find(|line| line.contains(DRAIN))
        .unwrap_or_else(|| panic!("not logged: {log}"));
    for part in ["refused", "45s", "default"] {
        assert!(line.contains(part), "{line}");
    }
}

// ---------------------------------------------------------------------------
// Hosted domains

const DOMAIN: &str = "example.org";
const UNICODE_DOMAIN: &str = "b\u{fc}cher.example";
/// [`UNICODE_DOMAIN`] as the commands print it.
const SHOWN_DOMAIN: &str = "xn--bcher-kva.example (b\u{fc}cher.example)";

#[test]
fn domains_are_administered_from_the_command_line_and_outlive_a_kill() {
    let site = Site::new();
    let mut killed = site.serve();
    killed.wait_ready();
    let domain = |arguments: &[&str]| site.administer(&[&["domain"], arguments].concat());
    let refused = |arguments: &[&str]| site.administer_refused(&[&["domain"], arguments].concat());
    assert_eq!(domain(&["list"]), "no Hosted domains\n");

    let printed = domain(&["add", "Example.ORG.", "--reason", "it is added"]);
    assert!(
        printed.contains("Hosted domain example.org added"),
        "{printed}"
    );
    let printed = domain(&["add", UNICODE_DOMAIN]);
    assert!(printed.contains(SHOWN_DOMAIN), "{printed}");
    let host_name = ["host-name", "add", DOMAIN, "imap.example.org"];
    let printed = domain(&[&host_name[..], &["--reason", "for phones"]].concat());
    assert_eq!(printed, "client host name imap.example.org added\n");
    let mode = ["set-mta-sts", DOMAIN, "enforce", "--reason", "it is ready"];
    let printed = domain(&mode);
    let (set, then) = printed.split_once('\n').expect("two lines");
    let is_set = "the MTA-STS policy of example.org has the mode enforce";
    assert_eq!(set, is_set);
    for part in ["`id`", "TXT record _mta-sts.example.org", "`max_age`"] {
        assert!(then.contains(part), "{part}: {then}");
    }
    // Which leaves nothing in the audit log.
    assert_eq!(domain(&mode), format!("{is_set} already\n"));
    for (arguments, named) in [
        (&["add", DOMAIN][..], "already"),
        (&["add", "192.0.2.1"], "the last label of a name"),
        (&["add", "a_b.example"], "a label holds"),
        (&["remove", "a/b.example"], "a label holds"),
        (&["remove", "example.net"], "not a Hosted domain"),
        (&["verify", "example.net"], "not a Hosted domain"),
        (
            &["set-mta-sts", "example.net", "none"],
            "not a Hosted domain",
        ),
        (&["host-name", "add", DOMAIN, "imap.example.net"], "inside"),
        (
            &["host-name", "remove", DOMAIN, "smtp.example.org"],
            "not a client host name",
        ),
    ] {
        let complaint = refused(arguments);
        assert!(complaint.contains(named), "{named}: {complaint}");
    }
    killed.signal(Signal::KILL);
    killed.wait_exit();

    let mut server = site.serve();
    server.wait_ready();
    let none =
        "    no postmaster account: its postmaster and abuse addresses refuse mail for now\n";
    let enforced = "example.org\n    MTA-STS mode enforce\n";
    let listed = format!(
        "{enforced}    client host name imap.example.org\n{none}\
         {SHOWN_DOMAIN}\n    MTA-STS mode testing\n{none}"
    );
    assert_eq!(domain(&["list"]), listed);
    let host_name = ["host-name", "remove", DOMAIN, "imap.example.org"];
    let printed = domain(&[&host_name[..], &["--reason", "no phones"]].concat());
    assert_eq!(printed, "client host name imap.example.org removed\n");
    let printed = domain(&["remove", UNICODE_DOMAIN, "--reason", "it moved"]);
    assert_eq!(printed, format!("Hosted domain {SHOWN_DOMAIN} removed\n"));
    assert_eq!(domain(&["list"]), format!("{enforced}{none}"));
    assert!(site.administer(VERIFY).contains("intact: 6 entries"));
    server.stop();
    let reasons = stored(
        &site,
        "SELECT group_concat(action || ': ' || coalesce(reason, 'none'), '; ' ORDER BY position)
         FROM audit_entries",
    );
    assert_eq!(
        reasons,
        "domain.create: it is added; domain.create: none; \
         domain.host_name.add: for phones; domain.mta_sts_mode.set: it is ready; \
         domain.host_name.remove: no phones; \
         domain.remove: it moved"
    );
}

/// More domains than two pages of the API hold, and more certificates than
/// one does.
#[test]
fn a_long_list_of_domains_is_shown_whole() {
    let site = Site::new();
    site.configure("");
    let names: Vec<String> = (0..=2 * DOMAINS_PER_PAGE_MAX)
        .map(|number| format!("d{number:03}.example.org"))
        .collect();
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let hosts = Bootstrap::load(&site.config()).expect("valid").hosts;
        let directory = Directory::load(hosts, Vec::new(), &store)
            .await
            .expect("loaded");
        for name in &names {
            let domain = DomainName::parse(name).expect("a name");
            directory
                .create_domain(&store, Actor::new(Principal::System), 0, domain, None)
                .await
                .expect("added");
        }
        directory.finish().await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
    site.hand_over();
    let mut server = site.serve();
    server.wait_ready();
    let listed = site.administer(&["domain", "list"]);
    let shown = listed.lines().filter(|line| !line.starts_with(' '));
    assert_eq!(shown.collect::<Vec<_>>(), names);
    let listed = site.administer(&["certificates", "list"]);
    let groups = listed.lines().filter(|line| !line.starts_with(' '));
    let expected = std::iter::once("server").chain(names.iter().map(String::as_str));
    assert_eq!(groups.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
    server.stop();
}

#[test]
fn a_stored_domain_this_build_refuses_stops_the_start_and_is_named() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    server.stop();
    let refused = tampered(&site, "UPDATE domains SET name = 'example..org'");
    let mut server = refused.serve();
    let (status, log) = server.wait_end();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    let line = log
        .lines()
        .find(|line| line.contains("not started"))
        .unwrap_or_else(|| panic!("not logged: {log}"));
    assert!(line.contains("`example..org`"), "{line}");
    assert!(server.notified(Duration::from_millis(1)).is_none());
    assert!(!refused.socket().exists(), "no listener was opened");
}

#[test]
fn a_domain_whose_client_left_is_stored_before_the_store_closes() {
    let body = format!(r#"{{"name":"{DOMAIN}"}}"#);
    let site = stop_with_a_change_nobody_waits_for(Site::in_memory, "POST", DOMAINS_PATH, &body);
    assert_eq!(stored(&site, "SELECT name FROM domains"), DOMAIN);
}

// ---------------------------------------------------------------------------
// Accounts

const USER: &str = "user01@example.org";

/// Role, name and UIDVALIDITY of each Mailbox of `account` in the store of
/// `site`, whose server ended.
fn mailboxes(site: &Site, account: AccountId) -> Vec<(String, String, u32)> {
    let copy = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&copy, test_registries(), Arc::new(SystemClock)).await;
        let mailboxes = store
            .read(DatabaseName::Account(account), |reader| {
                reader
                    .prepare("SELECT role, name, uid_validity FROM mailboxes ORDER BY id")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect()
            })
            .await
            .expect("read");
        store.close().await.expect("closed");
        mailboxes
    })
}

/// The id a line about a new account starts with, after `account `.
fn printed_id(printed: &str) -> AccountId {
    printed
        .split(' ')
        .nth(1)
        .and_then(|id| id.parse().ok())
        .unwrap_or_else(|| panic!("no id: {printed}"))
}

#[test]
fn accounts_are_administered_from_the_command_line_and_outlive_a_kill() {
    let site = Site::new();
    let mut killed = site.serve();
    killed.wait_ready();
    let run = |group: &'static str| {
        let site = &site;
        move |arguments: &[&str]| site.administer(&[&[group], arguments].concat())
    };
    let (domain, account) = (run("domain"), run("account"));
    let refused = |arguments: &[&str]| site.administer_refused(arguments);
    assert_eq!(account(&["list"]), "no accounts\n");
    domain(&["add", DOMAIN]);
    let printed = account(&["create", "User01@Example.org", "--reason", "it is new"]);
    let id = printed_id(&printed);
    let created = format!("account {id} created: {USER}\nActivation link, ");
    assert!(printed.starts_with(&created), "{printed}");
    let other = printed_id(&account(&["create", "a/b@example.org"]));
    killed.signal(Signal::KILL);
    killed.wait_exit();

    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(
        account(&["list"]),
        format!("{other}  active     a/b@example.org\n{id}  active     {USER}\n")
    );
    for (arguments, named) in [
        (&["account", "create", USER][..], "an account already"),
        (&["account", "create", "u@example.net"], "not a Hosted"),
        (&["account", "create", "abuse@example.org"], "is reserved"),
        (&["account", "create", "u+v@example.org"], "plus-address"),
        (&["account", "show", "u@example.org"], "no account has"),
        (&["account", "resume", USER], "is active"),
        (&["account", "delete", USER], "set-postmaster"),
        (&["account", "rename", USER, "A/b@example.org"], "already"),
        (
            &["account", "set-quota", USER, "18446744073709551615"],
            "at most",
        ),
        (
            &["account", "grant-send-as", USER, "u@example.net"],
            "not a Hosted",
        ),
        (
            &["account", "revoke-send-as", USER, "u@example.org"],
            "no Send-as grant",
        ),
        (&["domain", "remove", DOMAIN], USER),
        (
            &["domain", "set-postmaster", DOMAIN, "u@example.org"],
            "no account has",
        ),
    ] {
        let complaint = refused(arguments);
        assert!(complaint.contains(named), "{named}: {complaint}");
    }
    let moved = "moved@example.org";
    let other_address = "a/b@example.org";
    for (group, arguments, printed) in [
        (
            "domain",
            &[
                "set-postmaster",
                DOMAIN,
                other_address,
                "--reason",
                "they reply",
            ][..],
            "a/b@example.org is the postmaster account of example.org\n",
        ),
        (
            "domain",
            &["set-postmaster", DOMAIN, other_address],
            "a/b@example.org is the postmaster account of example.org already\n",
        ),
        (
            "domain",
            &["add", "example.net", "--postmaster-account", other_address],
            "Hosted domain example.net added\n",
        ),
        (
            "account",
            &["set-quota", USER, "1000"],
            "user01@example.org has a quota of 1000 bytes\n",
        ),
        (
            "account",
            &["set-quota", USER, "1000"],
            "user01@example.org has a quota of 1000 bytes already\n",
        ),
        (
            "account",
            &["grant-send-as", USER, "sales@example.net"],
            "user01@example.org may send as sales@example.net\n",
        ),
        (
            "account",
            &["rename", USER, moved],
            "moved@example.org is the new address of the account\n",
        ),
        (
            "account",
            &["suspend", moved],
            "moved@example.org is suspended\n",
        ),
        (
            "account",
            &["delete", moved, "--reason", "they left"],
            "moved@example.org is closed\n",
        ),
    ] {
        let given = [&[group], arguments].concat();
        let shown = site.administer(&given);
        assert!(shown.starts_with(printed), "{given:?}: {shown}");
    }
    let shown = account(&["show", moved]);
    for part in [
        "address  moved@example.org\n",
        &format!("id       {id}\n"),
        "state    closed since ",
        "quota    1000 bytes\n",
        "send as  sales@example.net\n",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    for arguments in [
        &["undelete", moved][..],
        &["resume", moved],
        &["set-quota", moved, "none"],
        &["revoke-send-as", moved, "sales@example.net"],
    ] {
        account(arguments);
    }
    // The link it was created with is still good.
    let shown = account(&["show", moved]);
    let state =
        format!("address  {moved}\nid       {id}\nstate    active\nquota    none\nlink     ");
    assert!(shown.starts_with(&state), "{shown}");
    let listed = domain(&["list"]);
    assert_eq!(
        listed.matches("postmaster account a/b@example.org").count(),
        2,
        "{listed}"
    );
    assert!(site.administer(VERIFY).contains("intact"));
    // Its log is scanned for addresses and ids once it stops.
    server.stop();

    let entries = stored(
        &site,
        "SELECT group_concat(concat_ws(' ', action, reason, target, old_value, new_value), ';')
         FROM audit_entries",
    );
    assert!(entries.contains("account.create it is new"), "{entries}");
    assert!(entries.contains("account.delete they left"), "{entries}");
    let chosen = "SELECT concat_ws(' ', actor, action, target) FROM audit_entries
                  WHERE reason = 'they reply'";
    assert_eq!(
        stored(&site, chosen),
        format!("{SERVICE_UID} domain.postmaster.set {DOMAIN}")
    );
    for secret in ["@", "user01", "moved", "sales", &id.to_string()] {
        assert!(!entries.contains(secret), "{secret}: {entries}");
    }
    let found = mailboxes(&site, id);
    let roles: Vec<&str> = found.iter().map(|mailbox| mailbox.0.as_str()).collect();
    assert_eq!(roles, MailboxRole::ALL.map(MailboxRole::as_str));
}

/// What `tabellarius account activate` answers to `input` on its standard
/// input.
fn activate(site: &Site, input: &str) -> std::process::Output {
    start_activating(site, input)
        .wait_with_output()
        .expect("ended")
}

fn start_activating(site: &Site, input: &str) -> std::process::Child {
    let mut activating = site
        .command(harness::server_binary(), SERVICE_UID)
        .args(["account", "activate"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    let mut stdin = activating.stdin.take().expect("piped");
    stdin.write_all(input.as_bytes()).expect("written");
    drop(stdin);
    activating
}

/// The Activation link a command printed, on a line of its own.
fn printed_link(printed: &str) -> &str {
    let mut links = printed
        .lines()
        .filter(|line| line.starts_with("https://mail.example.com/activate#"));
    let link = links.next().unwrap_or_else(|| panic!("no link: {printed}"));
    assert_eq!(links.next(), None);
    link
}

/// Every text and blob in the tables of `database` of `site`, whose server
/// ended, the op log and the journals included, as they are once decrypted.
fn decrypted(site: &Site, database: DatabaseName) -> Vec<u8> {
    let copy = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&copy, test_registries(), Arc::new(SystemClock)).await;
        let found = store
            .read(database, |reader| {
                let tables: Vec<String> = reader
                    .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                let mut found = Vec::new();
                for table in tables {
                    let mut select = reader.prepare(&format!("SELECT * FROM \"{table}\""))?;
                    let columns = select.column_count();
                    let mut rows = select.query([])?;
                    while let Some(row) = rows.next()? {
                        for column in 0..columns {
                            if let Ok(bytes) = row.get_ref(column)?.as_bytes() {
                                found.extend_from_slice(bytes);
                                found.push(b'\n');
                            }
                        }
                    }
                }
                Ok(found)
            })
            .await
            .expect("read");
        store.close().await.expect("closed");
        found
    })
}

const PASSWORD_HASHES: &str = "SELECT coalesce(group_concat(hash), '') FROM auth_passwords";

#[test]
fn a_password_is_set_and_reset_with_a_link_and_outlives_a_kill() {
    let password = "the first passphrase";
    let another = "the second passphrase";
    let site = Site::new();
    let mut killed = site.serve();
    killed.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let created = site.administer(&["account", "create", USER]);
    let first = printed_link(&created);
    let show = || site.administer(&["account", "show", USER]);
    assert!(show().contains("link     one is pending, until "));
    assert!(!show().contains("activate#"));

    let refused = |input: &str| {
        let output = activate(&site, input);
        assert_eq!(output.status.code(), FAILED, "{output:?}");
        assert_eq!(output.stdout, b"");
        String::from_utf8(output.stderr).expect("text")
    };
    let short = refused(&format!("{first}\ntoo short\n"));
    assert!(short.contains("at least 15 characters"), "{short}");
    let worded = refused(&format!("{first}\nuser01\n"));
    assert!(
        worded.contains("at least 15 characters") && worded.contains("nor `Tabellarius`"),
        "{worded}"
    );
    let listed = refused(&format!("{first}\nqwertyuiopasdfghjkl\n"));
    assert!(listed.contains("a list of breached passwords"), "{listed}");
    assert!(refused("").contains("ends before the link"));
    assert!(refused(first).contains("ends before the password"));
    let set = activate(&site, &format!("{first}\n{password}\n"));
    assert!(set.status.success(), "{set:?}");
    let said = String::from_utf8(set.stdout).expect("text");
    assert_eq!(said, format!("the password of {USER} is set\n"));
    assert!(!show().contains("link "));
    killed.signal(Signal::KILL);
    let (_, log) = killed.wait_exit();
    assert_eq!(log.matches("activate#").count(), 0, "{log}");
    let hash = stored(&site, PASSWORD_HASHES);
    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{hash}"
    );

    let mut server = site.serve();
    server.wait_ready();
    let used = refused(&format!("{first}\n{another}\n"));
    let reset = ["account", "reset-password", USER, "--reason", "it is lost"];
    let [second, third] = [(); 2].map(|()| site.administer(&reset));
    let [second, third] = [&second, &third].map(|printed| printed_link(printed));
    let replaced = refused(&format!("{second}\n{another}\n"));
    assert_eq!(used, replaced, "one answer for every link that is not good");
    assert_eq!(refused(&format!("a link\n{another}\n")), used);
    // The token alone will do.
    let token = third.rsplit_once('#').expect("a token").1;
    assert!(
        activate(&site, &format!("{token}\n{another}\n"))
            .status
            .success()
    );
    let complaint = site.administer_refused(&["account", "reset-password", "u@example.org"]);
    assert!(complaint.contains("no account has"), "{complaint}");
    let kept = site.administer(&["account", "reset-password", USER]);
    assert!(kept.contains("keeps its password"), "{kept}");
    let mut log = server.stop();
    let reset = stored(&site, PASSWORD_HASHES);
    assert!(reset.starts_with("$argon2id$") && reset != hash);

    // The steps the manual gives for a password somebody else has.
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["account", "suspend", USER]);
    let revoke = ["account", "reset-password", USER, "--revoke-password"];
    let revoked = site.administer(&revoke);
    assert!(revoked.contains("has no password any more"), "{revoked}");
    site.administer(&["account", "resume", USER]);
    log.push_str(&server.stop());
    assert_eq!(stored(&site, PASSWORD_HASHES), "");
    let mut server = site.serve();
    server.wait_ready();
    let input = format!("{}\n{another}\n", printed_link(&revoked));
    assert!(activate(&site, &input).status.success());
    log.push_str(&server.stop());
    assert!(stored(&site, PASSWORD_HASHES).starts_with("$argon2id$"));

    let entries = stored(
        &site,
        "SELECT group_concat(concat_ws(' ', actor, action, reason, target, old_value,
                                       new_value, client), ';')
         FROM audit_entries",
    );
    for (action, count) in [
        ("account.activation_link.issue", 5),
        ("account.password.set", 3),
        ("account.password.revoke", 1),
        ("it is lost", 2),
    ] {
        assert_eq!(entries.matches(action).count(), count, "{entries}");
    }
    for secret in [password, another, "passphrase", "argon2", "too short"]
        .into_iter()
        .chain([first, second, third].map(|link| link.rsplit_once('#').expect("a token").1))
    {
        assert!(
            !log.contains(secret) && !entries.contains(secret),
            "{secret}"
        );
    }
    // The files are sealed: what is stored is searched as the server reads it.
    let holds = |found: &[u8], text: &str| {
        found
            .windows(text.len())
            .any(|bytes| bytes == text.as_bytes())
    };
    let global = decrypted(&site, DatabaseName::Global);
    for stored in [DOMAIN, "it is lost", &hash, &reset] {
        assert!(holds(&global, stored), "the search finds nothing");
    }
    for found in [global, decrypted(&site, DatabaseName::Queue)] {
        for secret in [password, another, "too short"]
            .into_iter()
            .chain([first, second, third].map(|link| link.rsplit_once('#').expect("a token").1))
        {
            assert!(!holds(&found, secret), "a secret is stored");
        }
    }
}

/// The id and the secret of a new App password of [`USER`] for `scope`.
fn create_app_password(site: &Site, label: &str, scope: &str) -> (String, String) {
    let line = ["account", "app-password", "create", USER, "--label", label];
    let created = site.administer(&[&line[..], &["--scope", scope]].concat());
    let lines: Vec<&str> = created.lines().collect();
    let [said, _, secret] = lines[..] else {
        panic!("{} lines", lines.len());
    };
    let expected = format!("for {scope}: {label}");
    assert!(said.ends_with(&expected), "{said}");
    let id = said.split(' ').nth(2).expect("an id").to_owned();
    (id, secret.to_owned())
}

const APP_PASSWORDS: &str = "SELECT coalesce(group_concat(hex(hash)), '') FROM auth_app_passwords";

#[test]
fn an_app_password_is_created_listed_and_revoked_and_its_secret_is_nowhere() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    site.administer(&["account", "create", USER]);
    let [(first, one), (second, two)] =
        ["Pixel", "Tablet"].map(|label| create_app_password(&site, label, "imap"));
    let list = || site.administer(&["account", "app-password", "list", USER]);
    let listed = list();
    assert_eq!(listed.lines().count(), 2, "{listed}");
    for (line, (id, label)) in listed.lines().zip([(&first, "Pixel"), (&second, "Tablet")]) {
        assert!(line.starts_with(&format!("{id}  imap  created ")), "{line}");
        assert!(line.ends_with(&format!(", never used  {label}")), "{line}");
    }
    let reset = site.administer(&["account", "reset-password", USER, "--revoke-password"]);
    assert!(reset.contains("it keeps 2 App passwords"), "{reset}");
    let revoke = ["account", "app-password", "revoke", USER, &first];
    let line = [&revoke[..], &["--reason", "it is lost"]].concat();
    let revoked = site.administer(&line);
    assert_eq!(revoked, format!("App password {first} of {USER} revoked\n"));
    let again = site.administer_refused(&revoke);
    assert!(again.contains("no such App password"), "{again}");
    let line = ["account", "app-password", "create", USER, "--label", "a"];
    let unknown = site.administer_refused(&[&line[..], &["--scope", "web"]].concat());
    assert!(unknown.contains("there is no scope `web`"), "{unknown}");
    let mut log = server.stop();

    let mut server = site.serve();
    server.wait_ready();
    let kept = list();
    assert!(
        kept.starts_with(&second) && kept.lines().count() == 1,
        "{kept}"
    );
    log.push_str(&server.stop());
    assert_eq!(stored(&site, APP_PASSWORDS).len(), 64, "one hash is left");
    let entries = stored(
        &site,
        "SELECT group_concat(concat_ws(' ', action, reason, old_value, new_value), ';')
         FROM audit_entries",
    );
    for said in [
        format!("account.app_password.create {first} imap"),
        format!("account.app_password.create {second} imap"),
        format!("account.app_password.revoke it is lost {first} imap"),
    ] {
        assert_eq!(entries.matches(&said).count(), 1, "{entries}");
    }
    assert!(!entries.contains("Pixel") && !entries.contains("Tablet"));

    let global = decrypted(&site, DatabaseName::Global);
    let holds = |found: &[u8], text: &str| {
        found
            .windows(text.len())
            .any(|bytes| bytes == text.as_bytes())
    };
    assert!(holds(&global, "Tablet"), "the search finds nothing");
    for secret in [&one, &two] {
        for form in [secret.clone(), secret.replace('-', "")] {
            assert!(!log.contains(&form) && !listed.contains(&form));
            assert!(!holds(&global, &form), "a secret is stored");
        }
    }
}

/// The id and the secret of a new credential of the Sending identity `shop`.
fn create_sending_credential(site: &Site, label: &str) -> (String, String) {
    let line = ["sending-identity", "credential", "create", "shop"];
    let created = site.administer(&[&line[..], &["--label", label]].concat());
    let lines: Vec<&str> = created.lines().collect();
    let [said, login, secret] = lines[..] else {
        panic!("{} lines", lines.len());
    };
    assert!(said.ends_with(&format!("created: {label}")), "{said}");
    assert!(login.contains("The login is shop."), "{login}");
    let id = said.split(' ').nth(1).expect("an id").to_owned();
    (id, secret.to_owned())
}

/// No mail leaves here, so the list stays empty. The tests of outbound mail fill
/// one, and `outbound::unsubscribed` another.
#[test]
fn the_suppression_list_of_an_identity_is_read_and_its_time_set() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let sender = format!("shop@{DOMAIN}");
    let create = ["sending-identity", "create", "shop", "--type", "list"];
    site.administer(&[&create[..], &["--sender", &sender]].concat());
    let about = |line: &[&'static str]| [&["sending-identity", "suppression"], line].concat();
    let listed = site.administer(&about(&["list", "shop", "--search", "example.net"]));
    assert_eq!(
        listed,
        "nothing found on the Suppression list of Sending identity shop\n"
    );
    let line = ["remove", "shop", "user@example.net"];
    let removed = site.administer(&about(&line));
    assert_eq!(
        removed,
        "user@example.net was not on the Suppression list of Sending identity shop\n"
    );
    let refused = site.administer_refused(&about(&["list", "nobody"]));
    assert!(refused.contains("nobody"), "{refused}");
    let set = ["config", "set", "outbound.suppression_retention"];
    site.administer(&[&set[..], &["90d"]].concat());
    site.administer_refused(&[&set[..], &["731d"]].concat());
    site.administer(&["sending-identity", "delete", "shop"]);
    server.stop();
    let recorded = "SELECT group_concat(action, ';') FROM audit_entries
                    WHERE action LIKE 'sending_identity.suppression.%'";
    assert_eq!(stored(&site, recorded), "sending_identity.suppression.read");
}

#[test]
fn a_sending_identity_outlives_a_restart_and_its_secrets_are_nowhere() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let sender = format!("shop-*@{DOMAIN}");
    let create = [
        "sending-identity",
        "create",
        "Shop",
        "--type",
        "transactional",
    ];
    let line = [&create[..], &["--sender", &sender, "--source", "192.0.2.1"]].concat();
    assert_eq!(site.administer(&line), "Sending identity shop created\n");
    let refused = site.administer_refused(&line);
    assert!(refused.contains("`shop` already"), "{refused}");
    let [(first, one), (second, two)] =
        ["web01", "web02"].map(|label| create_sending_credential(&site, label));
    let open = ["sending-identity", "change", "shop", "--any-source"];
    let opened = site.administer(&[&open[..], &["--reason", "it moves"]].concat());
    assert_eq!(opened, "Sending identity shop is as asked\n");
    let again = site.administer(&open);
    assert_eq!(again, "Sending identity shop is as asked already\n");
    let suspended = site.administer(&["sending-identity", "suspend", "shop"]);
    assert_eq!(suspended, "Sending identity shop is suspended\n");
    let revoke = ["sending-identity", "credential", "revoke", "shop", &first];
    let revoked = site.administer(&revoke);
    assert_eq!(
        revoked,
        format!("credential {first} of Sending identity shop revoked\n")
    );
    let again = site.administer_refused(&revoke);
    assert!(again.contains("no such credential"), "{again}");
    let used = site.administer_refused(&["domain", "remove", DOMAIN]);
    assert!(used.contains("the Sending identity `shop`"), "{used}");
    let mut log = server.stop();

    let mut server = site.serve();
    server.wait_ready();
    let shown = site.administer(&["sending-identity", "show", "shop"]);
    for line in [
        "state    suspended",
        &format!("sender   {sender}"),
        "source   any address",
    ] {
        assert!(shown.lines().any(|shown| shown == line), "{shown}");
    }
    let listed = site.administer(&["sending-identity", "credential", "list", "shop"]);
    assert!(
        listed.starts_with(&second) && listed.lines().count() == 1,
        "{listed}"
    );
    let all = site.administer(&["sending-identity", "list"]);
    assert!(all.contains("  suspended  transactional  shop, "), "{all}");
    log.push_str(&server.stop());

    let entries = stored(
        &site,
        "SELECT group_concat(concat_ws(' ', action, target, reason, old_value, new_value), ';')
         FROM audit_entries",
    );
    assert!(entries.contains("it moves"), "{entries}");
    assert_eq!(entries.matches("shop").count(), 6, "{entries}");
    for kept_out in [&*sender, "192.0.2.1", "web01", "web02"] {
        assert!(!entries.contains(kept_out), "{kept_out}: {entries}");
    }
    let global = decrypted(&site, DatabaseName::Global);
    let holds = |text: &str| {
        global
            .windows(text.len())
            .any(|bytes| bytes == text.as_bytes())
    };
    assert!(holds("web02"), "the search finds nothing");
    for secret in [&one, &two] {
        for form in [secret.clone(), secret.replace('-', "")] {
            assert!(!log.contains(&form) && !listed.contains(&form));
            assert!(
                !entries.contains(&form) && !holds(&form),
                "a secret is stored"
            );
        }
    }
}

/// The states `show` has, and the value of each record.
fn dkim_keys(site: &Site) -> Vec<(String, String)> {
    let shown = site.administer(&["dkim", "show", DOMAIN]);
    let lines = |name: &str| {
        let lines = shown.lines().filter_map(|line| line.strip_prefix(name));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let (states, values) = (lines("  state    "), lines("  value    "));
    assert_eq!(states.len(), values.len(), "{shown}");
    states.into_iter().zip(values).collect()
}

/// The server is killed at one moment after another of a confirmation: the old
/// keys sign or the new ones, and no private key is in clear anywhere.
#[test]
fn a_domain_signs_whenever_a_confirmation_is_cut_short() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    assert!(
        site.administer(&["dkim", "show"])
            .contains("has no DKIM key")
    );
    let made = site.administer(&["dkim", "create", DOMAIN]);
    assert!(
        made.contains(&format!("admin dkim confirm {DOMAIN}`")),
        "{made}"
    );
    let waiting = dkim_keys(&site);
    assert_eq!(waiting.len(), 2);
    for (state, value) in &waiting {
        assert_eq!(state, "waiting");
        // The strings of the line to paste join into the value.
        let line = made.lines().find_map(|line| {
            let (_, text) = line.split_once("IN TXT \"")?;
            let joined = text.strip_suffix('"')?.replace("\" \"", "");
            (joined == *value).then_some(line)
        });
        assert!(line.is_some(), "{made}");
    }
    let again = site.administer(&["dkim", "create", DOMAIN]);
    assert!(
        again.contains(&format!("admin dkim rotate {DOMAIN}`")),
        "{again}"
    );
    let confirm = ["dkim", "confirm", DOMAIN];
    let refused = site.administer_refused(&confirm);
    assert!(
        refused.contains("the DKIM keys were not changed"),
        "{refused}"
    );
    assert_eq!(dkim_keys(&site), waiting, "no nameserver answers");
    let unchecked = [&confirm[..], &["--unchecked", "--reason", "split DNS"]].concat();
    site.administer(&unchecked);

    let signing = |site: &Site| {
        let keys = dkim_keys(site).into_iter();
        keys.filter_map(|(state, value)| (state == "signing").then_some(value))
            .collect::<Vec<_>>()
    };
    let mut log = String::new();
    let mut changed = Vec::new();
    let cuts = [None].into_iter().chain((0..60).step_by(20).map(Some));
    for cut in cuts {
        let old = signing(&site);
        site.administer(&["dkim", "rotate", DOMAIN]);
        if cut.is_none() {
            server.signal(Signal::STOP);
        }
        let mut confirming = site
            .command(harness::server_binary(), SERVICE_UID)
            .args(["admin", "dkim"])
            .args(&unchecked[1..])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("started");
        std::thread::sleep(Duration::from_millis(cut.unwrap_or(0)));
        server.signal(Signal::KILL);
        log.push_str(&server.wait_exit().1);
        confirming.wait().expect("ended");
        server = site.serve();
        server.wait_ready();
        let now = signing(&site);
        assert_eq!(now.len(), 2, "{cut:?}");
        let kept = now.iter().filter(|value| old.contains(value)).count();
        assert!(kept == 0 || kept == 2, "{cut:?}: one of each");
        changed.push(kept == 0);
        if kept == 2 {
            site.administer(&["dkim", "discard", DOMAIN]);
        }
    }
    assert_eq!(changed.first(), Some(&false), "it did not happen");

    let shown = site.administer(&["dkim", "show"]);
    site.administer(&["domain", "remove", DOMAIN]);
    site.administer(&["domain", "add", DOMAIN]);
    assert!(
        site.administer(&["dkim", "show"])
            .contains("has no DKIM key")
    );
    log.push_str(&server.stop());
    let entries = stored(
        &site,
        "SELECT group_concat(concat_ws(' ', action, target, reason, new_value), ';')
         FROM audit_entries",
    );
    assert!(entries.contains("split DNS"), "{entries}");
    assert!(entries.contains("(rsa), records not checked"), "{entries}");
    let rows = "SELECT CAST(count(*) AS TEXT) FROM dkim_keys";
    assert_eq!(stored(&site, rows), "0");

    // How the PKCS#8 form of a key goes on after its algorithm: a private key as
    // an OCTET STRING, a public one as a BIT STRING.
    const RSA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    const ED25519: &[u8] = b"\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
    let global = decrypted(&site, DatabaseName::Global);
    let holds = |bytes: &[u8], what: &[u8]| bytes.windows(what.len()).any(|found| found == what);
    assert!(
        holds(&global, &[RSA, b"\x03"].concat()),
        "the search finds nothing"
    );
    for private in [&[RSA, b"\x04"].concat()[..], ED25519, b"PRIVATE KEY"] {
        for searched in [
            &global[..],
            log.as_bytes(),
            shown.as_bytes(),
            entries.as_bytes(),
        ] {
            assert!(!holds(searched, private), "a private key is in clear");
        }
    }
}

/// When the server ends, beside a redemption.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// Before it reads the request.
    Before,
    /// So long after the command started.
    After(Duration),
    /// Once the command has the answer.
    Answered,
}

/// The server is killed or stopped at one moment after another of a
/// redemption: the link is spent and the new password set, or neither.
#[test]
fn a_redemption_cut_short_is_whole_or_did_not_happen() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    site.administer(&["account", "create", USER]);
    let mut before = String::new();
    let mut spent_after = Vec::new();
    let within = (0..160)
        .step_by(20)
        .map(Duration::from_millis)
        .map(Cut::After);
    let cuts = [Cut::Before]
        .into_iter()
        .chain(within)
        .chain([Cut::Answered]);
    for (round, cut) in cuts.enumerate() {
        let reset = site.administer(&["account", "reset-password", USER]);
        let input = format!(
            "{}\nthe passphrase of round {round}\n",
            printed_link(&reset)
        );
        if matches!(cut, Cut::Before) {
            server.signal(Signal::STOP);
        }
        let mut activating = start_activating(&site, &input);
        match cut {
            Cut::Before => {}
            Cut::After(time) => std::thread::sleep(time),
            Cut::Answered => assert!(activating.wait().expect("ended").success()),
        }
        // A process that is halted ends by nothing else.
        if round % 2 == 0 {
            server.signal(Signal::KILL);
            server.wait_exit();
        } else {
            server.stop();
        }
        let answered = activating.wait_with_output().expect("ended");
        let links = "SELECT CAST(count(*) AS TEXT) FROM auth_activation_links";
        let spent = stored(&site, links) == "0";
        let after = stored(&site, PASSWORD_HASHES);
        assert_eq!(spent, after != before, "{cut:?}");
        assert!(spent || !answered.status.success(), "{cut:?}");
        spent_after.push(spent);
        before = after;
        server = site.serve();
        server.wait_ready();
    }
    assert_eq!(spent_after.first(), Some(&false), "it did not happen");
    assert_eq!(spent_after.last(), Some(&true), "it is whole");
    server.stop();
}

/// A command on a terminal of its own, whose keys and screen the test has.
struct Terminal {
    script: std::process::Child,
    screen: Arc<Mutex<String>>,
}

impl Terminal {
    /// Runs the activation, then a command that shows its status and how the
    /// terminal was left.
    fn activating(site: &Site, socket: &Path) -> Self {
        let (binary, socket) = (harness::server_binary().display(), socket.display());
        let commands = format!(
            "trap : INT; {binary} account activate --socket {socket}; echo status=$?; stty -a"
        );
        let mut script = site
            .command("script", SERVICE_UID)
            .args(["-q", "-f", "-E", "always", "-c", &commands, "/dev/null"])
            .env("SHELL", "/bin/sh")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("started");
        let screen = Arc::new(Mutex::new(String::new()));
        let (mut shown, written) = (script.stdout.take().expect("piped"), Arc::clone(&screen));
        std::thread::spawn(move || {
            let mut bytes = [0; 1024];
            while let Ok(count @ 1..) = shown.read(&mut bytes) {
                let text = String::from_utf8_lossy(&bytes[..count]);
                written.lock().expect("sound").push_str(&text);
            }
        });
        Self { script, screen }
    }

    fn screen(&self) -> String {
        self.screen.lock().expect("sound").clone()
    }

    fn wait_for(&self, text: &str) {
        wait_until(&format!("`{text}` on the screen"), || {
            self.screen().contains(text)
        });
    }

    fn press(&mut self, keys: &str) {
        let keyboard = self.script.stdin.as_mut().expect("piped");
        keyboard.write_all(keys.as_bytes()).expect("written");
        keyboard.flush().expect("written");
    }

    /// The screen at the end, whose terminal shows what is typed again.
    fn end(mut self) -> String {
        self.wait_for("status=");
        self.wait_for("echonl");
        drop(self.script.stdin.take());
        self.script.wait().expect("ended");
        let screen = self.screen();
        let modes = screen.split_once("status=").expect("the status").1;
        let modes: Vec<&str> = modes.split_whitespace().collect();
        assert!(modes.contains(&"echo"), "{screen}");
        assert!(modes.contains(&"-echonl"), "{screen}");
        assert!(screen.contains("susp = ^Z;"), "{screen}");
        screen
    }
}

#[test]
fn a_terminal_shows_no_secret_and_is_left_as_it_was() {
    let password = "the first passphrase";
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let created = site.administer(&["account", "create", USER]);
    let link = printed_link(&created);
    let typed_at = |socket: &Path, chosen: &str, again: &str, once_typed: &dyn Fn()| {
        let mut terminal = Terminal::activating(&site, socket);
        terminal.wait_for("Activation link: ");
        terminal.press(&format!("{link}\r"));
        terminal.wait_for("New password: ");
        terminal.press(&format!("{chosen}\r"));
        terminal.wait_for("New password again: ");
        terminal.press(again);
        once_typed();
        terminal.press(if socket == site.socket() { "" } else { "\u{3}" });
        let screen = terminal.end();
        for secret in [link, password, "another phrase"] {
            assert!(!screen.contains(secret), "{screen}");
        }
        screen
    };
    let typed = |again: &str| typed_at(&site.socket(), password, again, &|| ());
    let interrupted = typed("\u{3}");
    assert!(interrupted.contains("interrupted"), "{interrupted}");
    assert!(interrupted.contains("status=1"), "{interrupted}");
    let mistyped = typed("another phrase of words\r");
    assert!(mistyped.contains("are not the same"), "{mistyped}");
    assert!(mistyped.contains("status=1"), "{mistyped}");
    // Ctrl-Z is a character like others: it would leave a silent terminal.
    let suspended = format!("\u{1a}{password}");
    let suspended = typed_at(&site.socket(), &suspended, &format!("{password}\r"), &|| ());
    assert!(suspended.contains("are not the same"), "{suspended}");

    // A server that never answers, and Ctrl-C once it has the request.
    let silent = site.runtime().join("silent.sock");
    let listener = UnixListener::bind(&silent).expect("bound");
    std::fs::set_permissions(&silent, std::fs::Permissions::from_mode(0o777)).expect("mode");
    let connection = Mutex::new(None);
    let accept = || {
        let (accepted, _) = listener.accept().expect("connected");
        *connection.lock().expect("sound") = Some(accepted);
    };
    let left = typed_at(&silent, password, &format!("{password}\r"), &accept);
    let unknown = "it is not known whether the password was set: interrupted";
    assert!(left.contains(unknown), "{left}");
    assert!(left.contains("status=1"), "{left}");
    assert_eq!(stored(&site, PASSWORD_HASHES), "");
    let set = typed(&format!("{password}\r"));
    assert!(set.contains("is set"), "{set}");
    assert!(set.contains("status=0"), "{set}");
    server.stop();
}

/// An Alias and a Catch-all from their creation to their end, over a kill.
/// The log of each server is scanned for addresses and ids once it stops.
#[test]
fn aliases_are_administered_from_the_command_line_and_outlive_a_kill() {
    let site = Site::new();
    let mut killed = site.serve();
    killed.wait_ready();
    let run = |arguments: &[&str]| site.administer(arguments);
    let (team, other) = ("team@example.org", "other@example.net");
    assert_eq!(run(&["alias", "list"]), "no Aliases\n");
    for domain in [DOMAIN, "example.net"] {
        run(&["domain", "add", domain]);
    }
    run(&["account", "create", USER]);
    run(&["account", "create", other]);
    for (arguments, printed) in [
        (
            &[
                "alias",
                "create",
                "Team@Example.org",
                USER,
                "--reason",
                "they share",
            ][..],
            "Alias team@example.org created\n",
        ),
        (
            &["alias", "add-target", team, other],
            "Alias team@example.org leads to other@example.net\n",
        ),
        (
            &["domain", "set-catch-all", DOMAIN, other],
            "other@example.net is the Catch-all of example.org\n",
        ),
        (
            &["domain", "set-catch-all", DOMAIN, other],
            "other@example.net is the Catch-all of example.org already\n",
        ),
    ] {
        assert_eq!(run(arguments), printed, "{arguments:?}");
    }
    killed.signal(Signal::KILL);
    killed.wait_exit();

    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(run(&["alias", "list"]), "team@example.org  2 accounts\n");
    assert_eq!(
        run(&["alias", "show", team]),
        "address  team@example.org\n\
         target   active     user01@example.org\n\
         target   active     other@example.net\n"
    );
    assert!(run(&["domain", "list"]).contains("    Catch-all other@example.net\n"));
    for (arguments, named) in [
        (&["account", "create", team][..], "of an Alias already"),
        (&["account", "rename", USER, team], "of an Alias already"),
        (&["alias", "create", USER, USER], "an account already"),
        (
            &["alias", "create", "abuse@example.org", USER],
            "is reserved",
        ),
        (
            &["alias", "create", "x@example.org", "x@example.com"],
            "Forwarding and SRS",
        ),
        (
            &["alias", "create", "x@example.org", team],
            "led to accounts only",
        ),
        (&["alias", "show", USER], "no Alias has"),
        (&["domain", "remove", DOMAIN], "the Alias team@example.org"),
        (
            &["domain", "remove", "example.net"],
            "the Catch-all other@example.net of example.org",
        ),
    ] {
        let complaint = site.administer_refused(arguments);
        assert!(complaint.contains(named), "{named}: {complaint}");
    }
    let leading = "    the postmaster and abuse addresses of example.net\n    \
                   the Alias team@example.org\n    the Catch-all of example.org\n";
    for (arguments, printed) in [
        (
            &["account", "delete", other][..],
            format!(
                "other@example.net is closed\n\
                 no longer leading to it while it is closed:\n{leading}"
            ),
        ),
        (
            &["alias", "list"],
            "team@example.org  2 accounts, 1 closed\n".to_owned(),
        ),
        (
            &["account", "undelete", other],
            format!(
                "other@example.net has the state it had when it was closed\n\
                 now leading to it:\n{leading}"
            ),
        ),
        (
            &["domain", "clear-catch-all", DOMAIN],
            "example.org has no Catch-all any more\n".to_owned(),
        ),
        (
            &["domain", "clear-catch-all", DOMAIN],
            "example.org had no Catch-all\n".to_owned(),
        ),
        (
            &["alias", "remove-target", team, other],
            "Alias team@example.org no longer leads to other@example.net\n".to_owned(),
        ),
    ] {
        assert_eq!(run(arguments), printed, "{arguments:?}");
    }
    let last = site.administer_refused(&["alias", "remove-target", team, USER]);
    assert!(last.contains("admin alias delete"), "{last}");
    assert_eq!(
        run(&["alias", "delete", team, "--reason", "it is over"]),
        "Alias team@example.org deleted\n"
    );
    assert_eq!(run(&["alias", "list"]), "no Aliases\n");
    assert!(run(VERIFY).contains("intact"));
    server.stop();

    let entries = stored(
        &site,
        "SELECT group_concat(concat_ws(' ', action, reason, target, old_value, new_value), ';')
         FROM audit_entries",
    );
    assert!(entries.contains("alias.create they share"), "{entries}");
    assert!(entries.contains("alias.delete it is over"), "{entries}");
    for secret in ["@", "team", "user01", "other"] {
        assert!(!entries.contains(secret), "{secret}: {entries}");
    }
}

/// What a change leaves refused or held back is said by the command that
/// made it.
#[test]
fn a_command_says_which_addresses_its_change_leaves_without_an_account() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    let run = |arguments: &[&str]| site.administer(arguments);
    let (team, other) = ("team@example.org", "other@example.net");
    for domain in [DOMAIN, "example.net"] {
        run(&["domain", "add", domain]);
    }
    run(&["account", "create", USER]);
    run(&["account", "create", other]);
    run(&["alias", "create", team, USER, other]);
    let reserved = "    the postmaster and abuse addresses of example.net\n";
    for (arguments, printed) in [
        (
            &["account", "delete", other][..],
            format!(
                "other@example.net is closed\n\
                 no longer leading to it while it is closed:\n{reserved}    \
                 the Alias team@example.org\n"
            ),
        ),
        (
            &["alias", "remove-target", team, USER],
            "Alias team@example.org no longer leads to user01@example.org\n\
             every target is closed: mail to it is refused\n"
                .to_owned(),
        ),
        (
            &["account", "undelete", other],
            format!(
                "other@example.net has the state it had when it was closed\n\
                 now leading to it:\n{reserved}    the Alias team@example.org\n"
            ),
        ),
        (
            &["account", "delete", other],
            format!(
                "other@example.net is closed\n\
                 no longer leading to it while it is closed:\n{reserved}    \
                 the Alias team@example.org: every target is closed, \
                 mail to it is refused\n"
            ),
        ),
        (
            &["account", "grant-send-as", USER, team],
            "user01@example.org may send as team@example.org\n".to_owned(),
        ),
        (
            &["alias", "delete", team],
            "Alias team@example.org deleted\n\
             nobody gets its address while an account may send as it, which \
             `tabellarius admin account revoke-send-as` takes back:\n    \
             user01@example.org\n"
                .to_owned(),
        ),
    ] {
        assert_eq!(run(arguments), printed, "{arguments:?}");
    }
    let held = site.administer_refused(&["account", "create", team]);
    assert!(held.contains("revoke that first"), "{held}");
    server.stop();
}

/// Every command that puts an address in a path, with one made of what a path
/// gives a meaning to, and the reason of every one that takes it.
#[test]
fn an_address_and_a_reason_reach_the_server_as_they_were_typed() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    let (alias, first, second) = (
        "a/b?c%@example.org",
        "d/e?f%@example.org",
        "g#h&%2F@example.org",
    );
    site.administer(&["domain", "add", DOMAIN]);
    for account in [first, second] {
        site.administer(&["account", "create", account]);
    }
    for (group, arguments, action) in [
        ("alias", &["create", alias, first][..], "alias.create"),
        ("alias", &["add-target", alias, second], "alias.target.add"),
        (
            "alias",
            &["remove-target", alias, second],
            "alias.target.remove",
        ),
        ("alias", &["delete", alias], "alias.delete"),
        (
            "domain",
            &["set-catch-all", DOMAIN, second],
            "domain.catch_all.set",
        ),
        (
            "domain",
            &["clear-catch-all", DOMAIN],
            "domain.catch_all.clear",
        ),
        ("account", &["suspend", second], "account.suspend"),
        ("account", &["resume", second], "account.resume"),
        ("account", &["delete", second], "account.delete"),
        ("account", &["undelete", second], "account.undelete"),
        ("account", &["set-quota", second, "9"], "account.quota.set"),
        (
            "account",
            &["grant-send-as", second, alias],
            "account.send_as.grant",
        ),
        (
            "account",
            &["revoke-send-as", second, alias],
            "account.send_as.revoke",
        ),
        ("account", &["rename", second, alias], "account.rename"),
    ] {
        let given = [&[group], arguments, &["--reason", action]].concat();
        let printed = site.administer(&given);
        assert!(!printed.is_empty(), "{given:?}");
        if action == "alias.create" {
            let shown = site.administer(&["alias", "show", alias]);
            assert!(shown.starts_with(&format!("address  {alias}\n")), "{shown}");
            assert!(shown.contains(first), "{shown}");
        }
    }
    let shown = site.administer(&["account", "show", alias]);
    assert!(shown.starts_with(&format!("address  {alias}\n")), "{shown}");
    server.stop();
    let reasons = "SELECT count(*) || ' of ' || sum(reason = action) FROM audit_entries
                   WHERE reason IS NOT NULL";
    assert_eq!(stored(&site, reasons), "14 of 14");
}

/// A site whose store holds `rows` beside the Hosted domain [`DOMAIN`]. They
/// are written by hand: an account takes a store of its own, which would take
/// long for many.
fn site_with(rows: Vec<String>) -> Site {
    let site = Site::new();
    site.configure("");
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let hosts = Bootstrap::load(&site.config()).expect("valid").hosts;
        let directory = Directory::load(hosts, Vec::new(), &store)
            .await
            .expect("loaded");
        let domain = DomainName::parse(DOMAIN).expect("a name");
        directory
            .create_domain(&store, Actor::new(Principal::System), 0, domain, None)
            .await
            .expect("added");
        directory.finish().await;
        for rows in rows {
            store
                .tamper(DatabaseName::Global, rows)
                .await
                .expect("written");
        }
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
    site.hand_over();
    site
}

/// The rows of accounts or Aliases 1 to `last`, whose addresses are in the
/// other order than their ids.
fn many_rows(table: &str, last: usize) -> String {
    let (more, none) = match table {
        "accounts" => (", suspended", ", 0"),
        _ => ("", ""),
    };
    format!(
        "WITH RECURSIVE more(n) AS
             (SELECT 1 UNION ALL SELECT n + 1 FROM more WHERE n < {last})
         INSERT INTO {table} (id, domain, local_part{more})
         SELECT n, 1, format('{}%04d', {last} - n){none} FROM more",
        &table[..2]
    )
}

/// More Aliases than two pages of the API hold.
#[test]
fn a_long_list_of_aliases_is_shown_whole_by_address() {
    const ALIASES: usize = 2 * ALIASES_PER_PAGE_MAX + 1;
    let site = site_with(vec![
        many_rows("accounts", 1),
        many_rows("aliases", ALIASES),
        "INSERT INTO alias_targets (alias, account) SELECT id, 1 FROM aliases".to_owned(),
    ]);
    let mut server = site.serve();
    server.wait_ready();
    let listed = site.administer(&["alias", "list"]);
    server.stop();
    let expected: String = (0..ALIASES)
        .map(|index| format!("al{index:04}@{DOMAIN}  1 account\n"))
        .collect();
    assert_eq!(listed, expected);
}

/// The longest domain that leaves room for the names the server derives from
/// it, in letters that take the most bytes, as typed and as stored.
fn longest_domain() -> (String, DomainName) {
    let hosted = |typed: &str| {
        let name = DomainName::parse_typed(typed).ok()?;
        HostSet::derived(&name).ok().map(|_| name)
    };
    let mut typed = "example".to_owned();
    // Each label as long as the rest of the name allows.
    while let Some(longer) = (1..=DomainName::MAX_LEN)
        .map(|letters| format!("{}.{typed}", "\u{20000}".repeat(letters)))
        .take_while(|longer| hosted(longer).is_some())
        .last()
    {
        typed = longer;
    }
    let name = hosted(&typed).expect("a name");
    (typed, name)
}

/// Every address is as long as one can be, and typed in Unicode: as typed,
/// they would not fit in a request.
#[test]
fn an_alias_is_created_with_every_target_it_can_have() {
    let (typed, domain) = longest_domain();
    let room = Address::MAX_LEN - domain.as_str().len() - 1;
    let local_part = |number: usize| format!("{number:0room$}");
    let site = site_with(vec![
        format!("UPDATE domains SET name = '{domain}'"),
        format!(
            "WITH RECURSIVE more(n) AS
                 (SELECT 1 UNION ALL SELECT n + 1 FROM more WHERE n < {ALIAS_TARGETS_MAX})
             INSERT INTO accounts (id, domain, local_part, suspended)
             SELECT n, 1, format('%0{room}d', n), 0 FROM more"
        ),
    ]);
    let mut server = site.serve();
    server.wait_ready();
    let addresses: Vec<String> = (0..=ALIAS_TARGETS_MAX)
        .map(|number| format!("{}@{typed}", local_part(number)))
        .collect();
    assert!(addresses.concat().len() > ADMIN_BODY_MAX_BYTES);
    let mut arguments = vec!["alias", "create"];
    arguments.extend(addresses.iter().map(String::as_str));
    site.administer(&arguments);
    let shown = site.administer(&["alias", "show", &addresses[0]]);
    server.stop();
    let stored = |number| format!("{}@{domain}", local_part(number));
    assert_eq!(stored(0).len(), Address::MAX_LEN);
    let mut lines = shown.lines();
    assert!(lines.next().is_some_and(|line| line.contains(&stored(0))));
    for number in 1..=ALIAS_TARGETS_MAX {
        let line = lines.next().expect("a target");
        assert!(line.contains(&stored(number)), "{number}: {line}");
    }
    assert_eq!(lines.next(), None);
}

/// More accounts than two pages of the API hold, which follow each other in
/// the order the accounts were created in.
#[test]
fn a_long_list_of_accounts_is_shown_whole_by_address() {
    const ACCOUNTS: usize = 2 * ACCOUNTS_PER_PAGE_MAX + 1;
    let site = site_with(vec![many_rows("accounts", ACCOUNTS)]);
    let mut server = site.serve();
    server.wait_ready();
    let listed = site.administer(&["account", "list"]);
    server.stop();
    let expected: String = (0..ACCOUNTS)
        .map(|index| {
            let id = u64::try_from(ACCOUNTS - index).expect("small");
            let id = AccountId::from_allocated(NonZeroU64::new(id).expect("not zero"));
            format!("{id}  active     ac{index:04}@{DOMAIN}\n")
        })
        .collect();
    assert_eq!(listed, expected);
}

/// The names are read back through the store, and are in no file as they are.
#[test]
fn the_files_of_an_account_show_no_name_of_its_mailboxes() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let id = printed_id(&site.administer(&["account", "create", USER]));
    server.stop();
    let found = mailboxes(&site, id);
    let mut scanned = 0;
    let directory = site.data().join("accounts").join(id.to_string());
    let mut pending = vec![directory];
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            let entries = std::fs::read_dir(&path).expect("listed");
            pending.extend(entries.map(|entry| entry.expect("entry").path()));
            continue;
        }
        let bytes = std::fs::read(&path).expect("read");
        scanned += bytes.len();
        for (_, name, _) in &found {
            // Four bytes are found by chance once in many runs.
            if name.len() > 4 {
                let shown = bytes
                    .windows(name.len())
                    .any(|window| window.eq_ignore_ascii_case(name.as_bytes()));
                assert!(!shown, "{name} in {}", path.display());
            }
        }
    }
    assert!(scanned > 0, "nothing was scanned");
}

#[test]
fn an_account_whose_store_cannot_be_created_exists_and_gets_it_later() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    // A file where the store of the first account goes.
    let first = AccountId::from_allocated(NonZeroU64::MIN);
    let accounts = site.data().join("accounts");
    if !accounts.exists() {
        std::fs::create_dir(&accounts).expect("created");
    }
    let in_the_way = accounts.join(first.to_string());
    std::fs::write(&in_the_way, "in the way").expect("written");
    site.hand_over();

    let output = site.admin(SERVICE_UID, &["account", "create", USER]);
    assert!(output.status.success(), "{output:?}");
    let printed = String::from_utf8(output.stdout).expect("text");
    assert_eq!(printed_id(&printed), first);
    let note = String::from_utf8(output.stderr).expect("text");
    assert!(note.contains("the server goes on trying"), "{note}");
    let ready = |arguments: &[&str]| {
        let shown = site.administer(arguments);
        assert!(shown.contains(USER), "{shown}");
        !shown.contains("its store is not created yet")
    };
    let listed = || ready(&["account", "list"]);
    let shown_by_itself = || ready(&["account", "show", USER]);
    assert!(!listed() && !shown_by_itself());

    let alerts = || site.administer(&["alerts", "list"]);
    wait_until("the alert", || alerts().contains("create-account-store"));
    let shown = alerts();
    assert!(shown.contains("accounts/account-"), "{shown}");
    assert_no_personal_data(&shown);
    let log = server.stop();
    assert!(log.contains("is not created yet"), "{log}");

    // The next start fails for the same reason, its maintenance for another,
    // which the alert then gives.
    let mut server = site.serve();
    server.wait_ready();
    let reason = || {
        let shown = alerts();
        let about = shown
            .lines()
            .filter(|text| text.contains("create-account-store"));
        let about: Vec<&str> = about.collect();
        assert_eq!(about.len(), 1, "{shown}");
        about[0].to_owned()
    };
    let at_the_start = reason();
    std::fs::remove_file(&in_the_way).expect("removed");
    std::fs::create_dir(&in_the_way).expect("created");
    let anyone = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(&in_the_way, anyone).expect("set");
    site.hand_over();
    assert!(!at_the_start.contains("has mode 0755"), "{at_the_start}");
    wait_until("the other reason", || reason().contains("has mode 0755"));
    std::fs::remove_dir(&in_the_way).expect("removed");
    wait_until("the store", || {
        site.administer(&["status"])
            .contains("open intents       0")
    });
    wait_until("the end of the alert", || {
        let shown = alerts();
        let mut about = shown.lines().zip(shown.lines().skip(1));
        about.any(|(dates, text)| {
            dates.starts_with("cleared") && text.contains("create-account-store")
        })
    });
    assert!(listed() && shown_by_itself());
    server.stop();
    assert_eq!(mailboxes(&site, first).len(), MailboxRole::ALL.len());
}

/// The same data as a server killed between the batch and its follow-up
/// leaves, or during the commit of the follow-up.
#[test]
fn a_start_completes_the_store_of_an_account_once() {
    let site = Site::new();
    let first = AccountId::from_allocated(NonZeroU64::MIN);
    let accounts = site.data().join("accounts");
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        let hosts = Bootstrap::load(&site.config()).expect("valid").hosts;
        let directory = Directory::load(hosts, Vec::new(), &store)
            .await
            .expect("loaded");
        let actor = || Actor::new(Principal::System);
        let domain = DomainName::parse(DOMAIN).expect("a name");
        directory
            .create_domain(&store, actor(), 0, domain, None)
            .await
            .expect("added");
        std::fs::create_dir_all(&accounts).expect("created");
        std::fs::write(accounts.join(first.to_string()), "in the way").expect("written");
        let address = Address::parse_typed(USER).expect("an address");
        let created = directory
            .create_account(&store, actor(), 5_000, address, |_, _| Ok(()))
            .await
            .expect("created");
        assert!(!created.store_ready);
        directory.finish().await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
    std::fs::remove_file(accounts.join(first.to_string())).expect("removed");
    site.hand_over();
    let mut found = Vec::new();
    for _ in 0..2 {
        let mut server = site.serve();
        server.wait_ready();
        let status = site.administer(&["status"]);
        assert!(status.contains("open intents       0"), "{status}");
        server.stop();
        found.push(mailboxes(&site, first));
    }
    assert_eq!(found[0], found[1]);
    let validities: Vec<u32> = found[0].iter().map(|mailbox| mailbox.2).collect();
    let from_the_start: Vec<u32> = (5..).take(MailboxRole::ALL.len()).collect();
    assert_eq!(validities, from_the_start, "of the moment of the command");
}

#[test]
fn a_stored_row_this_build_refuses_stops_the_start_and_is_a_pseudonym() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    site.administer(&["account", "create", USER]);
    site.administer(&["alias", "create", "team@example.org", USER]);
    server.stop();
    for (sql, what) in [
        (
            "UPDATE accounts SET local_part = 'User01'",
            "the stored account account-",
        ),
        (
            "UPDATE aliases SET local_part = 'User01'",
            "the stored Alias alias-",
        ),
    ] {
        let refused = tampered(&site, sql);
        let mut server = refused.serve();
        // Its log is scanned there for the address and the id.
        let (status, log) = server.wait_end();
        assert_eq!(
            status.code(),
            Some(i32::from(exit_status::FAILURE)),
            "{log}"
        );
        let line = log
            .lines()
            .find(|line| line.contains("not started"))
            .unwrap_or_else(|| panic!("not logged: {log}"));
        assert!(line.contains(what), "{line}");
        assert!(line.contains("local part"), "{line}");
        assert!(server.notified(Duration::from_millis(1)).is_none());
        assert!(!refused.socket().exists(), "no listener was opened");
    }
}

#[test]
fn an_account_whose_client_left_is_stored_with_its_mailboxes() {
    let with_a_domain = || {
        let site = Site::in_memory();
        let mut server = site.serve();
        server.wait_ready();
        site.administer(&["domain", "add", DOMAIN]);
        server.stop();
        site
    };
    let body = format!(r#"{{"address":"{USER}"}}"#);
    let site = stop_with_a_change_nobody_waits_for(with_a_domain, "POST", ACCOUNTS_PATH, &body);
    assert_eq!(stored(&site, "SELECT local_part FROM accounts"), "user01");
    let first = AccountId::from_allocated(NonZeroU64::MIN);
    assert_eq!(mailboxes(&site, first).len(), MailboxRole::ALL.len());
}

/// What `tabellarius admin domain verify` does with the `verification` of
/// a server that answers on the socket of `site`.
fn verified(site: &Site, verification: &serde_json::Value) -> std::process::Output {
    let socket = UnixListener::bind(site.socket()).expect("bound");
    site.hand_over();
    let body = verification.to_string();
    let server = std::thread::spawn(move || {
        let (stream, _) = socket.accept().expect("a client");
        let mut client = BufReader::new(stream);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            assert_ne!(client.read_line(&mut request).expect("a request"), 0);
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let stream = client.get_mut();
        stream.write_all((head + &body).as_bytes()).expect("sent");
        request
    });
    let output = site.admin(SERVICE_UID, &["domain", "verify", DOMAIN]);
    let request = server.join().expect("served");
    let path = format!("GET {API_PREFIX}{DOMAINS_PATH}/{DOMAIN}/{VERIFICATION_SEGMENT} ");
    assert!(request.starts_with(&path), "{request}");
    output
}

#[test]
fn the_exit_status_of_a_verification_tells_whether_it_passed() {
    for (passed, status) in [
        (true, exit_status::SUCCESS),
        (false, exit_status::DOMAIN_NOT_VERIFIED),
    ] {
        let outcome = if passed {
            serde_json::json!({"outcome": "passed", "found": "this"})
        } else {
            serde_json::json!({"outcome": "failed", "found": "this", "publish": "that"})
        };
        let mut check = serde_json::json!({
            "subject": "mail_exchanger", "name": DOMAIN, "dnssec": "secure",
        });
        let fields = check.as_object_mut().expect("an object");
        fields.extend(outcome.as_object().expect("an object").clone());
        let verification = serde_json::json!({
            "domain": {"name": DOMAIN, "unicode": null},
            "passed": passed,
            "checks": [check],
            "not_verified": ["ONE"],
        });
        let output = verified(&Site::new(), &verification);
        assert_eq!(output.status.code(), Some(i32::from(status)), "{output:?}");
        let printed = String::from_utf8(output.stdout).expect("text");
        assert!(printed.contains("MX of example.org"), "{printed}");
        assert_eq!(output.stderr.is_empty(), passed);
    }
}

#[test]
fn a_domain_is_not_verified_when_no_nameserver_answers() {
    let site = Site::new();
    let server = breakable_server(&site, None);
    let add = site.admin(SERVICE_UID, &["domain", "add", DOMAIN]);
    assert!(add.status.success(), "{add:?}");
    let output = site.admin(SERVICE_UID, &["domain", "verify", DOMAIN]);
    assert_eq!(
        output.status.code(),
        Some(i32::from(exit_status::DOMAIN_NOT_VERIFIED)),
        "{output:?}"
    );
    let printed = String::from_utf8(output.stdout).expect("text");
    for name in ["example.org", "mail.example.com", "mta-sts.example.org"] {
        assert!(
            printed
                .lines()
                .any(|line| line.starts_with("not known") && line.ends_with(name)),
            "{name}: {printed}"
        );
    }
    for wrong in ["passed", "failed"] {
        assert!(!printed.contains(wrong), "{printed}");
    }
    for record in tabellarius_dnscheck::RECORDS_NOT_VERIFIED {
        assert!(printed.contains(record), "{record}: {printed}");
    }
    server.stop();
}

// ---------------------------------------------------------------------------
// The child: invalid registries, broken writers, panics

#[test]
fn an_invalid_registry_stops_the_start_before_any_store() {
    for registry in ["op", "lifecycle", "intent", "settings"] {
        let site = Site::new();
        let server = start_child(&site, &format!("invalid {registry}"), None);
        let (status, log) = server.wait_exit();
        assert_eq!(
            status.code(),
            Some(i32::from(exit_status::FAILURE)),
            "{log}"
        );
        assert!(
            log.contains(&format!("the {registry} registry is invalid")),
            "{log}"
        );
        assert_eq!(site.data_files(), Vec::<std::path::PathBuf>::new());
        assert!(!site.socket().exists());
    }
}

#[test]
fn a_host_without_nameservers_serves_and_the_commands_say_so() {
    let site = Site::new();
    let begun = now();
    let server = breakable_server(&site, None);
    assert!(now() - begun < STARTUP_DEADLINE, "ready too late");
    let printed = |arguments: &[&str]| {
        let output = site.admin(SERVICE_UID, arguments);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("text")
    };
    wait_until("the first check", || {
        printed(&["dns", "status"]).contains(" UTC")
    });
    let status = printed(&["dns", "status"]);
    for expected in [
        "unavailable, DANE is disabled",
        "cannot read",
        "resolv.conf",
    ] {
        assert!(status.contains(expected), "{status}");
    }
    wait_until("the alert", || {
        printed(&["alerts", "list"]).contains("DNSSEC validation is unavailable")
    });

    // An alert that cleared comes after the one that is open.
    for path in ["/raise", "/raise", "/clear"] {
        assert_eq!(server.request("POST", path).expect("an answer").0, 200);
    }
    wait_until("the second alert", || {
        printed(&["alerts", "list"]).contains("cleared")
    });
    let alerts = printed(&["alerts", "list"]);
    let lines: Vec<&str> = alerts.lines().collect();
    assert_eq!(lines.len(), 4, "{alerts}");
    assert!(lines[0].starts_with("open "), "{alerts}");
    assert!(lines[1].contains("DNSSEC"), "{alerts}");
    assert!(lines[2].starts_with("cleared "), "{alerts}");
    assert!(lines[3].contains("queue.db"), "{alerts}");
    for path in [DNS_STATUS_PATH, ALERTS_PATH] {
        let (code, _) = server
            .request("POST", &format!("{API_PREFIX}{path}"))
            .expect("an answer");
        assert_eq!(code, 405, "{path}");
    }

    let log = server.stop();
    for (expected, times) in [
        ("alert: DNSSEC validation is unavailable", 1),
        ("alert: the op log of queue.db", 1),
        ("alert cleared: op-log-growth queue.db", 1),
    ] {
        assert_eq!(log.matches(expected).count(), times, "{expected}: {log}");
    }
}

#[test]
fn an_intent_the_sweep_cannot_complete_has_its_alert() {
    let site = Site::new();
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::new(SystemClock)).await;
        create_test_account(&store, account())
            .await
            .expect("created");
        let notes = NoteFanOut {
            text: "a note".to_owned(),
            accounts: vec![account()],
            server: false,
            home: false,
        };
        let id = IntentId::new("flow-1").expect("an id");
        store
            .start_intent::<FlakyNotes>(id, &notes, batch_of(new_widget("starts the flow")))
            .await
            .expect("started");
        store.close().await.expect("closed");
    });
    site.hand_over();
    let server = breakable_server(&site, None);
    wait_until("the alert", || {
        let output = site.admin(SERVICE_UID, &["alerts", "list"]);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .expect("text")
            .contains("flow-1 is not completed")
    });
    let log = server.stop();
    assert_eq!(log.matches("alert: intent").count(), 1, "{log}");
}

#[test]
fn a_silent_nameserver_does_not_hold_the_drain() {
    assert_a_drain_ends_in_time(|| {
        let site = Site::in_memory();
        // On an address of its own.
        let silent = std::net::UdpSocket::bind(("127.0.53.1", 53)).expect("bound");
        std::fs::write(
            site.config().with_file_name("resolv.conf"),
            "nameserver 127.0.53.1\n",
        )
        .expect("written");
        let server = breakable_server(&site, None);
        silent
            .set_read_timeout(Some(harness::PATIENCE))
            .expect("read timeout");
        silent.recv(&mut [0; 512]).expect("the check asks it");
        let signalled = now();
        let log = server.stop();
        let elapsed = now() - signalled;
        if log.contains("drain deadline") {
            return Err(log);
        }
        Ok(elapsed)
    });
}

/// The drain of a server that is signalled while the request `held` waits for
/// its commit, which is let go then: how long it took, or its log when it was cut,
/// as a loaded machine has it now and then.
fn drain_of_a_held_commit(
    site: &Site,
    server: Server,
    mut held: harness::Client,
) -> Result<Duration, String> {
    let signalled = now();
    server.signal(Signal::TERM);
    server.wait_for_log("stopping");
    site.release_commit();
    let code = held.answer().map(|(code, _)| code);
    let (status, log) = server.wait_exit();
    let elapsed = now() - signalled;
    assert_eq!(status.code(), Some(0), "{log}");
    if log.contains("drain deadline") {
        return Err(log);
    }
    assert_eq!(code, Some(200), "{log}");
    assert_eq!(widgets(site), ["held"]);
    Ok(elapsed)
}

#[test]
fn an_alert_behind_a_held_commit_does_not_hold_the_drain() {
    assert_a_drain_ends_in_time(|| {
        let site = Site::in_memory();
        let server = breakable_server(&site, None);
        let mut held = server.connect();
        held.send("POST", "/commit-held");
        server.wait_for_log("holding the commit");
        assert_eq!(server.request("POST", "/raise").expect("an answer").0, 200);
        drain_of_a_held_commit(&site, server, held)
    });
}

#[test]
fn a_commit_in_flight_at_the_signal_is_durable_and_acknowledged() {
    assert_a_drain_ends_in_time(|| {
        let site = Site::in_memory();
        let server = breakable_server(&site, None);
        let mut held = server.connect();
        held.send("POST", "/commit-held");
        server.wait_for_log("holding the commit");
        drain_of_a_held_commit(&site, server, held)
    });
}

/// How often a drain is made until one ends in time: a server that is late is late
/// in each.
const DRAIN_RUNS: usize = 4;

/// Checks that a drain ends by its default deadline, in one of a few runs of
/// `drain`, which gives the time it took, or the log of a drain that did not end
/// as it has to. The process has `DRAIN_EXIT_RESERVE` to exit after a cut, and the
/// store what is left to close: a loaded machine takes longer now and then, and a
/// server that is late is late in each run.
fn assert_a_drain_ends_in_time(drain: impl FnMut() -> Result<Duration, String>) {
    let mut late = Vec::new();
    for ended in std::iter::repeat_with(drain).take(DRAIN_RUNS) {
        if ended
            .as_ref()
            .is_ok_and(|elapsed| *elapsed < DRAIN_DEADLINE_DEFAULT)
        {
            return;
        }
        late.push(ended);
    }
    panic!("drained in {late:?}");
}

#[test]
fn a_commit_that_outlasts_the_drain_is_cut_without_an_acknowledgement() {
    assert_a_drain_ends_in_time(|| {
        let site = Site::in_memory();
        let server = breakable_server(&site, None);
        let mut client = server.connect();
        client.send("POST", "/commit-forever");
        server.wait_for_log("committing");
        let signalled = now();
        server.signal(Signal::TERM);
        let (status, log) = server.wait_exit();
        let elapsed = now() - signalled;
        assert_eq!(status.code(), Some(0), "{log}");
        assert!(client.answer().is_none(), "a cut commit was acknowledged");
        assert!(log.contains("drain deadline"), "{log}");
        assert_eq!(widgets(&site), Vec::<String>::new());
        Ok(elapsed)
    });
}

#[test]
fn a_dead_writer_ends_the_process_and_is_named() {
    for (route, named) in [("/stop-global", "global.db"), ("/stop-account", "account-")] {
        let site = Site::new();
        let server = breakable_server(&site, None);
        server.request("POST", route);
        let (status, log) = server.wait_exit();
        assert_eq!(
            status.code(),
            Some(i32::from(exit_status::FAILURE)),
            "{log}"
        );
        let line = log
            .lines()
            .find(|line| line.contains("stopped: "))
            .unwrap_or_else(|| panic!("not logged: {log}"));
        assert!(line.contains(named), "{line}");
        assert!(!line.contains("account-withheld"), "{line}");
    }
}

/// On a busy machine a ping is late, and another writer, or this one before
/// it is held, may miss a round.
#[test]
fn a_blocked_writer_stops_the_watchdog_pings() {
    const PERIOD: Duration = Duration::from_secs(2);
    let site = Site::new();
    let server = breakable_server(&site, Some(PERIOD));
    let next = || server.notified(harness::PATIENCE);
    for _ in 0..3 {
        assert_eq!(next().as_deref(), Some("WATCHDOG=1"));
    }
    let mut client = server.connect();
    client.send("POST", "/commit-held");
    server.wait_for_log("holding the commit");
    wait_until("the held writer in the log", || {
        server.log().lines().any(|line| {
            ["does not answer", "global.db", "job=\"watchdog\""]
                .iter()
                .all(|part| line.contains(part))
        })
    });
    // Those sent before the writer blocked.
    let deadline = now() + harness::PATIENCE;
    while server.notified(PERIOD).is_some() {
        assert!(now() < deadline, "the pings go on:\n{}", server.log());
    }
    assert_eq!(server.notified(PERIOD * 2), None);
    site.release_commit();
    assert_eq!(next().as_deref(), Some("WATCHDOG=1"));
    server.wait_for_log("every writer answers again");
    server.stop();
}

/// The writer misses one round, by answering after half the period, and
/// answers the next before the period ends. A loaded machine may take the
/// sixteenth of the period that is left for itself: one run in four has to have
/// its ping in time, and a pause that is too long has none.
#[test]
fn a_writer_late_once_does_not_cost_the_ping_of_its_period() {
    const RUNS: usize = 4;
    assert!((0..RUNS).any(|_| a_late_writer_has_its_ping_in_time()));
}

fn a_late_writer_has_its_ping_in_time() -> bool {
    const PERIOD: Duration = Duration::from_secs(8);
    let site = Site::in_memory();
    let server = breakable_server(&site, Some(PERIOD));
    let mut client = server.connect();
    assert_eq!(server.notified(PERIOD).as_deref(), Some("WATCHDOG=1"));
    let pinged = now();
    client.send("POST", "/commit-held");
    server.wait_for_log("the writer does not answer");
    site.release_commit();
    // Short of the period: a ping sent right at its end is one the service
    // manager may see too late.
    let left = (pinged + PERIOD * 15 / 16).saturating_sub(now());
    let ping = (!left.is_zero()).then(|| server.notified(left)).flatten();
    server.stop();
    ping.as_deref() == Some("WATCHDOG=1")
}

#[test]
fn a_background_task_that_ends_stops_the_server() {
    let site = Site::new();
    let server = breakable_server(&site, None);
    server.request("POST", "/end-background");
    let (status, log) = server.wait_exit();
    assert_eq!(
        status.code(),
        Some(i32::from(exit_status::FAILURE)),
        "{log}"
    );
    assert!(log.contains("a task the server needs ended"), "{log}");
}

#[test]
fn a_signal_while_the_store_opens_ends_the_process() {
    let site = Site::new();
    let mut server = start_child(&site, HELD_OPEN, None);
    server.wait_for_log("holding the open");
    server.signal(Signal::TERM);
    let (status, log) = server.wait_end();
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(log.contains("before the store was open"), "{log}");
    assert_eq!(server.notified(Duration::from_millis(1)), None);
}

/// Standard error is a pipe nobody reads: every line fails, those of the
/// panic hook included.
#[test]
fn a_server_whose_log_is_gone_keeps_serving() {
    let site = Site::new();
    site.configure("log_level = \"debug\"\n");
    let mut server = site.start_unread(child_command(&site, BREAKABLE, None));
    server.close_log();
    server.wait_ready();
    assert!(server.request("GET", "/panic").is_none());
    wait_until("the panic counted", || {
        status_of(server.request("GET", &status_path())).internal_failures == 1
    });
    server.stop();
}

#[test]
fn a_panicking_handler_ends_its_connection_alone() {
    let site = Site::new();
    let server = breakable_server(&site, None);
    let mut other = server.connect();
    assert_eq!(
        status_of(other.request("GET", &status_path())).internal_failures,
        0
    );
    assert!(server.request("GET", "/panic").is_none());
    wait_until("the panic counted", || {
        status_of(other.request("GET", &status_path())).internal_failures == 1
    });
    // One the store catches in a writer counts as well.
    let refused = server.request("POST", "/crash-op");
    assert_eq!(refused.map(|(code, _)| code), Some(500));
    assert_eq!(
        status_of(other.request("GET", &status_path())).internal_failures,
        2
    );
    let log = server.stop();
    let line = log
        .lines()
        .find(|line| line.contains("internal failure"))
        .unwrap_or_else(|| panic!("not logged: {log}"));
    for field in ["conn_id=", "peer=peer-", "process_tests.rs"] {
        assert!(line.contains(field), "{line}");
    }
    // The guide has the operator compare the places.
    let guide = include_str!("../../../docs/operations/interim-host.md");
    for (said, logged) in [
        ("`internal failure: a panic`", "internal failure: a panic"),
        ("the field `place`", "place="),
    ] {
        assert!(guide.contains(said) && line.contains(logged), "{line}");
    }
}

// ---------------------------------------------------------------------------
// In this process

/// A connection of another user is closed before the API sees a byte of
/// it, and counted.
#[test]
fn a_foreign_connection_is_counted_and_never_reaches_the_api() {
    let site = Site::new();
    let captured = Captured::default();
    let output = captured.clone();
    let subscriber = logging::subscriber(LogLevel::Info, scrubber(), false, move || output.clone());
    let metrics = Arc::new(Metrics::new());
    let reached = Arc::new(Metrics::new());
    tracing::subscriber::with_default(subscriber, || {
        current_thread().block_on(async {
            let socket = AdminSocket::bind(site.socket()).expect("bound");
            std::fs::set_permissions(site.socket(), std::fs::Permissions::from_mode(0o666))
                .expect("mode");
            let handled = Arc::clone(&reached);
            let service = Service {
                api: Router::new().fallback(move || {
                    handled.internal_failures.inc();
                    async { StatusCode::OK }
                }),
                metrics: Arc::clone(&metrics),
                pseudonyms: Arc::new(Pseudonyms::new(Arc::new(ManualClock::new(0)))),
                uid: SERVICE_UID,
            };
            let stop = CancellationToken::new();
            let serving = tokio::spawn(service.run(socket, stop.clone(), || harness::PATIENCE));
            let mut client = site.command(harness::server_binary(), FOREIGN_UID);
            client.args(["admin", "status"]);
            let client = std::thread::spawn(move || client.output().expect("runs"));
            while !client.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(!client.join().expect("ran").status.success());
            stop.cancel();
            serving.await.expect("served");
        });
    });
    assert_eq!(metrics.refused_admin_peers.get(), 1);
    assert_eq!(reached.internal_failures.get(), 0);
    let log = captured.text();
    assert!(log.contains("connection refused"), "{log}");
    assert_no_personal_data(&log);
}

/// Reads from `stream` until an answer started.
async fn answered(stream: &mut tokio::net::UnixStream) -> bool {
    let mut start = [0; 12];
    stream.read_exact(&mut start).await.is_ok() && start.starts_with(b"HTTP/1.1")
}

#[test]
fn a_connection_past_the_limit_waits_until_another_ends() {
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let site = Site::new();
    current_thread().block_on(async {
        let socket = AdminSocket::bind(site.socket()).expect("bound");
        let service = Service {
            api: Router::new().fallback(async || StatusCode::OK),
            metrics: Arc::new(Metrics::new()),
            pseudonyms: Arc::new(Pseudonyms::new(Arc::new(ManualClock::new(0)))),
            uid: SERVICE_UID,
        };
        let stop = CancellationToken::new();
        let serving = tokio::spawn(service.run(socket, stop.clone(), || harness::PATIENCE));
        let connect = async || {
            let mut stream = tokio::net::UnixStream::connect(site.socket())
                .await
                .expect("connected");
            stream.write_all(REQUEST).await.expect("sent");
            stream
        };
        let mut served = Vec::new();
        for _ in 0..ADMIN_CONNECTIONS_MAX {
            let mut stream = connect().await;
            assert!(answered(&mut stream).await);
            served.push(stream);
        }
        let mut waiting = connect().await;
        let early = timeout(Duration::from_millis(200), answered(&mut waiting)).await;
        assert!(early.is_err(), "served past the limit");
        drop(served.pop());
        assert!(answered(&mut waiting).await);
        stop.cancel();
        serving.await.expect("served");
    });
}

#[test]
fn the_maintenance_job_closes_an_idle_account_database() {
    let site = Site::new();
    let clock = Arc::new(ManualClock::new(0));
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::clone(&clock) as _).await;
        let store = Arc::new(store);
        create_test_account(&store, account())
            .await
            .expect("created");
        assert_eq!(store.open_accounts().expect("open").len(), 1);
        clock.elapse(ACCOUNT_IDLE_CLOSE);
        let alerts = Alerts::load(&store, Arc::clone(&clock) as _)
            .await
            .expect("loaded");
        let maintaining = tokio::spawn(crate::maintenance::run(
            Arc::clone(&store),
            Arc::new(alerts),
            crate::maintenance::tended_by_nobody(&clock),
            |_| None,
            scrubber(),
            Arc::clone(&clock) as _,
            Duration::from_millis(5),
        ));
        timeout(harness::PATIENCE, async {
            while !store.open_accounts().expect("open").is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("closed by the job");
        maintaining.abort();
        assert!(maintaining.await.expect_err("aborted").is_cancelled());
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
}

#[test]
fn the_maintenance_job_deletes_the_old_rows_of_the_rejection_log() {
    let site = Site::new();
    let clock = Arc::new(ManualClock::new(1_796_515_200_000));
    let retention = i64::try_from(REJECTION_LOG_RETENTION.as_millis()).expect("in range");
    let now = clock.now_unix_ms();
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::clone(&clock) as _).await;
        let store = Arc::new(store);
        let rows = format!(
            "INSERT INTO spam_rejections (at, reason, count)
             VALUES ({}, 'score-too-high', 1), ({now}, 'score-too-high', 1)",
            now - retention - 1
        );
        let inserted = store.tamper(DatabaseName::Global, rows).await;
        inserted.expect("inserted");
        let alerts = Alerts::load(&store, Arc::clone(&clock) as _)
            .await
            .expect("loaded");
        let maintaining = tokio::spawn(crate::maintenance::run(
            Arc::clone(&store),
            Arc::new(alerts),
            crate::maintenance::tended_by_nobody(&clock),
            |_| None,
            scrubber(),
            Arc::clone(&clock) as _,
            Duration::from_millis(5),
        ));
        let left = timeout(harness::PATIENCE, async {
            loop {
                clock.elapse(JOURNAL_COMMIT_INTERVAL);
                sleep(Duration::from_millis(5)).await;
                let query = tabellarius_spam::RejectionQuery::default();
                let page = tabellarius_spam::rejections(&store, query, None).await;
                let rejections = page.expect("read").rejections;
                if rejections.len() < 2 {
                    break rejections;
                }
            }
        });
        let left: Vec<_> = left.await.expect("pruned by the job");
        let left: Vec<_> = left.iter().map(|row| row.at_unix_ms).collect();
        assert_eq!(left, [now]);
        maintaining.abort();
        assert!(maintaining.await.expect_err("aborted").is_cancelled());
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
}

/// With a store, a name keeps its pseudonym for a day and gets another the
/// next, and no two kinds share one.
#[test]
fn a_pseudonym_lasts_a_day() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let site = Site::new();
    let clock = Arc::new(ManualClock::new(0));
    let pseudonyms = Pseudonyms::new(Arc::clone(&clock) as _);
    assert_eq!(pseudonyms.of(Kind::Peer, ADDRESS), "peer-withheld");
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::clone(&clock) as _).await;
        let store = Arc::new(store);
        pseudonyms.use_store(&store);
        let first = pseudonyms.of(Kind::Peer, ADDRESS);
        assert!(!first.contains("withheld"), "{first}");
        assert_eq!(pseudonyms.of(Kind::Peer, ADDRESS), first);
        assert_ne!(pseudonyms.of(Kind::Peer, "user02@example.com"), first);
        let tag = |name: &str| name.rsplit_once('-').map(|(_, tag)| tag.to_owned());
        assert_ne!(tag(&pseudonyms.of(Kind::Address, ADDRESS)), tag(&first));
        clock.elapse(DAY);
        assert_ne!(pseudonyms.of(Kind::Peer, ADDRESS), first);

        // The key of the day outlives the store; the next day has none.
        let today = pseudonyms.of(Kind::Peer, ADDRESS);
        pseudonyms.forget_store();
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
        assert_eq!(pseudonyms.of(Kind::Peer, ADDRESS), today);
        clock.elapse(DAY);
        assert_eq!(pseudonyms.of(Kind::Peer, ADDRESS), "peer-withheld");
    });
}
