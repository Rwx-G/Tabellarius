//! Process-level tests: a server is started as a process, as another user,
//! under a service manager of the tests, and watched from outside.
//!
//! What the shipped binary can show is tested on it. What needs an invalid
//! registry, a writer to break or a handler that panics runs in this test
//! executable started again on [`child`], so the binary carries no switch
//! for it: the child runs the binary's own code with injected registries
//! and routes.

mod harness;

use std::ffi::OsString;
use std::future::poll_fn;
use std::io::{BufRead, BufReader, Write};
use std::num::NonZeroU64;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::pin::pin;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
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
use tabellarius_admin::{
    ALERTS_PATH, API_PREFIX, DOMAINS_PATH, SETTINGS_PATH, STATUS_PATH, Status, VERIFICATION_SEGMENT,
};
use tabellarius_alert::Alerts;
use tabellarius_config::{Range, Setting, Settings, SettingsBuilder};
use tabellarius_crypto::CREDENTIAL_NAME;
use tabellarius_directory::Directory;
use tabellarius_store::test_families::{
    Alpha, AlphaOp, Beta, CrashWidget, CreateWidget, FlakyNotes, Gamma, NoteFanOut, RunStatement,
    Zeta, create_test_account, test_master_keys,
};
use tabellarius_store::{
    ACCOUNT_IDLE_CLOSE, Batch, DatabaseName, IntentId, IntentRegistry, KeyringFamily,
    LifecycleRegistry, OpenPause, PausePoint, Registry, Store,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::alert::{Alert, AlertKey, AlertSink};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ADMIN_BODY_MAX_BYTES, ADMIN_CONNECTIONS_MAX, DOMAINS_PER_PAGE_MAX, DRAIN_DEADLINE_DEFAULT,
    DRAIN_DEADLINE_MAX, DRAIN_DEADLINE_MIN, REFERENCE_ACCOUNTS, STARTUP_DEADLINE,
};
use tabellarius_types::{Clock, ManualClock, SystemClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use self::harness::{
    ADDRESS, FOREIGN_UID, PANIC_PAYLOAD, RELEASE_FILE, SERVICE_UID, Server, Site,
    assert_no_personal_data, now, wait_until,
};
use crate::admin_socket::{AdminSocket, Service};
use crate::bootstrap::{Bootstrap, LogLevel};
use crate::dns_status::DNS_STATUS_PATH;
use crate::logging::tests::{Captured, scrubber};
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::registry::{InvalidRegistry, Registries, families, lifecycle};
use crate::settings::{Sections, ServerSettings};
use crate::{exit_status, logging, settings};

/// Tells [`child`] what to be.
const CHILD_VARIABLE: &str = "TABELLARIUS_TEST_CHILD";

/// The roles of [`child`]; `invalid <registry>` is one more.
const BREAKABLE: &str = "breakable";
const HELD_OPEN: &str = "held-open";
const EXTRA_SETTING: &str = "extra-setting";

const LISTENER: &str = "[[listeners]]\nprotocol = \"smtp\"\naddress = \"127.0.0.1:2525\"\n";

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
};

/// The registries of this build with [`LAX`].
fn extra_setting() -> Result<Registries, InvalidRegistry> {
    let mut settings = SettingsBuilder::default();
    let server = ServerSettings::register(&mut settings);
    settings.register(LAX);
    let registries = Registries::assemble()?;
    Ok(Registries {
        settings: Sections {
            registry: settings.build()?,
            server,
        },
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
    let intents = IntentRegistry::builder().handler(failing).build();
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
        "settings" => {
            let mut settings = SettingsBuilder::default();
            let server = ServerSettings::register(&mut settings);
            ServerSettings::register(&mut settings);
            Registries::checked(
                ops().build(),
                lifecycle,
                IntentRegistry::builder().build(),
                settings
                    .build()
                    .map(|registry| Sections { registry, server }),
            )
        }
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
            crate::supervisor::serve(config.as_ref(), &resolv_conf, registries, breakable)
        }
        Some((_, kind)) => {
            let arguments = ["tabellarius", "serve", "--config"].map(OsString::from);
            crate::run(
                arguments.into_iter().chain([config]),
                invalid_registries(kind),
            )
        }
    };
    std::process::exit(i32::from(status));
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
    site.take_over_data();
    let keys = test_master_keys(&site.credentials()).expect("the test KEK");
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
    for entry in std::fs::read_dir(site.data()).expect("listed") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            let to = copy.data().join(path.file_name().expect("a name"));
            std::fs::copy(&path, &to).expect("copied");
        }
    }
    copy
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
    site.configure(LISTENER);
    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("listener refused");
    assert!(server.log().contains("protocol=smtp"), "{}", server.log());
    status_of(server.request("GET", &status_path()));
    server.stop();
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

/// The startup gate (NFR-7), on the reference number of accounts. It gives
/// each its keys, its database and a Hosted domain, and stores a setting,
/// each change with its audit entry; what later stories store joins the data
/// set with them.
#[test]
#[ignore = "timed on a release build: sh scripts/check.sh startup"]
fn the_server_accepts_in_time_on_the_reference_data_set() {
    let site = Site::new();
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        for number in 1..=REFERENCE_ACCOUNTS {
            let account =
                AccountId::from_allocated(NonZeroU64::new(number).expect("counted from one"));
            create_test_account(&store, account).await.expect("created");
        }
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
        for number in 1..=REFERENCE_ACCOUNTS {
            let domain = DomainName::parse(&format!("d{number}.example")).expect("a name");
            directory
                .create_domain(&store, Actor::new(Principal::System), 0, domain)
                .await
                .expect("added");
        }
        directory.finish().await;
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
    });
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
    assert!(
        elapsed > DRAIN_DEADLINE_DEFAULT && elapsed < LONGER,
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

/// Has the server of `site` stop while the change that `method` on `path`
/// asks for waits behind a commit the writer holds, and nobody waits for the
/// change any more: the stop does.
#[track_caller]
fn stop_with_a_change_nobody_waits_for(site: &Site, method: &str, path: &str, body: &str) {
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
    assert!(log.contains("stopped"), "{log}");
    for wrong in ["did not close", "drain deadline"] {
        assert!(!log.contains(wrong), "{log}");
    }
}

#[test]
fn a_change_whose_client_left_is_stored_before_the_store_closes() {
    let site = Site::new();
    let path = format!("{SETTINGS_PATH}/{DRAIN}");
    stop_with_a_change_nobody_waits_for(&site, "PUT", &path, r#"{"value":"3s"}"#);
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
    for (arguments, named) in [
        (&["add", DOMAIN][..], "already"),
        (&["add", "192.0.2.1"], "the last label of a name"),
        (&["add", "a_b.example"], "a label holds"),
        (&["remove", "a/b.example"], "a label holds"),
        (&["remove", "example.net"], "not a Hosted domain"),
        (&["verify", "example.net"], "not a Hosted domain"),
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
    let listed = format!("example.org\n    client host name imap.example.org\n{SHOWN_DOMAIN}\n");
    assert_eq!(domain(&["list"]), listed);
    let host_name = ["host-name", "remove", DOMAIN, "imap.example.org"];
    let printed = domain(&[&host_name[..], &["--reason", "no phones"]].concat());
    assert_eq!(printed, "client host name imap.example.org removed\n");
    let printed = domain(&["remove", UNICODE_DOMAIN, "--reason", "it moved"]);
    assert_eq!(printed, format!("Hosted domain {SHOWN_DOMAIN} removed\n"));
    assert_eq!(domain(&["list"]), "example.org\n");
    assert!(site.administer(VERIFY).contains("intact: 5 entries"));
    server.stop();
    let reasons = stored(
        &site,
        "SELECT group_concat(action || ': ' || coalesce(reason, 'none'), '; ' ORDER BY position)
         FROM audit_entries",
    );
    assert_eq!(
        reasons,
        "domain.create: it is added; domain.create: none; \
         domain.host_name.add: for phones; domain.host_name.remove: no phones; \
         domain.remove: it moved"
    );
}

/// More domains than two pages of the API hold.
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
                .create_domain(&store, Actor::new(Principal::System), 0, domain)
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
    assert_eq!(listed.lines().collect::<Vec<_>>(), names);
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
    let site = Site::new();
    let body = format!(r#"{{"name":"{DOMAIN}"}}"#);
    stop_with_a_change_nobody_waits_for(&site, "POST", DOMAINS_PATH, &body);
    assert_eq!(stored(&site, "SELECT name FROM domains"), DOMAIN);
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
            .contains("flow-1 was not completed at the start")
    });
    let log = server.stop();
    assert_eq!(log.matches("alert: intent").count(), 1, "{log}");
}

#[test]
fn a_silent_nameserver_does_not_hold_the_drain() {
    let site = Site::new();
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
    let log = server.stop();
    assert!(!log.contains("drain deadline"), "{log}");
}

#[test]
fn an_alert_behind_a_held_commit_does_not_hold_the_drain() {
    let site = Site::new();
    let server = breakable_server(&site, None);
    let mut held = server.connect();
    held.send("POST", "/commit-held");
    server.wait_for_log("holding the commit");
    assert_eq!(server.request("POST", "/raise").expect("an answer").0, 200);
    server.signal(Signal::TERM);
    server.wait_for_log("stopping");
    site.release_commit();
    assert_eq!(held.answer().map(|(code, _)| code), Some(200));
    let (status, log) = server.wait_exit();
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(!log.contains("drain deadline"), "{log}");
}

#[test]
fn a_commit_in_flight_at_the_signal_is_durable_and_acknowledged() {
    let site = Site::new();
    let server = breakable_server(&site, None);
    let mut client = server.connect();
    client.send("POST", "/commit-held");
    server.wait_for_log("holding the commit");
    let signalled = now();
    server.signal(Signal::TERM);
    server.wait_for_log("stopping");
    site.release_commit();
    assert_eq!(client.answer().map(|(code, _)| code), Some(200));
    let (status, log) = server.wait_exit();
    let elapsed = now() - signalled;
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(elapsed < DRAIN_DEADLINE_DEFAULT, "drained in {elapsed:?}");
    assert!(!log.contains("drain deadline"), "{log}");
    assert_eq!(widgets(&site), ["held"]);
}

#[test]
fn a_commit_that_outlasts_the_drain_is_cut_without_an_acknowledgement() {
    let site = Site::new();
    let server = breakable_server(&site, None);
    let mut client = server.connect();
    client.send("POST", "/commit-forever");
    server.wait_for_log("committing");
    let signalled = now();
    server.signal(Signal::TERM);
    let (status, log) = server.wait_exit();
    let elapsed = now() - signalled;
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(elapsed < DRAIN_DEADLINE_DEFAULT, "drained in {elapsed:?}");
    assert!(client.answer().is_none(), "a cut commit was acknowledged");
    assert!(log.contains("drain deadline"), "{log}");
    assert_eq!(widgets(&site), Vec::<String>::new());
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

#[test]
fn a_blocked_writer_stops_the_watchdog_pings() {
    const PERIOD: Duration = Duration::from_millis(400);
    let site = Site::new();
    let server = breakable_server(&site, Some(PERIOD));
    for _ in 0..3 {
        assert_eq!(server.notified(PERIOD).as_deref(), Some("WATCHDOG=1"));
    }
    let mut client = server.connect();
    client.send("POST", "/commit-held");
    server.wait_for_log("the writer does not answer");
    let log = server.log();
    let line = log
        .lines()
        .find(|line| line.contains("does not answer"))
        .expect("logged");
    for field in ["global.db", "job=\"watchdog\""] {
        assert!(line.contains(field), "{line}");
    }
    // Those sent before the writer blocked.
    while server.notified(Duration::from_millis(1)).is_some() {}
    assert_eq!(server.notified(PERIOD * 3), None);
    site.release_commit();
    assert_eq!(server.notified(PERIOD).as_deref(), Some("WATCHDOG=1"));
    server.wait_for_log("every writer answers again");
    server.stop();
}

/// The writer misses one round, by answering after half the period, and
/// answers the next before the period ends.
#[test]
fn a_writer_late_once_does_not_cost_the_ping_of_its_period() {
    const PERIOD: Duration = Duration::from_secs(2);
    let site = Site::new();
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
    assert!(!left.is_zero(), "the round gave up too late");
    assert_eq!(server.notified(left).as_deref(), Some("WATCHDOG=1"));
    server.stop();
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
