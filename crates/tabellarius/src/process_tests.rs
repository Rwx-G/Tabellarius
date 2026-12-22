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
use std::num::NonZeroU64;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, post};
use rustix::process::Signal;
use tabellarius_admin::{API_PREFIX, STATUS_PATH, Status};
use tabellarius_crypto::CREDENTIAL_NAME;
use tabellarius_store::test_families::{
    Alpha, AlphaOp, Beta, CrashWidget, CreateWidget, Gamma, RunStatement, Zeta,
    create_test_account, test_master_keys,
};
use tabellarius_store::{
    ACCOUNT_IDLE_CLOSE, Batch, DatabaseName, IntentRegistry, KeyringFamily, LifecycleRegistry,
    OpenPause, PausePoint, Registry, SequenceFamily, Store,
};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    ADMIN_CONNECTIONS_MAX, DRAIN_DEADLINE, REFERENCE_ACCOUNTS, STARTUP_DEADLINE,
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
use crate::logging::tests::{Captured, scrubber};
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::registry::{InvalidRegistry, Registries, lifecycle};
use crate::{exit_status, logging};

/// Tells [`child`] what to be.
const CHILD_VARIABLE: &str = "TABELLARIUS_TEST_CHILD";

/// The roles of [`child`]; `invalid <registry>` is one more.
const BREAKABLE: &str = "breakable";
const HELD_OPEN: &str = "held-open";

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

/// The registries of this build with the test families, to break things
/// with.
fn test_registries() -> Result<Registries, InvalidRegistry> {
    let ops = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<Alpha>()
        .family::<Beta>()
        .family::<Gamma>()
        .family::<Zeta>()
        .build();
    Registries::checked(ops, lifecycle, IntentRegistry::builder().build())
}

fn invalid_registries(kind: &str) -> Result<Registries, InvalidRegistry> {
    let ops = || Registry::builder().family::<KeyringFamily>();
    match kind {
        "op" => Registries::checked(
            ops().family::<KeyringFamily>().build(),
            lifecycle,
            IntentRegistry::builder().build(),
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
        ),
        "intent" => Registries::checked(
            ops().build(),
            lifecycle,
            IntentRegistry::builder()
                .handler(tabellarius_store::test_families::GlobalNotes)
                .handler(tabellarius_store::test_families::GlobalNotes)
                .build(),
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
fn breakable(api: Router, store: &Arc<Store>, background: &mut JoinSet<()>) -> Router {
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
    api.route("/commit-held", post(move || commit_held(Arc::clone(&held))))
        .route("/commit-forever", committing(endless_op))
        .route("/crash-op", committing(crash))
        .route(
            "/end-background",
            post(move || async move { end.try_send(()).expect("still running") }),
        )
        .route("/stop-global", stopping(DatabaseName::Global))
        .route("/stop-account", stopping(DatabaseName::Account(account())))
        .route("/panic", get(panicking))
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
            let registries = test_registries().unwrap_or_else(|error| panic!("{error}"));
            crate::supervisor::serve(config.as_ref(), registries, breakable)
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
    Store::open(site.data(), keys, Arc::new(registries.ops), clock)
        .await
        .expect("opened")
}

/// The labels of the widgets in the store of `site`, whose server ended.
fn widgets(site: &Site) -> Vec<String> {
    // The store refuses files of another user than the one opening it.
    let copy = Site::new();
    for entry in std::fs::read_dir(site.data()).expect("listed") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            let to = copy.data().join(path.file_name().expect("a name"));
            std::fs::copy(&path, &to).expect("copied");
        }
    }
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
/// each its keys and its database; what later stories store joins the data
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
// The child: invalid registries, broken writers, panics

#[test]
fn an_invalid_registry_stops_the_start_before_any_store() {
    for registry in ["op", "lifecycle", "intent"] {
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
    assert!(elapsed < DRAIN_DEADLINE, "drained in {elapsed:?}");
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
    assert!(elapsed < DRAIN_DEADLINE, "drained in {elapsed:?}");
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
            let serving = tokio::spawn(service.run(socket, stop.clone(), harness::PATIENCE));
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
        let serving = tokio::spawn(service.run(socket, stop.clone(), harness::PATIENCE));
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
        let maintaining = tokio::spawn(crate::maintenance::run(
            Arc::clone(&store),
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
