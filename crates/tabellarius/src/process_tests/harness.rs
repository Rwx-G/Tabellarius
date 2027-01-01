//! What the process-level tests start and watch: a server process under the
//! service user of the tests, its files, its notify socket and its log.
//!
//! Every log a server wrote is scanned when it ends: no line may hold an
//! address, an account id or a secret of the tests.

use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{JoinHandle, sleep};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process};
use tabellarius_store::test_families::{TEST_KEK_HEX, test_master_keys};
use tabellarius_types::limits::GLIBC_MALLOC_ARENAS;
use tabellarius_types::{Clock, SystemClock};

use crate::exit_status;

/// The user the servers run as (`nobody`), and one more that is neither it
/// nor root.
pub(super) const SERVICE_UID: u32 = 65_534;
pub(super) const FOREIGN_UID: u32 = 65_533;

/// What a test waits for that has no deadline of its own.
pub(super) const PATIENCE: Duration = Duration::from_secs(30);

/// Names the server binary to test, a release build for the startup gate;
/// the tests build one themselves otherwise.
const BINARY_VARIABLE: &str = "TABELLARIUS_SERVER_BINARY";

/// Names, when the binary is built, the `resolv.conf` it reads.
const RESOLV_CONF_VARIABLE: &str = "TABELLARIUS_RESOLV_CONF";

/// The one of the server under test, which is not there: with that of the host
/// it would ask the real reputation services at each start. A test that needs a
/// nameserver has its own server ask one of its own.
pub(super) const NO_RESOLV_CONF: &str = "/nonexistent/resolv.conf";

/// Set where the peer MTA of the end-to-end harness is, on a network without a
/// way out.
const PEER_VARIABLE: &str = "TABELLARIUS_E2E_PEER";

/// Where a site for the browsers listens, set on that same network.
pub(super) const ADDRESS_VARIABLE: &str = "TABELLARIUS_E2E_ADDRESS";

/// By which glibc is told how many arenas to allocate from (`mallopt(3)`).
pub(super) const ARENAS_VARIABLE: &str = "MALLOC_ARENA_MAX";

/// In the runtime directory, tells the child to let the held commit go.
pub(super) const RELEASE_FILE: &str = "release";

/// Personal data the tests put where a log could pick it up.
pub(super) const ADDRESS: &str = "user01@example.com";
pub(super) const PANIC_PAYLOAD: &str = "the secret payload of user01@example.com";

pub(super) fn now() -> Duration {
    SystemClock.monotonic()
}

/// Waits until `ready` holds.
#[track_caller]
pub(super) fn wait_until(what: &str, ready: impl FnMut() -> bool) {
    wait_for(PATIENCE, what, ready);
}

/// The same for what takes longer.
pub(super) fn wait_for(patience: Duration, what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = now() + patience;
    while !ready() {
        assert!(now() < deadline, "{what}: not within {patience:?}");
        sleep(Duration::from_millis(5));
    }
}

/// The server binary as it ships. This test executable's own build of the
/// store carries the test features, which cargo unifies into every target of
/// the package, and a binary built with them refuses to start: so it is
/// built apart, once, in a target directory of its own.
pub(super) fn server_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        if let Some(binary) = std::env::var_os(BINARY_VARIABLE) {
            let binary = PathBuf::from(binary);
            let harness = [PEER_VARIABLE, ADDRESS_VARIABLE];
            let is_apart = harness.iter().any(|name| std::env::var_os(name).is_some());
            assert!(
                is_apart || asks_nobody(&binary),
                "{} asks the nameservers of this host: build it with {RESOLV_CONF_VARIABLE}={NO_RESOLV_CONF}",
                binary.display()
            );
            return binary;
        }
        let own = std::env::current_exe().expect("this executable");
        let target = own
            .ancestors()
            .skip_while(|directory| {
                !directory.ends_with("debug") && !directory.ends_with("release")
            })
            .nth(1)
            .expect("the target directory above the profile's")
            .join("tmp/server-binary");
        let mut build = Command::new(env!("CARGO"));
        build
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "build",
                "--locked",
                "-p",
                "tabellarius",
                "--bin",
                "tabellarius",
            ])
            .arg("--target-dir")
            .arg(&target);
        // The workflows cache the target directory.
        build
            .env(RESOLV_CONF_VARIABLE, NO_RESOLV_CONF)
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env("CARGO_INCREMENTAL", "0");
        // A coverage run instruments through these; this build is no part
        // of its report.
        for variable in [
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "LLVM_PROFILE_FILE",
        ] {
            build.env_remove(variable);
        }
        let output = build.output().expect("cargo runs");
        assert!(
            output.status.success(),
            "the server binary does not build:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        target.join("debug/tabellarius")
    })
}

/// Whether `binary` was built to read [`NO_RESOLV_CONF`].
fn asks_nobody(binary: &Path) -> bool {
    let mut search = Command::new("grep");
    search.args(["--quiet", "--fixed-strings", NO_RESOLV_CONF]);
    search.arg(binary).status().expect("grep runs").success()
}

/// The files of one server, owned by the service user, removed on drop.
pub(super) struct Site {
    root: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Site {
    /// Data, runtime and credential directories and a valid bootstrap file.
    pub(super) fn new() -> Self {
        Self::under(&std::env::temp_dir())
    }

    /// The same in memory, for a test of how soon a server ends or answers: what
    /// a sync of the disk takes is not up to the server.
    pub(super) fn in_memory() -> Self {
        Self::under(Path::new("/dev/shm"))
    }

    fn under(parent: &Path) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        assert!(
            rustix::process::geteuid().is_root(),
            "the process tests start servers as another user, so they run as root, as in the CI image"
        );
        let root = parent.join(format!(
            "tabellarius-process-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let site = Self { root };
        for directory in [site.root.clone(), site.data(), site.runtime()] {
            fs::create_dir_all(directory).expect("created");
        }
        test_master_keys(&site.credentials()).expect("the test KEK");
        site.configure("");
        site.hand_over();
        site
    }

    /// Gives the data directory, still empty or copied, to root: a test
    /// opens the store in this process before a server does.
    pub(super) fn take_over_data(&self) {
        chown(self.data(), Some(0), Some(0)).expect("taken over");
        fs::set_permissions(self.data(), fs::Permissions::from_mode(0o700)).expect("mode");
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn data(&self) -> PathBuf {
        self.root.join("data")
    }

    pub(super) fn runtime(&self) -> PathBuf {
        self.root.join("run")
    }

    pub(super) fn credentials(&self) -> PathBuf {
        self.root.join("credentials")
    }

    pub(super) fn config(&self) -> PathBuf {
        self.root.join("tabellarius.toml")
    }

    pub(super) fn socket(&self) -> PathBuf {
        self.runtime().join("admin.sock")
    }

    /// Writes the bootstrap file: the required keys, then `more`.
    pub(super) fn configure(&self, more: &str) {
        self.write_config(&format!(
            "data_directory = \"{}\"\nhost_name = \"mail.example.com\"\n{more}",
            self.data().display()
        ));
    }

    pub(super) fn write_config(&self, text: &str) {
        fs::write(self.config(), text).expect("bootstrap file written");
        fs::set_permissions(self.config(), fs::Permissions::from_mode(0o644)).expect("mode");
    }

    /// Gives every file to the service user.
    pub(super) fn hand_over(&self) {
        self.give_to(SERVICE_UID);
    }

    /// The other way around, once the server stopped: this process opens the
    /// store next.
    pub(super) fn take_back(&self) {
        self.give_to(0);
    }

    fn give_to(&self, uid: u32) {
        let mut pending = vec![self.root.clone()];
        while let Some(path) = pending.pop() {
            chown(&path, Some(uid), Some(uid)).expect("handed over");
            if path.is_dir() {
                for entry in fs::read_dir(&path).expect("listed") {
                    pending.push(entry.expect("entry").path());
                }
            }
        }
    }

    /// What the data directory holds.
    pub(super) fn data_files(&self) -> Vec<PathBuf> {
        fs::read_dir(self.data())
            .expect("listed")
            .map(|entry| entry.expect("entry").path())
            .collect()
    }

    /// `program` as `uid`, with the environment systemd gives the service.
    pub(super) fn command(&self, program: impl AsRef<OsStr>, uid: u32) -> Command {
        let mut command = Command::new(program);
        command
            .env("RUNTIME_DIRECTORY", self.runtime())
            .env("CREDENTIALS_DIRECTORY", self.credentials())
            .env_remove("NOTIFY_SOCKET")
            .env_remove("WATCHDOG_USEC")
            .env_remove("WATCHDOG_PID")
            .env_remove("JOURNAL_STREAM")
            // An instrumented build would try to write its profile here as
            // the service user.
            .env("LLVM_PROFILE_FILE", "/dev/null")
            .current_dir("/")
            .stdin(Stdio::null())
            .uid(uid)
            .gid(uid);
        command
    }

    /// `tabellarius serve` with this site's file, and the allocator the unit
    /// of `dist/` gives it: what a tier measures is what a host would hold.
    pub(super) fn serve_command(&self) -> Command {
        let mut command = self.command(server_binary(), SERVICE_UID);
        command
            .args(["serve", "--config"])
            .arg(self.config())
            .env(ARENAS_VARIABLE, GLIBC_MALLOC_ARENAS.to_string());
        command
    }

    pub(super) fn serve(&self) -> Server {
        self.start(self.serve_command())
    }

    /// Runs `tabellarius admin status` as `uid`.
    pub(super) fn admin_status(&self, uid: u32) -> Output {
        self.admin(uid, &["status"])
    }

    /// Runs `tabellarius admin` with `arguments` as `uid`.
    pub(super) fn admin(&self, uid: u32, arguments: &[&str]) -> Output {
        self.command(server_binary(), uid)
            .arg("admin")
            .args(arguments)
            .output()
            .expect("runs")
    }

    /// What `tabellarius admin` with `arguments` prints, when it succeeds.
    #[track_caller]
    pub(super) fn administer(&self, arguments: &[&str]) -> String {
        let output = self.admin(SERVICE_UID, arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).expect("text")
    }

    /// What `tabellarius admin config get` prints for the setting `key`: its
    /// value, and beside it what the value does not tell.
    #[track_caller]
    pub(super) fn setting(&self, key: &str) -> (String, String) {
        let output = self.admin(SERVICE_UID, &["config", "get", key]);
        assert!(output.status.success(), "{key}: {output:?}");
        let text = |bytes| String::from_utf8(bytes).expect("text");
        (text(output.stdout).trim().to_owned(), text(output.stderr))
    }

    /// The complaint of `tabellarius admin` with `arguments`, when it fails.
    #[track_caller]
    pub(super) fn administer_refused(&self, arguments: &[&str]) -> String {
        self.administer_failed(arguments, exit_status::FAILURE)
    }

    /// The complaint of `tabellarius admin` with `arguments`, when it exits
    /// with `status`.
    #[track_caller]
    pub(super) fn administer_failed(&self, arguments: &[&str], status: u8) -> String {
        let output = self.admin(SERVICE_UID, arguments);
        assert_eq!(
            output.status.code(),
            Some(i32::from(status)),
            "{arguments:?}: {output:?}"
        );
        assert!(output.stdout.is_empty(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stderr).expect("text")
    }

    /// Lets the commit `/commit-held` holds go on.
    pub(super) fn release_commit(&self) {
        fs::write(self.runtime().join(RELEASE_FILE), "").expect("released");
    }

    /// Starts `command` and reads its log.
    pub(super) fn start(&self, command: Command) -> Server {
        let mut server = self.start_unread(command);
        server.read_log();
        server
    }

    /// Starts `command` with a notify socket of its own, unless it names
    /// one, and its log unread.
    pub(super) fn start_unread(&self, mut command: Command) -> Server {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = self
            .root
            .join(format!("notify-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        let notify = UnixDatagram::bind(&path).expect("notify socket");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).expect("mode");
        let named = command
            .get_envs()
            .any(|(name, value)| name == "NOTIFY_SOCKET" && value.is_some());
        if !named {
            command.env("NOTIFY_SOCKET", &path);
        }
        let child = command
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("started");
        Server {
            child,
            notify,
            log: Arc::default(),
            reader: None,
            socket: self.socket(),
        }
    }
}

/// A running server process, killed on drop.
pub(super) struct Server {
    child: Child,
    notify: UnixDatagram,
    log: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
    socket: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn read_log(&mut self) {
        let stderr = BufReader::new(self.child.stderr.take().expect("piped"));
        let written = Arc::clone(&self.log);
        self.reader = Some(std::thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                let mut log = written.lock().unwrap_or_else(PoisonError::into_inner);
                log.push_str(&line);
                log.push('\n');
            }
        }));
    }

    /// Closes the reading end of the unread log: writing to it fails from
    /// now on.
    pub(super) fn close_log(&mut self) {
        drop(self.child.stderr.take().expect("unread"));
    }

    pub(super) fn log(&self) -> String {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[track_caller]
    pub(super) fn wait_for_log(&self, text: &str) {
        wait_until(&format!("`{text}` in the log"), || {
            self.log().contains(text)
        });
    }

    /// The next message to the service manager within `limit`.
    pub(super) fn notified(&self, limit: Duration) -> Option<String> {
        let mut message = [0; 256];
        self.notify
            .set_read_timeout(Some(limit))
            .expect("read timeout");
        let length = self.notify.recv(&mut message).ok()?;
        Some(
            String::from_utf8_lossy(&message[..length])
                .trim()
                .to_owned(),
        )
    }

    /// Waits for `READY=1`, the first message a server sends.
    #[track_caller]
    pub(super) fn wait_ready(&mut self) {
        let deadline = now() + PATIENCE;
        loop {
            if let Some(message) = self.notified(Duration::from_millis(50)) {
                assert_eq!(message, "READY=1");
                return;
            }
            if let Some(status) = self.child.try_wait().expect("waited") {
                panic!("the server ended with {status}:\n{}", self.log());
            }
            assert!(now() < deadline, "not ready:\n{}", self.log());
        }
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(super) fn signal(&self, signal: Signal) {
        let pid = i32::try_from(self.child.id()).expect("a pid");
        kill_process(Pid::from_raw(pid).expect("a pid"), signal).expect("signalled");
    }

    /// Whether every thread is stopped by a signal: one that waits for the
    /// disk stops after that.
    pub(super) fn is_stopped(&self) -> bool {
        let tasks = format!("/proc/{}/task", self.child.id());
        std::fs::read_dir(tasks).expect("listed").all(|task| {
            // A thread may end meanwhile.
            let status = task.and_then(|task| std::fs::read_to_string(task.path().join("status")));
            status.map_or(true, |status| status.contains("\nState:\tT"))
        })
    }

    /// Waits for the process to end, checks its whole log for personal data
    /// and returns its status with that log.
    #[track_caller]
    pub(super) fn wait_exit(mut self) -> (ExitStatus, String) {
        self.wait_end()
    }

    /// [`Server::wait_exit`], keeping what the process sent.
    #[track_caller]
    pub(super) fn wait_end(&mut self) -> (ExitStatus, String) {
        let deadline = now() + PATIENCE;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("waited") {
                break status;
            }
            assert!(now() < deadline, "still running:\n{}", self.log());
            sleep(Duration::from_millis(2));
        };
        if let Some(reader) = self.reader.take() {
            reader.join().expect("log read");
        }
        let log = self.log();
        assert_no_personal_data(&log);
        (status, log)
    }

    /// Stops the server with SIGTERM and checks it stopped cleanly.
    #[track_caller]
    pub(super) fn stop(self) -> String {
        self.signal(Signal::TERM);
        let (status, log) = self.wait_exit();
        assert_eq!(status.code(), Some(0), "{log}");
        log
    }

    /// Opens a connection to the admin socket.
    pub(super) fn connect(&self) -> Client {
        Client::connect(&self.socket)
    }

    /// Sends one request on a connection of its own.
    pub(super) fn request(&self, method: &str, path: &str) -> Option<(u16, String)> {
        self.connect().request(method, path)
    }
}

/// One HTTP/1.1 connection to the admin socket, written by hand so a test
/// sees exactly what the server sends.
pub(super) struct Client(BufReader<UnixStream>);

impl Client {
    pub(super) fn connect(socket: &Path) -> Self {
        let stream = UnixStream::connect(socket).expect("connected");
        stream
            .set_read_timeout(Some(PATIENCE))
            .expect("read timeout");
        Self(BufReader::new(stream))
    }

    pub(super) fn send(&mut self, method: &str, path: &str) {
        self.send_text(&format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ));
    }

    /// Sends `request` as it is.
    pub(super) fn send_text(&mut self, request: &str) {
        // A server that closed already is what the answer tells.
        let _ = self.0.get_mut().write_all(request.as_bytes());
    }

    /// The status and body of the next answer; nothing when the server
    /// closed the connection without one.
    pub(super) fn answer(&mut self) -> Option<(u16, String)> {
        let mut status = None;
        let mut length = 0;
        loop {
            let mut line = String::new();
            if self.0.read_line(&mut line).ok()? == 0 {
                return None;
            }
            let line = line.trim_end();
            if status.is_none() {
                status = Some(line.split(' ').nth(1)?.parse().ok()?);
            } else if line.is_empty() {
                break;
            } else if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().ok()?;
            }
        }
        let mut body = vec![0; length];
        self.0.read_exact(&mut body).ok()?;
        Some((status?, String::from_utf8(body).ok()?))
    }

    pub(super) fn request(&mut self, method: &str, path: &str) -> Option<(u16, String)> {
        self.send(method, path);
        self.answer()
    }
}

/// Fails when a line of `log` holds an address, the id of an account the
/// tests create, their KEK or the payload of their panics.
#[track_caller]
pub(super) fn assert_no_personal_data(log: &str) {
    let account = super::account().to_string();
    let small_ids = &account[..account.len() - 4];
    for line in log.lines() {
        assert!(!line.contains('@'), "an address: {line}");
        assert!(!line.contains(small_ids), "an account id: {line}");
        assert!(!line.contains(TEST_KEK_HEX), "a key: {line}");
        for part in ["user01", "secret payload"] {
            assert!(!line.contains(part), "personal data: {line}");
        }
    }
}
