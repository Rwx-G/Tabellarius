//! A file system that loses what was not synced, for the power cuts of the
//! release tier. Shared by the tests of `crates/store` and by those of the
//! server in `crates/tabellarius`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use tabellarius_types::{Clock, SystemClock};

/// The number of power cuts.
pub const POWER_CUTS: &str = "TABELLARIUS_POWER_CUTS";
pub const DEFAULT_POWER_CUTS: u64 = 5;
/// The LazyFS binary of the power cuts.
const LAZYFS: &str = "TABELLARIUS_LAZYFS";
const DEFAULT_LAZYFS: &str = "/usr/local/bin/lazyfs";
/// `O_NONBLOCK` on Linux.
const O_NONBLOCK: i32 = 0o4000;

/// A running LazyFS mount (spike S1's harness): `mount` is the FUSE view
/// the store uses over a backing directory, the faults fifo takes the
/// power cut.
pub struct LazyFs {
    process: Child,
    pub mount: PathBuf,
    faults: PathBuf,
    /// The lines LazyFS writes to its completion fifo, held open for
    /// reading for the mount's whole life: LazyFS drops a completion it
    /// writes while no reader is open, and a waiter would hang.
    done: Receiver<String>,
}

impl LazyFs {
    /// Mounts one in `directory`, whose files are shown as those of the user
    /// `owner`, if there is one: LazyFS makes them its own.
    pub fn start(directory: &Path, owner: Option<u32>) -> Self {
        let binary =
            std::env::var_os(LAZYFS).map_or_else(|| PathBuf::from(DEFAULT_LAZYFS), PathBuf::from);
        assert!(
            binary.is_file(),
            "LazyFS is not at {}: sh scripts/check.sh powerloss runs this test",
            binary.display()
        );
        let root = directory.join("lazy-root");
        let mount = directory.join("lazy");
        let scratch = directory.join("lazy-control");
        for directory in [&root, &mount, &scratch] {
            fs::create_dir_all(directory).expect("LazyFS directory");
        }
        let owner = owner.map_or_else(String::new, |owner| format!(",uid={owner},gid={owner}"));
        let faults = scratch.join("faults.fifo");
        let done_fifo = scratch.join("done.fifo");
        let config = scratch.join("lazyfs.toml");
        fs::write(
            &config,
            format!(
                "[faults]\nfifo_path=\"{}\"\nfifo_path_completed=\"{}\"\n\n[cache]\n\
                 apply_eviction=false\n\n[cache.simple]\ncustom_size=\"2gb\"\n\
                 blocks_per_page=1\n\n[filesystem]\nlog_all_operations=false\nlogfile=\"\"\n",
                faults.display(),
                done_fifo.display()
            ),
        )
        .expect("LazyFS configuration");
        let mut process = Command::new(&binary)
            .arg(&mount)
            .arg("--config-path")
            .arg(&config)
            .args(["-o", "allow_other", "-o", "modules=subdir", "-o"])
            .arg(format!("subdir={}{owner}", root.display()))
            // One request at a time: LazyFS 0.3.1 crashes now and then in the
            // table of its cache when several threads serve them.
            .args(["-f", "-s"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("LazyFS at {} starts: {error}", binary.display()));
        let started = SystemClock.monotonic();
        loop {
            let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
            if mounts.contains(&format!(" {} fuse", mount.display())) && done_fifo.exists() {
                break;
            }
            if SystemClock.monotonic() - started > Duration::from_secs(30) {
                let _ = process.kill();
                let _ = process.wait();
                panic!("LazyFS did not mount within 30 s");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Read and write: opening a fifo that way never blocks on Linux.
        let reader = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&done_fifo)
            .expect("completion fifo");
        let (sender, done) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            process,
            mount,
            faults,
            done,
        }
    }

    /// Drops every write LazyFS holds that was not fsynced: the power cut.
    pub fn cut_power(&mut self) {
        if let Some(status) = self.process.try_wait().expect("LazyFS status") {
            panic!("LazyFS exited: {status}");
        }
        while self.done.try_recv().is_ok() {}
        // Non-blocking: with LazyFS gone the open fails instead of waiting
        // for a reader forever.
        OpenOptions::new()
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(&self.faults)
            .and_then(|mut fifo| fifo.write_all(b"lazyfs::clear-cache\n"))
            .expect("power cut requested");
        let reply = self
            .done
            .recv_timeout(Duration::from_secs(300))
            .expect("LazyFS completes the power cut");
        assert_eq!(reply.trim(), "finished::clear-cache", "LazyFS reply");
    }

    /// The control of a test: a cut drops the data that was not synced and
    /// keeps what was, or the test could not see a loss. LazyFS drops file
    /// contents only: a name created or renamed reaches the backing directory
    /// at once, so an unsynced file survives the cut, empty.
    pub fn assert_that_cuts_lose_what_was_not_synced(&mut self) {
        let synced = self.mount.join("control-synced");
        let unsynced = self.mount.join("control-unsynced");
        let mut file = File::create(&synced).expect("control file");
        file.write_all(b"synced").expect("written");
        file.sync_all().expect("synced");
        file.write_all(b" and never synced").expect("written");
        drop(file);
        fs::write(&unsynced, b"never synced").expect("written");
        self.cut_power();
        assert_eq!(fs::read(&synced).expect("synced control"), b"synced");
        assert!(
            fs::read(&unsynced).map_or(true, |bytes| bytes.is_empty()),
            "LazyFS kept data that was never synced"
        );
        for control in [synced, unsynced] {
            fs::remove_file(control).expect("control file removed");
        }
    }
}

impl Drop for LazyFs {
    fn drop(&mut self) {
        let _ = Command::new("fusermount3")
            .args(["-u", "-z"])
            .arg(&self.mount)
            .status();
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
