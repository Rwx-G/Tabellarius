//! NFR-11 (forced kills, full volume), recovery time, and NFR-12 (power
//! loss through LazyFS).
//!
//! A child process runs mixed writes and prints the `seq` of every
//! submission once `submit` returned (the acknowledgement). The parent
//! SIGKILLs it at a random moment, then opens the store itself and checks:
//! it opens, its integrity check passes, it holds every acknowledged
//! `seq`, and messages, logged appends and index documents agree. Every
//! kill appends one line to a JSON Lines file, so an interrupted loop
//! resumes where it stopped.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::checks::{dump_json, fresh_directory, replay_into};
use crate::engine::{self, Engine, Options};
use crate::json::Json;
use crate::jsonread;
use crate::measure::{self, ms};
use crate::model::R;
use crate::workload::{self, Rng};

/// `O_NONBLOCK` on Linux.
const O_NONBLOCK: i32 = 0o4000;

const KILL_ACCOUNT: u32 = 21;
const SEED_MESSAGES: u32 = 500;
/// Kills between two fresh stores, so the integrity checks stay short.
const KILLS_PER_SET: usize = 100;

/// The child: opens (or creates) the store and writes mixed batches until
/// killed. Prints `ready`, then `ack <seq>` per acknowledged submission,
/// and `error <text>` when a submission fails (it then reopens the store).
pub fn child(engine: Engine, directory: &Path, account: u32, options: Options) -> ! {
    let mut out = std::io::stdout().lock();
    let mut rng = Rng::new(workload::mix(u64::from(std::process::id())) ^ 0x6368);
    loop {
        let opened = engine::open(engine, directory, account, options).and_then(|mut store| {
            store.open_writer()?;
            Ok(store)
        });
        let mut store = match opened {
            Ok(store) => store,
            Err(error) => {
                let _ = writeln!(out, "error open {}", error.0.replace('\n', " "));
                let _ = out.flush();
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        let _ = writeln!(out, "ready");
        let _ = out.flush();
        loop {
            let outcome = store.meta().and_then(|meta| {
                if meta.next_mailbox == 1 {
                    return engine::create_mailboxes(store.as_mut());
                }
                let messages = meta.next_message - 1;
                let (intents, _) =
                    engine::mixed_batch(&mut rng, account, messages as u32, messages);
                store.submit(&intents)
            });
            match outcome {
                Ok(seq) => {
                    let _ = writeln!(out, "ack {seq}");
                    let _ = out.flush();
                }
                Err(error) => {
                    let _ = writeln!(out, "error {}", error.0.replace('\n', " "));
                    let _ = out.flush();
                    std::thread::sleep(Duration::from_millis(20));
                    break;
                }
            }
        }
    }
}

/// What the parent has read from the child's output so far.
#[derive(Default)]
struct AckState {
    highest: u64,
    acks: u64,
    ready: bool,
    /// The first error lines, kept for the results.
    errors: Vec<String>,
}

struct Running {
    child: Child,
    acked: Arc<Mutex<AckState>>,
    reader: std::thread::JoinHandle<()>,
}

fn spawn(
    engine: Engine,
    directory: &Path,
    account: u32,
    options: Options,
) -> std::io::Result<Running> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("child")
        .arg(engine.name())
        .arg(directory)
        .arg(account.to_string())
        .arg(options.synchronous);
    if options.quick_repair {
        command.arg("quick-repair");
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let acked = Arc::new(Mutex::new(AckState::default()));
    let shared = acked.clone();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            let mut state = shared.lock().expect("ack state");
            if line == "ready" {
                state.ready = true;
            } else if let Some(seq) = line.strip_prefix("ack ") {
                if let Ok(seq) = seq.parse::<u64>() {
                    state.highest = state.highest.max(seq);
                    state.acks += 1;
                }
            } else if state.errors.len() < 3 {
                state.errors.push(line);
            }
        }
    });
    Ok(Running {
        child,
        acked,
        reader,
    })
}

impl Running {
    /// SIGKILLs the child and returns (highest acked seq, acks, errors).
    fn kill(mut self) -> (u64, u64, Vec<String>) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = self.reader.join();
        let state = self.acked.lock().expect("ack state");
        (state.highest, state.acks, state.errors.clone())
    }

    fn wait_ready(&self, limit: Duration) -> bool {
        let started = Instant::now();
        while started.elapsed() < limit {
            if self.acked.lock().expect("ack state").ready {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }
}

/// What the parent checks after a kill.
struct Verdict {
    json: Json,
    pass: bool,
}

fn verify(engine: Engine, directory: &Path, account: u32, options: Options, acked: u64) -> Verdict {
    let started = Instant::now();
    let outcome = (|| -> R<Json> {
        let mut store = engine::open(engine, directory, account, options)?;
        let open_ms = ms(started.elapsed());
        let integrity = store.integrity()?;
        let meta = store.meta()?;
        let acked_present =
            acked == 0 || store.oplog(acked - 1, 1)?.first().map(|op| op.seq()) == Some(acked);
        let counts_agree = integrity.messages == integrity.appends_logged
            && integrity.messages == integrity.index_docs;
        let pass = integrity.ok && meta.last_seq >= acked && acked_present && counts_agree;
        Ok(Json::obj()
            .with("pass", pass)
            .with("open_ms", open_ms)
            .with("check_ms", ms(started.elapsed()))
            .with("integrity", integrity.detail)
            .with("last_seq", meta.last_seq)
            .with("acked_seq", acked)
            .with("acked_present", acked_present)
            .with("messages", integrity.messages)
            .with("appends_logged", integrity.appends_logged)
            .with("index_docs", integrity.index_docs))
    })();
    match outcome {
        Ok(json) => Verdict {
            pass: json.get_bool("pass") == Some(true),
            json,
        },
        Err(error) => Verdict {
            json: Json::obj()
                .with("pass", false)
                .with("acked_seq", acked)
                .with("error", error.0),
            pass: false,
        },
    }
}

fn seed_store(engine: Engine, directory: &Path, account: u32) -> R<()> {
    fresh_directory(directory);
    let mut store = engine::open(engine, directory, account, Options::DEFAULT)?;
    engine::create_mailboxes(store.as_mut())?;
    engine::append_range(store.as_mut(), account, 0, SEED_MESSAGES, 100)?;
    Ok(())
}

/// Replays the store's op log into an empty store and compares the dumps.
fn replay_check(engine: Engine, directory: &Path, scratch: &Path, account: u32) -> Json {
    let outcome = (|| -> R<Json> {
        let mut source = engine::open(engine, directory, account, Options::DEFAULT)?;
        let target_directory = fresh_directory(scratch);
        let mut target = engine::open(engine, &target_directory, account, Options::DEFAULT)?;
        replay_into(source.as_mut(), target.as_mut())?;
        let (a, b) = (source.dump()?, target.dump()?);
        Ok(Json::obj()
            .with("pass", a == b)
            .with("source", dump_json(&a))
            .with("replayed", dump_json(&b)))
    })();
    let _ = std::fs::remove_dir_all(scratch);
    outcome.unwrap_or_else(|error| Json::obj().with("pass", false).with("error", error.0))
}

fn append_line(path: &Path, json: &Json) {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("opening the kill log");
    file.write_all(json.render().replace('\n', " ").trim_end().as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .expect("writing the kill log");
}

/// Fills the volume holding `filler` until a write fails, then frees
/// `leave` bytes. Returns the filler size.
fn fill_volume(filler: &Path, leave: u64) -> std::io::Result<u64> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(filler)?;
    let block = vec![0x5au8; 1 << 20];
    loop {
        if file.write_all(&block).is_err() {
            break;
        }
    }
    let _ = file.sync_all();
    let len = std::fs::metadata(filler)?.len();
    let keep = len.saturating_sub(leave);
    file.set_len(keep)?;
    Ok(keep)
}

/// The kill log's lines, parsed.
fn read_log(log: &Path) -> Result<Vec<Json>, String> {
    let text = match std::fs::read_to_string(log) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(format!("reading {}: {error}", log.display())),
    };
    text.lines()
        .enumerate()
        .map(|(number, line)| {
            jsonread::parse(line).map_err(|error| format!("kill log line {}: {error}", number + 1))
        })
        .collect()
}

/// NFR-11. `kills` kills on the data volume in `work`, then `full_kills`
/// on `full` (a small dedicated volume kept full by a filler file, a
/// random 0 to 4 MiB left free before each kill). Resumes from `log`,
/// whose every line records the plan it was written for; a log written
/// for another plan is refused.
pub fn kills(
    engine: Engine,
    work: &Path,
    full: &Path,
    kills: usize,
    full_kills: usize,
    log: &Path,
) -> Json {
    let total = kills + full_kills;
    let lines = match read_log(log) {
        Ok(lines) => lines,
        Err(error) => return Json::obj().with("pass", false).with("error", error),
    };
    let done = lines.len();
    if done < total {
        let foreign = lines.iter().any(|line| {
            jsonread::member_u64(line, "kills") != Some(kills as u64)
                || jsonread::member_u64(line, "full_kills") != Some(full_kills as u64)
        });
        if foreign {
            return Json::obj().with("pass", false).with(
                "error",
                format!(
                    "{} was written for another KILLS / FULL_KILLS plan; KILLS_RESET=1 starts over",
                    log.display()
                ),
            );
        }
    }
    let mut rng = Rng::new(0x6b69_6c6c ^ done as u64);
    for index in done..total {
        let planned_on_full = index >= kills;
        let local = if planned_on_full {
            index - kills
        } else {
            index
        };
        let set = local / KILLS_PER_SET;
        let base = if planned_on_full {
            full.to_path_buf()
        } else {
            work.to_path_buf()
        };
        let directory = base.join(format!("kills-{}-{}", engine.name(), set));
        let filler = full.join("filler");
        let fresh_set = local.is_multiple_of(KILLS_PER_SET) || !directory.exists();
        let mut line = Json::obj()
            .with("kill", index)
            .with("kills", kills)
            .with("full_kills", full_kills)
            .with("engine", engine.name())
            .with("set", set);
        let outcome = kill_once(
            engine,
            &directory,
            &base,
            &filler,
            planned_on_full,
            fresh_set,
            local,
            &mut rng,
            &mut line,
        );
        if let Err(error) = outcome {
            line.set("acks", 0u64);
            line.set("error", error);
            line.set("pass", false);
        }
        append_line(log, &line);
    }
    summarize_kills(engine, log, kills, full_kills)
}

/// One kill and its checks; fills `line`. `Err` is a step that could not
/// run (seeding, spawning).
#[allow(clippy::too_many_arguments)] // one call site, every argument is loop state
fn kill_once(
    engine: Engine,
    directory: &Path,
    base: &Path,
    filler: &Path,
    planned_on_full: bool,
    fresh_set: bool,
    local: usize,
    rng: &mut Rng,
    line: &mut Json,
) -> Result<(), String> {
    let set = local / KILLS_PER_SET;
    if fresh_set {
        if planned_on_full {
            let _ = std::fs::remove_file(filler);
        }
        if set > 0 {
            let _ =
                std::fs::remove_dir_all(base.join(format!("kills-{}-{}", engine.name(), set - 1)));
        }
        seed_store(engine, directory, KILL_ACCOUNT)
            .map_err(|error| format!("seeding: {}", error.0))?;
    }
    // A volume that could not be filled is not a full-volume kill.
    let mut on_full = false;
    if planned_on_full {
        let leave = rng.below(4 << 20);
        let _ = std::fs::remove_file(filler);
        match fill_volume(filler, leave) {
            Ok(size) => {
                on_full = true;
                line.set("filler_bytes", size);
                line.set("left_free_bytes", leave);
            }
            Err(error) => line.set("filler_error", error.to_string()),
        }
    }
    line.set("full_volume", on_full);
    let delay = Duration::from_millis(5 + rng.below(395));
    let running = spawn(engine, directory, KILL_ACCOUNT, Options::DEFAULT)
        .map_err(|error| format!("spawn: {error}"))?;
    std::thread::sleep(delay);
    let (acked, acks, errors) = running.kill();
    line.set("killed_after_ms", ms(delay));
    line.set("acks", acks);
    line.set("child_errors", errors);
    let verdict = verify(engine, directory, KILL_ACCOUNT, Options::DEFAULT, acked);
    let mut pass = verdict.pass;
    line.set("check", verdict.json);
    if planned_on_full {
        // The check above ran with the volume still full; free it and
        // check again, as an operator freeing space would.
        line.set("passed_while_full", pass);
        let _ = std::fs::remove_file(filler);
        let again = verify(engine, directory, KILL_ACCOUNT, Options::DEFAULT, acked);
        pass = again.pass;
        line.set("check_after_freeing", again.json);
    }
    if (local + 1).is_multiple_of(KILLS_PER_SET) {
        let scratch = base.join(format!("replay-scratch-{}", engine.name()));
        let replay = replay_check(engine, directory, &scratch, KILL_ACCOUNT);
        pass &= replay.get_bool("pass") == Some(true);
        line.set("replay", replay);
    }
    line.set("pass", pass);
    Ok(())
}

/// The NFR-11 summary, counted from the parsed fields of every log line.
fn summarize_kills(engine: Engine, log: &Path, kills: usize, full_kills: usize) -> Json {
    let lines = match read_log(log) {
        Ok(lines) => lines,
        Err(error) => return Json::obj().with("pass", false).with("error", error),
    };
    let flag = |line: &Json, key: &str| line.get_bool(key) == Some(true);
    let failed: Vec<&Json> = lines.iter().filter(|line| !flag(line, "pass")).collect();
    let full = lines
        .iter()
        .filter(|line| flag(line, "full_volume"))
        .count();
    let passed_while_full = lines
        .iter()
        .filter(|line| flag(line, "full_volume") && flag(line, "passed_while_full"))
        .count();
    let with_acks = lines
        .iter()
        .filter(|line| jsonread::member_u64(line, "acks").unwrap_or(0) > 0)
        .count();
    let acks: u64 = lines
        .iter()
        .map(|line| jsonread::member_u64(line, "acks").unwrap_or(0))
        .sum();
    let replays = lines
        .iter()
        .filter_map(|line| jsonread::member(line, "replay"))
        .collect::<Vec<_>>();
    let replays_passing = replays
        .iter()
        .filter(|replay| replay.get_bool("pass") == Some(true))
        .count();
    let harness_errors = lines
        .iter()
        .filter(|line| jsonread::member(line, "error").is_some())
        .count();
    let complete = lines.len() == kills + full_kills && full == full_kills;
    Json::obj()
        .with("engine", engine.name())
        .with("pass", failed.is_empty() && complete)
        .with("kills_planned", kills + full_kills)
        .with("full_volume_kills_planned", full_kills)
        .with("kills_done", lines.len())
        .with("kills_on_full_volume", full)
        .with(
            "full_volume_checks_passed_before_freeing",
            passed_while_full,
        )
        .with("kills_after_at_least_one_ack", with_acks)
        .with("acknowledged_submissions", acks)
        .with("replay_checks", replays.len())
        .with("replay_checks_passing", replays_passing)
        .with("lines_with_a_step_that_could_not_run", harness_errors)
        .with("failures", failed.len())
        .with(
            "first_failures",
            Json::Arr(failed.iter().take(5).map(|line| (*line).clone()).collect()),
        )
}

/// Recovery time on the 50,000-message account (about 5 GB of mail, its
/// metadata and index in the store): `runs` kills during mixed writes,
/// then open + write handles + first resync timed, with the page cache
/// evicted first (the restart after a crash) and without.
pub fn recovery(engine: Engine, data: &Path, work: &Path, runs: usize, quick_repair: bool) -> Json {
    let label = if quick_repair {
        "quick-repair"
    } else {
        "default"
    };
    let directory = work.join(format!("recovery-{}-{label}", engine.name()));
    let account = workload::LATENCY_ACCOUNT;
    let options = Options {
        quick_repair,
        ..Options::DEFAULT
    };
    let mut rng = Rng::new(0x7265_636f);
    let mut cold = Vec::new();
    let mut warm = Vec::new();
    let mut runs_json = Vec::new();
    let mut pass = true;
    let outcome = (|| -> R<u64> {
        crate::stages::copy_account(data, engine, account, &directory)?;
        Ok(measure::tree_size(&directory))
    })();
    let store_bytes = match outcome {
        Ok(bytes) => bytes,
        Err(error) => return Json::obj().with("pass", false).with("error", error.0),
    };
    for run in 0..runs {
        let running = match spawn(engine, &directory, account, options) {
            Ok(running) => running,
            Err(error) => {
                return Json::obj()
                    .with("pass", false)
                    .with("error", error.to_string());
            }
        };
        let ready = running.wait_ready(Duration::from_secs(600));
        std::thread::sleep(Duration::from_millis(500 + rng.below(2_500)));
        let (acked, acks, errors) = running.kill();
        // A run whose writer never got ready, or was killed before its
        // first acknowledgement, measures nothing: the harness failed.
        if !ready || acks == 0 {
            let _ = std::fs::remove_dir_all(&directory);
            return Json::obj().with("pass", false).with(
                "error",
                format!("run {run}: writer ready {ready}, {acks} acknowledgements before the kill; errors {errors:?}"),
            );
        }
        let evicted = run % 2 == 0;
        if evicted {
            measure::evict(&directory);
        }
        let started = Instant::now();
        let ready_outcome = (|| -> R<()> {
            let mut store = engine::open(engine, &directory, account, options)?;
            store.open_writer()?;
            let meta = store.meta()?;
            store.changes(workload::INBOX, meta.last_seq.saturating_sub(100))?;
            Ok(())
        })();
        let recovery_ms = ms(started.elapsed());
        let verdict = verify(engine, &directory, account, options, acked);
        pass &= ready_outcome.is_ok() && verdict.pass;
        if evicted {
            cold.push(recovery_ms);
        } else {
            warm.push(recovery_ms);
        }
        runs_json.push(
            Json::obj()
                .with("child_ready_before_kill", ready)
                .with("acks", acks)
                .with("child_errors", errors)
                .with("page_cache_evicted", evicted)
                .with("recovery_to_ready_ms", recovery_ms)
                .with("ready_error", ready_outcome.err().map(|error| error.0))
                .with("check", verdict.json),
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
    Json::obj()
        .with("pass", pass)
        .with("engine", engine.name())
        .with("variant", label)
        .with("store_bytes", store_bytes)
        .with(
            "mail_bytes_represented",
            (0..workload::account_messages(account))
                .map(|number| u64::from(engine::CORPUS.message(account, number).0.size))
                .sum::<u64>(),
        )
        .with(
            "measured",
            "open + write handles (index catch-up) + first changes-since query",
        )
        .with("recovery_cold_ms", measure::latency_summary(&cold))
        .with("recovery_warm_ms", measure::latency_summary(&warm))
        .with("runs", Json::Arr(runs_json))
}

/// A running LazyFS mount: `root` is the backing directory, `mount` the
/// FUSE view the stores use, `fifo` takes fault commands.
pub struct LazyFs {
    process: Child,
    pub mount: PathBuf,
    fifo: PathBuf,
    /// Lines LazyFS writes to its completion fifo. The fifo is held open
    /// for reading for the mount's whole life: LazyFS drops a completion
    /// it writes while no reader is open, and a waiter would hang.
    done: Mutex<std::sync::mpsc::Receiver<String>>,
}

impl LazyFs {
    pub fn start(
        binary: &Path,
        root: &Path,
        mount: &Path,
        scratch: &Path,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(root)?;
        std::fs::create_dir_all(mount)?;
        std::fs::create_dir_all(scratch)?;
        let fifo = scratch.join("faults.fifo");
        let done_fifo = scratch.join("done.fifo");
        let config = scratch.join("lazyfs.toml");
        std::fs::write(
            &config,
            format!(
                "[faults]\nfifo_path=\"{}\"\nfifo_path_completed=\"{}\"\n\n[cache]\napply_eviction=false\n\n[cache.simple]\ncustom_size=\"2gb\"\nblocks_per_page=1\n\n[filesystem]\nlog_all_operations=false\nlogfile=\"\"\n",
                fifo.display(),
                done_fifo.display()
            ),
        )?;
        let _ = std::fs::remove_file(&fifo);
        let _ = std::fs::remove_file(&done_fifo);
        let mut process = Command::new(binary)
            .arg(mount)
            .arg("--config-path")
            .arg(&config)
            .arg("-o")
            .arg("allow_other")
            .arg("-o")
            .arg("modules=subdir")
            .arg("-o")
            .arg(format!("subdir={}", root.display()))
            .arg("-f")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let started = Instant::now();
        loop {
            let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
            if mounts.contains(&format!(" {} fuse", mount.display())) && done_fifo.exists() {
                break;
            }
            if started.elapsed() > Duration::from_secs(30) {
                let _ = process.kill();
                let _ = process.wait();
                return Err(std::io::Error::other("LazyFS did not mount within 30 s"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Read and write: opening a fifo that way never blocks on Linux.
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&done_fifo)?;
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            process,
            mount: mount.to_path_buf(),
            fifo,
            done: Mutex::new(receiver),
        })
    }

    /// Drops every write LazyFS holds that was not fsynced: the power cut.
    pub fn clear_cache(&mut self) -> std::io::Result<()> {
        if let Some(status) = self.process.try_wait()? {
            return Err(std::io::Error::other(format!("LazyFS exited: {status}")));
        }
        let done = self.done.lock().expect("completion channel");
        while done.try_recv().is_ok() {}
        // Non-blocking: with LazyFS gone the open fails (ENXIO) instead of
        // waiting for a reader forever.
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(&self.fifo)?
            .write_all(b"lazyfs::clear-cache\n")?;
        let line = done
            .recv_timeout(Duration::from_secs(300))
            .map_err(|error| std::io::Error::other(format!("no LazyFS completion: {error}")))?;
        if line.trim() == "finished::clear-cache" {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "unexpected LazyFS reply {line:?}"
            )))
        }
    }

    pub fn stop(mut self) {
        let _ = Command::new("fusermount3")
            .arg("-u")
            .arg("-z")
            .arg(&self.mount)
            .status();
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// NFR-12 through LazyFS: `runs` power cuts during mixed writes. Each run
/// kills the writer once it is ready (the machine stops), drops every
/// unsynced write LazyFS holds, then checks the store through the mount.
/// A writer that never gets ready or a cut that fails is a harness error,
/// not a passing run. Runs killed before their first acknowledgement test
/// nothing about acknowledged writes, so they are counted apart and the
/// NFR-12 claim rests on the others. `options` selects the configuration;
/// the negative controls (`synchronous = OFF`) must lose acknowledged
/// writes, which shows the harness can see a loss.
pub fn powerloss(
    engine: Engine,
    lazy: &mut LazyFs,
    runs: usize,
    options: Options,
    label: &str,
) -> Json {
    let directory = lazy.mount.join(format!("power-{}-{label}", engine.name()));
    let mut rng = Rng::new(0x706f_7765);
    let mut runs_json = Vec::new();
    let mut failures = 0usize;
    let mut lost_acks = 0usize;
    let mut with_acks = 0usize;
    let mut with_acks_passing = 0usize;
    let mut acknowledged = 0u64;
    let mut harness_error = None;
    if let Err(error) = seed_store(engine, &directory, KILL_ACCOUNT) {
        return Json::obj()
            .with("pass", false)
            .with("error", format!("seeding: {}", error.0));
    }
    if let Err(error) = lazy.clear_cache() {
        return Json::obj()
            .with("pass", false)
            .with("error", format!("clear-cache after seeding: {error}"));
    }
    for run in 0..runs {
        let running = match spawn(engine, &directory, KILL_ACCOUNT, options) {
            Ok(running) => running,
            Err(error) => {
                harness_error = Some(format!("run {run}: spawn: {error}"));
                break;
            }
        };
        let ready = running.wait_ready(Duration::from_secs(120));
        if ready {
            std::thread::sleep(Duration::from_millis(100 + rng.below(900)));
        }
        let (acked, acks, errors) = running.kill();
        if !ready {
            harness_error = Some(format!(
                "run {run}: the writer never got ready; errors {errors:?}"
            ));
            break;
        }
        if let Err(error) = lazy.clear_cache() {
            harness_error = Some(format!("run {run}: clear-cache: {error}"));
            break;
        }
        let verdict = verify(engine, &directory, KILL_ACCOUNT, options, acked);
        let lost = verdict.json.get_bool("acked_present") == Some(false);
        failures += usize::from(!verdict.pass);
        lost_acks += usize::from(lost);
        acknowledged += acks;
        if acks > 0 {
            with_acks += 1;
            with_acks_passing += usize::from(verdict.pass);
        }
        runs_json.push(
            Json::obj()
                .with("pass", verdict.pass)
                .with("acks", acks)
                .with("child_errors", errors)
                .with("acked_write_lost", lost)
                .with("check", verdict.json),
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
    let mut result = Json::obj()
        .with(
            "pass",
            harness_error.is_none() && failures == 0 && with_acks > 0,
        )
        .with("engine", engine.name())
        .with("configuration", label)
        .with("runs_planned", runs)
        .with("runs_done", runs_json.len())
        .with("failed_runs", failures)
        .with("runs_with_at_least_one_ack", with_acks)
        .with("runs_with_at_least_one_ack_passing", with_acks_passing)
        .with("acknowledged_submissions", acknowledged)
        .with("runs_losing_an_acknowledged_write", lost_acks)
        .with("detail", Json::Arr(runs_json));
    if let Some(error) = harness_error {
        result.set("error", error);
    }
    result
}

/// The harness control for LazyFS itself: a write that was not fsynced
/// must be gone after `clear-cache`, one that was must stay.
pub fn lazyfs_control(lazy: &mut LazyFs) -> Json {
    let outcome = (|| -> std::io::Result<(bool, bool)> {
        let synced = lazy.mount.join("control-synced");
        let unsynced = lazy.mount.join("control-unsynced");
        {
            let mut file = std::fs::File::create(&synced)?;
            file.write_all(b"synced bytes")?;
            file.sync_all()?;
        }
        lazy.clear_cache()?;
        {
            let mut file = std::fs::OpenOptions::new().append(true).open(&synced)?;
            file.write_all(b" and unsynced bytes")?;
            let mut other = std::fs::File::create(&unsynced)?;
            other.write_all(b"never synced")?;
        }
        lazy.clear_cache()?;
        let synced_kept = std::fs::read(&synced)? == b"synced bytes";
        let unsynced_gone = std::fs::read(&unsynced).map_or(true, |bytes| bytes.is_empty());
        let _ = std::fs::remove_file(&synced);
        let _ = std::fs::remove_file(&unsynced);
        Ok((synced_kept, unsynced_gone))
    })();
    match outcome {
        Ok((kept, gone)) => Json::obj()
            .with("pass", kept && gone)
            .with("synced_write_kept", kept)
            .with("unsynced_write_dropped", gone),
        Err(error) => Json::obj()
            .with("pass", false)
            .with("error", error.to_string()),
    }
}
