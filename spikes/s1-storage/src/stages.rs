//! The measurement stages: reference load, idle memory (NFR-1), import
//! memory (NFR-2) and latency warm and cold (NFR-6). Each runs for one
//! engine in its own process, so one engine's memory never shows in the
//! other's samples.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::blobs::BlobStore;
use crate::checks::{fresh_directory, query_set};
use crate::engine::{self, CORPUS, Engine, Options};
use crate::json::Json;
use crate::measure::{self, Sampler, latency_summary, memory_summary, ms, rss_anon_kib};
use crate::model::{Intent, Query, R, Store, StoreError};
use crate::workload::{self, Rng};

pub const LOAD_BATCH: u32 = 500;

pub fn account_directory(data: &Path, engine: Engine, account: u32) -> PathBuf {
    data.join("ref")
        .join(engine.name())
        .join(format!("a{account:02}"))
}

const DONE: &str = "done.json";

/// Builds the reference accounts `0..accounts` that are not built yet
/// (an account directory without its `done.json` is rebuilt from empty).
pub fn load(engine: Engine, data: &Path, accounts: u32, threads: usize) -> Json {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            scope.spawn(|| {
                loop {
                    let account = next.fetch_add(1, Ordering::Relaxed) as u32;
                    if account >= accounts {
                        break;
                    }
                    let outcome = load_account(engine, data, account);
                    results.lock().expect("results").push((account, outcome));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("results");
    results.sort_by_key(|(account, _)| *account);
    let mut ok = true;
    let mut per_account = Vec::new();
    for (account, outcome) in results {
        match outcome {
            Ok(json) => per_account.push(json),
            Err(error) => {
                ok = false;
                per_account.push(
                    Json::obj()
                        .with("account", u64::from(account))
                        .with("error", error.0),
                );
            }
        }
    }
    let total_bytes = measure::tree_size(&data.join("ref").join(engine.name()));
    let mut result = Json::obj();
    if !ok {
        result.set("error", "an account failed to load, see per_account");
    }
    result
        .with("pass", ok)
        .with("engine", engine.name())
        .with("accounts", u64::from(accounts))
        .with("threads", threads)
        .with("seconds_this_run", started.elapsed().as_secs_f64())
        .with("store_bytes_all_accounts", total_bytes)
        .with("per_account", Json::Arr(per_account))
}

fn load_account(engine: Engine, data: &Path, account: u32) -> R<Json> {
    let directory = account_directory(data, engine, account);
    let marker = directory.join(DONE);
    if let Ok(done) = std::fs::read_to_string(&marker) {
        return Ok(Json::obj()
            .with("account", u64::from(account))
            .with("resumed", true)
            .with("done", done.trim().to_owned()));
    }
    fresh_directory(&directory);
    let messages = workload::account_messages(account);
    let started = Instant::now();
    let mut store = engine::open(engine, &directory, account, Options::DEFAULT)?;
    let last_seq = engine::build_account(store.as_mut(), account, messages, LOAD_BATCH)?;
    let mut extra = Json::obj();
    if engine == Engine::RedbTantivy {
        drop(store);
        let mut store =
            crate::redbtan::RedbTantivy::open(&directory, account, false, false, &CORPUS)?;
        store.open_writer()?;
        store.finish_merges()?;
        extra.set("index_segments", store.segments());
    }
    let seconds = started.elapsed().as_secs_f64();
    let text_bytes: u64 = (0..messages)
        .map(|number| CORPUS.text_len(workload::blob_ref(account, number)) as u64)
        .sum();
    let mail_bytes: u64 = (0..messages)
        .map(|number| u64::from(CORPUS.message(account, number).0.size))
        .sum();
    let summary = Json::obj()
        .with("account", u64::from(account))
        .with("messages", u64::from(messages))
        .with("last_seq", last_seq)
        .with("mail_bytes_represented", mail_bytes)
        .with("indexed_text_bytes", text_bytes)
        .with("store_bytes", measure::tree_size(&directory))
        .with("build_seconds", seconds)
        .with("extra", extra);
    std::fs::write(&marker, summary.render()).map_err(|e| StoreError::new("done marker", e))?;
    Ok(summary)
}

/// NFR-1: every reference account open in one process. Phase "in use":
/// each account read and written once, write handles kept, sampled for
/// `busy_seconds`. Phase "idle": write handles closed (an account idle
/// for five minutes, AD-3), sampled for `idle_seconds`.
pub fn idle(
    engine: Engine,
    data: &Path,
    accounts: u32,
    busy_seconds: u64,
    idle_seconds: u64,
) -> Json {
    let baseline = rss_anon_kib();
    let sampler = Sampler::start(Duration::from_secs(1));
    let started = Instant::now();
    let outcome = (|| -> R<(Vec<Box<dyn Store>>, f64)> {
        let mut stores = Vec::new();
        for account in 0..accounts {
            let directory = account_directory(data, engine, account);
            if !directory.join(DONE).exists() {
                return Err(StoreError(format!("account {account} not loaded")));
            }
            let mut store = engine::open(engine, &directory, account, Options::DEFAULT)?;
            let inbox = store
                .mailbox(workload::INBOX)?
                .map_or(1, |mailbox| mailbox.uidnext);
            store.list(workload::INBOX, inbox.saturating_sub(50), inbox)?;
            store.search(&Query::Word(CORPUS.word(100).to_owned()))?;
            stores.push(store);
        }
        let opened = started.elapsed().as_secs_f64();
        Ok((stores, opened))
    })();
    let (mut stores, open_seconds) = match outcome {
        Ok(done) => done,
        Err(error) => {
            sampler.stop();
            return Json::obj().with("pass", false).with("error", error.0);
        }
    };
    let opened_samples = sampler.stop();
    let busy = Sampler::start(Duration::from_secs(1));
    let mut write_error = None;
    for (account, store) in stores.iter_mut().enumerate() {
        let message = 1 + (account as u64 * 7) % 1_000;
        if let Err(error) = store.submit(&[Intent::SetKeywords {
            message,
            keywords: workload::KW_SEEN | workload::KW_FLAGGED,
        }]) {
            write_error = Some(error.0);
        }
    }
    std::thread::sleep(Duration::from_secs(busy_seconds));
    let busy_samples = busy.stop();
    for store in &mut stores {
        store.close_writer();
    }
    let idle = Sampler::start(Duration::from_secs(5));
    std::thread::sleep(Duration::from_secs(idle_seconds));
    let idle_samples = idle.stop();
    let mib = |kib: u64| kib as f64 / 1024.0;
    let idle_max = idle_samples.iter().map(|s| s.1).max().unwrap_or(0);
    Json::obj()
        .with("pass", write_error.is_none())
        .with("engine", engine.name())
        .with("accounts_open", stores.len())
        .with("measure", "RssAnon of the process, /proc/self/status")
        .with("baseline_before_open_mib", mib(baseline))
        .with("open_seconds", open_seconds)
        .with("while_opening", memory_summary(&opened_samples))
        .with("in_use_write_handles_open", memory_summary(&busy_samples))
        .with("idle_write_handles_closed", memory_summary(&idle_samples))
        .with("idle_max_mib", mib(idle_max))
        .with(
            "idle_max_minus_baseline_mib",
            mib(idle_max.saturating_sub(baseline)),
        )
        .with("target_mib", 256u64)
        .with("write_error", write_error)
}

/// NFR-2: a 100,000-message, 10 GB account imported into an empty store
/// on one core: each message sealed into its blob file (fsynced, renamed),
/// the blob directories fsynced, then the batch committed (AD-8 order).
/// RssAnon is sampled every 100 ms. The blobs are deleted at the end.
pub fn import(engine: Engine, work: &Path, messages: u32, batch: u32) -> Json {
    let root = fresh_directory(&work.join(format!("import-{}", engine.name())));
    let account = workload::IMPORT_ACCOUNT;
    let baseline = rss_anon_kib();
    let sampler = Sampler::start(Duration::from_millis(100));
    let started = Instant::now();
    let outcome = (|| -> R<(u64, u64, u64)> {
        let mut store = engine::open(engine, &root.join("store"), account, Options::DEFAULT)?;
        let mut blobs = BlobStore::new(&root.join("blobs"), account)
            .map_err(|e| StoreError::new("blob store", e))?;
        engine::create_mailboxes(store.as_mut())?;
        let mut number = 0;
        let mut seq = 0;
        while number < messages {
            let stop = (number + batch).min(messages);
            let mut intents = Vec::with_capacity((stop - number) as usize);
            for n in number..stop {
                let intent = engine::append_intent(account, n);
                if let Intent::Append { message, .. } = &intent {
                    blobs
                        .write(&CORPUS, message, u64::from(n))
                        .map_err(|e| StoreError::new("blob", e))?;
                }
                intents.push(intent);
            }
            blobs
                .sync_directories()
                .map_err(|e| StoreError::new("blob directories", e))?;
            seq = store.submit(&intents)?;
            number = stop;
        }
        Ok((seq, blobs.bytes_plain, blobs.bytes_sealed))
    })();
    let seconds = started.elapsed().as_secs_f64();
    let samples = sampler.stop();
    let store_bytes = measure::tree_size(&root.join("store"));
    let blob_bytes = measure::tree_size(&root.join("blobs"));
    let _ = std::fs::remove_dir_all(&root);
    let mib = |kib: u64| kib as f64 / 1024.0;
    let peak = samples.iter().map(|s| s.1).max().unwrap_or(0);
    let mut result = Json::obj()
        .with("engine", engine.name())
        .with("messages", u64::from(messages))
        .with("batch", u64::from(batch))
        .with(
            "measure",
            "RssAnon of the process, /proc/self/status, every 100 ms",
        )
        .with("baseline_mib", mib(baseline))
        .with("peak_mib", mib(peak))
        .with("target_mib", 1024u64)
        .with("seconds", seconds)
        .with("store_bytes", store_bytes)
        .with("blob_bytes_on_disk", blob_bytes)
        .with("memory", memory_summary(&samples));
    match outcome {
        Ok((seq, plain, sealed)) => {
            result.set("pass", true);
            result.set("last_seq", seq);
            result.set("message_bytes", plain);
            result.set("sealed_blob_bytes", sealed);
        }
        Err(error) => {
            result.set("pass", false);
            result.set("error", error.0);
        }
    }
    result
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// A fresh copy of a loaded reference account, for runs that write.
pub fn copy_account(data: &Path, engine: Engine, account: u32, to: &Path) -> R<PathBuf> {
    let source = account_directory(data, engine, account);
    if !source.join(DONE).exists() {
        return Err(StoreError(format!(
            "account {account} not loaded for {}",
            engine.name()
        )));
    }
    fresh_directory(to);
    copy_tree(&source, to).map_err(|e| StoreError::new("copying an account", e))?;
    Ok(to.to_path_buf())
}

/// One timed operation of the canonical set.
enum Operation {
    List { low: u32, high: u32 },
    Changes { since: u64 },
    Search(Query),
    Append(u32),
    SetKeywords { message: u64, keywords: u32 },
    Copy { message: u64, mailbox: u32 },
    Remove { uid: u32 },
}

impl Operation {
    fn kind(&self) -> &'static str {
        match self {
            Operation::List { .. } => "list_uid_range",
            Operation::Changes { .. } => "changes_since",
            Operation::Search(query) => query.kind(),
            Operation::Append(_) => "append",
            Operation::SetKeywords { .. } => "set_keywords",
            Operation::Copy { .. } => "add_membership",
            Operation::Remove { .. } => "remove_membership",
        }
    }

    fn writes(&self) -> bool {
        matches!(
            self,
            Operation::Append(_)
                | Operation::SetKeywords { .. }
                | Operation::Copy { .. }
                | Operation::Remove { .. }
        )
    }

    fn run(&self, store: &mut dyn Store, account: u32) -> R<usize> {
        Ok(match self {
            Operation::List { low, high } => store.list(workload::INBOX, *low, *high)?.len(),
            Operation::Changes { since } => {
                let changes = store.changes(workload::INBOX, *since)?;
                changes.changed.len() + changes.vanished.len()
            }
            Operation::Search(query) => store.search(query)?.len(),
            Operation::Append(number) => {
                store.submit(&[engine::append_intent(account, *number)])?;
                1
            }
            Operation::SetKeywords { message, keywords } => {
                store.submit(&[Intent::SetKeywords {
                    message: *message,
                    keywords: *keywords,
                }])?;
                1
            }
            Operation::Copy { message, mailbox } => {
                store.submit(&[Intent::Copy {
                    message: *message,
                    mailbox: *mailbox,
                }])?;
                1
            }
            Operation::Remove { uid } => {
                store.submit(&[Intent::RemoveFrom {
                    mailbox: workload::INBOX,
                    uid: *uid,
                }])?;
                1
            }
        })
    }
}

/// `count` operations of every kind, deterministic from `seed`, against an
/// account in the state `store` holds.
fn operations(
    store: &mut dyn Store,
    account: u32,
    count: usize,
    seed: u64,
    next_number: &mut u32,
) -> R<Vec<Vec<Operation>>> {
    let mut rng = Rng::new(seed);
    let meta = store.meta()?;
    let messages = meta.next_message - 1;
    let inbox = store
        .mailbox(workload::INBOX)?
        .ok_or_else(|| StoreError("no INBOX".into()))?;
    let inbox_uids: Vec<u32> = store
        .list(workload::INBOX, 1, u32::MAX)?
        .into_iter()
        .map(|row| row.uid)
        .collect();
    let queries = query_set(account, messages as u32, count, seed ^ 0x5157);
    let mut kinds: Vec<Vec<Operation>> = Vec::new();
    kinds.push(
        (0..count)
            .map(|_| {
                let low =
                    1 + rng.below(u64::from(inbox.uidnext.saturating_sub(1_000).max(1))) as u32;
                Operation::List {
                    low,
                    high: low + 999,
                }
            })
            .collect(),
    );
    kinds.push(
        (0..count)
            .map(|_| Operation::Changes {
                since: meta.last_seq.saturating_sub(rng.log_uniform(10, 5_000)),
            })
            .collect(),
    );
    let mut searches: Vec<Vec<Operation>> = Vec::new();
    for query in queries {
        match searches
            .iter_mut()
            .find(|list| list[0].kind() == query.kind())
        {
            Some(list) => list.push(Operation::Search(query)),
            None => searches.push(vec![Operation::Search(query)]),
        }
    }
    kinds.extend(searches);
    kinds.push(
        (0..count)
            .map(|_| {
                let number = *next_number;
                *next_number += 1;
                Operation::Append(number)
            })
            .collect(),
    );
    kinds.push(
        (0..count)
            .map(|_| Operation::SetKeywords {
                message: 1 + rng.below(messages),
                keywords: rng.below(32) as u32,
            })
            .collect(),
    );
    kinds.push(
        (0..count)
            .map(|_| Operation::Copy {
                message: 1 + rng.below(messages),
                mailbox: workload::FIRST_FOLDER + rng.below(5) as u32,
            })
            .collect(),
    );
    kinds.push(
        (0..count)
            .map(|_| Operation::Remove {
                uid: inbox_uids[rng.below(inbox_uids.len() as u64) as usize],
            })
            .collect(),
    );
    Ok(kinds)
}

/// The targets (warm, cold) a kind is judged against (NFR-6): IMAP
/// incremental resync under 50 ms, with no separate first-access target;
/// IMAP SEARCH under 200 ms in use and 500 ms on first access; the
/// Webmail list (`MVP-B`) under 100 and 500 ms for the UID-range listing.
/// Writes have no latency target.
fn targets(kind: &str) -> (Option<f64>, Option<f64>) {
    match kind {
        "changes_since" => (Some(50.0), None),
        "list_uid_range" => (Some(100.0), Some(500.0)),
        kind if kind.starts_with("fts_") => (Some(200.0), Some(500.0)),
        _ => (None, None),
    }
}

/// NFR-6 on a copy of the 50,000-message account. Warm: one open store,
/// `warm` timed runs of each kind after a warm-up. Cold: for each of
/// `cold` runs, every handle closed, the store files evicted from the page
/// cache (fsync then posix_fadvise DONTNEED, residency checked with
/// mincore), then open and the first operation timed together.
pub fn latency(engine: Engine, data: &Path, work: &Path, warm: usize, cold: usize) -> Json {
    let account = workload::LATENCY_ACCOUNT;
    let mut result = Json::obj()
        .with("engine", engine.name())
        .with("account_messages", u64::from(workload::account_messages(account)))
        .with(
            "cold_method",
            "drop every handle, fsync and posix_fadvise(POSIX_FADV_DONTNEED) every store file, mincore residency recorded, then time open + first operation",
        );
    let outcome = (|| -> R<(Json, Json)> {
        let directory = copy_account(
            data,
            engine,
            account,
            &work.join(format!("latency-{}", engine.name())),
        )?;
        let mut next_number = workload::account_messages(account);
        let mut store = engine::open(engine, &directory, account, Options::DEFAULT)?;
        store.open_writer()?;
        let warmup = operations(store.as_mut(), account, 20, 0x7761_726d, &mut next_number)?;
        for list in &warmup {
            for operation in list {
                operation.run(store.as_mut(), account)?;
            }
        }
        let mut warm_json = Json::obj();
        let kinds = operations(store.as_mut(), account, warm, 0x6c61_7465, &mut next_number)?;
        for list in kinds.iter().filter(|list| !list.is_empty()) {
            let mut times = Vec::with_capacity(list.len());
            let mut rows = 0;
            for operation in list {
                let started = Instant::now();
                rows += operation.run(store.as_mut(), account).map_err(|error| {
                    StoreError(format!("warm {}: {}", operation.kind(), error.0))
                })?;
                times.push(ms(started.elapsed()));
            }
            let kind = list[0].kind();
            let target = targets(kind).0;
            let summary = latency_summary(&times);
            let p99 = measure::percentile(&sorted(&times), 99.0);
            warm_json.set(
                kind,
                summary
                    .with("rows_returned_total", rows)
                    .with("target_ms", target)
                    .with("meets_target", target.map(|t| p99 < t)),
            );
        }
        store.close_writer();
        drop(store);
        let mut cold_json = Json::obj();
        let plans = {
            let mut store = engine::open(engine, &directory, account, Options::DEFAULT)?;
            operations(store.as_mut(), account, cold, 0x636f_6c64, &mut next_number)?
        };
        for list in plans.iter().filter(|list| !list.is_empty()) {
            let mut first_access = Vec::new();
            let mut open_only = Vec::new();
            let mut residency_after_evict = Vec::new();
            for operation in list {
                let context = |error: StoreError| {
                    StoreError(format!("cold {}: {}", operation.kind(), error.0))
                };
                measure::evict(&directory);
                let (resident, total) = measure::residency(&directory);
                residency_after_evict.push(resident as f64 / total.max(1) as f64);
                let started = Instant::now();
                let mut store =
                    engine::open(engine, &directory, account, Options::DEFAULT).map_err(context)?;
                if operation.writes() {
                    store.open_writer().map_err(context)?;
                }
                let opened = started.elapsed();
                operation.run(store.as_mut(), account).map_err(context)?;
                first_access.push(ms(started.elapsed()));
                open_only.push(ms(opened));
                store.close_writer();
                drop(store);
            }
            let kind = list[0].kind();
            let target = targets(kind).1;
            let p99 = measure::percentile(&sorted(&first_access), 99.0);
            let max_residency = residency_after_evict.iter().copied().fold(0.0, f64::max);
            cold_json.set(
                kind,
                latency_summary(&first_access)
                    .with("open_part", latency_summary(&open_only))
                    .with("max_resident_fraction_after_evict", max_residency)
                    .with("target_ms", target)
                    .with("meets_target", target.map(|t| p99 < t)),
            );
        }
        Ok((warm_json, cold_json))
    })();
    let _ = std::fs::remove_dir_all(work.join(format!("latency-{}", engine.name())));
    match outcome {
        Ok((warm_json, cold_json)) => {
            result.set("pass", true);
            result.set("warm", warm_json);
            result.set("cold", cold_json);
        }
        Err(error) => {
            result.set("pass", false);
            result.set("error", error.0);
        }
    }
    result
}

fn sorted(values: &[f64]) -> Vec<f64> {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    sorted
}
