//! The correctness stages: sentinels (nothing in clear on disk), replay
//! (NFR-15), the shared query set, and the query-layer code size.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::engine::{self, CORPUS, Engine, Options};
use crate::json::Json;
use crate::model::{Dump, Fnv, Intent, Query, R, Store};
use crate::page::{PAGE_SIZE, Role, WAL_FRAME_HEADER};
use crate::workload::{self, Rng};

/// What the literal scan looks for. FTS5 prefix-compresses terms within a
/// leaf, so the index sentinel is scanned without its first two letters
/// (as in S2); the generated vocabulary never starts with `zq`.
fn scan_patterns() -> [(&'static str, String); 2] {
    [
        ("metadata", workload::META_SENTINEL.to_owned()),
        ("index", workload::INDEX_SENTINEL[2..].to_owned()),
    ]
}

pub fn fresh_directory(path: &Path) -> PathBuf {
    if path.exists() {
        std::fs::remove_dir_all(path).expect("clearing a work directory");
    }
    std::fs::create_dir_all(path).expect("creating a work directory");
    path.to_path_buf()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every (file, pattern kind) hit in the files under `root`.
fn literal_hits(root: &Path) -> Vec<String> {
    let mut hits = Vec::new();
    for file in crate::measure::files(root) {
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        for (kind, pattern) in scan_patterns() {
            if contains(&bytes, pattern.as_bytes()) {
                hits.push(format!(
                    "{}:{kind}",
                    file.strip_prefix(root).unwrap_or(&file).display()
                ));
            }
        }
    }
    hits
}

fn listing(root: &Path) -> Json {
    Json::Arr(
        crate::measure::files(root)
            .iter()
            .map(|file| {
                let size = std::fs::metadata(file).map_or(0, |meta| meta.len());
                Json::from(format!(
                    "{} ({size} bytes)",
                    file.strip_prefix(root).unwrap_or(file).display()
                ))
            })
            .collect(),
    )
}

/// SQLite: every page of the database file and every WAL frame page opens
/// under the account's page key (WAL file and frame headers are clear by
/// design, S2). Returns (pages checked, failures).
fn sqlite_coverage(directory: &Path, account: u32) -> (u64, Vec<String>) {
    let cipher = crate::sqlite::page_cipher(account);
    let mut pages = 0;
    let mut failures = Vec::new();
    let db = directory.join(crate::sqlite::FILE);
    match std::fs::read(&db) {
        Err(error) => failures.push(format!("reading the database: {error}")),
        Ok(bytes) => {
            if bytes.len() % PAGE_SIZE != 0 {
                failures.push(format!("db length {}", bytes.len()));
            }
            for (index, page) in bytes.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
                pages += 1;
                let mut page = page.to_vec();
                if cipher
                    .open(&mut page, Role::Main, (index * PAGE_SIZE) as u64)
                    .is_err()
                {
                    failures.push(format!("db page {}", index + 1));
                }
            }
        }
    }
    // A closed database has no WAL; any other read error is a failure.
    let wal = directory.join(format!("{}-wal", crate::sqlite::FILE));
    let wal_bytes = match std::fs::read(&wal) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            failures.push(format!("reading the WAL: {error}"));
            Vec::new()
        }
    };
    {
        let bytes = wal_bytes;
        let frame = WAL_FRAME_HEADER + PAGE_SIZE;
        let mut at = 32;
        while at + frame <= bytes.len() {
            pages += 1;
            let start = at + WAL_FRAME_HEADER;
            let mut page = bytes[start..start + PAGE_SIZE].to_vec();
            if cipher.open(&mut page, Role::Wal, start as u64).is_err() {
                failures.push(format!("wal frame at {at}"));
            }
            at += frame;
        }
    }
    (pages, failures)
}

fn coverage(engine: Engine, directory: &Path, account: u32) -> Json {
    match engine {
        Engine::Sqlite => {
            let (pages, failures) = sqlite_coverage(directory, account);
            Json::obj()
                .with("units_checked", pages)
                .with("failures", failures.len())
                .with(
                    "first_failures",
                    failures.into_iter().take(5).collect::<Vec<_>>(),
                )
        }
        Engine::RedbTantivy => {
            let (blocks, redb_failures) = crate::enc_redb::sealed_coverage(
                &directory.join(crate::enc_redb::FILE),
                &crate::redbtan::redb_cipher(account),
            )
            .unwrap_or_else(|error| (0, vec![format!("reading the redb file: {error}")]));
            let (files, chunks, index_failures) = crate::enc_tantivy::sealed_coverage(
                &directory.join(crate::redbtan::INDEX_DIR),
                &crate::redbtan::tantivy_cipher(account),
            )
            .unwrap_or_else(|error| (0, 0, vec![format!("reading the index directory: {error}")]));
            let failures: Vec<String> = redb_failures.into_iter().chain(index_failures).collect();
            Json::obj()
                .with("units_checked", blocks + chunks)
                .with("index_files", files)
                .with("failures", failures.len())
                .with(
                    "first_failures",
                    failures.into_iter().take(5).collect::<Vec<_>>(),
                )
        }
    }
}

/// An integer member of a coverage object.
fn coverage_count(json: &Json, name: &str) -> u64 {
    if let Json::Obj(members) = json {
        for (key, value) in members {
            if let (true, Json::Int(count)) = (key == name, value) {
                return *count as u64;
            }
        }
    }
    0
}

const SENTINEL_ACCOUNT: u32 = 7;

fn sentinel_case(engine: Engine, plain: bool, work: &Path) -> R<Json> {
    let directory = fresh_directory(&work.join(format!(
        "sentinels-{}-{}",
        engine.name(),
        if plain { "plain" } else { "encrypted" }
    )));
    let options = Options {
        plain,
        ..Options::DEFAULT
    };
    let mut store = engine::open(engine, &directory, SENTINEL_ACCOUNT, options)?;
    engine::create_mailboxes(store.as_mut())?;
    engine::append_range(store.as_mut(), SENTINEL_ACCOUNT, 0, 200, 50)?;
    let mut intents = Vec::new();
    for number in 200..205 {
        let (mut message, mailbox) = CORPUS.message(SENTINEL_ACCOUNT, number);
        message.blob |= workload::SENTINEL_FLAG;
        message.subject = format!("{} {}", message.subject, workload::META_SENTINEL);
        message.from = format!("{}@sentinel.example", workload::META_SENTINEL);
        let text = CORPUS.body_text(message.blob);
        intents.push(Intent::Append {
            mailbox,
            message,
            text,
        });
    }
    store.submit(&intents)?;
    store.submit(&[Intent::SetKeywords {
        message: 201,
        keywords: workload::KW_FLAGGED,
    }])?;
    let found_by_search = store
        .search(&Query::Word(workload::INDEX_SENTINEL.to_owned()))?
        .len();
    let open_hits = literal_hits(&directory);
    let open_coverage = coverage(engine, &directory, SENTINEL_ACCOUNT);
    let open_listing = listing(&directory);
    drop(store);
    if engine == Engine::Sqlite {
        // Reopen and checkpoint, so the database file itself holds the rows.
        let store =
            crate::sqlite::SqliteStore::open(&directory, SENTINEL_ACCOUNT, plain, "FULL", &CORPUS)?;
        store.checkpoint()?;
    }
    let closed_hits = literal_hits(&directory);
    let closed_coverage = coverage(engine, &directory, SENTINEL_ACCOUNT);
    let all_hits: BTreeSet<String> = open_hits.iter().chain(&closed_hits).cloned().collect();
    let metadata_found = all_hits.iter().any(|hit| hit.ends_with(":metadata"));
    let index_found = all_hits.iter().any(|hit| hit.ends_with(":index"));
    let uncovered =
        coverage_count(&open_coverage, "failures") + coverage_count(&closed_coverage, "failures");
    // A scan that checked nothing proves nothing, in either direction.
    let scanned = coverage_count(&open_coverage, "units_checked") > 0
        && coverage_count(&closed_coverage, "units_checked") > 0;
    let pass = scanned
        && found_by_search == 5
        && if plain {
            // The control: plaintext must be visible to the same scans.
            metadata_found && uncovered > 0
        } else {
            all_hits.is_empty() && uncovered == 0
        };
    Ok(Json::obj()
        .with("pass", pass)
        .with(
            "role",
            if plain {
                "control: metadata sentinel found by the literal scan, files not sealed"
            } else {
                "no sentinel in any file, every byte inside an authenticated sealed unit"
            },
        )
        .with("sentinel_docs_found_by_search", found_by_search)
        .with("literal_hits_while_open", open_hits)
        .with("literal_hits_after_close", closed_hits)
        .with("metadata_sentinel_found", metadata_found)
        .with("index_sentinel_found", index_found)
        .with("sealed_coverage_while_open", open_coverage)
        .with("sealed_coverage_after_close", closed_coverage)
        .with("files_while_open", open_listing)
        .with("files_after_close", listing(&directory)))
}

pub fn sentinels(work: &Path) -> Json {
    let mut result = Json::obj();
    for engine in Engine::ALL {
        let mut cases = Json::obj();
        for plain in [false, true] {
            let name = if plain { "plain_control" } else { "encrypted" };
            let case = sentinel_case(engine, plain, work)
                .unwrap_or_else(|error| Json::obj().with("pass", false).with("error", error.0));
            cases.set(name, case);
        }
        result.set(engine.name(), cases);
    }
    result
}

/// A deterministic query set over an account built by the generator:
/// `per_kind` queries of each kind, words spread log-uniformly over the
/// frequency ranks, phrases taken from real messages, header tokens from
/// the account's frequent correspondents.
pub fn query_set(account: u32, messages: u32, per_kind: usize, seed: u64) -> Vec<Query> {
    let mut rng = Rng::new(seed);
    let word = |rng: &mut Rng| CORPUS.word(rng.log_uniform(5, 20_000) as usize).to_owned();
    let mut queries = Vec::new();
    for _ in 0..per_kind {
        queries.push(Query::Word(word(&mut rng)));
    }
    for _ in 0..per_kind {
        let first = word(&mut rng);
        queries.push(Query::And(first, word(&mut rng)));
    }
    for _ in 0..per_kind {
        let number = rng.below(u64::from(messages)) as u32;
        let (first, second) = CORPUS.phrase(workload::blob_ref(account, number), &mut rng);
        queries.push(Query::Phrase(first, second));
    }
    for _ in 0..per_kind {
        let correspondent = CORPUS.random_correspondent(&mut rng);
        queries.push(Query::FromAnd {
            from: CORPUS.correspondent_name(account, correspondent).to_owned(),
            word: word(&mut rng),
        });
    }
    queries
}

/// Hash and total size of the results of `queries`.
pub fn search_fingerprint(store: &mut dyn Store, queries: &[Query]) -> R<(u64, u64)> {
    let mut hash = Fnv::new();
    let mut total = 0;
    for query in queries {
        let ids = store.search(query)?;
        total += ids.len() as u64;
        hash.u64(ids.len() as u64);
        for id in ids {
            hash.u64(id);
        }
    }
    Ok((hash.finish(), total))
}

pub fn dump_json(dump: &Dump) -> Json {
    Json::obj()
        .with("last_seq", dump.meta.last_seq)
        .with("mailboxes", dump.mailboxes)
        .with("messages", dump.messages)
        .with("memberships", dump.memberships)
        .with("vanished", dump.vanished)
        .with("oplog", dump.oplog)
        .with("hash", format!("{:016x}", dump.hash))
}

/// Copies every op of `source` onto `target` in batches.
pub fn replay_into(source: &mut dyn Store, target: &mut dyn Store) -> R<(u64, bool)> {
    let mut after = 0;
    let mut count = 0;
    let mut increasing = true;
    loop {
        let ops = source.oplog(after, 500)?;
        if ops.is_empty() {
            break;
        }
        for op in &ops {
            increasing &= op.seq() > after;
            after = op.seq();
        }
        count += ops.len() as u64;
        target.replay(&ops)?;
    }
    Ok((count, increasing))
}

const REPLAY_ACCOUNT: u32 = 11;
const REPLAY_BULK: u32 = 2_000;
const REPLAY_MIXED: usize = 400;

/// The NFR-15 source store: a bulk load then mixed client activity.
fn replay_source(engine: Engine, directory: &Path) -> R<Box<dyn Store>> {
    let mut store = engine::open(engine, directory, REPLAY_ACCOUNT, Options::DEFAULT)?;
    engine::create_mailboxes(store.as_mut())?;
    engine::append_range(store.as_mut(), REPLAY_ACCOUNT, 0, REPLAY_BULK, 100)?;
    let mut rng = Rng::new(0x7265_706c);
    let mut next = REPLAY_BULK;
    for _ in 0..REPLAY_MIXED {
        let messages = store.meta()?.next_message - 1;
        let (intents, appends) = engine::mixed_batch(&mut rng, REPLAY_ACCOUNT, next, messages);
        next += appends;
        store.submit(&intents)?;
    }
    Ok(store)
}

pub fn replay(work: &Path) -> Json {
    let queries = query_set(REPLAY_ACCOUNT, REPLAY_BULK, 10, 0x7175_6572);
    let mut result = Json::obj();
    let mut sources = Vec::new();
    let outcome = (|| -> R<()> {
        for engine in Engine::ALL {
            let directory = fresh_directory(&work.join(format!("replay-source-{}", engine.name())));
            let mut store = replay_source(engine, &directory)?;
            let dump = store.dump()?;
            let search = search_fingerprint(store.as_mut(), &queries)?;
            sources.push((engine, directory, dump, search));
        }
        let mut cases = Json::obj();
        for (source_engine, source_directory, source_dump, source_search) in &sources {
            for target_engine in Engine::ALL {
                let mut source = engine::open(
                    *source_engine,
                    source_directory,
                    REPLAY_ACCOUNT,
                    Options::DEFAULT,
                )?;
                let target_directory = fresh_directory(&work.join(format!(
                    "replay-{}-into-{}",
                    source_engine.name(),
                    target_engine.name()
                )));
                let mut target = engine::open(
                    target_engine,
                    &target_directory,
                    REPLAY_ACCOUNT,
                    Options::DEFAULT,
                )?;
                let started = std::time::Instant::now();
                let (ops, increasing) = replay_into(source.as_mut(), target.as_mut())?;
                let seconds = started.elapsed().as_secs_f64();
                let dump = target.dump()?;
                let search = search_fingerprint(target.as_mut(), &queries)?;
                let pass = dump == *source_dump && search == *source_search && increasing;
                cases.set(
                    &format!("{}_into_{}", source_engine.name(), target_engine.name()),
                    Json::obj()
                        .with("pass", pass)
                        .with("ops_replayed", ops)
                        .with("seq_strictly_increasing", increasing)
                        .with("replay_seconds", seconds)
                        .with("dump_equal", dump == *source_dump)
                        .with("search_results_equal", search == *source_search)
                        .with("replayed_dump", dump_json(&dump)),
                );
            }
        }
        let engines_agree = sources[0].2 == sources[1].2 && sources[0].3 == sources[1].3;
        result.set("cases", cases);
        result.set(
            "engines_agree_on_the_same_intents",
            Json::obj()
                .with("pass", engines_agree)
                .with("dump_equal", sources[0].2 == sources[1].2)
                .with("search_results_equal", sources[0].3 == sources[1].3),
        );
        for (engine, _, dump, search) in &sources {
            result.set(
                &format!("source_{}", engine.name()),
                dump_json(dump)
                    .with("search_hash", format!("{:016x}", search.0))
                    .with("search_result_ids", search.1),
            );
        }
        result.set("queries", queries.len());
        Ok(())
    })();
    if let Err(error) = outcome {
        result.set("pass", false);
        result.set("error", error.0);
    }
    result
}

/// Lines of Rust in `text` that are not blank and not comments, up to the
/// module-level `#[cfg(test)]` (an indented one marks a single test-only
/// item and does not end the count).
fn code_lines(text: &str) -> u64 {
    let mut count = 0;
    for line in text.lines() {
        if line.starts_with("#[cfg(test)]") {
            break;
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with("//") {
            count += 1;
        }
    }
    count
}

pub fn codesize(source: &Path) -> Json {
    let group = |files: &[&str]| -> Json {
        let mut total = 0;
        let mut per_file = Json::obj();
        for file in files {
            let lines = code_lines(&std::fs::read_to_string(source.join(file)).unwrap_or_default());
            total += lines;
            per_file.set(file, lines);
        }
        Json::obj().with("lines", total).with("files", per_file)
    };
    Json::obj()
        .with(
            "method",
            "non-blank, non-comment lines before the module-level #[cfg(test)]",
        )
        .with("query_layer_sqlite", group(&["sqlite.rs"]))
        .with("query_layer_redb_tantivy", group(&["redbtan.rs"]))
        .with(
            "encryption_sqlite",
            group(&["vfs.rs", "page.rs", "shim.rs"]),
        )
        .with(
            "encryption_redb_tantivy",
            group(&["enc_redb.rs", "enc_tantivy.rs"]),
        )
        .with(
            "shared_not_counted",
            group(&["model.rs", "engine.rs", "workload.rs", "keys.rs"]),
        )
        .with(
            "keys_rs",
            "account DEK derivation used by both engines and the chunk cipher of enc_redb and enc_tantivy; charged to neither",
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_lines_stop_only_at_the_module_level_test_attribute() {
        let text = "//! doc\nfn a() {}\n\n    #[cfg(test)]\n    fn only_in_tests() {}\n// note\nfn b() {}\n#[cfg(test)]\nmod tests {\n    fn c() {}\n}\n";
        assert_eq!(code_lines(text), 4);
    }
}
