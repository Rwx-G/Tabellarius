//! Warm p99 of the S1 canonical reads on the 50,000-message account, per
//! page cache size: a smaller cache must not break NFR-6 (SM-C3 forbids
//! meeting NFR-1 by dropping caches until latency breaks). The queries are
//! S1's (`checks::query_set` and the read kinds of `stages::latency`);
//! first access after an hour idle starts from an empty cache whatever its
//! size, so only warm latency depends on it.

use std::path::Path;
use std::time::Instant;

use crate::Args;
use crate::json::Json;
use crate::model::{Query, R, Store, StoreError};
use crate::populate::{self, CORPUS};
use crate::sqlite::{self, SqliteStore};
use crate::workload::{self, LATENCY_ACCOUNT, Rng};

/// NFR-6 warm targets, milliseconds: resync 50, IMAP search 200, webmail
/// list 100.
const RESYNC_TARGET_MS: f64 = 50.0;
const SEARCH_TARGET_MS: f64 = 200.0;
const LIST_TARGET_MS: f64 = 100.0;

enum Read {
    List { low: u32, high: u32 },
    Changes { since: u64 },
    Search(Query),
}

impl Read {
    fn kind(&self) -> &'static str {
        match self {
            Read::List { .. } => "list_uid_range",
            Read::Changes { .. } => "changes_since",
            Read::Search(query) => query.kind(),
        }
    }

    fn target_ms(&self) -> f64 {
        match self {
            Read::List { .. } => LIST_TARGET_MS,
            Read::Changes { .. } => RESYNC_TARGET_MS,
            Read::Search(_) => SEARCH_TARGET_MS,
        }
    }

    fn run(&self, store: &mut SqliteStore) -> R<usize> {
        Ok(match self {
            Read::List { low, high } => store.list(workload::INBOX, *low, *high)?.len(),
            Read::Changes { since } => {
                let changes = store.changes(workload::INBOX, *since)?;
                changes.changed.len() + changes.vanished.len()
            }
            Read::Search(query) => store.search(query)?.len(),
        })
    }
}

/// S1 `checks::query_set`: `per_kind` queries of each full-text kind.
fn query_set(account: u32, messages: u32, per_kind: usize, seed: u64) -> Vec<Query> {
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

/// The reads of every kind, `count` each, deterministic from `seed`.
fn reads(store: &mut SqliteStore, count: usize, seed: u64) -> R<Vec<Vec<Read>>> {
    let mut rng = Rng::new(seed);
    let meta = store.meta()?;
    let inbox = store
        .mailbox(workload::INBOX)?
        .ok_or_else(|| StoreError("no INBOX".into()))?;
    let mut kinds = vec![
        (0..count)
            .map(|_| {
                let low =
                    1 + rng.below(u64::from(inbox.uidnext.saturating_sub(1_000).max(1))) as u32;
                Read::List {
                    low,
                    high: low + 999,
                }
            })
            .collect::<Vec<_>>(),
        (0..count)
            .map(|_| Read::Changes {
                since: meta.last_seq.saturating_sub(rng.log_uniform(10, 5_000)),
            })
            .collect(),
    ];
    let messages = (meta.next_message - 1) as u32;
    let mut searches: Vec<Vec<Read>> = Vec::new();
    for query in query_set(LATENCY_ACCOUNT, messages, count, seed ^ 0x5157) {
        match searches
            .iter_mut()
            .find(|list| list[0].kind() == query.kind())
        {
            Some(list) => list.push(Read::Search(query)),
            None => searches.push(vec![Read::Search(query)]),
        }
    }
    kinds.extend(searches);
    Ok(kinds)
}

fn percentile(sorted: &[f64], percent: f64) -> f64 {
    let rank = (percent / 100.0 * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn measure(directory: &Path, cache_kib: i64, count: usize) -> R<Json> {
    sqlite::set_cache_kib(cache_kib);
    let mut store = populate::open_with_corpus(directory, LATENCY_ACCOUNT)?;
    let kinds = reads(&mut store, count, 0x5334_4c41_5445_4e43)?;
    // Warm-up: every read once, so the cache holds what the timed runs use.
    for kind in &kinds {
        for read in kind {
            read.run(&mut store)?;
        }
    }
    let mut results = Json::obj();
    let mut pass = true;
    for kind in &kinds {
        let mut times = Vec::with_capacity(kind.len());
        for read in kind {
            let started = Instant::now();
            read.run(&mut store)?;
            times.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        let p99 = percentile(&times, 99.0);
        let target = kind[0].target_ms();
        pass &= p99 < target;
        results.set(
            kind[0].kind(),
            Json::obj()
                .with("runs", times.len())
                .with("p50_ms", percentile(&times, 50.0))
                .with("p99_ms", p99)
                .with("max_ms", times.last().copied().unwrap_or(f64::NAN))
                .with("target_ms", target)
                .with("met", p99 < target),
        );
    }
    Ok(Json::obj()
        .with("cache_kib", cache_kib)
        .with("pass", pass)
        .with("reads", results))
}

pub fn run(args: &Args) -> Result<Json, String> {
    let data = args.path("data")?;
    let caches: Vec<i64> = args.list("caches")?;
    let count: usize = args.number("runs")?;
    if !populate::is_loaded(&data, LATENCY_ACCOUNT) {
        return Err("the latency account is not loaded".into());
    }
    let directory = populate::account_directory(&data, LATENCY_ACCOUNT);
    let mut pass = true;
    let mut per_cache = Vec::new();
    for cache_kib in caches {
        let result = measure(&directory, cache_kib, count).map_err(|error| error.0)?;
        pass &= result.get_bool("pass") == Some(true);
        per_cache.push(result);
    }
    Ok(Json::obj()
        .with("pass", pass)
        .with("account", u64::from(LATENCY_ACCOUNT))
        .with(
            "messages",
            u64::from(workload::account_messages(LATENCY_ACCOUNT)),
        )
        .with(
            "method",
            "one open store per cache size, every read run once as warm-up, then each timed once",
        )
        .with("per_cache", Json::Arr(per_cache)))
}
