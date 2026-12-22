//! Measurements: the page cipher alone (ns per 4 KiB page), and the
//! encrypted prototype against the unencrypted baseline of the same build
//! on the same data set: write and read cost per page, cold and warm query
//! latency.

use std::ffi::c_int;
use std::fs::File;
use std::hint::black_box;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Instant;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand;

use crate::data::{self, COMMON_WORDS, Rng, Vocabulary};
use crate::json::Json;
use crate::observe::{Kind, OBSERVER};
use crate::page::{NoncePool, PAGE_SIZE, PAYLOAD, PageCipher, Role, WAL_FRAME_HEADER};
use crate::proto::{Journal, Key, Proto, run};
use crate::suite::sibling;

unsafe extern "C" {
    fn posix_fadvise(fd: c_int, offset: i64, len: i64, advice: c_int) -> c_int;
}

const POSIX_FADV_DONTNEED: c_int = 4;

/// Drops a file's pages from the operating system's page cache.
fn evict(path: &Path) {
    if let Ok(file) = File::open(path) {
        file.sync_all().expect("fsync before eviction");
        // SAFETY: the descriptor is open for the duration of the call;
        // posix_fadvise only advises the kernel.
        let rc = unsafe { posix_fadvise(file.as_raw_fd(), 0, 0, POSIX_FADV_DONTNEED) };
        assert_eq!(rc, 0, "posix_fadvise");
    }
}

fn median(values: &[f64]) -> f64 {
    percentile(values, 50.0)
}

fn percentile(values: &[f64], percent: f64) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((percent / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[rank]
}

/// Nanoseconds per call of `operation`, median of five runs of `count`.
fn per_call(count: u32, mut operation: impl FnMut()) -> f64 {
    let mut runs = Vec::new();
    for _ in 0..5 {
        let started = Instant::now();
        for _ in 0..count {
            operation();
        }
        runs.push(started.elapsed().as_nanos() as f64 / f64::from(count));
    }
    median(&runs)
}

/// The cipher work of one page, without SQLite: seal and open of the Rust
/// VFS (AES-256-GCM-SIV, random nonce), AES-256-GCM for comparison, the
/// frame header mask and the nonce draw.
pub fn micro() -> Json {
    const COUNT: u32 = 20_000;
    let cipher = PageCipher::new(&[0x41; 32], "bench", 1);
    let mut nonces = NoncePool::new();
    let mut page = vec![0x5au8; PAGE_SIZE];
    let seal = per_call(COUNT, || {
        cipher
            .seal(black_box(&mut page), Role::Main, 4096, &mut nonces)
            .expect("seal");
    });
    let mut sealed = vec![0x5au8; PAGE_SIZE];
    cipher
        .seal(&mut sealed, Role::Main, 4096, &mut nonces)
        .expect("seal");
    let copy = per_call(COUNT, || {
        page.copy_from_slice(black_box(&sealed));
    });
    let copy_and_open = per_call(COUNT, || {
        page.copy_from_slice(black_box(&sealed));
        cipher.open(&mut page, Role::Main, 4096).expect("open");
    });

    let gcm = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[0x41; 32]).expect("key"));
    let mut counter = 0u64;
    let mut payload = vec![0x5au8; PAYLOAD];
    let gcm_seal = per_call(COUNT, || {
        counter += 1;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        let tag = gcm
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from([0u8; 13]),
                &mut payload,
            )
            .expect("seal");
        black_box(&tag);
    });
    let mut gcm_sealed = vec![0x5au8; PAYLOAD];
    let gcm_tag = gcm
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key([0; 12]),
            Aad::from([0u8; 13]),
            &mut gcm_sealed,
        )
        .expect("seal");
    let gcm_copy_and_open = per_call(COUNT, || {
        payload.copy_from_slice(black_box(&gcm_sealed));
        gcm.open_in_place_separate_tag(
            Nonce::assume_unique_for_key([0; 12]),
            Aad::from([0u8; 13]),
            gcm_tag.as_ref(),
            &mut payload,
        )
        .expect("open");
    });
    let gcm_copy = per_call(COUNT, || {
        payload.copy_from_slice(black_box(&gcm_sealed));
    });

    let mut header = [7u8; WAL_FRAME_HEADER];
    let mask = per_call(COUNT, || {
        cipher.mask_frame_header(black_box(&mut header), 4152)
    });
    let mut nonce = [0u8; 12];
    let draw = per_call(COUNT, || rand::fill(black_box(&mut nonce)).expect("random"));
    let pooled = per_call(COUNT, || {
        black_box(nonces.take().expect("random"));
    });

    Json::obj()
        .with("unit", "ns per 4096-byte page (median of 5 runs)")
        .with("aes_256_gcm_siv_seal_with_pooled_nonce", seal)
        .with("aes_256_gcm_siv_open", copy_and_open - copy)
        .with("aes_256_gcm_seal_reference", gcm_seal)
        .with("aes_256_gcm_open_reference", gcm_copy_and_open - gcm_copy)
        .with("wal_frame_header_mask", mask)
        .with("nonce_draw_12_bytes", draw)
        .with("nonce_from_pool", pooled)
}

struct Measures {
    write_seconds: f64,
    write_pages: u64,
    scan_seconds: f64,
    scan_pages: u64,
    latency: Vec<(String, f64, f64)>,
}

fn time_query(
    proto: Proto,
    db: &Path,
    sql: &str,
    parameter: &rusqlite::types::Value,
    cold: bool,
) -> (f64, f64) {
    if cold {
        evict(db);
        evict(&sibling(db, "-wal"));
    }
    let started = Instant::now();
    let connection = proto.open(db, Key::A).expect("open");
    let opened = started.elapsed().as_secs_f64();
    let mut statement = connection.prepare(sql).expect("prepare");
    let mut rows = if sql.contains("?1") {
        statement.query([parameter]).expect("query")
    } else {
        statement.query([]).expect("query")
    };
    while rows.next().expect("step").is_some() {}
    (opened * 1e3, started.elapsed().as_secs_f64() * 1e3)
}

fn bench_proto(proto: Proto, root: &Path, messages: i64) -> rusqlite::Result<(Json, Measures)> {
    let directory = root.join(format!("bench-{}", proto.name()));
    if directory.exists() {
        std::fs::remove_dir_all(&directory).expect("clearing the bench directory");
    }
    std::fs::create_dir_all(&directory).expect("bench directory");
    let db = directory.join("bench.db");
    OBSERVER.reset(&[]);

    eprintln!("  {}: build {messages} messages", proto.name());
    let started = Instant::now();
    {
        let connection = proto.create(&db, Key::A, Journal::Wal)?;
        connection.execute_batch(data::SCHEMA)?;
        data::populate(&connection, 1, messages, 300, 500, 51)?;
        run(&connection, "PRAGMA wal_checkpoint(TRUNCATE)")?;
    }
    let build_seconds = started.elapsed().as_secs_f64();
    let build_counts = OBSERVER.counts();
    let database_bytes = std::fs::metadata(&db).expect("database").len();

    eprintln!("  {}: bulk write", proto.name());
    let (write_seconds, write_pages) = {
        let mut seconds = Vec::new();
        let mut pages = 0;
        for attempt in 0..5 {
            let bulk = directory.join(format!("bulk-{attempt}.db"));
            let connection = proto.create(&bulk, Key::A, Journal::Wal)?;
            run(&connection, "PRAGMA synchronous = OFF")?;
            connection.execute_batch("CREATE TABLE bulk(id INTEGER PRIMARY KEY, b BLOB)")?;
            OBSERVER.reset(&[]);
            let started = Instant::now();
            connection.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50000)
                 INSERT INTO bulk SELECT i, zeroblob(3500) FROM n",
            )?;
            run(&connection, "PRAGMA wal_checkpoint(TRUNCATE)")?;
            seconds.push(started.elapsed().as_secs_f64());
            let counts = OBSERVER.counts();
            pages =
                counts.page_writes[Kind::Main as usize] + counts.page_writes[Kind::Wal as usize];
            drop(connection);
            std::fs::remove_file(&bulk).expect("removing a bulk database");
        }
        (median(&seconds), pages)
    };

    eprintln!("  {}: scans", proto.name());
    let (scan_seconds, scan_pages) = {
        let connection = proto.open(&db, Key::A)?;
        run(&connection, "PRAGMA cache_size = -256")?;
        let mut seconds = Vec::new();
        let mut pages = Vec::new();
        for _ in 0..15 {
            OBSERVER.reset(&[]);
            let started = Instant::now();
            let total: i64 =
                connection.query_row("SELECT sum(length(body)) FROM messages", [], |row| {
                    row.get(0)
                })?;
            black_box(total);
            seconds.push(started.elapsed().as_secs_f64());
            pages.push(OBSERVER.counts().page_reads[Kind::Main as usize] as f64);
        }
        (median(&seconds), median(&pages) as u64)
    };

    eprintln!("  {}: latency", proto.name());
    let vocabulary = Vocabulary::new();
    let mut rng = Rng::new(61);
    let mut latency = Vec::new();
    let mut latency_json = Json::obj();
    let queries: [(&str, &str); 3] = [
        (
            "point_lookup",
            "SELECT subject, body FROM messages WHERE id = ?1",
        ),
        (
            "fts_search",
            "SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?1 LIMIT 20",
        ),
        (
            "mailbox_page",
            "SELECT id, subject FROM messages ORDER BY received DESC LIMIT 50",
        ),
    ];
    for (name, sql) in queries {
        let mut result = Json::obj();
        for cold in [true, false] {
            let mut totals = Vec::new();
            let mut opens = Vec::new();
            for repetition in 0..25 {
                let parameter = match name {
                    "point_lookup" => {
                        rusqlite::types::Value::Integer(1 + rng.below(messages as u64) as i64)
                    }
                    _ if repetition % 2 == 0 => {
                        rusqlite::types::Value::Text(COMMON_WORDS[repetition % 4].to_owned())
                    }
                    _ => rusqlite::types::Value::Text(vocabulary.word(&mut rng).to_owned()),
                };
                let (open, total) = time_query(proto, &db, sql, &parameter, cold);
                opens.push(open);
                totals.push(total);
            }
            let label = if cold { "cold" } else { "warm" };
            result.set(
                label,
                Json::obj()
                    .with("open_ms_median", median(&opens))
                    .with("total_ms_median", median(&totals))
                    .with("total_ms_p90", percentile(&totals, 90.0)),
            );
            latency.push((
                format!("{name}_{label}"),
                median(&totals),
                percentile(&totals, 90.0),
            ));
        }
        latency_json.set(name, result);
    }

    let json = Json::obj()
        .with("messages", messages as u64)
        .with("database_bytes", database_bytes)
        .with("build_seconds", build_seconds)
        .with(
            "build_page_writes",
            build_counts.page_writes[Kind::Main as usize]
                + build_counts.page_writes[Kind::Wal as usize],
        )
        .with("bulk_write_seconds_median", write_seconds)
        .with("bulk_write_pages", write_pages)
        .with("scan_seconds_median", scan_seconds)
        .with("scan_page_reads", scan_pages)
        .with("latency", latency_json);
    Ok((
        json,
        Measures {
            write_seconds,
            write_pages,
            scan_seconds,
            scan_pages,
            latency,
        },
    ))
}

pub fn run_bench(root: &Path, messages: i64) -> Json {
    let baseline = Proto::Plain;
    let encrypted = Proto::encrypted();
    eprintln!("bench: micro");
    let mut result = Json::obj().with("page_cipher_micro", micro());
    let (base_json, base) = bench_proto(baseline, root, messages).expect("baseline bench");
    let (enc_json, enc) = bench_proto(encrypted, root, messages).expect("encrypted bench");
    let per_page = |enc_seconds: f64, base_seconds: f64, pages: u64| {
        (enc_seconds - base_seconds) * 1e9 / pages as f64
    };
    let mut latency = Json::obj();
    for ((name, enc_median, enc_p90), (_, base_median, base_p90)) in
        enc.latency.iter().zip(&base.latency)
    {
        latency.set(
            name,
            Json::obj()
                .with("baseline_ms_median", *base_median)
                .with("encrypted_ms_median", *enc_median)
                .with("added_ms_median", enc_median - base_median)
                .with("baseline_ms_p90", *base_p90)
                .with("encrypted_ms_p90", *enc_p90),
        );
    }
    let overhead = Json::obj()
        .with(
            "write_ns_per_page_added",
            per_page(enc.write_seconds, base.write_seconds, enc.write_pages),
        )
        .with(
            "read_ns_per_page_added",
            per_page(enc.scan_seconds, base.scan_seconds, enc.scan_pages),
        )
        .with("latency", latency);
    result.set("baseline", baseline.name());
    result.set("encrypted", encrypted.name());
    result.set(baseline.name(), base_json);
    result.set(encrypted.name(), enc_json);
    result.set("overhead", overhead);
    result
}
