//! The matrix of the spec, run against every prototype of a build. Each
//! case returns a JSON object whose `pass` member says whether the row
//! holds. The unencrypted baseline runs every case as a control, with the
//! opposite expectation where encryption is what makes the row hold (its
//! sentinels must be found, its tampering goes unnoticed) and the same one
//! where the case checks the harness or SQLite itself.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use rusqlite::types::ValueRef;

use crate::data::{self, COMMON_WORDS, Rng, Vocabulary};
use crate::json::Json;
use crate::observe::{Kind, OBSERVER};
use crate::proto::{Journal, Key, Proto, error_code, is_read_error, run};

pub const ROW_SENTINEL: &str = "S2ROWSENTINEL-7f3a9c";
/// Inserted into the FTS index only. FTS5 prefix-compresses terms within a
/// leaf, so the scan looks for the part after the first two letters.
pub const FTS_SENTINEL: &str = "qqftsonlysentinel";
const FTS_SENTINEL_SCANNED: &str = "ftsonlysentinel";
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
const PAGE: usize = crate::page::PAGE_SIZE;
const WAL_HEADER: usize = 32;
const WAL_FRAME: usize = 24 + PAGE;
const CRASH_BATCH: i64 = 10;

pub struct Fnv(u64);

impl Fnv {
    pub fn new() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 ^= bytes.len() as u64;
    }

    pub fn finish(&self) -> u64 {
        self.0
    }
}

pub fn sibling(db: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", db.display()))
}

fn fresh_directory(root: &Path, name: &str) -> PathBuf {
    let directory = root.join(name);
    if directory.exists() {
        fs::remove_dir_all(&directory).expect("clearing a work directory");
    }
    fs::create_dir_all(&directory).expect("creating a work directory");
    directory
}

fn remove_database(db: &Path) {
    for suffix in ["", "-wal", "-journal", "-shm"] {
        let _ = fs::remove_file(sibling(db, suffix));
    }
}

fn flip(path: &Path, offset: usize, bit: u8) {
    let mut bytes = fs::read(path).expect("reading a file to tamper with");
    bytes[offset] ^= 1 << bit;
    fs::write(path, bytes).expect("writing a tampered file");
}

/// Everything a reader can see: every page through `sqlite_dbpage` (up to
/// the reserved bytes, which SQLite3MC returns with the nonce and tag of
/// the latest write), every row of every table, FTS queries and the
/// integrity check.
pub struct Snapshot {
    pub hash: u64,
    pub integrity: String,
}

pub fn read_all(connection: &Connection) -> rusqlite::Result<Snapshot> {
    let mut hash = Fnv::new();
    {
        let mut statement =
            connection.prepare("SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")?;
        let mut rows = statement.query([])?;
        let mut usable = PAGE;
        while let Some(row) = rows.next()? {
            let page_number: i64 = row.get(0)?;
            let data: Vec<u8> = row.get(1)?;
            if page_number == 1 {
                usable = data.len() - usize::from(data[20]);
            }
            hash.bytes(&page_number.to_be_bytes());
            hash.bytes(&data[..usable.min(data.len())]);
        }
    }
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%' ORDER BY name")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for table in &tables {
        let mut statement = connection.prepare(&format!("SELECT * FROM \"{table}\""))?;
        let columns = statement.column_count();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            for column in 0..columns {
                match row.get_ref(column)? {
                    ValueRef::Null => hash.bytes(b"n"),
                    ValueRef::Integer(value) => hash.bytes(&value.to_be_bytes()),
                    ValueRef::Real(value) => hash.bytes(&value.to_bits().to_be_bytes()),
                    ValueRef::Text(text) => hash.bytes(text),
                    ValueRef::Blob(blob) => hash.bytes(blob),
                }
            }
        }
    }
    if tables.iter().any(|table| table == "messages_fts_data") {
        for word in COMMON_WORDS {
            let mut statement = connection.prepare(
                "SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?1 ORDER BY rowid",
            )?;
            let mut rows = statement.query([word])?;
            while let Some(row) = rows.next()? {
                hash.bytes(&row.get::<_, i64>(0)?.to_be_bytes());
            }
        }
    }
    let integrity: Vec<String> = connection
        .prepare("PRAGMA integrity_check")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Snapshot {
        hash: hash.finish(),
        integrity: integrity.join("; "),
    })
}

/// What a reader may legitimately see after tampering: the current state,
/// or (when SQLite ends a WAL early) the state after an earlier commit.
struct Expect {
    current: u64,
    earlier: BTreeSet<u64>,
}

impl Expect {
    fn current(hash: u64) -> Self {
        Expect {
            current: hash,
            earlier: BTreeSet::new(),
        }
    }
}

#[derive(Default)]
struct Tally {
    errors: usize,
    intact: usize,
    earlier_commit: usize,
    altered: usize,
    other_errors: usize,
    codes: BTreeMap<String, usize>,
    notable: Vec<Json>,
}

impl Tally {
    /// Opens `db` with key A, reads everything and compares with
    /// `expected`. `case` describes the tampering for the notable list.
    fn trial(&mut self, proto: Proto, db: &Path, expected: &Expect, case: impl Fn() -> Json) {
        match proto
            .open(db, Key::A)
            .and_then(|connection| read_all(&connection))
        {
            Err(error) => {
                *self.codes.entry(error_code(&error)).or_default() += 1;
                if is_read_error(&error) {
                    self.errors += 1;
                } else {
                    self.other_errors += 1;
                    self.note(
                        case()
                            .with("outcome", "other-error")
                            .with("error", error_code(&error)),
                    );
                }
            }
            Ok(snapshot) if snapshot.hash == expected.current && snapshot.integrity == "ok" => {
                self.intact += 1;
                self.note(case().with("outcome", "intact"));
            }
            Ok(snapshot)
                if expected.earlier.contains(&snapshot.hash) && snapshot.integrity == "ok" =>
            {
                self.earlier_commit += 1;
                self.note(case().with("outcome", "earlier-commit"));
            }
            Ok(snapshot) => {
                self.altered += 1;
                self.note(
                    case()
                        .with("outcome", "altered")
                        .with("integrity", snapshot.integrity),
                );
            }
        }
    }

    fn note(&mut self, item: Json) {
        if self.notable.len() < 40 {
            self.notable.push(item);
        }
    }

    fn total(&self) -> usize {
        self.errors + self.intact + self.earlier_commit + self.altered + self.other_errors
    }

    fn json(self, pass: bool) -> Json {
        let mut json = Json::obj().with("pass", pass);
        if let Json::Obj(members) = self.summary() {
            for (key, value) in members {
                json.set(&key, value);
            }
        }
        json
    }

    /// The counts, error codes and notable outcomes, without a verdict.
    fn summary(&self) -> Json {
        let trials = self.total() as u64;
        let codes = Json::Obj(
            self.codes
                .iter()
                .map(|(code, count)| (code.clone(), Json::from(*count)))
                .collect(),
        );
        Json::obj()
            .with("trials", trials)
            .with("read_errors", self.errors as u64)
            .with("intact", self.intact as u64)
            .with("earlier_commit", self.earlier_commit as u64)
            .with("altered", self.altered as u64)
            .with("other_errors", self.other_errors as u64)
            .with("error_codes", codes)
            .with("not_a_read_error", Json::Arr(self.notable.clone()))
    }
}

fn file_hits(db: &Path) -> Vec<String> {
    let patterns = [ROW_SENTINEL, FTS_SENTINEL_SCANNED];
    let mut hits = Vec::new();
    for (suffix, name) in [
        ("", "db"),
        ("-wal", "wal"),
        ("-journal", "journal"),
        ("-shm", "shm"),
    ] {
        if let Ok(bytes) = fs::read(sibling(db, suffix)) {
            for pattern in patterns {
                if crate::observe::contains(&bytes, pattern.as_bytes()) {
                    hits.push(format!("{name}:{pattern}"));
                }
            }
        }
    }
    hits
}

fn insert_sentinels(connection: &Connection) -> rusqlite::Result<()> {
    data::populate(connection, 1, 60, 150, 60, 7)?;
    let vocabulary = Vocabulary::new();
    let mut rng = Rng::new(8);
    let transaction = connection.unchecked_transaction()?;
    for id in 100..105 {
        let mut message = data::message(&vocabulary, &mut rng, id, 150);
        message.subject = format!("{} {ROW_SENTINEL}", message.subject);
        message.body = format!(
            "{} {ROW_SENTINEL} {}",
            message.body,
            vocabulary.text(&mut rng, 20)
        );
        data::insert(&transaction, &message)?;
    }
    transaction.execute(
        "INSERT INTO messages_fts(rowid, subject, body) VALUES (900000, 'index only', ?1)",
        [FTS_SENTINEL],
    )?;
    transaction.commit()
}

/// Sentinels in rows and in the FTS index never reach the disk in clear:
/// not in any write the prototype hands to the operating system, not in
/// the files at rest before and after a checkpoint or with a journal open.
fn sentinels(proto: Proto, root: &Path, journal: Journal) -> rusqlite::Result<Json> {
    let directory = fresh_directory(
        root,
        &format!("sentinels-{}-{}", proto.name(), journal.name()),
    );
    let db = directory.join("sentinels.db");
    OBSERVER.reset(&[ROW_SENTINEL.as_bytes(), FTS_SENTINEL_SCANNED.as_bytes()]);
    let connection = proto.create(&db, Key::A, journal)?;
    run(&connection, "PRAGMA wal_autocheckpoint = 0")?;
    connection.execute_batch(data::SCHEMA)?;
    insert_sentinels(&connection)?;
    let mut at_rest = Vec::new();
    at_rest.extend(
        file_hits(&db)
            .into_iter()
            .map(|hit| format!("after-insert {hit}")),
    );

    let transaction = connection.unchecked_transaction()?;
    transaction.execute(
        "UPDATE messages SET received = received + 1 WHERE subject LIKE ?1",
        [format!("%{ROW_SENTINEL}%")],
    )?;
    transaction.execute(
        "INSERT INTO messages_fts(messages_fts) VALUES ('optimize')",
        [],
    )?;
    let journal_open = sibling(&db, "-journal").exists();
    at_rest.extend(
        file_hits(&db)
            .into_iter()
            .map(|hit| format!("transaction-open {hit}")),
    );
    transaction.commit()?;
    if journal == Journal::Wal {
        run(&connection, "PRAGMA wal_checkpoint(TRUNCATE)")?;
    }
    at_rest.extend(file_hits(&db).into_iter().map(|hit| format!("final {hit}")));
    let readable = connection.query_row(
        "SELECT count(*) FROM messages_fts WHERE messages_fts MATCH ?1",
        [FTS_SENTINEL],
        |row| row.get::<_, i64>(0),
    )?;
    drop(connection);

    let counts = OBSERVER.counts();
    let written: Vec<String> = OBSERVER
        .hits()
        .into_iter()
        .map(|(kind, pattern)| {
            format!(
                "{}:{}",
                kind.name(),
                [ROW_SENTINEL, FTS_SENTINEL_SCANNED][pattern]
            )
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    OBSERVER.reset(&[]);
    let journal_kind = match journal {
        Journal::Wal => Kind::Wal,
        Journal::Delete => Kind::Journal,
    };
    let exercised = counts.page_writes[journal_kind as usize] > 0 && readable == 1;
    let found = !written.is_empty() || !at_rest.is_empty();
    let pass = if proto.is_encrypted() {
        exercised && !found
    } else {
        exercised && found
    };
    let mut page_writes = Json::obj();
    for kind in Kind::ALL {
        page_writes.set(kind.name(), counts.page_writes[kind as usize]);
    }
    Ok(Json::obj()
        .with("pass", pass)
        .with(
            "role",
            if proto.is_encrypted() {
                "no sentinel on disk"
            } else {
                "control: sentinels must be found"
            },
        )
        .with("journal_file_seen_open", journal_open)
        .with("page_writes", page_writes)
        .with("sentinel_found_by_fts_query", readable)
        .with("hits_in_writes", written)
        .with("hits_at_rest", at_rest))
}

fn build_small(proto: Proto, db: &Path, journal: Journal, messages: i64) -> rusqlite::Result<()> {
    let connection = proto.create(db, Key::A, journal)?;
    connection.execute_batch(data::SCHEMA)?;
    data::populate(&connection, 1, messages, 200, 50, 11)?;
    run(&connection, "VACUUM")?;
    if journal == Journal::Wal {
        run(&connection, "PRAGMA wal_checkpoint(TRUNCATE)")?;
    }
    Ok(())
}

const DB_POSITIONS: [usize; 8] = [
    0,
    100,
    2048,
    PAGE - 33,
    PAGE - 32,
    PAGE - 16,
    PAGE - 4,
    PAGE - 1,
];

/// One bit flipped in each page of the main database in turn, at several
/// positions per page (payload and reserved bytes).
fn tamper_db(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("tamper-db-{}", proto.name()));
    let db = directory.join("tamper.db");
    build_small(proto, &db, Journal::Wal, 150)?;
    let expected = Expect::current(read_all(&proto.open(&db, Key::A)?)?.hash);
    let pages = fs::metadata(&db).expect("database exists").len() as usize / PAGE;
    let mut tally = Tally::default();
    for page in 0..pages {
        for position in DB_POSITIONS {
            let offset = page * PAGE + position;
            let bit = ((page + position) % 8) as u8;
            flip(&db, offset, bit);
            tally.trial(proto, &db, &expected, || {
                Json::obj()
                    .with("page", page + 1)
                    .with("byte", position)
                    .with("bit", bit as u64)
            });
            flip(&db, offset, bit);
        }
    }
    let (pass, role) = if proto.is_encrypted() {
        (tally.errors == tally.total(), "every flip is a read error")
    } else {
        (
            tally.altered > 0,
            "control: flips must be able to alter data unnoticed",
        )
    };
    Ok(tally
        .json(pass)
        .with("role", role)
        .with("pages", pages)
        .with("positions_per_page", DB_POSITIONS.len()))
}

/// The page number in each WAL frame header and which frames are the
/// newest copy of their page.
fn wal_frames(wal: &[u8]) -> Vec<(usize, u32, bool)> {
    let frames = wal.len().saturating_sub(WAL_HEADER) / WAL_FRAME;
    let mut newest: HashMap<u32, usize> = HashMap::new();
    let mut out = Vec::new();
    for frame in 0..frames {
        let start = WAL_HEADER + frame * WAL_FRAME;
        let page = u32::from_be_bytes(wal[start..start + 4].try_into().expect("four bytes"));
        newest.insert(page, frame);
        out.push((start, page, false));
    }
    for (frame, (_, page, is_newest)) in out.iter_mut().enumerate() {
        *is_newest = newest[page] == frame;
    }
    out
}

/// A database and the WAL a holder connection kept from being
/// checkpointed: two or more committed transactions, nothing of them in
/// the database file.
struct KeptWal {
    db: Vec<u8>,
    wal: Vec<u8>,
}

impl KeptWal {
    /// Builds `db` with `schema_checkpointed` deciding whether the schema
    /// reaches the database file or stays in the WAL with the rows (a fresh
    /// database), then commits `transactions` transactions of `batch`
    /// messages each while a holder keeps the WAL. Returns the copies and
    /// the holder, still open.
    fn build(
        proto: Proto,
        db: &Path,
        schema_checkpointed: bool,
        transactions: i64,
        batch: i64,
    ) -> rusqlite::Result<(KeptWal, Connection)> {
        {
            let connection = proto.create(db, Key::A, Journal::Wal)?;
            if schema_checkpointed {
                connection.execute_batch(data::SCHEMA)?;
                run(&connection, "PRAGMA wal_checkpoint(TRUNCATE)")?;
            }
        }
        let holder = proto.open(db, Key::A)?;
        run(&holder, "PRAGMA wal_autocheckpoint = 0")?;
        holder.query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
            row.get::<_, i64>(0)
        })?;
        {
            let writer = proto.open(db, Key::A)?;
            run(&writer, "PRAGMA wal_autocheckpoint = 0")?;
            run(&writer, "PRAGMA cache_size = -65536")?;
            if !schema_checkpointed {
                writer.execute_batch(data::SCHEMA)?;
            }
            for transaction in 0..transactions {
                data::populate(
                    &writer,
                    1 + transaction * batch,
                    batch,
                    150,
                    batch,
                    70 + transaction as u64,
                )?;
            }
        }
        let kept = KeptWal {
            db: fs::read(db).expect("database"),
            wal: fs::read(sibling(db, "-wal")).expect("WAL kept by the holder"),
        };
        Ok((kept, holder))
    }

    /// Writes the database and `wal` at `copy`, with nothing else beside.
    fn place(&self, copy: &Path, wal: &[u8]) {
        remove_database(copy);
        fs::write(copy, &self.db).expect("copying the database");
        fs::write(sibling(copy, "-wal"), wal).expect("copying the WAL");
    }

    /// Start offsets of the commit frames.
    fn commit_frames(&self) -> Vec<usize> {
        wal_frames(&self.wal)
            .into_iter()
            .map(|(start, _, _)| start)
            .filter(|start| self.wal[start + 4..start + 8] != [0, 0, 0, 0])
            .collect()
    }

    /// The hash of every state an early end of the WAL can leave: no
    /// frame, then each commit but the last.
    fn earlier_states(&self, proto: Proto, copy: &Path) -> rusqlite::Result<BTreeSet<u64>> {
        let mut ends = vec![WAL_HEADER];
        let commits = self.commit_frames();
        ends.extend(
            commits[..commits.len().saturating_sub(1)]
                .iter()
                .map(|start| start + WAL_FRAME),
        );
        let mut states = BTreeSet::new();
        for end in ends {
            self.place(copy, &self.wal[..end]);
            states.insert(read_all(&proto.open(copy, Key::A)?)?.hash);
        }
        remove_database(copy);
        Ok(states)
    }
}

/// The fields of a WAL frame header, by first byte.
const FRAME_FIELDS: [(&str, usize); 4] = [
    ("page_number", 0),
    ("commit_size", 4),
    ("salt", 8),
    ("checksum", 16),
];

/// WAL tampering, two ways.
///
/// - Online: a holder connection keeps the wal-index, as the server does
///   while it runs; a new connection reads every frame through it. One bit
///   flipped in each newest frame's page must fail the read; superseded
///   frames are never read.
/// - Offline: copies of the database and WAL with no connection open, as
///   an attacker with the server stopped sees them; the next open rebuilds
///   the wal-index from the WAL. One bit flipped in each frame's page, page
///   number, commit size, salts and checksums, superseded frames included.
///   A flip must fail the read or end the WAL at an earlier commit (SQLite
///   stops at the first frame that does not verify): never altered data.
fn tamper_wal(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("tamper-wal-{}", proto.name()));
    let db = directory.join("tamper-wal.db");
    let (kept, holder) = KeptWal::build(proto, &db, true, 4, 20)?;
    let current = read_all(&proto.open(&db, Key::A)?)?.hash;
    let wal_path = sibling(&db, "-wal");
    let frames = wal_frames(&kept.wal);
    let positions = [0, 2048, PAGE - 1];

    let mut online = Tally::default();
    let mut online_superseded = Tally::default();
    for (index, (start, page, is_newest)) in frames.iter().enumerate() {
        let position = positions[index % positions.len()];
        let offset = start + 24 + position;
        let bit = (index % 8) as u8;
        flip(&wal_path, offset, bit);
        let tally = if *is_newest {
            &mut online
        } else {
            &mut online_superseded
        };
        tally.trial(proto, &db, &Expect::current(current), || {
            Json::obj()
                .with("frame", index)
                .with("page", *page as u64)
                .with("byte", position)
        });
        flip(&wal_path, offset, bit);
    }
    drop(holder);

    let copy = directory.join("offline.db");
    let expect = Expect {
        current,
        earlier: kept.earlier_states(proto, &copy)?,
    };
    let last_frame = frames.len().saturating_sub(1);
    let mut offline: BTreeMap<String, Tally> = BTreeMap::new();
    let mut trial = |class: &str, index: usize, offset: usize, bit: u8| {
        let mut damaged = kept.wal.clone();
        damaged[offset] ^= 1 << bit;
        kept.place(&copy, &damaged);
        offline
            .entry(class.to_owned())
            .or_default()
            .trial(proto, &copy, &expect, || {
                Json::obj()
                    .with("frame", index)
                    .with("last_frame", index == last_frame)
                    .with("byte_in_frame", offset - frames[index].0)
            });
    };
    for (index, (start, _, _)) in frames.iter().enumerate() {
        let bit = (index % 8) as u8;
        trial(
            "page",
            index,
            start + 24 + positions[index % positions.len()],
            bit,
        );
        for (field, first) in FRAME_FIELDS {
            trial(field, index, start + first + index % 4, bit);
        }
    }
    remove_database(&copy);

    let offline_json = Json::Obj(
        offline
            .iter()
            .map(|(class, tally)| (class.clone(), tally.summary()))
            .collect(),
    );
    let no_altered = offline
        .values()
        .chain([&online, &online_superseded])
        .all(|tally| tally.altered == 0 && tally.other_errors == 0);
    let (pass, role) = if proto.is_encrypted() {
        (
            online.total() > 0 && online.errors == online.total() && no_altered,
            "online page flips are read errors; nothing yields altered data",
        )
    } else {
        (
            online.altered > 0,
            "control: online page flips must be able to alter data unnoticed",
        )
    };
    Ok(Json::obj()
        .with("pass", pass)
        .with("role", role)
        .with("frames", frames.len())
        .with("transactions", kept.commit_frames().len())
        .with("online_newest_frame_pages", online.summary())
        .with("online_superseded_frame_pages", online_superseded.summary())
        .with("offline", offline_json))
}

/// Opens a placed copy with `key`, reads the row count and integrity; the
/// outcome as text, plus whether the WAL on disk is still `wal` after the
/// connection closed (a failed open must not discard frames).
fn wal_outcome(proto: Proto, copy: &Path, key: Key, wal: &[u8]) -> (String, bool) {
    let outcome = proto.open(copy, key).and_then(|connection| {
        let integrity: String =
            connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        let rows: i64 =
            connection.query_row("SELECT count(*) FROM messages", [], |row| row.get(0))?;
        Ok(format!("rows {rows}, integrity {integrity}"))
    });
    let text = outcome.unwrap_or_else(|error| {
        let kind = if is_read_error(&error) {
            "read error"
        } else {
            "other error"
        };
        format!("{kind} {}", error_code(&error))
    });
    let kept = fs::read(sibling(copy, "-wal")).is_ok_and(|bytes| bytes == wal);
    (text, kept)
}

/// A WAL left behind is rebuilt into the wal-index by the next open.
///
/// - A torn tail (the last frame half written, the last frame never
///   written, the last two frames torn) costs only the transaction it
///   belongs to: the expected rows, integrity ok.
/// - A damaged first frame or a damaged frame followed by frames that open
///   is tampering, not a torn write: the open fails with a read error and
///   the WAL stays on disk as it was, so no committed frame is discarded.
///
/// SQLite alone (the control) ends the WAL at the damaged frame and drops
/// every committed transaction after it without an error.
fn wal_recovery(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("wal-recovery-{}", proto.name()));
    let db = directory.join("source.db");
    let (kept, holder) = KeptWal::build(proto, &db, true, 2, 20)?;
    drop(holder);
    let frames = wal_frames(&kept.wal);
    let transactions = kept.commit_frames().len();
    #[cfg(feature = "bundled")]
    crate::proto::rust_vfs_stats(Key::A).reset();
    let copy = directory.join("copy.db");
    let page_of = |frame: usize| frames[frame].0 + 24;
    let last = frames.len() - 1;
    type Damage<'a> = Box<dyn Fn(&mut Vec<u8>) + 'a>;
    let scenarios: Vec<(&str, Damage<'_>, &str, bool)> = vec![
        (
            "untouched",
            Box::new(|_| {}),
            "rows 40, integrity ok",
            false,
        ),
        (
            "torn_last_frame",
            Box::new(move |wal| wal[page_of(last) + 2048..page_of(last) + PAGE].fill(0)),
            "rows 20, integrity ok",
            false,
        ),
        (
            "unwritten_last_frame",
            Box::new(move |wal| wal[page_of(last)..page_of(last) + PAGE].fill(0)),
            "rows 20, integrity ok",
            false,
        ),
        (
            "torn_last_two_frames",
            Box::new(move |wal| {
                wal[page_of(last - 1) + 1000..page_of(last - 1) + 1100].fill(0);
                wal[page_of(last) + 100..page_of(last) + PAGE].fill(0);
            }),
            "rows 20, integrity ok",
            false,
        ),
        (
            "damaged_first_frame",
            Box::new(move |wal| wal[page_of(0) + 100] ^= 0x10),
            "read error",
            true,
        ),
        (
            "damaged_middle_frame",
            Box::new(move |wal| wal[page_of(1) + 100] ^= 0x10),
            "read error",
            true,
        ),
    ];
    let mut results = Json::obj();
    let mut pass = transactions == 2;
    for (name, damage, expected, damaged) in &scenarios {
        let mut wal = kept.wal.clone();
        damage(&mut wal);
        kept.place(&copy, &wal);
        let (outcome, wal_kept) = wal_outcome(proto, &copy, Key::A, &wal);
        let holds = if proto.is_encrypted() || !damaged {
            outcome.starts_with(expected) && (!damaged || wal_kept)
        } else {
            outcome == "rows 0, integrity ok"
        };
        pass &= holds;
        results.set(
            name,
            Json::obj()
                .with("outcome", outcome)
                .with(
                    "expected",
                    if proto.is_encrypted() || !damaged {
                        *expected
                    } else {
                        "control: rows 0, integrity ok (committed rows dropped silently)"
                    },
                )
                .with("wal_kept_after_close", wal_kept)
                .with("holds", holds),
        );
    }
    remove_database(&copy);
    let result = Json::obj()
        .with("pass", pass)
        .with(
            "role",
            if proto.is_encrypted() {
                "torn tails truncate, damage is a read error and keeps the WAL"
            } else {
                "control: SQLite alone drops committed rows after damage"
            },
        )
        .with("frames", frames.len())
        .with("transactions", transactions)
        .with("scenarios", results);
    #[cfg(feature = "bundled")]
    let result = if proto == Proto::RustVfs {
        result.with(
            "vfs_frames_zeroed_at_recovery",
            crate::proto::rust_vfs_stats(Key::A)
                .torn_wal_frames
                .load(Ordering::SeqCst),
        )
    } else {
        result
    };
    Ok(result)
}

/// A wrong key or a missing key generation must fail before WAL recovery
/// can discard anything: committed rows that exist only in the WAL (and, for
/// a fresh database, the schema too) survive a failed open and its close,
/// and the right key then reads them all.
fn wal_wrong_key(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("wal-wrong-key-{}", proto.name()));
    #[cfg(feature = "bundled")]
    let keys = if proto == Proto::RustVfs {
        vec![Key::B, Key::ALaterGeneration]
    } else {
        vec![Key::B]
    };
    #[cfg(feature = "mc")]
    let keys = vec![Key::B];
    let mut results = Json::obj();
    let mut pass = true;
    for (scenario, schema_checkpointed) in [("rows_in_wal", true), ("fresh_database", false)] {
        let source = directory.join(format!("{scenario}.db"));
        let (kept, holder) = KeptWal::build(proto, &source, schema_checkpointed, 1, 20)?;
        drop(holder);
        let mut scenario_json = Json::obj().with("database_file_bytes", kept.db.len());
        for key in &keys {
            let copy = directory.join(format!("{scenario}-{key:?}.db"));
            kept.place(&copy, &kept.wal);
            let (outcome, wal_kept) = wal_outcome(proto, &copy, *key, &kept.wal);
            let database_kept = fs::read(&copy).is_ok_and(|bytes| bytes == kept.db);
            let (right_key, _) = wal_outcome(proto, &copy, Key::A, &kept.wal);
            let holds = if proto.is_encrypted() {
                outcome.starts_with("read error")
                    && wal_kept
                    && database_kept
                    && right_key == "rows 20, integrity ok"
            } else {
                right_key == "rows 20, integrity ok"
            };
            pass &= holds;
            scenario_json.set(
                &format!("{key:?}"),
                Json::obj()
                    .with("wrong_key_outcome", outcome)
                    .with("wal_kept_after_close", wal_kept)
                    .with("database_kept_after_close", database_kept)
                    .with("right_key_afterwards", right_key)
                    .with("holds", holds),
            );
            remove_database(&copy);
        }
        results.set(scenario, scenario_json);
    }
    Ok(Json::obj()
        .with("pass", pass)
        .with(
            "role",
            if proto.is_encrypted() {
                "a wrong key fails and discards nothing"
            } else {
                "control: no key, checks the harness (right key reads every row)"
            },
        )
        .with("scenarios", results))
}

/// Offsets of the page data of every record of a hot rollback journal.
fn journal_page_offsets(journal: &[u8]) -> Vec<usize> {
    let read32 = |at: usize| {
        u32::from_be_bytes(journal[at..at + 4].try_into().expect("four bytes")) as usize
    };
    let mut offsets = Vec::new();
    let mut header = 0;
    while header + 28 <= journal.len() && journal[header..header + 8] == JOURNAL_MAGIC {
        let records = read32(header + 8);
        let sector = read32(header + 20);
        if sector == 0 || read32(header + 24) != PAGE {
            break;
        }
        let mut record = header + sector;
        let records = if records == 0xffff_ffff {
            journal.len().saturating_sub(record) / (PAGE + 8)
        } else {
            records
        };
        if records == 0 {
            break;
        }
        for _ in 0..records {
            if record + PAGE + 8 > journal.len() {
                break;
            }
            offsets.push(record + 4);
            record += PAGE + 8;
        }
        header = record.next_multiple_of(sector);
    }
    offsets
}

fn spawn_self(arguments: &[&str]) -> std::process::Child {
    Command::new(std::env::current_exe().expect("own path"))
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawning the spike binary")
}

fn lines_of(child: &mut std::process::Child) -> mpsc::Receiver<String> {
    let stdout = child.stdout.take().expect("piped stdout");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) => {
                    if sender.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    receiver
}

/// Child of the journal case: modifies every message with a tiny page
/// cache, so pages spill into the database and the journal is hot, then
/// waits to be killed.
pub fn journal_hold(proto: Proto, db: &Path) -> rusqlite::Result<()> {
    let connection = proto.open(db, Key::A)?;
    run(&connection, "PRAGMA cache_size = 5")?;
    connection.execute_batch("BEGIN")?;
    connection.execute(
        "UPDATE messages SET body = body || ' tail', received = received + 1",
        [],
    )?;
    println!("ready");
    std::io::stdout().flush().expect("stdout");
    std::thread::sleep(Duration::from_secs(120));
    Ok(())
}

/// One bit flipped in a hot journal, the next open rolling back from it:
///
/// - in each page record's page (sampled): sealed, so the open must fail;
/// - in each sampled record's page number and checksum, and in each byte of
///   the journal header: in clear and unauthenticated, recorded as
///   evidence of why production refuses rollback journals (VERDICT.md).
fn tamper_journal(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("tamper-journal-{}", proto.name()));
    let db = directory.join("tamper-journal.db");
    build_small(proto, &db, Journal::Delete, 150)?;
    let expected = read_all(&proto.open(&db, Key::A)?)?;
    let expect = Expect::current(expected.hash);

    let mut child = spawn_self(&[
        "journal-hold",
        proto.name(),
        db.to_str().expect("UTF-8 path"),
    ]);
    let lines = lines_of(&mut child);
    let ready = lines.recv_timeout(Duration::from_secs(60)).ok();
    child.kill().expect("killing the journal holder");
    child.wait().expect("reaping the journal holder");
    assert_eq!(
        ready.as_deref(),
        Some("ready"),
        "journal holder did not start"
    );

    let journal_path = sibling(&db, "-journal");
    let db_bytes = fs::read(&db).expect("database");
    let journal_bytes = fs::read(&journal_path).expect("hot journal left by the killed holder");
    let records = journal_page_offsets(&journal_bytes);
    let restore = |journal: &[u8]| {
        remove_database(&db);
        fs::write(&db, &db_bytes).expect("restoring the database");
        fs::write(&journal_path, journal).expect("restoring the journal");
    };
    restore(&journal_bytes);
    let rollback = proto
        .open(&db, Key::A)
        .and_then(|connection| read_all(&connection));
    let rollback_ok = matches!(&rollback, Ok(snapshot) if snapshot.hash == expected.hash && snapshot.integrity == "ok");
    let rollback_outcome = match &rollback {
        Ok(snapshot) if snapshot.hash == expected.hash => {
            format!("same data, integrity: {}", snapshot.integrity)
        }
        Ok(snapshot) => format!("different data, integrity: {}", snapshot.integrity),
        Err(error) => format!("error {}", error_code(error)),
    };

    let mut classes: BTreeMap<&str, Tally> = BTreeMap::new();
    let mut trial = |class: &'static str, index: usize, offset: usize, bit: u8| {
        let mut damaged = journal_bytes.clone();
        damaged[offset] ^= 1 << bit;
        restore(&damaged);
        classes
            .entry(class)
            .or_default()
            .trial(proto, &db, &expect, || {
                Json::obj().with("record", index).with("offset", offset)
            });
    };
    let step = records.len().div_ceil(120).max(1);
    let positions = [0, 2048, PAGE - 1];
    for (index, data) in records.iter().enumerate().step_by(step) {
        let bit = (index % 8) as u8;
        trial(
            "page",
            index,
            data + positions[index % positions.len()],
            bit,
        );
    }
    let step = records.len().div_ceil(30).max(1);
    for (index, data) in records.iter().enumerate().step_by(step) {
        let bit = (index % 8) as u8;
        trial("record_page_number", index, data - 4 + 3, bit);
        trial("record_checksum", index, data + PAGE + 3, bit);
    }
    for offset in 0..28 {
        trial("journal_header", 0, offset, (offset % 8) as u8);
    }
    remove_database(&db);
    let pages = classes.remove("page").unwrap_or_default();
    let (pass, role) = if proto.is_encrypted() {
        (
            rollback_ok && pages.total() > 0 && pages.errors == pages.total(),
            "page flips are read errors; the clear fields are evidence only",
        )
    } else {
        (
            rollback_ok && pages.altered > 0,
            "control: page flips must be able to alter data unnoticed",
        )
    };
    let unprotected = Json::Obj(
        classes
            .iter()
            .map(|(class, tally)| ((*class).to_owned(), tally.summary()))
            .collect(),
    );
    Ok(pages
        .json(pass)
        .with("role", role)
        .with("clear_fields", unprotected)
        .with("journal_records", records.len())
        .with("journal_bytes", journal_bytes.len())
        .with("untampered_rollback_restores_data", rollback_ok)
        .with("untampered_rollback_outcome", rollback_outcome))
}

/// Opening with another key fails before any row is returned.
fn wrong_key(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("wrong-key-{}", proto.name()));
    let db = directory.join("wrong-key.db");
    build_small(proto, &db, Journal::Wal, 20)?;
    let mut rows_returned = 0u64;
    let outcome = proto.open(&db, Key::B).and_then(|connection| {
        let mut statement = connection.prepare("SELECT id, subject FROM messages")?;
        let mut rows = statement.query([])?;
        while rows.next()?.is_some() {
            rows_returned += 1;
        }
        Ok(())
    });
    let right_key_rows: i64 =
        proto
            .open(&db, Key::A)?
            .query_row("SELECT count(*) FROM messages", [], |row| row.get(0))?;
    let (failed, code) = match &outcome {
        Ok(()) => (false, None),
        Err(error) => (true, Some(error_code(error))),
    };
    let (pass, role) = if proto.is_encrypted() {
        (
            failed && rows_returned == 0 && right_key_rows == 20,
            "error before the first row",
        )
    } else {
        (
            rows_returned == 20,
            "control: no key, every row is readable",
        )
    };
    Ok(Json::obj()
        .with("pass", pass)
        .with("role", role)
        .with("error", code)
        .with("rows_returned_with_wrong_key", rows_returned)
        .with("rows_with_right_key", right_key_rows))
}

/// One writer and four readers on separate connections for a few seconds,
/// with passive checkpoints; every reader snapshot must be consistent.
fn wal_concurrency(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("wal-{}", proto.name()));
    let db = directory.join("wal.db");
    {
        let connection = proto.create(&db, Key::A, Journal::Wal)?;
        connection.execute_batch(
            "CREATE TABLE accounts(id INTEGER PRIMARY KEY, balance INTEGER NOT NULL);
             CREATE TABLE log(seq INTEGER PRIMARY KEY, payload TEXT NOT NULL);
             CREATE VIRTUAL TABLE log_fts USING fts5(payload);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100)
             INSERT INTO accounts SELECT i, 1000 FROM n;",
        )?;
    }
    let stop = AtomicBool::new(false);
    let duration = Duration::from_secs(5);
    let (writes, reader_results) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| -> Result<u64, String> {
            let connection = proto.open(&db, Key::A).map_err(|e| error_code(&e))?;
            let vocabulary = Vocabulary::new();
            let mut rng = Rng::new(21);
            let started = Instant::now();
            let mut seq = 0i64;
            while started.elapsed() < duration {
                seq += 1;
                let from = 1 + rng.below(100) as i64;
                let to = 1 + rng.below(100) as i64;
                let amount = rng.below(50) as i64;
                let payload = vocabulary.text(&mut rng, 90);
                let result = (|| -> rusqlite::Result<()> {
                    let transaction = connection.unchecked_transaction()?;
                    transaction.execute(
                        "UPDATE accounts SET balance = balance - ?1 WHERE id = ?2",
                        [amount, from],
                    )?;
                    transaction.execute(
                        "UPDATE accounts SET balance = balance + ?1 WHERE id = ?2",
                        [amount, to],
                    )?;
                    transaction.execute(
                        "INSERT INTO log(seq, payload) VALUES (?1, ?2)",
                        rusqlite::params![seq, payload],
                    )?;
                    transaction.execute(
                        "INSERT INTO log_fts(rowid, payload) VALUES (?1, ?2)",
                        rusqlite::params![seq, payload],
                    )?;
                    transaction.commit()
                })();
                result.map_err(|e| format!("writer at {seq}: {}", error_code(&e)))?;
            }
            Ok(seq as u64)
        });
        let readers: Vec<_> = (0..4)
            .map(|reader| {
                let stop = &stop;
                let db = &db;
                scope.spawn(move || -> (u64, u64, Vec<String>) {
                    let mut reads = 0u64;
                    let mut checkpoints = 0u64;
                    let mut problems = Vec::new();
                    let connection = match proto.open(db, Key::A) {
                        Ok(connection) => connection,
                        Err(error) => return (0, 0, vec![error_code(&error)]),
                    };
                    let mut last_seq = 0i64;
                    while !stop.load(Ordering::Relaxed) && problems.len() < 10 {
                        let result = (|| -> rusqlite::Result<(i64, i64, i64, i64)> {
                            let transaction = connection.unchecked_transaction()?;
                            let total: i64 = transaction.query_row("SELECT sum(balance) FROM accounts", [], |r| r.get(0))?;
                            let (count, max): (i64, i64) = transaction
                                .query_row("SELECT count(*), coalesce(max(seq), 0) FROM log", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
                            let indexed: i64 = transaction.query_row("SELECT count(*) FROM log_fts", [], |r| r.get(0))?;
                            transaction.commit()?;
                            Ok((total, count, max, indexed))
                        })();
                        match result {
                            Ok((total, count, max, indexed)) => {
                                reads += 1;
                                if total != 100_000 || count != max || indexed != count || max < last_seq {
                                    problems.push(format!(
                                        "reader {reader}: total {total}, count {count}, max {max}, indexed {indexed}, previous max {last_seq}"
                                    ));
                                }
                                last_seq = max;
                            }
                            Err(error) => problems.push(format!("reader {reader}: {}", error_code(&error))),
                        }
                        if reader == 0 && reads.is_multiple_of(50) {
                            match run(&connection, "PRAGMA wal_checkpoint(PASSIVE)") {
                                Ok(()) => checkpoints += 1,
                                Err(error) => problems.push(format!("checkpoint: {}", error_code(&error))),
                            }
                        }
                    }
                    (reads, checkpoints, problems)
                })
            })
            .collect();
        let writes = writer.join().expect("writer thread");
        stop.store(true, Ordering::Relaxed);
        let results: Vec<_> = readers
            .into_iter()
            .map(|reader| reader.join().expect("reader thread"))
            .collect();
        (writes, results)
    });
    let integrity: String =
        proto
            .open(&db, Key::A)?
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    let mut problems: Vec<String> = Vec::new();
    let writes = match writes {
        Ok(count) => count,
        Err(problem) => {
            problems.push(problem);
            0
        }
    };
    let reads: u64 = reader_results.iter().map(|result| result.0).sum();
    let checkpoints: u64 = reader_results.iter().map(|result| result.1).sum();
    for result in reader_results {
        problems.extend(result.2);
    }
    let pass = problems.is_empty() && writes > 0 && reads > 0 && integrity == "ok";
    Ok(Json::obj()
        .with("pass", pass)
        .with("seconds", duration.as_secs())
        .with("readers", 4u64)
        .with("write_transactions", writes)
        .with("read_snapshots", reads)
        .with("passive_checkpoints", checkpoints)
        .with("integrity_check", integrity)
        .with("problems", problems))
}

/// Child of the crash case: commits batches forever, printing each
/// committed counter value after the commit returns.
pub fn crash_child(proto: Proto, db: &Path, journal: Journal) -> rusqlite::Result<()> {
    let connection = proto.open(db, Key::A)?;
    if journal == Journal::Delete {
        run(&connection, "PRAGMA cache_size = 8")?;
    }
    let vocabulary = Vocabulary::new();
    let mut rng = Rng::new(u64::from(std::process::id()));
    let mut value: i64 = connection.query_row("SELECT value FROM counter", [], |row| row.get(0))?;
    println!("ready");
    std::io::stdout().flush().expect("stdout");
    loop {
        let transaction = connection.unchecked_transaction()?;
        value += 1;
        for index in 0..CRASH_BATCH {
            let id = (value - 1) * CRASH_BATCH + index + 1;
            let words = if id % 10 == 0 { 400 } else { 60 };
            data::insert(
                &transaction,
                &data::message(&vocabulary, &mut rng, id, words),
            )?;
        }
        transaction.execute("UPDATE counter SET value = ?1", [value])?;
        transaction.commit()?;
        println!("{value}");
        std::io::stdout().flush().expect("stdout");
    }
}

/// Every page nonce on disk, with a hash of its page: a nonce seen with two
/// different sealed pages is a reuse.
#[cfg(feature = "bundled")]
#[derive(Default)]
struct NonceScan {
    seen: HashMap<[u8; 12], u64>,
    reuses: u64,
    pages: u64,
}

#[cfg(feature = "bundled")]
impl NonceScan {
    fn page(&mut self, page: &[u8]) {
        if page[crate::page::FORMAT_AT] != crate::page::FORMAT_V1 {
            return;
        }
        self.pages += 1;
        let nonce: [u8; 12] = page[crate::page::NONCE_RANGE]
            .try_into()
            .expect("twelve bytes");
        let mut hash = Fnv::new();
        hash.bytes(page);
        match self.seen.insert(nonce, hash.finish()) {
            Some(previous) if previous != hash.finish() => self.reuses += 1,
            _ => {}
        }
    }

    fn files(&mut self, db: &Path) {
        if let Ok(bytes) = fs::read(db) {
            for page in bytes.as_chunks::<PAGE>().0 {
                self.page(page);
            }
        }
        if let Ok(wal) = fs::read(sibling(db, "-wal")) {
            for (start, _, _) in wal_frames(&wal) {
                self.page(&wal[start + 24..start + 24 + PAGE]);
            }
        }
        if let Ok(journal) = fs::read(sibling(db, "-journal")) {
            for data in journal_page_offsets(&journal) {
                self.page(&journal[data..data + PAGE]);
            }
        }
    }
}

/// The child is killed at a random moment while it commits; the database
/// must reopen with integrity, keep every acknowledged commit, and never
/// reuse a nonce.
fn crash(proto: Proto, root: &Path, journal: Journal, iterations: usize) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("crash-{}-{}", proto.name(), journal.name()));
    let db = directory.join("crash.db");
    {
        let connection = proto.create(&db, Key::A, journal)?;
        connection.execute_batch(data::SCHEMA)?;
        connection.execute_batch(
            "CREATE TABLE counter(value INTEGER NOT NULL); INSERT INTO counter VALUES (0);",
        )?;
    }
    let mut rng = Rng::new(31);
    #[cfg(feature = "bundled")]
    let mut nonces = NonceScan::default();
    #[cfg(feature = "bundled")]
    crate::proto::rust_vfs_stats(Key::A).reset();
    let mut failures = Vec::new();
    let mut recoveries = 0u64;
    let mut hot_journals = 0u64;
    // The counter after the last reopen: the floor when the child is
    // killed before its first acknowledged commit.
    let mut committed = 0i64;
    for iteration in 0..iterations {
        let mut child = spawn_self(&[
            "crash-child",
            proto.name(),
            db.to_str().expect("UTF-8 path"),
            journal.name(),
        ]);
        let lines = lines_of(&mut child);
        let ready = lines.recv_timeout(Duration::from_secs(60)).ok();
        std::thread::sleep(Duration::from_millis(5 + rng.below(300)));
        child.kill().expect("killing the writer");
        child.wait().expect("reaping the writer");
        let mut acknowledged = None;
        while let Ok(line) = lines.recv_timeout(Duration::from_millis(500)) {
            if let Ok(value) = line.parse::<i64>() {
                acknowledged = Some(value);
            }
        }
        if ready.as_deref() != Some("ready") {
            failures.push(format!("iteration {iteration}: child did not start"));
            continue;
        }
        if fs::metadata(sibling(&db, "-wal"))
            .map(|m| m.len() > WAL_HEADER as u64)
            .unwrap_or(false)
        {
            recoveries += 1;
        }
        if fs::read(sibling(&db, "-journal"))
            .map(|j| j.len() >= 8 && j[..8] == JOURNAL_MAGIC)
            .unwrap_or(false)
        {
            hot_journals += 1;
        }
        #[cfg(feature = "bundled")]
        if proto == Proto::RustVfs {
            nonces.files(&db);
        }
        let check = (|| -> rusqlite::Result<(String, i64, i64, bool)> {
            let connection = proto.open(&db, Key::A)?;
            let integrity: String =
                connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
            let value: i64 =
                connection.query_row("SELECT value FROM counter", [], |row| row.get(0))?;
            let count: i64 =
                connection.query_row("SELECT count(*) FROM messages", [], |row| row.get(0))?;
            let fts = run(
                &connection,
                "INSERT INTO messages_fts(messages_fts) VALUES ('integrity-check')",
            )
            .is_ok();
            Ok((integrity, value, count, fts))
        })();
        match check {
            Ok((integrity, value, count, fts)) => {
                let floor = acknowledged.unwrap_or(committed).max(committed);
                let consistent = integrity == "ok"
                    && fts
                    && value >= floor
                    && value <= floor + 1
                    && count == value * CRASH_BATCH;
                if !consistent {
                    failures.push(format!(
                        "iteration {iteration}: integrity {integrity}, fts {fts}, value {value}, acknowledged {floor}, messages {count}"
                    ));
                }
                committed = value;
            }
            Err(error) => failures.push(format!(
                "iteration {iteration}: reopen failed: {}",
                error_code(&error)
            )),
        }
    }
    #[cfg(feature = "bundled")]
    let nonce_reuses = nonces.reuses;
    #[cfg(feature = "mc")]
    let nonce_reuses = 0;
    let pass = failures.is_empty() && nonce_reuses == 0;
    let mut result = Json::obj()
        .with("pass", pass)
        .with("journal_mode", journal.name())
        .with("kills", iterations)
        .with("final_committed_batches", committed)
        .with("reopens_with_wal_frames", recoveries)
        .with("reopens_with_hot_journal", hot_journals)
        .with("failures", failures);
    if proto.is_encrypted() {
        #[cfg(feature = "bundled")]
        if proto == Proto::RustVfs {
            result.set("sealed_pages_scanned", nonces.pages);
            result.set("distinct_nonces", nonces.seen.len());
            result.set("nonce_reuses", nonces.reuses);
            result.set(
                "vfs_frames_zeroed_at_recovery",
                crate::proto::rust_vfs_stats(Key::A)
                    .torn_wal_frames
                    .load(Ordering::SeqCst),
            );
        }
        #[cfg(feature = "mc")]
        result.set(
            "nonce_scan",
            "not run: SQLite3MC page layout, see VERDICT.md",
        );
    }
    Ok(result)
}

fn temp_listing(directories: &[PathBuf]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for directory in directories {
        if let Ok(entries) = fs::read_dir(directory) {
            for entry in entries.flatten() {
                names.insert(entry.path().display().to_string());
            }
        }
    }
    names
}

/// A large sort without an index, an index build, an FTS5 merge and a
/// VACUUM create no file besides the database, its WAL and its shm.
fn temp_files(proto: Proto, root: &Path) -> rusqlite::Result<Json> {
    let directory = fresh_directory(root, &format!("temp-{}", proto.name()));
    let db = directory.join("temp.db");
    let mut watched = vec![
        directory.clone(),
        std::env::temp_dir(),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
    ];
    if let Ok(sqlite_tmp) = std::env::var("SQLITE_TMPDIR") {
        watched.push(PathBuf::from(sqlite_tmp));
    }
    let before = temp_listing(&watched);
    OBSERVER.reset(&[]);
    #[cfg(feature = "bundled")]
    crate::proto::rust_vfs_stats(Key::A).reset();
    let connection = proto.create(&db, Key::A, Journal::Wal)?;
    connection.execute_batch(data::SCHEMA)?;
    data::populate(&connection, 1, 6000, 300, 500, 41)?;
    let mut during = BTreeSet::new();
    let started = Instant::now();
    let mut sorted = 0u64;
    {
        let mut statement =
            connection.prepare("SELECT id FROM messages ORDER BY substr(body, 7), id")?;
        let mut rows = statement.query([])?;
        while rows.next()?.is_some() {
            sorted += 1;
            if sorted == 1 {
                during.extend(temp_listing(&watched));
            }
        }
    }
    connection.execute_batch("CREATE INDEX messages_body ON messages(body)")?;
    connection.execute(
        "INSERT INTO messages_fts(messages_fts) VALUES ('optimize')",
        [],
    )?;
    run(&connection, "VACUUM")?;
    during.extend(temp_listing(&watched));
    let seconds = started.elapsed().as_secs_f64();
    let temp_store: String = connection.query_row(
        "SELECT group_concat(compile_options) FROM pragma_compile_options WHERE compile_options LIKE 'TEMP_STORE=%'",
        [],
        |row| row.get(0),
    )?;
    let size = fs::metadata(&db).expect("database").len();
    drop(connection);
    let allowed: BTreeSet<String> = ["", "-wal", "-shm"]
        .iter()
        .map(|suffix| sibling(&db, suffix).display().to_string())
        .collect();
    let new_files: Vec<String> = during
        .difference(&before)
        .filter(|name| !allowed.contains(*name))
        .cloned()
        .collect();
    let unexpected_opens = OBSERVER.unexpected_opens();
    #[cfg(feature = "bundled")]
    let refused: Vec<String> = crate::proto::rust_vfs_stats(Key::A)
        .refused_files
        .lock()
        .unwrap()
        .clone();
    #[cfg(feature = "mc")]
    let refused: Vec<String> = Vec::new();
    let pass = new_files.is_empty()
        && unexpected_opens.is_empty()
        && refused.is_empty()
        && temp_store == "TEMP_STORE=3";
    Ok(Json::obj()
        .with("pass", pass)
        .with("compile_option", temp_store)
        .with("database_bytes", size)
        .with("rows_sorted", sorted)
        .with("seconds", seconds)
        .with("unexpected_opens", unexpected_opens)
        .with("refused_by_vfs", refused)
        .with("new_files", new_files))
}

fn timed(name: &str, case: impl FnOnce() -> rusqlite::Result<Json>) -> Json {
    let started = Instant::now();
    eprintln!("  {name}");
    let mut result = case().unwrap_or_else(|error| {
        Json::obj()
            .with("pass", false)
            .with("harness_error", error_code(&error))
    });
    result.set("elapsed_seconds", started.elapsed().as_secs_f64());
    result
}

pub fn run_suite(root: &Path, crash_iterations: usize, only: Option<&str>) -> Json {
    let mut prototypes = Json::obj();
    for proto in Proto::all() {
        eprintln!("suite: {}", proto.name());
        let mut cases = Selected {
            cases: Json::obj(),
            only,
        };
        cases.set("sentinels_wal", || {
            timed("sentinels wal", || sentinels(proto, root, Journal::Wal))
        });
        cases.set("sentinels_delete", || {
            timed("sentinels delete", || {
                sentinels(proto, root, Journal::Delete)
            })
        });
        cases.set("tamper_db", || {
            timed("tamper db", || tamper_db(proto, root))
        });
        cases.set("tamper_wal", || {
            timed("tamper wal", || tamper_wal(proto, root))
        });
        cases.set("tamper_journal", || {
            timed("tamper journal", || tamper_journal(proto, root))
        });
        cases.set("wrong_key", || {
            timed("wrong key", || wrong_key(proto, root))
        });
        cases.set("wal_wrong_key", || {
            timed("wal wrong key", || wal_wrong_key(proto, root))
        });
        cases.set("wal_recovery", || {
            timed("wal recovery", || wal_recovery(proto, root))
        });
        cases.set("wal_concurrency", || {
            timed("wal concurrency", || wal_concurrency(proto, root))
        });
        cases.set("crash_wal", || {
            timed("crash wal", || {
                crash(proto, root, Journal::Wal, crash_iterations)
            })
        });
        cases.set("crash_delete", || {
            timed("crash delete", || {
                crash(proto, root, Journal::Delete, crash_iterations)
            })
        });
        cases.set("temp_files", || {
            timed("temp files", || temp_files(proto, root))
        });
        prototypes.set(proto.name(), cases.cases);
    }
    prototypes
}

/// The cases of one prototype, filtered by `--only NAME` when debugging.
struct Selected<'a> {
    cases: Json,
    only: Option<&'a str>,
}

impl Selected<'_> {
    fn set(&mut self, name: &str, case: impl FnOnce() -> Json) {
        if self.only.is_none_or(|only| only == name) {
            self.cases.set(name, case());
        }
    }
}
