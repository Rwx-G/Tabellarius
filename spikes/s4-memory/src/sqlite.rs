//! Copied from `spikes/s1-storage/src/sqlite.rs` (story 1.5) with three
//! S4 changes, each marked `S4:` below: the page cache per connection is
//! set by [`set_cache_kib`] instead of a constant; the corpus is optional,
//! so the server process opens stores without generating it (only replay
//! needs it); [`SqliteStore::mailbox_uids`] reads the UID list an IMAP
//! SELECT holds.
//!
//! The store slice on SQLite + FTS5, pages sealed by the S2 VFS.
//!
//! One `account.db` per account in WAL mode with `synchronous = FULL`.
//! Metadata in ordinary tables, the full-text index in a contentless FTS5
//! table (the body text lives in the blob, AD-4) whose rowid is the
//! message id. Reads go through one connection; [`Store::open_writer`]
//! adds the write connection (AD-3: one writer, a read pool).

use std::collections::HashMap;
use std::ffi::c_int;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use libsqlite3_sys as ffi;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};

use crate::model::{
    Changes, Dump, DumpBuilder, IndexDoc, Integrity, ListRow, Mailbox, Membership, Message, Meta,
    Op, Query, R, Store, StoreError, Tx, run_batch, run_replay,
};
use crate::workload::Corpus;

pub const FILE: &str = "account.db";
/// S4: `PRAGMA cache_size` of every connection opened from now on, KiB
/// (S1 used 4096).
static CACHE_KIB: AtomicI64 = AtomicI64::new(4096);

/// S4: sets the page cache ceiling of the connections opened after the call.
pub fn set_cache_kib(kib: i64) {
    CACHE_KIB.store(kib, Ordering::Relaxed);
}

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS meta(
        k INTEGER PRIMARY KEY, last_seq INTEGER NOT NULL,
        next_message INTEGER NOT NULL, next_mailbox INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS mailboxes(
        id INTEGER PRIMARY KEY, name TEXT NOT NULL,
        uidnext INTEGER NOT NULL, highestmodseq INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY, blob INTEGER NOT NULL, size INTEGER NOT NULL,
        received INTEGER NOT NULL, sender TEXT NOT NULL, recipients TEXT NOT NULL,
        subject TEXT NOT NULL, msgid TEXT NOT NULL, keywords INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS memberships(
        mailbox INTEGER NOT NULL, uid INTEGER NOT NULL,
        message INTEGER NOT NULL, modseq INTEGER NOT NULL,
        PRIMARY KEY(mailbox, uid)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS memberships_modseq ON memberships(mailbox, modseq);
    CREATE INDEX IF NOT EXISTS memberships_message ON memberships(message);
    CREATE TABLE IF NOT EXISTS vanished(
        mailbox INTEGER NOT NULL, modseq INTEGER NOT NULL, uid INTEGER NOT NULL,
        PRIMARY KEY(mailbox, modseq, uid)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS oplog(seq INTEGER PRIMARY KEY, op BLOB NOT NULL);
    CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(
        subject, hfrom, hto, body, content='', contentless_delete=1);
    INSERT OR IGNORE INTO meta VALUES (0, 0, 1, 1);
";

fn sql(error: rusqlite::Error) -> StoreError {
    StoreError::new("sqlite", error)
}

static VFS: LazyLock<Mutex<HashMap<u32, String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The encrypting VFS of `account` (its own page key), registered once.
fn account_vfs(account: u32) -> String {
    let mut registered = VFS.lock().unwrap();
    registered
        .entry(account)
        .or_insert_with(|| {
            let name = format!("s1-enc-{account}");
            let cipher = crate::page::PageCipher::new(&crate::keys::account_dek(account), FILE, 1);
            crate::vfs::register(&name, "unix", cipher);
            name
        })
        .clone()
}

/// The page cipher of `account`, for the sentinel stage's page scan.
pub fn page_cipher(account: u32) -> crate::page::PageCipher {
    crate::page::PageCipher::new(&crate::keys::account_dek(account), FILE, 1)
}

pub struct SqliteStore {
    path: PathBuf,
    vfs: String,
    synchronous: &'static str,
    conn: Connection,
    writer: Option<Connection>,
    /// S4: `None` in the server, which never replays.
    corpus: Option<&'static Corpus>,
}

fn run(connection: &Connection, statement: &str) -> rusqlite::Result<()> {
    let mut statement = connection.prepare(statement)?;
    let mut rows = statement.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

fn connect(path: &Path, vfs: &str, synchronous: &str) -> R<Connection> {
    let connection =
        Connection::open_with_flags_and_vfs(path, OpenFlags::default(), vfs).map_err(sql)?;
    connection
        .busy_timeout(Duration::from_secs(30))
        .map_err(sql)?;
    connection.set_prepared_statement_cache_capacity(64);
    run(&connection, &format!("PRAGMA synchronous = {synchronous}")).map_err(sql)?;
    let cache_kib = CACHE_KIB.load(Ordering::Relaxed);
    run(&connection, &format!("PRAGMA cache_size = -{cache_kib}")).map_err(sql)?;
    Ok(connection)
}

impl SqliteStore {
    /// Opens or creates the store of `account` in `directory`. `plain`
    /// skips the page cipher (control runs only). `synchronous` is `FULL`
    /// except in the power-loss control.
    pub fn open(
        directory: &Path,
        account: u32,
        plain: bool,
        synchronous: &'static str,
        corpus: Option<&'static Corpus>,
    ) -> R<Self> {
        std::fs::create_dir_all(directory).map_err(|e| StoreError::new("mkdir", e))?;
        let path = directory.join(FILE);
        let fresh = std::fs::metadata(&path).map_or(true, |meta| meta.len() == 0);
        let vfs = if plain {
            "unix".to_owned()
        } else {
            account_vfs(account)
        };
        let conn = connect(&path, &vfs, synchronous)?;
        if fresh {
            run(&conn, "PRAGMA page_size = 4096").map_err(sql)?;
            if !plain {
                let mut reserve = crate::page::RESERVE as c_int;
                // SAFETY: the handle is an open connection; the file control
                // reads and writes the c_int it is given.
                let rc = unsafe {
                    ffi::sqlite3_file_control(
                        conn.handle(),
                        c"main".as_ptr(),
                        ffi::SQLITE_FCNTL_RESERVE_BYTES,
                        (&mut reserve as *mut c_int).cast(),
                    )
                };
                if rc != ffi::SQLITE_OK {
                    return Err(StoreError(format!("SQLITE_FCNTL_RESERVE_BYTES: {rc}")));
                }
            }
        }
        run(&conn, "PRAGMA journal_mode = WAL").map_err(sql)?;
        conn.execute_batch(SCHEMA).map_err(sql)?;
        Ok(Self {
            path,
            vfs,
            synchronous,
            conn,
            writer: None,
            corpus,
        })
    }

    /// Checkpoints the WAL into the database file and truncates it.
    pub fn checkpoint(&self) -> R<()> {
        run(&self.conn, "PRAGMA wal_checkpoint(TRUNCATE)").map_err(sql)
    }

    fn write_connection(&self) -> &Connection {
        self.writer.as_ref().unwrap_or(&self.conn)
    }

    fn with_tx(&mut self, body: impl FnOnce(&mut SqlTx<'_>, &mut Meta) -> R<()>) -> R<u64> {
        let connection = self.write_connection();
        let transaction =
            Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)
                .map_err(sql)?;
        let mut meta = read_meta(&transaction)?;
        {
            let mut tx = SqlTx { tx: &transaction };
            body(&mut tx, &mut meta)?;
        }
        transaction
            .execute(
                "UPDATE meta SET last_seq = ?1, next_message = ?2, next_mailbox = ?3 WHERE k = 0",
                params![
                    meta.last_seq as i64,
                    meta.next_message as i64,
                    meta.next_mailbox
                ],
            )
            .map_err(sql)?;
        transaction.commit().map_err(sql)?;
        Ok(meta.last_seq)
    }
}

fn read_meta(connection: &Connection) -> R<Meta> {
    connection
        .query_row(
            "SELECT last_seq, next_message, next_mailbox FROM meta WHERE k = 0",
            [],
            |row| {
                Ok(Meta {
                    last_seq: row.get::<_, i64>(0)? as u64,
                    next_message: row.get::<_, i64>(1)? as u64,
                    next_mailbox: row.get(2)?,
                })
            },
        )
        .map_err(sql)
}

fn message_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
    Ok(Message {
        id: row.get::<_, i64>(0)? as u64,
        blob: row.get::<_, i64>(1)? as u64,
        size: row.get(2)?,
        received: row.get(3)?,
        from: row.get(4)?,
        to: row.get(5)?,
        subject: row.get(6)?,
        msgid: row.get(7)?,
        keywords: row.get(8)?,
    })
}

const MESSAGE_COLUMNS: &str =
    "id, blob, size, received, sender, recipients, subject, msgid, keywords";

fn membership_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Membership> {
    Ok(Membership {
        mailbox: row.get(0)?,
        uid: row.get(1)?,
        message: row.get::<_, i64>(2)? as u64,
        modseq: row.get::<_, i64>(3)? as u64,
    })
}

struct SqlTx<'a> {
    tx: &'a Transaction<'a>,
}

impl Tx for SqlTx<'_> {
    fn mailbox(&mut self, id: u32) -> R<Option<Mailbox>> {
        self.tx
            .prepare_cached("SELECT id, name, uidnext, highestmodseq FROM mailboxes WHERE id = ?1")
            .and_then(|mut statement| {
                statement
                    .query_row([id], |row| {
                        Ok(Mailbox {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            uidnext: row.get(2)?,
                            highestmodseq: row.get::<_, i64>(3)? as u64,
                        })
                    })
                    .optional()
            })
            .map_err(sql)
    }

    fn put_mailbox(&mut self, mailbox: &Mailbox) -> R<()> {
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO mailboxes VALUES (?1, ?2, ?3, ?4)")
            .and_then(|mut statement| {
                statement.execute(params![
                    mailbox.id,
                    mailbox.name,
                    mailbox.uidnext,
                    mailbox.highestmodseq as i64
                ])
            })
            .map(drop)
            .map_err(sql)
    }

    fn message(&mut self, id: u64) -> R<Option<Message>> {
        self.tx
            .prepare_cached(&format!(
                "SELECT {MESSAGE_COLUMNS} FROM messages WHERE id = ?1"
            ))
            .and_then(|mut statement| statement.query_row([id as i64], message_row).optional())
            .map_err(sql)
    }

    fn put_message(&mut self, message: &Message) -> R<()> {
        self.tx
            .prepare_cached(
                "INSERT OR REPLACE INTO messages VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .and_then(|mut statement| {
                statement.execute(params![
                    message.id as i64,
                    message.blob as i64,
                    message.size,
                    message.received,
                    message.from,
                    message.to,
                    message.subject,
                    message.msgid,
                    message.keywords
                ])
            })
            .map(drop)
            .map_err(sql)
    }

    fn membership(&mut self, mailbox: u32, uid: u32) -> R<Option<Membership>> {
        self.tx
            .prepare_cached(
                "SELECT mailbox, uid, message, modseq FROM memberships WHERE mailbox = ?1 AND uid = ?2",
            )
            .and_then(|mut statement| {
                statement
                    .query_row(params![mailbox, uid], membership_row)
                    .optional()
            })
            .map_err(sql)
    }

    fn membership_from(&mut self, mailbox: u32, uid: u32) -> R<Option<Membership>> {
        self.tx
            .prepare_cached(
                "SELECT mailbox, uid, message, modseq FROM memberships \
                 WHERE mailbox = ?1 AND uid >= ?2 ORDER BY uid LIMIT 1",
            )
            .and_then(|mut statement| {
                statement
                    .query_row(params![mailbox, uid], membership_row)
                    .optional()
            })
            .map_err(sql)
    }

    fn memberships_of(&mut self, message: u64) -> R<Vec<(u32, u32)>> {
        self.tx
            .prepare_cached(
                "SELECT mailbox, uid FROM memberships WHERE message = ?1 ORDER BY mailbox, uid",
            )
            .and_then(|mut statement| {
                statement
                    .query_map([message as i64], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            })
            .map_err(sql)
    }

    fn put_membership(&mut self, membership: &Membership, _previous: Option<&Membership>) -> R<()> {
        self.tx
            .prepare_cached("INSERT OR REPLACE INTO memberships VALUES (?1, ?2, ?3, ?4)")
            .and_then(|mut statement| {
                statement.execute(params![
                    membership.mailbox,
                    membership.uid,
                    membership.message as i64,
                    membership.modseq as i64
                ])
            })
            .map(drop)
            .map_err(sql)
    }

    fn remove_membership(&mut self, membership: &Membership) -> R<()> {
        self.tx
            .prepare_cached("DELETE FROM memberships WHERE mailbox = ?1 AND uid = ?2")
            .and_then(|mut statement| {
                statement.execute(params![membership.mailbox, membership.uid])
            })
            .map(drop)
            .map_err(sql)
    }

    fn put_vanished(&mut self, mailbox: u32, uid: u32, modseq: u64) -> R<()> {
        self.tx
            .prepare_cached("INSERT INTO vanished VALUES (?1, ?2, ?3)")
            .and_then(|mut statement| statement.execute(params![mailbox, modseq as i64, uid]))
            .map(drop)
            .map_err(sql)
    }

    fn log(&mut self, seq: u64, op: &[u8]) -> R<()> {
        self.tx
            .prepare_cached("INSERT INTO oplog VALUES (?1, ?2)")
            .and_then(|mut statement| statement.execute(params![seq as i64, op]))
            .map(drop)
            .map_err(sql)
    }

    fn index(&mut self, doc: &IndexDoc<'_>) -> R<()> {
        self.tx
            .prepare_cached(
                "INSERT INTO fts(rowid, subject, hfrom, hto, body) VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .and_then(|mut statement| {
                statement.execute(params![
                    doc.id as i64,
                    doc.subject,
                    doc.from,
                    doc.to,
                    doc.body
                ])
            })
            .map(drop)
            .map_err(sql)
    }
}

/// An FTS5 string literal: the generated words never contain quotes.
fn quoted(word: &str) -> String {
    format!("\"{word}\"")
}

pub fn fts_expression(query: &Query) -> String {
    match query {
        Query::Word(word) => quoted(word),
        Query::And(first, second) => format!("{} AND {}", quoted(first), quoted(second)),
        Query::Phrase(first, second) => format!("\"{first} {second}\""),
        Query::FromAnd { from, word } => format!("hfrom : {} AND {}", quoted(from), quoted(word)),
    }
}

impl Store for SqliteStore {
    fn submit(&mut self, intents: &[crate::model::Intent]) -> R<u64> {
        self.with_tx(|tx, meta| run_batch(intents, meta, tx).map(drop))
    }

    fn replay(&mut self, ops: &[Op]) -> R<u64> {
        let corpus = self
            .corpus
            .ok_or_else(|| StoreError("replay needs the corpus".into()))?;
        self.with_tx(|tx, meta| run_replay(ops, corpus, meta, tx).map(drop))
    }

    fn meta(&mut self) -> R<Meta> {
        read_meta(&self.conn)
    }

    fn mailbox(&mut self, id: u32) -> R<Option<Mailbox>> {
        let transaction = self.conn.unchecked_transaction().map_err(sql)?;
        let found = SqlTx { tx: &transaction }.mailbox(id);
        drop(transaction);
        found
    }

    fn list(&mut self, mailbox: u32, low: u32, high: u32) -> R<Vec<ListRow>> {
        let mut statement = self
            .conn
            .prepare_cached(
                "SELECT m.uid, m.message, m.modseq, g.keywords, g.size, g.received, g.subject, g.sender \
                 FROM memberships m JOIN messages g ON g.id = m.message \
                 WHERE m.mailbox = ?1 AND m.uid BETWEEN ?2 AND ?3 ORDER BY m.uid",
            )
            .map_err(sql)?;
        statement
            .query_map(params![mailbox, low, high], |row| {
                Ok(ListRow {
                    uid: row.get(0)?,
                    message: row.get::<_, i64>(1)? as u64,
                    modseq: row.get::<_, i64>(2)? as u64,
                    keywords: row.get(3)?,
                    size: row.get(4)?,
                    received: row.get(5)?,
                    subject: row.get(6)?,
                    from: row.get(7)?,
                })
            })
            .and_then(Iterator::collect)
            .map_err(sql)
    }

    fn changes(&mut self, mailbox: u32, since: u64) -> R<Changes> {
        let changed = self
            .conn
            .prepare_cached(
                "SELECT m.uid, m.modseq, g.keywords FROM memberships m \
                 JOIN messages g ON g.id = m.message \
                 WHERE m.mailbox = ?1 AND m.modseq > ?2 ORDER BY m.modseq, m.uid",
            )
            .and_then(|mut statement| {
                statement
                    .query_map(params![mailbox, since as i64], |row| {
                        Ok((row.get(0)?, row.get::<_, i64>(1)? as u64, row.get(2)?))
                    })?
                    .collect()
            })
            .map_err(sql)?;
        let vanished = self
            .conn
            .prepare_cached(
                "SELECT uid FROM vanished WHERE mailbox = ?1 AND modseq > ?2 ORDER BY modseq, uid",
            )
            .and_then(|mut statement| {
                statement
                    .query_map(params![mailbox, since as i64], |row| row.get(0))?
                    .collect()
            })
            .map_err(sql)?;
        Ok(Changes { changed, vanished })
    }

    fn search(&mut self, query: &Query) -> R<Vec<u64>> {
        let mut ids: Vec<u64> = self
            .conn
            .prepare_cached("SELECT rowid FROM fts WHERE fts MATCH ?1")
            .and_then(|mut statement| {
                statement
                    .query_map([fts_expression(query)], |row| {
                        row.get::<_, i64>(0).map(|id| id as u64)
                    })?
                    .collect()
            })
            .map_err(sql)?;
        ids.sort_unstable();
        Ok(ids)
    }

    fn oplog(&mut self, after: u64, limit: usize) -> R<Vec<Op>> {
        let rows: Vec<Vec<u8>> = self
            .conn
            .prepare_cached("SELECT op FROM oplog WHERE seq > ?1 ORDER BY seq LIMIT ?2")
            .and_then(|mut statement| {
                statement
                    .query_map(params![after as i64, limit as i64], |row| row.get(0))?
                    .collect()
            })
            .map_err(sql)?;
        rows.iter().map(|bytes| Op::decode(bytes)).collect()
    }

    fn dump(&mut self) -> R<Dump> {
        let mut builder = DumpBuilder::new();
        let connection = &self.conn;
        let mut statement = connection
            .prepare("SELECT id, name, uidnext, highestmodseq FROM mailboxes ORDER BY id")
            .map_err(sql)?;
        let mut rows = statement.query([]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            builder.mailbox(&Mailbox {
                id: row.get(0).map_err(sql)?,
                name: row.get(1).map_err(sql)?,
                uidnext: row.get(2).map_err(sql)?,
                highestmodseq: row.get::<_, i64>(3).map_err(sql)? as u64,
            });
        }
        let mut statement = connection
            .prepare(&format!(
                "SELECT {MESSAGE_COLUMNS} FROM messages ORDER BY id"
            ))
            .map_err(sql)?;
        let mut rows = statement.query([]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            builder.message(&message_row(row).map_err(sql)?);
        }
        let mut statement = connection
            .prepare("SELECT mailbox, uid, message, modseq FROM memberships ORDER BY mailbox, uid")
            .map_err(sql)?;
        let mut rows = statement.query([]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            builder.membership(&membership_row(row).map_err(sql)?);
        }
        let mut statement = connection
            .prepare("SELECT mailbox, modseq, uid FROM vanished ORDER BY mailbox, modseq, uid")
            .map_err(sql)?;
        let mut rows = statement.query([]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            builder.vanished(
                row.get(0).map_err(sql)?,
                row.get::<_, i64>(1).map_err(sql)? as u64,
                row.get(2).map_err(sql)?,
            );
        }
        let mut statement = connection
            .prepare("SELECT seq, op FROM oplog ORDER BY seq")
            .map_err(sql)?;
        let mut rows = statement.query([]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            let op: Vec<u8> = row.get(1).map_err(sql)?;
            builder.oplog(row.get::<_, i64>(0).map_err(sql)? as u64, &op);
        }
        drop(rows);
        drop(statement);
        Ok(builder.finish(read_meta(&self.conn)?))
    }

    fn integrity(&mut self) -> R<Integrity> {
        let pages: Vec<String> = self
            .conn
            .prepare("PRAGMA integrity_check")
            .and_then(|mut statement| statement.query_map([], |row| row.get(0))?.collect())
            .map_err(sql)?;
        let fts = self
            .conn
            .execute("INSERT INTO fts(fts) VALUES ('integrity-check')", [])
            .map(|_| "ok".to_owned())
            .unwrap_or_else(|error| format!("fts: {error}"));
        let count = |statement: &str| -> R<u64> {
            self.conn
                .query_row(statement, [], |row| row.get::<_, i64>(0))
                .map(|n| n as u64)
                .map_err(sql)
        };
        let messages = count("SELECT count(*) FROM messages")?;
        let index_docs = count("SELECT count(*) FROM fts_docsize")?;
        let appends_logged = count("SELECT count(*) FROM oplog WHERE substr(op, 2, 1) = x'02'")?;
        let pages = pages.join("; ");
        Ok(Integrity {
            ok: pages == "ok" && fts == "ok",
            detail: format!("integrity_check {pages}; fts5 {fts}"),
            messages,
            index_docs,
            appends_logged,
        })
    }

    fn close_writer(&mut self) {
        self.writer = None;
    }

    fn open_writer(&mut self) -> R<()> {
        if self.writer.is_none() {
            let writer = connect(&self.path, &self.vfs, self.synchronous)?;
            read_meta(&writer)?;
            self.writer = Some(writer);
        }
        Ok(())
    }
}

impl SqliteStore {
    /// S4: the UIDs of `mailbox` in order, what an IMAP SELECT keeps for
    /// the life of the session (the message sequence number map).
    pub fn mailbox_uids(&self, mailbox: u32) -> R<Vec<u32>> {
        self.conn
            .prepare_cached("SELECT uid FROM memberships WHERE mailbox = ?1 ORDER BY uid")
            .and_then(|mut statement| statement.query_map([mailbox], |row| row.get(0))?.collect())
            .map_err(sql)
    }
}
