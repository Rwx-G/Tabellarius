//! What is deleted is overwritten in the pages, those that are free included,
//! once a checkpoint copied the WAL. The pages are read decrypted. One copy
//! may stay, which SQLite made earlier: see `Place::Unused`.

#![deny(unsafe_code)]
#![cfg(not(miri))]

mod common;

use common::{Fixture, keep_wal_on_close, wal_path};
use rusqlite::Connection;

const SCOPE: &str = "database:secure-delete";
const ROWS: i64 = 400;
/// Longer than a page, so that the row has overflow pages.
const LONG: usize = 9_000;

/// What the rows that go away hold, and only they.
fn doomed(id: i64) -> String {
    format!("doomed-{id:05}-")
}

/// Whether the row `id` is one of those that go away.
fn goes(id: i64) -> bool {
    id % 3 != 0
}

fn value(id: i64) -> String {
    let mark = if goes(id) {
        doomed(id)
    } else {
        format!("staying-{id:05}-")
    };
    let length = if id % 50 == 1 {
        LONG
    } else {
        20 + (id as usize * 37) % 700
    };
    mark.repeat(length / mark.len() + 1)
}

/// Tables with an index, filled in an order that splits their pages, then
/// changed and emptied in the ways a table can be.
fn fill_and_delete(connection: &mut Connection) {
    connection
        .execute_batch(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
             CREATE INDEX t_by_value ON t (substr(v, 1, 200));
             CREATE TABLE dropped (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE emptied (id INTEGER PRIMARY KEY, v TEXT NOT NULL);",
        )
        .expect("tables");
    // Coprime with the number of rows: each comes once, far from the last.
    let ids = || (0..ROWS).map(|number| 1 + number * 173 % ROWS);
    let transaction = connection.transaction().expect("transaction");
    for id in ids() {
        for table in ["t", "dropped", "emptied"] {
            transaction
                .execute(
                    &format!("INSERT INTO {table} (id, v) VALUES (?1, ?2)"),
                    (id, value(id)),
                )
                .expect("inserted");
        }
    }
    transaction.commit().expect("committed");
    let transaction = connection.transaction().expect("transaction");
    for id in ids().filter(|id| goes(*id)) {
        if id % 2 == 0 {
            transaction.execute("DELETE FROM t WHERE id = ?1", [id])
        } else {
            transaction.execute("UPDATE t SET v = 'short' WHERE id = ?1", [id])
        }
        .expect("changed");
    }
    transaction
        .execute_batch("DROP TABLE dropped; DELETE FROM emptied;")
        .expect("emptied");
    transaction.commit().expect("committed");
}

fn checkpoint(connection: &Connection) {
    let busy: i64 = connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .expect("checkpoint");
    assert_eq!(busy, 0);
}

/// Where a page still holds a row that went away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In the space between the cell pointers of a table or an index and its
    /// first cell. SQLite leaves a copy there of a row it moves to another
    /// page to make room, before anything is deleted, and does not overwrite
    /// it.
    Unused,
    Elsewhere,
}

/// The space of `page` that no row uses, when it is one of a table or an
/// index: neither a free page nor one of a long row starts with these bytes.
fn unused(number: u32, page: &[u8]) -> std::ops::Range<usize> {
    let header = if number == 1 { 100 } else { 0 };
    let word = |at: usize| usize::from(u16::from_be_bytes([page[at], page[at + 1]]));
    let pointers = match page[header] {
        2 | 5 => header + 12,
        10 | 13 => header + 8,
        _ => return 0..0,
    };
    pointers + 2 * word(header + 3)..word(header + 5)
}

/// The rows that went away and that some page still holds, with where.
fn found(connection: &Connection) -> Vec<(i64, Place)> {
    let mut statement = connection
        .prepare("SELECT pgno, data FROM sqlite_dbpage")
        .expect("pages");
    let pages: Vec<(u32, Vec<u8>)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("read")
        .collect::<Result<_, _>>()
        .expect("each page opens");
    let mut found = Vec::new();
    for (number, page) in &pages {
        let unused = unused(*number, page);
        for id in (1..=ROWS).filter(|id| goes(*id)) {
            let mark = doomed(id);
            for (at, _) in page
                .windows(mark.len())
                .enumerate()
                .filter(|(_, window)| *window == mark.as_bytes())
            {
                let place = if unused.contains(&at) {
                    Place::Unused
                } else {
                    Place::Elsewhere
                };
                found.push((id, place));
            }
        }
    }
    found
}

fn free_pages(connection: &Connection) -> i64 {
    connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .expect("count")
}

#[test]
fn what_is_deleted_is_overwritten_where_it_was() {
    let mut fixture = Fixture::new("secure-delete");
    let database = fixture.open("t.db", SCOPE, &[1]);
    let mut connection = database.connect().expect("connect");
    fill_and_delete(&mut connection);
    checkpoint(&connection);
    assert!(free_pages(&connection) > 0, "no page became free");
    let mut left = found(&connection);
    left.retain(|(_, place)| *place != Place::Unused);
    assert_eq!(left, []);
    let kept: i64 = connection
        .query_row(
            "SELECT count(*) FROM t WHERE v LIKE 'staying-%'",
            [],
            |row| row.get(0),
        )
        .expect("count");
    assert_eq!(kept, (1..=ROWS).filter(|id| !goes(*id)).count() as i64);
    drop(connection);
    assert!(!wal_path(&fixture.path("t.db")).exists());
}

/// Rows that come in the order of their table are never moved, so no copy of
/// them is left behind.
#[test]
fn rows_added_in_order_leave_nothing() {
    let mut fixture = Fixture::new("secure-delete-in-order");
    let database = fixture.open("t.db", SCOPE, &[1]);
    let mut connection = database.connect().expect("connect");
    connection
        .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL)")
        .expect("table");
    let transaction = connection.transaction().expect("transaction");
    for id in 1..=ROWS {
        transaction
            .execute("INSERT INTO t (id, v) VALUES (?1, ?2)", (id, value(id)))
            .expect("inserted");
    }
    transaction.commit().expect("committed");
    checkpoint(&connection);
    assert!(!found(&connection).is_empty());
    connection
        .execute("DELETE FROM t WHERE v LIKE 'doomed-%'", [])
        .expect("deleted");
    checkpoint(&connection);
    assert_eq!(found(&connection), []);
}

/// Without the setting the same pages do hold them: the test above looks
/// where they would be.
#[test]
fn the_pages_hold_it_without_the_setting() {
    let mut fixture = Fixture::new("insecure-delete");
    let database = fixture.open("t.db", SCOPE, &[1]);
    let mut connection = database.connect().expect("connect");
    connection
        .pragma_update(None, "secure_delete", "OFF")
        .expect("set");
    fill_and_delete(&mut connection);
    checkpoint(&connection);
    let left = found(&connection);
    assert!(left.iter().any(|(_, place)| *place == Place::Elsewhere));
}

#[test]
fn every_connection_overwrites_what_it_deletes() {
    let mut fixture = Fixture::new("secure-delete-each");
    let database = fixture.open("t.db", SCOPE, &[1]);
    for _ in 0..3 {
        let connection = database.connect().expect("connect");
        keep_wal_on_close(&connection);
        let set: i64 = connection
            .pragma_query_value(None, "secure_delete", |row| row.get(0))
            .expect("read");
        assert_eq!(set, 1);
    }
}
