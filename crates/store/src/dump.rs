//! The logical dump of a database (AD-5 Proof): the rows of every op-logged
//! table, as the lifecycle registry classes them, in a deterministic text
//! form, followed by the allocator marks of `sqlite_sequence`. Derived,
//! journal, bookkeeping and ephemeral tables are left out, and so is
//! `server.keys`, which is no table: two databases fed the same ops give
//! the same dump, whatever their keys, journals or derived rows.

use rusqlite::Connection;
use rusqlite::types::ValueRef;
use tabellarius_types::lifecycle::LifecycleClass;

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::intents::INTENTS_TABLE;
use crate::lifecycle::LifecycleRegistry;
use crate::registry::{quoted, to_hex};

/// One value, written so that two values print alike only when they are
/// equal: text and blobs are escaped, reals print in full.
fn render(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Null => "NULL".to_owned(),
        ValueRef::Integer(integer) => integer.to_string(),
        ValueRef::Real(real) => format!("real {real:?}"),
        ValueRef::Text(text) => match std::str::from_utf8(text) {
            Ok(text) => format!("{text:?}"),
            Err(_) => format!("text x'{}'", to_hex(text)),
        },
        ValueRef::Blob(blob) => format!("x'{}'", to_hex(blob)),
    }
}

/// The dump of `tables` from `connection`: for each, a line naming it and
/// its columns, then one line per row, sorted by primary key (by `rowid`
/// for a table without one).
fn dump_tables(connection: &Connection, tables: &[&str]) -> rusqlite::Result<String> {
    let mut dump = String::new();
    for table in tables {
        let columns: Vec<(String, i64)> = connection
            .prepare("SELECT name, pk FROM pragma_table_info(?1) ORDER BY cid")?
            .query_map([table], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        if columns.is_empty() {
            dump.push_str(&format!("table {table} is absent\n"));
            continue;
        }
        let mut keys: Vec<&(String, i64)> = columns.iter().filter(|(_, key)| *key > 0).collect();
        keys.sort_by_key(|(_, key)| *key);
        let order = if keys.is_empty() {
            "rowid".to_owned()
        } else {
            keys.iter()
                .map(|(name, _)| quoted(name))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let names: Vec<&str> = columns.iter().map(|(name, _)| name.as_str()).collect();
        dump.push_str(&format!("table {table} ({})\n", names.join(", ")));
        let selected = names
            .iter()
            .map(|name| quoted(name))
            .collect::<Vec<_>>()
            .join(", ");
        let mut statement = connection.prepare(&format!(
            "SELECT {selected} FROM {} ORDER BY {order}",
            quoted(table)
        ))?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let values = (0..names.len())
                .map(|index| row.get_ref(index).map(render))
                .collect::<rusqlite::Result<Vec<_>>>()?;
            dump.push_str(&format!("  {}\n", values.join(" | ")));
        }
    }
    Ok(dump)
}

/// Every row of `sqlite_sequence`, the high-water marks of the
/// `AUTOINCREMENT` tables (the `oplog`'s and the families'), sorted by
/// table name, since the table has no key and its row order is the order
/// the tables were first written. The mark of `store_intents` is left out
/// with the bookkeeping it numbers, which no op writes.
fn dump_allocator_marks(connection: &Connection) -> rusqlite::Result<String> {
    let mut dump = "table sqlite_sequence (name, seq)\n".to_owned();
    let mut statement = connection.prepare(&format!(
        "SELECT name, seq FROM sqlite_sequence WHERE name <> '{INTENTS_TABLE}' ORDER BY name"
    ))?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        dump.push_str(&format!(
            "  {} | {}\n",
            render(row.get_ref(0)?),
            render(row.get_ref(1)?)
        ));
    }
    Ok(dump)
}

impl Store {
    /// The logical dump of `name`: every table `lifecycle` registers as
    /// op-logged for its kind of database, by name, each with its rows
    /// sorted by primary key, then every row of `sqlite_sequence`, the
    /// allocator marks replay must reproduce too. Two databases of one
    /// kind fed the same ops, by the writer or by [`Store::replay`], give
    /// the same dump. An account database opens for it; one that no op
    /// applies to has none ([`StoreError::NotOpLogged`]).
    pub async fn logical_dump(
        &self,
        name: DatabaseName,
        lifecycle: &LifecycleRegistry,
    ) -> Result<String, StoreError> {
        if !name.kind().is_op_logged() {
            return Err(StoreError::NotOpLogged { database: name });
        }
        let tables: Vec<&'static str> = lifecycle
            .tables()
            .filter(|registered| {
                registered.registration.database == name.kind()
                    && registered.registration.class == LifecycleClass::OpLogged
            })
            .map(|registered| registered.registration.table)
            .collect();
        self.read(name, move |connection| {
            Ok(dump_tables(connection, &tables)? + &dump_allocator_marks(connection)?)
        })
        .await
    }
}
