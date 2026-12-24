//! What a family's code may do on the write connection (AD-3, AD-5): the
//! [`Tx`] handed to `apply`, the [`Prepare`] handed to `prepare`, and the
//! SQLite authorizer that holds each to its rules.
//!
//! SQLite asks the authorizer about every table a statement writes and
//! every function it calls while the statement is prepared. The write
//! connection's authorizer answers by the scope the writer is in:
//!
//! - the store's own work (bookkeeping, the `oplog`, ids): anything;
//! - a family's `prepare`: reads only;
//! - a family's `apply`: reads of every table but the journal tables
//!   (replay would not find their rows), and writes to the op-logged
//!   tables that family registered for this kind of database;
//! - a family's schema, when a database opens without its tables: creating
//!   those tables and their indexes only, and FTS5 indexes for a derived
//!   table registered as such;
//! - derived rows carried by a batch: reads and writes of the one derived
//!   table being written, nothing else;
//! - a derived table's builder: reads of the database's op-logged tables
//!   and of its derived table, and writes to that table only;
//! - journal rows: reads and writes of the one journal table being
//!   written, nothing else.
//!
//! In `prepare`, `apply`, derived rows, builders and journal rows, transaction control,
//! `PRAGMA`, `ATTACH`, schema changes and the functions that read a clock
//! or randomness are refused too, but for the one `PRAGMA` FTS5 runs itself.
//! The shadow tables of an FTS5 index count as the index; that only FTS5
//! writes them is the defensive flag's doing, which `vfs` sets. The first refusal is recorded, so the writer fails the op even when
//! the family's code ignores the error it got. `vfs`'s own rule (no file is
//! ever attached) is checked first in every scope.

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OptionalExtension, Params, Row};
use tabellarius_crypto::{BlobId, CryptoError, KeyGeneration, Keyring, MacKey, MacLabel};
use tabellarius_types::actor::{Actor, Origin};
use tabellarius_types::id::{AllocatedId, QueueBlobId};
use tabellarius_vfs::refuse_attaching_files;

use crate::blobs::{self, BlobRefusal, BlobScope, account_blob_relative};
use crate::database::lock;
use crate::ops::{BlobKind, DerivedForm, Seq};
use crate::pool::OnPool;

/// Functions an op may not call, nor a family's schema: they read a clock,
/// randomness or the SQLite build, so replaying the op would not give the
/// same rows.
pub(crate) const NONDETERMINISTIC_FUNCTIONS: &[&str] = &[
    "random",
    "randomblob",
    "current_date",
    "current_time",
    "current_timestamp",
    "date",
    "time",
    "datetime",
    "julianday",
    "unixepoch",
    "strftime",
    "timediff",
    "sqlite_version",
    "sqlite_source_id",
];

/// The tables a family owns in one kind of database.
pub(crate) type OwnedTables = Arc<BTreeSet<&'static str>>;

/// The endings of the names FTS5 gives the shadow tables of an index.
const SHADOW_ENDINGS: [&str; 5] = ["_data", "_idx", "_content", "_docsize", "_config"];

/// The names of the shadow tables the FTS5 index `table` may have.
pub(crate) fn shadows_of(table: &str) -> impl Iterator<Item = String> + '_ {
    SHADOW_ENDINGS
        .into_iter()
        .map(move |ending| format!("{table}{ending}"))
}

/// The tables a schema creates or a confined step writes.
#[derive(Clone)]
pub(crate) struct Written {
    pub(crate) tables: OwnedTables,
    pub(crate) form: DerivedForm,
}

impl Written {
    /// Ordinary tables.
    pub(crate) fn rows(tables: OwnedTables) -> Self {
        Self {
            tables,
            form: DerivedForm::Rows,
        }
    }

    /// Whether `table` is one of them, or a shadow table of a full-text one.
    fn covers(&self, table: &str) -> bool {
        owns(&self.tables, table)
            || (self.form == DerivedForm::FullText
                && self
                    .tables
                    .iter()
                    .flat_map(|index| shadows_of(index))
                    .any(|shadow| shadow.eq_ignore_ascii_case(table)))
    }

    /// Whether `context` is the statement by which FTS5 learns that another
    /// connection wrote to an index: it reads a counter SQLite has no
    /// function for.
    fn lets_fts5_watch(&self, context: &AuthContext<'_>) -> bool {
        self.form == DerivedForm::FullText
            && matches!(
                context.action,
                AuthAction::Pragma {
                    pragma_name: "data_version",
                    pragma_value: None,
                }
            )
    }
}

/// What the write connection's authorizer allows.
#[derive(Clone)]
pub(crate) enum Scope {
    /// The store's own statements.
    Store,
    /// A family's `prepare`: reads only.
    Prepare,
    /// A family's `apply`: reads of anything but `unreadable`, and writes
    /// to `writes`.
    Apply {
        /// The family's op-logged tables.
        writes: OwnedTables,
        /// The journal tables of the database's kind.
        unreadable: OwnedTables,
    },
    /// Creating a family's tables and their indexes.
    Schema(Written),
    /// Writing the rows of a derived table.
    Derived(ConfinedAccess),
    /// Writing the rows of a journal table.
    Journal(ConfinedAccess),
}

/// What a derived-row writer, a builder or a journal writer may touch.
#[derive(Clone)]
pub(crate) struct ConfinedAccess {
    /// The table being written, with its companions. It may be read too.
    pub(crate) writes: Written,
    /// The other tables that may be read: none for rows a batch carries and
    /// for journal rows, the database's op-logged tables for a builder.
    pub(crate) reads: OwnedTables,
}

/// A statement the authorizer refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Denial {
    /// A write to a table the family does not own.
    #[error("table {table} belongs to another owner")]
    ForeignTable {
        /// The table.
        table: String,
    },

    /// A write during `prepare`, which only reads.
    #[error("prepare wrote to table {table}; only apply writes")]
    WriteInPrepare {
        /// The table.
        table: String,
    },

    /// A function that reads a clock or randomness.
    #[error("{function}() reads a clock or randomness, which replay would not reproduce")]
    Nondeterministic {
        /// The function.
        function: String,
    },

    /// A read of a table this step may not read: a builder reads only
    /// op-logged tables and its own derived table (never another derived,
    /// bookkeeping or SQLite one), so replay rebuilds the same rows; rows a
    /// batch carries and journal rows reach only their own table; `apply`
    /// never reads a journal table, which replay does not restore.
    #[error("this step may not read table {table}")]
    ForeignRead {
        /// The table.
        table: String,
    },

    /// A kind of statement an op may not run (transaction control,
    /// `PRAGMA`, `ATTACH`, a schema change).
    #[error("an op may not run {statement}")]
    Statement {
        /// What the statement does.
        statement: &'static str,
    },
}

/// Why a statement of a family's `prepare` or `apply` failed.
#[derive(Debug, thiserror::Error)]
pub enum TxError {
    /// The authorizer refused it.
    #[error("refused: {0}")]
    Refused(Denial),

    /// SQLite failed it.
    #[error(transparent)]
    Sql(rusqlite::Error),

    /// Ids are allocated only from a family's own table with an
    /// `AUTOINCREMENT` key, whose high-water mark SQLite keeps across
    /// deletions and replay rebuilds.
    #[error("table {table} has no AUTOINCREMENT key to allocate ids from")]
    NotAllocating {
        /// The table.
        table: String,
    },

    /// The allocator of `table` reached the largest id SQLite stores.
    #[error("the ids of table {table} are exhausted")]
    IdsExhausted {
        /// The table.
        table: String,
    },

    /// A blob the op names was refused: missing, or of a kind this
    /// database may not name.
    #[error(transparent)]
    Blob(BlobRefusal),

    /// A `prepare` outside `global.db` asked for a key of the server DEK.
    #[error("keys of the server DEK are given to the ops of global.db only")]
    ServerKeyOutsideGlobal,

    /// A key of the server DEK could not be derived: the generation is not
    /// live, or the label refuses the scope.
    #[error(transparent)]
    ServerKey(CryptoError),
}

/// The write connection's authorizer and the scope it answers by.
pub(crate) struct WriteGuard {
    scope: Mutex<Scope>,
    denial: Mutex<Option<Denial>>,
}

/// Puts the previous scope back when dropped, also when the family's code
/// panics.
pub(crate) struct ScopeGuard<'a> {
    guard: &'a WriteGuard,
    previous: Option<Scope>,
}

impl Drop for ScopeGuard<'_> {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            *lock(&self.guard.scope) = previous;
        }
    }
}

impl WriteGuard {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            scope: Mutex::new(Scope::Store),
            denial: Mutex::new(None),
        })
    }

    /// Installs the authorizer on the write connection, in place of the
    /// one `vfs` set, whose rule it applies first.
    pub(crate) fn install(self: &Arc<Self>, connection: &mut Connection) -> rusqlite::Result<()> {
        // SQLite authorizes a statement when it is prepared. rusqlite is
        // built without its statement cache, so no statement prepared under
        // one scope can run again under another.
        let guard = Arc::clone(self);
        connection.authorizer(Some(move |context: AuthContext<'_>| {
            guard.authorize(context)
        }))
    }

    /// Switches to `scope` until the returned guard drops.
    pub(crate) fn enter(&self, scope: Scope) -> ScopeGuard<'_> {
        let previous = std::mem::replace(&mut *lock(&self.scope), scope);
        ScopeGuard {
            guard: self,
            previous: Some(previous),
        }
    }

    /// Forgets the recorded refusal, before an op's step starts.
    pub(crate) fn clear_denial(&self) {
        *lock(&self.denial) = None;
    }

    /// The first refusal since the last [`WriteGuard::clear_denial`].
    pub(crate) fn denial(&self) -> Option<Denial> {
        lock(&self.denial).clone()
    }

    fn authorize(&self, context: AuthContext<'_>) -> Authorization {
        let verdict = if refuse_attaching_files(context) == Authorization::Deny {
            Err(Denial::Statement {
                statement: "ATTACH",
            })
        } else {
            let scope = lock(&self.scope).clone();
            match scope {
                Scope::Store => Ok(()),
                Scope::Prepare => prepare_rule(context),
                Scope::Apply { writes, unreadable } => refuse_reading(&context, &unreadable)
                    .and_then(|()| apply_rule(context, |table| owns(&writes, table))),
                Scope::Schema(tables) => schema_rule(context, &tables),
                Scope::Derived(access) | Scope::Journal(access) => confined_rule(context, &access),
            }
        };
        match verdict {
            Ok(()) => Authorization::Allow,
            Err(denial) => {
                lock(&self.denial).get_or_insert(denial);
                Authorization::Deny
            }
        }
    }
}

/// Whether `table` is one of `tables`: SQLite names are case-insensitive.
pub(crate) fn owns(tables: &BTreeSet<&'static str>, table: &str) -> bool {
    tables.iter().any(|owned| owned.eq_ignore_ascii_case(table))
}

/// Whether a `CREATE TABLE` statement gives its primary key the
/// `AUTOINCREMENT` keyword: the word as a keyword after `PRIMARY KEY` (an
/// optional `ASC` or `DESC` and `ON CONFLICT` clause between), never in a
/// comment, a string, a quoted name or a default.
pub(crate) fn declares_autoincrement(sql: &str) -> bool {
    let words = sql_words(sql);
    words.windows(2).enumerate().any(|(index, pair)| {
        if pair != ["PRIMARY", "KEY"] {
            return false;
        }
        let mut rest = words[index + 2..].iter().map(String::as_str);
        let mut next = rest.next();
        if matches!(next, Some("ASC" | "DESC")) {
            next = rest.next();
        }
        if next == Some("ON") {
            if rest.next() != Some("CONFLICT") {
                return false;
            }
            rest.next();
            next = rest.next();
        }
        next == Some("AUTOINCREMENT")
    })
}

/// One token of an SQL statement.
#[derive(Debug, PartialEq, Eq)]
enum SqlToken {
    /// A bare word: a keyword or an unquoted name, as written.
    Word(String),
    /// A quoted name (`"…"`, `` `…` `` or `[…]`), its quotes removed.
    Name(String),
    /// A string literal.
    Literal,
    /// A punctuation mark.
    Mark(char),
}

/// The tokens of `sql`. Comments count as white space.
fn sql_tokens(sql: &str) -> Vec<SqlToken> {
    fn end_word(word: &mut String, tokens: &mut Vec<SqlToken>) {
        if !word.is_empty() {
            tokens.push(SqlToken::Word(std::mem::take(word)));
        }
    }
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut chars = sql.chars().peekable();
    while let Some(character) = chars.next() {
        let closing = match character {
            '\'' => Some('\''),
            '"' => Some('"'),
            '`' => Some('`'),
            '[' => Some(']'),
            _ => None,
        };
        if let Some(closing) = closing {
            end_word(&mut word, &mut tokens);
            let mut quoted = String::new();
            while let Some(inner) = chars.next() {
                if inner == closing {
                    // A doubled quote stands for one quote inside the run.
                    if closing != ']' && chars.peek() == Some(&closing) {
                        chars.next();
                    } else {
                        break;
                    }
                }
                quoted.push(inner);
            }
            tokens.push(if character == '\'' {
                SqlToken::Literal
            } else {
                SqlToken::Name(quoted)
            });
        } else if character == '-' && chars.peek() == Some(&'-') {
            end_word(&mut word, &mut tokens);
            for inner in chars.by_ref() {
                if inner == '\n' {
                    break;
                }
            }
        } else if character == '/' && chars.peek() == Some(&'*') {
            end_word(&mut word, &mut tokens);
            chars.next();
            let mut previous = ' ';
            for inner in chars.by_ref() {
                if previous == '*' && inner == '/' {
                    break;
                }
                previous = inner;
            }
        } else if character.is_alphanumeric() || character == '_' {
            word.push(character);
        } else {
            end_word(&mut word, &mut tokens);
            if !character.is_whitespace() {
                tokens.push(SqlToken::Mark(character));
            }
        }
    }
    end_word(&mut word, &mut tokens);
    tokens
}

/// The words of `sql`, upper-cased, each punctuation mark a word of its
/// own. A string literal or a quoted name becomes an empty word, so it is
/// never read as a keyword and still separates the words around it.
fn sql_words(sql: &str) -> Vec<String> {
    sql_tokens(sql)
        .into_iter()
        .map(|token| match token {
            SqlToken::Word(word) => word.to_ascii_uppercase(),
            SqlToken::Mark(mark) => mark.to_string(),
            SqlToken::Name(_) | SqlToken::Literal => String::new(),
        })
        .collect()
}

/// The tables `sql` (a schema statement) names after `REFERENCES`: the
/// parents of its foreign keys, with any schema name dropped.
pub(crate) fn referenced_tables(sql: &str) -> Vec<String> {
    let tokens = sql_tokens(sql);
    let name = |token: Option<&SqlToken>| match token {
        Some(SqlToken::Word(name) | SqlToken::Name(name)) => Some(name.clone()),
        _ => None,
    };
    tokens
        .iter()
        .enumerate()
        .filter(|(_, token)| {
            matches!(token, SqlToken::Word(word) if word.eq_ignore_ascii_case("REFERENCES"))
        })
        .filter_map(|(index, _)| {
            let first = name(tokens.get(index + 1))?;
            if tokens.get(index + 2) == Some(&SqlToken::Mark('.')) {
                name(tokens.get(index + 3))
            } else {
                Some(first)
            }
        })
        .collect()
}

/// The first call in `sql` (a schema statement) to a function an op may
/// not call: a banned name followed by `(`, or a `CURRENT_*` keyword.
pub(crate) fn nondeterministic_call(sql: &str) -> Option<&'static str> {
    let words = sql_words(sql);
    words.iter().enumerate().find_map(|(index, word)| {
        let banned = NONDETERMINISTIC_FUNCTIONS
            .iter()
            .find(|banned| banned.eq_ignore_ascii_case(word))?;
        let called = words.get(index + 1).is_some_and(|next| next == "(");
        (called || banned.starts_with("current_")).then_some(*banned)
    })
}

fn in_main(context: &AuthContext<'_>) -> bool {
    context.database_name == Some("main")
}

/// Whether a read is of the `main` schema. SQLite names no schema for a
/// read that extracts no column (`SELECT count(*) FROM t`); since no op
/// may attach a database or create a temporary table, that table is in
/// `main` too.
fn reads_main(context: &AuthContext<'_>) -> bool {
    context.database_name.is_none_or(|schema| schema == "main")
}

/// Reads, and functions that neither read a clock nor draw randomness.
fn read_rule(context: &AuthContext<'_>) -> Option<Result<(), Denial>> {
    match context.action {
        AuthAction::Read { .. } | AuthAction::Select | AuthAction::Recursive => Some(Ok(())),
        AuthAction::Function { function_name } => Some(
            if NONDETERMINISTIC_FUNCTIONS
                .iter()
                .any(|banned| banned.eq_ignore_ascii_case(function_name))
            {
                Err(Denial::Nondeterministic {
                    function: function_name.to_owned(),
                })
            } else {
                Ok(())
            },
        ),
        _ => None,
    }
}

fn prepare_rule(context: AuthContext<'_>) -> Result<(), Denial> {
    if let Some(verdict) = read_rule(&context) {
        return verdict;
    }
    match context.action {
        AuthAction::Insert { table_name }
        | AuthAction::Delete { table_name }
        | AuthAction::Update { table_name, .. } => Err(schema_change(table_name).unwrap_or_else(
            || Denial::WriteInPrepare {
                table: table_name.to_owned(),
            },
        )),
        action => Err(statement(action)),
    }
}

/// A DDL statement is authorized as a write to the schema table before (or
/// instead of) its own action: report it as the statement it is.
fn schema_change(table_name: &str) -> Option<Denial> {
    [SCHEMA_TABLE, TEMP_SCHEMA_TABLE]
        .contains(&table_name)
        .then_some(Denial::Statement {
            statement: "a schema change",
        })
}

fn apply_rule(context: AuthContext<'_>, may_write: impl Fn(&str) -> bool) -> Result<(), Denial> {
    if let Some(verdict) = read_rule(&context) {
        return verdict;
    }
    match context.action {
        AuthAction::Insert { table_name }
            if blobs::records_reference_write(
                context.database_name,
                table_name,
                context.accessor,
            ) =>
        {
            Ok(())
        }
        AuthAction::Insert { table_name }
        | AuthAction::Delete { table_name }
        | AuthAction::Update { table_name, .. } => {
            if in_main(&context) && may_write(table_name) {
                Ok(())
            } else {
                Err(
                    schema_change(table_name).unwrap_or_else(|| Denial::ForeignTable {
                        table: table_name.to_owned(),
                    }),
                )
            }
        }
        action => Err(statement(action)),
    }
}

/// Reads of the tables of `access` only; then the rule of `apply`, with
/// the derived or journal table as the one table written, and what FTS5
/// needs for a full-text one.
fn confined_rule(context: AuthContext<'_>, access: &ConfinedAccess) -> Result<(), Denial> {
    if let AuthAction::Read { table_name, .. } = context.action
        && !(reads_main(&context)
            && (owns(&access.reads, table_name) || access.writes.covers(table_name)))
    {
        return Err(Denial::ForeignRead {
            table: table_name.to_owned(),
        });
    }
    if access.writes.lets_fts5_watch(&context) {
        return Ok(());
    }
    apply_rule(context, |table| access.writes.covers(table))
}

/// Refuses a read of one of `unreadable`.
fn refuse_reading(
    context: &AuthContext<'_>,
    unreadable: &BTreeSet<&'static str>,
) -> Result<(), Denial> {
    match context.action {
        AuthAction::Read { table_name, .. }
            if reads_main(context) && owns(unreadable, table_name) =>
        {
            Err(Denial::ForeignRead {
                table: table_name.to_owned(),
            })
        }
        _ => Ok(()),
    }
}

/// The names SQLite gives its schema tables and the table holding the
/// `AUTOINCREMENT` high-water marks, which creating a table writes.
const SCHEMA_TABLE: &str = "sqlite_master";
const TEMP_SCHEMA_TABLE: &str = "sqlite_temp_master";
const SEQUENCE_TABLE: &str = "sqlite_sequence";

fn schema_rule(context: AuthContext<'_>, tables: &Written) -> Result<(), Denial> {
    if let Some(verdict) = read_rule(&context) {
        return verdict;
    }
    let owned = |table: &str| in_main(&context) && tables.covers(table);
    let full_text = tables.form == DerivedForm::FullText;
    let foreign = |table: &str| {
        Err(Denial::ForeignTable {
            table: table.to_owned(),
        })
    };
    match context.action {
        AuthAction::CreateVtable {
            table_name,
            module_name: "fts5",
        } if full_text => {
            if owned(table_name) {
                Ok(())
            } else {
                foreign(table_name)
            }
        }
        // FTS5 fills its shadow tables, and the schema sets the options.
        AuthAction::Insert { table_name } if full_text && owned(table_name) => Ok(()),
        AuthAction::Pragma { .. } if tables.lets_fts5_watch(&context) => Ok(()),
        AuthAction::CreateTable { table_name } => {
            if owned(table_name) || (in_main(&context) && table_name == SEQUENCE_TABLE) {
                Ok(())
            } else {
                foreign(table_name)
            }
        }
        AuthAction::CreateIndex { table_name, .. } => {
            if owned(table_name) {
                Ok(())
            } else {
                foreign(table_name)
            }
        }
        AuthAction::Insert { table_name } | AuthAction::Update { table_name, .. } => {
            if in_main(&context) && table_name == SCHEMA_TABLE {
                Ok(())
            } else {
                foreign(table_name)
            }
        }
        // SQLite authorizes filling a new index as a REINDEX of it, and the
        // index itself was authorized on an owned table just before.
        AuthAction::Reindex { .. } => Ok(()),
        AuthAction::Delete { table_name } => foreign(table_name),
        action => Err(statement(action)),
    }
}

fn statement(action: AuthAction<'_>) -> Denial {
    let statement = match action {
        AuthAction::CreateTable { .. } | AuthAction::CreateTempTable { .. } => "CREATE TABLE",
        AuthAction::CreateIndex { .. } | AuthAction::CreateTempIndex { .. } => "CREATE INDEX",
        AuthAction::CreateTrigger { .. } | AuthAction::CreateTempTrigger { .. } => "CREATE TRIGGER",
        AuthAction::CreateView { .. } | AuthAction::CreateTempView { .. } => "CREATE VIEW",
        AuthAction::CreateVtable { .. } => "CREATE VIRTUAL TABLE",
        AuthAction::DropTable { .. }
        | AuthAction::DropTempTable { .. }
        | AuthAction::DropIndex { .. }
        | AuthAction::DropTempIndex { .. }
        | AuthAction::DropTrigger { .. }
        | AuthAction::DropTempTrigger { .. }
        | AuthAction::DropView { .. }
        | AuthAction::DropTempView { .. }
        | AuthAction::DropVtable { .. } => "DROP",
        AuthAction::AlterTable { .. } => "ALTER TABLE",
        AuthAction::Pragma { .. } => "PRAGMA",
        AuthAction::Transaction { .. } => "transaction control",
        AuthAction::Savepoint { .. } => "SAVEPOINT",
        AuthAction::Attach { .. } => "ATTACH",
        AuthAction::Detach { .. } => "DETACH",
        AuthAction::Reindex { .. } => "REINDEX",
        AuthAction::Analyze { .. } => "ANALYZE",
        _ => "a statement this build does not classify",
    };
    Denial::Statement { statement }
}

/// SQL on the open transaction, with refusals reported as such.
struct Sql<'a> {
    connection: &'a Connection,
    guard: &'a WriteGuard,
}

impl Sql<'_> {
    fn error(&self, error: rusqlite::Error) -> TxError {
        match self.guard.denial() {
            Some(denial) => TxError::Refused(denial),
            None => TxError::Sql(error),
        }
    }

    fn execute(&self, sql: &str, params: impl Params) -> Result<usize, TxError> {
        self.connection
            .execute(sql, params)
            .map_err(|error| self.error(error))
    }

    fn execute_batch(&self, sql: &str) -> Result<(), TxError> {
        self.connection
            .execute_batch(sql)
            .map_err(|error| self.error(error))
    }

    fn statement(&self, sql: &str) -> Result<Statement<'_>, TxError> {
        let statement = self
            .connection
            .prepare(sql)
            .map_err(|error| self.error(error))?;
        Ok(Statement {
            statement,
            guard: self.guard,
        })
    }

    fn query_optional<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, TxError> {
        self.connection
            .query_row(sql, params, map)
            .optional()
            .map_err(|error| self.error(error))
    }

    fn query_rows<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, TxError> {
        let mut statement = self
            .connection
            .prepare(sql)
            .map_err(|error| self.error(error))?;
        statement
            .query_map(params, map)
            .and_then(|rows| rows.collect())
            .map_err(|error| self.error(error))
    }
}

/// A statement run several times with other parameters. It borrows the
/// handle that prepared it, so it never outlives the step, and thus the
/// scope, it was authorized in.
pub struct Statement<'a> {
    statement: rusqlite::Statement<'a>,
    guard: &'a WriteGuard,
}

impl Statement<'_> {
    fn error(&self, error: rusqlite::Error) -> TxError {
        match self.guard.denial() {
            Some(denial) => TxError::Refused(denial),
            None => TxError::Sql(error),
        }
    }

    /// Runs it and returns the number of rows it changed.
    pub fn execute(&mut self, params: impl Params) -> Result<usize, TxError> {
        self.statement
            .execute(params)
            .map_err(|error| self.error(error))
    }

    /// The first row it gives, mapped by `map`, if there is one.
    pub fn query_optional<T>(
        &mut self,
        params: impl Params,
        map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, TxError> {
        self.statement
            .query_row(params, map)
            .optional()
            .map_err(|error| self.error(error))
    }

    /// Every row it gives, mapped by `map`.
    pub fn query_rows<T>(
        &mut self,
        params: impl Params,
        map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, TxError> {
        let rows = self
            .statement
            .query_map(params, map)
            .and_then(|rows| rows.collect());
        rows.map_err(|error| self.error(error))
    }
}

/// The transaction a family's `apply` writes through: SQL on the write
/// transaction of one database, holding no clock, randomness, network,
/// blob, setting or other store. Only the store's writer makes one, and it
/// hands it to the `apply` of a registered family, whose writes it limits
/// to that family's tables.
pub struct Tx<'a> {
    sql: Sql<'a>,
}

impl<'a> Tx<'a> {
    pub(crate) fn new(connection: &'a Connection, guard: &'a WriteGuard) -> Self {
        Self {
            sql: Sql { connection, guard },
        }
    }

    /// Prepares a statement to run for each of many rows.
    pub fn statement(&self, sql: &str) -> Result<Statement<'_>, TxError> {
        self.sql.statement(sql)
    }

    /// Runs one statement and returns the number of rows it changed.
    pub fn execute(&self, sql: &str, params: impl Params) -> Result<usize, TxError> {
        self.sql.execute(sql, params)
    }

    /// Runs statements separated by semicolons, without parameters.
    pub fn execute_batch(&self, sql: &str) -> Result<(), TxError> {
        self.sql.execute_batch(sql)
    }

    /// The first row of a query, mapped by `map`, if there is one.
    pub fn query_optional<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, TxError> {
        self.sql.query_optional(sql, params, map)
    }

    /// Every row of a query, mapped by `map`.
    pub fn query_rows<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, TxError> {
        self.sql.query_rows(sql, params, map)
    }
}

/// The handle derived rows are written through: SQL on the write
/// transaction that writes one derived table, with its companions, and
/// nothing else. Handed to the rows a batch carries
/// ([`Batch::derive`](crate::Batch::derive)), it reads that table only;
/// handed to a builder or a step of a build
/// ([`DerivedTable::rebuild`](crate::DerivedTable::rebuild)), it reads the
/// database's op-logged tables and that table.
pub struct DerivedTx<'a> {
    sql: Sql<'a>,
}

impl<'a> DerivedTx<'a> {
    pub(crate) fn new(connection: &'a Connection, guard: &'a WriteGuard) -> Self {
        Self {
            sql: Sql { connection, guard },
        }
    }

    /// Prepares a statement to run for each of many rows.
    pub fn statement(&self, sql: &str) -> Result<Statement<'_>, TxError> {
        self.sql.statement(sql)
    }

    /// Runs one statement and returns the number of rows it changed.
    pub fn execute(&self, sql: &str, params: impl Params) -> Result<usize, TxError> {
        self.sql.execute(sql, params)
    }

    /// The first row of a query, mapped by `map`, if there is one.
    pub fn query_optional<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, TxError> {
        self.sql.query_optional(sql, params, map)
    }

    /// Every row of a query, mapped by `map`.
    pub fn query_rows<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, TxError> {
        self.sql.query_rows(sql, params, map)
    }
}

/// The handle journal rows are written through
/// ([`JournalRows`](crate::JournalRows)): SQL on the journal's group-commit
/// transaction that reads and writes one journal table and nothing else.
pub struct JournalTx<'a> {
    sql: Sql<'a>,
}

impl<'a> JournalTx<'a> {
    pub(crate) fn new(connection: &'a Connection, guard: &'a WriteGuard) -> Self {
        Self {
            sql: Sql { connection, guard },
        }
    }

    /// Runs one statement and returns the number of rows it changed.
    pub fn execute(&self, sql: &str, params: impl Params) -> Result<usize, TxError> {
        self.sql.execute(sql, params)
    }

    /// The first row of a query, mapped by `map`, if there is one.
    pub fn query_optional<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, TxError> {
        self.sql.query_optional(sql, params, map)
    }
}

/// What a `prepare` learns of the batch its op is in.
#[derive(Clone, Copy)]
pub(crate) struct BatchContext<'a> {
    pub(crate) actor: &'a Actor,
    pub(crate) origin: Origin,
    pub(crate) at_unix_ms: i64,
    /// The live server DEK generations, for a batch of `global.db`.
    pub(crate) server_deks: Option<&'a Mutex<Arc<Keyring>>>,
}

/// What a family's `prepare` may do: read the database inside the write
/// transaction, learn the op's [`Seq`] and the actor, origin and time of its batch,
/// allocate ids, check the blobs the op names and, in `global.db`, compute
/// MACs under the server DEK. It sees the effects of the ops before it in
/// the same batch.
pub struct Prepare<'a> {
    sql: Sql<'a>,
    seq: Seq,
    context: BatchContext<'a>,
    tables: &'a BTreeSet<&'static str>,
    on_pool: &'a OnPool,
    blobs: BlobScope,
}

impl<'a> Prepare<'a> {
    pub(crate) fn new(
        connection: &'a Connection,
        guard: &'a WriteGuard,
        seq: Seq,
        context: BatchContext<'a>,
        tables: &'a BTreeSet<&'static str>,
        on_pool: &'a OnPool,
        blobs: BlobScope,
    ) -> Self {
        Self {
            sql: Sql { connection, guard },
            seq,
            context,
            tables,
            on_pool,
            blobs,
        }
    }

    /// The blob checks this `prepare` made.
    pub(crate) fn into_blobs(self) -> BlobScope {
        self.blobs
    }

    /// Checks that account blob `blob` exists in this account's blob
    /// directory, for an op that records a reference to it (AD-8): call it
    /// for every account blob the op names, a new one or one stored
    /// already. In the same transaction, the reference clears the blob's
    /// collection mark, so a blob reused inside the grace stays. A missing
    /// blob, or any database but an account one, is refused; the writer
    /// then fails the op with
    /// [`StoreError::BlobRefused`](crate::StoreError::BlobRefused) even if
    /// the family ignores the error.
    pub fn reference_account_blob(&mut self, blob: &BlobId) -> Result<(), TxError> {
        self.blobs
            .reference(
                self.on_pool,
                BlobKind::Account,
                blob.to_string(),
                account_blob_relative(blob),
            )
            .map_err(TxError::Blob)
    }

    /// Checks that queue blob `blob` exists, for an op of `queue.db` that
    /// records a reference to it, like
    /// [`Prepare::reference_account_blob`]; any other database is
    /// refused.
    pub fn reference_queue_blob(&mut self, blob: &QueueBlobId) -> Result<(), TxError> {
        let text = blob.to_string();
        self.blobs
            .reference(self.on_pool, BlobKind::Queue, text.clone(), text)
            .map_err(TxError::Blob)
    }

    /// The position this op will have in the database's `oplog`.
    pub fn seq(&self) -> Seq {
        self.seq
    }

    /// Who makes the batch, as its envelopes record it.
    pub fn actor(&self) -> &Actor {
        self.context.actor
    }

    /// The path the batch came through, as its envelopes record it.
    pub fn origin(&self) -> Origin {
        self.context.origin
    }

    /// Prepares a query to run for each of many rows.
    pub fn statement(&self, sql: &str) -> Result<Statement<'_>, TxError> {
        self.sql.statement(sql)
    }

    /// When the batch was made, as its envelopes record it (UTC Unix
    /// milliseconds).
    pub fn at_unix_ms(&self) -> i64 {
        self.context.at_unix_ms
    }

    /// The newest server DEK generation, to compute a MAC under it with
    /// [`Prepare::server_mac_key`]. The op carries the MAC and names the
    /// generation in a column its table declares ([`KeyedHashColumns`]):
    /// the retirement of the generation counts those rows with the write
    /// connection held, so none is left naming a retired one. Refused
    /// outside `global.db`.
    ///
    /// [`KeyedHashColumns`]: crate::KeyedHashColumns
    pub fn newest_server_generation(&self) -> Result<KeyGeneration, TxError> {
        let keyring = self.server_deks()?;
        keyring
            .newest_generation()
            .ok_or(TxError::ServerKey(CryptoError::EmptyKeyring(
                keyring.kind(),
            )))
    }

    /// The MAC key of `label` within `scope`, from the live server DEK
    /// generation `generation`. Refused outside `global.db`. `apply` gets
    /// no key: it writes what the op carries, so replay needs none.
    pub fn server_mac_key(
        &self,
        generation: KeyGeneration,
        label: MacLabel,
        scope: &[u8],
    ) -> Result<MacKey, TxError> {
        self.server_deks()?
            .get(generation)
            .and_then(|dek| dek.mac_key(label, scope))
            .map_err(TxError::ServerKey)
    }

    /// Refuses a `generation` that is not live, for an op carrying a value
    /// sealed before it was submitted
    /// ([`Store::seal_signing_key`](crate::Store::seal_signing_key)): the
    /// generation may have retired since, and its row would never open.
    pub fn check_server_generation(&self, generation: KeyGeneration) -> Result<(), TxError> {
        self.server_deks()?
            .get(generation)
            .map(drop)
            .map_err(TxError::ServerKey)
    }

    /// The live generations now: the caller holds the write connection, so
    /// no retirement passes between this reading and the commit.
    fn server_deks(&self) -> Result<Arc<Keyring>, TxError> {
        self.context
            .server_deks
            .map(|server_deks| Arc::clone(&lock(server_deks)))
            .ok_or(TxError::ServerKeyOutsideGlobal)
    }

    /// The first row of a query, mapped by `map`, if there is one.
    pub fn query_optional<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, TxError> {
        self.sql.query_optional(sql, params, map)
    }

    /// Every row of a query, mapped by `map`.
    pub fn query_rows<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, TxError> {
        self.sql.query_rows(sql, params, map)
    }

    /// Allocates the next id of `table`, one of the family's own tables
    /// with an `INTEGER PRIMARY KEY AUTOINCREMENT` key. The value is
    /// above every id the table ever held or was allocated, deleted rows
    /// included, and is recorded at once, so no later allocation returns
    /// it again; the op's `apply` inserts the row under that id.
    pub fn allocate<I: AllocatedId>(&mut self, table: &str) -> Result<I, TxError> {
        if !owns(self.tables, table) {
            return Err(TxError::Refused(Denial::ForeignTable {
                table: table.to_owned(),
            }));
        }
        let _store = self.sql.guard.enter(Scope::Store);
        let schema: Option<String> = self.sql.query_optional(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )?;
        let integer_key = self.sql.query_rows(
            "SELECT upper(type) FROM pragma_table_info(?1) WHERE pk > 0",
            [table],
            |row| row.get::<_, String>(0),
        )? == ["INTEGER"];
        if !integer_key || !schema.as_deref().is_some_and(declares_autoincrement) {
            return Err(TxError::NotAllocating {
                table: table.to_owned(),
            });
        }
        let last: Option<i64> = self.sql.query_optional(
            "SELECT seq FROM sqlite_sequence WHERE name = ?1",
            [table],
            |row| row.get(0),
        )?;
        let next = last
            .unwrap_or(0)
            .checked_add(1)
            .and_then(|next| u64::try_from(next).ok())
            .and_then(NonZeroU64::new)
            .ok_or_else(|| TxError::IdsExhausted {
                table: table.to_owned(),
            })?;
        let stored = next.get() as i64;
        if last.is_some() {
            self.sql.execute(
                "UPDATE sqlite_sequence SET seq = ?2 WHERE name = ?1",
                (table, stored),
            )?;
        } else {
            self.sql.execute(
                "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
                (table, stored),
            )?;
        }
        Ok(I::from_allocated(next))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        NONDETERMINISTIC_FUNCTIONS, declares_autoincrement, nondeterministic_call,
        referenced_tables,
    };

    #[test]
    fn the_parents_of_every_foreign_key_are_found_however_they_are_written() {
        let sql = r#"CREATE TABLE t (
                         a INTEGER REFERENCES plain (id),
                         b INTEGER REFERENCES "Quoted ""Name""",
                         c INTEGER REFERENCES main.qualified,
                         d INTEGER REFERENCES [bracketed],
                         e TEXT DEFAULT 'REFERENCES in_a_string',
                         "references" TEXT, -- REFERENCES in_a_comment
                         FOREIGN KEY (a) REFERENCES `backquoted` (id)
                     ) STRICT"#;
        assert_eq!(
            referenced_tables(sql),
            [
                "plain",
                "Quoted \"Name\"",
                "qualified",
                "bracketed",
                "backquoted"
            ]
        );
    }

    #[test]
    fn a_schema_calling_a_banned_function_is_found_and_a_column_named_like_one_is_not() {
        for function in NONDETERMINISTIC_FUNCTIONS {
            let call = if function.starts_with("current_") {
                (*function).to_owned()
            } else {
                format!("{function} ()")
            };
            let sql = format!("CREATE TABLE t (id INTEGER, v ANY DEFAULT ({call}))");
            assert_eq!(nondeterministic_call(&sql), Some(*function), "{sql}");
        }
        for clean in [
            "CREATE TABLE t (date TEXT, \"random\" BLOB, note TEXT DEFAULT 'date(''now'')')",
            "CREATE TABLE t (id INTEGER) -- random()",
        ] {
            assert_eq!(nondeterministic_call(clean), None, "{clean}");
        }
    }

    #[test]
    fn autoincrement_counts_only_as_the_keyword_after_primary_key() {
        for declared in [
            "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT)",
            "CREATE TABLE t (id integer primary key desc on conflict abort autoincrement)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY /* why */ AUTOINCREMENT, label TEXT)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY -- note\n AUTOINCREMENT)",
        ] {
            assert!(declares_autoincrement(declared), "{declared}");
        }
        for undeclared in [
            "CREATE TABLE t (id INTEGER PRIMARY KEY)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY, note TEXT DEFAULT 'AUTOINCREMENT')",
            "CREATE TABLE t (id INTEGER PRIMARY KEY /* AUTOINCREMENT */)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY -- AUTOINCREMENT\n)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY, \"autoincrement\" TEXT)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY, autoincrement TEXT)",
        ] {
            assert!(!declares_autoincrement(undeclared), "{undeclared}");
        }
    }
}
