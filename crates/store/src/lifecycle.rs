//! The lifecycle registry (AD-17, NFR-23): every table, file kind and log
//! stream declares its personal data, retention, deletion hook and, for a
//! table or a log stream, its class.
//!
//! The binary assembles one [`LifecycleRegistry`] from its op
//! [`Registry`]: the store's own bookkeeping tables and the file kinds of
//! the data directory (registered here), each family's
//! [`OpFamily::LIFECYCLE`](crate::OpFamily::LIFECYCLE), and the log
//! streams it adds.
//! Building it refuses ([`LifecycleError`]):
//!
//! - a duplicate entry;
//! - a table a family owns (op-logged, derived or journal) that it does
//!   not register, a table it registers without owning it, or one it
//!   registers under another class than it owns it as;
//! - a store table of another class than bookkeeping, and a log stream of
//!   another class than journal or ephemeral;
//! - any entry of the key-file class but `server.keys`, which must be one;
//! - a lifecycle that does not hold together
//!   ([`Lifecycle::problem`]): personal data with no retention or that
//!   nothing deletes;
//! - an op-logged table holding personal data without an op log residue
//!   statement, and a statement that does not name its bounds.
//!
//! What the registry cannot see, a table that a store holds and nobody
//! registered (one a store creates outside the families), is found by
//! [`Store::lifecycle_gaps`], listing the tables of every open database:
//! the PR tier runs it on fresh stores of each kind. An FTS5 table's
//! shadow tables are covered by its own registration; SQLite's internal
//! `sqlite_` tables need none.
//!
//! A table of an account database also goes with the database file when
//! the account is destroyed (the `account.db` file kind says so); its own
//! deletion hook is what removes its rows while the account lives.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path};
use std::sync::Arc;

use tabellarius_types::family::FamilyId;
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, LifecycleProblem, OpLogResidue,
    PersonalData, ResidueBound, Retention,
};
use tabellarius_types::limits::{BLOB_COLLECTION_GRACE, INTENT_APPLIED_RETENTION};

use crate::Store;
use crate::blobs::TEMPORARY_PREFIX;
use crate::consumers::WATERMARKS_TABLE;
use crate::database::{
    BLOB_MARKS_TABLE, DERIVED_BUILDERS_TABLE, DERIVED_BUILDS_TABLE, DatabaseName, OP_KINDS_TABLE,
    PAGE_KEYS_TABLE, REPLAY_MARK_TABLE, SNAPSHOT_TABLE, TRUNCATION_TABLE, VERSIONS_TABLE,
    names_blobs,
};
use crate::error::StoreError;
use crate::freshness::{FRESHNESS_TABLE, RESTORE_EPOCH_TABLE};
use crate::intents::{APPLIED_INTENTS_TABLE, INTENTS_TABLE, records_intents};
use crate::ops::DatabaseKind;
use crate::registry::{OPLOG_TABLE, Registry};
use crate::tree;
use crate::wall_clock::WALL_CLOCK_TABLE;

/// The lifecycle of one table of one kind of database, as its owner
/// registers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableLifecycle {
    /// The table.
    pub table: &'static str,
    /// The kind of database holding it.
    pub database: DatabaseKind,
    /// Its class: what the owner owns it as.
    pub class: LifecycleClass,
    /// What it holds, how long, and what deletes it.
    pub lifecycle: Lifecycle,
    /// What its entities leave in the op log once deleted: required of an
    /// op-logged table holding personal data, refused on any other class.
    pub residue: Option<OpLogResidue>,
}

/// The lifecycle of a kind of file of the data directory (AD-4). A file
/// kind has no class, except `server.keys`, the only entry of the
/// key-file class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileKind {
    /// Its path relative to the data directory, `/`-separated: a segment
    /// `<name>` stands for any one segment but a temporary file's (one
    /// starting with `tmp-`, the prefix of the store's temporary files), a
    /// segment `tmp-<name>` for one temporary file's, and a last segment
    /// `**` for one or more. A `.`
    /// segment never appears in it.
    pub path: &'static str,
    /// What it is, when it has a class.
    pub class: Option<LifecycleClass>,
    /// What it holds, how long, and what deletes it.
    pub lifecycle: Lifecycle,
    /// Why it is there.
    pub note: &'static str,
}

impl FileKind {
    /// Whether `relative`, a path relative to the data directory, is a file
    /// of this kind. `.` components are ignored; any other component that
    /// is not a plain name (a root, `..`, a name that is not UTF-8) matches
    /// no kind.
    pub fn matches(&self, relative: &Path) -> bool {
        let mut segments = relative
            .components()
            .filter(|component| *component != Component::CurDir)
            .map(|component| match component {
                Component::Normal(segment) => segment.to_str(),
                _ => None,
            });
        let mut pattern = self.path.split('/').peekable();
        while let Some(expected) = pattern.next() {
            if expected == "**" && pattern.peek().is_none() {
                return segments.next().flatten().is_some()
                    && segments.all(|segment| segment.is_some());
            }
            let Some(Some(segment)) = segments.next() else {
                return false;
            };
            let matched = match expected.find('<').filter(|_| expected.ends_with('>')) {
                Some(0) => !segment.starts_with(TEMPORARY_PREFIX),
                Some(prefix) => {
                    let prefix = &expected[..prefix];
                    segment.len() > prefix.len() && segment.starts_with(prefix)
                }
                None => expected == segment,
            };
            if !matched {
                return false;
            }
        }
        segments.next().is_none()
    }
}

/// The lifecycle of a log stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogStream {
    /// Its name.
    pub name: &'static str,
    /// Its class: journal or ephemeral.
    pub class: LifecycleClass,
    /// What it holds, how long, and what deletes it.
    pub lifecycle: Lifecycle,
}

/// Who registered a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableOwner {
    /// The store, for its bookkeeping.
    Store,
    /// An op family, for a table it owns.
    Family(FamilyId),
}

impl fmt::Display for TableOwner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TableOwner::Store => formatter.write_str("the store"),
            TableOwner::Family(family) => write!(formatter, "family {family}"),
        }
    }
}

/// A registered table and who registered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisteredTable {
    /// Who registered it.
    pub owner: TableOwner,
    /// What it registered.
    pub registration: TableLifecycle,
}

/// Why a lifecycle registry was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LifecycleError {
    /// One table registered twice in one kind of database.
    #[error("table {table} of the {database} databases is registered twice")]
    DuplicateTable {
        /// The table.
        table: &'static str,
        /// The kind of database.
        database: DatabaseKind,
    },

    /// One file kind registered twice.
    #[error("file kind {path} is registered twice")]
    DuplicateFileKind {
        /// Its path.
        path: &'static str,
    },

    /// One log stream registered twice.
    #[error("log stream {name} is registered twice")]
    DuplicateLogStream {
        /// Its name.
        name: &'static str,
    },

    /// A family registering a table it does not own.
    #[error("{family} registers table {table} of the {database} databases, which it does not own")]
    NotOwned {
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
        /// The kind of database.
        database: DatabaseKind,
    },

    /// A table a family owns and does not register.
    #[error(
        "{family} owns table {table} of the {database} databases and does not register its lifecycle"
    )]
    Unregistered {
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
        /// The kind of database.
        database: DatabaseKind,
    },

    /// A store table of another class than bookkeeping.
    #[error("the store registers table {table} as {class}; its own tables are bookkeeping")]
    StoreTableClass {
        /// The table.
        table: &'static str,
        /// The class it declares.
        class: LifecycleClass,
    },

    /// A log stream of another class than journal or ephemeral.
    #[error("log stream {name} declares class {class}; a log stream is journal or ephemeral")]
    LogStreamClass {
        /// Its name.
        name: &'static str,
        /// The class it declares.
        class: LifecycleClass,
    },

    /// A lifecycle that does not hold together.
    #[error("the lifecycle of {entry} is refused: {problem}")]
    Inconsistent {
        /// The entry.
        entry: String,
        /// What is wrong.
        problem: LifecycleProblem,
    },

    /// An op-logged table holding personal data without a residue
    /// statement.
    #[error(
        "op-logged table {table} holds {personal_data:?} personal data and states no op log residue"
    )]
    ResidueMissing {
        /// The table.
        table: &'static str,
        /// What it holds.
        personal_data: PersonalData,
    },

    /// A family registering a table it owns under another class.
    #[error(
        "{family} registers table {table} of the {database} databases as {declared}, but owns it as {owned_as}"
    )]
    ClassMismatch {
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
        /// The kind of database.
        database: DatabaseKind,
        /// The class registered.
        declared: LifecycleClass,
        /// The class it owns the table as.
        owned_as: LifecycleClass,
    },

    /// An entry other than `server.keys` declaring the key-file class.
    #[error("{entry} declares the key-file class, which only server.keys has")]
    SecondKeyFile {
        /// The entry.
        entry: String,
    },

    /// `server.keys` registered under another class, or none.
    #[error("server.keys is registered as {declared:?}; it is the key file")]
    ServerKeysClass {
        /// The class it declares.
        declared: Option<LifecycleClass>,
    },

    /// No `server.keys` entry.
    #[error("server.keys, the key file, is not registered")]
    ServerKeysMissing,

    /// A file kind other than `server.keys` declaring a class.
    #[error("file kind {path} declares class {class}; file kinds have none")]
    FileKindClass {
        /// Its path.
        path: &'static str,
        /// The class it declares.
        class: LifecycleClass,
    },

    /// A residue statement that does not name a bound AD-17 requires.
    #[error("the op log residue of table {table} does not say it is bounded by {missing}")]
    ResidueUnbounded {
        /// The table.
        table: &'static str,
        /// The bound it leaves out.
        missing: ResidueBound,
    },

    /// A residue statement that does not say what stays.
    #[error("the op log residue of table {table} does not say what stays in the log")]
    ResidueUnstated {
        /// The table.
        table: &'static str,
    },

    /// A residue statement on a table whose writes are not logged.
    #[error("table {table} is {class}: no op of it stays in the log, so it has no op log residue")]
    ResidueWithoutOps {
        /// The table.
        table: &'static str,
        /// Its class.
        class: LifecycleClass,
    },
}

/// Every table, file kind and log stream with its lifecycle.
///
/// ```
/// use tabellarius_store::{KeyringFamily, LifecycleRegistry, Registry};
/// use tabellarius_types::lifecycle::LifecycleClass;
///
/// let registry = Registry::builder().family::<KeyringFamily>().build().expect("registry");
/// let lifecycle = LifecycleRegistry::builder(&registry).build().expect("lifecycle");
/// let key_files: Vec<_> = lifecycle
///     .file_kinds()
///     .iter()
///     .filter(|kind| kind.class == Some(LifecycleClass::KeyFile))
///     .collect();
/// assert_eq!(key_files.len(), 1);
/// assert_eq!(key_files[0].path, "server.keys");
/// ```
#[derive(Debug)]
pub struct LifecycleRegistry {
    tables: BTreeMap<(DatabaseKind, String), RegisteredTable>,
    file_kinds: Vec<FileKind>,
    log_streams: Vec<LogStream>,
}

impl LifecycleRegistry {
    /// A builder holding the store's own tables and file kinds and the
    /// table registrations of every family of `registry`.
    pub fn builder(registry: &Registry) -> LifecycleRegistryBuilder {
        let mut builder = LifecycleRegistryBuilder::families(registry);
        builder.tables.extend(
            store_tables()
                .into_iter()
                .map(|table| (TableOwner::Store, table)),
        );
        builder.file_kinds.extend_from_slice(FILE_KINDS);
        builder
    }

    /// The registration of `table` in databases of kind `database`.
    pub fn table(&self, database: DatabaseKind, table: &str) -> Option<&RegisteredTable> {
        self.tables.get(&(database, table.to_ascii_lowercase()))
    }

    /// Every registered table.
    pub fn tables(&self) -> impl Iterator<Item = &RegisteredTable> {
        self.tables.values()
    }

    /// Every registered file kind.
    pub fn file_kinds(&self) -> &[FileKind] {
        &self.file_kinds
    }

    /// The file kind of `relative`, a path under the data directory.
    pub fn file_kind_of(&self, relative: &Path) -> Option<&FileKind> {
        self.file_kinds.iter().find(|kind| kind.matches(relative))
    }

    /// Every registered log stream.
    pub fn log_streams(&self) -> &[LogStream] {
        &self.log_streams
    }
}

/// A table a family owns: the family, the class it owns it as, its name.
type Owned = (FamilyId, LifecycleClass, &'static str);

/// Assembles a [`LifecycleRegistry`].
pub struct LifecycleRegistryBuilder {
    tables: Vec<(TableOwner, TableLifecycle)>,
    /// What each family owns, by kind of database and lowercase name: the
    /// family, the class it owns the table as, and the table's name.
    owned: BTreeMap<(DatabaseKind, String), Owned>,
    file_kinds: Vec<FileKind>,
    log_streams: Vec<LogStream>,
}

impl LifecycleRegistryBuilder {
    /// The registrations of the families of `registry`, without the
    /// store's own.
    pub(crate) fn families(registry: &Registry) -> Self {
        let mut owned = BTreeMap::new();
        let mut tables = Vec::new();
        for entry in registry.families() {
            let mut own = |database: DatabaseKind, name: &'static str, class| {
                owned.insert(
                    (database, name.to_ascii_lowercase()),
                    (entry.id, class, name),
                );
            };
            for table in entry.tables {
                own(table.database, table.name, LifecycleClass::OpLogged);
            }
            for table in &entry.derived {
                for name in table.tables() {
                    own(table.database, name, LifecycleClass::Derived);
                }
            }
            for table in entry.journal {
                own(table.database, table.name, LifecycleClass::Journal);
            }
            tables.extend(
                entry
                    .lifecycle
                    .iter()
                    .map(|table| (TableOwner::Family(entry.id), *table)),
            );
        }
        Self {
            tables,
            owned,
            file_kinds: Vec::new(),
            log_streams: Vec::new(),
        }
    }

    /// Adds a log stream.
    pub fn log_stream(mut self, stream: LogStream) -> Self {
        self.log_streams.push(stream);
        self
    }

    /// Adds a file kind; only the store registers file kinds.
    #[cfg(test)]
    pub(crate) fn file_kind(mut self, kind: FileKind) -> Self {
        self.file_kinds.push(kind);
        self
    }

    /// Adds a table of the store's.
    #[cfg(test)]
    pub(crate) fn store_table(mut self, table: TableLifecycle) -> Self {
        self.tables.push((TableOwner::Store, table));
        self
    }

    /// Adds a table registration of `family`, after its own.
    #[cfg(test)]
    pub(crate) fn family_table(mut self, family: FamilyId, table: TableLifecycle) -> Self {
        self.tables.push((TableOwner::Family(family), table));
        self
    }

    /// The registry, or the first rule an entry breaks.
    pub fn build(self) -> Result<LifecycleRegistry, LifecycleError> {
        let mut tables = BTreeMap::new();
        for (owner, table) in self.tables {
            check_table(owner, &table, &self.owned)?;
            let key = (table.database, table.table.to_ascii_lowercase());
            if tables.contains_key(&key) {
                return Err(LifecycleError::DuplicateTable {
                    table: table.table,
                    database: table.database,
                });
            }
            tables.insert(
                key,
                RegisteredTable {
                    owner,
                    registration: table,
                },
            );
        }
        if let Some((&(database, _), &(family, _, table))) = self
            .owned
            .iter()
            .find(|(key, _)| !tables.contains_key(*key))
        {
            return Err(LifecycleError::Unregistered {
                family,
                table,
                database,
            });
        }
        let mut server_keys = false;
        for (index, kind) in self.file_kinds.iter().enumerate() {
            consistent(&format!("file kind {}", kind.path), &kind.lifecycle)?;
            if self.file_kinds[..index]
                .iter()
                .any(|earlier| earlier.path == kind.path)
            {
                return Err(LifecycleError::DuplicateFileKind { path: kind.path });
            }
            if kind.path == tree::SERVER_KEYS {
                if kind.class != Some(LifecycleClass::KeyFile) {
                    return Err(LifecycleError::ServerKeysClass {
                        declared: kind.class,
                    });
                }
                server_keys = true;
            } else {
                match kind.class {
                    Some(LifecycleClass::KeyFile) => {
                        return Err(LifecycleError::SecondKeyFile {
                            entry: format!("file kind {}", kind.path),
                        });
                    }
                    Some(class) => {
                        return Err(LifecycleError::FileKindClass {
                            path: kind.path,
                            class,
                        });
                    }
                    None => {}
                }
            }
        }
        if !server_keys {
            return Err(LifecycleError::ServerKeysMissing);
        }
        for (index, stream) in self.log_streams.iter().enumerate() {
            if self.log_streams[..index]
                .iter()
                .any(|earlier| earlier.name == stream.name)
            {
                return Err(LifecycleError::DuplicateLogStream { name: stream.name });
            }
            match stream.class {
                LifecycleClass::KeyFile => {
                    return Err(LifecycleError::SecondKeyFile {
                        entry: format!("log stream {}", stream.name),
                    });
                }
                LifecycleClass::Journal | LifecycleClass::Ephemeral => {}
                class => {
                    return Err(LifecycleError::LogStreamClass {
                        name: stream.name,
                        class,
                    });
                }
            }
            consistent(&format!("log stream {}", stream.name), &stream.lifecycle)?;
        }
        Ok(LifecycleRegistry {
            tables,
            file_kinds: self.file_kinds,
            log_streams: self.log_streams,
        })
    }
}

/// Refuses a lifecycle that does not hold together.
fn consistent(entry: &str, lifecycle: &Lifecycle) -> Result<(), LifecycleError> {
    match lifecycle.problem() {
        Some(problem) => Err(LifecycleError::Inconsistent {
            entry: entry.to_owned(),
            problem,
        }),
        None => Ok(()),
    }
}

fn check_table(
    owner: TableOwner,
    table: &TableLifecycle,
    owned: &BTreeMap<(DatabaseKind, String), Owned>,
) -> Result<(), LifecycleError> {
    let entry = format!(
        "table {} of the {} databases ({owner})",
        table.table, table.database
    );
    if table.class == LifecycleClass::KeyFile {
        return Err(LifecycleError::SecondKeyFile { entry });
    }
    consistent(&entry, &table.lifecycle)?;
    if owner == TableOwner::Store && table.class != LifecycleClass::Bookkeeping {
        return Err(LifecycleError::StoreTableClass {
            table: table.table,
            class: table.class,
        });
    }
    if table.residue.is_none()
        && table.class == LifecycleClass::OpLogged
        && table.lifecycle.personal_data != PersonalData::None
    {
        return Err(LifecycleError::ResidueMissing {
            table: table.table,
            personal_data: table.lifecycle.personal_data,
        });
    }
    if let Some(residue) = table.residue {
        if table.class != LifecycleClass::OpLogged {
            return Err(LifecycleError::ResidueWithoutOps {
                table: table.table,
                class: table.class,
            });
        }
        if residue.what.trim().is_empty() {
            return Err(LifecycleError::ResidueUnstated { table: table.table });
        }
        if let Some(missing) = residue.missing_bound() {
            return Err(LifecycleError::ResidueUnbounded {
                table: table.table,
                missing,
            });
        }
    }
    let TableOwner::Family(family) = owner else {
        return Ok(());
    };
    match owned.get(&(table.database, table.table.to_ascii_lowercase())) {
        Some(&(owning, owned_as, _)) if owning == family => {
            if owned_as == table.class {
                Ok(())
            } else {
                Err(LifecycleError::ClassMismatch {
                    family,
                    table: table.table,
                    database: table.database,
                    declared: table.class,
                    owned_as,
                })
            }
        }
        _ => Err(LifecycleError::NotOwned {
            family,
            table: table.table,
            database: table.database,
        }),
    }
}

/// The op log of each database: any op's payload, kept until the log is
/// truncated (AD-5 Retention).
const OPLOG: Lifecycle = Lifecycle {
    personal_data: PersonalData::Mixed,
    retention: Retention::UntilEvent(LifecycleEvent::OpLogTruncated),
    deletion: &[DeletionHook::RetentionPrune],
};

/// The intents of a home database: the payload and the actor of each flow
/// (AD-27). An open intent is kept until it completes or an operator
/// settles it, however long that takes; a completed one is pruned
/// [`INTENT_RETENTION`](tabellarius_types::limits::INTENT_RETENTION)
/// after it completed.
const INTENTS: Lifecycle = Lifecycle {
    personal_data: PersonalData::Mixed,
    retention: Retention::UntilEvent(LifecycleEvent::IntentSettled),
    deletion: &[DeletionHook::RetentionPrune],
};

/// The intents applied in a database, by id: caller-derived ids, pruned
/// [`INTENT_APPLIED_RETENTION`] after they were recorded (AD-27).
const APPLIED_INTENTS: Lifecycle = Lifecycle {
    personal_data: PersonalData::Metadata,
    retention: Retention::Fixed(INTENT_APPLIED_RETENTION),
    deletion: &[DeletionHook::RetentionPrune],
};

const fn bookkeeping(
    table: &'static str,
    database: DatabaseKind,
    lifecycle: Lifecycle,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database,
        class: LifecycleClass::Bookkeeping,
        lifecycle,
        residue: None,
    }
}

/// The store's own tables: the bookkeeping of every kind of database. The
/// keyring is an op family's table and registers with it.
fn store_tables() -> Vec<TableLifecycle> {
    let mut tables = Vec::new();
    for database in DatabaseKind::ALL {
        tables.extend([
            bookkeeping(OPLOG_TABLE, database, OPLOG),
            bookkeeping(VERSIONS_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(PAGE_KEYS_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(
                DERIVED_BUILDERS_TABLE,
                database,
                Lifecycle::NO_PERSONAL_DATA,
            ),
            bookkeeping(DERIVED_BUILDS_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(WATERMARKS_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(SNAPSHOT_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(TRUNCATION_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(REPLAY_MARK_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(FRESHNESS_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(RESTORE_EPOCH_TABLE, database, Lifecycle::NO_PERSONAL_DATA),
            bookkeeping(APPLIED_INTENTS_TABLE, database, APPLIED_INTENTS),
        ]);
    }
    tables.extend(
        DatabaseKind::ALL
            .into_iter()
            .filter(|&database| records_intents(database))
            .map(|database| bookkeeping(INTENTS_TABLE, database, INTENTS)),
    );
    tables.push(bookkeeping(
        OP_KINDS_TABLE,
        DatabaseKind::Global,
        Lifecycle::NO_PERSONAL_DATA,
    ));
    tables.push(bookkeeping(
        WALL_CLOCK_TABLE,
        DatabaseKind::Global,
        Lifecycle::NO_PERSONAL_DATA,
    ));
    tables.extend(
        DatabaseKind::ALL
            .into_iter()
            .filter(|&database| names_blobs(database))
            .map(|database| bookkeeping(BLOB_MARKS_TABLE, database, Lifecycle::NO_PERSONAL_DATA)),
    );
    tables
}

/// A server database file or its WAL: what its tables hold, for as long
/// as they hold it.
const SERVER_DATABASE: Lifecycle = Lifecycle {
    personal_data: PersonalData::Mixed,
    retention: Retention::FollowsContents,
    deletion: &[DeletionHook::FollowsContents],
};

/// An account's database file or its WAL: what its tables hold, until the
/// account is destroyed with them.
const ACCOUNT_DATABASE: Lifecycle = Lifecycle {
    personal_data: PersonalData::Mixed,
    retention: Retention::FollowsContents,
    deletion: &[
        DeletionHook::FollowsContents,
        DeletionHook::AccountDestruction,
    ],
};

/// The WAL index of a database: frame and page numbers, no row data. `vfs`
/// keeps it in process memory, so no such file is written; the kind is
/// registered so one appearing on disk is still accounted for.
const WAL_INDEX: Lifecycle = Lifecycle::NO_PERSONAL_DATA;

/// A queue blob: kept while a row references it, then deleted at once by its
/// owner, or collected after the grace period (AD-8).
const QUEUE_BLOB: Lifecycle = Lifecycle {
    personal_data: PersonalData::Content,
    retention: Retention::UntilEvent(LifecycleEvent::LastReferenceRemoved),
    deletion: &[DeletionHook::OwningOp, DeletionHook::BlobCollection],
};

/// An account blob: collected like a queue blob, and destroyed with its
/// account.
const ACCOUNT_BLOB: Lifecycle = Lifecycle {
    deletion: &[
        DeletionHook::BlobCollection,
        DeletionHook::AccountDestruction,
    ],
    ..QUEUE_BLOB
};

/// The temporary file of a blob write: renamed into place, or removed when
/// the write fails; one a stopped process left is deleted by the blob
/// collection after the grace (AD-8).
const BLOB_WRITE: Lifecycle = Lifecycle {
    personal_data: PersonalData::Content,
    retention: Retention::Fixed(BLOB_COLLECTION_GRACE),
    deletion: &[DeletionHook::BlobCollection],
};

/// The file kinds of the data directory (AD-4).
const FILE_KINDS: &[FileKind] = &[
    FileKind {
        path: tree::LOCK_FILE,
        class: None,
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        note: "the exclusive lock held by the process serving the data directory",
    },
    FileKind {
        path: tree::SERVER_KEYS,
        class: Some(LifecycleClass::KeyFile),
        lifecycle: Lifecycle::NO_PERSONAL_DATA,
        note: "the server DEK generations and the server lookup key, wrapped under the KEK; replaced atomically by setup, rotation and retirement",
    },
    FileKind {
        path: "server.keys.tmp",
        class: None,
        lifecycle: Lifecycle {
            personal_data: PersonalData::None,
            retention: Retention::UntilEvent(LifecycleEvent::ServerKeysReplaced),
            deletion: &[DeletionHook::None],
        },
        note: "the next server.keys while it is written (the server_keys temporary path); a stopped replacement leaves it until the next one",
    },
    FileKind {
        path: "global.db",
        class: None,
        lifecycle: SERVER_DATABASE,
        note: "server-wide state under the server DEK",
    },
    FileKind {
        path: "global.db-wal",
        class: None,
        lifecycle: SERVER_DATABASE,
        note: "the write-ahead log of global.db",
    },
    FileKind {
        path: "global.db-shm",
        class: None,
        lifecycle: WAL_INDEX,
        note: "the WAL index of global.db, which vfs keeps in process memory: no such file is written",
    },
    FileKind {
        path: "queue.db",
        class: None,
        lifecycle: SERVER_DATABASE,
        note: "transit state under the server DEK",
    },
    FileKind {
        path: "queue.db-wal",
        class: None,
        lifecycle: SERVER_DATABASE,
        note: "the write-ahead log of queue.db",
    },
    FileKind {
        path: "queue.db-shm",
        class: None,
        lifecycle: WAL_INDEX,
        note: "the WAL index of queue.db, which vfs keeps in process memory: no such file is written",
    },
    FileKind {
        path: "accounts/<account>/account.db",
        class: None,
        lifecycle: ACCOUNT_DATABASE,
        note: "one account's state under its DEK",
    },
    FileKind {
        path: "accounts/<account>/account.db-wal",
        class: None,
        lifecycle: ACCOUNT_DATABASE,
        note: "the write-ahead log of an account database",
    },
    FileKind {
        path: "accounts/<account>/account.db-shm",
        class: None,
        lifecycle: WAL_INDEX,
        note: "the WAL index of an account database, which vfs keeps in process memory: no such file is written",
    },
    FileKind {
        path: "accounts/<account>/blobs/<ab>/<cd>/<blob>",
        class: None,
        lifecycle: ACCOUNT_BLOB,
        note: "an account blob, sealed under the account DEK",
    },
    FileKind {
        path: "accounts/<account>/blobs/tmp-<temporary>",
        class: None,
        lifecycle: BLOB_WRITE,
        note: "an account blob while it is written (the blobs temporary path); a stopped write leaves it until the blob collection",
    },
    FileKind {
        path: "queue/blobs/<blob>",
        class: None,
        lifecycle: QUEUE_BLOB,
        note: "a queued or in-transit body, sealed under the server DEK; deleted right after the commit that releases it, or by the blob collection when a crash prevents that",
    },
    FileKind {
        path: "queue/blobs/tmp-<temporary>",
        class: None,
        lifecycle: BLOB_WRITE,
        note: "a queue blob while it is written; a stopped write leaves it until the blob collection",
    },
    FileKind {
        path: "spool/**",
        class: None,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Content,
            retention: Retention::UntilEvent(LifecycleEvent::InboundTransactionEnds),
            deletion: &[DeletionHook::StartupSweep],
        },
        note: "an inbound message before its reply, or the page of a message while it is read on the Content origin, under a key of the process: ephemeral, written by the spool, which removes it when the transaction ends, or the answer; the startup sweep removes what a stopped process left",
    },
    FileKind {
        path: "shadow/**",
        class: None,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Mixed,
            retention: Retention::UntilEvent(LifecycleEvent::ShadowModeEnds),
            deletion: &[DeletionHook::RetentionPrune, DeletionHook::BlobCollection],
        },
        note: "the Shadow mode sample, its database and its messages, under its own DEK, excluded from backups; the end of the mode destroys the key, then the files, and a start removes the files that no live key opens",
    },
];

/// What [`Store::lifecycle_gaps`] finds wrong with a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapProblem {
    /// The database holds it and nobody registered it.
    Unregistered,
    /// It is registered for this kind of database, which does not hold it.
    Absent,
}

/// A table that a database and the lifecycle registry disagree on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleGap {
    /// The database.
    pub database: DatabaseName,
    /// The table.
    pub table: String,
    /// What is wrong.
    pub problem: GapProblem,
}

impl fmt::Display for LifecycleGap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.problem {
            GapProblem::Unregistered => write!(
                formatter,
                "table {} of {} has no lifecycle registration",
                self.table, self.database
            ),
            GapProblem::Absent => write!(
                formatter,
                "table {} is registered for {} but the database does not hold it",
                self.table, self.database
            ),
        }
    }
}

/// The tables of one database, as `pragma_table_list` gives them: name and
/// type (`table`, `view`, `virtual` or `shadow`).
type Listed = Vec<(String, String)>;

/// The gaps between the tables a database of kind `database` holds and the
/// registry.
fn gaps_of(
    name: DatabaseName,
    listed: &Listed,
    lifecycle: &LifecycleRegistry,
) -> Vec<LifecycleGap> {
    let kind = name.kind();
    let virtual_tables: Vec<&str> = listed
        .iter()
        .filter(|(_, kind)| kind == "virtual")
        .map(|(table, _)| table.as_str())
        .collect();
    let mut gaps = Vec::new();
    for (table, table_kind) in listed {
        if table.to_ascii_lowercase().starts_with("sqlite_") {
            continue;
        }
        let covering = if table_kind == "shadow" {
            shadow_parent(table, &virtual_tables)
        } else {
            Some(table.as_str())
        };
        if !covering.is_some_and(|covering| lifecycle.table(kind, covering).is_some()) {
            gaps.push(LifecycleGap {
                database: name,
                table: table.clone(),
                problem: GapProblem::Unregistered,
            });
        }
    }
    for registered in lifecycle
        .tables()
        .filter(|registered| registered.registration.database == kind)
    {
        let table = registered.registration.table;
        if !listed
            .iter()
            .any(|(listed, _)| listed.eq_ignore_ascii_case(table))
        {
            gaps.push(LifecycleGap {
                database: name,
                table: table.to_owned(),
                problem: GapProblem::Absent,
            });
        }
    }
    gaps
}

/// The virtual table a shadow table belongs to: SQLite names a shadow
/// table after its virtual table, an underscore and a suffix the module
/// owns, and marks it `shadow` only when such a virtual table exists. The
/// longest matching name wins.
fn shadow_parent<'a>(shadow: &str, virtual_tables: &[&'a str]) -> Option<&'a str> {
    virtual_tables
        .iter()
        .filter(|parent| {
            shadow.len() > parent.len() + 1
                && shadow.is_char_boundary(parent.len())
                && shadow[..parent.len()].eq_ignore_ascii_case(parent)
                && shadow.as_bytes()[parent.len()] == b'_'
        })
        .max_by_key(|parent| parent.len())
        .copied()
}

impl Store {
    /// The tables of every open database (the server databases, and the
    /// account databases and the sample of Shadow mode when they are open now) that `lifecycle` does not register, and
    /// the tables it registers for their kinds that they do not hold. A
    /// shadow table of an FTS5 table is covered by its parent's
    /// registration; SQLite's own `sqlite_` tables need none. An account
    /// database closed while the others are read is skipped, not opened
    /// again.
    pub async fn lifecycle_gaps(
        &self,
        lifecycle: &LifecycleRegistry,
    ) -> Result<Vec<LifecycleGap>, StoreError> {
        let state = self.state()?;
        let mut names = DatabaseName::SERVER.to_vec();
        names.extend(self.open_accounts()?.into_iter().map(DatabaseName::Account));
        names.push(DatabaseName::Shadow);
        let mut gaps = Vec::new();
        for name in names {
            let database = match state.open_database(name) {
                Ok(database) => database,
                Err(StoreError::AccountNotOpen { .. } | StoreError::NoShadowSample) => continue,
                Err(error) => return Err(error),
            };
            let permit = Arc::clone(&database.read_permits)
                .acquire_owned()
                .await
                .map_err(|_| StoreError::Closed)?;
            let listed: Listed = self
                .pool
                .run(move |on_pool| {
                    let listed = database.read(on_pool, |connection| {
                        connection
                            .prepare(
                                "SELECT name, type FROM pragma_table_list WHERE schema = 'main'",
                            )?
                            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                            .collect()
                    });
                    drop(permit);
                    listed
                })
                .await?;
            gaps.extend(gaps_of(name, &listed, lifecycle));
        }
        Ok(gaps)
    }
}
