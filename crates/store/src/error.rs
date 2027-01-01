//! Errors of the crate. None carries key material: the `server.keys`
//! errors name entries by index, kinds and generations only.

use std::io;
use std::path::PathBuf;

use tabellarius_crypto::{BlobError, CryptoError, KekGeneration, KeyGeneration, KeyKind};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AccountId;
use tabellarius_types::intent::IntentKind;
use tabellarius_vfs::VfsError;

use crate::blobs::BlobRefusal;
use crate::database::DatabaseName;
use crate::intents::{IntentFailed, IntentHome, IntentId, IntentRecord};
use crate::mailbox::MailboxError;
use crate::ops::{CodecError, Seq};
use crate::server_keys::FORMAT_VERSION;
use crate::tx::TxError;
use crate::writer::OpFailure;

/// Why a DEK generation cannot be retired now (story 1.19).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotRetirable {
    /// It is not a live generation.
    #[error("it is not live")]
    NotLive,
    /// It is the newest generation, which new items are sealed under.
    #[error("it is the newest")]
    Newest,
    /// A queue blob is still sealed under it.
    #[error("a queue blob is sealed under it")]
    QueueBlobSealed,
    /// A blob of the account is still sealed under it.
    #[error("a blob of the account is still sealed under it")]
    AccountBlobSealed,
    /// A page of the database file is still sealed under it.
    #[error("a page of its database is still sealed under it")]
    PageSealed,
    /// The WAL of the database is still sealed under it.
    #[error("its WAL is still sealed under it")]
    WalSealed,
}

impl NotRetirable {
    /// Whether it passes on its own, as the re-seal sweep, the blob walk
    /// and the collection go on: the generation is then retired by a
    /// later try. A generation not live or the newest never is.
    pub fn passes(self) -> bool {
        !matches!(self, Self::NotLive | Self::Newest)
    }
}

/// Why `server.keys` was refused. Decoding is all or nothing: on any of
/// these, no key is returned.
#[derive(Debug, thiserror::Error)]
pub enum ServerKeysError {
    /// The file does not start with the `server.keys` magic.
    #[error("not a server.keys file (bad magic)")]
    BadMagic,

    /// A format version this build does not read.
    #[error("format version {0} is not one this build reads (version {FORMAT_VERSION})")]
    UnknownVersion(u8),

    /// The file ends before its header or its last entry does.
    #[error("the file ends before its last entry")]
    Truncated,

    /// Bytes follow the last entry the header counts.
    #[error("bytes follow the last entry")]
    TrailingBytes,

    /// An entry of a kind this format does not define.
    #[error("entry {entry} has unknown kind {code}")]
    UnknownKind {
        /// Zero-based index of the entry.
        entry: usize,
        /// The kind code found.
        code: u8,
    },

    /// An entry of the kind reserved for the audit checkpoint signing key
    /// (story 12.8), which this build does not read.
    #[error(
        "entry {entry} is an audit checkpoint signing key (kind {code}), which this build does not read"
    )]
    ReservedKind {
        /// Zero-based index of the entry.
        entry: usize,
        /// The reserved kind code.
        code: u8,
    },

    /// The entry's kind differs from the kind of the wrapped key it holds.
    #[error("entry {entry} holds a wrapped key of another kind than the entry's")]
    KindMismatch {
        /// Zero-based index of the entry.
        entry: usize,
    },

    /// The wrapped key of an entry is not in a form this build reads.
    #[error("entry {entry} holds an unreadable wrapped key: {source}")]
    WrappedKey {
        /// Zero-based index of the entry.
        entry: usize,
        /// Why the wrapped key was refused.
        source: CryptoError,
    },

    /// None of the KEK generations the file is sealed under is loaded:
    /// the credential is not this data directory's.
    #[error(
        "none of the KEK generations it is sealed under is loaded; it needs KEK generation {}",
        list(.needed)
    )]
    NoLoadedKekGeneration {
        /// Every KEK generation the file names.
        needed: Vec<KekGeneration>,
    },

    /// An entry is sealed under a KEK generation that is not loaded.
    #[error("KEK generation {0} is not loaded; every KEK generation of the file must be")]
    KekGenerationNotLoaded(KekGeneration),

    /// Two entries hold the same key under the same KEK generation.
    #[error("entry {entry} repeats an earlier entry")]
    Duplicate {
        /// Zero-based index of the second entry.
        entry: usize,
    },

    /// A key lacks its copy under one of the file's KEK generations.
    #[error("{kind} generation {key_generation} has no copy under KEK generation {kek_generation}")]
    MissingCopy {
        /// The kind of the key.
        kind: KeyKind,
        /// The generation of the key.
        key_generation: KeyGeneration,
        /// The KEK generation without a copy.
        kek_generation: KekGeneration,
    },

    /// Two copies of one key, under different KEK generations, hold
    /// different keys: a KEK rotation went wrong, and dropping the older
    /// KEK would leave the databases sealed under a key no copy holds.
    #[error(
        "entry {entry} holds another key than the earlier copy of {kind} generation {key_generation}"
    )]
    CopiesDiffer {
        /// The kind of the key.
        kind: KeyKind,
        /// The generation of the key.
        key_generation: KeyGeneration,
        /// Zero-based index of the copy that differs from the first.
        entry: usize,
    },

    /// An entry does not authenticate: damaged, moved, or edited.
    #[error("entry {entry} does not authenticate")]
    Authentication {
        /// Zero-based index of the entry.
        entry: usize,
    },

    /// An entry authenticates but its key is refused.
    #[error("entry {entry} is refused: {source}")]
    Key {
        /// Zero-based index of the entry.
        entry: usize,
        /// Why the key was refused.
        source: CryptoError,
    },

    /// The keyring of server DEKs could not be made.
    #[error("cannot hold the server DEKs: {0}")]
    Keyring(#[source] CryptoError),

    /// The file holds no server DEK.
    #[error("the file holds no server DEK")]
    NoServerDek,

    /// The file holds no server lookup key.
    #[error("the file holds no server lookup key")]
    NoLookupKey,

    /// A rotation adding a server DEK generation the file holds already.
    #[error("server DEK generation {0} exists already")]
    ServerDekExists(KeyGeneration),

    /// More entries than the 16-bit count can hold.
    #[error("{0} entries do not fit in the 16-bit entry count")]
    TooManyEntries(usize),
}

fn list(generations: &[KekGeneration]) -> String {
    generations
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" or ")
}

fn list_failed(failed: &[(DatabaseName, StoreError)]) -> String {
    failed
        .iter()
        .map(|(database, error)| format!("{database}: {error}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Errors of the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Another process (or another open in this one) holds the data
    /// directory's lock. There is no waiting and no fallback.
    #[error("the data directory {} is in use: another process holds its .lock", data_directory.display())]
    Locked {
        /// The data directory.
        data_directory: PathBuf,
    },

    /// A path that must be a directory is not one.
    #[error("{} is not a directory", path.display())]
    NotADirectory {
        /// The path.
        path: PathBuf,
    },

    /// A path that must be a regular file is not one (a link, a directory,
    /// a device).
    #[error("{} is not a regular file", path.display())]
    NotARegularFile {
        /// The path.
        path: PathBuf,
    },

    /// A directory that holds entries but no `server.keys`: it is neither
    /// empty nor a data directory, and nothing was created in it.
    #[error("{} is neither empty nor a data directory (it holds entries but no server.keys); nothing was created in it", path.display())]
    ForeignDirectory {
        /// The directory.
        path: PathBuf,
    },

    /// A path of the data directory belongs to another user.
    #[error("{} is owned by uid {owner}, not by the running user (uid {user})", path.display())]
    NotOwned {
        /// The path.
        path: PathBuf,
        /// Its owner.
        owner: u32,
        /// The running user.
        user: u32,
    },

    /// A path of the data directory is readable or writable by group or
    /// others.
    #[error("{} has mode {mode:04o}: group and others must neither read nor write it", path.display())]
    Permissions {
        /// The path.
        path: PathBuf,
        /// The permission bits found.
        mode: u32,
    },

    /// The running user could not be read from `/proc/self/status`.
    #[error("cannot read the running user's uid from /proc/self/status")]
    RunningUser,

    /// A file operation failed.
    #[error("cannot {action} {}", path.display())]
    Io {
        /// What was being done.
        action: &'static str,
        /// The path.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },

    /// `server.keys` was refused.
    #[error("{}: {source}", path.display())]
    ServerKeys {
        /// The path of `server.keys`.
        path: PathBuf,
        /// Why it was refused.
        source: ServerKeysError,
    },

    /// Creating a key failed.
    #[error("creating a key failed")]
    Key(#[source] CryptoError),

    /// The database needs a newer reader than this build.
    #[error(
        "{} needs reader version {required} or later; this build reads version {supported}",
        database.display()
    )]
    NewerReaderVersion {
        /// The database.
        database: PathBuf,
        /// The `min_reader_version` it records.
        required: u32,
        /// The version this build reads.
        supported: u32,
    },

    /// The bookkeeping tables are missing, incomplete or hold a value
    /// outside its range.
    #[error("{}: bookkeeping {reason}", database.display())]
    Bookkeeping {
        /// The database.
        database: PathBuf,
        /// What is wrong.
        reason: String,
    },

    /// A write would have sealed more pages than the persisted reservation
    /// covers; it was rolled back and nothing of it was kept.
    #[error(
        "{}: a write was rolled back: it could seal more pages than the reservation of DEK generation {generation} covers",
        database.display()
    )]
    WriteTooLarge {
        /// The database.
        database: PathBuf,
        /// The generation whose reservation is short.
        generation: KeyGeneration,
    },

    /// An earlier write left the database unfit for another one: its seal
    /// reservation could not be renewed, its rollback failed, or whether it
    /// committed is unknown. The database takes no further write until the
    /// store is opened again.
    #[error("{}: writes are stopped: {reason}", database.display())]
    WritesStopped {
        /// The database.
        database: PathBuf,
        /// Why they are.
        reason: String,
    },

    /// A commit failed when what it wrote may be whole in the WAL: the file
    /// could not be synced, for one. The transaction is there at the next
    /// start of the server, or it is not, and nothing tells before. The
    /// database takes no further write until then
    /// ([`StoreError::WritesStopped`]).
    #[error("{}: whether the commit took is unknown until the next start: {source}", database.display())]
    CommitUnknown {
        /// The database.
        database: PathBuf,
        /// The failure of the commit.
        source: VfsError,
    },

    /// The closing checkpoint could not copy the whole WAL back, so the
    /// exact seal count was not persisted (the reservation stays).
    #[error("{}: the closing checkpoint was busy; the WAL was not checkpointed", database.display())]
    CheckpointBusy {
        /// The database.
        database: PathBuf,
    },

    /// The encrypted database failed (a page, SQLite, the keys).
    #[error("{}: {source}", database.display())]
    Vfs {
        /// The database.
        database: PathBuf,
        /// The underlying error.
        #[source]
        source: VfsError,
    },

    /// The blocking pool could not start its first thread.
    #[error("cannot start a thread of the store's blocking pool")]
    BlockingPoolSpawn(#[source] io::Error),

    /// A job on the blocking pool panicked.
    #[error("a job on the store's blocking pool panicked")]
    BlockingJobPanicked,

    /// The store is closed.
    #[error("the store is closed")]
    Closed,

    /// A key of the spool could not be made, or used.
    #[error("sealing a message of the spool failed: {0}")]
    SpoolKey(#[source] CryptoError),

    /// A message of the spool that an earlier error, or a caller that
    /// stopped waiting, had given up.
    #[error("the message was given up before its end")]
    SpoolMessageLost,

    /// The files of the spool take all the disk they may, together.
    #[error("the messages being received take all the disk the spool may")]
    SpoolFull,

    /// The messages of the spool take all the memory they may, together, and
    /// this one was not to go to a file.
    #[error("the messages being received take all the memory the spool may")]
    SpoolMemoryFull,

    /// The store holds, or a build that opened it could have written, an
    /// op this build cannot read: its family or variant is not registered,
    /// or its version is newer than the one this build emits. Found in the
    /// database's `oplog`, or in the op kinds `global.db` records for every
    /// build that opened the store (so an op only an account database
    /// holds is caught before any account opens). The store is refused
    /// before anything is written; nothing is skipped. It needs the build
    /// that wrote it or a later one, so restarting this one cannot help.
    #[error(
        "{}: the store holds or may hold ops of family {}, variant {variant}, version {version}, which this build does not know; refusing to open it rather than skip them",
        database.display(),
        family_label(*family)
    )]
    UnknownOp {
        /// The database.
        database: PathBuf,
        /// The family code.
        family: u16,
        /// The variant number.
        variant: u16,
        /// The payload version.
        version: u16,
    },

    /// The `oplog` names an origin or a principal kind by a code this build
    /// does not decode: a later build wrote it. Refused like
    /// [`StoreError::UnknownOp`].
    #[error(
        "{}: the oplog holds an {what} of code {code}, which this build does not know; refusing to open it",
        database.display()
    )]
    UnknownActor {
        /// The database.
        database: PathBuf,
        /// `origin` or `principal`.
        what: &'static str,
        /// The code.
        code: u8,
    },

    /// An op of a submission failed (its `prepare` or its `apply`); the
    /// submission was rolled back and nothing of it persists.
    #[error(
        "{}: op {index} of the batch ({family}, variant {variant}) failed: {source}",
        database.display()
    )]
    OpFailed {
        /// The database.
        database: PathBuf,
        /// The op's position in the batch, from 0.
        index: usize,
        /// Its family.
        family: FamilyId,
        /// Its variant number.
        variant: u16,
        /// Why it failed.
        source: OpFailure,
    },

    /// The derived rows a batch carries, or a derived table's builder,
    /// failed; the batch or the rebuild was rolled back and nothing of it
    /// persists.
    #[error(
        "{}: derived table {table} of {family}: {source}",
        database.display()
    )]
    DerivedFailed {
        /// The database.
        database: PathBuf,
        /// The family owning the table.
        family: FamilyId,
        /// The derived table.
        table: String,
        /// Why it failed.
        source: OpFailure,
    },

    /// Derived rows for a table that their family does not register as a
    /// derived table of this kind of database (or a family the registry
    /// does not hold for that type). The batch was refused before anything
    /// ran.
    #[error("{family} registers no derived table {table} in {database}")]
    DerivedTableNotRegistered {
        /// The family the rows were given for.
        family: FamilyId,
        /// The table named.
        table: String,
        /// The database the batch was submitted to.
        database: DatabaseName,
    },

    /// Derived rows for a table that no op of the batch concerns: neither
    /// one of the table's family nor one the table is carried by
    /// ([`DerivedTable::carried_by`](crate::DerivedTable::carried_by)).
    #[error(
        "derived rows for table {table} of {family}, which no op in the batch for {database} concerns"
    )]
    DerivedFamilyNotInBatch {
        /// The family.
        family: FamilyId,
        /// The table.
        table: String,
        /// The database the batch was submitted to.
        database: DatabaseName,
    },

    /// A batch holding an op of a variant that changes a derived table
    /// ([`Variant::derived`](crate::Variant::derived),
    /// [`DerivedTable::carried_by`](crate::DerivedTable::carried_by)) without
    /// carrying rows for that table: the table would fall out of step with the op-logged
    /// tables. The batch was refused before anything ran, or, when an op's
    /// `prepare` changed its variant, rolled back.
    #[error(
        "{family} {variant} changes derived table {table}, but the batch carries no rows for it in {database}"
    )]
    DerivedRowsMissing {
        /// The family.
        family: FamilyId,
        /// The variant's name.
        variant: &'static str,
        /// The derived table.
        table: &'static str,
        /// The database the batch was submitted to.
        database: DatabaseName,
    },

    /// A batch carrying rows for one derived table twice: one writer gives
    /// each table its rows. The batch was refused before anything ran.
    #[error("the batch carries rows for derived table {table} of {family} twice in {database}")]
    DerivedRowsTwice {
        /// The family.
        family: FamilyId,
        /// The derived table.
        table: &'static str,
        /// The database the batch was submitted to.
        database: DatabaseName,
    },

    /// A rebuild of a table that no family registers as a derived table of
    /// this kind of database.
    #[error("no family registers derived table {table} in {database}")]
    UnknownDerivedTable {
        /// The table named.
        table: String,
        /// The database.
        database: DatabaseName,
    },

    /// A step of the build of a derived table that does not follow the last
    /// one: another step went first, the build finished, or it started again
    /// (a replay). Nothing was written; the build goes on from where
    /// [`Store::derived_build`](crate::Store::derived_build) says.
    #[error("the build of derived table {table} in {database} is not where this step starts")]
    DerivedBuildMoved {
        /// The table.
        table: &'static str,
        /// The database.
        database: DatabaseName,
    },

    /// A round of a loop that clears rows left them as they were
    /// ([`Rounds`](crate::Rounds)), so another would too.
    #[error("rows that were to go are still there after the commit that clears them")]
    NothingCleared,

    /// A submitted op whose family or variant the store's registry does not
    /// hold (or holds for another type).
    #[error("{family} variant {variant} is not registered")]
    OpNotRegistered {
        /// The family.
        family: FamilyId,
        /// The variant number.
        variant: u16,
    },

    /// An op submitted to a database of another kind than its variant's.
    #[error("{family} {variant} does not apply to {database}")]
    WrongDatabase {
        /// The family.
        family: FamilyId,
        /// The variant's name.
        variant: &'static str,
        /// The database it was submitted to.
        database: DatabaseName,
    },

    /// A batch whose actor's reason or client is longer than
    /// [`ACTOR_TEXT_MAX_BYTES`](tabellarius_types::limits::ACTOR_TEXT_MAX_BYTES).
    #[error("the actor's reason or client is longer than the cap")]
    ActorTextTooLong,

    /// A batch with neither an op, a watermark advance nor an intent step,
    /// submitted or asked for its storage effect.
    #[error("a batch must hold at least one op, advance a watermark or carry an intent step")]
    EmptyBatch,

    /// The database's writer stopped for good (a failed rollback, a commit
    /// nobody knows the outcome of, a failed renewal of the seal
    /// reservation, a panic outside an op): the process must exit so it
    /// restarts (AD-30).
    #[error("{}: the writer stopped: {reason}", database.display())]
    WriterStopped {
        /// The database.
        database: PathBuf,
        /// Why it stopped.
        reason: String,
    },

    /// A family's schema failed while the database opened.
    #[error("{}: creating table {table} of family {family} failed: {source}", database.display())]
    TableSchema {
        /// The database.
        database: PathBuf,
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
        /// Why.
        source: Box<TxError>,
    },

    /// A family's schema ran without creating the table it registers.
    #[error("{}: the schema of family {family} does not create its table {table}", database.display())]
    TableNotCreated {
        /// The database.
        database: PathBuf,
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
    },

    /// An account without keys in the keyring: its database cannot open.
    #[error("account {account} has no keys in the keyring")]
    UnknownAccount {
        /// The account.
        account: AccountId,
    },

    /// A keyring key with no copy under a loaded KEK generation: refused
    /// rather than left out of the keys an account or a re-wrap uses.
    #[error("{owner}: {kind} generation {generation} has no copy under a loaded KEK generation")]
    KeyNotLoaded {
        /// Whose key.
        owner: String,
        /// Its kind.
        kind: KeyKind,
        /// Its generation.
        generation: u32,
    },

    /// Copies of one keyring key that hold different keys.
    #[error("{owner}: the copies of {kind} generation {generation} hold different keys")]
    KeyCopiesDiffer {
        /// Whose key.
        owner: String,
        /// Its kind.
        kind: KeyKind,
        /// Its generation.
        generation: u32,
    },

    /// An account database that is not open, asked for by a call that
    /// does not open it.
    #[error("the database of account {account} is not open")]
    AccountNotOpen {
        /// The account.
        account: AccountId,
    },

    /// A server DEK generation that a keyed-hash row still names cannot be
    /// retired; the row must expire or be re-hashed under a newer one.
    #[error("server DEK generation {generation} is still named by {rows} row(s) of {table}")]
    ServerDekNamed {
        /// The generation.
        generation: KeyGeneration,
        /// The table holding the rows.
        table: &'static str,
        /// How many rows name it.
        rows: u64,
    },

    /// A server DEK generation that cannot be retired.
    #[error("server DEK generation {generation} cannot be retired: {reason}")]
    ServerDekNotRetirable {
        /// The generation.
        generation: KeyGeneration,
        /// Why.
        reason: NotRetirable,
    },

    /// Journal rows for a table their family does not register as a
    /// journal table of this kind of database.
    #[error("{family} registers no journal table {table} in {database}")]
    JournalTableNotRegistered {
        /// The family the rows came with.
        family: FamilyId,
        /// The table named.
        table: String,
        /// The database.
        database: DatabaseName,
    },

    /// Group commits of journal writes that failed, each with its
    /// database.
    #[error("journal group commits failed: {}", list_failed(failed))]
    JournalCommitsFailed {
        /// Each database whose group commit failed, and why.
        failed: Vec<(DatabaseName, StoreError)>,
    },

    /// A database's closing journal commit failed, and so did the rest of
    /// its close.
    #[error("the closing journal commit failed ({journal}), and so did the close ({close})")]
    JournalAndCloseFailed {
        /// The journal commit's error.
        journal: Box<StoreError>,
        /// The checkpoint's or the seal counts' error.
        close: Box<StoreError>,
    },

    /// A database's journal buffer is full until its next group commit.
    #[error("{}: the journal buffer is full until the next group commit", database.display())]
    JournalFull {
        /// The database.
        database: PathBuf,
    },

    /// A batch's actor did not encode.
    #[error("the batch's actor does not encode: {0}")]
    Codec(#[from] CodecError),

    /// A durable consumer the store's registry does not hold.
    #[error("consumer {consumer} is not registered")]
    ConsumerNotRegistered {
        /// The consumer's id.
        consumer: String,
    },

    /// A durable consumer asked about, or advanced, for a pair of databases
    /// its registration does not hold: it does not read `source`, or does
    /// not write to `target`.
    #[error("consumer {consumer} does not read {from} into {into}")]
    NotAConsumerTarget {
        /// The consumer's id.
        consumer: String,
        /// The database read.
        from: DatabaseName,
        /// The database written.
        into: DatabaseName,
    },

    /// A batch advancing one consumer's watermark for one source twice.
    #[error("the batch advances the watermark of consumer {consumer} for {from} twice")]
    WatermarkAdvancedTwice {
        /// The consumer's id.
        consumer: String,
        /// The database read.
        from: DatabaseName,
    },

    /// A batch carrying the effects of a source entry that the target
    /// already holds: its watermark is at or past the batch's position.
    /// The batch was rolled back, so the effects land once.
    #[error(
        "{into} already holds the effects of {from} up to {watermark} for consumer {consumer}; the batch's position {position} is not past it"
    )]
    AlreadyConsumed {
        /// The consumer's id.
        consumer: String,
        /// The database read.
        from: DatabaseName,
        /// The database written.
        into: DatabaseName,
        /// The position the batch advances to.
        position: Seq,
        /// The watermark the target holds.
        watermark: Seq,
    },

    /// A batch advancing a watermark past the last position the source's
    /// `oplog` ever gave: it would skip entries not yet written.
    #[error(
        "consumer {consumer} cannot advance to {position}: the oplog of {from} has only reached {last}"
    )]
    AdvancePastLog {
        /// The consumer's id.
        consumer: String,
        /// The database read.
        from: DatabaseName,
        /// The position the batch advances to.
        position: Seq,
        /// The source's high-water mark (0 before its first entry).
        last: Seq,
    },

    /// A consumer reading, or advancing, from a watermark below the
    /// position retention truncated the source's `oplog` to, or without a
    /// watermark once it was truncated: entries it has not consumed are
    /// gone, and starting part way would lose their effects silently.
    #[error(
        "consumer {consumer} reading {from} into {into} lies behind the truncated oplog: entries below {floor} are gone"
    )]
    HistoryTruncated {
        /// The consumer's id.
        consumer: String,
        /// The database read.
        from: DatabaseName,
        /// The database written.
        into: DatabaseName,
        /// The watermark the target holds, `None` before the first.
        watermark: Option<Seq>,
        /// The position below which the source's `oplog` was truncated.
        floor: Seq,
    },

    /// A read of consumer entries asking for none.
    #[error("consumer {consumer} asked for zero entries")]
    ZeroEntriesAsked {
        /// The consumer's id.
        consumer: String,
    },

    /// A replay onto a database whose `oplog` is not empty, whose `seq`
    /// already moved, or which holds a watermark, a snapshot position, a
    /// truncation record, an intent or an applied intent: replay rebuilds
    /// an empty database only.
    #[error("{database} is not empty: replay rebuilds an empty database only")]
    ReplayTargetNotEmpty {
        /// The database.
        database: DatabaseName,
    },

    /// A database older than what another database of the data directory
    /// records about its progress (story 1.20): a copy put back in its
    /// place, or a database restored without a new restore epoch. Its
    /// pages authenticate, so only this record shows it stale; opening it
    /// would lose the commits after it silently.
    #[error(
        "{database} is a stale copy: its op log head is {head} at restore epoch {epoch}, \
         while {recorded_in} records it at {recorded} at restore epoch {recorded_epoch}"
    )]
    StaleCopy {
        /// The database refused.
        database: DatabaseName,
        /// Its op log head.
        head: u64,
        /// Its restore epoch.
        epoch: u64,
        /// The head recorded for it.
        recorded: u64,
        /// The restore epoch recorded for it.
        recorded_epoch: u64,
        /// The database holding the record.
        recorded_in: DatabaseName,
    },

    /// An account database holds a page under a DEK generation the keyring
    /// in `global.db` does not hold (story 1.20): `global.db` is most
    /// likely an older copy than the account database, put back without
    /// the rotation that added the generation.
    #[error(
        "{database} holds a page under DEK generation {generation}, which the keyring in \
         global.db does not hold: global.db is likely an older copy than {database}"
    )]
    KeyringBehind {
        /// The account database.
        database: DatabaseName,
        /// The generation its page names.
        generation: u32,
    },

    /// An account database is on disk but the keyring in `global.db` holds
    /// no key of the account (story 1.20): `global.db` is most likely an
    /// older copy than the account database, from before the account was
    /// created.
    #[error(
        "{database} is on disk but global.db holds no key of its account: global.db is \
         likely an older copy than {database}"
    )]
    AccountUnknownToGlobal {
        /// The account database.
        database: DatabaseName,
    },

    /// A database whose op log is empty while another database records
    /// progress for it (story 1.20): it was lost or replaced by a new one,
    /// or a replay onto it stopped before its first transaction. A replay
    /// of its log rebuilds it ([`crate::Store::replay`]).
    #[error(
        "{database} holds no op log entry while {recorded_in} records it at position \
         {recorded} (restore epoch {recorded_epoch}): it was lost or replaced; \
         rebuild it by a replay of its log"
    )]
    EmptyBelowRecord {
        /// The database refused.
        database: DatabaseName,
        /// The head recorded for it.
        recorded: u64,
        /// The restore epoch recorded for it.
        recorded_epoch: u64,
        /// The database holding the record.
        recorded_in: DatabaseName,
    },

    /// A database a replay started on and did not finish: it holds part of
    /// a log. It is discarded and the replay runs again on an empty one.
    #[error(
        "database {} carries an unfinished replay: discard it and replay again onto an empty database",
        database.display()
    )]
    ReplayUnfinished {
        /// The database.
        database: PathBuf,
    },

    /// A recorded entry handed to replay whose position is not past the
    /// entry before it, or not above a raise before it: a recorded `oplog`
    /// is strictly increasing, and a raise moves every later entry above
    /// its value.
    #[error("recorded entry at position {seq} for {database} is not past position {previous}")]
    ReplayOutOfOrder {
        /// The database.
        database: DatabaseName,
        /// The position it must be past: the entry before it, or the value
        /// a raise before it moved the `seq` above.
        previous: Seq,
        /// Its position.
        seq: Seq,
    },

    /// A recorded entry handed to replay that does not decode, or a
    /// position of zero or past the `oplog`'s key range.
    #[error("recorded entry {index} for {database} is malformed: {reason}")]
    ReplayMalformed {
        /// The database.
        database: DatabaseName,
        /// The entry's index in what was handed over, from 0.
        index: usize,
        /// Why.
        reason: String,
    },

    /// A recorded op that failed when replay applied it: the recorded log
    /// does not replay on this build's families.
    #[error("{database}: replaying the op at position {seq} ({family}) failed: {source}")]
    ReplayFailed {
        /// The database.
        database: DatabaseName,
        /// The op's position.
        seq: Seq,
        /// Its family.
        family: FamilyId,
        /// Why it failed.
        source: OpFailure,
    },

    /// Sealing a blob into its file, or opening one, failed: the input,
    /// the file (a full disk) or the provider failed, or a stored blob did
    /// not authenticate. A failed write removed its temporary file and
    /// renamed nothing.
    #[error("blob {}: {source}", path.display())]
    Blob {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: BlobError,
    },

    /// Sealing a signing key under the server DEK, or opening one, failed:
    /// what is stored is damaged, belongs to another row, or names a
    /// generation that is not live.
    #[error("a signing key: {0}")]
    SigningKey(#[source] BlobError),

    /// Sealing a [`Secret`](crate::Secret) under the server DEK, or opening
    /// one, failed, for the reasons a signing key has.
    #[error("a secret: {0}")]
    Secret(#[source] BlobError),

    /// What was sealed as a [`Secret`](crate::Secret) is not text.
    #[error("a secret is not text")]
    SecretNotText,

    /// An op naming a blob its `prepare` refused: the blob does not
    /// exist, this database may not name that kind of blob, or its
    /// `apply` wrote into a blob reference column a value that is not the
    /// text form of a blob its `prepare` checked. The batch was rolled
    /// back.
    #[error("{database}: op {index} ({family}) names a blob that is refused: {refusal}")]
    BlobRefused {
        /// The database.
        database: DatabaseName,
        /// The op's index in its batch, from 0.
        index: usize,
        /// Its family.
        family: FamilyId,
        /// Why.
        refusal: BlobRefusal,
    },

    /// There is no sample of Shadow mode: the mode did not begin, or it ended.
    #[error("there is no sample of Shadow mode")]
    NoShadowSample,

    /// The sample of the Shadow mode that ended is still being read: a new one
    /// waits until it is not.
    #[error("the sample of the Shadow mode that ended is still in use")]
    ShadowSampleInUse,

    /// A write to the sample of Shadow mode failed; none of it is there.
    #[error("a write to the sample of Shadow mode failed: {0}")]
    ShadowWrite(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// A dump, a replay or the acceptance of an older copy, asked for a
    /// database that no op applies to.
    #[error("{database} has no op log")]
    NotOpLogged {
        /// The database.
        database: DatabaseName,
    },

    /// A blob operation on a database that names no blobs (`global.db`).
    #[error("{database} names no blobs")]
    NoBlobs {
        /// The database.
        database: DatabaseName,
    },

    /// A family registers a blob reference column its table does not
    /// have: refused when the database opens, since the collection would
    /// otherwise find no row naming any blob.
    #[error(
        "{}: family {family} registers column {column} of table {table} as naming blobs, and the table has no such column",
        database.display()
    )]
    BlobReferenceColumn {
        /// The database.
        database: PathBuf,
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
        /// The column.
        column: &'static str,
    },

    /// A queue blob was sealed under a server DEK generation that was
    /// retired, or started being retired, before it could be published:
    /// nothing was published and the write may simply be made again.
    #[error(
        "the server DEK generation {generation} a queue blob was sealed under is retired; write it again"
    )]
    QueueBlobKeyRetired {
        /// The generation.
        generation: KeyGeneration,
    },

    /// An account blob was sealed under a DEK generation of its account
    /// that was retired, or started being retired, before it could be
    /// published: nothing was published and the write may simply be made
    /// again (story 1.19).
    #[error(
        "the DEK generation {generation} a blob of account {account} was sealed under is retired; write it again"
    )]
    AccountBlobKeyRetired {
        /// The account.
        account: AccountId,
        /// The generation.
        generation: KeyGeneration,
    },

    /// An account DEK generation that cannot be retired, nothing changed
    /// (story 1.19): it is not live or is the newest, or a page of the
    /// account's database, a frame of its WAL or a blob of the account is
    /// still sealed under it.
    #[error("DEK generation {generation} of account {account} cannot be retired: {reason}")]
    AccountDekNotRetirable {
        /// The account.
        account: AccountId,
        /// The generation.
        generation: KeyGeneration,
        /// Why.
        reason: NotRetirable,
    },

    /// An intent of a kind no handler of this store's intent registry
    /// runs: an open one found at open refuses the open (a build that
    /// lost a handler would otherwise leave its flows half done), and a
    /// start of such a kind is refused.
    #[error("{home}: no handler of this build runs intent kind {}", intent_kind_label(*code))]
    NoIntentHandler {
        /// The home of the intent.
        home: IntentHome,
        /// The kind's code.
        code: u16,
    },

    /// [`Store::run_intent`](crate::Store::run_intent) named an intent its
    /// home does not record (never started, or completed and pruned).
    #[error("{home} records no intent {kind} {id}")]
    IntentNotFound {
        /// The home.
        home: IntentHome,
        /// The kind.
        kind: IntentKind,
        /// The id.
        id: IntentId,
    },

    /// The batch starting a flow names an intent its home records
    /// already: nothing was written.
    /// [`Store::start_intent`](crate::Store::start_intent) returns the
    /// recorded intent instead of this error.
    #[error("{home} records intent {kind} {id} already")]
    IntentStartedAlready {
        /// The home.
        home: IntentHome,
        /// The kind.
        kind: IntentKind,
        /// The id.
        id: IntentId,
        /// The intent as recorded.
        record: IntentRecord,
    },

    /// A start names an intent its home records already with another
    /// payload: nothing was written. The caller derived the same id from
    /// different inputs, or two flows share an id.
    #[error("{home} records intent {kind} {id} already, with another payload")]
    IntentPayloadMismatch {
        /// The home.
        home: IntentHome,
        /// The kind.
        kind: IntentKind,
        /// The id.
        id: IntentId,
    },

    /// [`Store::start_intent`](crate::Store::start_intent) named a handler
    /// type other than the one this store's intent registry holds for its
    /// kind: nothing was written.
    #[error("the handler registered for intent kind {kind} is not the one this start names")]
    IntentHandlerMismatch {
        /// The kind.
        kind: IntentKind,
    },

    /// [`Store::run_intent`](crate::Store::run_intent) or
    /// [`Store::intent`](crate::Store::intent) named a kind without a
    /// handler in this store's intent registry, so its home is unknown.
    #[error("no handler of this build runs intent kind {kind}")]
    UnregisteredIntentKind {
        /// The kind.
        kind: IntentKind,
    },

    /// [`Store::run_intent`](crate::Store::run_intent) named a kind whose
    /// flows the crate that owns it runs ([`OwnedFlow`](crate::OwnedFlow)).
    #[error("the flows of intent kind {kind} are run by their owner")]
    IntentRunByItsOwner {
        /// The kind.
        kind: IntentKind,
    },

    /// A replay was refused, nothing written: an open intent could still
    /// apply a follow-up in the target, whose applied record the replay
    /// would not restore, or the target is the home of open intents.
    #[error(
        "{target} cannot be replayed while intent {} {id} of {home} is open",
        intent_kind_label(*code)
    )]
    ReplayIntentOpen {
        /// The database the replay targets.
        target: DatabaseName,
        /// The home of the open intent.
        home: IntentHome,
        /// Its kind's code.
        code: u16,
        /// Its id.
        id: IntentId,
    },

    /// A follow-up batch of an intent already applied in its target:
    /// nothing was written. [`Store::run_intent`](crate::Store::run_intent)
    /// goes on with the next target instead of returning this error.
    #[error("intent {kind} {id} of {home} is applied in {target} already")]
    IntentAppliedAlready {
        /// The home.
        home: IntentHome,
        /// The kind.
        kind: IntentKind,
        /// The id.
        id: IntentId,
        /// The target.
        target: DatabaseName,
    },

    /// A cross-store flow could not be completed: its intent stays open,
    /// named here with why.
    #[error(transparent)]
    IntentFailed(Box<IntentFailed>),
}

/// An intent kind code, with its registered name when this build knows
/// one.
fn intent_kind_label(code: u16) -> String {
    match IntentKind::from_code(code) {
        Some(kind) => format!("{code} ({kind})"),
        None => code.to_string(),
    }
}

/// A family code, with its registered name when this build knows one.
fn family_label(code: u16) -> String {
    match FamilyId::from_code(code) {
        Some(family) => format!("{code} ({family})"),
        None => code.to_string(),
    }
}

impl StoreError {
    /// Whether this error of a submission says for sure that nothing of its
    /// batch persists: it was refused before it ran, or rolled back.
    ///
    /// `false` when that is not known: after a
    /// [`StoreError::CommitUnknown`], and when a store closed or a writer
    /// stopped, which may have been on either side of the commit.
    pub fn nothing_persists(&self) -> bool {
        matches!(
            self,
            StoreError::OpFailed { .. }
                | StoreError::DerivedFailed { .. }
                | StoreError::DerivedBuildMoved { .. }
                | StoreError::BlobRefused { .. }
                | StoreError::WriteTooLarge { .. }
                | StoreError::WritesStopped { .. }
                | StoreError::EmptyBatch
                | StoreError::ActorTextTooLong
                | StoreError::OpNotRegistered { .. }
                | StoreError::WrongDatabase { .. }
                | StoreError::NoIntentHandler { .. }
                | StoreError::IntentHandlerMismatch { .. }
                | StoreError::IntentStartedAlready { .. }
                | StoreError::IntentPayloadMismatch { .. }
        )
    }

    /// Why an op of the Mailboxes was refused, when that is what failed.
    pub fn mailbox_refusal(&self) -> Option<&MailboxError> {
        match self {
            StoreError::OpFailed {
                source: OpFailure::Prepare(source),
                ..
            } => source.downcast_ref(),
            _ => None,
        }
    }

    /// Whether a file could not grow because the disk, or the share of it
    /// this user or the spool has, is full: a blob, a file of the spool or a
    /// database.
    pub fn is_disk_full(&self) -> bool {
        let source = match self {
            StoreError::Io { source, .. }
            | StoreError::Blob {
                source: BlobError::Io(source),
                ..
            } => source,
            StoreError::SpoolFull => return true,
            StoreError::Vfs { source, .. } => return source.is_disk_full(),
            _ => return false,
        };
        matches!(
            source.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        )
    }

    /// Whether a stored blob is not what was sealed, which no later try
    /// changes. A key this server does not have, or a format it does not
    /// know, is no damage: it may have them later.
    pub fn is_blob_damaged(&self) -> bool {
        matches!(
            self,
            StoreError::NotARegularFile { .. }
                | StoreError::Blob {
                    source: BlobError::Integrity(_),
                    ..
                }
        )
    }

    /// Whether a stored blob cannot be had any more: it is damaged
    /// ([`StoreError::is_blob_damaged`]) or its file is gone.
    pub fn is_blob_lost(&self) -> bool {
        let is_gone = matches!(
            self,
            StoreError::Blob { source: BlobError::Io(source), .. }
            | StoreError::Io { source, .. }
                if source.kind() == io::ErrorKind::NotFound
        );
        is_gone || self.is_blob_damaged()
    }

    /// A file operation error naming `path`.
    pub(crate) fn io(
        action: &'static str,
        path: impl Into<PathBuf>,
    ) -> impl FnOnce(io::Error) -> Self {
        let path = path.into();
        move |source| StoreError::Io {
            action,
            path,
            source,
        }
    }

    /// A SQLite or VFS error of `database`, converted on the thread that
    /// ran the statement so the VFS reason is attached.
    pub(crate) fn sql(database: impl Into<PathBuf>) -> impl FnOnce(rusqlite::Error) -> Self {
        let database = database.into();
        move |error| StoreError::Vfs {
            database,
            source: VfsError::from(error),
        }
    }

    /// A VFS error of `database`.
    pub(crate) fn vfs(database: impl Into<PathBuf>) -> impl FnOnce(VfsError) -> Self {
        let database = database.into();
        move |source| StoreError::Vfs { database, source }
    }
}
