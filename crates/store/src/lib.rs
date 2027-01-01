//! Encrypted stores of Tabellarius (layer L2, AD-3, AD-4, AD-5, AD-9,
//! AD-30): the data directory, its lock, `server.keys`, `global.db` and
//! `queue.db` opened through `vfs` under the server DEK, account databases
//! under their own DEKs, the keyring, key rotation, and the one writer of
//! each database, which commits typed, logged ops.
//!
//! # Opening a data directory
//!
//! [`Store::open`] runs these steps, all on the store's blocking pool:
//!
//! 1. The data directory must exist and belong to the running user. A
//!    directory that holds `server.keys` is a data directory and must not
//!    be readable or writable by group or others. A directory that is
//!    empty (or holds only what a first open that stopped early leaves:
//!    `.lock` and the `server.keys` temporary file) is fresh, and becomes
//!    mode 0700 before anything is created in it. Any other directory is
//!    refused and nothing is created in it.
//! 2. `.lock` is locked exclusively without waiting (AD-30). The lock is
//!    an open file description lock, so a second open fails at once
//!    whether it comes from another process or this one, and a holder
//!    killed with SIGKILL leaves nothing to clean up. The directory is then
//!    inspected again, since another process may have set it up meanwhile.
//! 3. A data directory's `server.keys` is decoded with the loaded KEK
//!    generations before anything in the directory is written. A fresh
//!    directory gets a new `server.keys` holding server DEK generation 1
//!    and the server lookup key, written atomically; no other file ever
//!    holds the server DEK (AD-9).
//! 4. The bookkeeping of `global.db` and of `queue.db` is read, without
//!    writing anything to either, before either opens (see Bookkeeping); a
//!    missing database file is created empty. A database whose `oplog`
//!    holds an op the [`Registry`] does not know is refused here
//!    ([`StoreError::UnknownOp`]), naming it, and so is one naming an
//!    origin or principal kind this build does not decode
//!    ([`StoreError::UnknownActor`]). `global.db` also records every op
//!    kind each build that opened the store could emit (in any database,
//!    account databases included); a kind this build cannot read refuses
//!    the store here too, before any account database opens. Either is
//!    refused when the other records it further on than it is
//!    ([`StoreError::StaleCopy`], see Stale copies).
//! 5. The missing directories of the AD-4 tree are created with mode
//!    0700, and what a stopped process left in the spool is removed (see
//!    Spool).
//! 6. `global.db` and `queue.db` open through `vfs` with the database
//!    scopes `global` and `queue` under the server DEK, each with one
//!    write connection and a read pool of
//!    [`STORE_READ_POOL_CONNECTIONS`](tabellarius_types::limits::STORE_READ_POOL_CONNECTIONS)
//!    `query_only` connections, every connection with a page cache of
//!    [`SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION`](tabellarius_types::limits::SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION).
//!    `vfs` runs them in WAL mode with `synchronous = FULL`. The tables
//!    of the registered families that a database lacks are created.
//! 7. With [`Store::open_with_intents`], the startup sweep completes every
//!    open intent of `global.db` and `queue.db` before the open returns
//!    (see Cross-store flows), opening only the account databases those
//!    intents name; [`Store::open`] refuses a store holding an open
//!    intent.
//!
//! Every file of the tree (`.lock`, `server.keys`, the databases) is opened
//! without following a link and checked on the opened descriptor: a
//! regular file of the running user that group and others can neither
//! read nor write; files the store creates get mode 0600, and SQLite gives
//! each WAL its database's mode. Every directory of the tree is checked
//! like the data directory.
//!
//! # `server.keys`, format version 1
//!
//! Integers big-endian:
//!
//! ```text
//! file  = magic "TABKEYS\0" || version u8 (1) || count u16 || entry * count
//! entry = kind u8 || wrapped key (the crypto wrapped form, version 1)
//! ```
//!
//! The entry kind is the [`KeyKind`](tabellarius_crypto::KeyKind) code of
//! the key it holds: the server DEK (one entry per generation) or the
//! server lookup key (generation 0, never rotated). Code 3 is reserved for
//! the audit checkpoint signing key (story 12.8), whose entry will carry
//! its public key after the wrapped key; this build refuses it. The
//! wrapping context of each entry, bound into the wrapped key's seal, is
//! the file header (magic, version, count), the entry's index (u16) and
//! its clear fields (its kind byte), so an entry edited, moved, dropped or
//! added, or a changed count, fails to authenticate.
//!
//! During a KEK rotation every key has one copy per KEK generation the
//! file names. Decoding is all or nothing ([`ServerKeysError`]): bad
//! magic, an unknown version, truncation, trailing bytes, an unknown or
//! reserved kind, an entry that does not authenticate, a duplicate, a
//! missing copy, a KEK generation that is not loaded (and a file none of
//! whose KEK generations is loaded, naming the ones it needs), no server
//! DEK and no lookup key are each refused with their own error and no
//! key; so are copies of one key that hold different keys (compared in
//! constant time inside `crypto`). The file is replaced atomically: a
//! temporary file beside it, created exclusively with mode 0600 after
//! removing a stale file or a planted link at that name, written,
//! fsynced, renamed, then the directory fsynced.
//!
//! # Bookkeeping
//!
//! Each database holds bookkeeping tables (AD-17): those below, the
//! `oplog`, the derived-table builders and builds (see Derived tables), the consumer
//! watermarks (see Durable consumers), the verified snapshot position and
//! the truncation floor (see Retention), the mark of a replay in
//! progress (see Replay and logical dumps), the intents applied there and,
//! in `global.db` and `queue.db`, the intents of the flows started there
//! (see Cross-store flows), in `global.db` the wall-clock high-water mark
//! (see Maintenance), in `queue.db` and account databases the blob
//! collection marks (see Blobs), and the restore epoch and the records of
//! other databases' progress (see Stale copies).
//! `store_versions` records the schema version and the
//! `min_reader_version`; a database whose `min_reader_version` is above
//! [`SCHEMA_VERSION`] is refused before anything is written to any
//! database. `store_page_keys` records, per DEK generation, the seal count
//! of its page key and whether it was retired; a database with tables
//! must have a row for every live generation, except a generation newer
//! than every recorded one, which a crash between recording a key and
//! sealing under it leaves (its pages were never sealed). Both are read through a
//! `vfs` inspection connection, which neither checkpoints a WAL left by a
//! crash nor seals a page (an empty WAL that SQLite creates on the way is
//! removed), so the counts and the retired generations reach `vfs` at
//! open and every seal after that, the checkpoint of a left WAL included,
//! counts against the seal ceiling.
//!
//! The persisted count is a reservation: it stays at or above the true
//! count, so a crash never under-counts. Between writes it covers the
//! count plus the room of one commit and of the renewal after it (three
//! seals per page of the database, plus a margin, for each). A write whose
//! transaction would leave less than that room is rolled back
//! ([`StoreError::WriteTooLarge`]); after a write that leaves less than
//! half of [`SEAL_RESERVATION`] beyond the room, a new reservation is
//! persisted, and if that fails the committed write stands and the
//! database takes no further write ([`StoreError::WritesStopped`]). No
//! reservation goes past the seal ceiling. A clean [`Store::close`]
//! checkpoints each WAL away and persists the exact count plus
//! [`CLEAN_CLOSE_MARGIN`]; a busy checkpoint is
//! [`StoreError::CheckpointBusy`] and leaves the reservation as it was.
//! One limit holds the guarantee: the seals an open makes before its first
//! transaction commits (the checkpoint of a WAL left by a crash, and that
//! transaction) are recorded only when it commits, so a crash during an
//! open can under-count by those. The maintenance call switches a
//! database to a new DEK generation well before the seal ceiling and runs
//! the re-seal sweep (see Maintenance).
//!
//! # Ops and the writer
//!
//! Every persistent change is an op of a registered [`OpFamily`] (AD-5).
//! A caller builds a [`Batch`] (its [`Actor`](tabellarius_types::actor::Actor),
//! [`Origin`](tabellarius_types::actor::Origin) and time, then ops of one
//! or several families) and hands it to [`Store::submit`]. Each database
//! has one writer, which owns its write connection and runs submissions
//! one at a time, in the order they arrive, each in one transaction: for
//! each op in batch order, the family's `prepare` (reads only; ids, the
//! op's [`Seq`], the batch's actor and time and, in `global.db`, MACs under
//! the server DEK), then its `apply` through a [`Tx`]; then every op's
//! envelope is appended to the database's `oplog`, and the transaction
//! commits with `synchronous = FULL`. The caller's future resolves only
//! after that commit returns. A batch whose submission fails is not in the
//! database, but for one failure: when the disk fails at the end of the
//! commit, only the next start tells ([`StoreError::CommitUnknown`]).
//!
//! The write connection's authorizer holds each step to its rules (see
//! [`Tx`]): `apply` writes only its family's tables, and neither step may
//! control the transaction, change the schema, run `PRAGMA` or call a
//! function reading a clock, randomness or the SQLite build. A family's
//! schema may not call such a function either (in a default, a generated
//! column or an index), nor declare a foreign key into a table it does not
//! own, whose actions would write there unseen. An op that returns an error,
//! panics or is refused fails its submission with
//! [`StoreError::OpFailed`]; the transaction is rolled back, the failure is
//! counted ([`Store::op_failures`]) and the writer serves the next
//! submission. A writer that cannot go on (a rollback that fails, a commit
//! that could not be synced, a seal reservation that cannot be renewed, a
//! panic in the store's own code) stops for good and is reported through
//! [`Store::stopped_writer`], so the process can exit and restart (AD-30).
//!
//! Each writer's queue holds at most
//! [`STORE_SUBMISSION_CHANNEL_DEPTH`](tabellarius_types::limits::STORE_SUBMISSION_CHANNEL_DEPTH)
//! waiting submissions; a submitter finding it full waits for a slot. A
//! batch whose actor's reason or client is longer than
//! [`ACTOR_TEXT_MAX_BYTES`](tabellarius_types::limits::ACTOR_TEXT_MAX_BYTES)
//! is refused ([`StoreError::ActorTextTooLong`]).
//!
//! `oplog` positions come from SQLite's `AUTOINCREMENT` high-water mark, so
//! they only grow; ids are allocated the same way from each family's own
//! table ([`Prepare::allocate`]) and are never handed out twice. Positions
//! are strictly increasing, not contiguous: a [`SequenceFamily`] op (the
//! AD-6 import raise) moves the high-water mark so the next entry lands
//! above a given value, and it is logged like any op, so replay reproduces
//! the gap. Consumers, retention, replay and dumps compare positions by
//! order only. A raise goes no higher than [`SEQ_RAISE_MAX`], which leaves
//! the `oplog`'s key room for more entries than a database will ever log.
//!
//! Replay runs `apply` only, never `prepare`, so an id allocator moves
//! during replay only through the rows `apply` inserts. Hence the rule
//! every family keeps: an id a `prepare` allocates is inserted by that
//! op's `apply`, in the table it was allocated from. An id allocated and
//! left unused would move the allocator's mark in `sqlite_sequence` on the
//! original database and not on the replayed one, and the logical dump,
//! which holds those marks, would tell them apart.
//!
//! Ops run one by one in batch order, so an op's `prepare` reads what the
//! ops before it in the same batch applied. Any failure in a batch (an op's
//! error, panic or refused statement, a failed `prepare`, failing derived
//! rows) rolls the whole batch back: no row, no `oplog` entry, and the next
//! position and every id allocator stay where they were. An owning crate
//! exposes functions returning ops for a caller's batch as well as
//! functions submitting a batch of their own; both go through the same
//! writer (AD-5 Same transaction).
//!
//! # Derived tables
//!
//! A family registers derived tables ([`DerivedTable`], AD-17) beside its
//! op-logged tables: rows computed from op-logged state, never logged. A
//! batch carries rows for the derived tables of its families
//! ([`Batch::derive`]); the writer writes them in the batch's transaction
//! once every op applied, with the ops as prepared, through a [`DerivedTx`]
//! that reaches that one derived table and nothing else. Each variant
//! names the derived tables of its family its ops change
//! ([`Variant::derived`]), and a derived table names the ops of other
//! families it follows ([`DerivedTable::carried_by`]): a batch
//! holding such an op without rows for each of them, or carrying rows for
//! one table twice, is refused before anything runs.
//!
//! A derived table may consist of FTS5 indexes ([`DerivedForm::FullText`]),
//! the one kind of virtual table a schema may create. Their shadow tables
//! count as the derived table.
//!
//! Each derived table has a builder, for a replay and for the day the
//! builder changes. One that works at once ([`Rebuild::AtOnce`]) writes the
//! rows into the emptied table from the op-logged tables, reading nothing
//! else but the table itself. One that works in steps ([`Rebuild::InSteps`])
//! is run by the family that owns the table: it asks where the build is
//! ([`Store::derived_build`]), reads what it needs, and submits the rows of
//! a step with the position it reached ([`Store::step_derived_build`]), so a
//! restart loses no committed step. Other batches commit between the steps.
//!
//! `store_derived_builders`, a bookkeeping table of each database, records
//! the builder name and version that built each derived table, written in
//! the transaction that built it: the one creating a new database's tables
//! (empty op-logged tables give empty derived tables), a rebuild or the last
//! step of one. Rows a batch carries do not change it. A derived table whose
//! recorded builder is not the registered one, or a derived table added to
//! an existing database, is reported at open ([`Store::stale_derived`]),
//! dropped, created again from its registered schema, empty, and recorded in
//! `store_derived_builds` as waiting for that builder; later opens report it
//! and keep it until it is built. A derived table the registry no longer
//! registers is dropped at open with its records, so registering it again
//! later reports it stale.
//!
//! # Journal tables
//!
//! A family registers journal tables ([`JournalTable`], AD-17) for rows
//! that must survive a restart but are never replayed: sessions, last-use
//! times, security events. A caller hands rows to [`Store::journal`]; each
//! database buffers them and commits them together in one transaction at
//! most every [`JOURNAL_COMMIT_INTERVAL`], by the monotonic reading of the
//! store's clock, and when it closes ([`Store::commit_due_journals`] is the
//! maintenance tick's share). A row writes through a [`JournalTx`] that
//! reaches its one journal table, in a savepoint of its own; nothing goes
//! to the `oplog`. A write refused when it is handed over is returned to
//! its caller and not counted; one that fails at its group commit, or with
//! the whole group, is counted per database by the store
//! ([`Store::journal_failures`]), and a failed group's error also goes to
//! the caller that triggered it. Since replay does not restore journal rows, `apply`
//! never reads a journal table, and an op-logged table declaring a foreign
//! key into one is refused when the registry is built
//! ([`RegistryError::ReferencesJournal`]).
//!
//! # Durable consumers
//!
//! A durable consumer (AD-11) is registered with the op registry
//! ([`Consumer`], [`RegistryBuilder::consumer`]) and reads a source
//! database's `oplog` past its watermark ([`Store::consumer_entries`]). It
//! keeps one watermark per database it writes to, in that database's
//! `store_consumer_watermarks`, advanced by the batch carrying its effects
//! there ([`Batch::advance_watermark`]), in the same transaction; the
//! writer refuses a batch whose position is not past the watermark
//! ([`StoreError::AlreadyConsumed`]), so the effects of a source entry land
//! once in each target, and a consumer stopped between two targets runs
//! only the missing half when it resumes. An advance past the source's
//! last position is refused ([`StoreError::AdvancePastLog`]), and so is a
//! read or an advance from a watermark below the source's truncation
//! floor, or without a watermark once the source was truncated
//! ([`StoreError::HistoryTruncated`]). A consumer whose source kind is
//! among its targets reads the entries its own batches append: it skips
//! them by the origin or actor its batches carry, advancing past them.
//!
//! # Cross-store flows
//!
//! No transaction spans two databases (AD-27). A flow that changes several
//! stores starts in `global.db` or `queue.db` ([`IntentHome`], never an
//! account database) with [`Store::start_intent`]: the batch of its first
//! ops commits together with a row of `store_intents` holding the kind
//! ([`IntentKind`](tabellarius_types::intent::IntentKind)), the
//! [`IntentId`] the caller derives from the flow's own inputs, the
//! handler's payload encoded with `postcard`, the batch's actor, origin and
//! time, and the store's clock as the creation time. A start whose kind
//! and id the home records already writes nothing: it returns that intent
//! ([`IntentStart::Existing`]) when the payload is the same, and is refused
//! otherwise ([`StoreError::IntentPayloadMismatch`]). Each kind has one
//! [`IntentHandler`] in the [`IntentRegistry`] the store opens with
//! ([`Store::open_with_intents`]); a kind without one, or a start naming
//! another handler type, is refused, and an open intent of a kind without
//! one refuses the open ([`StoreError::NoIntentHandler`]).
//!
//! [`Store::run_intent`] asks the handler for the flow's targets (a target
//! given twice fails the run) and the ops of each follow-up, and commits
//! one batch per target, carrying the starting batch's actor, origin and
//! time. Each follow-up records the intent, by its home's ordinal, which
//! no other intent of that home ever takes, in the target's
//! `store_applied_intents` in its own transaction, before its ops; a
//! follow-up whose record exists is refused whole, so one that committed
//! before a crash is never applied twice. Once every follow-up is applied,
//! the intent is marked complete in its home; a failure leaves it open
//! ([`IntentFailed`], naming its kind and id). Completed intents are pruned
//! [`INTENT_RETENTION`](tabellarius_types::limits::INTENT_RETENTION) after
//! completion, and applied records
//! [`INTENT_APPLIED_RETENTION`](tabellarius_types::limits::INTENT_APPLIED_RETENTION)
//! after they were recorded, by the transactions that complete or apply
//! intents in the databases they write and by [`Store::prune_intents`],
//! at most
//! [`INTENT_ROWS_PER_TRANSACTION`](tabellarius_types::limits::INTENT_ROWS_PER_TRANSACTION)
//! rows at a time. An open intent older than
//! [`INTENT_RUN_WINDOW`](tabellarius_types::limits::INTENT_RUN_WINDOW) by
//! the store's clock, which is shorter than the applied records'
//! retention, is no longer run ([`IntentFailure::Expired`]), so no
//! follow-up runs after its applied record could be pruned; only a kind
//! whose follow-ups do without that record declares that it does not
//! expire ([`IntentHandler::EXPIRES`]). The times
//! involved are the store's wall time, the later of its clock and the
//! high-water mark `global.db` records, and pruning goes only up to the
//! recorded mark, so a clock set back after running ahead cannot bring a
//! pruned flow back inside its run window (see Maintenance). An expired
//! flow, or one
//! whose handler keeps failing, stays half done, its intent open, until an
//! operator settles it.
//!
//! Before [`Store::open_with_intents`] returns, the startup sweep runs
//! every open intent of `global.db`, then of `queue.db`, in creation
//! order, reading them a page at a time; account databases are never
//! listed, only those an intent targets are opened. Handlers run during
//! the open: they must be fast and must not block, since no timeout
//! guards them. A handler failure, a panic included, leaves its intent
//! open and does not stop the others: the sweep records it
//! ([`Store::intent_sweep`], the first
//! [`INTENT_SWEEP_FAILURES_REPORTED`](tabellarius_types::limits::INTENT_SWEEP_FAILURES_REPORTED)
//! one by one, the rest counted) and the store opens all the same, ready,
//! since one stuck flow must not stop every other one; the intent runs
//! again at the next open or the next [`Store::run_intent`]. A replay is
//! refused while an open intent may still apply a follow-up in its target
//! ([`StoreError::ReplayIntentOpen`]).
//!
//! A handler gives ops made from its payload, and does nothing else. A flow
//! whose follow-ups take more than that, reading and writing blobs for one,
//! is run by the crate that owns it, which registers its kind as an
//! [`OwnedFlow`]. The store then keeps the same two records for it, and
//! neither the sweep nor the maintenance runs it: the owner lists its open
//! flows ([`Store::owned_flows`]), commits the follow-ups
//! ([`Store::follow_up_owned`]) and completes each flow
//! ([`Store::complete_owned`]). A replay is refused while one is open, since
//! only the owner knows where it goes.
//!
//! # Retention
//!
//! [`Store::retain_oplog`] truncates a database's `oplog` strictly below the
//! older of its latest verified backup snapshot position
//! (`store_snapshot_position`, which the backup story records) and the
//! lowest watermark every consumer of it holds; it is a bookkeeping
//! deletion, never an op, run in transactions of
//! [`RETENTION_ENTRIES_PER_TRANSACTION`](tabellarius_types::limits::RETENTION_ENTRIES_PER_TRANSACTION)
//! entries, each recording the floor in `store_oplog_truncated`. Without a
//! verified snapshot, or while a consumer has no watermark, nothing is
//! truncated. The pass raises through an
//! injected [`AlertSink`](tabellarius_types::alert::AlertSink) a log grown
//! past
//! [`OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT`](tabellarius_types::limits::OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT)
//! entries above its snapshot and a consumer more than
//! [`CONSUMER_LAG_ALERT_ENTRIES`](tabellarius_types::limits::CONSUMER_LAG_ALERT_ENTRIES)
//! entries behind, and clears both once they are not.
//!
//! # Replay and logical dumps
//!
//! [`Store::replay`] applies a recorded `oplog` ([`Store::recorded_oplog`])
//! onto an empty database of the same kind through each family's `apply`,
//! with the recorded positions, times, actors and origins, refusing an op
//! the registry does not know before anything is written
//! ([`StoreError::UnknownOp`]); it then rebuilds every derived table and
//! sets the watermarks the database holds for its own `oplog` to the
//! position reached. The target's `oplog` and bookkeeping must be empty;
//! `store_replay_in_progress` marks the replay from its first transaction
//! until the derived tables are rebuilt, and a database still carrying the
//! mark is refused at open ([`StoreError::ReplayUnfinished`]).
//! [`Store::logical_dump`] writes every op-logged table of a database, as
//! the [`LifecycleRegistry`] classes them, sorted by primary key, then the
//! allocator marks of `sqlite_sequence`: two databases fed the same ops
//! give the same dump, which
//! the PR tier checks on random op sequences and on the committed corpus
//! under `tests/fixtures/replay/`.
//!
//! # Stale copies
//!
//! `vfs` authenticates every page under the database's key and scope, but
//! not its freshness: an older copy of a database, or of its WAL, put back
//! in its place decrypts and opens (AD-9 Pages). The store detects it
//! across databases (story 1.20). A database's progress is its op log head
//! (the `oplog`'s `AUTOINCREMENT` high-water mark, which only grows, is
//! kept across retention and which replay rebuilds exactly) and its
//! restore epoch (`store_restore_epoch`, 0 when it holds no row).
//! `global.db` records the progress of `queue.db` and of every account
//! database in `store_freshness`, and `queue.db` records that of
//! `global.db`: a record is written by the recorder's own transaction, once
//! the subject's head is
//! [`FRESHNESS_RECORD_POSITIONS`](tabellarius_types::limits::FRESHNESS_RECORD_POSITIONS)
//! past its latest record, after the subject's commit that moved it there
//! and before that commit is acknowledged, so a record is never above a
//! durable head. Each account database also records the progress of
//! `global.db` and `queue.db`, in the transaction of one of its own
//! commits. A record never moves back.
//!
//! At open, `global.db` and `queue.db` are each checked against what the
//! other records about them, and an account database at its lazy open
//! against what `global.db` records about it, and `global.db` and
//! `queue.db` against what it records about them. A database below a
//! record of its own restore epoch, or at an older restore epoch than a
//! record, is refused ([`StoreError::StaleCopy`]), naming it and the
//! database holding the record; a record of an older epoch than the
//! database's is ignored. A database whose op log is empty below a record
//! is refused as such ([`StoreError::EmptyBelowRecord`]), and an account
//! database with a page under a DEK generation the keyring in `global.db`
//! lacks names `global.db` as the likely older copy
//! ([`StoreError::KeyringBehind`]). When an account database finds
//! `global.db` or `queue.db` below its record of them, the store runs on a
//! stale server database: its writes stop, reported through
//! [`Store::stopped_writer`]. An account database whose op log is empty
//! opens below its record only for [`Store::replay`], which refuses the log
//! it rebuilds from when the head it reaches, at the restore epoch the
//! database then holds, stays below the record, leaving the replay mark;
//! a replay that fails closes the database it opened that way.
//!
//! A record is written after the subject's commit without waiting for the
//! recorder's write connection: a busy recorder leaves it to the next
//! commit or to [`Store::maintain`], which writes every record due and
//! reports the records the recorders refused
//! ([`MaintenanceReport::freshness_records_failed`]); a refusal that stops
//! a recorder's writes is reported at once, as a writer's death is.
//!
//! What it does not see, by design:
//!
//! - a rollback spanning fewer positions than the granularity that crosses
//!   no record;
//! - a rollback of every database of the directory together, as a
//!   restored backup of the whole directory or a snapshot of its volume:
//!   every record moves back with what it records;
//! - a rollback undoing only commits that log no op (journal rows, blob
//!   collection marks, seal reservations, the wall-clock mark, watermark
//!   advances), which do not move the head;
//! - a record lost to a crash or a failed recorder write between a commit
//!   and its record, which only delays detection to the next record;
//! - an older data page spliced under a current `sqlite_sequence` page,
//!   which leaves the head as it is: only a per-page version would see it.
//!
//! The restore story (12.6) owns the epoch. It picks an epoch above every
//! epoch the data directory records, writes it into `store_restore_epoch`
//! of every database it restores before the store serves it (for a
//! database it rebuilds by replay, in the replay's first transaction), and
//! never lowers it. The records of the old epoch are then ignored and
//! replaced at the next record, and a copy from before the restore is
//! refused. A restore of `global.db` or `queue.db` alone must go through
//! that epoch: an empty or older server database opens only at a newer
//! epoch than the other's record of it. An account destroyed may leave
//! its record in `global.db`; account ids are never reused, so it is never
//! read again.
//!
//! An operator who keeps a stale or lost database rather than restore a
//! newer copy opens the store with [`Store::open_accepting`]: each database
//! named gets a new epoch the same way, and the call returns what was
//! accepted for the audit record of the operator command (story 13.6).
//!
//! # Lifecycle registry
//!
//! Every table, file kind and log stream declares its personal data,
//! retention, deletion hooks and, for a table or a log stream, its class
//! (AD-17, [`tabellarius_types::lifecycle`]). A family registers every
//! table it owns in [`OpFamily::LIFECYCLE`] (building the registry
//! refuses one it leaves out, so the binary does not start); the store
//! registers its bookkeeping tables and the file kinds of the data
//! directory itself, `server.keys` being the one entry of the key-file
//! class. The binary assembles the [`LifecycleRegistry`] next to the op
//! registry and adds its log streams (journal or ephemeral).
//! [`Store::lifecycle_gaps`] lists the tables of open databases nobody registered, which the PR tier
//! checks on fresh stores of every kind.
//!
//! # Storage effect
//!
//! Every registered variant declares whether it grows storage
//! ([`StorageEffect`], AD-8 Disk reserve), and the committed id list records
//! it beside the variant. Every op appends its `oplog` entry; the effect
//! says what it does beyond that. [`Registry::storage_effect`] gives it per
//! variant and [`Registry::batch_storage_effect`] (or
//! [`Store::storage_effect`]) per batch: a batch grows storage when any of
//! its ops does. Refusing growing
//! batches below the disk reserve (FR-64) is a later story.
//!
//! # Account databases
//!
//! The database of an account, `accounts/<id>/account.db`, opens on its
//! first use ([`Store::read`], [`Store::submit`]) through `vfs` with the
//! scope `account/<id>`, under the account's DEK generations read from the
//! keyring, with the same connections and page cache as `global.db`, its
//! own writer and its own `oplog`. An account without keys is
//! [`StoreError::UnknownAccount`]; a key recorded with no copy under a
//! loaded KEK generation is [`StoreError::KeyNotLoaded`], naming it.
//! Opening, rotating and closing an account's database hold that account's
//! own lock, taken before the work reaches the blocking pool.
//! [`Store::close_idle_accounts`] closes every account database unused for
//! [`ACCOUNT_IDLE_CLOSE`], by the monotonic reading of the store's
//! [`Clock`] (counted from the end of the last use); one that a caller
//! still holds or whose writer has work stays open. The account's blob-id
//! key comes with it ([`Store::blob_id_key`]).
//!
//! # The sample of Shadow mode
//!
//! `shadow/sample.db` and `shadow/blobs/` hold the messages Shadow mode keeps
//! to be labeled, under a key of their own, from [`Store::begin_shadow`] to
//! [`Store::end_shadow`], which destroys the key and the files. The database
//! holds journal tables only ([`DatabaseKind::is_op_logged`] is false of it),
//! written by [`Store::write_shadow`]: no op log, dump, replay, backup or
//! freshness record has what is there, and its failures stop no other
//! database.
//!
//! # Keys and rotation
//!
//! Account DEKs, Shadow DEKs and blob-id keys live in the keyring, a table
//! of `global.db` written only through [`KeyringFamily`] ops, which record
//! wrapped forms under a KEK generation, never a key in the clear. Keys
//! are created at random before the op is built
//! ([`Store::new_account_keys`], [`Store::rotate_account_dek`],
//! [`Store::add_shadow_dek`]), so `apply` stays deterministic.
//! The server DEK and the server lookup key never enter the keyring: a
//! server DEK rotation ([`Store::rotate_server_dek`]), a retirement
//! ([`Store::retire_server_dek`]) and the server part of a KEK re-wrap
//! ([`Store::rewrap_keys`]) replace `server.keys` atomically, with one
//! copy of each key under the current KEK generation. A new generation is
//! durable before any page is sealed under it, and old generations stay
//! live: a server DEK generation is retired only after every page under it
//! is sealed again under the newest, and an account DEK generation only
//! once no page of the account's database and no blob of the account is
//! sealed under it ([`Store::retire_account_dek`], refused with
//! [`StoreError::AccountDekNotRetirable`] otherwise). Its keyring copies
//! stay, and a [`RetireAccountDek`] op records the retirement in
//! `keyring_retired`, after which the account's keyring leaves it out.
//!
//! # Keyed lookups
//!
//! A table holding keyed hashes under the server DEK declares its
//! generation column (and expiry column, for rows with a bounded life) in
//! [`KeyedHashColumns`]; [`Store::retire_server_dek`] refuses a generation
//! that a row which has not expired names ([`StoreError::ServerDekNamed`]).
//! [`Store::keyed_hasher`] gives the keyed hashes of a value under every
//! live generation, newest first: a lookup tries each, and a row found
//! under an older one is re-hashed under the newest by the caller's next
//! op. Permanent lookup rows (refusal records) use the server lookup key
//! ([`Store::lookup_key`]), which never rotates.
//!
//! The audit log (AD-18) is the other user of these columns: its MACs are
//! computed in `prepare` ([`Prepare::server_mac_key`]) under the newest
//! generation, read while the writer holds the write connection, and each
//! entry keeps the generation it names live until it is pruned.
//!
//! The retirement checks the rows again on each database while it holds
//! the write connection, right before the retirement, so no batch commits
//! between the check and it. One window stays: a caller that took its
//! hasher before a rotation and commits a row under the old generation
//! after its retirement leaves a row naming a retired generation, which no
//! lookup matches again. Only bounded-life rows are looked up by a hash
//! under a server DEK, so the cost is one lost bounded-life row (a session,
//! a token) that expires anyway; permanent lookups use the lookup key,
//! which no rotation touches. The rows of the audit log are kept for
//! longer and never meet that window: no caller holds their key. The
//! writer derives it in `prepare` with the write connection held, which the
//! retirement needs for its check, so the generation an entry names is
//! live when the entry commits and counted from then on.
//! `test_families::keyed_lookups_survive_rotation` checks a table end to
//! end; a credential story runs it on its own table.
//!
//! # Blobs
//!
//! A blob is a sealed file beside the databases (AD-8). An account blob,
//! `accounts/<id>/blobs/ab/cd/<blob id>`, is sealed under the account's
//! newest DEK generation and named by its content-keyed
//! [`BlobId`](tabellarius_crypto::BlobId), so the same content in one
//! account is one file. A queue blob, `queue/blobs/<id>`, is sealed under
//! the newest server DEK generation and named by a random
//! [`QueueBlobId`](tabellarius_types::id::QueueBlobId) bound into its
//! seal; the two id types do not convert into each other.
//!
//! [`Store::write_account_blob`] and [`Store::write_queue_blob`] write in
//! the AD-8 order, on the blocking pool: the sealed bytes go to a
//! temporary file of the blob directory, created exclusively with mode
//! 0600; the file is fsynced and renamed to its final path; the directories
//! the rename changed (each new fan-out directory, and its parent) are
//! fsynced. Only then does the caller build the op naming the blob
//! ([`WrittenBlob`]) and submit it, so no commit ever names a blob that a
//! crash can lose. An account blob stored already is not rewritten: the new
//! temporary file is dropped and the existing file and its directories are
//! synced. On any error, a full disk included, the temporary file is
//! removed, nothing is renamed and the typed error is returned.
//!
//! A family declares the columns naming blobs ([`OpFamily::BLOB_REFERENCES`],
//! [`BlobReference`]): a column of one of its op-logged tables, holding the
//! id's text form, in `queue.db` for queue blobs and in `account.db` for
//! account blobs; building the registry refuses any other, and opening a
//! database refuses a registered column its table does not have
//! ([`StoreError::BlobReferenceColumn`]). Its `prepare` checks each blob an
//! op names ([`Prepare::reference_account_blob`],
//! [`Prepare::reference_queue_blob`]): a blob missing, unreadable, or of
//! the other database's kind fails the batch with
//! [`StoreError::BlobRefused`] even if the family ignores the error, and
//! nothing commits. The writer also holds `apply` to what `prepare`
//! checked: temporary triggers on its write connection record every value
//! `apply` writes into a registered column, and a value that is not the
//! text form of a blob of the column's kind its `prepare` checked (an
//! update leaving the value unchanged aside) fails the batch the same way
//! ([`BlobRefusal::Unchecked`]).
//!
//! Blob files are collected in passes over one database's blob directory:
//! the pass lists the directory and reads the referenced ids (one query
//! per registered column) and the marks without holding the writer, then
//! re-checks each file that looked unreferenced in writer transactions of
//! [`BLOB_COLLECTION_FILES_PER_TRANSACTION`](tabellarius_types::limits::BLOB_COLLECTION_FILES_PER_TRANSACTION)
//! files at most. `store_blob_marks` records when each file was first
//! seen unreferenced (wall time from the store's clock); a file still
//! unreferenced is deleted once its mark is older than
//! [`BLOB_COLLECTION_GRACE`](tabellarius_types::limits::BLOB_COLLECTION_GRACE)
//! and an earlier pass of the same process saw it unreferenced at least
//! [`BLOB_COLLECTION_MIN_INTERVAL`](tabellarius_types::limits::BLOB_COLLECTION_MIN_INTERVAL)
//! before by the monotonic clock, so a wall clock set forward deletes
//! nothing; a mark dated in the future is set back to now. Temporary files
//! left by a stopped write go the same way, while one of a write still
//! running in this process stays whatever its age; files the store did not
//! write, and the fan-out directories, stay. A batch naming a marked blob removes
//! its mark in its own transaction, so a blob named again during the grace
//! survives. A write that found its blob stored already and loses it to
//! the collection before its op commits gets [`BlobRefusal::Missing`] for
//! that op: the caller writes the blob again and submits the op again. The
//! collection runs from [`Store::maintain`] (see Maintenance).
//!
//! A queue blob does not have to wait for it. Its id is drawn at random and
//! never again, so once the last row naming it is gone nothing can name it
//! any more, and [`Store::delete_queue_blob`] deletes its file right after
//! that commit. The collection deletes what a crash in between leaves. The
//! blob of a commit that failed goes at once only when
//! [`StoreError::nothing_persists`]: the next open may find the other ones
//! committed.
//!
//! A durable consumer (AD-11) reads ops after they commit, possibly much
//! later: a blob the op named may be gone since, once a later op removed the
//! last row naming it, a queue blob at once and an account blob after the
//! grace. Such a consumer
//! treats a blob it cannot open as gone (the message or body it belonged
//! to no longer exists), never as an error to retry.
//!
//! [`Store::retire_server_dek`] refuses a server DEK generation that a
//! queue blob is still sealed under. A queue blob write seals without a
//! lock, then checks that its generation is live and not being retired and
//! publishes while holding a lock the retirement takes exclusively, only
//! to mark the generation retiring: a retirement either finds the blob in
//! its scan, which follows the mark, or makes the write fail typed before
//! it is published ([`StoreError::QueueBlobKeyRetired`]), to be made again.
//! Account blob writes and account DEK retirement work the same way: once a
//! retirement marks a generation retiring, a blob sealed under it is not
//! published ([`StoreError::AccountBlobKeyRetired`]), and the blobs
//! published before are re-sealed in place under the newest generation,
//! keeping their id. A re-sealed copy is published under the same lock
//! and check as a write, so a copy sealed under a generation retiring
//! meanwhile is dropped, and under the lock the collection deletes with,
//! so a blob collected meanwhile is not brought back.
//!
//! # Spool
//!
//! A message on its way in belongs to no database yet. It waits in the
//! [`Spool`] from its first byte until it is stored for good or refused: in
//! memory, up to
//! [`SPOOL_MEMORY_PER_MESSAGE_BYTES`](tabellarius_types::limits::SPOOL_MEMORY_PER_MESSAGE_BYTES)
//! and as long as all of them hold no more than
//! [`SPOOL_MEMORY_BYTES`](tabellarius_types::limits::SPOOL_MEMORY_BYTES),
//! then in a file of `spool/`, as long as all the files hold no more than
//! [`SPOOL_FILES_BYTES`](tabellarius_types::limits::SPOOL_FILES_BYTES): past
//! it the message is lost as on a full disk ([`StoreError::is_disk_full`]).
//! A file is sealed under a key made when the store opens and written nowhere
//! ([`SpoolKey`]). It goes with the message, whatever became of it
//! ([`Spooled::discard`], or the last handle on it); it is never synced, since
//! nothing in it was acknowledged. The next open removes what a stopped
//! process left, before any caller has the store. What it cannot remove it
//! logs, and opens: nobody has the key of it.
//!
//! What the server makes at once and a client reads slowly waits there too, in
//! a file of its own whatever its size ([`Spool::keep_in_a_file`]), so that it
//! takes no memory meanwhile.
//!
//! # Mail
//!
//! The mailbox family ([`MailboxFamily`]) holds the mail of an account: its
//! Mailboxes, the messages, the memberships that put a message in a Mailbox
//! under a UID, the threads, the keywords and the change log that every
//! protocol reads (AD-6, AD-7). A message row holds what a list of messages
//! shows ([`MessageMetadata`]), bounded whatever the message, and names the
//! blob of its bytes. A UID, a MODSEQ and the thread are given in the
//! `prepare` of [`DeliverMessage`], so two deliveries at once never get the
//! same one.
//!
//! The other ops of the family add a message a client hands over, change
//! flags, copy, move and remove messages, and create, rename, delete and
//! subscribe Mailboxes ([`MailboxOp`]). Their `prepare` settles what becomes of
//! each message, its new UID among it, and the op holds the result: replay
//! decides nothing again. An op takes a bounded number of messages
//! ([`MAIL_OP_MESSAGES_MAX`](tabellarius_types::limits::MAIL_OP_MESSAGES_MAX)),
//! and what it does for each is a search of an index. The bytes of the
//! messages are counted as they come and go ([`Store::mail_usage`]), and the
//! UIDs a Mailbox lost are kept for the clients that were away
//! ([`Store::departed`]).
//!
//! A session of a protocol stays in sync by subscribing to its account
//! ([`Store::subscribe`]): it is told that something was committed, and reads
//! what. A subscription holds no database, so an idle account closes under it.
//! The records of what changed are kept for
//! [`CHANGE_LOG_RETENTION`](tabellarius_types::limits::CHANGE_LOG_RETENTION),
//! and [`Store::prune_changes`] removes the older ones. A client that was away
//! for longer is told of the UIDs that have no message instead
//! ([`Store::departed`], [`Store::absent_uids`]).
//!
//! # Maintenance
//!
//! The store runs no timer: the server's tick calls [`Store::maintain`],
//! which runs every step the store needs over time in bounded amounts
//! (journal commits, op log retention, intent pruning and retries, blob
//! collection, DEK rotation at
//! [`PAGE_KEY_ROTATION_SEALS`](tabellarius_types::limits::PAGE_KEY_ROTATION_SEALS),
//! the re-seal sweep and blob walk, retirement, idle account close) and
//! reports each step's failures in a [`MaintenanceReport`] without
//! stopping the others. Calls do not overlap: one made while another runs
//! returns at once, reporting it skipped. The sweep re-seals a bounded
//! range of pages per step under the database's writer, so a writer waits
//! at most one step of it; readers read through it on their own
//! connections. A retirement holds the writer for a checkpoint of the WAL
//! and to record the retirement, and counts the pages still under the
//! generation over the file on a read connection, without the writer.
//!
//! `store_wall_clock`, a bookkeeping table of `global.db`, records the
//! store's wall-clock high-water mark: a maintenance call records the clock
//! there once the mark is older than
//! [`WALL_CLOCK_RECORD_INTERVAL`](tabellarius_types::limits::WALL_CLOCK_RECORD_INTERVAL),
//! and intent pruning deletes only up to the recorded mark, so no deletion
//! ever used a time later than one recorded durably. A raise past the time
//! the monotonic clock saw pass since the last one, by more than
//! [`WALL_CLOCK_STEP_TOLERANCE`](tabellarius_types::limits::WALL_CLOCK_STEP_TOLERANCE),
//! is not recorded and is reported as a [`WallClockAnomaly`], until the clock
//! has kept its time for
//! [`WALL_CLOCK_JUMP_HELD`](tabellarius_types::limits::WALL_CLOCK_JUMP_HELD).
//! [`Store::reset_wall_clock`] sets back a mark that a clock left ahead of
//! it. Intents are dated and their run window
//! measured by the later of the clock and the mark. Op log retention reads
//! positions, not times; blob collection needs its monotonic interval as
//! well as its wall-clock grace, and sets back a mark dated in the future;
//! journal retention cutoffs are the owning family's, by
//! [`Store::prune_time_unix_ms`].
//!
//! # Blocking work
//!
//! Every SQLite call and file operation of the crate runs on a blocking
//! pool the store owns, of [`STORE_BLOCKING_THREADS`] threads at most,
//! never on a Tokio runtime thread: the public API is
//! async, and each function that blocks takes a proof that it runs on the
//! pool, which only a pool thread can create. Work of another crate that
//! reads a file or takes long goes there too ([`Store::run_blocking`]).
//! Dropping a [`Store`] hands
//! its connections and its lock to the pool to close. Every open database
//! shares the lock, so it is released only once no job holds any of them;
//! [`Store::close`] waits until it is.
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use tabellarius_crypto::{CredentialName, MasterKeys};
//! use tabellarius_store::{DatabaseName, KeyringFamily, Registry, Store};
//! use tabellarius_types::SystemClock;
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let master_keys = Arc::new(MasterKeys::load_from_environment(&CredentialName::default())?);
//! let registry = Arc::new(Registry::builder().family::<KeyringFamily>().build()?);
//! let clock = Arc::new(SystemClock);
//! let store = Store::open("/var/lib/tabellarius", master_keys, registry, clock).await?;
//! let tables: i64 = store
//!     .read(DatabaseName::Global, |connection| {
//!         connection.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
//!     })
//!     .await?;
//! println!("{tables} schema entries");
//! store.close().await?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod account_events;
mod accounts;
mod append_message;
mod blobs;
mod change_flags;
mod consumers;
mod database;
mod deliver_message;
mod derived_build;
mod dump;
mod envelope;
mod error;
mod freshness;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod intents;
mod journal;
mod keyed;
mod keyring;
mod keyword;
mod lifecycle;
mod lock;
mod mail_change;
mod mail_reads;
#[cfg(any(test, feature = "test-families"))]
mod mail_test_reads;
mod mail_views;
mod mailbox;
mod mailbox_change;
mod mailbox_name;
mod maintenance;
mod message;
mod message_reads;
mod moves;
mod ops;
mod owned_flows;
mod pool;
mod prune_changes;
mod registry;
mod remove_messages;
mod replay;
mod resync_reads;
mod retention;
mod rotation;
mod rounds;
#[cfg(any(test, feature = "test-families"))]
mod seams;

/// Whether this build of the store, or of `vfs` under it, carries a
/// test-only feature (`test-families` with its pause seams, `fuzzing`,
/// `vfs`'s `fault-injection`): the binary refuses to start when it does
/// (story 1.20).
pub const TEST_ONLY_FEATURES_ENABLED: bool =
    cfg!(any(feature = "test-families", feature = "fuzzing"))
        || tabellarius_vfs::TEST_ONLY_FEATURES_ENABLED;

/// The file of a data directory that holds the keys of its server, wrapped
/// under the Master key: where it is, only that Master key opens the rest.
pub const SERVER_KEYS_FILE: &str = tree::SERVER_KEYS;
mod secret;
mod sequence;
mod server_keys;
mod shadow;
mod snapshot;
mod spool;
mod stage;
mod transfer_messages;
mod tree;
mod tx;
mod verdicts;
mod wall_clock;
mod whereabouts;
mod writer;

#[cfg(any(test, feature = "test-families"))]
pub mod test_families;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tabellarius_crypto::{KeyGeneration, Keyring, MacKey, MasterKeys, SpoolKey};
use tabellarius_types::Clock;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::STORE_BLOCKING_THREADS;
use tokio::sync::{oneshot, watch};

pub use account_events::AccountSubscription;
pub use accounts::{ACCOUNT_IDLE_CLOSE, ClosedAccounts};
pub use append_message::{AppendMessage, AppendedMessage};
pub use blobs::{BlobRefusal, WrittenBlob};
pub use change_flags::{ChangeFlags, FlagAction, FlagChange, FlagOutcome};
pub use consumers::{Consumer, LoggedOp};
pub use database::{
    CLEAN_CLOSE_MARGIN, DatabaseName, MIN_READER_VERSION, PageKeyState, SCHEMA_VERSION,
    SEAL_RESERVATION, StaleDerived, Versions,
};
pub use deliver_message::{DeliverMessage, DeliveredMessage, NewMessage, StoredMessage};
pub use derived_build::{DerivedBuild, Reached};
pub use error::{NotRetirable, ServerKeysError, StoreError};
pub use freshness::AcceptedCopy;
pub use intents::{
    DuplicateIntentTarget, IntentFailed, IntentFailure, IntentHandler, IntentHome, IntentId,
    IntentIdError, IntentRecord, IntentRegistry, IntentRegistryBuilder, IntentRegistryError,
    IntentRun, IntentStart, IntentSweep,
};
pub use journal::{JOURNAL_COMMIT_INTERVAL, JournalFailures, JournalRows};
pub use keyed::{KeyedHasher, SealedSigningKey};
pub use keyring::{
    AddAccountDek, AddShadowDek, CreateAccountKeys, DestroyShadowDek, KeyCopy, KeyOwner,
    KeyringError, KeyringFamily, KeyringOp, RetireAccountDek, RewrapKeys,
};
pub use keyword::{Keyword, KeywordError};
pub use lifecycle::{
    FileKind, GapProblem, LifecycleError, LifecycleGap, LifecycleRegistry,
    LifecycleRegistryBuilder, LogStream, RegisteredTable, TableLifecycle, TableOwner,
};
pub use mail_reads::{ChangePosition, Mailbox, VanishedUid};
#[cfg(any(test, feature = "test-families"))]
pub use mail_test_reads::Membership;
pub use mail_views::{
    Asked, Below, Listed, MailboxKey, MailboxRow, MailboxSlice, MessageFlags, OpenedMailbox,
    Selecting, Slice, StatusCounts, StatusItem,
};
pub use mailbox::{CreateRoleMailboxes, MailboxError, MailboxFamily, MailboxOp, MailboxRole};
pub use mailbox_change::{CreateMailbox, RenameMailbox, SubscribeMailbox};
pub use mailbox_name::{MailboxName, MailboxNameError};
pub use maintenance::{MaintenanceFailure, MaintenanceReport, MaintenanceStep, RetirementWaiting};
pub use message::{
    AddressGroup, Correspondent, MessageDetails, MessageFields, MessageMetadata, MessagePart,
    PartContent, PartSource, Partial, SentDate,
};
pub use message_reads::{MessageBytes, MessageRow, MessageRows, MessageText};
pub use moves::{MessageMove, Move};
pub use ops::{
    BlobKind, BlobReference, CodecError, DatabaseKind, DerivedForm, DerivedTable, JournalTable,
    KeyedHashColumns, OpFamily, OpKind, Rebuild, Seq, StorageEffect, Table, Variant,
    decode_payload, encode_payload,
};
pub use owned_flows::{OpenFlow, OpenFlows, OwnedFlow};
pub use pool::Blocking;
pub use prune_changes::PruneChanges;
pub use registry::{GoldenProblem, Registry, RegistryBuilder, RegistryError};
pub use remove_messages::{DeleteMailbox, RemoveMessages};
pub use resync_reads::{AbsentUids, Departed};
pub use retention::Retained;
pub use rounds::Rounds;
pub use secret::{SealedSecret, Secret};
pub use sequence::{RaiseSequence, SEQ_RAISE_MAX, SequenceError, SequenceFamily, SequenceOp};
pub use shadow::{EndingShadow, ShadowBegun, ShadowEnded, ShadowMark};
pub use snapshot::{Snapshot, SnapshotStatement};
pub use spool::{Spool, SpoolReader, SpoolWriter, Spooled};
pub use transfer_messages::TransferMessages;
pub use tx::{Denial, DerivedTx, JournalTx, Prepare, Statement, Tx, TxError};
pub use verdicts::{JudgedCopy, JudgedMessage, Place, Received, WhichMessage};
pub use wall_clock::{WallClockAnomaly, WallClockStanding};
pub use whereabouts::{PlaceKind, Presence, Whereabouts};
pub use writer::{Batch, Committed, OpFailure, Step};

#[cfg(any(test, feature = "test-families"))]
pub use seams::{Hanging, OpenPause, PausePoint};
#[cfg(feature = "test-families")]
pub use tabellarius_vfs::faults::WalSync;
#[cfg(feature = "test-families")]
pub use tabellarius_vfs::{
    FileRole,
    read_log::{FileRead, start_read_log, take_read_log},
};

use crate::account_events::AccountEvents;
use crate::accounts::OpenAccount;
use crate::database::{Database, lock};
use crate::journal::JournalFailureLog;
use crate::lock::DataDirectoryLock;
use crate::maintenance::IntentCursors;
use crate::pool::{BlockingPool, OnPool};
use crate::server_keys::ServerKeys;
use crate::tree::{DirectoryKind, FileAccess};
use crate::wall_clock::WallClock;

const BLOCKING_THREADS: NonZeroUsize = match NonZeroUsize::new(STORE_BLOCKING_THREADS) {
    Some(threads) => threads,
    None => panic!("the blocking pool needs a thread"),
};

/// A writer that stopped for good, as [`Store::stopped_writer`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterStopped {
    /// The database whose writer stopped.
    pub database: DatabaseName,
    /// Why.
    pub reason: String,
}

/// A round trip under way through the writer of one database
/// ([`Store::probe_writers`]).
#[derive(Debug)]
pub struct WriterProbe {
    /// The database.
    pub database: DatabaseName,
    answer: oneshot::Receiver<Result<(), StoreError>>,
}

impl WriterProbe {
    /// Resolves once the writer served the probe: it took it from its
    /// queue, ahead of the submissions waiting, and got hold of the write
    /// connection. A writer that is stuck never answers, so the caller
    /// bounds the wait. A database closed meanwhile counts as answered; a
    /// dead writer is an error.
    pub async fn answered(self) -> Result<(), StoreError> {
        self.answer.await.map_err(|_| StoreError::Closed)?
    }
}

/// What an open store holds that must be closed on the blocking pool.
/// Fields drop in order: the databases first, the lock last.
struct OpenState {
    global: Arc<Database>,
    queue: Arc<Database>,
    accounts: Mutex<BTreeMap<AccountId, OpenAccount>>,
    /// The sample of Shadow mode.
    shadow: shadow::ShadowSlot,
    /// What tells the sessions of an account of its commits.
    events: Arc<AccountEvents>,
    /// The lock of each account whose database is open or being opened,
    /// rotated or closed.
    account_locks: Mutex<BTreeMap<AccountId, Arc<tokio::sync::Mutex<()>>>>,
    /// Held across a rotation, a retirement or a re-wrap, on the pool, so
    /// they run one at a time.
    rotating: Mutex<()>,
    /// The live server DEK generations, as `server.keys` holds them;
    /// locked only to read or replace them, since an async caller
    /// ([`Store::keyed_hasher`]) takes it. A queue blob write seals under
    /// the generations it read, without the lock.
    server_deks: Mutex<Arc<Keyring>>,
    /// Held by a queue blob write while it checks that the generation it
    /// sealed under is still live and not retiring and publishes the blob,
    /// and taken exclusively, briefly, by a server DEK retirement to mark
    /// the generation retiring, after which it finds every queue blob
    /// sealed under it without holding the lock.
    queue_blob_writes: RwLock<()>,
    /// The server DEK generations whose retirement is under way; changed
    /// only under the queue blob writes lock, taken exclusively.
    queue_retiring: Mutex<BTreeSet<KeyGeneration>>,
    /// Held by an account blob write while it checks that the generation
    /// it sealed under is still writable and publishes the blob, and taken
    /// exclusively to mark a generation retiring, after which no blob
    /// sealed under it is published.
    account_blob_writes: RwLock<()>,
    /// One lock per blob directory, held while a blob write checks its
    /// final path and renames into it, so two writes of one account blob
    /// never both rename; writes to other directories do not wait.
    blob_publish: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>,
    /// Held by the deletion of a released queue blob while its job is on the
    /// pool, where it may wait for the writer of `queue.db`: the others wait
    /// for it without a thread, so they never take the pool from the reads.
    queue_blob_deletion: Arc<tokio::sync::Mutex<()>>,
    /// The blob directories whose entry, and their parents', a blob write
    /// of this open store has synced.
    synced_blob_roots: Mutex<BTreeSet<PathBuf>>,
    /// The temporary files of the blob writes of this process still
    /// running: the collection leaves them, whatever their age.
    blob_writes_in_flight: Mutex<BTreeSet<PathBuf>>,
    registry: Arc<Registry>,
    intents: Arc<IntentRegistry>,
    master_keys: Arc<MasterKeys>,
    clock: Arc<dyn Clock>,
    /// The store's wall time, never below the high-water mark `global.db`
    /// records.
    wall: Arc<WallClock>,
    /// Where the maintenance calls' intent retries stand.
    intent_cursors: Mutex<IntentCursors>,
    /// Set while a maintenance call runs, so calls never overlap.
    maintaining: AtomicBool,
    /// When the maintenance call last tried each DEK retirement that did
    /// not succeed, by the monotonic clock: the account, `None` for the
    /// server DEK, and the generation.
    retirement_tries: Mutex<BTreeMap<(Option<AccountId>, KeyGeneration), Duration>>,
    /// The pause points armed by the tests.
    #[cfg(any(test, feature = "test-families"))]
    seams: seams::Seams,
    /// The parts of the disk the tests make hang.
    #[cfg(any(test, feature = "test-families"))]
    hangs: Arc<seams::Hangs>,
    /// The entries past which the maintenance call raises its alerts, for
    /// the tests to lower.
    #[cfg(any(test, feature = "test-families"))]
    alert_thresholds: Mutex<retention::AlertThresholds>,
    data_directory: PathBuf,
    user: u32,
    /// The first writer that stopped for good.
    stops: watch::Sender<Option<WriterStopped>>,
    /// The journal failures of every database, open or closed since.
    journal_failures: Arc<JournalFailureLog>,
    /// Shared with every open database: the lock is released once the
    /// last of them and this state are gone.
    lock: Arc<DataDirectoryLock>,
}

impl OpenState {
    /// `name` when it is open; an account counts as used.
    fn open_database(&self, name: DatabaseName) -> Result<Arc<Database>, StoreError> {
        self.open_database_counted(name, true)
    }

    /// `name` when it is open; an account counts as used when
    /// `counts_as_use`.
    fn open_database_counted(
        &self,
        name: DatabaseName,
        counts_as_use: bool,
    ) -> Result<Arc<Database>, StoreError> {
        match name {
            DatabaseName::Global => Ok(Arc::clone(&self.global)),
            DatabaseName::Queue => Ok(Arc::clone(&self.queue)),
            DatabaseName::Account(account) => {
                let accounts = lock(&self.accounts);
                let open = accounts
                    .get(&account)
                    .ok_or(StoreError::AccountNotOpen { account })?;
                if counts_as_use {
                    open.database.touch(self.clock.monotonic());
                }
                Ok(Arc::clone(&open.database))
            }
            DatabaseName::Shadow => self.shadow.database(),
        }
    }

    /// A server database, for the tests that reach into it.
    #[cfg(test)]
    fn database(&self, name: DatabaseName) -> &Database {
        match name {
            DatabaseName::Global => &self.global,
            DatabaseName::Queue => &self.queue,
            other => panic!("{other} is not a server database"),
        }
    }

    /// Every open database but the sample of Shadow mode, the server ones
    /// first. No mail waits for the sample: its failures are answered to who
    /// writes there, and never stop the server.
    fn mail_databases(&self) -> Vec<Arc<Database>> {
        let mut databases = vec![Arc::clone(&self.global), Arc::clone(&self.queue)];
        databases.extend(
            lock(&self.accounts)
                .values()
                .map(|open| Arc::clone(&open.database)),
        );
        databases
    }

    /// Every open database, the server ones first.
    fn databases(&self) -> Vec<Arc<Database>> {
        let mut databases = self.mail_databases();
        databases.extend(self.shadow.database().ok());
        databases
    }
}

/// What the blocking part of [`Store::open`] hands back.
struct Opened {
    state: OpenState,
    released: oneshot::Receiver<()>,
    lookup_key: MacKey,
}

/// An open data directory: its lock, `global.db` and `queue.db`, the
/// account databases in use, and the server keys.
pub struct Store {
    pool: BlockingPool,
    state: Option<Arc<OpenState>>,
    released: Option<oneshot::Receiver<()>>,
    lookup_key: MacKey,
    data_directory: PathBuf,
    spool: Spool,
    outbound_spool: Spool,
    intent_sweep: IntentSweep,
}

impl Store {
    /// Opens the data directory at `data_directory` with the loaded KEK
    /// generations and the binary's op `registry`, setting it up when it is
    /// empty (see the crate documentation for every step and refusal),
    /// without intent handlers: an open intent refuses the open
    /// ([`Store::open_with_intents`] runs them). `clock` measures how long
    /// an account database has been idle, and dates intents.
    pub async fn open(
        data_directory: impl Into<PathBuf>,
        master_keys: Arc<MasterKeys>,
        registry: Arc<Registry>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        Self::open_with_intents(
            data_directory,
            master_keys,
            registry,
            Arc::new(IntentRegistry::empty()),
            clock,
        )
        .await
    }

    /// [`Store::open`] with the binary's intent registry: before it
    /// returns, the startup sweep runs every open intent of `global.db` and
    /// `queue.db` (see the crate documentation, Cross-store flows). An open
    /// intent of a kind `intents` has no handler for refuses the open
    /// ([`StoreError::NoIntentHandler`]); one whose handler fails is left
    /// open, reported by [`Store::intent_sweep`], and the store opens.
    pub async fn open_with_intents(
        data_directory: impl Into<PathBuf>,
        master_keys: Arc<MasterKeys>,
        registry: Arc<Registry>,
        intents: Arc<IntentRegistry>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        let mut store = Self::open_unswept(
            data_directory,
            master_keys,
            registry,
            intents,
            clock,
            Vec::new(),
        )
        .await?;
        match store.sweep_intents().await {
            Ok(sweep) => {
                store.intent_sweep = sweep;
                Ok(store)
            }
            Err(error) => {
                // The refusal is what the caller needs; a failed close
                // adds nothing it could act on.
                let _ = store.close().await;
                Err(error)
            }
        }
    }

    /// [`Store::open_with_intents`], after an operator accepted the
    /// databases `accepted` as they are, stale copies included (story
    /// 1.20): a database lost or rolled back that no backup restores. Each
    /// is opened without its freshness check, given a restore epoch above
    /// every one recorded about it, and its progress recorded at that
    /// epoch, before the startup sweep; from then on it opens as any other,
    /// and an older copy of it is refused. Returns what each acceptance did
    /// ([`AcceptedCopy`]), for the caller's audit record: the epoch rows are
    /// the store's own trace. What the commits past the copy's head held is
    /// lost; a cross-store flow they took part in is left to the intents.
    ///
    /// The contract of the operator command (story 13.6): run on a stopped
    /// server, naming each database refused with [`StoreError::StaleCopy`],
    /// [`StoreError::EmptyBelowRecord`] or [`StoreError::KeyringBehind`]
    /// after the operator chose to keep it rather than restore a newer copy;
    /// it writes the returned report to the audit log.
    pub async fn open_accepting(
        data_directory: impl Into<PathBuf>,
        master_keys: Arc<MasterKeys>,
        registry: Arc<Registry>,
        intents: Arc<IntentRegistry>,
        clock: Arc<dyn Clock>,
        accepted: Vec<DatabaseName>,
    ) -> Result<(Self, Vec<AcceptedCopy>), StoreError> {
        let mut store = Self::open_unswept(
            data_directory,
            master_keys,
            registry,
            intents,
            clock,
            accepted.clone(),
        )
        .await?;
        let mut report = Vec::new();
        for name in accepted {
            match store.accept(name).await {
                Ok(accepted) => report.push(accepted),
                Err(error) => {
                    let _ = store.close().await;
                    return Err(error);
                }
            }
        }
        match store.sweep_intents().await {
            Ok(sweep) => {
                store.intent_sweep = sweep;
                Ok((store, report))
            }
            Err(error) => {
                let _ = store.close().await;
                Err(error)
            }
        }
    }

    /// Accepts the database `name` as it is (see [`Store::open_accepting`]).
    async fn accept(&self, name: DatabaseName) -> Result<AcceptedCopy, StoreError> {
        let database = match name {
            DatabaseName::Account(account) => {
                self.account_database_checked(account, true, accounts::FreshnessCheck::Accept)
                    .await?
                    .0
            }
            DatabaseName::Global | DatabaseName::Queue => self.database(name).await?,
            DatabaseName::Shadow => return Err(StoreError::NotOpLogged { database: name }),
        };
        let state = Arc::clone(self.state()?);
        self.pool
            .run(move |on_pool| freshness::accept(on_pool, &state, &database))
            .await
    }

    /// [`Store::open_with_intents`] without the startup sweep, the server
    /// databases in `accepted` opened without their freshness check.
    async fn open_unswept(
        data_directory: impl Into<PathBuf>,
        master_keys: Arc<MasterKeys>,
        registry: Arc<Registry>,
        intents: Arc<IntentRegistry>,
        clock: Arc<dyn Clock>,
        accepted: Vec<DatabaseName>,
    ) -> Result<Self, StoreError> {
        let data_directory = data_directory.into();
        // First: an error past the open of the databases would close them on
        // the thread of the caller.
        let new_key = || SpoolKey::generate().map_err(StoreError::SpoolKey);
        let (spool_key, outbound_key) = (new_key()?, new_key()?);
        let pool = BlockingPool::new(BLOCKING_THREADS);
        let directory = data_directory.clone();
        let opened = pool
            .run(move |on_pool| {
                open_data_directory(
                    on_pool,
                    &directory,
                    master_keys,
                    registry,
                    intents,
                    clock,
                    &accepted,
                )
            })
            .await?;
        let spool = Spool::new(
            data_directory.join(tree::SPOOL),
            opened.state.user,
            pool.handle().clone(),
            spool_key,
            #[cfg(any(test, feature = "test-families"))]
            Arc::clone(&opened.state.hangs),
        );
        Ok(Self {
            pool,
            outbound_spool: spool.for_outbound(outbound_key),
            spool,
            state: Some(Arc::new(opened.state)),
            released: Some(opened.released),
            lookup_key: opened.lookup_key,
            data_directory,
            intent_sweep: IntentSweep::default(),
        })
    }

    /// The data directory.
    pub fn data_directory(&self) -> &Path {
        &self.data_directory
    }

    /// Where a message waits while it is received. A message still in a
    /// clone of it when the store closes is good for nothing: end the
    /// sessions first.
    pub fn spool(&self) -> &Spool {
        &self.spool
    }

    /// Where a message waits while it is sent to other servers, with memory and
    /// a part of the disk of its own.
    pub fn outbound_spool(&self) -> &Spool {
        &self.outbound_spool
    }

    /// The server lookup key: the MAC handle of permanent lookup records
    /// (AD-9 Keyed lookups).
    pub fn lookup_key(&self) -> &MacKey {
        &self.lookup_key
    }

    fn state(&self) -> Result<&Arc<OpenState>, StoreError> {
        self.state.as_ref().ok_or(StoreError::Closed)
    }

    /// `name`, opening an account database, or the sample of Shadow mode, on
    /// first use.
    async fn database(&self, name: DatabaseName) -> Result<Arc<Database>, StoreError> {
        self.database_counted(name, true).await
    }

    /// [`Store::database`], an account counting as used only when
    /// `counts_as_use`.
    async fn database_counted(
        &self,
        name: DatabaseName,
        counts_as_use: bool,
    ) -> Result<Arc<Database>, StoreError> {
        match self.state()?.open_database_counted(name, counts_as_use) {
            Err(StoreError::AccountNotOpen { account }) => {
                self.account_database_counted(account, counts_as_use).await
            }
            Err(StoreError::NoShadowSample) => Ok(self.open_shadow().await?.database),
            found => found,
        }
    }

    /// The versions `name` records; an account database must be open.
    pub fn versions(&self, name: DatabaseName) -> Result<Versions, StoreError> {
        Ok(self.state()?.open_database(name)?.versions())
    }

    /// The page-key state of `name`, from memory; an account database must
    /// be open.
    pub fn page_key_state(&self, name: DatabaseName) -> Result<PageKeyState, StoreError> {
        Ok(self.state()?.open_database(name)?.page_key_state())
    }

    /// Runs `query` on a read connection of `name`, on the blocking pool,
    /// opening an account database on first use. Read connections are
    /// `query_only`; writes go through the database's writer.
    pub async fn read<T, F>(&self, name: DatabaseName, query: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let database = self.database(name).await?;
        self.read_in(Ok(database), query).await
    }

    /// [`Store::read`] of `global.db` for a task that is told to end and
    /// ends later: the future does not hold the store, and [`Store::close`] waits
    /// until it is dropped.
    pub fn read_global<T, F>(
        &self,
        query: F,
    ) -> impl Future<Output = Result<T, StoreError>> + Send + use<T, F>
    where
        T: Send + 'static,
        F: FnOnce(&rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let state = self.state();
        let database = state.and_then(|state| state.open_database(DatabaseName::Global));
        self.read_in(database, query)
    }

    /// Runs `query` as [`Store::read`] does, holding `database` alone.
    fn read_in<T, F>(
        &self,
        database: Result<Arc<Database>, StoreError>,
        query: F,
    ) -> impl Future<Output = Result<T, StoreError>> + Send + use<T, F>
    where
        T: Send + 'static,
        F: FnOnce(&rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let clock = self.state().map(|state| Arc::clone(&state.clock));
        let pool = self.pool.handle().clone();
        async move {
            let (database, clock) = (database?, clock?);
            let permit = Arc::clone(&database.read_permits)
                .acquire_owned()
                .await
                .map_err(|_| StoreError::Closed)?;
            let read = pool.run(move |on_pool| {
                let result = database.read(on_pool, query);
                drop(permit);
                // Idle time counts from the end of a use, not its start.
                database.touch(clock.monotonic());
                result
            });
            read.await
        }
    }

    /// [`Store::read`] for a query that may take long, and that may be several
    /// statements on one state of the database: once the caller drops the
    /// future, the statement that runs fails within
    /// [`STOPPABLE_READ_STEPS`](tabellarius_types::limits::STOPPABLE_READ_STEPS)
    /// steps of SQLite, and the connection is there for the next read. A
    /// caller sets a deadline by dropping the future at that time.
    pub async fn read_snapshot<T, F>(&self, name: DatabaseName, query: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Snapshot<'_>) -> Result<T, StoreError> + Send + 'static,
    {
        /// Tells the query that its caller left.
        struct Caller(Arc<AtomicBool>);

        impl Drop for Caller {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let stopped = Arc::new(AtomicBool::new(false));
        let _caller = Caller(Arc::clone(&stopped));
        let database = self.database(name).await?;
        let clock = Arc::clone(&self.state()?.clock);
        let permit = Arc::clone(&database.read_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        self.pool
            .run(move |on_pool| {
                let result = database.read_until(on_pool, stopped, query);
                drop(permit);
                database.touch(clock.monotonic());
                result
            })
            .await
    }

    /// [`Store::read`] for the work of the server itself: it does not count
    /// as a use of an account database, which it may open and which still
    /// closes once idle.
    pub async fn read_aside<T, F>(&self, name: DatabaseName, query: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let database = self.database_counted(name, false).await?;
        self.read_uncounted(database, query).await
    }

    /// The wall time of the store (UTC Unix milliseconds): the clock, never
    /// before the high-water mark `global.db` records. What must not become
    /// valid again when the clock is set back is measured against it.
    pub fn wall_time_unix_ms(&self) -> Result<i64, StoreError> {
        Ok(self.state()?.wall.now_unix_ms())
    }

    /// Runs `work`, which blocks or takes long, on the blocking pool. When
    /// the caller stops waiting, it runs to its end all the same, and what
    /// it gives is dropped there.
    pub async fn run_blocking<T, F>(&self, work: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.blocking().run(work).await
    }

    /// The blocking pool, for work that must not hold the store.
    pub fn blocking(&self) -> Blocking {
        Blocking::of(&self.pool)
    }

    /// Runs `query` on a read connection of the open `database`, on the
    /// blocking pool, without counting as a use of it: the maintenance
    /// call reads this way, so it never keeps an account open.
    pub(crate) async fn read_uncounted<T, F>(
        &self,
        database: Arc<Database>,
        query: F,
    ) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&rusqlite::Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let permit = Arc::clone(&database.read_permits)
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Closed)?;
        self.pool
            .run(move |on_pool| {
                let result = database.read(on_pool, query);
                drop(permit);
                result
            })
            .await
    }

    /// Submits `batch` to the writer of `name` and returns once it is
    /// committed: every op prepared, applied and logged in one transaction
    /// in batch order, or none of them (see the crate documentation). An
    /// account database opens on first use. When the writer's queue is
    /// full, this waits for a slot. The batch is queued when the future
    /// gets its slot; dropping the future after that does not withdraw it,
    /// it still commits.
    pub async fn submit(&self, name: DatabaseName, batch: Batch) -> Result<Committed, StoreError> {
        self.submit_counted(name, batch, true).await
    }

    /// [`Store::submit`] for the work of the server itself, as
    /// [`Store::read_aside`] is for its reads.
    pub async fn submit_aside(
        &self,
        name: DatabaseName,
        batch: Batch,
    ) -> Result<Committed, StoreError> {
        self.submit_counted(name, batch, false).await
    }

    /// [`Store::submit`], counting as a use of an account database only
    /// when `counts_as_use`: the maintenance call's intent retries open a
    /// closed target account, which still closes once idle.
    pub(crate) async fn submit_counted(
        &self,
        name: DatabaseName,
        mut batch: Batch,
        counts_as_use: bool,
    ) -> Result<Committed, StoreError> {
        if batch.advances_watermark() {
            self.bound_advances(name, &mut batch).await?;
        }
        let database = self.database_counted(name, counts_as_use).await?;
        let state = self.state()?;
        let committed =
            writer::submit(self.pool.handle(), state, Arc::clone(&database), batch).await;
        if counts_as_use {
            database.touch(state.clock.monotonic());
        }
        committed
    }

    /// Whether `batch`, submitted to `name`, grows storage under this
    /// store's registry (see [`Registry::batch_storage_effect`]).
    pub fn storage_effect(
        &self,
        name: DatabaseName,
        batch: &Batch,
    ) -> Result<StorageEffect, StoreError> {
        self.state()?.registry.batch_storage_effect(name, batch)
    }

    /// The derived tables of `name` found stale when it opened and not
    /// rebuilt since (see the crate documentation); an account database
    /// must be open.
    pub fn stale_derived(&self, name: DatabaseName) -> Result<Vec<StaleDerived>, StoreError> {
        Ok(self.state()?.open_database(name)?.stale_derived())
    }

    /// Empties the derived table `table` of `name` and runs its builder in
    /// one transaction, serialized with the database's writer; replay ends
    /// with this for every derived table. One built in steps is left empty
    /// and stale.
    pub(crate) async fn rebuild_derived(
        &self,
        name: DatabaseName,
        table: &str,
    ) -> Result<(), StoreError> {
        let database = self.database(name).await?;
        let registry = Arc::clone(&self.state()?.registry);
        let table = table.to_owned();
        self.pool
            .run(move |on_pool| writer::rebuild(on_pool, &database, &registry, &table))
            .await
    }

    /// How many submissions to `name` failed because one of their ops
    /// returned an error, panicked or was refused (a blob it names
    /// included), or their derived rows failed, since it opened; an
    /// account database must be open.
    pub fn op_failures(&self, name: DatabaseName) -> Result<u64, StoreError> {
        Ok(self.state()?.open_database(name)?.queue.op_failures())
    }

    /// Starts a round trip through the writer of every open database, for
    /// the supervisor's watchdog (AD-30), but for the sample of Shadow mode,
    /// which no mail waits for. A probe commits nothing, takes no
    /// slot of the submission queue and does not count as a use of an
    /// account database.
    pub fn probe_writers(&self) -> Result<Vec<WriterProbe>, StoreError> {
        let state = self.state()?;
        Ok(state
            .mail_databases()
            .iter()
            .map(|database| WriterProbe {
                database: database.name(),
                answer: writer::probe(self.pool.handle(), state, database),
            })
            .collect())
    }

    /// The open databases, the server ones first.
    pub fn open_databases(&self) -> Result<Vec<DatabaseName>, StoreError> {
        Ok(self
            .state()?
            .databases()
            .iter()
            .map(|database| database.name())
            .collect())
    }

    /// Whether the writer of `name` is still serving; an account database
    /// must be open.
    pub fn writer_alive(&self, name: DatabaseName) -> Result<bool, StoreError> {
        Ok(self
            .state()?
            .open_database_counted(name, false)?
            .queue
            .alive())
    }

    /// Whether no writer has died, but for that of the sample of Shadow mode.
    /// It reads a flag: a writer that is stuck
    /// is found by [`Store::probe_writers`].
    pub fn writers_alive(&self) -> Result<bool, StoreError> {
        Ok(self
            .state()?
            .mail_databases()
            .iter()
            .all(|database| database.queue.alive()))
    }

    /// Resolves once a writer stopped for good, naming it; the process must
    /// then exit so it restarts (AD-30).
    pub async fn stopped_writer(&self) -> Result<WriterStopped, StoreError> {
        let mut stops = self.state()?.stops.subscribe();
        let stopped = stops
            .wait_for(Option::is_some)
            .await
            .map_err(|_| StoreError::Closed)?;
        stopped.clone().ok_or(StoreError::Closed)
    }

    /// Closes the store: fails the submissions still waiting with
    /// [`StoreError::Closed`] (one already running finishes), closes the
    /// read pools, checkpoints each WAL away, persists the exact seal
    /// counts, closes the write connections, and returns once the data
    /// directory's lock is released. The databases are closed at once, as
    /// far as the pool has threads: each one waits for the disk several
    /// times, and a drain has no time for these waits one after the other.
    /// Every database is closed even when one fails; the first error is
    /// returned.
    pub async fn close(mut self) -> Result<(), StoreError> {
        let state = self.state()?;
        let databases = state.databases();
        for database in &databases {
            database.queue.close(database.path());
        }
        // The connections of an account close with its last holder, which is
        // now its job below.
        lock(&state.accounts).clear();
        state.shadow.forget();
        let closing: Vec<_> = databases
            .into_iter()
            .map(|database| {
                let (reply, outcome) = oneshot::channel();
                let submitted = self.pool.submit(Box::new(move |on_pool| {
                    let closed = database.close_cleanly(on_pool);
                    drop(database);
                    let _ = reply.send(closed);
                }));
                submitted.map(|()| outcome)
            })
            .collect();
        let mut first_error = None;
        for submitted in closing {
            let closed = match submitted {
                Ok(outcome) => outcome
                    .await
                    .unwrap_or(Err(StoreError::BlockingJobPanicked)),
                Err(error) => Err(error),
            };
            if let Err(error) = closed {
                first_error.get_or_insert(error);
            }
        }
        // Not before: a caller that stops waiting leaves it to the pool.
        let state = self.state.take();
        let dropped = self.pool.run(move |_| {
            drop(state);
            Ok(())
        });
        let dropped = dropped.await;
        let closed = first_error.map_or(dropped, Err);
        if let Some(released) = self.released.take() {
            // The lock drops with the last holder of the state, which is
            // always on the pool; its sender is never dropped unsent.
            let _ = released.await;
        }
        closed
    }
}

impl Drop for Store {
    /// Hands the connections and the lock to the pool, which closes them
    /// off the runtime; nothing waits for it.
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            let _ = self.pool.submit(Box::new(move |_| drop(state)));
        }
    }
}

/// The monotonic reading `clock` gives now.
fn now(clock: &dyn Clock) -> Duration {
    clock.monotonic()
}

fn open_data_directory(
    on_pool: &OnPool,
    data_directory: &Path,
    master_keys: Arc<MasterKeys>,
    registry: Arc<Registry>,
    intents: Arc<IntentRegistry>,
    clock: Arc<dyn Clock>,
    accepted: &[DatabaseName],
) -> Result<Opened, StoreError> {
    let user = tree::running_user(on_pool)?;
    if tree::inspect(on_pool, data_directory, user)? == DirectoryKind::Fresh {
        tree::make_private(on_pool, data_directory)?;
    }
    let (lock, released) = lock::acquire(on_pool, data_directory, user)?;
    #[cfg(any(test, feature = "test-families"))]
    seams::pause_between_inspections(data_directory);
    let server_keys_path = data_directory.join(tree::SERVER_KEYS);
    let server_keys = match tree::inspect(on_pool, data_directory, user)? {
        DirectoryKind::DataDirectory => {
            read_server_keys(on_pool, &server_keys_path, user, &master_keys)?
        }
        DirectoryKind::Fresh => {
            // Made private again: the directory may have been set up by
            // someone else between the first inspection and the lock.
            tree::make_private(on_pool, data_directory)?;
            let bytes = server_keys::create(&master_keys, &server_keys_path)?;
            server_keys::write_atomic(on_pool, &server_keys_path, &bytes)?;
            server_keys::decode(&bytes, &master_keys).map_err(|source| StoreError::ServerKeys {
                path: server_keys_path.clone(),
                source,
            })?
        }
    };
    let ServerKeys {
        server_deks,
        lookup_key,
    } = server_keys;
    let inspect =
        |name| Database::inspect(on_pool, data_directory, name, &server_deks, &registry, user);
    let global = inspect(DatabaseName::Global)?;
    let queue = inspect(DatabaseName::Queue)?;
    freshness::refuse_stale_servers(&global.freshness, &queue.freshness, accepted)?;
    let global_recorded = queue.freshness.about(DatabaseName::Global);
    let queue_recorded = global.freshness.about(DatabaseName::Queue);
    tree::ensure_directories(on_pool, data_directory, user)?;
    spool::sweep(on_pool, &data_directory.join(tree::SPOOL))?;
    let opened_at = now(clock.as_ref());
    let lock = Arc::new(lock);
    let journal_failures = Arc::new(JournalFailureLog::default());
    let open = |inspected| {
        Database::open(
            on_pool,
            inspected,
            &server_deks,
            &registry,
            opened_at,
            &lock,
            &journal_failures,
        )
    };
    let global = open(global)?;
    let queue = open(queue)?;
    global.freshness.note_recorded(global_recorded);
    queue.freshness.note_recorded(queue_recorded);
    let high_water = global.read(on_pool, wall_clock::read_high_water)?;
    let wall = Arc::new(WallClock::new(Arc::clone(&clock), high_water));
    shadow::sweep(on_pool, data_directory, &global)?;
    Ok(Opened {
        state: OpenState {
            global: Arc::new(global),
            queue: Arc::new(queue),
            accounts: Mutex::new(BTreeMap::new()),
            shadow: shadow::ShadowSlot::default(),
            events: Arc::default(),
            account_locks: Mutex::new(BTreeMap::new()),
            rotating: Mutex::new(()),
            server_deks: Mutex::new(Arc::new(server_deks)),
            queue_blob_writes: RwLock::new(()),
            queue_retiring: Mutex::new(BTreeSet::new()),
            account_blob_writes: RwLock::new(()),
            blob_publish: Mutex::new(BTreeMap::new()),
            queue_blob_deletion: Arc::default(),
            blob_writes_in_flight: Mutex::new(BTreeSet::new()),
            synced_blob_roots: Mutex::new(BTreeSet::new()),
            registry,
            intents,
            master_keys,
            clock,
            wall,
            intent_cursors: Mutex::new(IntentCursors::default()),
            maintaining: AtomicBool::new(false),
            retirement_tries: Mutex::new(BTreeMap::new()),
            #[cfg(any(test, feature = "test-families"))]
            seams: seams::Seams::default(),
            #[cfg(any(test, feature = "test-families"))]
            hangs: Arc::default(),
            #[cfg(any(test, feature = "test-families"))]
            alert_thresholds: Mutex::new(retention::AlertThresholds::LIMITS),
            data_directory: data_directory.to_path_buf(),
            user,
            stops: watch::Sender::new(None),
            journal_failures,
            lock,
        },
        released,
        lookup_key,
    })
}

/// Reads and decodes `server.keys`.
fn read_server_keys_bytes(on_pool: &OnPool, path: &Path, user: u32) -> Result<Vec<u8>, StoreError> {
    let file = tree::open_private_file(on_pool, path, user, FileAccess::Read)?;
    let mut bytes = Vec::new();
    file.take(server_keys::MAX_FILE_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(StoreError::io("read", path))?;
    Ok(bytes)
}

fn read_server_keys(
    on_pool: &OnPool,
    path: &Path,
    user: u32,
    master_keys: &MasterKeys,
) -> Result<ServerKeys, StoreError> {
    let bytes = read_server_keys_bytes(on_pool, path, user)?;
    server_keys::decode(&bytes, master_keys).map_err(|source| StoreError::ServerKeys {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod account_event_tests;
#[cfg(test)]
mod account_tests;
#[cfg(test)]
mod blob_tests;
#[cfg(test)]
mod consumer_tests;
#[cfg(test)]
mod deliver_message_tests;
#[cfg(test)]
mod derived_build_tests;
#[cfg(test)]
mod derived_tests;
#[cfg(test)]
mod freshness_tests;
#[cfg(test)]
mod intent_tests;
#[cfg(test)]
mod journal_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod mail_model_tests;
#[cfg(test)]
mod mail_ops_tests;
#[cfg(test)]
mod mail_test_support;
#[cfg(test)]
mod mail_views_tests;
#[cfg(test)]
mod maintenance_tests;
#[cfg(test)]
mod message_reads_tests;
#[cfg(test)]
mod moves_tests;
#[cfg(test)]
mod oplog_test_support;
#[cfg(test)]
mod owned_flow_tests;
#[cfg(test)]
mod prepare_tests;
#[cfg(test)]
mod registry_tests;
#[cfg(test)]
mod replay_tests;
#[cfg(test)]
mod resync_tests;
#[cfg(test)]
mod retention_tests;
#[cfg(test)]
mod rotation_tests;
#[cfg(test)]
mod shadow_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod writer_tests;
