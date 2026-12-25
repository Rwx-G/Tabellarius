//! Typed operations (AD-5): the [`OpFamily`] trait an owning crate
//! implements for its tables, the payload codec, and the positions ops get
//! in a database's `oplog`.

use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tabellarius_types::family::FamilyId;

use crate::lifecycle::TableLifecycle;
use crate::tx::{DerivedTx, Prepare, Tx};

/// The kinds of database an op or a table belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DatabaseKind {
    /// `global.db`.
    Global,
    /// `queue.db`.
    Queue,
    /// Each `accounts/<id>/account.db`.
    Account,
    /// `shadow/sample.db`: journal tables only. No op applies to it, so no op
    /// log, no backup and no replay has what it holds.
    Shadow,
}

impl DatabaseKind {
    /// Every kind of database.
    pub const ALL: [DatabaseKind; 4] = [
        DatabaseKind::Global,
        DatabaseKind::Queue,
        DatabaseKind::Account,
        DatabaseKind::Shadow,
    ];

    /// The kinds that ops apply to: those with an op log that replay rebuilds
    /// them from.
    pub const OP_LOGGED: [DatabaseKind; 3] = [
        DatabaseKind::Global,
        DatabaseKind::Queue,
        DatabaseKind::Account,
    ];

    /// Whether ops apply to it.
    pub fn is_op_logged(self) -> bool {
        Self::OP_LOGGED.contains(&self)
    }
}

impl fmt::Display for DatabaseKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            DatabaseKind::Global => "global",
            DatabaseKind::Queue => "queue",
            DatabaseKind::Account => "account",
            DatabaseKind::Shadow => "shadow",
        })
    }
}

/// Whether ops of a variant grow storage (AD-8 Disk reserve): below the
/// disk reserve (FR-64, enforced by a later story) growing ops from
/// external input are refused, the others proceed. Every variant declares
/// it; there is no default.
///
/// Every op appends its entry to its database's `oplog`, whatever its
/// effect; the effect says what the op does beyond that entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageEffect {
    /// Beyond its log entry, the op may add rows or make them longer.
    Grows,
    /// Beyond its log entry, the op grows nothing: it only removes rows,
    /// rewrites them no longer than they were, or writes nothing.
    DoesNotGrow,
}

impl StorageEffect {
    /// Every effect, for parsing its text form.
    const ALL: [StorageEffect; 2] = [StorageEffect::Grows, StorageEffect::DoesNotGrow];

    /// The text form the committed id list holds.
    pub const fn as_str(self) -> &'static str {
        match self {
            StorageEffect::Grows => "grows",
            StorageEffect::DoesNotGrow => "does-not-grow",
        }
    }

    /// The effect whose text form is `text`.
    pub fn from_text(text: &str) -> Option<StorageEffect> {
        Self::ALL.into_iter().find(|effect| effect.as_str() == text)
    }

    /// The effect of a batch holding ops of `self` and of `other`: it grows
    /// storage when either does.
    pub const fn and(self, other: StorageEffect) -> StorageEffect {
        match (self, other) {
            (StorageEffect::DoesNotGrow, StorageEffect::DoesNotGrow) => StorageEffect::DoesNotGrow,
            _ => StorageEffect::Grows,
        }
    }
}

impl fmt::Display for StorageEffect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A registered op variant: its number in the family, its name (verb +
/// noun in PascalCase), the payload version it is emitted with, the kind
/// of database it applies to, whether it grows storage and the derived
/// tables it changes. Numbers are never changed or reused; the committed
/// list of registered ids holds them to that, and records each variant's
/// storage effect so a change to it shows up in review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    /// The number stored in each envelope, from 1.
    pub number: u16,
    /// Verb + noun in PascalCase, unique in the family.
    pub name: &'static str,
    /// The payload version this build emits, from 1. The family's decoder
    /// reads every version up to it.
    pub version: u16,
    /// Where ops of this variant apply.
    pub database: DatabaseKind,
    /// Whether its ops grow storage.
    pub storage: StorageEffect,
    /// The names of the derived tables of its family, in its kind of
    /// database, that its ops change: a batch holding one of its ops must
    /// carry rows for each ([`Batch::derive`](crate::Batch::derive)), or the
    /// writer refuses it. Empty when its ops change none. The tables of
    /// other families are not named here
    /// ([`DerivedTable::carried_by`]).
    pub derived: &'static [&'static str],
}

/// A table a family owns: only that family's `apply` writes it (AD-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    /// The table's name, unique in its kind of database.
    pub name: &'static str,
    /// The kind of database holding it.
    pub database: DatabaseKind,
    /// The statements creating the table and its indexes, run once when a
    /// database of that kind opens without it. They may create only this
    /// table and indexes on it.
    pub schema: &'static str,
    /// Set when the table holds keyed hashes under the server DEK (AD-9
    /// Keyed lookups), or signing keys sealed under it
    /// ([`Store::seal_signing_key`](crate::Store::seal_signing_key)): the
    /// store then refuses to retire a server DEK generation a row still
    /// names, unless the row expired.
    pub keyed_hash: Option<KeyedHashColumns>,
}

/// A derived table a family owns (AD-17): rows computed from op-logged
/// state, written by the writer in the transaction of the batch that
/// carries them but never logged, and rebuilt from the op-logged tables by
/// the table's builder (replay, a builder version change).
///
/// The builder reads the op-logged tables of its database (any family's)
/// and this table, and writes this table only; rows a batch carries read
/// and write this table only. The write connection refuses anything else.
/// The builder's name and version are recorded per database in the
/// store's bookkeeping when the table is built. A database opened by a
/// build whose builder differs, or that held data before the table was
/// registered, reports the table as stale
/// ([`Store::stale_derived`](crate::Store::stale_derived)) for a later
/// background rebuild; the table is then dropped and created again from
/// [`schema`](Self::schema), empty, until that rebuild. A derived table no
/// longer registered is dropped at open with its record.
///
/// Tables that hold the same rows in several forms are one derived table
/// with [`companions`](Self::companions): they are written, built, dropped
/// and created together, under the name of the first, and what is said of
/// the table holds for all of them.
pub struct DerivedTable<E> {
    /// The table's name: a lowercase SQL identifier, unique in its kind of
    /// database among every op-logged and derived table.
    pub name: &'static str,
    /// The other tables its schema creates, under the same rule of names.
    pub companions: &'static [&'static str],
    /// The kind of database holding it.
    pub database: DatabaseKind,
    /// What its schema may create.
    pub form: DerivedForm,
    /// The statements creating the table, its companions and their indexes,
    /// under the same rules as [`Table::schema`].
    pub schema: &'static str,
    /// The builder's name.
    pub builder: &'static str,
    /// The builder's version, from 1; raised whenever the rows it gives
    /// change.
    pub builder_version: u32,
    /// How every row is written again.
    pub rebuild: Rebuild<E>,
    /// The ops of other families whose batches must carry rows for the
    /// table, as a batch must for the ops of its own family that name it in
    /// [`Variant::derived`]. A family whose rows follow the ops of another
    /// one says so here, since that one does not know it.
    pub carried_by: &'static [OpKind],
}

/// One variant of a registered family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpKind {
    /// The family.
    pub family: FamilyId,
    /// The number of the variant.
    pub variant: u16,
}

/// What the schema of a [`DerivedTable`] may create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerivedForm {
    /// Ordinary tables and their indexes.
    Rows,
    /// Full-text indexes: virtual tables of FTS5, the one module a schema
    /// may use. FTS5 keeps shadow tables beside each, which belong to the
    /// derived table like the table itself: no other table may have the name
    /// of one, and only FTS5 writes them. The schema may also set the options
    /// of an index (`INSERT INTO t (t, rank) VALUES ('hashsize', 65536)`).
    FullText,
}

/// How the rows of a [`DerivedTable`] are written again: when its builder
/// changed, when it is added to a database that holds data, and at a replay.
pub enum Rebuild<E> {
    /// In one transaction, from the op-logged tables, into the empty table.
    AtOnce(fn(&DerivedTx<'_>) -> Result<(), E>),
    /// In steps that the family submits
    /// ([`Store::step_derived_build`](crate::Store::step_derived_build)),
    /// between which other batches commit: for rows that take long to write,
    /// or that are read from more than the tables of the database, such as
    /// blobs. A replay leaves the table empty and stale, for the family to
    /// build.
    InSteps,
}

// Written out rather than derived: a derive would require `E: Clone`
// (and `Copy`, `Debug`), which a family's error type rarely is, though
// `E` appears only in the builder's signature.
impl<E> Clone for DerivedTable<E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E> Copy for DerivedTable<E> {}

impl<E> Clone for Rebuild<E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E> Copy for Rebuild<E> {}

impl<E> fmt::Debug for Rebuild<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AtOnce(_) => "AtOnce",
            Self::InSteps => "InSteps",
        })
    }
}

impl<E> fmt::Debug for DerivedTable<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DerivedTable")
            .field("name", &self.name)
            .field("companions", &self.companions)
            .field("database", &self.database)
            .field("form", &self.form)
            .field("schema", &self.schema)
            .field("builder", &self.builder)
            .field("builder_version", &self.builder_version)
            .field("rebuild", &self.rebuild)
            .field("carried_by", &self.carried_by)
            .finish()
    }
}

/// A journal table a family owns (AD-17): durable rows written outside the
/// op log through [`Store::journal`](crate::Store::journal), buffered and
/// committed together at most every
/// [`JOURNAL_COMMIT_INTERVAL`](crate::JOURNAL_COMMIT_INTERVAL), never
/// replayed. No op writes it or reads it in `apply`, and no op-logged table
/// may reference it (the registry refuses a foreign key into it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalTable {
    /// The table's name, unique in its kind of database among every
    /// op-logged, derived and journal table.
    pub name: &'static str,
    /// The kind of database holding it.
    pub database: DatabaseKind,
    /// The statements creating the table and its indexes, under the same
    /// rules as [`Table::schema`].
    pub schema: &'static str,
}

/// The columns of a table whose rows hold something made under a server DEK
/// generation: a keyed hash, a sealed signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyedHashColumns {
    /// The `INTEGER` column naming the server DEK generation a row's hash
    /// was computed under, or its key sealed under.
    pub generation: &'static str,
    /// For rows with a bounded life, the `INTEGER` column holding when the
    /// row expires (UTC Unix milliseconds): an expired row names no
    /// generation. `None` for rows that live until deleted.
    pub expires_at: Option<&'static str>,
}

/// The kind of blob a column names (AD-8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlobKind {
    /// An account blob, `accounts/<id>/blobs/ab/cd/<blob id>`, named by its
    /// [`BlobId`](tabellarius_crypto::BlobId): only in that account's
    /// `account.db`.
    Account,
    /// A queue blob, `queue/blobs/<queue blob id>`, named by its
    /// [`QueueBlobId`](tabellarius_types::id::QueueBlobId): only in
    /// `queue.db`.
    Queue,
    /// A blob of the Shadow mode sample, `shadow/blobs/<blob id>`: only in
    /// `shadow/sample.db`, by a column of a journal table.
    Shadow,
}

impl BlobKind {
    /// Every kind of blob.
    pub const ALL: [BlobKind; 3] = [BlobKind::Account, BlobKind::Queue, BlobKind::Shadow];

    /// The one kind of database whose rows may name a blob of this kind.
    pub const fn database(self) -> DatabaseKind {
        match self {
            BlobKind::Account => DatabaseKind::Account,
            BlobKind::Queue => DatabaseKind::Queue,
            BlobKind::Shadow => DatabaseKind::Shadow,
        }
    }
}

impl fmt::Display for BlobKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            BlobKind::Account => "account blob",
            BlobKind::Queue => "queue blob",
            BlobKind::Shadow => "blob of the sample",
        })
    }
}

/// A column of an op-logged table a family owns that names blobs (AD-8):
/// the blob collection keeps every blob a row of such a column names, and
/// only those. The column holds the id's text form (52 lowercase base32
/// characters), or `NULL`; an index on it keeps the collection's lookups
/// cheap. The family's `prepare` checks each blob an op records with
/// [`Prepare::reference_account_blob`] or
/// [`Prepare::reference_queue_blob`], in the transaction that records it.
/// A column naming [`BlobKind::Shadow`] is of a journal table instead: no op
/// writes it, and nothing checks what is written there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobReference {
    /// The table, one of the family's in the kind of database `kind` allows:
    /// op-logged, but for that of a [`BlobKind::Shadow`].
    pub table: &'static str,
    /// The column naming the blob.
    pub column: &'static str,
    /// The kind of blob it names, which fixes the kind of database.
    pub kind: BlobKind,
}

/// The position of a logged op in its database's `oplog`. Positions are
/// strictly increasing but not contiguous: compare them by order only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq(pub(crate) u64);

impl Seq {
    /// The stored value.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Seq {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

/// Why a payload or an envelope could not be encoded or decoded.
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    /// The `postcard` codec refused it.
    #[error("postcard: {0}")]
    Postcard(#[from] postcard::Error),

    /// Bytes follow a complete value.
    #[error("{0} bytes follow the encoded value")]
    TrailingBytes(usize),

    /// The family has no decoder for this variant and version.
    #[error("no variant {variant} at version {version} in this family")]
    UnknownVariant {
        /// The variant number.
        variant: u16,
        /// The payload version.
        version: u16,
    },
}

/// A family's error with its type erased.
pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Encodes an op payload with `postcard` (AD-5, exact pin).
pub fn encode_payload<T: Serialize>(payload: &T) -> Result<Vec<u8>, CodecError> {
    Ok(postcard::to_allocvec(payload)?)
}

/// Decodes an op payload, refusing bytes after the value.
pub fn decode_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(CodecError::TrailingBytes(rest.len()))
    }
}

/// A family of ops: the registered variants of one owning crate and the
/// tables they write (AD-3, AD-5).
///
/// A caller builds an op with every external input resolved (time,
/// randomness, network results) and submits it in a
/// [`Batch`](crate::Batch). The database's writer then runs, in one
/// transaction and in batch order, each op's [`prepare`](Self::prepare),
/// which resolves inputs derived from the store (ids, the op's
/// [`Seq`]) and may only read, then its [`apply`](Self::apply), which
/// writes the family's own tables through a [`Tx`] and nothing else. The
/// prepared op is what the `oplog` records and replay applies again, so
/// `apply` must give the same rows from the same prepared op and the same
/// tables.
pub trait OpFamily: Send + Sync + 'static {
    /// The family's id, registered in `tabellarius_types::family`.
    const ID: FamilyId;
    /// Every variant, numbered once and for all.
    const VARIANTS: &'static [Variant];
    /// Every table the family owns, in every kind of database.
    const TABLES: &'static [Table];
    /// Every derived table the family owns, in every kind of database. A
    /// [`Batch`](crate::Batch) holding ops of the family carries rows for
    /// those its ops' variants change ([`Variant::derived`],
    /// [`Batch::derive`](crate::Batch::derive)).
    const DERIVED: &'static [DerivedTable<Self::Error>] = &[];
    /// Every journal table the family owns, in every kind of database.
    const JOURNAL: &'static [JournalTable] = &[];
    /// The lifecycle of each table the family owns, op-logged, derived or
    /// journal (AD-17), with the class it is owned as. The
    /// [`LifecycleRegistry`](crate::LifecycleRegistry) refuses a table the
    /// family does not own; a table without one is found by
    /// [`Store::lifecycle_gaps`](crate::Store::lifecycle_gaps), which the
    /// PR tier runs on fresh stores.
    const LIFECYCLE: &'static [TableLifecycle] = &[];
    /// The columns of the family's op-logged tables that name blobs, next
    /// to their lifecycle (AD-8): the blob collection reads them, and a
    /// blob no registered column names is collected after the grace.
    const BLOB_REFERENCES: &'static [BlobReference] = &[];

    /// The family's ops.
    type Op: Send + 'static;
    /// Why a `prepare` or an `apply` of the family failed.
    type Error: std::error::Error + Send + Sync + 'static;

    /// The variant number of `op`.
    fn variant(op: &Self::Op) -> u16;

    /// The payload of `op`, usually through [`encode_payload`].
    fn encode(op: &Self::Op) -> Result<Vec<u8>, CodecError>;

    /// The op a payload of `variant` at `version` holds, usually through
    /// [`decode_payload`]. Every version up to the variant's current one
    /// stays readable while a retained backup may hold it.
    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<Self::Op, CodecError>;

    /// Resolves the inputs derived from the store, serialized with every
    /// other op of the database. The default keeps `op` as built.
    fn prepare(op: Self::Op, prepare: &mut Prepare<'_>) -> Result<Self::Op, Self::Error> {
        let _ = prepare;
        Ok(op)
    }

    /// Applies a prepared op through `tx`, reading nothing outside it.
    fn apply(op: &Self::Op, tx: &Tx<'_>) -> Result<(), Self::Error>;

    /// One fixed op per variant, the payload of its golden fixture: its
    /// committed envelope bytes must stay what this op encodes to.
    fn golden_samples() -> Vec<Self::Op>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payload_round_trips_and_trailing_bytes_are_refused() {
        let encoded = encode_payload(&(7u16, "seven")).expect("encoded");
        let decoded: (u16, String) = decode_payload(&encoded).expect("decoded");
        assert_eq!(decoded, (7, "seven".to_owned()));
        let mut longer = encoded;
        longer.push(0);
        assert!(matches!(
            decode_payload::<(u16, String)>(&longer),
            Err(CodecError::TrailingBytes(1))
        ));
    }
}
