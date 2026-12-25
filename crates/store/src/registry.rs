//! The registry of op families (AD-5): the binary assembles one, and the
//! writers, replay and `tabellarius check` share it. Building it refuses
//! duplicate families, duplicate variants, badly named variants, tables
//! with two owners, malformed derived tables, variants changing a derived
//! table their family does not register, op-logged tables declaring a
//! foreign key into a journal table, blob-reference columns a family
//! cannot hold, and malformed durable consumers;
//! [`Registry::check_id_list`] and [`Registry::check_fixtures`] compare it
//! with the committed list of registered ids and the golden fixtures.

use std::any::TypeId;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::num::NonZeroU64;
use std::sync::Arc;

use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::{AccountId, AllocatedId};

use crate::consumers::{Consumer, check_advances};
use crate::database::DatabaseName;
use crate::envelope::Envelope;
use crate::error::StoreError;
use crate::lifecycle::TableLifecycle;
use crate::ops::{
    BlobKind, BlobReference, BoxError, CodecError, DatabaseKind, DerivedForm, JournalTable,
    OpFamily, OpKind, Rebuild, StorageEffect, Table, Variant,
};
use crate::tx::{DerivedTx, OwnedTables, Tx, Written, referenced_tables, shadows_of};
use crate::writer::{Batch, OpFailure};

/// The fixed envelope fields of every golden fixture.
const GOLDEN_SEQ: u64 = 1;
const GOLDEN_ORIGIN: Origin = Origin::User;
const GOLDEN_AT_UNIX_MS: i64 = 1_796_515_200_000; // 2026-12-06T00:00:00Z
const GOLDEN_REASON: &str = "golden fixture";
const GOLDEN_CLIENT: &str = "tabellarius tests";

fn golden_actor() -> Actor {
    Actor {
        principal: Principal::Account(AccountId::from_allocated(NonZeroU64::MIN)),
        reason: Some(GOLDEN_REASON.to_owned()),
        client: Some(GOLDEN_CLIENT.to_owned()),
    }
}

/// Why a registry was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// Two families with one id.
    #[error("family {family} is registered twice")]
    DuplicateFamily {
        /// The family.
        family: FamilyId,
    },

    /// Two variants of one family with one number.
    #[error("family {family} registers variant number {number} twice")]
    DuplicateVariant {
        /// The family.
        family: FamilyId,
        /// The number.
        number: u16,
    },

    /// Two variants of one family with one name.
    #[error("family {family} registers variant {name} twice")]
    DuplicateVariantName {
        /// The family.
        family: FamilyId,
        /// The name.
        name: &'static str,
    },

    /// A variant numbered 0 or emitted at version 0.
    #[error(
        "variant {name} of family {family} has number {number} and version {version}; both start at 1"
    )]
    ZeroVariant {
        /// The family.
        family: FamilyId,
        /// The variant's name.
        name: &'static str,
        /// Its number.
        number: u16,
        /// Its version.
        version: u16,
    },

    /// A variant name that is not a verb and a noun in PascalCase.
    #[error("variant {name} of family {family} is not a verb and a noun in PascalCase")]
    VariantName {
        /// The family.
        family: FamilyId,
        /// The name.
        name: &'static str,
    },

    /// A table named like the store's own (`oplog`, `store_*`) or
    /// SQLite's (`sqlite_*`).
    #[error("family {family} registers table {table}, a name the store or SQLite keeps")]
    ReservedTable {
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
    },

    /// One table registered twice in one kind of database.
    #[error("table {table} of the {database} databases is registered by {first} and by {second}")]
    TableOwnedTwice {
        /// The table.
        table: &'static str,
        /// The kind of database.
        database: DatabaseKind,
        /// The first owner.
        first: FamilyId,
        /// The second owner (the same family when it lists the table twice).
        second: FamilyId,
    },

    /// A table declaring keyed-hash columns in an account database (keyed
    /// hashes are under the server DEK), or naming a column that is not a
    /// plain lowercase identifier.
    #[error("table {table} of family {family} declares keyed-hash columns it cannot hold")]
    KeyedHashColumns {
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
    },

    /// A derived table whose name is not a plain lowercase identifier (it
    /// enters the statements the store builds to empty and drop the
    /// table), whose builder has no name or version 0, one of whose shadow
    /// tables has the name of another table, or that names an op carrying
    /// its rows it cannot follow
    /// ([`DerivedTable::carried_by`](crate::DerivedTable::carried_by)).
    #[error("derived table {table} of family {family} is refused: {reason}")]
    DerivedTable {
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
        /// What is wrong.
        reason: &'static str,
    },

    /// A variant naming, among the derived tables it changes, a table its
    /// family does not register as a derived table of the variant's kind
    /// of database.
    #[error(
        "variant {variant} of family {family} changes derived table {table}, which the family does not register in its kind of database"
    )]
    VariantDerivedTable {
        /// The family.
        family: FamilyId,
        /// The variant.
        variant: &'static str,
        /// The table named.
        table: &'static str,
    },

    /// An op-logged table declaring a foreign key into a journal table
    /// (AD-17): journal rows are not replayed, so the reference would
    /// dangle after a replay.
    #[error(
        "op-logged table {table} of family {family} references journal table {journal} of the {database} databases"
    )]
    ReferencesJournal {
        /// The family owning the op-logged table.
        family: FamilyId,
        /// The op-logged table.
        table: &'static str,
        /// The journal table it references.
        journal: &'static str,
        /// The kind of database.
        database: DatabaseKind,
    },

    /// A variant, or a table of another class than journal, for a kind of
    /// database that no op applies to: nothing would replay it.
    #[error(
        "family {family} registers {what} for the {database} databases, which hold journal tables only"
    )]
    NotOpLogged {
        /// The family.
        family: FamilyId,
        /// The variant or the table.
        what: &'static str,
        /// The kind of database.
        database: DatabaseKind,
    },

    /// A blob-reference column on a table that is not one of the family's
    /// op-logged tables in the one kind of database its kind of blob
    /// allows ([`BlobKind::database`]; a journal table for a blob of the
    /// Shadow mode sample), whose name is not a plain lowercase identifier, or
    /// that is registered twice.
    #[error("column {column} of table {table} of family {family} cannot name a {kind}: {reason}")]
    BlobReference {
        /// The family.
        family: FamilyId,
        /// The table.
        table: &'static str,
        /// The column.
        column: &'static str,
        /// The kind of blob it names.
        kind: BlobKind,
        /// What is wrong.
        reason: &'static str,
    },

    /// A durable consumer whose id is not lowercase words joined by
    /// hyphens or is registered twice, that writes to no database or names
    /// one kind twice, or that reads a server database and writes to
    /// account databases (its watermarks would be spread over every account
    /// database, which retention never scans).
    #[error("consumer {consumer} is refused: {reason}")]
    Consumer {
        /// The consumer's id.
        consumer: &'static str,
        /// What is wrong.
        reason: &'static str,
    },
}

/// What [`Registry::check_id_list`] and [`Registry::check_fixtures`] find.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoldenProblem {
    /// A line of the committed list that is not `code family number Name
    /// effect`, the effect being one of the [`StorageEffect`] text forms.
    MalformedLine {
        /// One-based line number.
        line: usize,
    },
    /// A line naming a variant name, or a variant number, of its family
    /// that an earlier line names already.
    DuplicateLine {
        /// One-based line number.
        line: usize,
    },
    /// The committed list names a family code with another family name.
    FamilyRenamed {
        /// The code.
        code: u16,
        /// The committed name.
        committed: String,
        /// The registered name.
        registered: &'static str,
    },
    /// A variant registered under another number than the committed one.
    Renumbered {
        /// The family.
        family: FamilyId,
        /// The variant.
        name: &'static str,
        /// The committed number.
        committed: u16,
        /// The registered number.
        registered: u16,
    },
    /// A registered variant whose number the committed list gives to
    /// another variant.
    NumberReused {
        /// The family.
        family: FamilyId,
        /// The number.
        number: u16,
        /// The variant the committed list gives it to.
        committed: String,
        /// The variant registered under it.
        registered: &'static str,
    },
    /// A registered variant whose storage effect differs from the
    /// committed one: the change must be made in the list too, where review
    /// sees it.
    StorageEffectChanged {
        /// The family.
        family: FamilyId,
        /// The variant.
        name: &'static str,
        /// The committed effect.
        committed: StorageEffect,
        /// The registered effect.
        registered: StorageEffect,
    },
    /// A registered variant the committed list does not hold yet.
    NotCommitted {
        /// The family.
        family: FamilyId,
        /// The variant.
        name: &'static str,
        /// Its number.
        number: u16,
    },
    /// A committed variant no family registers any more: it must stay
    /// decodable while a retained backup may hold it.
    Unregistered {
        /// The family code.
        code: u16,
        /// The variant.
        name: String,
        /// Its committed number.
        number: u16,
    },
    /// A registered variant without a fixed payload among its family's
    /// golden samples.
    MissingSample {
        /// The family.
        family: FamilyId,
        /// The variant.
        name: &'static str,
    },
    /// A variant with more than one golden sample.
    DuplicateSample {
        /// The family.
        family: FamilyId,
        /// The variant.
        name: &'static str,
    },
    /// A golden sample whose variant number is not registered.
    UnregisteredSample {
        /// The family.
        family: FamilyId,
        /// The number.
        number: u16,
    },
    /// A golden sample or a committed fixture that does not encode or
    /// decode.
    Codec {
        /// The fixture path.
        path: String,
        /// The codec's refusal.
        reason: String,
    },
    /// A registered variant without a committed fixture. `encoded` is
    /// what this build encodes, to review and commit by hand.
    MissingFixture {
        /// The fixture path.
        path: String,
        /// The envelope this build encodes, in hex.
        encoded: String,
    },
    /// A committed fixture that is not hex.
    MalformedFixture {
        /// The fixture path.
        path: String,
    },
    /// A committed fixture whose bytes differ from what this build encodes.
    FixtureDrift {
        /// The fixture path.
        path: String,
        /// The committed envelope, in hex.
        committed: String,
        /// The envelope this build encodes, in hex.
        encoded: String,
    },
    /// A committed fixture whose payload the family's decoder no longer
    /// reads back to the same bytes.
    DecoderDrift {
        /// The fixture path.
        path: String,
    },
}

impl fmt::Display for GoldenProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GoldenProblem::MalformedLine { line } => {
                write!(
                    formatter,
                    "line {line} of the committed id list is malformed"
                )
            }
            GoldenProblem::DuplicateLine { line } => write!(
                formatter,
                "line {line} of the committed id list repeats a variant name or number of its family"
            ),
            GoldenProblem::FamilyRenamed {
                code,
                committed,
                registered,
            } => write!(
                formatter,
                "family code {code} is {committed} in the committed id list but {registered} in the registry"
            ),
            GoldenProblem::Renumbered {
                family,
                name,
                committed,
                registered,
            } => write!(
                formatter,
                "{family} {name} is variant {registered}, renumbered from the committed {committed}"
            ),
            GoldenProblem::NumberReused {
                family,
                number,
                committed,
                registered,
            } => write!(
                formatter,
                "{family} variant {number} is {registered}, but the committed id list gives it to {committed}"
            ),
            GoldenProblem::StorageEffectChanged {
                family,
                name,
                committed,
                registered,
            } => write!(
                formatter,
                "{family} {name} declares storage effect {registered}, but the committed id list records {committed}"
            ),
            GoldenProblem::NotCommitted {
                family,
                name,
                number,
            } => write!(
                formatter,
                "{family} {name} (variant {number}) is not in the committed id list"
            ),
            GoldenProblem::Unregistered { code, name, number } => write!(
                formatter,
                "committed variant {name} ({number}) of family code {code} is no longer registered"
            ),
            GoldenProblem::MissingSample { family, name } => {
                write!(formatter, "{family} {name} has no golden sample")
            }
            GoldenProblem::DuplicateSample { family, name } => {
                write!(formatter, "{family} {name} has more than one golden sample")
            }
            GoldenProblem::UnregisteredSample { family, number } => write!(
                formatter,
                "{family} has a golden sample of unregistered variant {number}"
            ),
            GoldenProblem::Codec { path, reason } => write!(formatter, "{path}: {reason}"),
            GoldenProblem::MissingFixture { path, encoded } => {
                write!(formatter, "{path} is missing; this build encodes {encoded}")
            }
            GoldenProblem::MalformedFixture { path } => {
                write!(formatter, "{path} is not lowercase hex")
            }
            GoldenProblem::FixtureDrift {
                path,
                committed,
                encoded,
            } => write!(
                formatter,
                "{path} holds {committed}, but this build encodes {encoded}"
            ),
            GoldenProblem::DecoderDrift { path } => write!(
                formatter,
                "{path}: the family's decoder no longer reads its payload back to the same bytes"
            ),
        }
    }
}

/// One golden sample of a family: its variant and its encoded payload.
struct GoldenSample {
    variant: u16,
    payload: Result<Vec<u8>, CodecError>,
}

fn golden_samples<F: OpFamily>() -> Vec<GoldenSample> {
    F::golden_samples()
        .iter()
        .map(|op| GoldenSample {
            variant: F::variant(op),
            payload: F::encode(op),
        })
        .collect()
}

fn recode<F: OpFamily>(variant: u16, version: u16, payload: &[u8]) -> Result<Vec<u8>, CodecError> {
    F::encode(&F::decode(variant, version, payload)?)
}

/// Decodes a logged payload of family `F` and applies it through `tx`, as
/// replay does; returns the value the op raises its database's `seq`
/// above, when it is a sequence raise.
fn replay_apply<F: OpFamily>(
    variant: u16,
    version: u16,
    payload: &[u8],
    tx: &Tx<'_>,
) -> Result<Option<u64>, OpFailure> {
    let op = F::decode(variant, version, payload).map_err(OpFailure::Codec)?;
    F::apply(&op, tx).map_err(|error| OpFailure::Apply(Box::new(error)))?;
    Ok(crate::sequence::raised_above::<F>(&op))
}

/// A registered family, without its types.
pub(crate) struct FamilyEntry {
    pub(crate) id: FamilyId,
    pub(crate) type_id: TypeId,
    pub(crate) variants: &'static [Variant],
    pub(crate) tables: &'static [Table],
    pub(crate) derived: Vec<DerivedEntry>,
    pub(crate) journal: &'static [JournalTable],
    pub(crate) lifecycle: &'static [TableLifecycle],
    pub(crate) blob_references: &'static [BlobReference],
    owned: BTreeMap<DatabaseKind, OwnedTables>,
    golden: fn() -> Vec<GoldenSample>,
    recode: Recode,
    pub(crate) replay: ReplayApply,
}

/// A registered derived table, its builder's error type erased.
pub(crate) struct DerivedEntry {
    pub(crate) name: &'static str,
    companions: &'static [&'static str],
    pub(crate) database: DatabaseKind,
    form: DerivedForm,
    pub(crate) schema: &'static str,
    pub(crate) builder: &'static str,
    pub(crate) builder_version: u32,
    /// The builder that writes every row in one transaction; `None` for a
    /// table its family builds in steps.
    pub(crate) rebuild: Option<Builder>,
    carried_by: &'static [OpKind],
}

/// A builder, its family's error type erased.
type Builder = Box<dyn Fn(&DerivedTx<'_>) -> Result<(), BoxError> + Send + Sync>;

impl DerivedEntry {
    /// The table, then its companions.
    pub(crate) fn tables(&self) -> impl Iterator<Item = &'static str> + use<> {
        std::iter::once(self.name).chain(self.companions.iter().copied())
    }

    /// The tables, as the only ones a derived-row writer may write.
    pub(crate) fn written(&self) -> Written {
        Written {
            tables: Arc::new(self.tables().collect()),
            form: self.form,
        }
    }

    /// Whether a batch holding an op of `variant` of `family`, another
    /// family than its own, must carry its rows.
    pub(crate) fn is_carried_by(&self, family: FamilyId, variant: u16) -> bool {
        self.carried_by.contains(&OpKind { family, variant })
    }
}

/// Decodes a committed payload with a family's decoder and encodes it
/// again: `(variant, version, payload)`.
type Recode = fn(u16, u16, &[u8]) -> Result<Vec<u8>, CodecError>;

/// Decodes a logged payload with a family's decoder and applies it:
/// `(variant, version, payload, tx)`, giving the value a sequence raise
/// raises the `seq` above.
pub(crate) type ReplayApply = fn(u16, u16, &[u8], &Tx<'_>) -> Result<Option<u64>, OpFailure>;

impl FamilyEntry {
    fn of<F: OpFamily>() -> Self {
        let mut owned: BTreeMap<DatabaseKind, BTreeSet<&'static str>> = BTreeMap::new();
        for table in F::TABLES {
            owned.entry(table.database).or_default().insert(table.name);
        }
        let derived = F::DERIVED
            .iter()
            .map(|table| DerivedEntry {
                name: table.name,
                companions: table.companions,
                database: table.database,
                form: table.form,
                schema: table.schema,
                builder: table.builder,
                builder_version: table.builder_version,
                rebuild: match table.rebuild {
                    Rebuild::AtOnce(rebuild) => Some(Box::new(move |tx: &DerivedTx<'_>| {
                        rebuild(tx).map_err(|error| -> BoxError { Box::new(error) })
                    })),
                    Rebuild::InSteps => None,
                },
                carried_by: table.carried_by,
            })
            .collect();
        Self {
            id: F::ID,
            type_id: TypeId::of::<F>(),
            variants: F::VARIANTS,
            tables: F::TABLES,
            derived,
            journal: F::JOURNAL,
            lifecycle: F::LIFECYCLE,
            blob_references: F::BLOB_REFERENCES,
            owned: owned
                .into_iter()
                .map(|(database, tables)| (database, Arc::new(tables)))
                .collect(),
            golden: golden_samples::<F>,
            recode: recode::<F>,
            replay: replay_apply::<F>,
        }
    }

    /// The derived table `name` the family owns in databases of kind
    /// `database`.
    pub(crate) fn derived_table(
        &self,
        database: DatabaseKind,
        name: &str,
    ) -> Option<&DerivedEntry> {
        self.derived
            .iter()
            .find(|table| table.database == database && table.name.eq_ignore_ascii_case(name))
    }

    pub(crate) fn variant(&self, number: u16) -> Option<&'static Variant> {
        self.variants
            .iter()
            .find(|variant| variant.number == number)
    }

    /// The tables the family owns in databases of kind `database`.
    pub(crate) fn owned(&self, database: DatabaseKind) -> OwnedTables {
        self.owned.get(&database).cloned().unwrap_or_default()
    }

    /// The journal table `name` the family owns in databases of kind
    /// `database`.
    pub(crate) fn journal_table(
        &self,
        database: DatabaseKind,
        name: &str,
    ) -> Option<&'static JournalTable> {
        self.journal
            .iter()
            .find(|table| table.database == database && table.name.eq_ignore_ascii_case(name))
    }
}

/// Assembles a [`Registry`].
#[derive(Default)]
pub struct RegistryBuilder {
    families: Vec<FamilyEntry>,
    consumers: Vec<Consumer>,
}

impl RegistryBuilder {
    /// Adds family `F`.
    pub fn family<F: OpFamily>(mut self) -> Self {
        self.families.push(FamilyEntry::of::<F>());
        self
    }

    /// Adds a durable consumer (AD-11).
    pub fn consumer(mut self, consumer: Consumer) -> Self {
        self.consumers.push(consumer);
        self
    }

    /// The registry, or the first rule a family breaks.
    pub fn build(self) -> Result<Registry, RegistryError> {
        let mut families = BTreeMap::new();
        // SQLite names are case-insensitive, so ownership is too.
        let mut table_owners: BTreeMap<(DatabaseKind, String), FamilyId> = BTreeMap::new();
        for entry in self.families {
            if families.contains_key(&entry.id.code()) {
                return Err(RegistryError::DuplicateFamily { family: entry.id });
            }
            check_variants(&entry)?;
            check_op_logged(&entry)?;
            for table in entry.tables {
                if is_reserved(table.name) {
                    return Err(RegistryError::ReservedTable {
                        family: entry.id,
                        table: table.name,
                    });
                }
                let owned_name = (table.database, table.name.to_ascii_lowercase());
                if let Some(&first) = table_owners.get(&owned_name) {
                    return Err(RegistryError::TableOwnedTwice {
                        table: table.name,
                        database: table.database,
                        first,
                        second: entry.id,
                    });
                }
                if let Some(columns) = table.keyed_hash
                    && (table.database == DatabaseKind::Account
                        || !is_identifier(columns.generation)
                        || !columns.expires_at.is_none_or(is_identifier))
                {
                    return Err(RegistryError::KeyedHashColumns {
                        family: entry.id,
                        table: table.name,
                    });
                }
                table_owners.insert(owned_name, entry.id);
            }
            for table in &entry.derived {
                check_derived(entry.id, table, &mut table_owners)?;
            }
            for table in entry.journal {
                check_journal(entry.id, table, &mut table_owners)?;
            }
            check_blob_references(&entry)?;
            families.insert(entry.id.code(), entry);
        }
        let mut journal: BTreeMap<DatabaseKind, BTreeSet<&'static str>> = BTreeMap::new();
        for table in families.values().flat_map(|entry| entry.journal) {
            journal
                .entry(table.database)
                .or_default()
                .insert(table.name);
        }
        refuse_references_to_journal(&families, &journal)?;
        check_carriers(&families)?;
        let mut op_logged: BTreeMap<DatabaseKind, BTreeSet<&'static str>> = BTreeMap::new();
        for table in families.values().flat_map(|entry| entry.tables) {
            op_logged
                .entry(table.database)
                .or_default()
                .insert(table.name);
        }
        let mut consumers = BTreeMap::new();
        for consumer in self.consumers {
            check_consumer(&consumer)?;
            if consumers.insert(consumer.id, consumer).is_some() {
                return Err(RegistryError::Consumer {
                    consumer: consumer.id,
                    reason: "it is registered twice",
                });
            }
        }
        Ok(Registry {
            families,
            consumers,
            op_logged: op_logged
                .into_iter()
                .map(|(database, tables)| (database, Arc::new(tables)))
                .collect(),
            journal: journal
                .into_iter()
                .map(|(database, tables)| (database, Arc::new(tables)))
                .collect(),
        })
    }
}

/// Refuses a variant, an op-logged table or a derived table of `entry` for a
/// kind of database that no op applies to.
fn check_op_logged(entry: &FamilyEntry) -> Result<(), RegistryError> {
    let variants = entry.variants.iter().map(|it| (it.database, it.name));
    let tables = entry.tables.iter().map(|it| (it.database, it.name));
    let derived = entry.derived.iter().map(|it| (it.database, it.name));
    let mut registered = variants.chain(tables).chain(derived);
    match registered.find(|(database, _)| !database.is_op_logged()) {
        Some((database, what)) => Err(RegistryError::NotOpLogged {
            family: entry.id,
            what,
            database,
        }),
        None => Ok(()),
    }
}

fn check_consumer(consumer: &Consumer) -> Result<(), RegistryError> {
    let refused = |reason| RegistryError::Consumer {
        consumer: consumer.id,
        reason,
    };
    let words = !consumer.id.is_empty()
        && consumer
            .id
            .split('-')
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()));
    if !words {
        return Err(refused("its id is not lowercase words joined by hyphens"));
    }
    if consumer.targets.is_empty() {
        return Err(refused("it writes to no database"));
    }
    if consumer
        .targets
        .iter()
        .enumerate()
        .any(|(index, target)| consumer.targets[..index].contains(target))
    {
        return Err(refused("it names a kind of database twice"));
    }
    if !consumer.source.is_op_logged() {
        return Err(refused("it reads a kind of database without an op log"));
    }
    if !consumer.targets.iter().all(|target| target.is_op_logged()) {
        return Err(refused(
            "it writes to a kind of database that no op applies to",
        ));
    }
    if consumer.source != DatabaseKind::Account && consumer.targets.contains(&DatabaseKind::Account)
    {
        return Err(refused(
            "it reads a server database and writes to account databases",
        ));
    }
    Ok(())
}

fn check_journal(
    family: FamilyId,
    table: &JournalTable,
    table_owners: &mut BTreeMap<(DatabaseKind, String), FamilyId>,
) -> Result<(), RegistryError> {
    if is_reserved(table.name) {
        return Err(RegistryError::ReservedTable {
            family,
            table: table.name,
        });
    }
    let owned_name = (table.database, table.name.to_ascii_lowercase());
    if let Some(&first) = table_owners.get(&owned_name) {
        return Err(RegistryError::TableOwnedTwice {
            table: table.name,
            database: table.database,
            first,
            second: family,
        });
    }
    table_owners.insert(owned_name, family);
    Ok(())
}

/// Refuses an op-logged table whose schema names a journal table of its
/// kind of database after `REFERENCES`.
fn refuse_references_to_journal(
    families: &BTreeMap<u16, FamilyEntry>,
    journal: &BTreeMap<DatabaseKind, BTreeSet<&'static str>>,
) -> Result<(), RegistryError> {
    for entry in families.values() {
        for table in entry.tables {
            let Some(journal_tables) = journal.get(&table.database) else {
                continue;
            };
            for parent in referenced_tables(table.schema) {
                if let Some(&referenced) = journal_tables
                    .iter()
                    .find(|journal| journal.eq_ignore_ascii_case(&parent))
                {
                    return Err(RegistryError::ReferencesJournal {
                        family: entry.id,
                        table: table.name,
                        journal: referenced,
                        database: table.database,
                    });
                }
            }
        }
    }
    Ok(())
}

fn check_derived(
    family: FamilyId,
    table: &DerivedEntry,
    table_owners: &mut BTreeMap<(DatabaseKind, String), FamilyId>,
) -> Result<(), RegistryError> {
    let refused = |reason| RegistryError::DerivedTable {
        family,
        table: table.name,
        reason,
    };
    for name in table.tables() {
        if is_reserved(name) {
            return Err(RegistryError::ReservedTable {
                family,
                table: name,
            });
        }
        if !is_identifier(name) {
            return Err(refused("its name is not a plain lowercase identifier"));
        }
    }
    if table.builder.is_empty() {
        return Err(refused("its builder has no name"));
    }
    if table.builder_version == 0 {
        return Err(refused("its builder version is 0; versions start at 1"));
    }
    for name in table.tables() {
        if let Some(first) = table_owners.insert((table.database, name.to_owned()), family) {
            return Err(RegistryError::TableOwnedTwice {
                table: name,
                database: table.database,
                first,
                second: family,
            });
        }
        if table.form == DerivedForm::FullText
            && shadows_of(name).any(|shadow| {
                table_owners
                    .insert((table.database, shadow), family)
                    .is_some()
            })
        {
            return Err(refused(
                "another table has the name of one of its shadow tables",
            ));
        }
    }
    Ok(())
}

/// Refuses a derived table that names, among the ops whose batches carry
/// its rows, one that no family registers for its kind of database, or one
/// of its own family, whose variants name the table themselves.
fn check_carriers(families: &BTreeMap<u16, FamilyEntry>) -> Result<(), RegistryError> {
    for entry in families.values() {
        for table in &entry.derived {
            for carrier in table.carried_by {
                let reason = if carrier.family == entry.id {
                    "an op of its own family names it in its variant, not here"
                } else if families
                    .get(&carrier.family.code())
                    .and_then(|family| family.variant(carrier.variant))
                    .is_none_or(|variant| variant.database != table.database)
                {
                    "an op that carries its rows is not registered for its kind of database"
                } else {
                    continue;
                };
                return Err(RegistryError::DerivedTable {
                    family: entry.id,
                    table: table.name,
                    reason,
                });
            }
        }
    }
    Ok(())
}

fn check_variants(entry: &FamilyEntry) -> Result<(), RegistryError> {
    let family = entry.id;
    let mut numbers = BTreeSet::new();
    let mut names = BTreeSet::new();
    for variant in entry.variants {
        if variant.number == 0 || variant.version == 0 {
            return Err(RegistryError::ZeroVariant {
                family,
                name: variant.name,
                number: variant.number,
                version: variant.version,
            });
        }
        if !is_verb_and_noun(variant.name) {
            return Err(RegistryError::VariantName {
                family,
                name: variant.name,
            });
        }
        if !numbers.insert(variant.number) {
            return Err(RegistryError::DuplicateVariant {
                family,
                number: variant.number,
            });
        }
        if !names.insert(variant.name) {
            return Err(RegistryError::DuplicateVariantName {
                family,
                name: variant.name,
            });
        }
        if let Some(&table) = variant
            .derived
            .iter()
            .find(|table| entry.derived_table(variant.database, table).is_none())
        {
            return Err(RegistryError::VariantDerivedTable {
                family,
                variant: variant.name,
                table,
            });
        }
    }
    Ok(())
}

/// PascalCase of at least two words; that the first is a verb is left to
/// review.
fn is_verb_and_noun(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_uppercase())
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
        && name.chars().filter(char::is_ascii_uppercase).count() >= 2
}

/// A lowercase SQL identifier, safe to splice into a statement.
/// Refuses a blob-reference column of `entry` that is not on one of its
/// tables of the right class in the kind of database its kind of blob allows,
/// whose name is not a plain identifier, or that is listed twice.
fn check_blob_references(entry: &FamilyEntry) -> Result<(), RegistryError> {
    for (index, reference) in entry.blob_references.iter().enumerate() {
        let refused = |reason| RegistryError::BlobReference {
            family: entry.id,
            table: reference.table,
            column: reference.column,
            kind: reference.kind,
            reason,
        };
        let database = reference.kind.database();
        let (owned, reason) = if database.is_op_logged() {
            let mut tables = entry.tables.iter();
            (
                tables.any(|table| {
                    table.database == database && table.name.eq_ignore_ascii_case(reference.table)
                }),
                "it is not an op-logged table of the family in the one kind of database that may name it",
            )
        } else {
            (
                entry.journal_table(database, reference.table).is_some(),
                "it is not a journal table of the family in the one kind of database that may name it",
            )
        };
        if !owned {
            return Err(refused(reason));
        }
        if !is_identifier(reference.column) {
            return Err(refused("the column is not a plain lowercase identifier"));
        }
        let twice = entry.blob_references[..index].iter().any(|earlier| {
            earlier.table.eq_ignore_ascii_case(reference.table)
                && earlier.column.eq_ignore_ascii_case(reference.column)
        });
        if twice {
            return Err(refused("it is registered twice"));
        }
    }
    Ok(())
}

/// Whether `name` is a plain lowercase SQL identifier: a lowercase letter,
/// then lowercase letters, digits and underscores.
fn is_identifier(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_lowercase())
        && name.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
}

/// `name` as a quoted SQL identifier, for statements the store builds
/// around a registered table or column name.
pub(crate) fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The name of the table each database logs its ops in.
pub(crate) const OPLOG_TABLE: &str = "oplog";

fn is_reserved(table: &str) -> bool {
    let table = table.to_ascii_lowercase();
    table == OPLOG_TABLE || table.starts_with("store_") || table.starts_with("sqlite_")
}

/// Every op family a binary knows, shared by the writers, replay and
/// `tabellarius check`.
///
/// ```
/// use tabellarius_store::Registry;
///
/// let registry = Registry::builder().build().expect("no family, no conflict");
/// assert_eq!(registry.id_list(), "");
/// ```
pub struct Registry {
    families: BTreeMap<u16, FamilyEntry>,
    /// The durable consumers, by id.
    consumers: BTreeMap<&'static str, Consumer>,
    /// The op-logged tables of every family, per kind of database.
    op_logged: BTreeMap<DatabaseKind, OwnedTables>,
    /// The journal tables of every family, per kind of database.
    journal: BTreeMap<DatabaseKind, OwnedTables>,
}

impl Registry {
    /// A builder with no family.
    pub fn builder() -> RegistryBuilder {
        RegistryBuilder::default()
    }

    pub(crate) fn family(&self, code: u16) -> Option<&FamilyEntry> {
        self.families.get(&code)
    }

    /// The durable consumer `id`.
    pub(crate) fn consumer(&self, id: &str) -> Option<&Consumer> {
        self.consumers.get(id)
    }

    /// Every durable consumer.
    pub(crate) fn consumers(&self) -> impl Iterator<Item = &Consumer> {
        self.consumers.values()
    }

    /// Every op-logged table of databases of kind `database`: what derived
    /// rows may be computed from.
    pub(crate) fn op_logged(&self, database: DatabaseKind) -> OwnedTables {
        self.op_logged.get(&database).cloned().unwrap_or_default()
    }

    /// Every journal table of databases of kind `database`: what `apply`
    /// may not read.
    pub(crate) fn journal_tables(&self, database: DatabaseKind) -> OwnedTables {
        self.journal.get(&database).cloned().unwrap_or_default()
    }

    /// The derived table `name` of databases of kind `database`, with its
    /// family.
    pub(crate) fn derived_table(
        &self,
        database: DatabaseKind,
        name: &str,
    ) -> Option<(&FamilyEntry, &DerivedEntry)> {
        self.families().find_map(|entry| {
            entry
                .derived_table(database, name)
                .map(|table| (entry, table))
        })
    }

    /// Whether `name` is a derived table of databases of kind `database`, or
    /// a companion of one.
    pub(crate) fn derives(&self, database: DatabaseKind, name: &str) -> bool {
        self.derived_tables(database)
            .any(|(_, table)| table.tables().any(|table| table.eq_ignore_ascii_case(name)))
    }

    /// Every derived table of databases of kind `database`, with its family.
    pub(crate) fn derived_tables(
        &self,
        database: DatabaseKind,
    ) -> impl Iterator<Item = (FamilyId, &DerivedEntry)> {
        self.families().flat_map(move |entry| {
            entry
                .derived
                .iter()
                .filter(move |table| table.database == database)
                .map(move |table| (entry.id, table))
        })
    }

    /// The registered variant `variant` of `family`, when `family` is
    /// registered for the type `family_type`.
    pub(crate) fn registered_variant(
        &self,
        family: FamilyId,
        family_type: TypeId,
        variant: u16,
    ) -> Option<&'static Variant> {
        self.family(family.code())
            .filter(|entry| entry.type_id == family_type)
            .and_then(|entry| entry.variant(variant))
    }

    /// Whether ops of `variant` of family `F` grow storage, when `F` is
    /// registered (as that type) with the variant.
    ///
    /// ```
    /// use tabellarius_store::{KeyringFamily, OpFamily, Registry, StorageEffect};
    ///
    /// let registry = Registry::builder().family::<KeyringFamily>().build().expect("registry");
    /// let first = KeyringFamily::VARIANTS[0].number;
    /// assert_eq!(
    ///     registry.storage_effect::<KeyringFamily>(first),
    ///     Some(StorageEffect::Grows)
    /// );
    /// ```
    pub fn storage_effect<F: OpFamily>(&self, variant: u16) -> Option<StorageEffect> {
        self.registered_variant(F::ID, TypeId::of::<F>(), variant)
            .map(|variant| variant.storage)
    }

    /// Whether `batch`, submitted to `database`, grows storage: it does
    /// when any of its ops does (AD-8 Disk reserve). What the writer would
    /// refuse is refused the same way: a batch with neither an op, a
    /// watermark advance nor an intent step ([`StoreError::EmptyBatch`]), an
    /// op this registry
    /// does not hold ([`StoreError::OpNotRegistered`]), an op of another
    /// kind of database ([`StoreError::WrongDatabase`]) and a watermark
    /// advance of a consumer not registered for the pair, or advanced twice
    /// ([`StoreError::NotAConsumerTarget`] and its siblings). A watermark
    /// advance counts as not growing storage: it updates one bookkeeping
    /// row per consumer and source, except the first advance of a pair,
    /// which inserts that row, a negligible and bounded growth. An intent
    /// step (a flow's start or follow-up) grows storage: it inserts an
    /// intent or an applied record.
    pub fn batch_storage_effect(
        &self,
        database: DatabaseName,
        batch: &Batch,
    ) -> Result<StorageEffect, StoreError> {
        if batch.is_empty() && !batch.advances_watermark() && batch.intent.is_none() {
            return Err(StoreError::EmptyBatch);
        }
        check_advances(self, database, &batch.watermarks)?;
        let intent_effect = if batch.intent.is_some() {
            StorageEffect::Grows
        } else {
            StorageEffect::DoesNotGrow
        };
        batch
            .op_kinds()
            .try_fold(intent_effect, |effect, (family, family_type, variant)| {
                let registered = self
                    .registered_variant(family, family_type, variant)
                    .ok_or(StoreError::OpNotRegistered { family, variant })?;
                if registered.database != database.kind() {
                    return Err(StoreError::WrongDatabase {
                        family,
                        variant: registered.name,
                        database,
                    });
                }
                Ok(effect.and(registered.storage))
            })
    }

    pub(crate) fn families(&self) -> impl Iterator<Item = &FamilyEntry> {
        self.families.values()
    }

    /// Every registered column naming blobs of kind `kind`, with its table.
    pub(crate) fn blob_references(
        &self,
        kind: BlobKind,
    ) -> impl Iterator<Item = &'static BlobReference> {
        self.families()
            .flat_map(|entry| entry.blob_references)
            .filter(move |reference| reference.kind == kind)
    }

    /// Every registered table holding keyed hashes under the server DEK.
    pub(crate) fn keyed_hash_tables(&self) -> impl Iterator<Item = &'static Table> {
        self.families()
            .flat_map(|entry| entry.tables)
            .filter(|table| table.keyed_hash.is_some())
    }

    /// Whether an op of `family` and `variant` at `version` can be read in
    /// a database of kind `database`.
    pub(crate) fn knows(
        &self,
        database: DatabaseKind,
        family: u16,
        variant: u16,
        version: u16,
    ) -> bool {
        self.family(family)
            .and_then(|entry| entry.variant(variant))
            .is_some_and(|known| known.database == database && version <= known.version)
    }

    /// Whether an op of `family` and `variant` at `version` can be read in
    /// a database of some kind.
    pub(crate) fn reads(&self, family: u16, variant: u16, version: u16) -> bool {
        self.family(family)
            .and_then(|entry| entry.variant(variant))
            .is_some_and(|known| version <= known.version)
    }

    /// Every `(family, variant, version)` this build emits.
    pub(crate) fn emitted(&self) -> impl Iterator<Item = (u16, u16, u16)> + '_ {
        self.families().flat_map(|entry| {
            entry
                .variants
                .iter()
                .map(move |variant| (entry.id.code(), variant.number, variant.version))
        })
    }

    /// The list of registered ids, one `code family number Name effect`
    /// line per variant, ordered by family code then number: what the
    /// committed id list holds.
    pub fn id_list(&self) -> String {
        let mut list = String::new();
        for entry in self.families() {
            let mut variants: Vec<&Variant> = entry.variants.iter().collect();
            variants.sort_by_key(|variant| variant.number);
            for variant in variants {
                // Writing to a String does not fail.
                let _ = writeln!(
                    list,
                    "{} {} {} {} {}",
                    entry.id.code(),
                    entry.id.name(),
                    variant.number,
                    variant.name,
                    variant.storage
                );
            }
        }
        list
    }

    /// Compares the registry with the committed id list (lines as
    /// [`Registry::id_list`] writes them; `#` comments and blank lines
    /// are skipped): every renumbered, reused, missing or removed variant,
    /// and every variant whose storage effect differs, is a problem.
    pub fn check_id_list(&self, committed: &str) -> Vec<GoldenProblem> {
        let mut problems = Vec::new();
        let mut committed_variants: BTreeMap<(u16, String), u16> = BTreeMap::new();
        let mut committed_numbers: BTreeMap<(u16, u16), String> = BTreeMap::new();
        let mut committed_effects: BTreeMap<(u16, String), StorageEffect> = BTreeMap::new();
        for (index, line) in committed.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((code, family, number, name, effect)) = parse_id_line(line) else {
                problems.push(GoldenProblem::MalformedLine { line: index + 1 });
                continue;
            };
            committed_effects
                .entry((code, name.to_owned()))
                .or_insert(effect);
            if let Some(entry) = self.family(code)
                && entry.id.name() != family
            {
                problems.push(GoldenProblem::FamilyRenamed {
                    code,
                    committed: family.to_owned(),
                    registered: entry.id.name(),
                });
            }
            let name_seen = committed_variants
                .insert((code, name.to_owned()), number)
                .is_some();
            let number_seen = committed_numbers
                .insert((code, number), name.to_owned())
                .is_some();
            if name_seen || number_seen {
                problems.push(GoldenProblem::DuplicateLine { line: index + 1 });
            }
        }
        for entry in self.families() {
            let code = entry.id.code();
            for variant in entry.variants {
                if let Some(&committed) = committed_effects.get(&(code, variant.name.to_owned()))
                    && committed != variant.storage
                {
                    problems.push(GoldenProblem::StorageEffectChanged {
                        family: entry.id,
                        name: variant.name,
                        committed,
                        registered: variant.storage,
                    });
                }
                match committed_variants.get(&(code, variant.name.to_owned())) {
                    Some(&number) if number == variant.number => {}
                    Some(&number) => problems.push(GoldenProblem::Renumbered {
                        family: entry.id,
                        name: variant.name,
                        committed: number,
                        registered: variant.number,
                    }),
                    None => match committed_numbers.get(&(code, variant.number)) {
                        Some(other) => problems.push(GoldenProblem::NumberReused {
                            family: entry.id,
                            number: variant.number,
                            committed: other.clone(),
                            registered: variant.name,
                        }),
                        None => problems.push(GoldenProblem::NotCommitted {
                            family: entry.id,
                            name: variant.name,
                            number: variant.number,
                        }),
                    },
                }
            }
        }
        for ((code, name), &number) in &committed_variants {
            let registered = self
                .family(*code)
                .is_some_and(|entry| entry.variants.iter().any(|variant| variant.name == name));
            if !registered {
                problems.push(GoldenProblem::Unregistered {
                    code: *code,
                    name: name.clone(),
                    number,
                });
            }
        }
        problems
    }

    /// The path of the golden fixture of `variant` of `family`, relative
    /// to the fixture directory.
    pub fn fixture_path(family: FamilyId, variant: &Variant) -> String {
        format!("{family}/{}.v{}.hex", variant.name, variant.version)
    }

    /// Checks every registered variant against its golden fixture, which
    /// `committed` returns by path ([`Registry::fixture_path`]): the
    /// envelope of the variant's golden sample, with the fixed fields
    /// every fixture shares, must encode to the committed bytes, and the
    /// family's decoder must read the committed payload back to the same
    /// bytes. Nothing is written: a missing fixture is a problem carrying
    /// the bytes to review and commit.
    pub fn check_fixtures(&self, committed: impl Fn(&str) -> Option<String>) -> Vec<GoldenProblem> {
        let mut problems = Vec::new();
        for entry in self.families() {
            let mut samples: BTreeMap<u16, Vec<Result<Vec<u8>, CodecError>>> = BTreeMap::new();
            for sample in (entry.golden)() {
                samples
                    .entry(sample.variant)
                    .or_default()
                    .push(sample.payload);
            }
            for &number in samples.keys() {
                if entry.variant(number).is_none() {
                    problems.push(GoldenProblem::UnregisteredSample {
                        family: entry.id,
                        number,
                    });
                }
            }
            for variant in entry.variants {
                let path = Self::fixture_path(entry.id, variant);
                let payload = match samples.remove(&variant.number).as_deref() {
                    None | Some([]) => {
                        problems.push(GoldenProblem::MissingSample {
                            family: entry.id,
                            name: variant.name,
                        });
                        continue;
                    }
                    Some([payload]) => match payload {
                        Ok(payload) => payload.clone(),
                        Err(error) => {
                            problems.push(GoldenProblem::Codec {
                                path,
                                reason: error.to_string(),
                            });
                            continue;
                        }
                    },
                    Some(_) => {
                        problems.push(GoldenProblem::DuplicateSample {
                            family: entry.id,
                            name: variant.name,
                        });
                        continue;
                    }
                };
                if let Some(problem) = check_fixture(entry, variant, path, payload, &committed) {
                    problems.push(problem);
                }
                problems.extend(check_older_fixtures(entry, variant, &committed));
            }
        }
        problems
    }
}

fn check_fixture(
    entry: &FamilyEntry,
    variant: &Variant,
    path: String,
    payload: Vec<u8>,
    committed: &impl Fn(&str) -> Option<String>,
) -> Option<GoldenProblem> {
    let envelope = Envelope {
        seq: GOLDEN_SEQ,
        family: entry.id.code(),
        variant: variant.number,
        version: variant.version,
        origin: GOLDEN_ORIGIN,
        actor: golden_actor(),
        at: GOLDEN_AT_UNIX_MS,
        payload,
    };
    let encoded = match envelope.encode() {
        Ok(encoded) => encoded,
        Err(error) => {
            return Some(GoldenProblem::Codec {
                path,
                reason: error.to_string(),
            });
        }
    };
    let Some(text) = committed(&path) else {
        return Some(GoldenProblem::MissingFixture {
            path,
            encoded: to_hex(&encoded),
        });
    };
    let Some(bytes) = from_hex(text.trim()) else {
        return Some(GoldenProblem::MalformedFixture { path });
    };
    if bytes != encoded {
        return Some(GoldenProblem::FixtureDrift {
            path,
            committed: to_hex(&bytes),
            encoded: to_hex(&encoded),
        });
    }
    let read_back = Envelope::decode(&bytes).and_then(|committed| {
        (entry.recode)(committed.variant, committed.version, &committed.payload)
            .map(|recoded| recoded == committed.payload)
    });
    match read_back {
        Ok(true) => None,
        Ok(false) => Some(GoldenProblem::DecoderDrift { path }),
        Err(error) => Some(GoldenProblem::Codec {
            path,
            reason: error.to_string(),
        }),
    }
}

/// Every committed fixture of an earlier version of `variant` must still
/// decode (a store may hold such ops); only the current version must
/// encode back to its bytes.
fn check_older_fixtures(
    entry: &FamilyEntry,
    variant: &Variant,
    committed: &impl Fn(&str) -> Option<String>,
) -> Vec<GoldenProblem> {
    let mut problems = Vec::new();
    for version in 1..variant.version {
        let path = format!("{}/{}.v{version}.hex", entry.id, variant.name);
        let Some(text) = committed(&path) else {
            continue;
        };
        let Some(bytes) = from_hex(text.trim()) else {
            problems.push(GoldenProblem::MalformedFixture { path });
            continue;
        };
        let decoded = Envelope::decode(&bytes).and_then(|envelope| {
            if (envelope.family, envelope.variant, envelope.version)
                != (entry.id.code(), variant.number, version)
            {
                return Err(CodecError::UnknownVariant {
                    variant: envelope.variant,
                    version: envelope.version,
                });
            }
            (entry.recode)(envelope.variant, envelope.version, &envelope.payload)
        });
        if let Err(error) = decoded {
            problems.push(GoldenProblem::Codec {
                path,
                reason: error.to_string(),
            });
        }
    }
    problems
}

/// The fields of a committed id line: code, family, number, name, effect.
type IdLine<'a> = (u16, &'a str, u16, &'a str, StorageEffect);

fn parse_id_line(line: &str) -> Option<IdLine<'_>> {
    let mut fields = line.split_whitespace();
    let code = fields.next()?.parse().ok()?;
    let family = fields.next()?;
    let number = fields.next()?.parse().ok()?;
    let name = fields.next()?;
    let effect = StorageEffect::from_text(fields.next()?)?;
    fields
        .next()
        .is_none()
        .then_some((code, family, number, name, effect))
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

pub(crate) fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&text[start..start + 2], 16).ok())
        .collect()
}
