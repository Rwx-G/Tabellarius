//! The ops and tables of the Hosted domains.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, OpFamily, Prepare, StorageEffect, Table, TableLifecycle, Tx, TxError,
    Variant, decode_payload, encode_payload,
};
use tabellarius_types::family::FamilyId;
use tabellarius_types::host::{DomainName, HostSet, InvalidDomainName};
use tabellarius_types::id::{AllocatedId, DomainId};
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass};
use tabellarius_types::limits::{CLIENT_HOST_NAMES_MAX, DOMAIN_USES_LISTED_MAX};

const DOMAINS: &str = "domains";
const HOST_NAMES: &str = "domain_host_names";

/// Finds what uses a Hosted domain in the tables of the crate that declares
/// the hook. The writer runs it while it decides whether the domain goes, so
/// what it finds is what is committed: the op that starts to use a domain
/// checks, in its own `prepare`, that the domain is there.
pub type UsageHook = fn(&Prepare<'_>, DomainId, &DomainName) -> Result<Uses, TxError>;

/// What uses a Hosted domain: how many uses, and a few of them in words. A
/// domain may have as many as the server has accounts, and the writer waits
/// for the list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    listed: Vec<String>,
    total: u64,
}

impl Uses {
    /// `total` uses, some of which `texts` describes to an Administrator. No
    /// more than [`DOMAIN_USES_LISTED_MAX`] are taken from it, whatever it
    /// holds: a hook counts its rows in SQL and reads no more than that.
    pub fn new(total: u64, texts: impl IntoIterator<Item = String>) -> Self {
        let listed: Vec<String> = texts.into_iter().take(DOMAIN_USES_LISTED_MAX).collect();
        Self {
            total: total.max(listed.len() as u64),
            listed,
        }
    }

    /// Whether nothing uses the domain.
    pub const fn is_none(&self) -> bool {
        self.total == 0
    }

    /// Counts `more` too.
    fn add(&mut self, more: Self) {
        let total = self.total.saturating_add(more.total);
        let listed = std::mem::take(&mut self.listed);
        *self = Self::new(total, listed.into_iter().chain(more.listed));
    }
}

impl fmt::Display for Uses {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let more = self.total.saturating_sub(self.listed.len() as u64);
        match (self.listed.is_empty(), more) {
            (true, _) => write!(formatter, "{more} that are not listed"),
            (false, 0) => formatter.write_str(&self.listed.join(", ")),
            (false, _) => write!(formatter, "{} and {more} more", self.listed.join(", ")),
        }
    }
}

/// Why a change of the Hosted domains is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The domain is a Hosted domain already.
    #[error("{domain} is a Hosted domain already")]
    AlreadyHosted {
        /// It.
        domain: DomainName,
    },
    /// The domain is not a Hosted domain.
    #[error("{domain} is not a Hosted domain")]
    NotHosted {
        /// It.
        domain: DomainName,
    },
    /// A name the server derives from the domain cannot exist.
    #[error("{domain} leaves no room for the host names the server derives from it: {rule}")]
    NoDerivedName {
        /// The domain.
        domain: DomainName,
        /// The rule the derived name breaks.
        rule: InvalidDomainName,
    },
    /// A name the server derives from the domain is one of its own.
    #[error("{host_name}, which the server needs for {domain}, is a name of the server itself")]
    DerivedNameOfServer {
        /// The domain.
        domain: DomainName,
        /// The derived name.
        host_name: DomainName,
    },
    /// A name the server derives from the domain is a client host name of
    /// another.
    #[error("{host_name}, which the server needs for {domain}, is a client host name of {holder}")]
    DerivedNameTaken {
        /// The domain.
        domain: DomainName,
        /// The derived name.
        host_name: DomainName,
        /// The domain that has it.
        holder: String,
    },
    /// Something still uses the domain.
    #[error("{domain} is still used by {uses}")]
    InUse {
        /// The domain.
        domain: DomainName,
        /// What uses it.
        uses: Uses,
    },
    /// The client host name is not below its domain.
    #[error("a client host name of {domain} is inside it, and {host_name} is not")]
    OutsideDomain {
        /// The domain.
        domain: DomainName,
        /// The host name.
        host_name: DomainName,
    },
    /// The client host name was added already.
    #[error("{host_name} is a client host name of {holder} already")]
    HostNameTaken {
        /// The host name.
        host_name: DomainName,
        /// The domain that has it.
        holder: String,
    },
    /// The client host name is one the server has without it.
    #[error("{host_name} is a name the server has by itself: it needs no adding")]
    HostNameDerived {
        /// The host name.
        host_name: DomainName,
    },
    /// The domain has as many client host names as it can.
    #[error("{domain} has {CLIENT_HOST_NAMES_MAX} client host names, the most a domain can have")]
    TooManyHostNames {
        /// The domain.
        domain: DomainName,
    },
    /// The domain has no such client host name.
    #[error("{host_name} is not a client host name of {domain}")]
    NoSuchHostName {
        /// The domain.
        domain: DomainName,
        /// The host name.
        host_name: DomainName,
    },
}

/// Why an op of the directory failed.
#[derive(Debug, thiserror::Error)]
pub enum DirectoryError {
    /// The change is refused.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// A statement failed or was refused.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// A change reached `apply` without what its `prepare` resolves.
    #[error("the change was not prepared")]
    NotPrepared,
    /// A change read from a log was submitted as a new one.
    #[error("the change was made already")]
    MadeAlready,
}

/// A change somebody asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    CreateDomain(DomainName),
    RemoveDomain(DomainName),
    AddHostName {
        domain: DomainName,
        host_name: DomainName,
    },
    RemoveHostName {
        domain: DomainName,
        host_name: DomainName,
    },
}

/// What a change is checked against beside the tables.
#[derive(Debug)]
pub(crate) struct Rules {
    /// The names the server has without a Hosted domain.
    pub(crate) server: HostSet,
    /// What finds the uses of a domain outside this crate.
    pub(crate) usage: Vec<UsageHook>,
}

/// By identity: hooks are functions, which do not compare.
impl PartialEq for Rules {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

/// An op of [`DirectoryFamily`]. Only a change made through
/// [`Directory`](crate::Directory) and a log give one.
#[derive(Debug, PartialEq)]
pub struct DirectoryOp(Stage);

#[derive(Debug, PartialEq)]
enum Stage {
    Asked { change: Change, rules: Arc<Rules> },
    Prepared(Prepared),
}

/// A change as logged.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Prepared {
    CreateDomain(CreateDomain),
    RemoveDomain(RemoveDomain),
    AddHostName(AddHostName),
    RemoveHostName(RemoveHostName),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CreateDomain {
    id: DomainId,
    name: String,
}

/// Removes a domain and its client host names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RemoveDomain {
    id: DomainId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AddHostName {
    domain: DomainId,
    name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RemoveHostName {
    name: String,
}

impl DirectoryOp {
    pub(crate) fn new(change: Change, rules: Arc<Rules>) -> Self {
        Self(Stage::Asked { change, rules })
    }
}

fn number(id: DomainId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The id of the Hosted domain `domain`.
fn hosted(prepare: &Prepare<'_>, domain: &DomainName) -> Result<Option<DomainId>, TxError> {
    let id = prepare.query_optional(
        "SELECT id FROM domains WHERE name = ?1",
        [domain.as_str()],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(id
        .and_then(|id| u64::try_from(id).ok())
        .and_then(std::num::NonZeroU64::new)
        .map(DomainId::from_allocated))
}

fn hosted_or_refused(
    prepare: &Prepare<'_>,
    domain: &DomainName,
) -> Result<DomainId, DirectoryError> {
    hosted(prepare, domain)?.ok_or_else(|| {
        DirectoryError::Refused(Refusal::NotHosted {
            domain: domain.clone(),
        })
    })
}

/// The Hosted domain `host_name` is a client host name of.
fn holder(prepare: &Prepare<'_>, host_name: &DomainName) -> Result<Option<String>, TxError> {
    prepare.query_optional(
        "SELECT domains.name FROM domain_host_names
         JOIN domains ON domains.id = domain_host_names.domain
         WHERE domain_host_names.name = ?1",
        [host_name.as_str()],
        |row| row.get(0),
    )
}

/// Adds the names derived from `domain` to `hosts`.
fn derive(hosts: &mut HostSet, domain: &DomainName) -> Result<(), Refusal> {
    hosts
        .add_domain(domain, &[].into())
        .map_err(|rule| Refusal::NoDerivedName {
            domain: domain.clone(),
            rule,
        })
}

fn create_domain(
    name: DomainName,
    rules: &Rules,
    prepare: &mut Prepare<'_>,
) -> Result<CreateDomain, DirectoryError> {
    if hosted(prepare, &name)?.is_some() {
        return Err(Refusal::AlreadyHosted { domain: name }.into());
    }
    let derived = HostSet::derived(&name).map_err(|rule| Refusal::NoDerivedName {
        domain: name.clone(),
        rule,
    })?;
    for (host_name, _) in derived {
        let domain = name.clone();
        if rules.server.get(&host_name).is_some() {
            return Err(Refusal::DerivedNameOfServer { domain, host_name }.into());
        }
        if let Some(holder) = holder(prepare, &host_name)? {
            return Err(Refusal::DerivedNameTaken {
                domain,
                host_name,
                holder,
            }
            .into());
        }
    }
    Ok(CreateDomain {
        id: prepare.allocate(DOMAINS)?,
        name: name.as_str().to_owned(),
    })
}

fn remove_domain(
    name: DomainName,
    rules: &Rules,
    prepare: &Prepare<'_>,
) -> Result<RemoveDomain, DirectoryError> {
    let id = hosted_or_refused(prepare, &name)?;
    let mut uses = Uses::default();
    for hook in &rules.usage {
        uses.add(hook(prepare, id, &name)?);
    }
    if uses.is_none() {
        return Ok(RemoveDomain { id });
    }
    Err(Refusal::InUse { domain: name, uses }.into())
}

fn add_host_name(
    domain: DomainName,
    host_name: DomainName,
    rules: &Rules,
    prepare: &Prepare<'_>,
) -> Result<AddHostName, DirectoryError> {
    let id = hosted_or_refused(prepare, &domain)?;
    if !host_name.is_below(&domain) {
        return Err(Refusal::OutsideDomain { domain, host_name }.into());
    }
    if let Some(holder) = holder(prepare, &host_name)? {
        return Err(Refusal::HostNameTaken { host_name, holder }.into());
    }
    if derived_names(&host_name, rules, prepare)?
        .get(&host_name)
        .is_some()
    {
        return Err(Refusal::HostNameDerived { host_name }.into());
    }
    let count: Option<i64> = prepare.query_optional(
        "SELECT count(*) FROM domain_host_names WHERE domain = ?1",
        [number(id)],
        |row| row.get(0),
    )?;
    let count = usize::try_from(count.unwrap_or_default()).unwrap_or(usize::MAX);
    if count >= CLIENT_HOST_NAMES_MAX {
        return Err(Refusal::TooManyHostNames { domain }.into());
    }
    Ok(AddHostName {
        domain: id,
        name: host_name.as_str().to_owned(),
    })
}

/// The names of the server and those derived from each Hosted domain
/// `host_name` is below: no other can give that name.
fn derived_names(
    host_name: &DomainName,
    rules: &Rules,
    prepare: &Prepare<'_>,
) -> Result<HostSet, DirectoryError> {
    let mut hosts = rules.server.clone();
    let mut rest = host_name.as_str();
    while let Some((_, parent)) = rest.split_once('.') {
        rest = parent;
        let Ok(parent) = DomainName::parse(parent) else {
            break;
        };
        if hosted(prepare, &parent)?.is_some() {
            derive(&mut hosts, &parent)?;
        }
    }
    Ok(hosts)
}

fn remove_host_name(
    domain: DomainName,
    host_name: DomainName,
    prepare: &Prepare<'_>,
) -> Result<RemoveHostName, DirectoryError> {
    hosted_or_refused(prepare, &domain)?;
    if holder(prepare, &host_name)?.as_deref() != Some(domain.as_str()) {
        return Err(Refusal::NoSuchHostName { domain, host_name }.into());
    }
    Ok(RemoveHostName {
        name: host_name.as_str().to_owned(),
    })
}

/// The op family of the directory.
pub struct DirectoryFamily;

impl OpFamily for DirectoryFamily {
    const ID: FamilyId = FamilyId::DIRECTORY;
    const VARIANTS: &'static [Variant] = &[
        Variant {
            number: 1,
            name: "CreateDomain",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 2,
            name: "RemoveDomain",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 3,
            name: "AddHostName",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 4,
            name: "RemoveHostName",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
    ];
    const TABLES: &'static [Table] = &[
        Table {
            name: DOMAINS,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE domains (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         name TEXT NOT NULL UNIQUE
                     ) STRICT;",
            keyed_hash: None,
        },
        Table {
            name: HOST_NAMES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE domain_host_names (
                         name TEXT PRIMARY KEY,
                         domain INTEGER NOT NULL
                     ) STRICT, WITHOUT ROWID;
                     CREATE INDEX domain_host_names_domain
                         ON domain_host_names (domain);",
            keyed_hash: None,
        },
    ];
    // The names a server serves, which the DNS publishes: not about a
    // person.
    const LIFECYCLE: &'static [TableLifecycle] = &[
        TableLifecycle {
            table: DOMAINS,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
        TableLifecycle {
            table: HOST_NAMES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
    ];

    type Op = DirectoryOp;
    type Error = DirectoryError;

    fn variant(op: &DirectoryOp) -> u16 {
        match &op.0 {
            Stage::Asked { change, .. } => match change {
                Change::CreateDomain(_) => 1,
                Change::RemoveDomain(_) => 2,
                Change::AddHostName { .. } => 3,
                Change::RemoveHostName { .. } => 4,
            },
            Stage::Prepared(prepared) => match prepared {
                Prepared::CreateDomain(_) => 1,
                Prepared::RemoveDomain(_) => 2,
                Prepared::AddHostName(_) => 3,
                Prepared::RemoveHostName(_) => 4,
            },
        }
    }

    fn encode(op: &DirectoryOp) -> Result<Vec<u8>, CodecError> {
        match &op.0 {
            Stage::Asked { .. } => encode_payload(&Unprepared),
            Stage::Prepared(prepared) => match prepared {
                Prepared::CreateDomain(payload) => encode_payload(payload),
                Prepared::RemoveDomain(payload) => encode_payload(payload),
                Prepared::AddHostName(payload) => encode_payload(payload),
                Prepared::RemoveHostName(payload) => encode_payload(payload),
            },
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<DirectoryOp, CodecError> {
        let prepared = match (variant, version) {
            (1, 1) => decode_payload(payload).map(Prepared::CreateDomain),
            (2, 1) => decode_payload(payload).map(Prepared::RemoveDomain),
            (3, 1) => decode_payload(payload).map(Prepared::AddHostName),
            (4, 1) => decode_payload(payload).map(Prepared::RemoveHostName),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        };
        prepared.map(|prepared| DirectoryOp(Stage::Prepared(prepared)))
    }

    fn prepare(op: DirectoryOp, prepare: &mut Prepare<'_>) -> Result<DirectoryOp, DirectoryError> {
        let Stage::Asked { change, rules } = op.0 else {
            return Err(DirectoryError::MadeAlready);
        };
        let prepared = match change {
            Change::CreateDomain(name) => {
                Prepared::CreateDomain(create_domain(name, &rules, prepare)?)
            }
            Change::RemoveDomain(name) => {
                Prepared::RemoveDomain(remove_domain(name, &rules, prepare)?)
            }
            Change::AddHostName { domain, host_name } => {
                Prepared::AddHostName(add_host_name(domain, host_name, &rules, prepare)?)
            }
            Change::RemoveHostName { domain, host_name } => {
                Prepared::RemoveHostName(remove_host_name(domain, host_name, prepare)?)
            }
        };
        Ok(DirectoryOp(Stage::Prepared(prepared)))
    }

    fn apply(op: &DirectoryOp, tx: &Tx<'_>) -> Result<(), DirectoryError> {
        let Stage::Prepared(prepared) = &op.0 else {
            return Err(DirectoryError::NotPrepared);
        };
        match prepared {
            Prepared::CreateDomain(CreateDomain { id, name }) => {
                tx.execute(
                    "INSERT INTO domains (id, name) VALUES (?1, ?2)",
                    (number(*id), name),
                )?;
            }
            Prepared::RemoveDomain(RemoveDomain { id }) => {
                tx.execute(
                    "DELETE FROM domain_host_names WHERE domain = ?1",
                    [number(*id)],
                )?;
                tx.execute("DELETE FROM domains WHERE id = ?1", [number(*id)])?;
            }
            Prepared::AddHostName(AddHostName { domain, name }) => {
                tx.execute(
                    "INSERT INTO domain_host_names (name, domain) VALUES (?1, ?2)",
                    (name, number(*domain)),
                )?;
            }
            Prepared::RemoveHostName(RemoveHostName { name }) => {
                tx.execute("DELETE FROM domain_host_names WHERE name = ?1", [name])?;
            }
        }
        Ok(())
    }

    fn golden_samples() -> Vec<DirectoryOp> {
        let id = DomainId::from_allocated(std::num::NonZeroU64::MIN);
        [
            Prepared::CreateDomain(CreateDomain {
                id,
                name: "example.org".to_owned(),
            }),
            Prepared::RemoveDomain(RemoveDomain { id }),
            Prepared::AddHostName(AddHostName {
                domain: id,
                name: "imap.example.org".to_owned(),
            }),
            Prepared::RemoveHostName(RemoveHostName {
                name: "imap.example.org".to_owned(),
            }),
        ]
        .map(|prepared| DirectoryOp(Stage::Prepared(prepared)))
        .into()
    }
}

/// What a change that was not prepared encodes to: nothing, an error.
struct Unprepared;

impl Serialize for Unprepared {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom(DirectoryError::NotPrepared))
    }
}
