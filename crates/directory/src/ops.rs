//! The op family of the directory, and the ops and tables of the Hosted
//! domains.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    CodecError, DatabaseKind, OpFamily, Prepare, StorageEffect, Table, TableLifecycle, Tx, TxError,
    Variant, decode_payload, encode_payload,
};
use tabellarius_types::address::Address;
use tabellarius_types::family::FamilyId;
use tabellarius_types::host::{DomainName, HostSet, InvalidDomainName};
use tabellarius_types::id::{AllocatedId, DomainId};
use tabellarius_types::lifecycle::{Lifecycle, LifecycleClass};
use tabellarius_types::limits::{
    ACCOUNT_QUOTA_MAX_BYTES, ALIAS_TARGETS_MAX, CLIENT_HOST_NAMES_MAX, DOMAIN_USES_LISTED_MAX,
    SEND_AS_GRANTS_MAX,
};
use tabellarius_types::mta_sts::MtaStsMode;
use tabellarius_types::shadow::{COPY_SUFFIX, unmarked};

use crate::accounts::{self, AccountState};
use crate::aliases;

const DOMAINS: &str = "domains";
const HOST_NAMES: &str = "domain_host_names";
const MTA_STS_MODES: &str = "domain_mta_sts";

/// Finds what uses a Hosted domain in the tables of the crate that declares
/// the hook. The writer runs it while it decides whether the domain goes, so
/// what it finds is what is committed: the op that starts to use a domain
/// checks, in its own `prepare`, that the domain is there.
pub type UsageHook = fn(&Prepare<'_>, DomainId, &DomainName) -> Result<Uses, TxError>;

/// What holds a change back, such as the uses of a Hosted domain that is to
/// be removed: of each kind how many, and a few of them in words. There may be
/// as many as the server has accounts, and the writer waits for the list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    /// In the order they are told in, none of them empty.
    kinds: Vec<UsesOfKind>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UsesOfKind {
    listed: Vec<String>,
    total: u64,
}

impl Uses {
    /// `total` uses of one kind, some of which `texts` describes to an
    /// Administrator. No more than [`DOMAIN_USES_LISTED_MAX`] are taken from
    /// it, whatever it holds: a hook counts its rows in SQL and reads no more
    /// than that.
    pub fn new(total: u64, texts: impl IntoIterator<Item = String>) -> Self {
        let listed: Vec<String> = texts.into_iter().take(DOMAIN_USES_LISTED_MAX).collect();
        let total = total.max(listed.len() as u64);
        let kind = (total > 0).then_some(UsesOfKind { listed, total });
        Self {
            kinds: kind.into_iter().collect(),
        }
    }

    /// Whether nothing uses the domain.
    pub const fn is_none(&self) -> bool {
        self.kinds.is_empty()
    }

    /// Counts `more` too, as other kinds than those so far.
    pub(crate) fn add(&mut self, more: Self) {
        self.kinds.extend(more.kinds);
    }

    /// How many of each kind to show: one of each, then one more of each in
    /// turn while fewer than [`DOMAIN_USES_LISTED_MAX`] are shown.
    fn shown(&self) -> Vec<usize> {
        let mut shown: Vec<usize> = self.kinds.iter().map(|_| 0).collect();
        let mut left = DOMAIN_USES_LISTED_MAX.max(self.kinds.len());
        for turn in 0..DOMAIN_USES_LISTED_MAX {
            for (shown, kind) in shown.iter_mut().zip(&self.kinds) {
                if left > 0 && turn < kind.listed.len() {
                    *shown += 1;
                    left -= 1;
                }
            }
        }
        shown
    }
}

impl fmt::Display for Uses {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, (kind, shown)) in self.kinds.iter().zip(self.shown()).enumerate() {
            if index > 0 {
                formatter.write_str(", ")?;
            }
            let listed = kind.listed.iter().take(shown).map(String::as_str);
            formatter.write_str(&listed.collect::<Vec<_>>().join(", "))?;
            let more = kind.total.saturating_sub(shown as u64);
            match (shown, more) {
                (0, _) => write!(formatter, "{more} that are not listed")?,
                (_, 0) => {}
                (_, _) => write!(formatter, " and {more} more")?,
            }
        }
        Ok(())
    }
}

/// Why a change of the directory is refused. The texts are for whoever asked
/// for the change: they hold addresses, so no log line nor entry does.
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
    /// The domain ends as the addresses of copies do.
    #[error("{domain} ends in {COPY_SUFFIX}, the mark of the copies of Shadow mode")]
    MarkOfCopies {
        /// It.
        domain: DomainName,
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
    /// The address is one every Hosted domain has.
    #[error("{address} is reserved: it leads to the postmaster account of its domain")]
    ReservedAddress {
        /// It.
        address: Address,
    },
    /// The address belongs to an account, a closed one included.
    #[error("{address} is the address of an account already, which is {state}")]
    AddressTaken {
        /// It.
        address: Address,
        /// The state of the account.
        state: AccountState,
    },
    /// No account has the address.
    #[error("no account has the address {address}")]
    NoSuchAccount {
        /// It.
        address: Address,
    },
    /// The state of the account leaves no room for the change.
    #[error("{address} is {state}, so it cannot be {refused_as}")]
    NotInState {
        /// The account.
        address: Address,
        /// Its state.
        state: AccountState,
        /// What it cannot be.
        refused_as: &'static str,
    },
    /// Accounts may send as the address, so nobody gets it.
    #[error(
        "{address} is an address to send as, granted to {granted_to}: revoke that first with `tabellarius admin account revoke-send-as`"
    )]
    AddressGranted {
        /// The address.
        address: Address,
        /// The accounts, by their addresses.
        granted_to: Uses,
    },
    /// The account is the postmaster account of domains another can serve.
    #[error(
        "{address} is the postmaster account of {domains}, which another account can be: name that one first with `tabellarius admin domain set-postmaster`"
    )]
    ServesDomains {
        /// The account.
        address: Address,
        /// The domains.
        domains: Uses,
    },
    /// The quota is above what an account can have.
    #[error("a quota has at most {ACCOUNT_QUOTA_MAX_BYTES} bytes")]
    QuotaTooLarge,
    /// The address to send as is the one of the account.
    #[error("{address} is the address of the account itself: it needs no Send-as grant for it")]
    OwnAddress {
        /// It.
        address: Address,
    },
    /// The account may send as the address already.
    #[error("{address} may send as {send_as} already")]
    GrantedAlready {
        /// The account.
        address: Address,
        /// The address to send as.
        send_as: Address,
    },
    /// The account was not granted the address.
    #[error("{address} has no Send-as grant for {send_as}")]
    NotGranted {
        /// The account.
        address: Address,
        /// The address to send as.
        send_as: Address,
    },
    /// The account has as many grants as it can.
    #[error("{address} has {SEND_AS_GRANTS_MAX} Send-as grants, the most an account can have")]
    TooManyGrants {
        /// The account.
        address: Address,
    },
    /// The address belongs to an Alias.
    #[error("{address} is the address of an Alias already")]
    AddressOfAlias {
        /// It.
        address: Address,
    },
    /// No Alias has the address.
    #[error("no Alias has the address {address}")]
    NoSuchAlias {
        /// It.
        address: Address,
    },
    /// The target of the Alias would be an address of another server.
    #[error(
        "{address} is in no Hosted domain: an Alias with a target outside the server comes with Forwarding and SRS, which this version does not have"
    )]
    ExternalTarget {
        /// The target.
        address: Address,
    },
    /// The address to lead mail to is the one of an Alias.
    #[error("{address} is an Alias, and mail is led to accounts only")]
    NotAnAccount {
        /// It.
        address: Address,
    },
    /// The Alias would have no target.
    #[error("an Alias has at least one target")]
    NoTarget,
    /// The Alias would have more targets than it can.
    #[error("an Alias has at most {ALIAS_TARGETS_MAX} targets")]
    TooManyTargets,
    /// The Alias would have one target twice.
    #[error("{target} is named twice: an Alias has each of its targets once")]
    TargetNamedTwice {
        /// The target.
        target: Address,
    },
    /// The Alias has the target already.
    #[error("{target} is a target of the Alias {address} already")]
    AlreadyTarget {
        /// The Alias.
        address: Address,
        /// The target.
        target: Address,
    },
    /// The Alias has no such target.
    #[error("{target} is not a target of the Alias {address}")]
    NotTarget {
        /// The Alias.
        address: Address,
        /// The target.
        target: Address,
    },
    /// The Alias would be left without a target.
    #[error(
        "{target} is the only target of the Alias {address}: delete the Alias with `tabellarius admin alias delete`"
    )]
    LastTarget {
        /// The Alias.
        address: Address,
        /// The target.
        target: Address,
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
    /// The tables are not as they were when the change was decided, so what
    /// would be published and audited is not what would be stored.
    #[error("the directory changed since the change was decided: ask for it again")]
    Outdated,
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
    Account(accounts::Asked),
    SetMtaStsMode {
        domain: DomainName,
        mode: MtaStsMode,
    },
    Alias(aliases::Asked),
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
    Account(accounts::Logged),
    SetMtaStsMode(SetMtaStsMode),
    Alias(aliases::Logged),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CreateDomain {
    id: DomainId,
    name: String,
}

/// Removes a domain, its client host names, the choice of its postmaster
/// account, the mode of its MTA-STS policy and its Catch-all.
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SetMtaStsMode {
    domain: DomainId,
    /// By its name in a policy.
    mode: String,
}

impl DirectoryOp {
    pub(crate) fn new(change: Change, rules: Arc<Rules>) -> Self {
        Self(Stage::Asked { change, rules })
    }
}

pub(crate) fn number(id: DomainId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The id of the Hosted domain `domain`.
fn hosted(prepare: &Prepare<'_>, domain: &DomainName) -> Result<Option<DomainId>, TxError> {
    let id = prepare.query_optional(
        "SELECT id FROM domains WHERE name = ?1",
        [domain.as_str()],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(id.and_then(id_of))
}

/// The id a row has as `number`.
pub(crate) fn id_of(number: i64) -> Option<DomainId> {
    let number = std::num::NonZeroU64::new(u64::try_from(number).ok()?)?;
    Some(DomainId::from_allocated(number))
}

/// Whether `id` is that of a Hosted domain, for the `prepare` of an op of
/// another crate about what belongs to it: a domain that is added again has
/// another id. No other op removes it before that one commits.
pub fn is_hosted_still(prepare: &Prepare<'_>, id: DomainId) -> Result<bool, TxError> {
    let found =
        prepare.query_optional("SELECT 1 FROM domains WHERE id = ?1", [number(id)], |_| {
            Ok(())
        })?;
    Ok(found.is_some())
}

/// Whether `domain` is a Hosted domain, for the `prepare` of an op of another
/// crate that starts to use it. No other op removes it before that one
/// commits.
pub fn is_hosted(prepare: &Prepare<'_>, domain: &DomainName) -> Result<bool, TxError> {
    Ok(hosted(prepare, domain)?.is_some())
}

pub(crate) fn hosted_or_refused(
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
    if unmarked(name.as_str()).is_some() {
        return Err(Refusal::MarkOfCopies { domain: name }.into());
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
    let mut uses = accounts::uses(prepare, id)?;
    uses.add(aliases::uses(prepare, id)?);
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
        Variant {
            number: 5,
            name: "CreateAccount",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 6,
            name: "SuspendAccount",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 7,
            name: "ResumeAccount",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 8,
            name: "CloseAccount",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 9,
            name: "ReopenAccount",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 10,
            name: "RenameAccount",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 11,
            name: "SetAccountQuota",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 12,
            name: "GrantSendAs",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 13,
            name: "RevokeSendAs",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 14,
            name: "SetPostmaster",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 15,
            name: "SetMtaStsMode",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 20,
            name: "CreateAlias",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 21,
            name: "AddAliasTarget",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 22,
            name: "RemoveAliasTarget",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 23,
            name: "DeleteAlias",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::DoesNotGrow,
            derived: &[],
        },
        Variant {
            number: 24,
            name: "SetCatchAll",
            version: 1,
            database: DatabaseKind::Global,
            storage: StorageEffect::Grows,
            derived: &[],
        },
        Variant {
            number: 25,
            name: "ClearCatchAll",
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
        accounts::ACCOUNTS_TABLE,
        accounts::SEND_AS_TABLE,
        accounts::POSTMASTERS_TABLE,
        accounts::UID_VALIDITY_TABLE,
        Table {
            name: MTA_STS_MODES,
            database: DatabaseKind::Global,
            schema: "CREATE TABLE domain_mta_sts (
                         domain INTEGER PRIMARY KEY,
                         mode TEXT NOT NULL
                     ) STRICT;",
            keyed_hash: None,
        },
        aliases::ALIASES_TABLE,
        aliases::TARGETS_TABLE,
        aliases::CATCH_ALLS_TABLE,
    ];
    // The names a server serves, which the DNS publishes, are not about a
    // person; the accounts and the Aliases are.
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
        accounts::ACCOUNTS_LIFECYCLE,
        accounts::SEND_AS_LIFECYCLE,
        accounts::POSTMASTERS_LIFECYCLE,
        accounts::UID_VALIDITY_LIFECYCLE,
        TableLifecycle {
            table: MTA_STS_MODES,
            database: DatabaseKind::Global,
            class: LifecycleClass::OpLogged,
            lifecycle: Lifecycle::NO_PERSONAL_DATA,
            residue: None,
        },
        aliases::ALIASES_LIFECYCLE,
        aliases::TARGETS_LIFECYCLE,
        aliases::CATCH_ALLS_LIFECYCLE,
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
                Change::Account(asked) => asked.variant(),
                Change::SetMtaStsMode { .. } => 15,
                Change::Alias(asked) => asked.variant(),
            },
            Stage::Prepared(prepared) => match prepared {
                Prepared::CreateDomain(_) => 1,
                Prepared::RemoveDomain(_) => 2,
                Prepared::AddHostName(_) => 3,
                Prepared::RemoveHostName(_) => 4,
                Prepared::Account(logged) => logged.variant(),
                Prepared::SetMtaStsMode(_) => 15,
                Prepared::Alias(logged) => logged.variant(),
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
                Prepared::Account(logged) => logged.encode(),
                Prepared::SetMtaStsMode(payload) => encode_payload(payload),
                Prepared::Alias(logged) => logged.encode(),
            },
        }
    }

    fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<DirectoryOp, CodecError> {
        let prepared = match (variant, version) {
            (1, 1) => decode_payload(payload).map(Prepared::CreateDomain),
            (2, 1) => decode_payload(payload).map(Prepared::RemoveDomain),
            (3, 1) => decode_payload(payload).map(Prepared::AddHostName),
            (4, 1) => decode_payload(payload).map(Prepared::RemoveHostName),
            (15, 1) => decode_payload(payload).map(Prepared::SetMtaStsMode),
            (20.., _) => aliases::Logged::decode(variant, version, payload).map(Prepared::Alias),
            _ => accounts::Logged::decode(variant, version, payload).map(Prepared::Account),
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
            Change::Account(asked) => Prepared::Account(accounts::prepare(asked, prepare)?),
            Change::SetMtaStsMode { domain, mode } => Prepared::SetMtaStsMode(SetMtaStsMode {
                domain: hosted_or_refused(prepare, &domain)?,
                mode: mode.name().to_owned(),
            }),
            Change::Alias(asked) => Prepared::Alias(aliases::prepare(asked, prepare)?),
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
                accounts::forget_postmaster(tx, *id)?;
                tx.execute(
                    "DELETE FROM domain_mta_sts WHERE domain = ?1",
                    [number(*id)],
                )?;
                aliases::forget_catch_all(tx, *id)?;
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
            Prepared::Account(logged) => logged.apply(tx)?,
            Prepared::SetMtaStsMode(SetMtaStsMode { domain, mode }) => {
                tx.execute(
                    "INSERT INTO domain_mta_sts (domain, mode) VALUES (?1, ?2)
                     ON CONFLICT (domain) DO UPDATE SET mode = excluded.mode",
                    (number(*domain), mode),
                )?;
            }
            Prepared::Alias(logged) => logged.apply(tx)?,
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
            Prepared::SetMtaStsMode(SetMtaStsMode {
                domain: id,
                mode: MtaStsMode::Enforce.name().to_owned(),
            }),
        ]
        .into_iter()
        .chain(
            accounts::Logged::samples()
                .into_iter()
                .map(Prepared::Account),
        )
        .chain(aliases::Logged::samples().into_iter().map(Prepared::Alias))
        .map(|prepared| DirectoryOp(Stage::Prepared(prepared)))
        .collect()
    }
}

/// What a change that was not prepared encodes to: nothing, an error.
struct Unprepared;

impl Serialize for Unprepared {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom(DirectoryError::NotPrepared))
    }
}
