//! The Aliases and the Catch-all of each Hosted domain: how a change of them
//! is decided on a snapshot, its ops and the tables.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, Target};
use tabellarius_store::{
    CodecError, DatabaseKind, DatabaseName, Prepare, Store, StoreError, Table, TableLifecycle, Tx,
    TxError, decode_payload, encode_payload,
};
use tabellarius_types::address::Address;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AliasId, AllocatedId, DomainId};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, LifecycleEvent, OpLogResidue, PersonalData,
    ResidueBound, Retention,
};
use tabellarius_types::limits::ALIAS_TARGETS_MAX;

use crate::accounts::{
    AccountState, LAST_ALLOCATED, LISTED, account_number, check_open, counted, free, state_of,
};
use crate::ops::{Change, DirectoryError, Refusal, Uses, hosted_or_refused, number};
use crate::snapshot::{Alias, Contents, Snapshot};

const ALIASES: &str = "aliases";
const TARGETS: &str = "alias_targets";
const CATCH_ALLS: &str = "domain_catch_alls";

/// A change of one Alias somebody asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AliasChange {
    /// Makes it lead to one more account.
    AddTarget(Address),
    /// Makes it lead to one account less, which is not the last.
    RemoveTarget(Address),
    /// Deletes it. Its address goes to a new holder once no account may send
    /// as it.
    Delete,
}

/// An account with the address it was found by.
type Named = (AccountId, Address);

/// A change about an Alias or a Catch-all, with what the snapshot it was
/// decided on says, as [`accounts::Asked`](crate::accounts::Asked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    Create {
        /// The id the Alias gets.
        alias: AliasId,
        address: Address,
        targets: Vec<Named>,
    },
    AddTarget {
        alias: AliasId,
        address: Address,
        target: Named,
    },
    RemoveTarget {
        alias: AliasId,
        address: Address,
        target: Named,
    },
    Delete {
        alias: AliasId,
        address: Address,
        /// The accounts it leads to.
        targets: BTreeSet<AccountId>,
    },
    SetCatchAll {
        domain: DomainName,
        account: Named,
        /// The account that is the Catch-all before.
        before: Option<AccountId>,
    },
    ClearCatchAll {
        domain: DomainName,
        before: AccountId,
    },
}

/// The account whose address is `address`, for a target or a Catch-all.
fn account_named(snapshot: &Snapshot, address: Address) -> Result<Named, Refusal> {
    if let Some((account, _)) = snapshot.account_at(&address) {
        return Ok((account, address));
    }
    if snapshot.alias_at(&address).is_some() {
        return Err(Refusal::NotAnAccount { address });
    }
    Err(Refusal::NoSuchAccount { address })
}

/// The account `address` names as the target of an Alias.
fn target(snapshot: &Snapshot, address: Address) -> Result<Named, Refusal> {
    if snapshot.domains().contains_key(address.domain()) {
        account_named(snapshot, address)
    } else {
        Err(Refusal::ExternalTarget { address })
    }
}

/// What the creation of the Alias `alias` at `address` takes, `targets`
/// being the addresses of the accounts it leads to.
pub(crate) fn create(
    before: &Snapshot,
    alias: AliasId,
    address: Address,
    targets: Vec<Address>,
) -> Result<Change, Refusal> {
    if targets.is_empty() {
        return Err(Refusal::NoTarget);
    }
    if targets.len() > ALIAS_TARGETS_MAX {
        return Err(Refusal::TooManyTargets);
    }
    let mut named = BTreeSet::new();
    if let Some(twice) = targets.iter().find(|&target| !named.insert(target)) {
        return Err(Refusal::TargetNamedTwice {
            target: twice.clone(),
        });
    }
    let targets = targets.into_iter().map(|address| target(before, address));
    Ok(Change::Alias(Asked::Create {
        alias,
        address,
        targets: targets.collect::<Result<_, _>>()?,
    }))
}

/// What `change` to the Alias at `address` takes.
pub(crate) fn change(
    before: &Snapshot,
    address: Address,
    change: AliasChange,
) -> Result<Vec<Change>, Refusal> {
    let Some((id, alias)) = before.alias_at(&address) else {
        return Err(Refusal::NoSuchAlias { address });
    };
    let asked = match change {
        AliasChange::AddTarget(account) => Asked::AddTarget {
            alias: id,
            address,
            target: target(before, account)?,
        },
        AliasChange::RemoveTarget(target) => match before.account_at(&target) {
            Some((account, _)) => Asked::RemoveTarget {
                alias: id,
                address,
                target: (account, target),
            },
            None => return Err(Refusal::NotTarget { address, target }),
        },
        AliasChange::Delete => Asked::Delete {
            alias: id,
            address,
            targets: alias.targets.clone(),
        },
    };
    Ok(vec![Change::Alias(asked)])
}

/// What making the account at `address` the Catch-all of `domain` takes:
/// nothing when it is already.
pub(crate) fn set_catch_all(
    snapshot: &Snapshot,
    domain: DomainName,
    address: Address,
) -> Result<Vec<Change>, Refusal> {
    let account = account_named(snapshot, address)?;
    let before = snapshot.catch_all(&domain);
    let serves = before.filter(|(_, account)| account.state() != AccountState::Closed);
    if serves.is_some_and(|(id, _)| id == account.0) {
        return Ok(Vec::new());
    }
    Ok(vec![Change::Alias(Asked::SetCatchAll {
        account,
        before: before.map(|(id, _)| id),
        domain,
    })])
}

/// What taking the Catch-all of `domain` away takes: nothing when it has
/// none.
pub(crate) fn clear_catch_all(
    snapshot: &Snapshot,
    domain: DomainName,
) -> Result<Vec<Change>, Refusal> {
    if !snapshot.domains().contains_key(&domain) {
        return Err(Refusal::NotHosted { domain });
    }
    let before = snapshot.catch_all(&domain);
    Ok(before
        .map(|(before, _)| Change::Alias(Asked::ClearCatchAll { domain, before }))
        .into_iter()
        .collect())
}

impl Asked {
    /// Makes the change in `contents`.
    pub(crate) fn make(&self, contents: &mut Contents) {
        match self {
            Asked::Create {
                alias,
                address,
                targets,
            } => {
                let alias_made = Alias {
                    address: address.clone(),
                    targets: targets.iter().map(|(account, _)| *account).collect(),
                };
                contents.aliases.insert(*alias, alias_made);
            }
            Asked::AddTarget { alias, target, .. } => {
                if let Some(alias) = contents.aliases.get_mut(alias) {
                    alias.targets.insert(target.0);
                }
            }
            Asked::RemoveTarget { alias, target, .. } => {
                if let Some(alias) = contents.aliases.get_mut(alias) {
                    alias.targets.remove(&target.0);
                }
            }
            Asked::Delete { alias, .. } => {
                contents.aliases.remove(alias);
            }
            Asked::SetCatchAll {
                domain, account, ..
            } => {
                contents.catch_alls.insert(domain.clone(), account.0);
            }
            Asked::ClearCatchAll { domain, .. } => {
                contents.catch_alls.remove(domain);
            }
        }
    }

    /// What the audit log says of the change.
    pub(crate) fn audited(&self) -> (Action, Target) {
        let of_domain = |domain: &DomainName| Target::Domain(domain.to_string());
        match self {
            Asked::Create { alias, targets, .. } => {
                let accounts = targets.iter().map(|(account, _)| *account).collect();
                (Action::AliasCreate { accounts }, Target::Alias(*alias))
            }
            Asked::AddTarget { alias, target, .. } => {
                let account = target.0;
                (Action::AliasTargetAdd { account }, Target::Alias(*alias))
            }
            Asked::RemoveTarget { alias, target, .. } => {
                let account = target.0;
                (Action::AliasTargetRemove { account }, Target::Alias(*alias))
            }
            Asked::Delete { alias, targets, .. } => {
                let accounts = targets.iter().copied().collect();
                (Action::AliasDelete { accounts }, Target::Alias(*alias))
            }
            Asked::SetCatchAll {
                domain,
                account,
                before,
            } => {
                let (old, new) = (*before, account.0);
                (Action::DomainCatchAllSet { old, new }, of_domain(domain))
            }
            Asked::ClearCatchAll { domain, before } => {
                let old = *before;
                (Action::DomainCatchAllClear { old }, of_domain(domain))
            }
        }
    }

    /// The Alias it deletes.
    pub(crate) const fn deleted(&self) -> Option<AliasId> {
        match self {
            Asked::Delete { alias, .. } => Some(*alias),
            _ => None,
        }
    }

    /// The number of the variant it is logged as.
    pub(crate) const fn variant(&self) -> u16 {
        match self {
            Asked::Create { .. } => 20,
            Asked::AddTarget { .. } => 21,
            Asked::RemoveTarget { .. } => 22,
            Asked::Delete { .. } => 23,
            Asked::SetCatchAll { .. } => 24,
            Asked::ClearCatchAll { .. } => 25,
        }
    }
}

/// What an Alias leads to, as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum AliasTarget {
    /// An account, whatever its address becomes.
    Account(AccountId),
    /// An address of another server. Nothing makes one yet: the server could
    /// not forward to it.
    External(String),
}

impl AliasTarget {
    /// The columns `account` and `external_address` of it.
    fn columns(&self) -> (Option<i64>, Option<&str>) {
        match self {
            AliasTarget::Account(account) => (Some(account_number(*account)), None),
            AliasTarget::External(address) => (None, Some(address)),
        }
    }
}

/// A change about an Alias or a Catch-all as logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Logged {
    CreateAlias(CreateAlias),
    AddAliasTarget(OfTarget),
    RemoveAliasTarget(OfTarget),
    DeleteAlias(DeleteAlias),
    SetCatchAll(SetCatchAll),
    ClearCatchAll(ClearCatchAll),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CreateAlias {
    pub(crate) id: AliasId,
    pub(crate) domain: DomainId,
    pub(crate) local_part: String,
    pub(crate) targets: Vec<AliasTarget>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OfTarget {
    pub(crate) alias: AliasId,
    pub(crate) target: AliasTarget,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeleteAlias {
    id: AliasId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SetCatchAll {
    domain: DomainId,
    account: AccountId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClearCatchAll {
    domain: DomainId,
}

fn alias_number(id: AliasId) -> i64 {
    id.allocated().get().cast_signed()
}

/// The Alias id `number` is, when it is one.
pub(crate) fn alias_id(number: i64) -> Option<AliasId> {
    u64::try_from(number)
        .ok()
        .and_then(NonZeroU64::new)
        .map(AliasId::from_allocated)
}

/// The id of the next Alias. The writer refuses to create it with another
/// ([`DirectoryError::Outdated`]).
pub(crate) async fn next_alias(store: &Store) -> Result<AliasId, StoreError> {
    let last: i64 = store
        .read(DatabaseName::Global, |connection| {
            connection.query_row(LAST_ALLOCATED, [ALIASES], |row| row.get(0))
        })
        .await?;
    // Past the last id, the allocation in the writer says there is none.
    let last = u64::try_from(last).unwrap_or(0);
    Ok(AliasId::from_allocated(
        NonZeroU64::MIN.saturating_add(last),
    ))
}

/// The Alias whose address is `address`.
pub(crate) fn holder(prepare: &Prepare<'_>, address: &Address) -> Result<Option<i64>, TxError> {
    prepare.query_optional(
        "SELECT aliases.id FROM aliases JOIN domains ON domains.id = aliases.domain
         WHERE domains.name = ?1 AND aliases.local_part = ?2",
        (address.domain().as_str(), address.local_part()),
        |row| row.get(0),
    )
}

/// Checks that `address` is the one of `alias`.
fn check_alias(
    prepare: &Prepare<'_>,
    alias: AliasId,
    address: &Address,
) -> Result<(), DirectoryError> {
    match holder(prepare, address)? {
        None => Err(Refusal::NoSuchAlias {
            address: address.clone(),
        }
        .into()),
        Some(id) if id == alias_number(alias) => Ok(()),
        Some(_) => Err(DirectoryError::Outdated),
    }
}

fn count_targets(prepare: &Prepare<'_>, alias: AliasId) -> Result<usize, TxError> {
    let count = prepare.query_optional(
        "SELECT count(*) FROM alias_targets WHERE alias = ?1",
        [alias_number(alias)],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(usize::try_from(count.unwrap_or_default()).unwrap_or(usize::MAX))
}

fn leads_to(prepare: &Prepare<'_>, alias: AliasId, account: AccountId) -> Result<bool, TxError> {
    let found = prepare.query_optional(
        "SELECT 1 FROM alias_targets WHERE alias = ?1 AND account = ?2",
        (alias_number(alias), account_number(account)),
        |_| Ok(()),
    )?;
    Ok(found.is_some())
}

/// The id of `domain`, whose Catch-all must be `before`.
fn check_catch_all(
    prepare: &Prepare<'_>,
    domain: &DomainName,
    before: Option<AccountId>,
) -> Result<DomainId, DirectoryError> {
    let id = hosted_or_refused(prepare, domain)?;
    let stored: Option<i64> = prepare.query_optional(
        "SELECT account FROM domain_catch_alls WHERE domain = ?1",
        [number(id)],
        |row| row.get(0),
    )?;
    if stored == before.map(account_number) {
        Ok(id)
    } else {
        Err(DirectoryError::Outdated)
    }
}

pub(crate) fn prepare(asked: Asked, prepare: &mut Prepare<'_>) -> Result<Logged, DirectoryError> {
    let check_target = |prepare: &Prepare<'_>, (account, address): &Named| {
        check_open(prepare, *account, address, "a target of an Alias")
    };
    Ok(match asked {
        Asked::Create {
            alias,
            address,
            targets,
        } => {
            let domain = free(prepare, &address)?;
            for target in &targets {
                check_target(prepare, target)?;
            }
            if prepare.allocate::<AliasId>(ALIASES)? != alias {
                return Err(DirectoryError::Outdated);
            }
            Logged::CreateAlias(CreateAlias {
                id: alias,
                domain,
                local_part: address.local_part().to_owned(),
                targets: targets
                    .into_iter()
                    .map(|(account, _)| AliasTarget::Account(account))
                    .collect(),
            })
        }
        Asked::AddTarget {
            alias,
            address,
            target,
        } => {
            check_alias(prepare, alias, &address)?;
            check_target(prepare, &target)?;
            let (account, target) = target;
            if leads_to(prepare, alias, account)? {
                return Err(Refusal::AlreadyTarget { address, target }.into());
            }
            if count_targets(prepare, alias)? >= ALIAS_TARGETS_MAX {
                return Err(Refusal::TooManyTargets.into());
            }
            Logged::AddAliasTarget(OfTarget {
                alias,
                target: AliasTarget::Account(account),
            })
        }
        Asked::RemoveTarget {
            alias,
            address,
            target: (account, target),
        } => {
            check_alias(prepare, alias, &address)?;
            state_of(prepare, account, &target)?;
            if !leads_to(prepare, alias, account)? {
                return Err(Refusal::NotTarget { address, target }.into());
            }
            if count_targets(prepare, alias)? == 1 {
                return Err(Refusal::LastTarget { address, target }.into());
            }
            Logged::RemoveAliasTarget(OfTarget {
                alias,
                target: AliasTarget::Account(account),
            })
        }
        Asked::Delete {
            alias,
            address,
            targets,
        } => {
            check_alias(prepare, alias, &address)?;
            let stored = prepare.query_rows(
                "SELECT account FROM alias_targets WHERE alias = ?1 ORDER BY account",
                [alias_number(alias)],
                |row| row.get::<_, Option<i64>>(0),
            )?;
            if !stored.into_iter().eq(targets
                .into_iter()
                .map(|account| Some(account_number(account))))
            {
                return Err(DirectoryError::Outdated);
            }
            Logged::DeleteAlias(DeleteAlias { id: alias })
        }
        Asked::SetCatchAll {
            domain,
            account: (account, address),
            before,
        } => {
            let domain = check_catch_all(prepare, &domain, before)?;
            check_open(prepare, account, &address, "a Catch-all")?;
            Logged::SetCatchAll(SetCatchAll { domain, account })
        }
        Asked::ClearCatchAll { domain, before } => {
            let domain = check_catch_all(prepare, &domain, Some(before))?;
            Logged::ClearCatchAll(ClearCatchAll { domain })
        }
    })
}

/// What uses the domain `domain` in the tables here. Its own Catch-all is
/// none: it goes with the domain. An account of the domain that others lead
/// to holds it back by itself; it is listed so that all there is to undo
/// shows at once.
pub(crate) fn uses(prepare: &Prepare<'_>, domain: DomainId) -> Result<Uses, TxError> {
    let mut uses = Uses::default();
    for (count, list) in [
        (
            "SELECT count(*) FROM aliases WHERE domain = ?1",
            "SELECT 'the Alias ' || aliases.local_part || '@' || domains.name
             FROM aliases JOIN domains ON domains.id = aliases.domain
             WHERE aliases.domain = ?1 ORDER BY aliases.local_part LIMIT ?2",
        ),
        (
            "SELECT count(*) FROM alias_targets
             JOIN accounts ON accounts.id = alias_targets.account
             JOIN aliases ON aliases.id = alias_targets.alias
             WHERE accounts.domain = ?1 AND aliases.domain <> ?1",
            "SELECT 'the target ' || accounts.local_part || '@' || domains.name
                 || ' of the Alias ' || aliases.local_part || '@' || of_alias.name
             FROM alias_targets
             JOIN accounts ON accounts.id = alias_targets.account
             JOIN domains ON domains.id = accounts.domain
             JOIN aliases ON aliases.id = alias_targets.alias
             JOIN domains AS of_alias ON of_alias.id = aliases.domain
             WHERE accounts.domain = ?1 AND aliases.domain <> ?1
             ORDER BY of_alias.name, aliases.local_part, accounts.local_part LIMIT ?2",
        ),
        (
            "SELECT count(*) FROM domain_catch_alls
             JOIN accounts ON accounts.id = domain_catch_alls.account
             WHERE accounts.domain = ?1 AND domain_catch_alls.domain <> ?1",
            "SELECT 'the Catch-all ' || accounts.local_part || '@' || domains.name
                 || ' of ' || of_domain.name
             FROM domain_catch_alls
             JOIN accounts ON accounts.id = domain_catch_alls.account
             JOIN domains ON domains.id = accounts.domain
             JOIN domains AS of_domain ON of_domain.id = domain_catch_alls.domain
             WHERE accounts.domain = ?1 AND domain_catch_alls.domain <> ?1
             ORDER BY of_domain.name LIMIT ?2",
        ),
    ] {
        let count = prepare.query_optional(count, [number(domain)], |row| row.get(0))?;
        let texts = prepare.query_rows(list, (number(domain), LISTED), |row| row.get(0))?;
        uses.add(counted(count, texts));
    }
    Ok(uses)
}

/// Takes the Catch-all of `domain` away, which is being removed.
pub(crate) fn forget_catch_all(tx: &Tx<'_>, domain: DomainId) -> Result<(), TxError> {
    tx.execute(
        "DELETE FROM domain_catch_alls WHERE domain = ?1",
        [number(domain)],
    )?;
    Ok(())
}

fn add_target(tx: &Tx<'_>, alias: AliasId, target: &AliasTarget) -> Result<(), TxError> {
    let (account, external_address) = target.columns();
    tx.execute(
        "INSERT INTO alias_targets (alias, account, external_address) VALUES (?1, ?2, ?3)",
        (alias_number(alias), account, external_address),
    )?;
    Ok(())
}

impl Logged {
    pub(crate) const fn variant(&self) -> u16 {
        match self {
            Logged::CreateAlias(_) => 20,
            Logged::AddAliasTarget(_) => 21,
            Logged::RemoveAliasTarget(_) => 22,
            Logged::DeleteAlias(_) => 23,
            Logged::SetCatchAll(_) => 24,
            Logged::ClearCatchAll(_) => 25,
        }
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            Logged::CreateAlias(payload) => encode_payload(payload),
            Logged::AddAliasTarget(payload) | Logged::RemoveAliasTarget(payload) => {
                encode_payload(payload)
            }
            Logged::DeleteAlias(payload) => encode_payload(payload),
            Logged::SetCatchAll(payload) => encode_payload(payload),
            Logged::ClearCatchAll(payload) => encode_payload(payload),
        }
    }

    pub(crate) fn decode(variant: u16, version: u16, payload: &[u8]) -> Result<Self, CodecError> {
        match (variant, version) {
            (20, 1) => decode_payload(payload).map(Logged::CreateAlias),
            (21, 1) => decode_payload(payload).map(Logged::AddAliasTarget),
            (22, 1) => decode_payload(payload).map(Logged::RemoveAliasTarget),
            (23, 1) => decode_payload(payload).map(Logged::DeleteAlias),
            (24, 1) => decode_payload(payload).map(Logged::SetCatchAll),
            (25, 1) => decode_payload(payload).map(Logged::ClearCatchAll),
            _ => Err(CodecError::UnknownVariant { variant, version }),
        }
    }

    pub(crate) fn apply(&self, tx: &Tx<'_>) -> Result<(), TxError> {
        match self {
            Logged::CreateAlias(CreateAlias {
                id,
                domain,
                local_part,
                targets,
            }) => {
                tx.execute(
                    "INSERT INTO aliases (id, domain, local_part) VALUES (?1, ?2, ?3)",
                    (alias_number(*id), number(*domain), local_part),
                )?;
                for target in targets {
                    add_target(tx, *id, target)?;
                }
            }
            Logged::AddAliasTarget(OfTarget { alias, target }) => add_target(tx, *alias, target)?,
            Logged::RemoveAliasTarget(OfTarget { alias, target }) => {
                let (account, external_address) = target.columns();
                tx.execute(
                    "DELETE FROM alias_targets
                     WHERE alias = ?1 AND account IS ?2 AND external_address IS ?3",
                    (alias_number(*alias), account, external_address),
                )?;
            }
            Logged::DeleteAlias(DeleteAlias { id }) => {
                tx.execute(
                    "DELETE FROM alias_targets WHERE alias = ?1",
                    [alias_number(*id)],
                )?;
                tx.execute("DELETE FROM aliases WHERE id = ?1", [alias_number(*id)])?;
            }
            Logged::SetCatchAll(SetCatchAll { domain, account }) => {
                tx.execute(
                    "INSERT INTO domain_catch_alls (domain, account) VALUES (?1, ?2)
                     ON CONFLICT (domain) DO UPDATE SET account = excluded.account",
                    (number(*domain), account_number(*account)),
                )?;
            }
            Logged::ClearCatchAll(ClearCatchAll { domain }) => forget_catch_all(tx, *domain)?,
        }
        Ok(())
    }

    /// One of each, for the golden fixtures. A target is of either kind.
    pub(crate) fn samples() -> Vec<Self> {
        let id = AliasId::from_allocated(NonZeroU64::MIN);
        let domain = DomainId::from_allocated(NonZeroU64::MIN);
        let account = AccountId::from_allocated(NonZeroU64::MIN);
        let of_target = || OfTarget {
            alias: id,
            target: AliasTarget::Account(account),
        };
        vec![
            Logged::CreateAlias(CreateAlias {
                id,
                domain,
                local_part: "team".to_owned(),
                targets: vec![
                    AliasTarget::Account(account),
                    AliasTarget::External("user01@example.net".to_owned()),
                ],
            }),
            Logged::AddAliasTarget(of_target()),
            Logged::RemoveAliasTarget(of_target()),
            Logged::DeleteAlias(DeleteAlias { id }),
            Logged::SetCatchAll(SetCatchAll { domain, account }),
            Logged::ClearCatchAll(ClearCatchAll { domain }),
        ]
    }
}

/// The Aliases. No id is given twice, so a pseudonym of one in the audit log
/// is never that of another.
pub(crate) const ALIASES_TABLE: Table = Table {
    name: ALIASES,
    database: DatabaseKind::Global,
    schema: "CREATE TABLE aliases (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 domain INTEGER NOT NULL,
                 local_part TEXT NOT NULL,
                 UNIQUE (domain, local_part)
             ) STRICT;",
    keyed_hash: None,
};

/// What each Alias leads to: an account by its id, so that a rename keeps
/// it, or an address of another server.
pub(crate) const TARGETS_TABLE: Table = Table {
    name: TARGETS,
    database: DatabaseKind::Global,
    schema: "CREATE TABLE alias_targets (
                 alias INTEGER NOT NULL,
                 account INTEGER,
                 external_address TEXT,
                 CHECK ((account IS NULL) <> (external_address IS NULL)),
                 UNIQUE (alias, account),
                 UNIQUE (alias, external_address)
             ) STRICT;
             CREATE INDEX alias_targets_account ON alias_targets (account);",
    keyed_hash: None,
};

pub(crate) const CATCH_ALLS_TABLE: Table = Table {
    name: CATCH_ALLS,
    database: DatabaseKind::Global,
    schema: "CREATE TABLE domain_catch_alls (
                 domain INTEGER PRIMARY KEY,
                 account INTEGER NOT NULL
             ) STRICT;
             CREATE INDEX domain_catch_alls_account ON domain_catch_alls (account);",
    keyed_hash: None,
};

const fn lifecycle(
    table: &'static str,
    retention: Retention,
    deletion: &'static [DeletionHook],
    residue: &'static str,
) -> TableLifecycle {
    TableLifecycle {
        table,
        database: DatabaseKind::Global,
        class: LifecycleClass::OpLogged,
        lifecycle: Lifecycle {
            personal_data: PersonalData::Identity,
            retention,
            deletion,
        },
        residue: Some(OpLogResidue {
            what: residue,
            bounded_by: &ResidueBound::REQUIRED,
        }),
    }
}

pub(crate) const ALIASES_LIFECYCLE: TableLifecycle = lifecycle(
    ALIASES,
    Retention::UntilEvent(LifecycleEvent::AliasDeleted),
    &[DeletionHook::OwningOp],
    "the op that created a deleted Alias, with its id, its local part and the ids of the accounts it led to",
);

pub(crate) const TARGETS_LIFECYCLE: TableLifecycle = lifecycle(
    TARGETS,
    Retention::UntilEvent(LifecycleEvent::AliasDeleted),
    &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
    "the ops that made an Alias lead to an account or no longer do so, with the ids of both",
);

pub(crate) const CATCH_ALLS_LIFECYCLE: TableLifecycle = lifecycle(
    CATCH_ALLS,
    Retention::WhileAccountExists,
    &[DeletionHook::OwningOp, DeletionHook::AccountDestruction],
    "the ops that made an account the Catch-all of a domain, with its id",
);
