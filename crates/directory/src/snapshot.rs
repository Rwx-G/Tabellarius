//! The Hosted domains and the accounts as they are at one moment.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tabellarius_types::address::Address;
use tabellarius_types::host::{DomainName, HostSet, InvalidDomainName};
use tabellarius_types::id::AccountId;

use crate::accounts::AccountState;
use crate::mta_sts::MtaStsMode;

/// The local parts every Hosted domain has, which nobody can take away
/// (RFC 5321, section 4.5.1; RFC 2142).
pub const RESERVED_LOCAL_PARTS: &[&str] = &["postmaster", "abuse"];

/// Whether `local_part` is one of the [`RESERVED_LOCAL_PARTS`], in any case.
pub(crate) fn is_reserved(local_part: &str) -> bool {
    RESERVED_LOCAL_PARTS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(local_part))
}

/// Each Hosted domain with its client host names.
pub(crate) type Domains = BTreeMap<DomainName, BTreeSet<DomainName>>;

/// The modes of the MTA-STS policies somebody chose, by Hosted domain.
pub(crate) type MtaStsModes = BTreeMap<DomainName, MtaStsMode>;

/// An account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Its primary address.
    pub address: Address,
    /// Whether it is suspended, or was when it was closed.
    pub(crate) suspended: bool,
    /// When it was closed (UTC Unix milliseconds); none unless it is.
    pub closed_at_unix_ms: Option<i64>,
    /// Its quota in bytes, if it has one.
    pub quota_bytes: Option<u64>,
    /// The addresses it may send as beside its own.
    pub send_as: BTreeSet<Address>,
}

impl Account {
    /// An account that was just created.
    pub(crate) const fn new(address: Address) -> Self {
        Self {
            address,
            suspended: false,
            closed_at_unix_ms: None,
            quota_bytes: None,
            send_as: BTreeSet::new(),
        }
    }

    /// Its state.
    pub const fn state(&self) -> AccountState {
        AccountState::new(self.suspended, self.closed_at_unix_ms.is_some())
    }
}

/// What the tables hold.
#[derive(Clone, Debug, Default)]
pub(crate) struct Contents {
    pub(crate) domains: Domains,
    /// The postmaster account of each Hosted domain that has one, closed or
    /// not.
    pub(crate) postmasters: BTreeMap<DomainName, AccountId>,
    pub(crate) accounts: BTreeMap<AccountId, Account>,
    pub(crate) mta_sts: MtaStsModes,
}

/// The Hosted domains, the accounts and the host set derived from the
/// domains. It never changes: a change makes another.
#[derive(Debug)]
pub struct Snapshot {
    contents: Contents,
    addresses: BTreeMap<Address, AccountId>,
    hosts: Arc<HostSet>,
}

/// What an address leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Its domain is not a Hosted domain.
    NotLocal,
    /// Its domain is a Hosted domain, which has no such address.
    Unknown,
    /// It is one of the [`RESERVED_LOCAL_PARTS`] of a Hosted domain.
    Reserved {
        /// The postmaster account of the domain. None when it has none that
        /// is not closed: mail to the address is then refused for now, not
        /// for good.
        target: Option<AccountId>,
    },
    /// It is the primary address of an account.
    Account {
        /// The account.
        id: AccountId,
        /// Its state: mail for a closed one is refused.
        state: AccountState,
    },
}

impl Resolution {
    /// Whether mail to the address is taken whatever it holds: a sender who
    /// was wrongly refused must be able to say so.
    pub const fn exempt_from_content_refusal(&self) -> bool {
        matches!(self, Resolution::Reserved { .. })
    }
}

impl Snapshot {
    /// The snapshot of `contents`, on a server whose own names are `server`.
    /// The error names the domain a derived name of which breaks a rule.
    pub(crate) fn new(
        server: &HostSet,
        contents: Contents,
    ) -> Result<Self, (DomainName, InvalidDomainName)> {
        let mut hosts = server.clone();
        for (domain, host_names) in &contents.domains {
            hosts
                .add_domain(domain, host_names)
                .map_err(|rule| (domain.clone(), rule))?;
        }
        let addresses = contents
            .accounts
            .iter()
            .map(|(id, account)| (account.address.clone(), *id))
            .collect();
        Ok(Self {
            contents,
            addresses,
            hosts: Arc::new(hosts),
        })
    }

    pub(crate) const fn contents(&self) -> &Contents {
        &self.contents
    }

    /// The mode of the MTA-STS policy of `domain`; nothing when it is not a
    /// Hosted domain.
    pub fn mta_sts_mode(&self, domain: &DomainName) -> Option<MtaStsMode> {
        self.contents.domains.contains_key(domain).then(|| {
            let chosen = self.contents.mta_sts.get(domain);
            chosen.copied().unwrap_or_default()
        })
    }

    /// Each Hosted domain with its client host names, in order.
    pub fn domains(&self) -> &BTreeMap<DomainName, BTreeSet<DomainName>> {
        &self.contents.domains
    }

    /// The account chosen for the mail of the reserved addresses of `domain`,
    /// closed or not.
    pub fn postmaster(&self, domain: &DomainName) -> Option<(AccountId, &Account)> {
        let id = *self.contents.postmasters.get(domain)?;
        self.account(id).map(|account| (id, account))
    }

    /// Every account by its id, in the order they were created in.
    pub fn accounts(&self) -> &BTreeMap<AccountId, Account> {
        &self.contents.accounts
    }

    /// Every primary address with its account, in order.
    pub fn addresses(&self) -> &BTreeMap<Address, AccountId> {
        &self.addresses
    }

    /// The account `id`.
    pub fn account(&self, id: AccountId) -> Option<&Account> {
        self.contents.accounts.get(&id)
    }

    /// Every name of the server.
    pub fn hosts(&self) -> &Arc<HostSet> {
        &self.hosts
    }

    /// What the address `local_part@domain` leads to. The local part is given
    /// as it reads, without the quotes it may be written in.
    pub fn resolve(&self, local_part: &str, domain: &DomainName) -> Resolution {
        if !self.contents.domains.contains_key(domain) {
            return Resolution::NotLocal;
        }
        if is_reserved(local_part) {
            return Resolution::Reserved {
                target: self.open_postmaster(domain),
            };
        }
        // No holder has a `+` in its address, so an address with one is
        // unknown: what leads it to the account before the `+` is story 2.6.
        Address::new(local_part, domain.clone())
            .ok()
            .and_then(|address| self.addresses.get(&address))
            .and_then(|&id| self.account(id).map(|account| (id, account.state())))
            .map_or(Resolution::Unknown, |(id, state)| Resolution::Account {
                id,
                state,
            })
    }

    /// The postmaster account of `domain`, unless it is closed.
    pub(crate) fn open_postmaster(&self, domain: &DomainName) -> Option<AccountId> {
        let (id, account) = self.postmaster(domain)?;
        (account.state() != AccountState::Closed).then_some(id)
    }
}
