//! The Hosted domains, the accounts and the Aliases as they are at one
//! moment, and what an address leads to.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use tabellarius_types::address::{Address, split_tag, unquoted};
use tabellarius_types::host::{DomainName, HostSet, InvalidDomainName};
use tabellarius_types::id::{AccountId, AliasId};
use tabellarius_types::mta_sts::MtaStsMode;

use crate::accounts::AccountState;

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

/// An Alias.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alias {
    /// Its address.
    pub address: Address,
    /// The accounts it leads to, closed ones included, at least one.
    pub targets: BTreeSet<AccountId>,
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
    pub(crate) aliases: BTreeMap<AliasId, Alias>,
    /// The Catch-all of each Hosted domain that has one, closed or not.
    pub(crate) catch_alls: BTreeMap<DomainName, AccountId>,
}

/// The Hosted domains, the accounts, the Aliases and the host set derived
/// from the domains. It never changes: a change makes another.
#[derive(Debug)]
pub struct Snapshot {
    contents: Contents,
    /// Who holds each address. By hash, so that looking one up costs the same
    /// whatever their number.
    accounts_by_address: HashMap<Address, AccountId>,
    aliases_by_address: HashMap<Address, AliasId>,
    hosts: Arc<HostSet>,
}

/// A way an address of a Hosted domain leads somewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    /// It is one of the [`RESERVED_LOCAL_PARTS`], which lead to the
    /// postmaster account of the domain.
    Reserved,
    /// It is the primary address of an account.
    Account,
    /// It is the address of an Alias.
    Alias,
    /// It is an address the steps before this one know, then `+` and a tag.
    PlusAddress,
    /// It is a Masked alias. There is none in this version.
    MaskedAlias,
    /// Nothing else knows it, and the domain has a Catch-all.
    CatchAll,
}

impl Step {
    /// The steps in the order they are tried in. The first that knows an
    /// address decides, be it for a refusal: neither a reserved address
    /// without a postmaster account nor a closed account falls to the
    /// Catch-all.
    pub const ORDER: &[Step] = &[
        Step::Reserved,
        Step::Account,
        Step::Alias,
        Step::PlusAddress,
        Step::MaskedAlias,
        Step::CatchAll,
    ];
}

/// What an address leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Its domain is not a Hosted domain.
    NotLocal,
    /// Its domain is a Hosted domain, which has no such address.
    Unknown,
    /// It is one of the [`RESERVED_LOCAL_PARTS`] of a Hosted domain without a
    /// postmaster account, or with a closed one: mail to it is refused for
    /// now, not for good.
    NoPostmaster,
    /// It leads to accounts.
    Found(Recipients),
}

/// The accounts an address leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipients {
    /// The step that found them. For a plus-address it is the one that knew
    /// the address before the `+`, never [`Step::PlusAddress`]: the tag tells
    /// that it is one.
    pub step: Step,
    /// What is after the first `+` of a plus-address, in the case the peer
    /// wrote it in, without its quoting.
    pub tag: Option<String>,
    /// The accounts, at least one, each once. Either none is closed, or all
    /// are and mail to the address is refused.
    pub accounts: Vec<Recipient>,
}

/// An account an address leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// The account.
    pub id: AccountId,
    /// Its state.
    pub state: AccountState,
}

impl Resolution {
    /// Whether mail to the address is taken whatever it holds: a sender who
    /// was wrongly refused must be able to say so.
    pub const fn exempt_from_content_refusal(&self) -> bool {
        matches!(
            self,
            Resolution::NoPostmaster
                | Resolution::Found(Recipients {
                    step: Step::Reserved,
                    ..
                })
        )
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
        let accounts = contents.accounts.iter();
        let accounts_by_address = accounts
            .map(|(id, account)| (account.address.clone(), *id))
            .collect();
        let aliases = contents.aliases.iter();
        let aliases_by_address = aliases
            .map(|(id, alias)| (alias.address.clone(), *id))
            .collect();
        Ok(Self {
            contents,
            accounts_by_address,
            aliases_by_address,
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

    /// The account `id`.
    pub fn account(&self, id: AccountId) -> Option<&Account> {
        self.contents.accounts.get(&id)
    }

    /// The account whose primary address is `address`.
    pub fn account_at(&self, address: &Address) -> Option<(AccountId, &Account)> {
        let id = *self.accounts_by_address.get(address)?;
        self.account(id).map(|account| (id, account))
    }

    /// Every Alias by its id, in the order they were created in.
    pub fn aliases(&self) -> &BTreeMap<AliasId, Alias> {
        &self.contents.aliases
    }

    /// The Alias whose address is `address`.
    pub fn alias_at(&self, address: &Address) -> Option<(AliasId, &Alias)> {
        let id = *self.aliases_by_address.get(address)?;
        self.contents.aliases.get(&id).map(|alias| (id, alias))
    }

    /// The Catch-all of `domain`, closed or not. While it is closed the
    /// domain is as without one.
    pub fn catch_all(&self, domain: &DomainName) -> Option<(AccountId, &Account)> {
        let id = *self.contents.catch_alls.get(domain)?;
        self.account(id).map(|account| (id, account))
    }

    /// The Aliases `account` is a target of, in the order they were created
    /// in.
    pub fn aliases_to(&self, account: AccountId) -> impl Iterator<Item = &Alias> {
        let aliases = self.contents.aliases.values();
        aliases.filter(move |alias| alias.targets.contains(&account))
    }

    /// The Hosted domains `account` is the Catch-all of, in order.
    pub fn catch_all_of(&self, account: AccountId) -> impl Iterator<Item = &DomainName> {
        let catch_alls = self.contents.catch_alls.iter();
        catch_alls
            .filter(move |(_, id)| **id == account)
            .map(|(domain, _)| domain)
    }

    /// The Hosted domains `account` is the postmaster account of, in order.
    pub fn postmaster_of(&self, account: AccountId) -> impl Iterator<Item = &DomainName> {
        let postmasters = self.contents.postmasters.iter();
        postmasters
            .filter(move |(_, id)| **id == account)
            .map(|(domain, _)| domain)
    }

    /// The accounts that may send as `address`, in the order they were
    /// created in.
    pub fn granted(&self, address: &Address) -> impl Iterator<Item = &Account> {
        let accounts = self.contents.accounts.values();
        accounts.filter(move |account| account.send_as.contains(address))
    }

    /// Whether mail to `alias` is refused, every account it leads to being
    /// closed.
    pub fn refuses_mail(&self, alias: &Alias) -> bool {
        !alias.targets.iter().any(|&id| self.is_open(id))
    }

    fn is_open(&self, id: AccountId) -> bool {
        let account = self.account(id);
        account.is_some_and(|account| account.state() != AccountState::Closed)
    }

    /// Every name of the server.
    pub fn hosts(&self) -> &Arc<HostSet> {
        &self.hosts
    }

    /// What the address `local_part@domain` leads to, both parts as an SMTP
    /// peer wrote them: the local part with the quotes it may be in, the
    /// domain in either form of an internationalized one, or an address
    /// literal, which is no Hosted domain. One with a final dot is none
    /// either ([`DomainName::parse_envelope`]).
    ///
    /// The recipient `postmaster` without a domain, which RFC 5321, section
    /// 4.5.1 has every server take, is no address: the SMTP side has to give it
    /// a domain first (story 2.10).
    pub fn resolve(&self, local_part: &str, domain: &str) -> Resolution {
        let hosted = DomainName::parse_envelope(domain)
            .ok()
            .filter(|domain| self.contents.domains.contains_key(domain));
        let Some(domain) = hosted else {
            return Resolution::NotLocal;
        };
        let local_part = unquoted(local_part);
        Step::ORDER
            .iter()
            .find_map(|&step| self.find(step, &local_part, &domain))
            .unwrap_or(Resolution::Unknown)
    }

    /// What `step` knows of the address `local_part@domain`, its local part
    /// without quotes and its domain a Hosted one.
    fn find(&self, step: Step, local_part: &str, domain: &DomainName) -> Option<Resolution> {
        let holder = || Address::new(local_part, domain.clone()).ok();
        match step {
            Step::Reserved => is_reserved(local_part).then(|| {
                self.open_postmaster(domain)
                    .and_then(|id| self.found(step, [id]))
                    .unwrap_or(Resolution::NoPostmaster)
            }),
            Step::Account => {
                let id = *self.accounts_by_address.get(&holder()?)?;
                self.found(step, [id])
            }
            Step::Alias => {
                let (_, alias) = self.alias_at(&holder()?)?;
                self.found(step, alias.targets.iter().copied())
            }
            Step::PlusAddress => {
                let (base, tag) = split_tag(local_part)?;
                let mut before = Step::ORDER.iter().take_while(|&&before| before != step);
                let mut found = before.find_map(|&before| self.find(before, base, domain))?;
                if let Resolution::Found(recipients) = &mut found {
                    recipients.tag = Some(tag.to_owned());
                }
                Some(found)
            }
            Step::MaskedAlias => None,
            Step::CatchAll => {
                let id = *self.contents.catch_alls.get(domain)?;
                self.is_open(id).then(|| self.found(step, [id]))?
            }
        }
    }

    /// `ids`, found by `step`: without the closed ones, unless all are.
    fn found(&self, step: Step, ids: impl IntoIterator<Item = AccountId>) -> Option<Resolution> {
        let recipient = |id| {
            let state = self.account(id)?.state();
            Some(Recipient { id, state })
        };
        let mut accounts: Vec<Recipient> = ids.into_iter().filter_map(recipient).collect();
        let is_open = |recipient: &Recipient| recipient.state != AccountState::Closed;
        if accounts.iter().any(is_open) {
            accounts.retain(is_open);
        }
        let found = Recipients {
            step,
            tag: None,
            accounts,
        };
        (!found.accounts.is_empty()).then_some(Resolution::Found(found))
    }

    /// The postmaster account of `domain`, unless it is closed.
    pub(crate) fn open_postmaster(&self, domain: &DomainName) -> Option<AccountId> {
        let id = *self.contents.postmasters.get(domain)?;
        self.is_open(id).then_some(id)
    }
}
