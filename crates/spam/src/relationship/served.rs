//! The names of the server: its Hosted domains and its Users.

use std::collections::{HashMap, HashSet};

use tabellarius_pim::{Likeness, Resemblance};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::lookalike::{DomainKey, NameKey, ShownDomain};
use tabellarius_types::registered::registered;

/// The Hosted domains and the Users of a server, by what they are compared by. Whoever
/// makes one keeps it until the directory changes.
///
/// A User has no name to show before the Identities have one: the local part of the
/// address stands for it ([`NameKey::of_address`]).
#[derive(Default)]
pub struct ServedNames {
    hosted: HashSet<DomainName>,
    registered: HashSet<String>,
    shown: Vec<(DomainName, ShownDomain)>,
    keys: HashMap<DomainKey, Vec<DomainName>>,
    /// The names of the Users of each Hosted domain.
    names: HashMap<DomainName, HashSet<NameKey>>,
    /// The domain of each account, and its name if it has one.
    accounts: HashMap<AccountId, (DomainName, Option<NameKey>)>,
}

impl ServedNames {
    /// Those of the Hosted domains `domains` and of the `accounts`, each with its primary
    /// address.
    pub fn new(
        domains: impl IntoIterator<Item = DomainName>,
        accounts: impl IntoIterator<Item = (AccountId, AddressKey)>,
    ) -> Self {
        let mut served = Self::default();
        for domain in domains {
            served
                .shown
                .push((domain.clone(), ShownDomain::of(&domain)));
            served
                .registered
                .insert(registered(domain.as_str()).to_owned());
            let alike = served.keys.entry(DomainKey::of(&domain)).or_default();
            alike.push(domain.clone());
            served.hosted.insert(domain);
        }
        for (account, address) in accounts {
            let Ok(domain) = DomainName::parse(address.domain()) else {
                continue;
            };
            let name = NameKey::of_address(&address);
            if let Some(name) = name.clone() {
                served.names.entry(domain.clone()).or_default().insert(name);
            }
            served.accounts.insert(account, (domain, name));
        }
        served
    }

    pub(super) fn is_hosted(&self, domain: &DomainName) -> bool {
        self.hosted.contains(domain)
    }

    /// Whether `name` is that of the User of `account`.
    pub(super) fn is_name_of(&self, account: AccountId, name: &NameKey) -> bool {
        let known = self.accounts.get(&account);
        known.is_some_and(|(_, known)| known.as_ref() == Some(name))
    }

    /// Whether `name` is that of a User of the same Hosted domain as `account`: nothing
    /// tells a User who has an account elsewhere on the server.
    pub(super) fn is_name_beside(&self, account: AccountId, name: &NameKey) -> bool {
        let of = self.accounts.get(&account);
        let names = of.and_then(|(domain, _)| self.names.get(domain));
        names.is_some_and(|names| names.contains(name))
    }

    /// What `domain` is beside the Hosted domains, for a message to `account` that bears
    /// `name`.
    pub(super) fn resemblance(
        &self,
        domain: &DomainName,
        account: AccountId,
        name: Option<&NameKey>,
    ) -> Resemblance {
        if self.registered.contains(registered(domain.as_str())) {
            return Resemblance::Same;
        }
        let Some(alike) = self.keys.get(&DomainKey::of(domain)) else {
            return Resemblance::None;
        };
        let own = self.accounts.get(&account).map(|(domain, _)| domain);
        let own = own.filter(|own| alike.contains(own));
        let is_namesake =
            own.is_some() && name.is_some_and(|name| self.is_name_beside(account, name));
        let Some(domain) = own.or(alike.first()) else {
            return Resemblance::None;
        };
        Resemblance::Alike(Likeness {
            domain: registered(domain.as_str()).to_owned(),
            // The Users were there before anybody wrote to them.
            namesake_since: is_namesake.then_some(i64::MIN),
        })
    }

    /// The Hosted domain `domain` is hardly another one than.
    pub(super) fn close_to(&self, domain: &DomainName) -> Option<&DomainName> {
        let domain = ShownDomain::of(domain);
        let mut shown = self.shown.iter();
        let close = shown.find(|(_, hosted)| domain.is_close_to(hosted));
        close.map(|(hosted, _)| hosted)
    }
}

/// Shows how many there are.
impl std::fmt::Debug for ServedNames {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServedNames")
            .field("domains", &self.hosted.len())
            .field("accounts", &self.accounts.len())
            .finish()
    }
}
