//! Who may sign in with what: the accounts as sign-in sees them, and the
//! acceptance matrix (AD-12).

use tabellarius_directory::{AccountState, Directory};
use tabellarius_types::address::Address;
use tabellarius_types::id::AccountId;

use crate::{PrincipalType, Scopes};

/// An account as sign-in sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Principal {
    /// Its id.
    pub account: AccountId,
    /// Its type.
    pub principal: PrincipalType,
    /// Its state.
    pub state: AccountState,
}

/// What is told of an account that stops being active.
pub type OnStop = Box<dyn Fn(AccountId) + Send + Sync>;

/// Where the accounts are looked up, from memory: asked twice in a sign-in,
/// it answers with what is so at each moment.
pub trait Accounts: Send + Sync {
    /// The account whose primary address is `address`.
    fn at(&self, address: &Address) -> Option<Principal>;

    /// The account `id`.
    fn of(&self, id: AccountId) -> Option<Principal>;

    /// Calls `told` with each account that stops being active from now on, by
    /// a suspension or its closing, once [`Accounts::at`] and
    /// [`Accounts::of`] say so. The sessions of the account end by it.
    fn on_stop(&self, told: OnStop);

    /// The primary address of the account `id`, which no password of it may
    /// contain.
    fn address_of(&self, id: AccountId) -> Option<Address>;
}

/// Every account of the directory is the one of a User.
impl Accounts for Directory {
    fn at(&self, address: &Address) -> Option<Principal> {
        let snapshot = self.snapshot();
        let (account, found) = snapshot.account_at(address)?;
        Some(Principal {
            account,
            principal: PrincipalType::User,
            state: found.state(),
        })
    }

    fn of(&self, id: AccountId) -> Option<Principal> {
        let snapshot = self.snapshot();
        let state = snapshot.account(id)?.state();
        Some(Principal {
            account: id,
            principal: PrincipalType::User,
            state,
        })
    }

    fn on_stop(&self, told: OnStop) {
        Directory::on_stop(self, told);
    }

    fn address_of(&self, id: AccountId) -> Option<Address> {
        let snapshot = self.snapshot();
        Some(snapshot.account(id)?.address.clone())
    }
}

/// What a peer signs in through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// IMAP.
    Imap,
    /// Submission over SMTP.
    Submission,
    /// JMAP, with a credential in each request.
    Jmap,
    /// CalDAV, CardDAV and WebDAV.
    Dav,
}

impl Protocol {
    /// Every protocol.
    pub const ALL: [Protocol; 4] = [
        Protocol::Imap,
        Protocol::Submission,
        Protocol::Jmap,
        Protocol::Dav,
    ];

    /// Its name in the journal, the metrics and the logs, never given to
    /// another.
    pub const fn name(self) -> &'static str {
        match self {
            Protocol::Imap => "imap",
            Protocol::Submission => "submission",
            Protocol::Jmap => "jmap",
            Protocol::Dav => "dav",
        }
    }

    /// The protocol whose name is `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.name() == name)
    }

    /// Whether an account signs in through it at all. Submission takes the
    /// Sending identities alone until the accounts submit too: an App password
    /// may have the scope already, and opens nothing with it.
    pub(crate) const fn serves_accounts(self) -> bool {
        match self {
            Protocol::Imap | Protocol::Jmap | Protocol::Dav => true,
            Protocol::Submission => false,
        }
    }

    /// Its bit in the scopes of an App password, never given to another.
    pub(crate) const fn bit(self) -> u32 {
        match self {
            Protocol::Imap => 1,
            Protocol::Submission => 1 << 1,
            Protocol::Jmap => 1 << 2,
            Protocol::Dav => 1 << 3,
        }
    }
}

/// Whether the password of `principal` signs in through `protocol`, its
/// second factor being on or not. What is not here is refused, so a new
/// protocol starts with nothing. An Activation link has no entry, since it is
/// no credential of a protocol.
fn accepts_password(protocol: Protocol, principal: PrincipalType, second_factor: bool) -> bool {
    matches!(
        (protocol, principal, second_factor),
        (Protocol::Imap, PrincipalType::User, false)
    )
}

/// Whether an App password of `principal` that has `scopes` signs in through
/// `protocol`. A second factor changes nothing: the secret is drawn, for a
/// device that cannot prove one. The web is no protocol of a scope.
fn accepts_app_password(protocol: Protocol, principal: PrincipalType, scopes: Scopes) -> bool {
    protocol.serves_accounts() && principal == PrincipalType::User && scopes.contains(protocol)
}

impl Principal {
    /// Whether it may sign in through `protocol` with an App password that has
    /// `scopes`.
    pub(crate) fn may_use_app_password(&self, protocol: Protocol, scopes: Scopes) -> bool {
        self.state == AccountState::Active && accepts_app_password(protocol, self.principal, scopes)
    }

    /// Whether it may sign in through `protocol` with its password.
    pub(crate) fn may_sign_in(&self, protocol: Protocol, second_factor: bool) -> bool {
        self.state == AccountState::Active
            && accepts_password(protocol, self.principal, second_factor)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroU64;

    use tabellarius_types::id::AllocatedId;

    use super::*;

    #[test]
    fn one_entry_is_in_the_matrix() {
        let mut accepted = Vec::new();
        for protocol in Protocol::ALL {
            for principal in PrincipalType::ALL {
                for second_factor in [false, true] {
                    if accepts_password(protocol, principal, second_factor) {
                        accepted.push((protocol, principal, second_factor));
                    }
                }
            }
        }
        assert_eq!(accepted, [(Protocol::Imap, PrincipalType::User, false)]);
    }

    #[test]
    fn an_app_password_opens_its_scopes_to_an_active_user_and_nothing_else() {
        for scope in Protocol::ALL {
            let scopes = Scopes::new([scope]).expect("one");
            for protocol in Protocol::ALL {
                for principal in PrincipalType::ALL {
                    for state in [
                        AccountState::Active,
                        AccountState::Suspended,
                        AccountState::Closed,
                    ] {
                        let account = AccountId::from_allocated(NonZeroU64::MIN);
                        let of = Principal {
                            account,
                            principal,
                            state,
                        };
                        let expected = protocol == scope
                            && protocol != Protocol::Submission
                            && principal == PrincipalType::User
                            && state == AccountState::Active;
                        assert_eq!(
                            of.may_use_app_password(protocol, scopes),
                            expected,
                            "{scope:?} {protocol:?} {of:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn no_two_protocols_have_one_name() {
        let names: BTreeSet<_> = Protocol::ALL.map(Protocol::name).into();
        assert_eq!(names.len(), Protocol::ALL.len());
        for protocol in Protocol::ALL {
            assert_eq!(Protocol::from_name(protocol.name()), Some(protocol));
        }
        assert_eq!(Protocol::from_name("web"), None);
    }
}
