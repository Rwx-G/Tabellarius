//! Who may sign in with what: the accounts as sign-in sees them, and the
//! acceptance matrix (AD-12).

use tabellarius_directory::{AccountState, Directory};
use tabellarius_types::address::Address;
use tabellarius_types::id::AccountId;

use crate::PrincipalType;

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

/// Where the accounts are looked up, from memory: asked twice in a sign-in,
/// it answers with what is so at each moment.
pub trait Accounts: Send + Sync {
    /// The account whose primary address is `address`.
    fn at(&self, address: &Address) -> Option<Principal>;

    /// The account `id`.
    fn of(&self, id: AccountId) -> Option<Principal>;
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

impl Principal {
    /// Whether it may sign in through `protocol` with its password.
    pub(crate) fn may_sign_in(&self, protocol: Protocol, second_factor: bool) -> bool {
        self.state == AccountState::Active
            && accepts_password(protocol, self.principal, second_factor)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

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
    fn no_two_protocols_have_one_name() {
        let names: BTreeSet<_> = Protocol::ALL.map(Protocol::name).into();
        assert_eq!(names.len(), Protocol::ALL.len());
    }
}
