//! Op family ids (AD-5): every op names the family that defines it, and
//! every family id is registered here, so two owning crates can never pick
//! the same one. A code is never reused once an op carrying it may have
//! been logged.

use std::fmt;

/// The registered id of an op family: a code, stored in each op envelope,
/// and a name, used in messages and fixture paths. Only the constants of
/// this type exist; nothing outside this module builds one.
///
/// ```
/// use tabellarius_types::family::FamilyId;
///
/// let keyring = FamilyId::KEYRING;
/// assert_eq!(FamilyId::from_code(keyring.code()), Some(keyring));
/// assert_eq!(keyring.to_string(), "keyring");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FamilyId {
    code: u16,
    name: &'static str,
}

impl FamilyId {
    /// The keyring of `store` in `global.db` (AD-9): wrapped account and
    /// `shadow/` DEK generations and blob-id keys, never the server DEK.
    pub const KEYRING: FamilyId = FamilyId {
        code: 1,
        name: "keyring",
    };

    /// The op log sequence of `store` (AD-5, AD-6 import raise): raises a
    /// database's `seq` above a given value, in every kind of database.
    pub const SEQUENCE: FamilyId = FamilyId {
        code: 2,
        name: "sequence",
    };

    /// The audit log of `audit` in `global.db` (AD-18): its entries, the
    /// record of its end and the pseudonyms it gives accounts.
    pub const AUDIT: FamilyId = FamilyId {
        code: 3,
        name: "audit",
    };

    /// The settings of `config` in `global.db` (AD-23).
    pub const SETTINGS: FamilyId = FamilyId {
        code: 4,
        name: "settings",
    };

    /// The alerts of `alert` in `global.db` (AD-32).
    pub const ALERT: FamilyId = FamilyId {
        code: 5,
        name: "alert",
    };

    /// The Hosted domains and the accounts of `directory` in `global.db`
    /// (AD-4).
    pub const DIRECTORY: FamilyId = FamilyId {
        code: 6,
        name: "directory",
    };

    /// The certificates and the ACME accounts of `acme` in `global.db`.
    pub const ACME: FamilyId = FamilyId {
        code: 7,
        name: "acme",
    };

    /// The Mailboxes of `store` in each `account.db` (AD-7).
    pub const MAILBOX: FamilyId = FamilyId {
        code: 8,
        name: "mailbox",
    };

    /// The messages in transit of `queue` in `queue.db` (AD-8).
    pub const QUEUE: FamilyId = FamilyId {
        code: 9,
        name: "queue",
    };

    /// The credentials and the Activation links of `auth` in `global.db`
    /// (AD-12).
    pub const AUTH: FamilyId = FamilyId {
        code: 10,
        name: "auth",
    };

    /// The full-text index of `search` in each `account.db` (AD-21). It has no
    /// op: its rows follow those of [`FamilyId::MAILBOX`].
    pub const SEARCH: FamilyId = FamilyId {
        code: 11,
        name: "search",
    };

    /// The rejection log and the greylist of `spam` in `global.db` (FR-27,
    /// FR-30), whose rows are journal rows, and Shadow mode (FR-35): its reports
    /// there, and its sample.
    pub const SPAM: FamilyId = FamilyId {
        code: 12,
        name: "spam",
    };

    /// The address books of `pim` in each `account.db`, Collected recipients
    /// among them (AD-4).
    pub const PIM: FamilyId = FamilyId {
        code: 13,
        name: "pim",
    };

    /// The Sending identities of `identity` in `global.db` (AD-4).
    pub const IDENTITY: FamilyId = FamilyId {
        code: 14,
        name: "identity",
    };

    /// Every family of production code.
    pub const REGISTERED: &'static [FamilyId] = &[
        FamilyId::KEYRING,
        FamilyId::SEQUENCE,
        FamilyId::AUDIT,
        FamilyId::SETTINGS,
        FamilyId::ALERT,
        FamilyId::DIRECTORY,
        FamilyId::ACME,
        FamilyId::MAILBOX,
        FamilyId::QUEUE,
        FamilyId::AUTH,
        FamilyId::SEARCH,
        FamilyId::SPAM,
        FamilyId::PIM,
        FamilyId::IDENTITY,
    ];

    /// A test family of `store` (codes from `0xff00` are test families).
    #[cfg(feature = "test-families")]
    pub const TEST_ALPHA: FamilyId = FamilyId {
        code: 0xff01,
        name: "test-alpha",
    };

    /// A second test family of `store`, for batches mixing two families.
    #[cfg(feature = "test-families")]
    pub const TEST_BETA: FamilyId = FamilyId {
        code: 0xff02,
        name: "test-beta",
    };

    /// A test family of `store` holding keyed-hash lookup rows.
    #[cfg(feature = "test-families")]
    pub const TEST_GAMMA: FamilyId = FamilyId {
        code: 0xff03,
        name: "test-gamma",
    };

    /// A test family defined outside `store`, in its integration tests:
    /// one of two owners whose ops share a caller's batch.
    #[cfg(feature = "test-families")]
    pub const TEST_DELTA: FamilyId = FamilyId {
        code: 0xff04,
        name: "test-delta",
    };

    /// The second test family defined outside `store`, in its integration
    /// tests.
    #[cfg(feature = "test-families")]
    pub const TEST_EPSILON: FamilyId = FamilyId {
        code: 0xff05,
        name: "test-epsilon",
    };

    /// A test family of `store` exercising lifecycles: dated rows pruned
    /// by an absolute cutoff, a journal table, an op log residue.
    #[cfg(feature = "test-families")]
    pub const TEST_ZETA: FamilyId = FamilyId {
        code: 0xff06,
        name: "test-zeta",
    };

    /// A third test family defined outside `store`, in its integration
    /// tests: rows naming account blobs and queue blobs.
    #[cfg(feature = "test-families")]
    pub const TEST_ETA: FamilyId = FamilyId {
        code: 0xff07,
        name: "test-eta",
    };

    /// The test families, present only with the `test-families` feature.
    #[cfg(feature = "test-families")]
    pub const TEST_FAMILIES: &'static [FamilyId] = &[
        FamilyId::TEST_ALPHA,
        FamilyId::TEST_BETA,
        FamilyId::TEST_GAMMA,
        FamilyId::TEST_DELTA,
        FamilyId::TEST_EPSILON,
        FamilyId::TEST_ZETA,
        FamilyId::TEST_ETA,
    ];

    /// The code stored in op envelopes.
    pub const fn code(self) -> u16 {
        self.code
    }

    /// The name, lowercase with hyphens.
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Every family this build knows: the registered ones, and the test
    /// families when the `test-families` feature is on.
    pub fn all() -> impl Iterator<Item = FamilyId> {
        #[cfg(not(feature = "test-families"))]
        let test_families: &[FamilyId] = &[];
        #[cfg(feature = "test-families")]
        let test_families = Self::TEST_FAMILIES;
        Self::REGISTERED.iter().chain(test_families).copied()
    }

    /// The family with `code`, if this build knows one.
    pub fn from_code(code: u16) -> Option<FamilyId> {
        Self::all().find(|family| family.code == code)
    }
}

impl fmt::Display for FamilyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn codes_and_names_are_unique() {
        let families: Vec<FamilyId> = FamilyId::all().collect();
        let codes: BTreeSet<u16> = families.iter().map(|family| family.code()).collect();
        let names: BTreeSet<&str> = families.iter().map(|family| family.name()).collect();
        assert_eq!(codes.len(), families.len(), "a code is registered twice");
        assert_eq!(names.len(), families.len(), "a name is registered twice");
    }

    #[test]
    fn names_are_lowercase_words_joined_by_hyphens() {
        for family in FamilyId::all() {
            let name = family.name();
            assert!(
                !name.is_empty()
                    && name.split('-').all(|word| {
                        !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase())
                    }),
                "{name}"
            );
        }
    }

    #[test]
    fn production_families_stay_below_the_test_range() {
        assert!(
            FamilyId::REGISTERED
                .iter()
                .all(|family| family.code() < 0xff00)
        );
    }

    #[test]
    fn every_family_is_found_by_its_code() {
        for family in FamilyId::all() {
            assert_eq!(FamilyId::from_code(family.code()), Some(family));
        }
        assert_eq!(FamilyId::from_code(0), None);
    }
}
