//! Intent kind ids (AD-27): every cross-store flow names the kind of intent
//! it starts, and every kind is registered here, in the range of the crate
//! that owns it, so two owning crates can never pick the same one. A code
//! is never reused once an intent carrying it may have been recorded.

use std::fmt;
use std::ops::RangeInclusive;

/// The codes one owning crate gives its intent kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentRange {
    /// The crate owning the kinds of the range.
    pub owner: &'static str,
    /// The codes of the range.
    pub codes: RangeInclusive<u16>,
}

/// The registered id of an intent kind: a code, stored with each intent,
/// and a name, used in messages. Only the constants of this type exist;
/// nothing outside this module builds one.
///
/// ```
/// use tabellarius_types::intent::IntentKind;
///
/// for kind in IntentKind::all() {
///     assert_eq!(IntentKind::from_code(kind.code()), Some(kind));
///     assert!(kind.owner().is_some());
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntentKind {
    code: u16,
    name: &'static str,
}

impl IntentKind {
    /// The range of each crate that owns intent kinds (AD-27 Binds). A
    /// range is appended when another crate needs one; no range is ever
    /// moved or shrunk.
    pub const RANGES: &'static [IntentRange] = &[
        IntentRange {
            owner: "store",
            codes: 0x0001..=0x00ff,
        },
        IntentRange {
            owner: "delivery",
            codes: 0x0100..=0x01ff,
        },
        IntentRange {
            owner: "queue",
            codes: 0x0200..=0x02ff,
        },
        IntentRange {
            owner: "migrate",
            codes: 0x0300..=0x03ff,
        },
        IntentRange {
            owner: "directory",
            codes: 0x0400..=0x04ff,
        },
        IntentRange {
            owner: "identity",
            codes: 0x0500..=0x05ff,
        },
    ];

    /// The range of the test kinds, apart from every owning crate's.
    pub const TEST_RANGE: IntentRange = IntentRange {
        owner: "tests",
        codes: 0xff00..=0xffff,
    };

    /// The kind of `directory` that gives a new account its store: from
    /// `global.db`, where the account is created, to its `account.db`.
    pub const CREATE_ACCOUNT_STORE: IntentKind = IntentKind {
        code: 0x0401,
        name: "create-account-store",
    };

    /// The kind of `delivery` that gives every account a message leads to its
    /// copy: from `queue.db`, where the message is recorded, to the
    /// `account.db` of each.
    pub const FAN_OUT_MAIL: IntentKind = IntentKind {
        code: 0x0101,
        name: "fan-out-mail",
    };

    /// The kind of `identity` that removes the Suppression list of a deleted
    /// Sending identity: from `global.db`, where the identity is deleted, to
    /// `queue.db`.
    pub const REMOVE_SUPPRESSION_LIST: IntentKind = IntentKind {
        code: 0x0501,
        name: "remove-suppression-list",
    };

    /// Every kind of production code.
    pub const REGISTERED: &'static [IntentKind] = &[
        IntentKind::CREATE_ACCOUNT_STORE,
        IntentKind::FAN_OUT_MAIL,
        IntentKind::REMOVE_SUPPRESSION_LIST,
    ];

    /// A test kind of `store`: notes fanned out from `global.db` to
    /// account databases and `queue.db`.
    #[cfg(feature = "test-families")]
    pub const TEST_GLOBAL_NOTES: IntentKind = IntentKind {
        code: 0xff01,
        name: "test-global-notes",
    };

    /// A test kind of `store`: notes fanned out from `queue.db` to account
    /// databases and `global.db`.
    #[cfg(feature = "test-families")]
    pub const TEST_QUEUE_NOTES: IntentKind = IntentKind {
        code: 0xff02,
        name: "test-queue-notes",
    };

    /// A test kind of `store` whose handler fails while the test says so.
    #[cfg(feature = "test-families")]
    pub const TEST_FLAKY_NOTES: IntentKind = IntentKind {
        code: 0xff03,
        name: "test-flaky-notes",
    };

    /// The test kinds, present only with the `test-families` feature.
    #[cfg(feature = "test-families")]
    pub const TEST_KINDS: &'static [IntentKind] = &[
        IntentKind::TEST_GLOBAL_NOTES,
        IntentKind::TEST_QUEUE_NOTES,
        IntentKind::TEST_FLAKY_NOTES,
    ];

    /// The code stored with each intent.
    pub const fn code(self) -> u16 {
        self.code
    }

    /// The name, lowercase with hyphens.
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// The crate owning the kind: the owner of the range its code lies in.
    pub fn owner(self) -> Option<&'static str> {
        Self::RANGES
            .iter()
            .chain(std::iter::once(&Self::TEST_RANGE))
            .find(|range| range.codes.contains(&self.code))
            .map(|range| range.owner)
    }

    /// Every kind this build knows: the registered ones, and the test kinds
    /// when the `test-families` feature is on.
    pub fn all() -> impl Iterator<Item = IntentKind> {
        #[cfg(not(feature = "test-families"))]
        let test_kinds: &[IntentKind] = &[];
        #[cfg(feature = "test-families")]
        let test_kinds = Self::TEST_KINDS;
        Self::REGISTERED.iter().chain(test_kinds).copied()
    }

    /// The kind with `code`, if this build knows one.
    pub fn from_code(code: u16) -> Option<IntentKind> {
        Self::all().find(|kind| kind.code == code)
    }
}

impl fmt::Display for IntentKind {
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
        let kinds: Vec<IntentKind> = IntentKind::all().collect();
        let codes: BTreeSet<u16> = kinds.iter().map(|kind| kind.code()).collect();
        let names: BTreeSet<&str> = kinds.iter().map(|kind| kind.name()).collect();
        assert_eq!(codes.len(), kinds.len(), "a code is registered twice");
        assert_eq!(names.len(), kinds.len(), "a name is registered twice");
    }

    #[test]
    fn names_are_lowercase_words_joined_by_hyphens() {
        for kind in IntentKind::all() {
            let name = kind.name();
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
    fn ranges_do_not_overlap_and_leave_code_zero_out() {
        let ranges: Vec<&IntentRange> = IntentKind::RANGES
            .iter()
            .chain(std::iter::once(&IntentKind::TEST_RANGE))
            .collect();
        for (index, range) in ranges.iter().enumerate() {
            assert!(!range.codes.is_empty(), "{} has no code", range.owner);
            assert!(!range.codes.contains(&0), "{} holds code 0", range.owner);
            for other in &ranges[..index] {
                assert!(
                    range.codes.end() < other.codes.start()
                        || other.codes.end() < range.codes.start(),
                    "{} overlaps {}",
                    range.owner,
                    other.owner
                );
            }
        }
        let owners: BTreeSet<&str> = ranges.iter().map(|range| range.owner).collect();
        assert_eq!(owners.len(), ranges.len(), "a crate owns two ranges");
    }

    #[test]
    fn production_kinds_lie_in_an_owning_crate_range() {
        for kind in IntentKind::REGISTERED {
            assert!(
                IntentKind::RANGES
                    .iter()
                    .any(|range| range.codes.contains(&kind.code())),
                "{kind} lies outside every owning crate's range"
            );
        }
    }

    #[cfg(feature = "test-families")]
    #[test]
    fn test_kinds_lie_in_the_test_range() {
        for kind in IntentKind::TEST_KINDS {
            assert_eq!(kind.owner(), Some(IntentKind::TEST_RANGE.owner), "{kind}");
        }
    }

    #[test]
    fn every_kind_is_found_by_its_code() {
        for kind in IntentKind::all() {
            assert_eq!(IntentKind::from_code(kind.code()), Some(kind));
        }
        assert_eq!(IntentKind::from_code(0), None);
    }
}
