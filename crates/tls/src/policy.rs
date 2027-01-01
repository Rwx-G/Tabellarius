//! What a handshake may negotiate, read from the text of the settings.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{
    ALL_CIPHER_SUITES, ALL_KX_GROUPS, DEFAULT_CIPHER_SUITES, DEFAULT_KX_GROUPS, default_provider,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::version::{TLS12, TLS13};
use rustls::{ProtocolVersion, SupportedCipherSuite, SupportedProtocolVersion};

/// The lowest protocol version accepted when nobody set one.
pub const DEFAULT_FLOOR: &str = "1.2";

/// The groups accepted when nobody set them, the hybrid one among them, so
/// that what a peer that knows it records or sends today stays closed to a
/// later quantum computer. A handshake uses the strongest one the client knows
/// too, and among equals the one it prefers: the order counts where the server
/// is the client.
pub const DEFAULT_GROUPS: &str = "X25519MLKEM768,X25519,secp256r1,secp384r1";

/// The cipher suites accepted when nobody set them. A handshake uses the
/// first one the client knows too.
pub const DEFAULT_SUITES: &str = "TLS13_AES_256_GCM_SHA384,TLS13_AES_128_GCM_SHA256,TLS13_CHACHA20_POLY1305_SHA256,\
     TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,\
     TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,\
     TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";

/// The versions each floor accepts.
const FLOORS: &[(&str, &[&SupportedProtocolVersion])] =
    &[("1.2", &[&TLS13, &TLS12]), ("1.3", &[&TLS13])];

/// The three settings, as the Operator wrote them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyText {
    /// The lowest protocol version accepted.
    pub floor: String,
    /// The key exchange groups; their order is followed where the server is
    /// the client, and a client chooses otherwise.
    pub groups: String,
    /// The cipher suites, the preferred first.
    pub suites: String,
}

impl Default for PolicyText {
    fn default() -> Self {
        Self {
            floor: DEFAULT_FLOOR.to_owned(),
            groups: DEFAULT_GROUPS.to_owned(),
            suites: DEFAULT_SUITES.to_owned(),
        }
    }
}

/// Gives the settings in use at the moment it is called.
pub type PolicySource = Arc<dyn Fn() -> PolicyText + Send + Sync>;

/// Why a text is no policy.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum InvalidPolicy {
    /// A floor that is not on offer.
    #[error("the lowest protocol version is {}", describe_floor())]
    Floor,
    /// A name in a list that names nothing, or an empty list.
    #[error("`{}` is not one of {known}", name.escape_debug())]
    Unknown {
        /// It.
        name: String,
        /// What there is.
        known: String,
    },
    /// A name listed twice.
    #[error("{name} is listed twice")]
    Twice {
        /// It.
        name: String,
    },
    /// No suite of TLS 1.3, which every floor accepts.
    #[error("no cipher suite of TLS 1.3 is listed, which every floor accepts")]
    NoSuiteForEveryFloor,
    /// rustls refuses the combination.
    #[error("rustls refuses the policy: {0}")]
    Refused(rustls::Error),
}

/// What a handshake may negotiate.
#[derive(Clone, Debug)]
pub struct Policy {
    versions: &'static [&'static SupportedProtocolVersion],
    groups: Vec<&'static dyn SupportedKxGroup>,
    suites: Vec<SupportedCipherSuite>,
}

impl Policy {
    /// The policy `text` writes. Any three texts the settings accept make
    /// one a handshake can use.
    pub fn read(text: &PolicyText) -> Result<Self, InvalidPolicy> {
        Ok(Self {
            versions: floor(&text.floor)?,
            groups: listed(&text.groups, ALL_KX_GROUPS, |group| group_name(*group))?,
            suites: suites(&text.suites)?,
        })
    }

    /// The same policy for SMTP, which must reach peers of any age: with a
    /// classical group when it has none (AD-10).
    pub(crate) fn for_smtp(mut self) -> Self {
        if !self.groups.iter().copied().any(is_classical) {
            let classical = DEFAULT_KX_GROUPS
                .iter()
                .copied()
                .filter(|group| is_classical(*group));
            self.groups.extend(classical);
        }
        self
    }

    /// The same policy for the mail servers of others, which are offered TLS 1.2
    /// whatever the settings say: with each default suite of it, after its own.
    /// rustls offers no version it has no suite for, and a server with a
    /// certificate of RSA can use none that is for ECDSA.
    pub(crate) fn for_mail_servers(self) -> Self {
        let mut policy = self.for_smtp();
        policy.add_suites(|suite| suite.tls13().is_none());
        policy
    }

    /// The same policy for the last handshake before a message goes in plaintext:
    /// with every default suite and classical group, after its own. Any of them
    /// protects it better than nothing.
    pub(crate) fn before_plaintext(mut self) -> Self {
        self.add_suites(|_| true);
        for group in DEFAULT_KX_GROUPS.iter().copied() {
            let is_there = self.groups.iter().any(|one| one.name() == group.name());
            if is_classical(group) && !is_there {
                self.groups.push(group);
            }
        }
        self
    }

    /// Adds the default suites that are `wanted` and not there yet.
    fn add_suites(&mut self, wanted: impl Fn(&SupportedCipherSuite) -> bool) {
        for suite in DEFAULT_CIPHER_SUITES {
            if wanted(suite) && !self.suites.contains(suite) {
                self.suites.push(*suite);
            }
        }
    }

    /// The same policy with its classical groups alone, for a peer that the
    /// length of the others keeps from answering. One for SMTP has some.
    pub(crate) fn with_classical_groups_alone(mut self) -> Self {
        self.groups.retain(|group| is_classical(*group));
        self
    }

    pub(crate) fn has_post_quantum(&self) -> bool {
        !self.groups.iter().copied().all(is_classical)
    }

    pub(crate) fn versions(&self) -> &'static [&'static SupportedProtocolVersion] {
        self.versions
    }

    pub(crate) fn provider(&self) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            cipher_suites: self.suites.clone(),
            kx_groups: self.groups.clone(),
            ..default_provider()
        })
    }
}

/// Whether a peer that knows no post-quantum group can use `group`: those
/// that hold one are not defined below TLS 1.3.
fn is_classical(group: &dyn SupportedKxGroup) -> bool {
    group.usable_for_version(ProtocolVersion::TLSv1_2)
}

fn floor(text: &str) -> Result<&'static [&'static SupportedProtocolVersion], InvalidPolicy> {
    FLOORS
        .iter()
        .find(|(name, _)| *name == text)
        .map(|(_, versions)| *versions)
        .ok_or(InvalidPolicy::Floor)
}

fn suites(text: &str) -> Result<Vec<SupportedCipherSuite>, InvalidPolicy> {
    let suites = listed(text, ALL_CIPHER_SUITES, suite_name)?;
    if suites.iter().all(|suite| suite.tls13().is_none()) {
        return Err(InvalidPolicy::NoSuiteForEveryFloor);
    }
    Ok(suites)
}

fn group_name(group: &dyn SupportedKxGroup) -> String {
    format!("{:?}", group.name())
}

fn suite_name(suite: &SupportedCipherSuite) -> String {
    format!("{:?}", suite.suite())
}

/// The entries of `all` that `text` names, separated by commas, in its
/// order.
fn listed<T: Copy>(
    text: &str,
    all: &[T],
    name_of: impl Fn(&T) -> String,
) -> Result<Vec<T>, InvalidPolicy> {
    let mut names: Vec<String> = Vec::new();
    let mut found = Vec::new();
    for name in text.split(',').map(str::trim) {
        let Some(entry) = all.iter().find(|entry| name_of(entry) == name) else {
            return Err(InvalidPolicy::Unknown {
                name: name.to_owned(),
                known: joined(all, name_of),
            });
        };
        if names.iter().any(|earlier| earlier == name) {
            return Err(InvalidPolicy::Twice {
                name: name.to_owned(),
            });
        }
        names.push(name.to_owned());
        found.push(*entry);
    }
    Ok(found)
}

fn joined<T>(all: &[T], name_of: impl Fn(&T) -> String) -> String {
    all.iter().map(name_of).collect::<Vec<_>>().join(", ")
}

/// Whether the setting of the floor may be `text`.
pub fn allows_floor(text: &str) -> bool {
    floor(text).is_ok()
}

/// The floors there are, in words.
pub fn describe_floor() -> String {
    let names: Vec<&str> = FLOORS.iter().map(|(name, _)| *name).collect();
    names.join(" or ")
}

/// Whether the setting of the groups may be `text`.
pub fn allows_groups(text: &str) -> bool {
    listed(text, ALL_KX_GROUPS, |group| group_name(*group)).is_ok()
}

/// The groups there are, in words.
pub fn describe_groups() -> String {
    format!(
        "some of {}, separated by commas",
        joined(ALL_KX_GROUPS, |group| group_name(*group))
    )
}

/// Whether the setting of the suites may be `text`.
pub fn allows_suites(text: &str) -> bool {
    suites(text).is_ok()
}

/// The suites there are, in words.
pub fn describe_suites() -> String {
    format!(
        "some of {}, the preferred first, separated by commas, one of TLS 1.3 among them",
        joined(ALL_CIPHER_SUITES, suite_name)
    )
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    use super::*;

    fn with(change: impl FnOnce(&mut PolicyText)) -> Result<Policy, InvalidPolicy> {
        let mut text = PolicyText::default();
        change(&mut text);
        Policy::read(&text)
    }

    fn names(policy: &Policy) -> Vec<NamedGroup> {
        policy.groups.iter().map(|group| group.name()).collect()
    }

    #[test]
    fn the_defaults_put_the_hybrid_group_first_and_leave_nothing_of_rustls_out() {
        let policy = Policy::read(&PolicyText::default()).expect("the default");
        assert_eq!(names(&policy)[0], NamedGroup::X25519MLKEM768);
        let mut ours = names(&policy);
        let mut theirs: Vec<_> = DEFAULT_KX_GROUPS.iter().map(|group| group.name()).collect();
        ours.sort_by_key(|group| u16::from(*group));
        theirs.sort_by_key(|group| u16::from(*group));
        assert_eq!(ours, theirs);
        assert_eq!(policy.suites, DEFAULT_CIPHER_SUITES);
        assert_eq!(policy.versions(), [&TLS13, &TLS12]);
    }

    #[test]
    fn a_floor_below_the_lowest_on_offer_cannot_be_set() {
        for text in ["1.0", "1.1", "", "TLSv1.2", "1.4"] {
            assert!(!allows_floor(text), "{text}");
            let refused = with(|policy| policy.floor = text.to_owned());
            assert_eq!(refused.err(), Some(InvalidPolicy::Floor), "{text}");
        }
        let policy = with(|policy| policy.floor = "1.3".to_owned()).expect("a floor");
        assert_eq!(policy.versions(), [&TLS13]);
    }

    #[test]
    fn a_list_no_handshake_could_use_cannot_be_set() {
        for text in [
            "",
            ",",
            "X25519,",
            "X448",
            "X25519;secp256r1",
            "X25519,X25519",
        ] {
            assert!(!allows_groups(text), "{text}");
        }
        assert!(allows_groups("X25519, secp256r1"));
        let of_tls12: Vec<String> = ALL_CIPHER_SUITES
            .iter()
            .filter(|suite| suite.tls13().is_none())
            .map(suite_name)
            .collect();
        assert!(!allows_suites(&of_tls12.join(",")));
        assert!(!allows_suites("TLS_RSA_WITH_3DES_EDE_CBC_SHA"));
    }

    /// Each setting is checked by itself, so any combination of values they
    /// accept must work.
    #[test]
    fn every_combination_the_settings_accept_makes_a_configuration() {
        for (floor, _) in FLOORS {
            for group in ALL_KX_GROUPS {
                for suite in ALL_CIPHER_SUITES
                    .iter()
                    .filter(|suite| suite.tls13().is_some())
                {
                    let text = PolicyText {
                        floor: (*floor).to_owned(),
                        groups: group_name(*group),
                        suites: suite_name(suite),
                    };
                    assert!(allows_groups(&text.groups) && allows_suites(&text.suites));
                    let policy = Policy::read(&text).expect("allowed");
                    crate::server::tests::builds(&policy);
                    crate::server::tests::builds(&policy.for_smtp());
                }
            }
        }
    }

    #[test]
    fn smtp_never_offers_post_quantum_groups_alone() {
        for group in ALL_KX_GROUPS {
            let policy = with(|policy| policy.groups = group_name(*group)).expect("a group");
            let before = names(&policy);
            let after = names(&policy.for_smtp());
            assert_eq!(after[..before.len()], before);
            if is_classical(*group) {
                assert_eq!(after, before);
            } else {
                assert!(after.contains(&NamedGroup::X25519), "{after:?}");
            }
        }
    }

    fn adds(all: &[SupportedCipherSuite], own: &[SupportedCipherSuite], version: ProtocolVersion) {
        let defaults = DEFAULT_CIPHER_SUITES.iter();
        for suite in defaults.filter(|suite| suite.version().version == version) {
            let there = all.iter().filter(|one| *one == suite).count();
            assert_eq!(there, 1, "{suite:?} {own:?}");
        }
        assert_eq!(all[..own.len()], *own, "its own come first");
    }

    /// A server that refuses the version is had in plaintext, and so is one that can
    /// use none of the suites: it must have been offered each one.
    #[test]
    fn a_mail_server_is_offered_every_version_and_suite_of_tls_1_2_whatever_the_settings() {
        let of_tls12 = |suite: &&SupportedCipherSuite| suite.tls13().is_none();
        let second = ALL_CIPHER_SUITES.iter().filter(of_tls12).map(Some);
        for (first, second) in ALL_CIPHER_SUITES
            .iter()
            .filter(|suite| !of_tls12(suite))
            .flat_map(|first| {
                second
                    .clone()
                    .chain([None])
                    .map(move |second| (first, second))
            })
        {
            for group in ALL_KX_GROUPS {
                let own: Vec<_> = [Some(first), second]
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect();
                let text = PolicyText {
                    floor: "1.3".to_owned(),
                    groups: group_name(*group),
                    suites: joined(&own, suite_name),
                };
                let policy = Policy::read(&text).expect("allowed").for_mail_servers();
                adds(&policy.suites, &own, ProtocolVersion::TLSv1_2);
                let others = &policy.suites[own.len()..];
                assert!(others.iter().all(|suite| of_tls12(&suite)), "{text:?}");
                let last = policy.clone().before_plaintext();
                adds(&last.suites, &own, ProtocolVersion::TLSv1_2);
                adds(&last.suites, &own, ProtocolVersion::TLSv1_3);
                let classical = policy.clone().with_classical_groups_alone();
                for policy in [policy, classical] {
                    for version in crate::dane::VERSIONS {
                        let has = |one: &SupportedCipherSuite| one.version() == *version;
                        assert!(policy.suites.iter().any(has), "{text:?} {version:?}");
                        let has =
                            |one: &&dyn SupportedKxGroup| one.usable_for_version(version.version);
                        assert!(policy.groups.iter().any(has), "{text:?} {version:?}");
                    }
                }
            }
        }
        let own = with(|_| ()).expect("the default").for_mail_servers();
        assert_eq!(own.suites, DEFAULT_CIPHER_SUITES);
    }

    #[test]
    fn a_description_names_everything_there_is() {
        for group in ALL_KX_GROUPS {
            assert!(describe_groups().contains(&group_name(*group)));
        }
        for suite in ALL_CIPHER_SUITES {
            assert!(describe_suites().contains(&suite_name(suite)));
        }
        for (floor, _) in FLOORS {
            assert!(describe_floor().contains(floor));
        }
    }
}
