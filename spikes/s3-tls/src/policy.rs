//! The AD-10 transport policy under test: key exchange groups, protocol
//! versions, and the rustls client and server configurations built from
//! them. Every list is derived from the aws-lc-rs provider's own group list,
//! so a provider upgrade that adds a group is classified, not ignored.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, SupportedProtocolVersion};

/// TLS 1.3 preferred, TLS 1.2 the floor (NFR-18). rustls implements nothing
/// older, so TLS 1.0 and 1.1 cannot be negotiated by construction.
pub static VERSIONS: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// The hybrid group offered first on every listener and outbound.
pub const PREFERRED_HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Classical,
    Hybrid,
    PurePostQuantum,
}

/// How a named group protects the key exchange; `None` for a group this
/// spike does not know, which the unit tests refuse in the provider list.
pub fn kind(group: NamedGroup) -> Option<GroupKind> {
    match group {
        NamedGroup::X25519
        | NamedGroup::X448
        | NamedGroup::secp256r1
        | NamedGroup::secp384r1
        | NamedGroup::secp521r1
        | NamedGroup::FFDHE2048
        | NamedGroup::FFDHE3072
        | NamedGroup::FFDHE4096
        | NamedGroup::FFDHE6144
        | NamedGroup::FFDHE8192 => Some(GroupKind::Classical),
        NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768 => Some(GroupKind::Hybrid),
        NamedGroup::MLKEM512 | NamedGroup::MLKEM768 | NamedGroup::MLKEM1024 => {
            Some(GroupKind::PurePostQuantum)
        }
        _ => None,
    }
}

/// Every group the aws-lc-rs provider implements, pure post-quantum ones
/// included.
pub fn provider_groups() -> &'static [&'static dyn SupportedKxGroup] {
    aws_lc_rs::ALL_KX_GROUPS
}

/// The classical groups of the provider, X25519 first: rustls sends a key
/// share for the first group only, and X25519 is the one most peers take.
pub fn classical() -> Vec<&'static dyn SupportedKxGroup> {
    let mut groups: Vec<_> = provider_groups()
        .iter()
        .copied()
        .filter(|group| kind(group.name()) == Some(GroupKind::Classical))
        .collect();
    groups.sort_by_key(|group| group.name() != NamedGroup::X25519);
    groups
}

/// X25519MLKEM768 first, then the classical groups: the list of the first
/// outbound attempt and of every listener.
pub fn hybrid_first() -> Vec<&'static dyn SupportedKxGroup> {
    provider_groups()
        .iter()
        .copied()
        .filter(|group| group.name() == PREFERRED_HYBRID)
        .chain(classical())
        .collect()
}

pub fn group_names(groups: &[&'static dyn SupportedKxGroup]) -> Vec<String> {
    groups
        .iter()
        .map(|group| format!("{:?}", group.name()))
        .collect()
}

pub fn offers_pure_post_quantum(groups: &[&'static dyn SupportedKxGroup]) -> bool {
    groups
        .iter()
        .any(|group| kind(group.name()) == Some(GroupKind::PurePostQuantum))
}

fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    })
}

/// A client configuration offering `groups`, with a certificate verifier
/// chosen by the caller (opportunistic port 25 records, it does not verify).
pub fn client_config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> Result<rustls::ClientConfig, rustls::Error> {
    Ok(
        rustls::ClientConfig::builder_with_provider(provider(groups))
            .with_protocol_versions(VERSIONS)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    )
}

/// The listener's provider: the same groups as the first outbound attempt.
pub fn server_provider() -> Arc<CryptoProvider> {
    provider(hybrid_first())
}

/// The listener configuration: the same groups and floor as the client.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(server_provider())
        .with_protocol_versions(VERSIONS)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::RecordingVerifier;

    fn names(groups: &[&'static dyn SupportedKxGroup]) -> Vec<NamedGroup> {
        groups.iter().map(|group| group.name()).collect()
    }

    #[test]
    fn every_provider_group_is_classified() {
        for group in provider_groups() {
            assert!(
                kind(group.name()).is_some(),
                "{:?} has no classification",
                group.name()
            );
        }
    }

    #[test]
    fn no_pure_post_quantum_group_is_ever_offered() {
        let pure: Vec<_> = provider_groups()
            .iter()
            .filter(|group| kind(group.name()) == Some(GroupKind::PurePostQuantum))
            .collect();
        assert!(
            !pure.is_empty(),
            "the provider has pure post-quantum groups, so the filter is exercised"
        );
        for (side, groups) in [("hybrid-first", hybrid_first()), ("classical", classical())] {
            assert!(
                !offers_pure_post_quantum(&groups),
                "{side} offers a pure post-quantum group: {:?}",
                names(&groups)
            );
        }
    }

    #[test]
    fn hybrid_first_offers_x25519mlkem768_then_classical_only() {
        let groups = hybrid_first();
        assert_eq!(groups[0].name(), PREFERRED_HYBRID);
        for group in &groups[1..] {
            assert_eq!(
                kind(group.name()),
                Some(GroupKind::Classical),
                "{:?}",
                group.name()
            );
        }
        assert_eq!(names(&groups[1..]), names(&classical()));
    }

    #[test]
    fn classical_list_has_no_post_quantum_component() {
        let groups = classical();
        assert!(!groups.is_empty());
        assert_eq!(groups[0].name(), NamedGroup::X25519);
        for group in &groups {
            assert_eq!(
                kind(group.name()),
                Some(GroupKind::Classical),
                "{:?}",
                group.name()
            );
        }
    }

    #[test]
    fn versions_are_tls13_then_tls12_only() {
        let versions: Vec<_> = VERSIONS.iter().map(|version| version.version).collect();
        assert_eq!(
            versions,
            [
                rustls::ProtocolVersion::TLSv1_3,
                rustls::ProtocolVersion::TLSv1_2
            ]
        );
    }

    #[test]
    fn client_configs_carry_exactly_the_policy_groups() {
        for groups in [hybrid_first(), classical()] {
            let config = client_config(groups.clone(), Arc::new(RecordingVerifier::new()))
                .expect("the client config builds");
            assert_eq!(names(&config.crypto_provider().kx_groups), names(&groups));
            assert!(!offers_pure_post_quantum(
                &config.crypto_provider().kx_groups
            ));
        }
    }

    #[test]
    fn the_server_offers_the_hybrid_first_list() {
        let groups = &server_provider().kx_groups;
        assert_eq!(names(groups), names(&hybrid_first()));
        assert!(!offers_pure_post_quantum(groups));
    }
}
