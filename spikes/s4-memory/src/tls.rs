//! The S3 TLS configuration (story 1.3, `spikes/s3-tls/src/policy.rs`):
//! rustls on aws-lc-rs, TLS 1.3 then TLS 1.2, X25519MLKEM768 offered first
//! then the classical groups with X25519 first, no pure post-quantum group.
//! The group selection is S3's, reduced to what a listener and the load
//! client need; the client verifies the server against the test CA.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, RootCertStore, SupportedProtocolVersion};

static VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

fn is_classical(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519
            | NamedGroup::X448
            | NamedGroup::secp256r1
            | NamedGroup::secp384r1
            | NamedGroup::secp521r1
            | NamedGroup::FFDHE2048
            | NamedGroup::FFDHE3072
            | NamedGroup::FFDHE4096
            | NamedGroup::FFDHE6144
            | NamedGroup::FFDHE8192
    )
}

/// X25519MLKEM768 first, then the classical groups, X25519 first (S3
/// `policy::hybrid_first`).
fn hybrid_first() -> Vec<&'static dyn SupportedKxGroup> {
    let mut classical: Vec<&'static dyn SupportedKxGroup> = aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .copied()
        .filter(|group| is_classical(group.name()))
        .collect();
    classical.sort_by_key(|group| group.name() != NamedGroup::X25519);
    aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .copied()
        .filter(|group| group.name() == NamedGroup::X25519MLKEM768)
        .chain(classical)
        .collect()
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: hybrid_first(),
        ..aws_lc_rs::default_provider()
    })
}

/// The listener configuration: the chain in `chain_pem`, leaf first.
pub fn server_config(chain_pem: &str, key_pem: &str) -> Result<rustls::ServerConfig, String> {
    let chain = CertificateDer::pem_file_iter(chain_pem)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| format!("{chain_pem}: {error}"))?;
    let key =
        PrivateKeyDer::from_pem_file(key_pem).map_err(|error| format!("{key_pem}: {error}"))?;
    rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(VERSIONS)
        .and_then(|builder| builder.with_no_client_auth().with_single_cert(chain, key))
        .map_err(|error| format!("server TLS configuration: {error}"))
}

/// The load client's configuration, trusting only the test CA.
pub fn client_config(ca_pem: &str) -> Result<rustls::ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    for certificate in
        CertificateDer::pem_file_iter(ca_pem).map_err(|error| format!("{ca_pem}: {error}"))?
    {
        let certificate = certificate.map_err(|error| format!("{ca_pem}: {error}"))?;
        roots
            .add(certificate)
            .map_err(|error| format!("{ca_pem}: {error}"))?;
    }
    rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(VERSIONS)
        .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
        .map_err(|error| format!("client TLS configuration: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_first_then_classical_with_x25519_first() {
        let groups = hybrid_first();
        assert_eq!(groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(groups[1].name(), NamedGroup::X25519);
        assert!(groups[1..].iter().all(|group| is_classical(group.name())));
    }
}
