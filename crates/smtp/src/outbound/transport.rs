//! What the connection to a server has to be.

use tabellarius_queue::TlsRequirement;
use tabellarius_tls::CertificateCheck;

/// What the connection to one server has to be, decided before it is made. One
/// made under another decision is not used in its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transport {
    /// Whether the message may go in plaintext to a server that offers no TLS.
    pub allows_plaintext: bool,
    /// How its certificate is checked.
    pub certificate: CertificateCheck,
}

/// What a message with `requirement` asks of the connection to a server. No
/// other place decides it.
pub fn decide(requirement: TlsRequirement) -> Transport {
    Transport {
        allows_plaintext: requirement == TlsRequirement::Opportunistic,
        certificate: CertificateCheck::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_that_requires_tls_never_goes_in_plaintext() {
        for &requirement in TlsRequirement::ALL {
            let allows = decide(requirement).allows_plaintext;
            assert_eq!(allows, requirement != TlsRequirement::Required);
        }
    }
}
