//! TLS of Tabellarius (layer L2, AD-10): this crate alone builds rustls
//! configurations and holds the certificates in use.
//!
//! # Policy
//!
//! The protocol floor, the key exchange groups and the cipher suites are
//! settings, which this crate cannot read: the binary injects a
//! [`PolicySource`], read at each new handshake, so a change is followed by
//! the next one. The texts a setting may hold are those [`Policy::read`]
//! accepts; the three `allows_*` functions and their descriptions go into
//! the registrations.
//!
//! # Certificates
//!
//! [`Certificates`] is a snapshot by exact name, replaced whole. A
//! handshake takes its certificate and the key of it in one reading, so a
//! replacement under way gives it the old pair or the new one. A peer that
//! asks for another name, or for none, is refused: no certificate is made
//! up for it. On SMTP it gets the one of the mail host instead, expired or
//! not, since a refusal would only make it send in plaintext
//! ([`Serves::Smtp`]). Where clients sign in, on IMAP and for submission, a peer
//! that asks for none gets the one of the mail host while it is valid
//! ([`Serves::Imap`], [`Serves::Submission`]). Whether there is one to offer
//! `STARTTLS` with is for [`ServerTls::has_certificate_whatever_its_dates`] to
//! say on port 25, and for [`ServerTls::has_valid_certificate`] elsewhere.
//! [`Certificate::validity`] gives its dates, for who orders the certificates.
//!
//! rustls reads the name a peer asks for before a certificate is chosen, on
//! SMTP too. It drops one final dot, takes an IP address for no name, and
//! refuses with an alert a name no host can have, such as one with a space.
//!
//! A key is an opaque handle of `crypto`, which rustls signs with through
//! an adapter: its bytes never come here.
//!
//! # `acme-tls/1`
//!
//! A peer that offers the protocol of the TLS-ALPN-01 challenge (RFC 8737)
//! is a certification authority verifying one. It gets the certificate of
//! the challenge in progress for the name it asks, and the connection ends
//! with the handshake; without one it is refused.
//!
//! # The proof of a connection
//!
//! [`TlsProof`] comes from a connection whose handshake is over and from
//! nothing else: what asks for one is not reached in plaintext.
//!
//! # Clients
//!
//! [`ClientTls`] connects under the same policy, trusting the certification
//! authorities of the operating system ([`TrustAnchors::of_system`]).
//!
//! [`CertificateCheck::Records`] trusts the TLSA records of the host
//! instead (`dane`), and never both: a certificate of a public authority does
//! not make up for one that matches no record.
//!
//! [`ClientTls::connect_to_mail_server`] has the certificate checked as its
//! caller says ([`CertificateCheck`]), which may be not at all, and offers what
//! the settings say or the classical groups among it alone ([`Offer`]).

#![forbid(unsafe_code)]

mod certificates;
mod client;
mod dane;
mod faults;
mod mail_client;
mod policy;
mod proof;
mod server;
mod signer;
mod validity;
#[cfg(any(test, feature = "test-verifier"))]
pub mod verifier;

/// Whether this build carries `verifier`, a client that accepts any
/// certificate: the binary refuses to start when it does.
pub const TEST_ONLY_FEATURES_ENABLED: bool = cfg!(feature = "test-verifier");

#[cfg(test)]
mod dane_tests;
#[cfg(test)]
mod mail_client_tests;
#[cfg(test)]
mod tests;

pub use certificates::{Certificate, Certificates, ChainError};
pub use client::{
    CertificateFault, ClientStream, ClientTls, ConnectError, SharedAnchors, TrustAnchors,
    TrustAnchorsError,
};
pub use dane::{MatchesNoRecord, UsableRecords};
pub use mail_client::{
    CertificateCheck, Groups, MailStream, Offer, versions_offered_to_mail_servers,
};
pub use policy::{
    DEFAULT_FLOOR, DEFAULT_GROUPS, DEFAULT_SUITES, InvalidPolicy, Policy, PolicySource, PolicyText,
    allows_floor, allows_groups, allows_suites, describe_floor, describe_groups, describe_suites,
};
pub use proof::TlsProof;
pub use server::{
    Accepted, ChallengeAnswer, HandshakeError, Negotiated, ServerStream, ServerTls, Serves,
};
pub use validity::Validity;
