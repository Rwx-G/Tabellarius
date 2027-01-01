//! Connections to mail servers (story 5.4b), of which most show a certificate
//! nobody vouches for.

use rcgen::KeyPair;
use rustls::version::{TLS12, TLS13};
use tokio::io::{AsyncWriteExt, duplex};

use crate::dane_tests::{BASE, Made, Server, client_with, expired};
use crate::policy::{PolicyText, allows_floor};
use crate::tests::{anchors_of, authority_anchors};
use crate::{CertificateCheck, ConnectError, Negotiated, versions_offered_to_mail_servers};

#[tokio::test]
async fn unchecked_any_certificate_will_do_and_so_will_any_signature() {
    let late = Made::new("anybody", "other.example.net", None, expired);
    let other_key = KeyPair::generate().expect("generated");
    for version in [&TLS12, &TLS13] {
        for key in [&late.key, &other_key] {
            let client = client_with(PolicyText::default());
            let check = CertificateCheck::Nothing;
            let stream = Server::new(version, &[&late], key)
                .shake(async |near| client.connect_to_mail_server(&check, BASE, near).await)
                .await
                .expect("connected");
            let negotiated = Negotiated::of_client(&stream).expect("a handshake");
            assert!(versions_offered_to_mail_servers().contains(&negotiated.version));
            assert_eq!(negotiated.group, Some("X25519"));
        }
    }
}

#[tokio::test]
async fn with_authorities_a_certificate_they_do_not_vouch_for_is_refused() {
    let stranger = Made::server(None);
    let check = CertificateCheck::Authorities(authority_anchors().await);
    let client = client_with(PolicyText::default());
    let refused = Server::new(&TLS13, &[&stranger], &stranger.key)
        .shake(async |near| client.connect_to_mail_server(&check, BASE, near).await)
        .await;
    assert!(matches!(refused, Err(ConnectError::Certificate(_))));
}

#[tokio::test]
async fn with_authorities_a_certificate_has_to_be_for_the_name_of_the_server() {
    let authority = Made::authority("authority", None);
    let check = CertificateCheck::Authorities(anchors_of(&authority.der).await);
    let right = Made::server(Some(&authority));
    let other = Made::new("server", "other.example.net", Some(&authority), |_| {});
    for version in [&TLS12, &TLS13] {
        for (shown, is_taken) in [(&right, true), (&other, false)] {
            let client = client_with(PolicyText::default());
            let connected = Server::new(version, &[shown], &shown.key)
                .shake(async |near| client.connect_to_mail_server(&check, BASE, near).await)
                .await;
            match connected {
                Ok(_) => assert!(is_taken),
                Err(ConnectError::Certificate(_)) => assert!(!is_taken),
                Err(error) => panic!("{error}"),
            }
        }
    }
}

#[tokio::test]
async fn a_server_of_tls_1_2_has_mail_over_tls_whatever_the_floor() {
    const FLOOR: &str = "1.3";
    assert!(allows_floor(FLOOR));
    let made = Made::server(None);
    let client = client_with(PolicyText {
        floor: FLOOR.to_owned(),
        ..PolicyText::default()
    });
    let check = CertificateCheck::Nothing;
    let connected = Server::new(&TLS12, &[&made], &made.key)
        .shake(async |near| client.connect_to_mail_server(&check, BASE, near).await)
        .await;
    assert!(connected.is_ok());
}

#[tokio::test]
async fn what_speaks_no_tls_is_an_error_of_the_handshake() {
    let client = client_with(PolicyText::default());
    let (near, mut far) = duplex(64 * 1024);
    far.write_all(b"500 what?\r\n").await.expect("room for it");
    let check = CertificateCheck::Nothing;
    let failed = client.connect_to_mail_server(&check, BASE, near).await;
    assert!(matches!(failed, Err(ConnectError::Handshake(_))));
}

#[tokio::test]
async fn checks_are_the_same_with_the_authorities_that_were_read_at_once_alone() {
    let (one, other) = (authority_anchors().await, authority_anchors().await);
    let of = |anchors: &crate::TrustAnchors| CertificateCheck::Authorities(anchors.clone());
    assert_eq!(of(&one), of(&one));
    assert_ne!(of(&one), of(&other));
    assert_ne!(of(&one), CertificateCheck::Nothing);
    assert_eq!(CertificateCheck::Nothing, CertificateCheck::Nothing);
}
