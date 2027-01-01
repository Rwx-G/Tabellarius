//! Connections to mail servers (story 5.4b), of which most show a certificate
//! nobody vouches for.

use std::sync::Arc;
use std::time::Duration;

use rcgen::KeyPair;
use rustls::version::{TLS12, TLS13};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::TRUST_ANCHORS_AGE_MAX;
use tokio::io::{AsyncWriteExt, duplex};

use crate::dane_tests::{BASE, Made, Server, client_with, expired};
use crate::policy::{PolicyText, allows_floor};
use crate::tests::{anchors_of, authority_anchors};
use crate::{
    CertificateCheck, CertificateFault, ConnectError, Negotiated, SharedAnchors,
    versions_offered_to_mail_servers,
};

#[tokio::test]
async fn unchecked_any_certificate_will_do_and_so_will_any_signature() {
    let late = Made::new("anybody", "other.example.net", None, expired);
    let other_key = KeyPair::generate().expect("generated");
    for version in [&TLS12, &TLS13] {
        for key in [&late.key, &other_key] {
            let client = client_with(PolicyText::default());
            let check = CertificateCheck::Nothing;
            let stream = Server::new(version, &[&late], key)
                .shake_and_read(
                    async |near| client.connect_to_mail_server(&check, BASE, near).await,
                    |connected| &mut connected.stream,
                )
                .await
                .expect("connected");
            assert!(stream.refused.is_none());
            let negotiated = Negotiated::of_client(&stream.stream).expect("a handshake");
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
        .shake_and_read(
            async |near| client.connect_to_mail_server(&check, BASE, near).await,
            |connected| &mut connected.stream,
        )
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
                .shake_and_read(
                    async |near| client.connect_to_mail_server(&check, BASE, near).await,
                    |connected| &mut connected.stream,
                )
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
        .shake_and_read(
            async |near| client.connect_to_mail_server(&check, BASE, near).await,
            |connected| &mut connected.stream,
        )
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
    let reported = |anchors: &crate::TrustAnchors| CertificateCheck::Reported(anchors.clone());
    assert_eq!(reported(&one), reported(&one));
    assert_ne!(reported(&one), reported(&other));
    assert_ne!(reported(&one), of(&one));
    assert_ne!(reported(&one), CertificateCheck::Nothing);
}

/// The same certificates, refused by the one check and told by the other.
#[tokio::test]
async fn what_is_refused_with_authorities_is_told_where_it_is_reported() {
    let authority = Made::authority("authority", None);
    let anchors = anchors_of(&authority.der).await;
    let right = Made::server(Some(&authority));
    let by_authority = |host, change: fn(&mut rcgen::CertificateParams)| {
        Made::new("server", host, Some(&authority), change)
    };
    let other = by_authority("other.example.net", |_| {});
    let late = by_authority(BASE, expired);
    let early = by_authority(BASE, |params| {
        params.not_before = rcgen::date_time_ymd(2030, 1, 1);
    });
    let stranger = Made::server(None);
    // As many tools make them: signed by itself, and an authority.
    let own_authority = Made::new("server", BASE, None, |params| {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    });
    let client = client_with(PolicyText::default());
    for version in [&TLS12, &TLS13] {
        for (shown, key, fault) in [
            (&right, &right.key, None),
            (&other, &other.key, Some(CertificateFault::Name)),
            (&late, &late.key, Some(CertificateFault::Expired)),
            (&early, &early.key, Some(CertificateFault::Other)),
            (&stranger, &stranger.key, Some(CertificateFault::Untrusted)),
            (
                &own_authority,
                &own_authority.key,
                Some(CertificateFault::Untrusted),
            ),
            // Somebody else has the key.
            (&right, &other.key, Some(CertificateFault::Other)),
        ] {
            let connect = async |check: &CertificateCheck| {
                let server = Server::new(version, &[shown], key);
                let shaken = server.shake_and_read(
                    async |near| client.connect_to_mail_server(check, BASE, near).await,
                    |connected| &mut connected.stream,
                );
                shaken.await
            };
            let checked = connect(&CertificateCheck::Authorities(anchors.clone())).await;
            let refused = checked.err().and_then(|error| error.certificate_fault());
            assert_eq!(refused, fault);
            let reported = connect(&CertificateCheck::Reported(anchors.clone())).await;
            let refused = reported.expect("connected").refused;
            let told = refused.and_then(|error| error.certificate_fault());
            assert_eq!(told, fault);
        }
    }
}

#[tokio::test]
async fn the_authorities_are_read_once_for_those_who_use_them_at_the_same_time() {
    let authority = Made::authority("authority", None);
    let name = format!("tabellarius-tls-shared-{}.pem", std::process::id());
    let file = std::env::temp_dir().join(name);
    std::fs::write(&file, crate::tests::pem(&authority.der)).expect("written");
    let clock = Arc::new(ManualClock::new(0));
    let mut shared = SharedAnchors::of_system(Arc::clone(&clock) as _);
    shared.file = Some(file.clone());

    let first = shared.get().await.expect("read");
    clock.elapse(TRUST_ANCHORS_AGE_MAX - Duration::from_millis(1));
    let second = shared.get().await.expect("there");
    assert!(first.is(&second));
    clock.elapse(Duration::from_millis(1));
    let third = shared.get().await.expect("read again");
    assert!(!first.is(&third), "as old as they may get");
    std::fs::remove_file(&file).expect("removed");
    assert!(shared.get().await.is_ok(), "somebody has them");
    drop((first, second, third));
    assert!(shared.get().await.is_err(), "nobody has them any more");
}
