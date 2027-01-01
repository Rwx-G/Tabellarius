//! Connections to mail servers (story 5.4b), of which most show a certificate
//! nobody vouches for.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::KeyPair;
use rustls::crypto::aws_lc_rs::{ALL_KX_GROUPS, kx_group};
use rustls::pki_types::PrivateKeyDer;
use rustls::version::{TLS12, TLS13};
use rustls::{NamedGroup, ProtocolVersion};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::TRUST_ANCHORS_AGE_MAX;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use crate::dane_tests::{BASE, Made, Server, client_with, expired};
use crate::policy::{PolicyText, allows_floor, allows_groups};
use crate::tests::{anchors_of, authority_anchors};
use crate::{
    CertificateCheck, CertificateFault, ClientTls, ConnectError, Groups, MailStream, Negotiated,
    SharedAnchors, versions_offered_to_mail_servers,
};

async fn connect(
    client: &ClientTls,
    check: &CertificateCheck,
    near: DuplexStream,
) -> Result<MailStream<DuplexStream>, ConnectError> {
    let offer = client.offer(Groups::AsSet, false)?;
    client
        .connect_to_mail_server(&offer, check, BASE, near)
        .await
}

/// What a first message offers: its groups, those it brings a key for, and its
/// versions.
struct FirstMessage {
    groups: Vec<u16>,
    shares: Vec<u16>,
    versions: Vec<u16>,
}

/// Cuts `bytes` after a part whose length is in its first `length_bytes`.
fn part(bytes: &[u8], length_bytes: usize) -> (&[u8], &[u8]) {
    let (length, rest) = bytes.split_at(length_bytes);
    let length = length
        .iter()
        .fold(0, |sum, &byte| sum << 8 | usize::from(byte));
    rest.split_at(length)
}

fn numbers(bytes: &[u8]) -> Vec<u16> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    assert!(rest.is_empty());
    pairs.iter().copied().map(u16::from_be_bytes).collect()
}

/// Reads a ClientHello (RFC 8446, section 4.1.2) out of the records it came in.
fn first_message(mut records: &[u8]) -> FirstMessage {
    let mut message = Vec::new();
    while !records.is_empty() {
        // Its type and its version.
        let (fragment, rest) = part(&records[3..], 2);
        message.extend_from_slice(fragment);
        records = rest;
    }
    let (body, _) = part(&message[1..], 3);
    // The version and the random.
    let (_, rest) = part(&body[34..], 1);
    let (_, rest) = part(rest, 2);
    let (_, rest) = part(rest, 1);
    let (mut extensions, _) = part(rest, 2);
    let mut found = FirstMessage {
        groups: Vec::new(),
        shares: Vec::new(),
        versions: Vec::new(),
    };
    while !extensions.is_empty() {
        let (kind, rest) = extensions.split_at(2);
        let (data, rest) = part(rest, 2);
        extensions = rest;
        match numbers(kind)[..] {
            [10] => found.groups = numbers(part(data, 2).0),
            [43] => found.versions = numbers(part(data, 1).0),
            [51] => {
                let (mut shares, _) = part(data, 2);
                while !shares.is_empty() {
                    let (group, rest) = shares.split_at(2);
                    found.shares.extend(numbers(group));
                    shares = part(rest, 2).1;
                }
            }
            _ => {}
        }
    }
    found
}

/// The first message of a connection that offers `groups`, and that plaintext
/// follows or not.
async fn said_first(client: &ClientTls, groups: Groups, or_plaintext: bool) -> FirstMessage {
    let (near, mut far) = duplex(64 * 1024);
    let offer = client.offer(groups, or_plaintext).expect("a policy");
    let check = CertificateCheck::Nothing;
    let connecting = client.connect_to_mail_server(&offer, &check, BASE, near);
    let hear = async {
        let mut heard = vec![0; 16 * 1024];
        let read = far.read(&mut heard).await.expect("it says hello");
        heard.truncate(read);
        drop(far);
        heard
    };
    let (failed, heard) = tokio::join!(connecting, hear);
    assert!(failed.is_err());
    first_message(&heard)
}

/// The groups no TLS 1.2 has, by their numbers (RFC 9794 and IANA).
fn is_post_quantum(group: u16) -> bool {
    (0x0200..0x0300).contains(&group) || (0x11eb..=0x11ed).contains(&group)
}

/// Each group alone, and each two of them in either order.
fn every_setting() -> Vec<Vec<NamedGroup>> {
    let all = || ALL_KX_GROUPS.iter().map(|group| group.name());
    let pairs = all().flat_map(|one| all().map(move |other| vec![one, other]));
    let pairs = pairs.filter(|pair| pair[0] != pair[1]);
    all().map(|one| vec![one]).chain(pairs).collect()
}

#[tokio::test]
async fn a_classical_group_is_offered_whatever_is_set_and_nothing_else_by_a_classical_retry() {
    for setting in every_setting() {
        let names: Vec<String> = setting.iter().map(|group| format!("{group:?}")).collect();
        let text = names.join(",");
        assert!(allows_groups(&text), "{text}");
        let client = client_with(PolicyText {
            groups: text.clone(),
            ..PolicyText::default()
        });
        let set: Vec<u16> = setting.into_iter().map(u16::from).collect();
        let has_post_quantum = set.iter().copied().any(is_post_quantum);

        let heard = said_first(&client, Groups::AsSet, false).await;
        assert_eq!(heard.groups[..set.len()], set, "{text}: in its order");
        assert!(!heard.groups.iter().all(|&group| is_post_quantum(group)));
        let offer = client.offer(Groups::AsSet, false).expect("a policy");
        assert_eq!(offer.has_post_quantum(), has_post_quantum, "{text}");

        let heard = said_first(&client, Groups::Classical, false).await;
        assert!(!heard.groups.is_empty() && !heard.shares.is_empty());
        for &group in heard.groups.iter().chain(&heard.shares) {
            assert!(!is_post_quantum(group), "{text}: {group:#x}");
        }
        let classical = set.iter().filter(|&&group| !is_post_quantum(group));
        let classical: BTreeSet<_> = classical.copied().collect();
        if !classical.is_empty() {
            assert_eq!(heard.groups.into_iter().collect::<BTreeSet<_>>(), classical);
        }
        let offer = client.offer(Groups::Classical, false).expect("a policy");
        assert!(!offer.has_post_quantum());
    }
}

/// Under a policy the groups of the settings hold alone, and so they do while
/// another handshake would follow.
#[tokio::test]
async fn every_default_classical_group_is_offered_before_plaintext_after_those_that_are_set() {
    let defaults = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ]
    .map(u16::from);
    for setting in every_setting() {
        let names: Vec<String> = setting.iter().map(|group| format!("{group:?}")).collect();
        let text = names.join(",");
        let client = client_with(PolicyText {
            groups: text.clone(),
            ..PolicyText::default()
        });
        let set: Vec<u16> = setting.into_iter().map(u16::from).collect();
        let has_post_quantum = set.iter().copied().any(is_post_quantum);
        for groups in [Groups::AsSet, Groups::Classical] {
            let without = said_first(&client, groups, false).await.groups;
            let before = said_first(&client, groups, true).await.groups;
            assert_eq!(before[..without.len()], without, "{text}");
            if groups == Groups::AsSet && has_post_quantum {
                assert_eq!(before, without, "{text}");
                continue;
            }
            let own = without.iter().filter(|group| !defaults.contains(group));
            let expected: BTreeSet<u16> = own.chain(&defaults).copied().collect();
            assert_eq!(before.len(), expected.len(), "{text}: none twice");
            let before: BTreeSet<u16> = before.into_iter().collect();
            assert_eq!(before, expected, "{text}");
        }
    }
}

/// The one with the certificate of the server cannot be the suite that is set, or
/// its group is another: the handshake works all the same before plaintext.
#[tokio::test]
async fn a_narrow_setting_sends_no_mail_in_plaintext_that_a_default_would_protect() {
    let made = Made::new("anybody", "other.example.net", None, |_| ());
    let key = made.key.serialize_der();
    let key = PrivateKeyDer::try_from(key).expect("a key");
    let default = PolicyText::default();
    let (only_x25519, p256) = ("X25519", kx_group::SECP256R1);
    for (version, group, groups, suites, holds_under_a_policy) in [
        // The key of the server is none of RSA.
        (
            &TLS12,
            kx_group::X25519,
            only_x25519,
            "TLS13_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            true,
        ),
        (&TLS12, p256, only_x25519, &*default.suites, false),
        (&TLS13, p256, only_x25519, &*default.suites, false),
    ] {
        for or_plaintext in [true, false] {
            let client = client_with(PolicyText {
                groups: groups.to_owned(),
                suites: suites.to_owned(),
                ..PolicyText::default()
            });
            let connected = Server::with_group(group, version, &[&made], &key)
                .shake_and_read(
                    async |near| {
                        let offer = client.offer(Groups::AsSet, or_plaintext)?;
                        let check = CertificateCheck::Nothing;
                        client
                            .connect_to_mail_server(&offer, &check, BASE, near)
                            .await
                    },
                    |connected| &mut connected.stream,
                )
                .await;
            let case = format!("{version:?} {groups} {suites} {or_plaintext}");
            let works = or_plaintext || holds_under_a_policy;
            assert_eq!(connected.is_ok(), works, "{case}: {:?}", connected.err());
        }
    }
}

#[tokio::test]
async fn by_default_the_hybrid_group_comes_first_with_its_key_and_tls_1_2_is_offered_too() {
    let client = client_with(PolicyText::default());
    let heard = said_first(&client, Groups::AsSet, false).await;
    assert_eq!(heard.groups[0], u16::from(NamedGroup::X25519MLKEM768));
    assert!(
        heard
            .shares
            .contains(&u16::from(NamedGroup::X25519MLKEM768))
    );
    let versions = [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2].map(u16::from);
    assert_eq!(heard.versions, versions);
}

#[tokio::test]
async fn a_setting_that_changes_holds_for_the_next_connection() {
    let policy = Arc::new(Mutex::new(PolicyText::default()));
    let in_use = Arc::clone(&policy);
    let client = ClientTls::new(
        Arc::new(move || in_use.lock().expect("no panic").clone()),
        Arc::new(ManualClock::new(0)),
    );
    for groups in ["secp384r1", "X25519,secp256r1"] {
        policy.lock().expect("no panic").groups = groups.to_owned();
        let heard = said_first(&client, Groups::AsSet, false).await;
        assert_eq!(heard.groups.len(), groups.split(',').count(), "{groups}");
    }
}

/// What a server says to the first message, and whether it thereby refuses the
/// versions.
#[tokio::test]
async fn a_refusal_of_the_version_is_told_from_any_other_failure() {
    const PROTOCOL_VERSION: u8 = 70;
    const HANDSHAKE_FAILURE: u8 = 40;
    let alert = |kind| vec![21, 3, 1, 0, 2, 2, kind];
    // A ServerHello with this version, a random, no session, a suite of TLS 1.2
    // that was offered and no compression.
    let hello = |minor| {
        let random = [7; 32];
        let body = [&[3, minor][..], &random, &[0, 0xc0, 0x2f, 0]].concat();
        let length = u8::try_from(body.len()).expect("short");
        let message = [&[2, 0, 0, length][..], &body].concat();
        [&[22, 3, minor, 0, length + 4][..], &message].concat()
    };
    for (said, is_refusal) in [
        (alert(PROTOCOL_VERSION), true),
        (hello(2), true),
        (hello(1), true),
        (alert(HANDSHAKE_FAILURE), false),
        (b"500 what?\r\n".to_vec(), false),
        (Vec::new(), false),
    ] {
        let client = client_with(PolicyText::default());
        let (near, mut far) = duplex(64 * 1024);
        far.write_all(&said).await.expect("room for it");
        far.shutdown().await.expect("ended");
        let failed = connect(&client, &CertificateCheck::Nothing, near).await;
        let error = failed.err().expect("no handshake");
        assert_eq!(error.refuses_version(), is_refusal, "{said:?}: {error}");
    }
}

#[tokio::test]
async fn suites_of_tls_1_3_alone_keep_no_server_of_tls_1_2_from_tls() {
    let made = Made::new("anybody", "other.example.net", None, |_| ());
    let client = client_with(PolicyText {
        suites: "TLS13_AES_256_GCM_SHA384".to_owned(),
        ..PolicyText::default()
    });
    let check = CertificateCheck::Nothing;
    let stream = Server::new(&TLS12, &[&made], &made.key)
        .shake_and_read(
            async |near| connect(&client, &check, near).await,
            |connected| &mut connected.stream,
        )
        .await
        .expect("connected");
    let negotiated = Negotiated::of_client(&stream.stream).expect("a handshake");
    assert_eq!(negotiated.version, "TLSv1.2");
}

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
                    async |near| connect(&client, &check, near).await,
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
            async |near| connect(&client, &check, near).await,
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
                    async |near| connect(&client, &check, near).await,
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
            async |near| connect(&client, &check, near).await,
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
    let failed = connect(&client, &check, near).await;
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
                    async |near| connect(&client, check, near).await,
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
