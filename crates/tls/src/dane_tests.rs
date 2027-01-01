//! Certificates against TLSA records (story 5.7a, I/O matrix), over
//! handshakes with a server that shows any chain, and in numbers against a
//! comparison written apart.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PublicKeyData,
    date_time_ymd,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group, sign::any_supported_type};
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer, ServerName,
    SignatureVerificationAlgorithm, UnixTime,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{HandshakeKind, ServerConfig, SupportedProtocolVersion};
use tabellarius_crypto::sha512;
use tabellarius_dns::TlsaRecords;
use tabellarius_dns::rdata::TLSA;
use tabellarius_types::ManualClock;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio_rustls::TlsConnector;

use crate::dane::Verifier;
use crate::verifier::sha256;
use crate::{
    CertificateCheck, CertificateFault, ClientStream, ClientTls, ConnectError, Groups,
    MatchesNoRecord, Policy, PolicyText, UsableRecords,
};

/// In December 2026.
const AT: i64 = 1_796_515_200_000;
pub(crate) const BASE: &str = "mx.example.org";
const DANE_TA: u8 = 2;
const DANE_EE: u8 = 3;
const VERSIONS: [&SupportedProtocolVersion; 2] = [&TLS12, &TLS13];

/// A certificate with its key.
pub(crate) struct Made {
    params: CertificateParams,
    pub(crate) key: KeyPair,
    pub(crate) der: CertificateDer<'static>,
}

impl Made {
    /// One called `called`, for the host `host`, which `by` signs, or itself.
    pub(crate) fn new(
        called: &str,
        host: &str,
        by: Option<&Self>,
        change: impl FnOnce(&mut CertificateParams),
    ) -> Self {
        let mut params = CertificateParams::new(vec![host.to_owned()]).expect("a name");
        params.distinguished_name.push(DnType::CommonName, called);
        change(&mut params);
        let key = KeyPair::generate().expect("generated");
        let certificate = match by {
            Some(by) => params.signed_by(&key, &Issuer::from_params(&by.params, &by.key)),
            None => params.self_signed(&key),
        };
        let der = certificate.expect("signed").der().clone();
        Self { params, key, der }
    }

    pub(crate) fn authority(called: &str, by: Option<&Self>) -> Self {
        Self::new(called, "ca.example.org", by, |params| {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        })
    }

    /// The certificate of a server called [`BASE`].
    pub(crate) fn server(by: Option<&Self>) -> Self {
        Self::new("server", BASE, by, |_| {})
    }

    /// The data of the TLSA record of this certificate: what is hashed comes
    /// from `rcgen`, and `crypto` tests SHA-512 against the standard.
    fn data(&self, selector: u8, matching: u8) -> Vec<u8> {
        let selected = match selector {
            0 => self.der.to_vec(),
            _ => self.key.subject_public_key_info(),
        };
        match matching {
            0 => selected,
            1 => sha256(&selected),
            _ => sha512(&selected).to_vec(),
        }
    }

    fn record(&self, usage: u8, selector: u8, matching: u8) -> TLSA {
        record(usage, selector, matching, self.data(selector, matching))
    }
}

pub(crate) fn expired(params: &mut CertificateParams) {
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2025, 2, 1);
}

fn record(usage: u8, selector: u8, matching: u8, data: Vec<u8>) -> TLSA {
    TLSA::new(usage.into(), selector.into(), matching.into(), data)
}

fn found(records: &[TLSA]) -> TlsaRecords {
    TlsaRecords {
        base: BASE.to_owned(),
        records: records.to_vec(),
    }
}

/// Shows one chain to anybody, and keeps the names it was asked for.
#[derive(Debug)]
struct Shows {
    chain: Arc<CertifiedKey>,
    asked: Mutex<Vec<Option<String>>>,
}

impl ResolvesServerCert for Shows {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_owned);
        self.asked.lock().expect("not poisoned").push(name);
        Some(Arc::clone(&self.chain))
    }
}

/// A server that shows `chain`, whose key it may not have, with `key`.
pub(crate) struct Server {
    shows: Arc<Shows>,
    config: Arc<ServerConfig>,
}

impl Server {
    pub(crate) fn new(
        version: &'static SupportedProtocolVersion,
        chain: &[&Made],
        key: &KeyPair,
    ) -> Self {
        let key = PrivateKeyDer::try_from(key.serialize_der()).expect("a key");
        // As a server that knows no post-quantum group.
        Self::with_group(kx_group::X25519, version, chain, &key)
    }

    /// One that knows `group` alone.
    #[expect(
        clippy::disallowed_methods,
        reason = "a server that shows what no policy of the crate would"
    )]
    pub(crate) fn with_group(
        group: &'static dyn SupportedKxGroup,
        version: &'static SupportedProtocolVersion,
        chain: &[&Made],
        key: &PrivateKeyDer<'_>,
    ) -> Self {
        let shows = Arc::new(Shows {
            chain: Arc::new(CertifiedKey::new(
                chain.iter().map(|made| made.der.clone()).collect(),
                any_supported_type(key).expect("a key"),
            )),
            asked: Mutex::default(),
        });
        let mut provider = default_provider();
        provider.kx_groups = vec![group];
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .expect("a version")
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&shows) as _);
        Self {
            shows,
            config: Arc::new(config),
        }
    }

    async fn connect(
        &self,
        client: &ClientTls,
        records: &[TLSA],
        names: &[&str],
    ) -> Result<ClientStream<DuplexStream>, ConnectError> {
        let records = UsableRecords::of(&found(records)).expect("one is usable");
        self.shake(async |near| connect(client, records, names, near).await)
            .await
    }

    /// The connection `connect` makes to this server.
    pub(crate) async fn shake<E>(
        &self,
        connect: impl AsyncFnOnce(DuplexStream) -> Result<ClientStream<DuplexStream>, E>,
    ) -> Result<ClientStream<DuplexStream>, E> {
        self.shake_and_read(connect, |stream| stream).await
    }

    /// The connection `connect` makes to this server, whose stream is where
    /// `stream_of` says.
    pub(crate) async fn shake_and_read<C, E>(
        &self,
        connect: impl AsyncFnOnce(DuplexStream) -> Result<C, E>,
        stream_of: impl FnOnce(&mut C) -> &mut ClientStream<DuplexStream>,
    ) -> Result<C, E> {
        let (near, far) = duplex(64 * 1024);
        let accept = async {
            if let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(Arc::clone(&self.config))
                .accept(far)
                .await
            {
                // What it sends lets a client of TLS 1.3 read the tickets.
                stream.write_all(b"!").await.expect("written");
                stream.flush().await.expect("written");
            }
        };
        let connect = async {
            let mut connected = connect(near).await?;
            let read = stream_of(&mut connected).read(&mut [0]).await;
            assert_eq!(read.expect("read"), 1);
            Ok(connected)
        };
        tokio::join!(accept, connect).1
    }
}

/// A connection to a server known by another name than the base domain of
/// `records`.
async fn connect(
    client: &ClientTls,
    records: UsableRecords,
    names: &[&str],
    near: DuplexStream,
) -> Result<ClientStream<DuplexStream>, ConnectError> {
    let check = CertificateCheck::Records {
        records: Arc::new(records),
        names: names.iter().map(|&name| name.to_owned()).collect(),
    };
    let host = "alias.example.net";
    let offer = client.offer(Groups::AsSet, false)?;
    let connected = client
        .connect_to_mail_server(&offer, &check, host, near)
        .await?;
    assert!(connected.refused.is_none());
    Ok(connected.stream)
}

pub(crate) fn client_with(policy: PolicyText) -> ClientTls {
    ClientTls::new(
        Arc::new(move || policy.clone()),
        Arc::new(ManualClock::new(AT)),
    )
}

/// What a client says of the server that shows `chain` with the key of its
/// first certificate, on each version: the same.
async fn check(chain: &[&Made], records: &[TLSA], names: &[&str]) -> Result<(), String> {
    check_with_key(chain, &chain[0].key, records, names).await
}

async fn check_with_key(
    chain: &[&Made],
    key: &KeyPair,
    records: &[TLSA],
    names: &[&str],
) -> Result<(), String> {
    let mut said = Vec::new();
    for version in VERSIONS {
        let client = client_with(PolicyText::default());
        let connected = Server::new(version, chain, key)
            .connect(&client, records, names)
            .await;
        said.push(match connected {
            Ok(stream) => {
                let negotiated = stream.get_ref().1.protocol_version();
                assert_eq!(negotiated, Some(version.version));
                Ok(())
            }
            Err(ConnectError::Certificate(error)) => {
                let told = ConnectError::Certificate(error).to_string();
                assert!(
                    told.starts_with("the certificate of the server is refused: "),
                    "{told}"
                );
                Err(told)
            }
            Err(error) => panic!("not about the certificate: {error}"),
        });
    }
    assert_eq!(said[0], said[1]);
    said.remove(0)
}

fn no_match() -> Result<(), String> {
    let error = std::io::Error::other(MatchesNoRecord);
    Err(ConnectError::Certificate(error).to_string())
}

#[track_caller]
fn assert_refused(said: Result<(), String>, reason: &str) {
    let told = said.expect_err("refused");
    assert!(told.contains(reason), "{told}");
}

#[tokio::test]
async fn dane_ee_accepts_the_certificate_whatever_its_names_dates_and_issuer() {
    let made = Made::new("anybody", "other.example.net", None, expired);
    for selector in [0, 1] {
        let records = [made.record(DANE_EE, selector, 1)];
        assert_eq!(check(&[&made], &records, &[BASE]).await, Ok(()));
        assert_eq!(check(&[&made], &records, &[]).await, Ok(()));
    }
}

#[tokio::test]
async fn every_usable_kind_of_record_matches_its_certificate_and_no_other() {
    let authority = Made::authority("authority", None);
    let server = Made::server(Some(&authority));
    let stranger = Made::authority("stranger", None);
    let chain = [&server, &authority];
    for (usage, vouched, other) in [
        (DANE_TA, &authority, &server),
        (DANE_EE, &server, &authority),
    ] {
        for selector in [0, 1] {
            for matching in [0, 1, 2] {
                let kind = format!("{usage} {selector} {matching}");
                let right = vouched.record(usage, selector, matching);
                let wrong = stranger.record(usage, selector, matching);
                let misplaced = other.record(usage, selector, matching);
                let checked = async |record| check(&chain, &[record], &[BASE]).await;
                assert_eq!(checked(right).await, Ok(()), "{kind}");
                if (usage, selector, matching) == (DANE_TA, 0, 0) {
                    // It is an authority by itself, of another chain.
                    assert_refused(checked(wrong).await, "UnknownIssuer");
                } else {
                    assert_eq!(checked(wrong).await, no_match(), "{kind}");
                }
                assert_eq!(checked(misplaced).await, no_match(), "{kind}");
            }
        }
    }
}

#[tokio::test]
async fn dane_ta_asks_for_a_name_a_date_and_a_chain_that_hold() {
    let authority = Made::authority("authority", None);
    let records = [authority.record(DANE_TA, 0, 1)];
    let server = Made::server(Some(&authority));
    let chain = [&server, &authority];
    // One of the names is enough.
    let accepted = check(&chain, &records, &["example.org", BASE]).await;
    assert_eq!(accepted, Ok(()));
    let wrong_name = check(&chain, &records, &["example.org"]).await;
    assert_refused(wrong_name, "not valid for name");
    assert_refused(check(&chain, &records, &[]).await, "NotValidForName");

    let late = Made::new("late", BASE, Some(&authority), expired);
    let refused = check(&[&late, &authority], &records, &[BASE]).await;
    assert_refused(refused, "expired");
    let stranger = Made::server(Some(&Made::authority("stranger", None)));
    let refused = check(&[&stranger, &authority], &records, &[BASE]).await;
    assert_refused(refused, "UnknownIssuer");
}

#[tokio::test]
async fn dane_ta_takes_an_intermediate_for_the_anchor() {
    let root = Made::authority("root", None);
    let middle = Made::authority("middle", Some(&root));
    let server = Made::server(Some(&middle));
    for vouched in [&middle, &root] {
        let records = [vouched.record(DANE_TA, 1, 1)];
        let accepted = check(&[&server, &middle, &root], &records, &[BASE]).await;
        assert_eq!(accepted, Ok(()));
    }
    let records = [middle.record(DANE_TA, 1, 1)];
    assert_eq!(check(&[&server, &middle], &records, &[BASE]).await, Ok(()));
}

#[tokio::test]
async fn dane_ta_matches_no_digest_or_key_but_of_what_is_shown_above_the_server() {
    let authority = Made::authority("authority", None);
    let server = Made::server(Some(&authority));
    for (selector, matching) in [(0, 1), (0, 2), (1, 0), (1, 1), (1, 2)] {
        let records = [authority.record(DANE_TA, selector, matching)];
        assert_eq!(check(&[&server], &records, &[BASE]).await, no_match());
    }

    let alone = Made::server(None);
    for selector in [0, 1] {
        for matching in [0, 1, 2] {
            let records = [alone.record(DANE_TA, selector, matching)];
            assert_eq!(check(&[&alone], &records, &[BASE]).await, no_match());
        }
    }
}

/// RFC 7671, section 5.2.2.
#[tokio::test]
async fn an_authority_a_record_holds_whole_need_not_be_shown() {
    let root = Made::authority("root", None);
    let middle = Made::authority("middle", Some(&root));
    let server = Made::server(Some(&middle));
    let records = [middle.record(DANE_TA, 0, 0)];
    assert_eq!(check(&[&server], &records, &[BASE]).await, Ok(()));
    let records = [root.record(DANE_TA, 0, 0)];
    assert_eq!(check(&[&server, &middle], &records, &[BASE]).await, Ok(()));
    let refused = check(&[&server], &records, &[BASE]).await;
    assert_refused(refused, "UnknownIssuer");
    // It costs nothing to a record beside it.
    let records = [
        Made::authority("stranger", None).record(DANE_TA, 0, 0),
        middle.record(DANE_TA, 1, 1),
    ];
    assert_eq!(check(&[&server, &middle], &records, &[BASE]).await, Ok(()));
}

/// An algorithm that counts the signatures it verifies.
#[derive(Debug)]
struct Counted {
    algorithm: &'static dyn SignatureVerificationAlgorithm,
    verified: &'static AtomicUsize,
}

impl SignatureVerificationAlgorithm for Counted {
    fn verify_signature(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        self.verified.fetch_add(1, Ordering::Relaxed);
        self.algorithm.verify_signature(key, message, signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.signature_alg_id()
    }
}

/// The names lead to the authority and the signature does not, so each way
/// there is tried.
#[test]
fn copies_of_the_authority_do_not_buy_more_work() {
    /// What webpki verifies for one chain before it gives up.
    const SIGNATURES_MAX: usize = 100;
    const COPIES: usize = 300;
    static VERIFIED: AtomicUsize = AtomicUsize::new(0);
    let authority = Made::authority("authority", None);
    let server = Made::server(Some(&Made::authority("authority", None)));
    let mut algorithms = default_provider().signature_verification_algorithms;
    let counted = algorithms.all.iter().map(|&algorithm| {
        let counted: &'static Counted = Box::leak(Box::new(Counted {
            algorithm,
            verified: &VERIFIED,
        }));
        counted as &'static dyn SignatureVerificationAlgorithm
    });
    algorithms.all = Box::leak(counted.collect::<Box<[_]>>());
    let name = ServerName::try_from(BASE).expect("a name");
    let records = [authority.record(DANE_TA, 1, 1)];
    let verifier = Verifier {
        records: Arc::new(UsableRecords::of(&found(&records)).expect("usable")),
        names: vec![name.clone()],
        algorithms,
    };
    let shown = vec![authority.der.clone(); COPIES];
    let checked = verifier.verify_server_cert(&server.der, &shown, &name, &[], now());
    assert!(checked.is_err());
    let verified = VERIFIED.load(Ordering::Relaxed);
    assert!((1..=SIGNATURES_MAX).contains(&verified), "{verified}");
}

fn now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_millis(AT.unsigned_abs()))
}

#[tokio::test]
async fn one_record_that_matches_is_enough() {
    let (old, new) = (Made::server(None), Made::server(None));
    let records = [old.record(DANE_EE, 1, 1), new.record(DANE_EE, 1, 1)];
    for made in [&old, &new] {
        assert_eq!(check(&[made], &records, &[BASE]).await, Ok(()));
    }
    // Beside records nobody can use.
    let records = [record(1, 1, 1, vec![0; 32]), new.record(DANE_EE, 1, 1)];
    assert_eq!(check(&[&new], &records, &[BASE]).await, Ok(()));
}

#[tokio::test]
async fn the_weaker_digest_is_not_looked_at_beside_the_stronger_one() {
    let made = Made::server(None);
    let good = made.record(DANE_EE, 1, 1);
    let wrong = |usage, selector, length| record(usage, selector, 2, vec![0; length]);
    for (beside, expected) in [
        (wrong(DANE_EE, 1, 64), no_match()),
        // Of another selector or usage, or not usable itself.
        (wrong(DANE_EE, 0, 64), Ok(())),
        (wrong(DANE_TA, 1, 64), Ok(())),
        (wrong(DANE_EE, 1, 63), Ok(())),
    ] {
        for records in [
            [good.clone(), beside.clone()],
            [beside.clone(), good.clone()],
        ] {
            let said = check(&[&made], &records, &[BASE]).await;
            assert_eq!(said, expected, "{beside:?}");
        }
    }
    // The whole of it is no digest.
    let records = [made.record(DANE_EE, 1, 0), wrong(DANE_EE, 1, 64)];
    assert_eq!(check(&[&made], &records, &[BASE]).await, Ok(()));
}

#[test]
fn records_that_cannot_be_used_are_told_from_records_that_do_not_match() {
    for (usage, selector, matching, length) in [
        (0, 1, 1, 32),
        (1, 1, 1, 32),
        (4, 1, 1, 32),
        (255, 1, 1, 32),
        (3, 9, 1, 32),
        (3, 255, 1, 32),
        (3, 1, 3, 32),
        (3, 1, 255, 32),
        (3, 1, 1, 31),
        (3, 1, 1, 33),
        (3, 1, 2, 32),
        (2, 0, 0, 0),
        // No certificate.
        (2, 0, 0, 32),
        (3, 0, 0, 32),
    ] {
        let unusable = record(usage, selector, matching, vec![7; length]);
        let alone = found(std::slice::from_ref(&unusable));
        assert_eq!(UsableRecords::of(&alone), None);
        let usable = record(3, 1, 1, vec![7; 32]);
        assert_eq!(
            UsableRecords::of(&found(&[unusable, usable.clone()])),
            UsableRecords::of(&found(&[usable]))
        );
    }
}

#[tokio::test]
async fn a_certificate_without_its_key_is_refused() {
    let authority = Made::authority("authority", None);
    let server = Made::server(Some(&authority));
    let thief = KeyPair::generate().expect("generated");
    for vouching in [
        server.record(DANE_EE, 1, 1),
        authority.record(DANE_TA, 1, 1),
    ] {
        let chain = [&server, &authority];
        let refused = check_with_key(&chain, &thief, &[vouching], &[BASE]).await;
        assert_refused(refused, "BadSignature");
    }
}

#[tokio::test]
async fn the_base_domain_is_asked_for_and_no_session_is_resumed() {
    let made = Made::new("anybody", "other.example.net", None, |_| {});
    let records = [made.record(DANE_EE, 1, 1)];
    // Neither the floor nor a list without a classical group keeps a server
    // of any age away.
    let client = client_with(PolicyText {
        floor: "1.3".to_owned(),
        groups: "X25519MLKEM768".to_owned(),
        ..PolicyText::default()
    });
    let usable = Arc::new(UsableRecords::of(&found(&records)).expect("usable"));
    for version in VERSIONS {
        let server = Server::new(version, &[&made], &made.key);
        let connected = server.connect(&client, &records, &["example.org"]).await;
        connected.expect("accepted");
        // Sessions are kept with a configuration: the same one connects twice.
        let policy = Policy::read(&PolicyText::default()).expect("the default");
        let config = client.configuration_with_dane(&policy, &usable, &[BASE.to_owned()]);
        let connector = TlsConnector::from(Arc::new(config.expect("made")));
        for _ in 0..2 {
            let name = ServerName::try_from(BASE).expect("a name");
            let connected = server.shake(async |near| connector.connect(name, near).await);
            let stream = connected.await.expect("accepted");
            let kind = stream.get_ref().1.handshake_kind();
            assert!(!matches!(kind, None | Some(HandshakeKind::Resumed)));
        }
        // Asked twice in a handshake that begins again for another group.
        let asked = server.shows.asked.lock().expect("not poisoned");
        assert!(asked.len() >= 3);
        assert!(
            asked.iter().all(|name| name.as_deref() == Some(BASE)),
            "{asked:?}"
        );
    }
}

#[tokio::test]
async fn a_handshake_that_fails_otherwise_is_not_a_refused_certificate() {
    let records = found(&[record(3, 1, 1, vec![7; 32])]);
    let records = UsableRecords::of(&records).expect("usable");
    let client = client_with(PolicyText::default());
    let (near, mut far) = duplex(64 * 1024);
    far.write_all(b"500 what?\r\n").await.expect("room for it");
    let failed = connect(&client, records.clone(), &[BASE], near).await;
    assert!(matches!(failed, Err(ConnectError::Handshake(_))));

    let (near, _far) = duplex(64);
    let mut nameless = found(&[record(3, 1, 1, vec![7; 32])]);
    nameless.base = "no name".to_owned();
    let nameless = UsableRecords::of(&nameless).expect("usable");
    let failed = connect(&client, nameless, &[BASE], near).await;
    assert!(matches!(failed, Err(ConnectError::NotAName)));
}

/// An alias may end at any name the DNS can hold.
#[tokio::test]
async fn a_name_no_certificate_can_carry_takes_nothing_from_the_others() {
    let authority = Made::authority("authority", None);
    let server = Made::server(Some(&authority));
    let client = client_with(PolicyText::default());
    let records = [authority.record(DANE_TA, 0, 1)];
    let odd = "end/of.example.org";
    for (names, is_taken) in [
        (&[BASE, odd][..], true),
        (&[odd, BASE], true),
        (&[odd], false),
    ] {
        let shown = Server::new(&TLS13, &[&server, &authority], &server.key);
        let connected = shown.connect(&client, &records, names).await;
        match is_taken {
            true => assert!(connected.is_ok(), "{names:?}"),
            false => assert!(
                matches!(connected, Err(ConnectError::Certificate(_))),
                "{names:?}"
            ),
        }
    }
}

#[test]
fn a_certificate_no_record_vouches_for_is_told_as_one_nobody_does() {
    let refused = ConnectError::Certificate(std::io::Error::other(MatchesNoRecord));
    let fault = refused.certificate_fault();
    assert_eq!(fault, Some(CertificateFault::Untrusted));
}

#[test]
fn the_same_records_make_the_same_check_in_any_order() {
    let (one, other) = (record(3, 1, 1, vec![7; 32]), record(2, 1, 1, vec![7; 32]));
    let of = |records: &[TLSA]| UsableRecords::of(&found(records)).expect("usable");
    let check = |records: &UsableRecords, name: &str| CertificateCheck::Records {
        records: Arc::new(records.clone()),
        names: Arc::new([name.to_owned()]),
    };
    let both = of(&[one.clone(), other.clone()]);
    let turned = of(&[other.clone(), one.clone()]);
    assert_eq!(check(&both, BASE), check(&turned, BASE));
    assert_ne!(check(&both, BASE), check(&both, "example.net"));
    assert_ne!(
        check(&both, BASE),
        check(&of(std::slice::from_ref(&one)), BASE)
    );
    let mut elsewhere = found(&[one.clone(), other.clone()]);
    elsewhere.base = "another.example".to_owned();
    let elsewhere = UsableRecords::of(&elsewhere).expect("usable");
    assert_ne!(check(&both, BASE), check(&elsewhere, BASE));
    assert_ne!(check(&both, BASE), CertificateCheck::Nothing);
    assert!(both.need_a_name() && of(&[other]).need_a_name());
    assert!(!of(&[one]).need_a_name());
}

/// Numbers that look random and are the same in each run.
struct Numbers(u64);

impl Numbers {
    /// One below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let bound = u64::try_from(bound).expect("fits");
        usize::try_from((mixed ^ (mixed >> 31)) % bound).expect("fits")
    }
}

/// A record as the test wrote it: its three numbers and its data.
type Written = (u8, u8, u8, Vec<u8>);

/// Whether a record of `usage` among `records` is the one of `made`, by
/// comparing it with each that could be.
fn is_vouched_for(records: &[Written], usage: u8, made: &Made) -> bool {
    records.iter().any(|(of, selector, matching, data)| {
        let stronger = |other: &Written| {
            (other.0, other.1, other.2) == (*of, *selector, 2) && other.3.len() == 64
        };
        *of == usage
            && *selector <= 1
            && *matching <= 2
            && *data == made.data(*selector, *matching)
            && !(*matching == 1 && records.iter().any(stronger))
    })
}

#[test]
fn no_certificate_is_accepted_without_a_match_a_plain_comparison_finds() {
    const ROUNDS: usize = 20_000;
    let root = Made::authority("root", None);
    let middle = Made::authority("middle", Some(&root));
    let stranger = Made::authority("stranger", None);
    let made = [
        Made::server(Some(&root)),
        Made::server(Some(&middle)),
        Made::server(Some(&stranger)),
        Made::server(None),
        Made::new("late", BASE, Some(&root), expired),
        Made::new("elsewhere", "other.example.net", Some(&root), |_| {}),
        root,
        middle,
        stranger,
    ];
    let mut numbers = Numbers(57);
    let (mut by_server, mut by_authority, mut by_record, mut refused) = (0, 0, 0, 0);
    for round in 0..ROUNDS {
        let server = &made[numbers.below(made.len())];
        let above: Vec<&Made> = (0..numbers.below(4))
            .map(|_| &made[numbers.below(made.len())])
            .collect();
        let written: Vec<Written> = (0..=numbers.below(4))
            .map(|_| {
                let codes = [5, 3, 4].map(|bound| numbers.below(bound));
                let [usage, selector, matching] =
                    codes.map(|code| u8::try_from(code).expect("small"));
                let mut data = made[numbers.below(made.len())].data(selector, matching);
                match numbers.below(8) {
                    0 => data.truncate(numbers.below(data.len())),
                    // A certificate with another signature is the same anchor.
                    1 if (selector, matching) != (0, 0) => {
                        let at = numbers.below(data.len());
                        data[at] ^= 1;
                    }
                    _ => {}
                }
                (usage, selector, matching, data)
            })
            .collect();
        let records: Vec<TLSA> = written
            .iter()
            .map(|(usage, selector, matching, data)| {
                record(*usage, *selector, *matching, data.clone())
            })
            .collect();
        let vouched = is_vouched_for(&written, DANE_EE, server);
        let above_vouched = above
            .iter()
            .any(|shown| is_vouched_for(&written, DANE_TA, shown));
        let is_held = made.iter().any(|made| {
            let held = (DANE_TA, 0, 0, made.der.to_vec());
            made.der != server.der && written.contains(&held)
        });
        let Some(records) = UsableRecords::of(&found(&records)) else {
            assert!(
                !vouched && !above_vouched && !is_held,
                "{round}: {written:?}"
            );
            continue;
        };
        let name = ServerName::try_from(BASE).expect("a name");
        let verifier = Verifier {
            records: Arc::new(records),
            names: vec![name.clone()],
            algorithms: default_provider().signature_verification_algorithms,
        };
        let shown: Vec<CertificateDer<'_>> = above.iter().map(|made| made.der.clone()).collect();
        let is_accepted = verifier
            .verify_server_cert(&server.der, &shown, &name, &[], now())
            .is_ok();
        assert!(!vouched || is_accepted, "{round}: {written:?}");
        assert!(
            !is_accepted || vouched || above_vouched || is_held,
            "{round}: {written:?}"
        );
        match (is_accepted, vouched, above_vouched) {
            (true, true, _) => by_server += 1,
            (true, false, true) => by_authority += 1,
            (true, false, false) => by_record += 1,
            (false, ..) => refused += 1,
        }
    }
    let counts = [by_server, by_authority, by_record, refused];
    println!("by the server, an authority, a record alone, refused: {counts:?}");
    assert!(counts.iter().all(|&count| count > 0));
}
