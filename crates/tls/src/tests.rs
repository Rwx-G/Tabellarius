//! Handshakes over in-memory streams: which are made, with what, and which
//! are refused.

use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, IsCa, Issuer, KeyPair, PublicKeyData,
    SignatureAlgorithm, date_time_ymd,
};
use rustls::crypto::aws_lc_rs::{ALL_CIPHER_SUITES, default_provider};
use rustls::pki_types::ServerName;
use rustls::version::{TLS12, TLS13};
use rustls::{CipherSuite, NamedGroup, ProtocolVersion, SupportedProtocolVersion};
use tabellarius_crypto::{SigningKey, SigningKeyType};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{CERTIFICATE_CLOCK_TOLERANCE, TLS_HANDSHAKE_TIMEOUT};
use tabellarius_types::{Clock, ManualClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::TcpListener;

use crate::verifier::{challenge_certificate, client_config};
use crate::{
    Accepted, Certificate, Certificates, ClientStream, ClientTls, ConnectError, HandshakeError,
    Negotiated, PolicySource, PolicyText, ServerTls, Serves, TlsProof, TrustAnchors,
    TrustAnchorsError,
};

const AT: i64 = 1_796_515_200_000;
const MAIL: &str = "mail.example.com";
/// A name mail clients of a Hosted domain connect to.
const CLIENT_HOST: &str = "imap.example.org";
/// rustls sends no name for an address.
const NO_NAME: &str = "192.0.2.1";

pub(crate) fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

pub(crate) fn key(key_type: SigningKeyType) -> Arc<SigningKey> {
    Arc::new(SigningKey::generate(key_type).expect("generated"))
}

/// A key of `crypto` as rcgen takes it.
struct Held(Arc<SigningKey>);

impl PublicKeyData for Held {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self.0.key_type() {
            SigningKeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            SigningKeyType::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        }
    }
}

impl rcgen::SigningKey for Held {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// The certification authority of the tests.
struct Authority {
    params: CertificateParams,
    key: KeyPair,
}

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).expect("no names");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Self {
            params,
            key: KeyPair::generate().expect("generated"),
        }
    }

    fn issue(&self, key: &Arc<SigningKey>, names: &[&str]) -> String {
        self.issue_with(key, names, |_| {})
    }

    fn issue_with(
        &self,
        key: &Arc<SigningKey>,
        names: &[&str],
        change: impl FnOnce(&mut CertificateParams),
    ) -> String {
        let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
        let mut params = CertificateParams::new(names).expect("names");
        change(&mut params);
        let certificate = params
            .signed_by(
                &Held(Arc::clone(key)),
                &Issuer::from_params(&self.params, &self.key),
            )
            .expect("signed");
        pem(certificate.der())
    }

    /// A file of anchors that holds it alone.
    async fn anchors(&self) -> TrustAnchors {
        let own = self.params.self_signed(&self.key).expect("signed");
        anchors_of(own.der()).await
    }
}

/// A file of anchors that holds the certificate `der` alone.
pub(crate) async fn anchors_of(der: &[u8]) -> TrustAnchors {
    let file = Scratch::new(&pem(der));
    TrustAnchors::read(&file.0).await.expect("an anchor")
}

/// A file removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(content: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "tabellarius-tls-{}-{}.pem",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&path, content).expect("written");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Authorities that vouch for no certificate of a test.
pub(crate) async fn authority_anchors() -> TrustAnchors {
    Authority::new().anchors().await
}

pub(crate) fn issue(key: &Arc<SigningKey>, names: &[&str]) -> String {
    Authority::new().issue(key, names)
}

pub(crate) fn pem(der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in der.chunks(48) {
        for part in line.chunks(3) {
            let bits = part
                .iter()
                .chain(&[0, 0])
                .take(3)
                .fold(0, |bits, byte| bits << 8 | usize::from(*byte));
            for digit in 0..4 {
                text.push(if digit <= part.len() {
                    char::from(DIGITS[bits >> (18 - 6 * digit) & 63])
                } else {
                    '='
                });
            }
        }
        text.push('\n');
    }
    text + "-----END CERTIFICATE-----\n"
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(AT))
}

/// The first moment of a day of December 2026, whose sixth is [`AT`].
fn december(day: i64) -> i64 {
    AT + (day - 6) * 24 * 60 * 60 * 1000
}

/// A policy the test can change.
#[derive(Clone, Default)]
struct Policies(Arc<Mutex<PolicyText>>);

impl Policies {
    fn set(&self, change: impl FnOnce(&mut PolicyText)) {
        change(&mut self.0.lock().expect("not poisoned"));
    }

    fn source(&self) -> PolicySource {
        let text = Arc::clone(&self.0);
        Arc::new(move || text.lock().expect("not poisoned").clone())
    }
}

/// A server with a certificate for [`MAIL`], and what its clients trust.
struct Site {
    clock: Arc<ManualClock>,
    authority: Authority,
    anchors: TrustAnchors,
    policies: Policies,
    certificates: Arc<Certificates>,
    server: Arc<ServerTls>,
}

impl Site {
    async fn new() -> Self {
        let authority = Authority::new();
        let policies = Policies::default();
        let certificates = Arc::new(Certificates::default());
        let clock = Arc::new(ManualClock::new(AT));
        let site = Self {
            anchors: authority.anchors().await,
            server: Arc::new(ServerTls::new(
                policies.source(),
                Arc::clone(&clock) as Arc<dyn Clock>,
                Arc::clone(&certificates),
            )),
            clock,
            authority,
            policies,
            certificates,
        };
        site.renew(SigningKeyType::EcdsaP256);
        site
    }

    /// Puts another certificate for [`MAIL`], of another key, in use.
    fn renew(&self, key_type: SigningKeyType) {
        let key = key(key_type);
        let chain = self.authority.issue(&key, &[MAIL]);
        let certificate =
            Certificate::from_chain(chain.as_bytes(), key, &[name(MAIL)]).expect("accepted");
        self.certificates.replace([(name(MAIL), certificate)]);
    }

    /// A certificate for `host` valid from the first of these days of
    /// December to the second.
    fn certificate(&self, host: &str, days: (u8, u8)) -> (DomainName, Certificate) {
        let key = key(SigningKeyType::EcdsaP256);
        let chain = self.authority.issue_with(&key, &[host], |params| {
            params.not_before = date_time_ymd(2026, 12, days.0);
            params.not_after = date_time_ymd(2026, 12, days.1);
        });
        let host = name(host);
        let names = std::slice::from_ref(&host);
        let certificate = Certificate::from_chain(chain.as_bytes(), key, names);
        (host, certificate.expect("accepted"))
    }

    /// The certificate a client of `version` that asks for `host` is shown,
    /// whatever it is, and what the server says of the handshake.
    async fn shown(
        &self,
        serves: Serves<'_>,
        version: &'static SupportedProtocolVersion,
        host: &str,
    ) -> (Result<(), HandshakeError>, std::io::Result<Vec<u8>>) {
        let (near, far) = duplex(64 * 1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(&[version])));
        let host = ServerName::try_from(host.to_owned()).expect("a name");
        let (accepted, connected) = tokio::join!(
            self.server.accept(far, serves),
            connector.connect(host, near)
        );
        let shown = connected.map(|connected| {
            let chain = connected.get_ref().1.peer_certificates();
            chain.expect("shown")[0].to_vec()
        });
        (accepted.map(drop), shown)
    }

    /// A handshake for `host` of a client with the policy `client`.
    async fn handshake(
        &self,
        serves: Serves<'_>,
        client: PolicyText,
        host: &str,
    ) -> (
        Result<Accepted<DuplexStream>, HandshakeError>,
        Result<ClientStream<DuplexStream>, ConnectError>,
    ) {
        let (near, far) = duplex(64 * 1024);
        let client = ClientTls::new(Arc::new(move || client.clone()), clock());
        tokio::join!(
            self.server.accept(far, serves),
            client.connect(&self.anchors, host, near)
        )
    }
}

fn groups(groups: &str) -> PolicyText {
    PolicyText {
        groups: groups.to_owned(),
        ..PolicyText::default()
    }
}

fn group(stream: &ClientStream<DuplexStream>) -> NamedGroup {
    let negotiated = stream.get_ref().1.negotiated_key_exchange_group();
    negotiated.expect("negotiated").name()
}

#[tokio::test]
async fn a_client_gets_the_strongest_group_it_knows() {
    let site = Site::new().await;
    let mail_host = &name(MAIL);
    for (offered, expected) in [
        (PolicyText::default(), NamedGroup::X25519MLKEM768),
        (
            groups("X25519,secp384r1,X25519MLKEM768"),
            NamedGroup::X25519MLKEM768,
        ),
        (groups("X25519,secp256r1"), NamedGroup::X25519),
        // Though it made no key for it, which takes another round trip.
        (groups("X25519,secp384r1"), NamedGroup::secp384r1),
        // Among equals, the group the client made its key for, sparing a round trip.
        (groups("secp256r1,X25519"), NamedGroup::secp256r1),
        (groups("secp384r1"), NamedGroup::secp384r1),
    ] {
        for serves in [Serves::Https, Serves::Smtp { mail_host }] {
            let (accepted, connected) = site.handshake(serves, offered.clone(), MAIL).await;
            let connected = connected.expect("trusted");
            assert_eq!(group(&connected), expected, "{offered:?}");
            let Ok(Accepted::Stream(mut stream)) = accepted else {
                panic!("{accepted:?}")
            };
            let negotiated = Negotiated::of(&stream).expect("the handshake is over");
            assert_eq!(negotiated.group, expected.as_str(), "{offered:?}");
            stream.write_all(b"hello").await.expect("written");
            stream.shutdown().await.expect("closed");
            let mut read = String::new();
            let mut connected = connected;
            connected.read_to_string(&mut read).await.expect("read");
            assert_eq!(read, "hello");
        }
    }
}

#[tokio::test]
async fn a_connection_proves_tls_once_its_handshake_is_over_and_not_before() {
    let site = Site::new().await;
    for version in [&TLS12, &TLS13] {
        let (near, far) = duplex(64 * 1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config(&[version])));
        let host = ServerName::try_from(MAIL).expect("a name");
        let (accepted, connected) = tokio::join!(
            site.server.accept(far, Serves::Https),
            connector.connect(host, near)
        );
        connected.expect("connected");
        let Ok(Accepted::Stream(mut stream)) = accepted else {
            panic!("{accepted:?}")
        };
        let negotiated = stream.get_ref().1.protocol_version();
        assert_eq!(negotiated, Some(version.version));
        assert!(TlsProof::of(&stream).is_some(), "{version:?}");
        *stream.get_mut().1 = crate::server::tests::before_its_handshake();
        assert!(TlsProof::of(&stream).is_none(), "{version:?}");
    }
}

#[tokio::test]
async fn a_name_without_a_certificate_and_no_name_are_refused() {
    let site = Site::new().await;
    for (host, expected) in [
        ("content.mail.example.com", "UnknownName"),
        ("example.com", "UnknownName"),
        (NO_NAME, "NoName"),
    ] {
        let (accepted, connected) = site
            .handshake(Serves::Https, PolicyText::default(), host)
            .await;
        // An alert: a client that distrusts a certificate was shown one.
        let told = connected.expect_err(host).to_string();
        assert!(told.contains("received fatal alert"), "{host}: {told}");
        let refused = accepted.expect_err(host);
        assert_eq!(format!("{refused:?}"), expected, "{host}");
    }
    let (accepted, connected) = site
        .handshake(Serves::Https, PolicyText::default(), "MAIL.example.com")
        .await;
    accepted.expect("in any case");
    connected.expect("in any case");
}

fn der(certificate: &Certificate) -> &[u8] {
    &certificate.certified.cert[0]
}

#[tokio::test]
async fn on_smtp_a_peer_gets_the_certificate_of_the_name_it_asks_or_of_the_mail_host() {
    let site = Site::new().await;
    let (over, to_come) = ("over.example.org", "to-come.example.org");
    let of_mail_host = site.certificate(MAIL, (1, 31));
    let of_client_host = site.certificate(CLIENT_HOST, (1, 31));
    site.certificates.replace([
        of_mail_host.clone(),
        of_client_host.clone(),
        site.certificate(over, (1, 5)),
        site.certificate(to_come, (7, 31)),
    ]);
    let mail_host = &of_mail_host.0;
    for version in [&TLS12, &TLS13] {
        for (host, expected) in [
            (NO_NAME, &of_mail_host.1),
            ("example.net", &of_mail_host.1),
            (over, &of_mail_host.1),
            (to_come, &of_mail_host.1),
            (MAIL, &of_mail_host.1),
            (CLIENT_HOST, &of_client_host.1),
            ("IMAP.example.org", &of_client_host.1),
        ] {
            let (accepted, shown) = site.shown(Serves::Smtp { mail_host }, version, host).await;
            accepted.expect(host);
            assert_eq!(shown.expect(host), der(expected), "{host}");
        }
        for host in [over, to_come] {
            let (refused, shown) = site.shown(Serves::Https, version, host).await;
            assert!(
                matches!(refused, Err(HandshakeError::UnknownName)),
                "{host}: {refused:?}"
            );
            shown.expect_err(host);
        }
    }
}

/// A client that is about to send a password gets a certificate it can take, or
/// none.
#[tokio::test]
async fn where_a_client_signs_in_it_gets_a_valid_certificate_or_none() {
    let site = Site::new().await;
    let over = "over.example.org";
    let of_mail_host = site.certificate(MAIL, (1, 20));
    let of_client_host = site.certificate(CLIENT_HOST, (1, 31));
    site.certificates.replace([
        of_mail_host.clone(),
        of_client_host.clone(),
        site.certificate(over, (1, 5)),
    ]);
    let mail_host = &of_mail_host.0;
    for (serves, version) in [
        (Serves::Imap { mail_host }, &TLS12),
        (Serves::Imap { mail_host }, &TLS13),
        (Serves::Submission { mail_host }, &TLS12),
        (Serves::Submission { mail_host }, &TLS13),
    ] {
        site.clock.set(AT);
        for (host, expected) in [
            (NO_NAME, &of_mail_host.1),
            (MAIL, &of_mail_host.1),
            (CLIENT_HOST, &of_client_host.1),
        ] {
            let (accepted, shown) = site.shown(serves, version, host).await;
            accepted.expect(host);
            assert_eq!(shown.expect(host), der(expected), "{host}");
        }
        assert!(site.server.has_valid_certificate(mail_host));
        for host in ["example.net", over] {
            let (refused, shown) = site.shown(serves, version, host).await;
            let is_unknown = matches!(refused, Err(HandshakeError::UnknownName));
            assert!(is_unknown, "{host}: {refused:?}");
            shown.expect_err(host);
        }
        // That of the mail host is over, which only mail between servers may
        // be shown.
        site.clock.set(december(21));
        assert!(!site.server.has_valid_certificate(mail_host));
        for host in [NO_NAME, MAIL] {
            let (refused, shown) = site.shown(serves, version, host).await;
            let has_none = matches!(refused, Err(HandshakeError::NoCertificate));
            assert!(has_none, "{host}: {refused:?}");
            shown.expect_err("over");
        }
        let (accepted, _) = site.shown(serves, version, CLIENT_HOST).await;
        accepted.expect("valid still");
    }
}

/// The policy is that of the web, and the protocol the one of IMAP.
#[tokio::test]
async fn on_imap_the_protocol_offered_is_that_of_imap() {
    let site = Site::new().await;
    let mail_host = &name(MAIL);
    for (serves, offered, expected) in [
        (Serves::Imap { mail_host }, Some("imap"), Some("imap")),
        (Serves::Imap { mail_host }, None, None),
        (Serves::Imap { mail_host }, Some("http/1.1"), None),
        (Serves::Submission { mail_host }, None, None),
        (Serves::Https, Some("http/1.1"), Some("http/1.1")),
    ] {
        let (near, far) = duplex(64 * 1024);
        let mut config = client_config(&[&TLS13]);
        config.alpn_protocols = offered.map(|name| name.into()).into_iter().collect();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let host = ServerName::try_from(MAIL).expect("a name");
        let (accepted, connected) = tokio::join!(
            site.server.accept(far, serves),
            connector.connect(host, near)
        );
        let is_refused = offered.is_some() && expected.is_none();
        assert_eq!(accepted.is_err(), is_refused, "{serves:?}: {offered:?}");
        if !is_refused {
            let connected = connected.expect("connected");
            let negotiated = connected.get_ref().1.alpn_protocol();
            assert_eq!(negotiated, expected.map(str::as_bytes));
        }
    }
}

/// What the server offers and what its handshake does agree at each moment.
#[tokio::test]
async fn on_smtp_the_mail_host_is_served_before_and_after_its_certificate_is_valid() {
    let site = Site::new().await;
    let of_client_host = site.certificate(CLIENT_HOST, (1, 31));
    let of_mail_host = site.certificate(MAIL, (10, 20));
    site.certificates
        .replace([of_mail_host.clone(), of_client_host.clone()]);
    let mail_host = &name(MAIL);
    let smtp = Serves::Smtp { mail_host };
    let tolerance = i64::try_from(CERTIFICATE_CLOCK_TOLERANCE.as_millis()).expect("short");
    for (at, is_valid) in [
        (december(10) - tolerance - 1, false),
        (december(10) - tolerance, true),
        (december(20), true),
        (december(20) + 1, false),
    ] {
        site.clock.set(at);
        assert!(site.server.has_certificate_whatever_its_dates(mail_host));
        for (host, expected) in [
            (NO_NAME, &of_mail_host.1),
            (MAIL, &of_mail_host.1),
            (CLIENT_HOST, &of_client_host.1),
        ] {
            let (accepted, shown) = site.shown(smtp, &TLS13, host).await;
            accepted.expect(host);
            assert_eq!(shown.expect(host), der(expected), "{host} at {at}");
        }
        let (accepted, shown) = site.shown(Serves::Https, &TLS13, MAIL).await;
        assert_eq!(accepted.is_ok(), is_valid, "{at}: {accepted:?}");
        assert_eq!(shown.is_ok(), is_valid, "{at}");
    }
}

/// Whatever the order they were given in, the dates come first.
#[tokio::test]
async fn on_smtp_a_valid_certificate_of_the_mail_host_goes_before_the_last_one() {
    let site = Site::new().await;
    let [over, valid, to_come] =
        [(1, 5), (1, 31), (7, 31)].map(|days| site.certificate(MAIL, days));
    let mail_host = &name(MAIL);
    for (given, expected) in [
        (vec![&valid, &over, &to_come], &valid),
        (vec![&to_come, &over], &over),
        (vec![&over, &to_come], &to_come),
    ] {
        site.certificates.replace(given.into_iter().cloned());
        let (accepted, shown) = site
            .shown(Serves::Smtp { mail_host }, &TLS13, NO_NAME)
            .await;
        accepted.expect("served");
        assert_eq!(shown.expect("served"), der(&expected.1));
    }
}

#[tokio::test]
async fn a_handshake_on_smtp_takes_the_certificate_in_use_then_not_when_it_was_offered() {
    let site = Site::new().await;
    let mail_host = &name(MAIL);
    let smtp = Serves::Smtp { mail_host };
    assert!(site.server.has_certificate_whatever_its_dates(mail_host));
    let renewed = site.certificate(MAIL, (1, 31));
    site.certificates.replace([renewed.clone()]);
    let (accepted, shown) = site.shown(smtp, &TLS13, MAIL).await;
    accepted.expect("renewed");
    assert_eq!(shown.expect("renewed"), der(&renewed.1));

    assert!(site.server.has_certificate_whatever_its_dates(mail_host));
    site.certificates.replace([]);
    let (refused, shown) = site.shown(smtp, &TLS13, MAIL).await;
    assert!(
        matches!(refused, Err(HandshakeError::NoCertificate)),
        "{refused:?}"
    );
    let told = shown.expect_err("gone").to_string();
    assert!(told.contains("received fatal alert"), "{told}");
    assert!(!site.server.has_certificate_whatever_its_dates(mail_host));
}

#[tokio::test]
async fn a_peer_on_smtp_without_a_common_group_or_without_tls_is_refused() {
    let site = Site::new().await;
    let mail_host = &name(MAIL);
    let smtp = Serves::Smtp { mail_host };
    site.policies.set(|text| text.groups = "X25519".to_owned());
    let (refused, connected) = site.handshake(smtp, groups("secp384r1"), MAIL).await;
    assert!(
        matches!(refused, Err(HandshakeError::Failed(_))),
        "{refused:?}"
    );
    connected.expect_err("no group");

    let (mut near, far) = duplex(1024);
    near.write_all(b"MAIL FROM:<>\r\n").await.expect("written");
    let refused = site.server.accept(far, smtp).await.expect_err("no TLS");
    assert!(matches!(refused, HandshakeError::Failed(_)), "{refused:?}");
}

/// What `openssl` prints for `arguments`, on both its outputs.
fn openssl(arguments: &[&str]) -> String {
    let output = std::process::Command::new("openssl")
        .args(arguments)
        // Debian's own sets a floor of TLS 1.2.
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("openssl is in the CI image");
    let text = [output.stdout, output.stderr].concat();
    String::from_utf8_lossy(&text).into_owned()
}

/// A cipher suite as `openssl` lists it.
struct Suite {
    code: String,
    /// Its name in the registry of the IANA.
    iana: String,
    openssl: String,
}

fn suites_of_openssl() -> Vec<Suite> {
    let table = openssl(&["ciphers", "-V", "-stdname", "ALL:@SECLEVEL=0"]);
    let suites = table.lines().map(|row| {
        let mut columns = row.split_whitespace().filter(|column| *column != "-");
        let mut column = || columns.next().expect(row).to_owned();
        Suite {
            code: column(),
            iana: column(),
            openssl: column(),
        }
    });
    suites.collect()
}

/// A client that shares no code with the server, down to TLS 1.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openssl_agrees_on_what_was_negotiated_and_gets_nothing_below_tls_1_2() {
    let site = Site::new().await;
    let mail_host = &name(MAIL);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
    let at = listener.local_addr().expect("an address").to_string();
    let suites = suites_of_openssl();
    let connect = async |serves: Serves<'_>, arguments: &[&str]| {
        let arguments: Vec<String> = ["s_client", "-brief", "-connect", &at]
            .iter()
            .chain(arguments)
            .map(|&argument| argument.to_owned())
            .collect();
        let mut client = tokio::task::spawn_blocking(move || {
            openssl(&arguments.iter().map(String::as_str).collect::<Vec<_>>())
        });
        // Once it connected, it waits for an answer.
        let (stream, _) = tokio::select! {
            connection = listener.accept() => connection.expect("connected"),
            told = &mut client => panic!("it did not connect: {}", told.expect("run")),
        };
        let accepted = site.server.accept(stream, serves).await;
        let negotiated = accepted.map(|accepted| match accepted {
            Accepted::Stream(stream) => Negotiated::of(&stream).expect("the handshake is over"),
            Accepted::Challenge => panic!("no challenge was asked for"),
        });
        (negotiated, client.await.expect("run"))
    };
    let smtp = Serves::Smtp { mail_host };
    // A certificate then comes from the name asked alone.
    let without_certificate = &name(CLIENT_HOST);
    let of_name_alone = Serves::Smtp {
        mail_host: without_certificate,
    };
    // The server finds the name without its dot. As a client, rustls does not
    // send one.
    let with_final_dot = ["-servername", "mail.example.com."];
    for (serves, arguments) in [
        (smtp, &["-tls1_3", "-noservername"][..]),
        (smtp, &["-tls1_3", "-servername", "example.net"]),
        (smtp, &["-tls1_2", "-noservername"]),
        (smtp, &["-tls1_2", "-servername", MAIL]),
        (of_name_alone, &with_final_dot),
        (Serves::Https, &with_final_dot),
    ] {
        let (negotiated, told) = connect(serves, arguments).await;
        let negotiated = negotiated.unwrap_or_else(|error| panic!("{error}: {told}"));
        let suite = suites.iter().find(|suite| suite.iana == negotiated.cipher);
        let suite = suite.unwrap_or_else(|| panic!("{negotiated:?}: {told}"));
        for line in [
            format!("Protocol version: {}", negotiated.version),
            format!("Ciphersuite: {}", suite.openssl),
        ] {
            assert!(told.lines().any(|told| told == line), "{line}: {told}");
        }
    }
    for arguments in [
        // At a level above 0, `openssl` itself refuses to offer it. This
        // shows that such a client gets an alert and no session, not that the
        // version is why: its hello also lacks the signature algorithms
        // rustls asks for. `tls_1_1_is_refused_with_an_alert` holds the floor.
        &["-tls1_1", "-cipher", "ALL:@SECLEVEL=0"][..],
        // No host has such a name, which rustls refuses before it asks for a
        // certificate.
        &["-tls1_3", "-servername", "mail example"],
    ] {
        let (refused, told) = connect(smtp, arguments).await;
        assert!(matches!(refused, Err(HandshakeError::Failed(_))), "{told}");
        assert!(told.contains("SSL alert number"), "{told}");
    }
}

#[test]
fn a_cipher_suite_is_written_by_the_name_the_iana_gives_it() {
    let suites = suites_of_openssl();
    for suite in ALL_CIPHER_SUITES {
        let [high, low] = u16::from(suite.suite()).to_be_bytes();
        let code = format!("0x{high:02X},0x{low:02X}");
        let known = suites.iter().find(|known| known.code == code);
        assert_eq!(
            crate::server::cipher_name(suite.suite()),
            known.map(|known| known.iana.clone()),
            "{code}"
        );
    }
}

/// A ClientHello of TLS 1.1, which rustls cannot make. But for its version,
/// the server would accept it.
fn hello_of_tls_1_1() -> Vec<u8> {
    let mut extensions = vec![0, 0]; // The name of the server.
    let host = MAIL.as_bytes();
    let length = |more: usize| ((host.len() + more) as u16).to_be_bytes();
    extensions.extend(length(5));
    extensions.extend(length(3));
    extensions.push(0);
    extensions.extend(length(0));
    extensions.extend(host);
    extensions.extend([0, 10, 0, 4, 0, 2, 0, 29]); // X25519.
    extensions.extend([0, 13, 0, 4, 0, 2, 4, 3]); // ECDSA, P-256, SHA-256.

    let mut body = vec![3, 2];
    body.extend([7; 32]);
    body.push(0); // No session.
    body.extend([0, 2, 0xc0, 0x09]); // ECDHE-ECDSA-AES128-SHA.
    body.extend([1, 0]); // No compression.
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);

    let mut record = vec![22, 3, 1];
    record.extend((body.len() as u16 + 4).to_be_bytes());
    record.extend([1, 0]);
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    record
}

#[tokio::test]
async fn tls_1_1_is_refused_with_an_alert() {
    let site = Site::new().await;
    let mail_host = &name(MAIL);
    for serves in [Serves::Https, Serves::Smtp { mail_host }] {
        let (mut near, far) = duplex(64 * 1024);
        near.write_all(&hello_of_tls_1_1()).await.expect("written");
        let refused = site.server.accept(far, serves).await.expect_err("refused");
        assert!(matches!(refused, HandshakeError::Failed(_)), "{refused:?}");
        let mut answer = Vec::new();
        near.read_to_end(&mut answer).await.expect("closed");
        // A fatal alert, protocol_version.
        assert_eq!(answer[0], 21, "{answer:?}");
        assert_eq!(answer[5..], [2, 70], "{answer:?}");
    }
}

#[tokio::test]
async fn a_change_of_the_policy_is_followed_by_the_next_handshake() {
    let site = Site::new().await;
    let connect = async || {
        site.handshake(Serves::Https, PolicyText::default(), MAIL)
            .await
            .1
    };
    let before = connect().await.expect("the default");
    assert_eq!(group(&before), NamedGroup::X25519MLKEM768);

    site.policies
        .set(|text| text.groups = "secp256r1".to_owned());
    let after = connect().await.expect("other groups");
    assert_eq!(group(&after), NamedGroup::secp256r1);

    let suite = CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;
    site.policies.set(|text| text.suites = format!("{suite:?}"));
    let after = connect().await.expect("another suite");
    let negotiated = after.get_ref().1.negotiated_cipher_suite();
    assert_eq!(negotiated.expect("negotiated").suite(), suite);

    let old = PolicyText {
        suites: "TLS13_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_owned(),
        ..PolicyText::default()
    };
    site.policies.set(|text| *text = PolicyText::default());
    let (_, connected) = site.handshake(Serves::Https, old, MAIL).await;
    let version = connected.expect("connected").get_ref().1.protocol_version();
    assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
}

#[tokio::test]
async fn the_suite_is_the_one_the_server_prefers_and_the_group_the_client_does() {
    use CipherSuite::*;
    let site = Site::new().await;
    let text = |suites: &[CipherSuite], groups: &str| PolicyText {
        suites: suites
            .iter()
            .map(|suite| format!("{suite:?}"))
            .collect::<Vec<_>>()
            .join(","),
        groups: groups.to_owned(),
        ..PolicyText::default()
    };
    let (aes, chacha) = (TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256);
    for (server, client) in [
        ([aes, chacha], [chacha, aes]),
        ([chacha, aes], [aes, chacha]),
    ] {
        site.policies
            .set(|policy| *policy = text(&server, "X25519,secp256r1"));
        let client = text(&client, "secp256r1,X25519");
        let (_, connected) = site.handshake(Serves::Https, client, MAIL).await;
        let connected = connected.expect("connected");
        let suite = connected.get_ref().1.negotiated_cipher_suite();
        assert_eq!(suite.expect("negotiated").suite(), server[0]);
        assert_eq!(group(&connected), NamedGroup::secp256r1);
    }
}

/// A client of TLS 1.2 alone, which no floor of this crate makes.
fn client_of_tls_1_2(anchors: &TrustAnchors) -> tokio_rustls::TlsConnector {
    let mut config = client_config(&[&rustls::version::TLS12]);
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        anchors.store(),
        Arc::new(default_provider()),
    );
    config
        .dangerous()
        .set_certificate_verifier(verifier.build().expect("a verifier"));
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

#[tokio::test]
async fn the_floor_refuses_what_is_below_it() {
    let site = Site::new().await;
    let connector = client_of_tls_1_2(&site.anchors);
    let connect = async || {
        let (near, far) = duplex(64 * 1024);
        let host = ServerName::try_from(MAIL).expect("a name");
        tokio::join!(
            site.server.accept(far, Serves::Https),
            connector.connect(host, near)
        )
        .1
    };
    connect().await.expect("on the floor");
    site.policies.set(|text| text.floor = "1.3".to_owned());
    connect().await.expect_err("below the floor");
}

#[tokio::test]
async fn smtp_serves_a_classical_peer_whatever_the_setting_says() {
    let site = Site::new().await;
    site.policies
        .set(|text| text.groups = "X25519MLKEM768".to_owned());
    let classical = || groups("X25519");
    let mail_host = &name(MAIL);
    let smtp = Serves::Smtp { mail_host };
    let (_, connected) = site.handshake(smtp, classical(), MAIL).await;
    assert_eq!(group(&connected.expect("served")), NamedGroup::X25519);
    for serves in [
        Serves::Https,
        Serves::Imap { mail_host },
        Serves::Submission { mail_host },
    ] {
        let (_, connected) = site.handshake(serves, classical(), MAIL).await;
        connected.expect_err("the setting holds where no other server connects");
    }
}

/// Each handshake verifies the certificate and the signature made with its
/// key, so one of the old certificate with the new key would fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_during_a_replacement_gets_a_certificate_with_its_own_key() {
    let site = Arc::new(Site::new().await);
    let mut peers = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let site = Arc::clone(&site);
        peers.spawn(async move {
            for _ in 0..50 {
                let (accepted, connected) = site
                    .handshake(Serves::Https, PolicyText::default(), MAIL)
                    .await;
                accepted.expect("accepted");
                connected.expect("verified");
            }
        });
    }
    let mut round = 0;
    while !peers.is_empty() {
        site.renew(SigningKeyType::ALL[round % SigningKeyType::ALL.len()]);
        round += 1;
        while let Some(done) = peers.try_join_next() {
            done.expect("every handshake succeeded");
        }
        tokio::task::yield_now().await;
    }
    assert!(round > 1, "nothing was replaced meanwhile");
}

#[tokio::test]
async fn a_connection_outlives_the_certificate_it_began_with() {
    let site = Site::new().await;
    let served = |stream: &ClientStream<DuplexStream>| {
        let chain = stream.get_ref().1.peer_certificates();
        chain.expect("verified")[0].clone()
    };
    let shaken = async || {
        let (accepted, connected) = site
            .handshake(Serves::Https, PolicyText::default(), MAIL)
            .await;
        match accepted.expect("accepted") {
            Accepted::Stream(stream) => (stream, connected.expect("verified")),
            Accepted::Challenge => panic!("no challenge was asked for"),
        }
    };
    let (mut server, mut client) = shaken().await;
    site.renew(SigningKeyType::EcdsaP256);
    let (_, renewed) = shaken().await;
    assert_ne!(served(&renewed), served(&client));
    client.write_all(b"still").await.expect("sent");
    client.flush().await.expect("sent");
    let mut read = [0; 5];
    server.read_exact(&mut read).await.expect("read");
    assert_eq!(&read, b"still");
}

#[tokio::test]
async fn a_challenge_is_answered_while_it_is_in_progress_and_carries_nothing_else() {
    let site = Site::new().await;
    let content = "content.mail.example.com";
    let key = key(SigningKeyType::EcdsaP256);
    let mut params = CertificateParams::new([content.to_owned()]).expect("a name");
    params.custom_extensions = vec![CustomExtension::new_acme_identifier(&[7; 32])];
    let answer = params.self_signed(&Held(Arc::clone(&key))).expect("signed");
    let answer = answer.der().to_vec();
    let certificate = Certificate::for_challenge(answer.clone(), key).expect("dated");

    let verify = async |host: &'static str| {
        let (near, far) = duplex(64 * 1024);
        tokio::join!(
            site.server.accept(far, Serves::Https),
            challenge_certificate(host, near)
        )
    };

    let (refused, connected) = verify(content).await;
    assert!(
        matches!(refused, Err(HandshakeError::NoChallenge)),
        "{refused:?}"
    );
    connected.expect_err("refused");

    let held = site.server.answer_challenge(&name(content), certificate);
    let (answered, connected) = verify(content).await;
    assert!(matches!(answered, Ok(Accepted::Challenge)), "{answered:?}");
    assert_eq!(connected.expect("answered"), answer);

    // The certificate in use does not answer it, nor does SMTP, where such a
    // peer is one that asks for a name without a certificate.
    let (refused, _) = verify(MAIL).await;
    assert!(
        matches!(refused, Err(HandshakeError::NoChallenge)),
        "{refused:?}"
    );
    let mail_host = &name(MAIL);
    let (near, far) = duplex(64 * 1024);
    let mut config = client_config(&[&TLS13]);
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let host = ServerName::try_from(content).expect("a name");
    let (accepted, connected) = tokio::join!(
        site.server.accept(far, Serves::Smtp { mail_host }),
        connector.connect(host, near)
    );
    assert!(matches!(accepted, Ok(Accepted::Stream(_))), "{accepted:?}");
    let connected = connected.expect("as any peer");
    let (_, connection) = connected.get_ref();
    assert_eq!(connection.alpn_protocol(), None);
    assert_ne!(
        connection.peer_certificates().expect("shown")[0].to_vec(),
        answer
    );
    // Nor does an ordinary handshake show the certificate of a challenge.
    let (accepted, _) = site
        .handshake(Serves::Https, PolicyText::default(), content)
        .await;
    assert!(
        matches!(accepted, Err(HandshakeError::UnknownName)),
        "{accepted:?}"
    );

    drop(held);
    let (refused, _) = verify(content).await;
    assert!(
        matches!(refused, Err(HandshakeError::NoChallenge)),
        "{refused:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_finish_is_cut_at_the_deadline() {
    let site = Site::new().await;
    let mail_host = &name(MAIL);
    for serves in [Serves::Https, Serves::Smtp { mail_host }] {
        let started = clock_of_tokio();
        let (_near, far) = duplex(1024);
        let refused = site.server.accept(far, serves).await;
        assert!(
            matches!(refused, Err(HandshakeError::TimedOut)),
            "{refused:?}"
        );
        assert_eq!(started.elapsed(), TLS_HANDSHAKE_TIMEOUT);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the paused clock of the test runtime"
)]
fn clock_of_tokio() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

#[tokio::test]
async fn a_server_no_anchor_vouches_for_is_not_connected_to() {
    let site = Site::new().await;
    let stranger = Authority::new().anchors().await;
    let (near, far) = duplex(64 * 1024);
    let client = ClientTls::new(Policies::default().source(), clock());
    let (_, connected) = tokio::join!(
        site.server.accept(far, Serves::Https),
        client.connect(&stranger, MAIL, near)
    );
    assert!(matches!(connected, Err(ConnectError::Certificate(_))));
}

#[tokio::test]
async fn a_server_that_speaks_no_tls_is_not_taken_for_a_refused_certificate() {
    let anchors = Authority::new().anchors().await;
    for says in [&b"HTTP/1.1 400 Bad Request\r\n\r\n"[..], b""] {
        let (near, mut far) = duplex(64 * 1024);
        far.write_all(says).await.expect("room for it");
        far.shutdown().await.expect("open");
        let client = ClientTls::new(Policies::default().source(), clock());
        let connected = client.connect(&anchors, MAIL, near).await;
        assert!(matches!(connected, Err(ConnectError::Handshake(_))));
    }
}

#[tokio::test]
async fn an_empty_or_missing_file_of_anchors_is_named() {
    let empty = Scratch::new("no certificate here\n");
    let error = TrustAnchors::read(&empty.0).await.expect_err("empty");
    assert!(matches!(error, TrustAnchorsError::Empty(_)));
    assert!(error.to_string().contains(&*empty.0.to_string_lossy()));
    let missing = std::path::Path::new("/nowhere/ca.pem");
    let error = TrustAnchors::read(missing).await.expect_err("missing");
    assert!(error.to_string().contains("/nowhere/ca.pem"), "{error}");
}

#[test]
fn nothing_shows_the_key_of_a_certificate() {
    let key = key(SigningKeyType::EcdsaP256);
    let chain = issue(&key, &[MAIL]);
    let certificate =
        Certificate::from_chain(chain.as_bytes(), key, &[name(MAIL)]).expect("accepted");
    let shown = format!("{:?}", certificate.certified.key);
    assert_eq!(shown, "HeldKey { scheme: ECDSA_NISTP256_SHA256, .. }");
}

/// The paths are those of the host, but for where they start.
#[tokio::test]
async fn the_first_bundle_there_is_gives_the_anchors() {
    let own = |authority: &Authority| {
        let own = authority.params.self_signed(&authority.key);
        pem(own.expect("signed").der())
    };
    let absent = std::env::temp_dir().join("tabellarius-tls-no-such-bundle.pem");
    let (first, second) = (Authority::new(), Authority::new());
    let first = Scratch::new(&own(&first));
    let second = Scratch::new(&own(&second).repeat(2));
    let read = async |paths: &[&std::path::Path]| {
        let anchors = TrustAnchors::of_first(paths).await;
        anchors.map(|anchors| anchors.store().len())
    };
    assert_eq!(read(&[&absent, &first.0, &second.0]).await.ok(), Some(1));
    assert_eq!(read(&[&second.0, &first.0]).await.ok(), Some(2));
    let none = read(&[&absent]).await.expect_err("none there");
    assert!(matches!(&none, TrustAnchorsError::NoBundle(_)), "{none}");
    assert!(none.to_string().contains("no-such-bundle"), "{none}");
    // One that is there and holds nothing is not passed over in silence.
    let empty = Scratch::new("");
    let refused = read(&[&empty.0, &first.0]).await.expect_err("empty");
    assert!(matches!(refused, TrustAnchorsError::Empty(_)), "{refused}");
}
