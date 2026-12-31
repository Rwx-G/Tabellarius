//! Requests to web servers on loopback, behind names whose addresses are
//! public: the client checks those, and its dial leads to the servers.

mod policies;
mod requests;

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData, SignatureAlgorithm,
};
use tabellarius_dns::LookupError;
use tabellarius_tls::verifier::{SigningKey, SigningKeyType};
use tabellarius_tls::{
    Accepted, Certificate, Certificates, ClientTls, PolicyText, ServerStream, ServerTls, Serves,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::{Clock, ManualClock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Notify;

use crate::client::Fetcher;

/// 2026-12-31.
const AT: i64 = 1_798_675_200_000;

/// An address of the Internet, which nothing here connects to.
const PUBLIC: &str = "9.9.9.9";

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// What the server answers a request with.
#[derive(Clone, Debug)]
struct Says {
    bytes: Vec<u8>,
    /// Leaves the connection open after them, for ever.
    hangs: bool,
}

impl Says {
    fn bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Says {
            bytes: bytes.into(),
            hangs: false,
        }
    }

    /// An answer with this status, these fields of its header, and `body`.
    fn answer(status: u16, fields: &str, body: &str) -> Self {
        let length = body.len();
        let start = format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n");
        Self::bytes(format!("{start}{fields}\r\n{body}"))
    }

    fn page(body: &str) -> Self {
        Self::answer(200, "Content-Type: text/plain\r\n", body)
    }

    fn redirect(location: &str) -> Self {
        Self::answer(302, &format!("Location: {location}\r\n"), "")
    }

    /// The first bytes of an answer, and then nothing.
    fn hang(start: &str) -> Self {
        Says {
            hangs: true,
            ..Self::bytes(start)
        }
    }
}

#[derive(Default)]
struct State {
    /// The answers of the lookups of a host, in turn; the last one stays.
    addresses: BTreeMap<String, VecDeque<Result<Vec<IpAddr>, LookupError>>>,
    /// The hosts looked up.
    looked_up: Vec<String>,
    /// The addresses dialed.
    dialed: Vec<IpAddr>,
    /// Those that never answer.
    silent: Vec<IpAddr>,
    /// The answer to a request by its host and path.
    says: BTreeMap<String, Says>,
    /// The requests, each with its header.
    asked: Vec<String>,
}

/// The Internet of a test: names, addresses, and one server for every host.
struct Net {
    state: Mutex<State>,
    clock: Arc<ManualClock>,
    /// Told at each request.
    was_asked: Notify,
    server: SocketAddr,
    /// The certification authority the client trusts.
    anchors: PathBuf,
}

impl Drop for Net {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.anchors);
    }
}

impl Net {
    /// A server with a certificate for each of `hosts`, which have the address
    /// [`PUBLIC`].
    async fn new(hosts: &[&str]) -> Arc<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let file = format!("tabellarius-fetch-{}-{next}.pem", std::process::id());
        let anchors = std::env::temp_dir().join(file);
        let mut params = CertificateParams::new(Vec::new()).expect("no names");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("generated");
        let own = params.self_signed(&key).expect("signed");
        std::fs::write(&anchors, pem(own.der())).expect("written");
        let issuer = Issuer::from_params(&params, &key);

        let certificates = Arc::new(Certificates::default());
        certificates.replace(hosts.iter().map(|&host| {
            let key = Arc::new(SigningKey::generate(SigningKeyType::EcdsaP256).expect("made"));
            let params = CertificateParams::new(vec![host.to_owned()]).expect("a name");
            let issued = params.signed_by(&Held(Arc::clone(&key)), &issuer);
            let chain = pem(issued.expect("signed").der());
            let certificate = Certificate::from_chain(chain.as_bytes(), key, &[name(host)]);
            (name(host), certificate.expect("accepted"))
        }));
        let clock = Arc::new(ManualClock::new(AT));
        let tls = Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            Arc::clone(&clock) as Arc<dyn Clock>,
            certificates,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let net = Arc::new(Self {
            state: Mutex::default(),
            clock,
            was_asked: Notify::new(),
            server: listener.local_addr().expect("bound"),
            anchors,
        });
        for host in hosts {
            net.lead(host, &[&[PUBLIC]]);
        }
        let serving = Arc::downgrade(&net);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Some(net) = serving.upgrade() else {
                    return;
                };
                let tls = Arc::clone(&tls);
                tokio::spawn(async move {
                    if let Ok(Accepted::Stream(stream)) = tls.accept(stream, Serves::Https).await {
                        net.serve(*stream).await;
                    }
                });
            }
        });
        net
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("sound")
    }

    /// Has the lookups of `host` answer each of `answers`, in turn.
    fn lead(&self, host: &str, answers: &[&[&str]]) {
        let answers = answers
            .iter()
            .map(|answer| Ok(answer.iter().map(|text| address(text)).collect()));
        self.state()
            .addresses
            .insert(host.to_owned(), answers.collect());
    }

    /// Has the server answer `says` to a request for `page`, a host and a
    /// path.
    fn say(&self, page: &str, says: Says) {
        self.state().says.insert(page.to_owned(), says);
    }

    fn dialed(&self) -> Vec<IpAddr> {
        self.state().dialed.clone()
    }

    fn asked(&self) -> Vec<String> {
        self.state().asked.clone()
    }

    fn fetcher(self: &Arc<Self>) -> Fetcher {
        let (names, dials) = (Arc::clone(self), Arc::clone(self));
        Fetcher {
            lookup: Box::new(move |host| {
                let mut state = names.state();
                state.looked_up.push(host.to_string());
                let absent = Err(LookupError::Absent);
                let answer = match state.addresses.get_mut(host.as_str()) {
                    Some(answers) if answers.len() > 1 => answers.pop_front(),
                    Some(answers) => answers.front().cloned(),
                    None => None,
                };
                Box::pin(std::future::ready(answer.unwrap_or(absent)))
            }),
            dial: Box::new(move |address| {
                let address = address.get();
                let mut state = dials.state();
                state.dialed.push(address);
                let is_silent = state.silent.contains(&address);
                let server = dials.server;
                Box::pin(async move {
                    if is_silent {
                        std::future::pending::<()>().await;
                    }
                    TcpSocket::new_v4()?.connect(server).await
                })
            }),
            tls: ClientTls::new(
                Arc::new(PolicyText::default),
                Arc::clone(&self.clock) as Arc<dyn Clock>,
            ),
            anchors_file: Some(self.anchors.clone()),
            shared: Default::default(),
        }
    }

    async fn serve(&self, mut stream: ServerStream<TcpStream>) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read_u8().await {
                Ok(byte) => request.push(byte),
                Err(_) => return,
            }
        }
        let request = String::from_utf8(request).expect("text");
        let says = {
            let mut state = self.state();
            let path = request.split(' ').nth(1).expect("a path");
            let (_, host) = request.split_once("\r\nhost: ").expect("a host");
            let host = host.lines().next().expect("a line");
            let says = state.says.get(&format!("{host}{path}")).cloned();
            state.asked.push(request);
            says.unwrap_or_else(|| Says::answer(404, "", ""))
        };
        self.was_asked.notify_one();
        // The client may leave before it read all of it.
        let _ = stream.write_all(&says.bytes).await;
        let _ = stream.flush().await;
        if says.hangs {
            std::future::pending::<()>().await;
        }
        let _ = stream.shutdown().await;
    }
}

/// A key of the server as rcgen takes it.
struct Held(Arc<SigningKey>);

impl PublicKeyData for Held {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

fn pem(der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in der.chunks(48) {
        for part in line.chunks(3) {
            let padded = part.iter().chain(&[0, 0]).take(3);
            let bits = padded.fold(0, |bits, byte| bits << 8 | usize::from(*byte));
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
