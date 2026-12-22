//! A certification authority that speaks as much ACME as the job needs, over
//! HTTPS on a loopback port, verifies the challenges as a real one does, and
//! misbehaves on demand.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use hyper::body::{Body, Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use instant_acme::BodyWrapper;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData};
use serde_json::{Value, json};
use tabellarius_crypto::{SigningKey, SigningKeyType};
use tabellarius_dns::ServerSays;
use tabellarius_tls::verifier::{challenge_certificate, sha256};
use tabellarius_tls::{Accepted, Certificate, Certificates, PolicyText, ServerTls, Serves};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::ACME_REPLY_MAX_BYTES;
use tabellarius_types::{Clock, ManualClock};
use tokio::io::duplex;
use tokio::net::TcpListener;

use crate::HttpChallenges;
use crate::order::Signer;

/// The host the certification authority answers to.
pub(super) const HOST: &str = "acme.example.net";

pub(super) const ALPN: &str = "tls-alpn-01";
pub(super) const HTTP: &str = "http-01";
pub(super) const DNS: &str = "dns-01";

/// How long a certificate is valid unless [`State::lifetime`] says otherwise.
pub(super) const LIFETIME: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// What the certification authority sends for a certificate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Sends {
    #[default]
    Certificate,
    OfAnotherKey,
    WithoutTheNames,
    TooLong,
    NotPem,
}

/// An answer in the place of the right one.
#[derive(Clone, Debug)]
pub(super) struct Refusal {
    pub(super) status: u16,
    pub(super) retry_after: Option<&'static str>,
    pub(super) content: &'static str,
    pub(super) body: String,
}

/// What the certification authority never gets done with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stuck {
    /// The verification of a name.
    Verifying,
    /// The issuance of a certificate.
    Issuing,
}

#[derive(Default)]
pub(super) struct State {
    /// Every request, `METHOD /path`.
    pub(super) requests: Vec<String>,
    /// The accounts, in the order they were made.
    pub(super) accounts: Vec<Account>,
    pub(super) contacts: Vec<String>,
    /// The names of each order.
    pub(super) orders: Vec<BTreeSet<String>>,
    /// The challenges answered, with their type.
    pub(super) verified: Vec<(String, &'static str)>,
    /// The answers to the challenges HTTP-01 it read on port 80.
    pub(super) responses: Vec<String>,
    /// The names it cannot verify, with the type of challenge.
    pub(super) unreachable: BTreeSet<(String, &'static str)>,
    /// What it answers the requests of a step with, by the first part of
    /// their path: `order` for a new one, `order/` for one it has.
    pub(super) refuses: BTreeMap<&'static str, Refusal>,
    pub(super) refuses_contacts: bool,
    /// The names it has no certificate for, each with the step it says so at:
    /// `order` or `finalize`.
    pub(super) forbids: Vec<(&'static str, &'static str)>,
    /// Does not say which of the names it refuses.
    pub(super) is_vague: bool,
    /// The names whose verification never ends.
    pub(super) never_verified: BTreeSet<&'static str>,
    /// Knows none of the orders it took.
    pub(super) loses_orders: bool,
    pub(super) sends: Sends,
    /// Leaves the requests of this step without an answer.
    pub(super) hangs: Option<&'static str>,
    pub(super) stuck: Option<Stuck>,
    /// The `Retry-After` of what it is stuck with, or of both.
    pub(super) asks: Option<&'static str>,
    /// What its directory holds instead.
    pub(super) directory: BTreeMap<&'static str, Value>,
    /// Writes the names it was sent in capitals.
    pub(super) shouts: bool,
    pub(super) lifetime: Option<Duration>,
    /// How long before its order a certificate is valid; after it when it is
    /// negative.
    pub(super) backdates_seconds: i64,
    /// What each authoritative nameserver has at a name.
    pub(super) records: BTreeMap<String, Vec<(&'static str, ServerSays)>>,
    /// The orders it gave up.
    pub(super) ended: BTreeSet<usize>,
    /// Has every name of each order verified again.
    pub(super) forgets_names: bool,
    /// The names verified, so that a later order needs no challenge.
    known: BTreeSet<String>,
    authorizations: Vec<Authorization>,
    chains: BTreeMap<usize, String>,
}

pub(super) struct Account {
    pub(super) key: String,
    /// The thumbprint of its key (RFC 7638).
    thumbprint: String,
    pub(super) is_closed: bool,
}

struct Authorization {
    order: usize,
    account: usize,
    name: String,
    /// The challenge to verify, and the polls left before it is.
    asked: Option<(&'static str, usize)>,
    /// The problem of the challenge that failed, by its type.
    failed: Option<(&'static str, String)>,
    valid: bool,
}

/// Where the server under test answers the challenges.
struct Answers {
    http: Arc<HttpChallenges>,
    tls: Arc<ServerTls>,
}

pub(super) struct Ca {
    pub(super) address: SocketAddr,
    clock: Arc<ManualClock>,
    state: Mutex<State>,
    params: CertificateParams,
    key: KeyPair,
    answers: Mutex<Option<Answers>>,
}

impl Ca {
    /// Starts it; its own certificate is then among what `anchors` vouches
    /// for.
    pub(super) async fn start(anchors: &Path, clock: &Arc<ManualClock>) -> Arc<Self> {
        let mut params = CertificateParams::new(Vec::new()).expect("no names");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("generated");
        let own = params.self_signed(&key).expect("signed");
        let others = std::fs::read_to_string(anchors).unwrap_or_default();
        std::fs::write(anchors, others + &pem(own.der())).expect("written");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let ca = Arc::new(Self {
            address: listener.local_addr().expect("bound"),
            clock: Arc::clone(clock),
            state: Mutex::default(),
            params,
            key,
            answers: Mutex::default(),
        });
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(super::AT));
        let certificates = Arc::new(Certificates::default());
        certificates.replace([(name(HOST), ca.certificate_of_host())]);
        let tls = Arc::new(ServerTls::new(
            Arc::new(PolicyText::default),
            clock,
            certificates,
        ));
        let serving = Arc::clone(&ca);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (ca, tls) = (Arc::clone(&serving), Arc::clone(&tls));
                tokio::spawn(async move {
                    let Ok(Accepted::Stream(stream)) = tls.accept(stream, Serves::Https).await
                    else {
                        return;
                    };
                    let service = service_fn(|request| ca.answer(request));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        ca
    }

    fn base(&self) -> String {
        format!("https://{HOST}:{}", self.address.port())
    }

    pub(super) fn directory(&self) -> String {
        format!("{}/directory", self.base())
    }

    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("sound")
    }

    /// Verifies the challenges where `http` and `tls` answer them, as the
    /// ports 80 and 443 of the server do.
    pub(super) fn verify_on(&self, http: Arc<HttpChallenges>, tls: Arc<ServerTls>) {
        *self.answers.lock().expect("sound") = Some(Answers { http, tls });
    }

    /// What [`Ca::verify_on`] was given.
    pub(super) fn answers(&self) -> (Arc<HttpChallenges>, Arc<ServerTls>) {
        let answers = self.answers.lock().expect("sound");
        let answers = answers.as_ref().expect("the server answers somewhere");
        (Arc::clone(&answers.http), Arc::clone(&answers.tls))
    }

    fn certificate_of_host(&self) -> Certificate {
        let key = Arc::new(SigningKey::generate(SigningKeyType::EcdsaP256).expect("generated"));
        let chain = self.issue(&Signer(&key), [HOST.to_owned()].into());
        Certificate::from_chain(chain.as_bytes(), key, &[name(HOST)]).expect("accepted")
    }

    /// A certificate for `key` with `names` that never expires, and its
    /// chain.
    pub(super) fn issue(&self, key: &impl PublicKeyData, names: BTreeSet<String>) -> String {
        let names = names.into_iter().collect::<Vec<_>>();
        self.sign(key, CertificateParams::new(names).expect("names"))
    }

    /// The same, valid for `lifetime` since `backdates_seconds` ago.
    fn issue_for(
        &self,
        lifetime: Duration,
        backdates_seconds: i64,
        key: &impl PublicKeyData,
        names: BTreeSet<String>,
    ) -> String {
        let names = names.into_iter().collect::<Vec<_>>();
        let mut params = CertificateParams::new(names).expect("names");
        let since = self.clock.now_unix_ms() / 1000 - backdates_seconds;
        let since = Duration::from_secs(u64::try_from(since).expect("after 1970"));
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + since;
        params.not_after = params.not_before + lifetime;
        self.sign(key, params)
    }

    fn sign(&self, key: &impl PublicKeyData, params: CertificateParams) -> String {
        let issuer = Issuer::from_params(&self.params, &self.key);
        let certificate = params.signed_by(key, &issuer).expect("signed");
        let own = self.params.self_signed(&self.key).expect("signed");
        pem(certificate.der()) + &pem(own.der())
    }

    async fn answer(
        self: &Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<BodyWrapper<Bytes>>, Infallible> {
        let (parts, body) = request.into_parts();
        let path = parts.uri.path().to_owned();
        self.state()
            .requests
            .push(format!("{} {path}", parts.method));
        let body = read(body).await;
        let mut steps = path.trim_start_matches('/').split('/');
        let step = steps.next().expect("a path").to_owned();
        let id = steps.next().map(|id| id.parse::<usize>().expect("an id"));
        if self.state().hangs == Some(&step) {
            std::future::pending::<()>().await;
        }
        let refused = match step.as_str() {
            "order" if id.is_some() => "order/",
            step => step,
        };
        let refusal = self.state().refuses.get(refused).cloned();
        let mut answered = match refusal {
            Some(refusal) => refusal.into(),
            None => {
                if step == "authorization" {
                    self.verify(id.expect("an id")).await;
                }
                self.route(&parts.method, &path, &step, id, &body)
            }
        };
        let stuck = self.state().stuck;
        let asks = match step.as_str() {
            "authorization" => stuck != Some(Stuck::Issuing),
            "order" => stuck != Some(Stuck::Verifying),
            "finalize" => stuck == Some(Stuck::Issuing),
            _ => false,
        };
        if asks
            && answered.status().is_success()
            && let Some(asks) = self.state().asks
        {
            let asks = asks.parse().expect("a value");
            answered.headers_mut().insert("retry-after", asks);
        }
        let nonce = self.state().requests.len().to_string();
        answered
            .headers_mut()
            .insert("replay-nonce", nonce.parse().expect("a value"));
        Ok(answered.map(BodyWrapper::from))
    }

    fn route(
        &self,
        method: &Method,
        path: &str,
        step: &str,
        id: Option<usize>,
        body: &[u8],
    ) -> Response<Vec<u8>> {
        let base = self.base();
        let mut state = self.state();
        if method != Method::POST {
            return match step {
                "directory" => {
                    let mut directory = json!({
                        "newNonce": format!("{base}/nonce"),
                        "newAccount": format!("{base}/account"),
                        "newOrder": format!("{base}/order"),
                        "meta": {"termsOfService": "not a URL"},
                    });
                    for (key, value) in &state.directory {
                        directory[*key] = value.clone();
                    }
                    ok(&directory)
                }
                "nonce" => ok(&Value::Null),
                _ => problem(404, "malformed", "no such page"),
            };
        }
        let jws: Value = serde_json::from_slice(body).expect("a JWS");
        let part = |part: &str| {
            let text = jws[part].as_str().expect("text");
            serde_json::from_slice::<Value>(&base64url(text)).unwrap_or(Value::Null)
        };
        let (protected, payload) = (part("protected"), part("payload"));
        assert_eq!(protected["url"], format!("{base}{path}"));
        // The account of the key that signed, by the URL it was given.
        let account = protected["kid"].as_str().map(|url| {
            let id = url.rsplit('/').next().expect("an id");
            id.parse::<usize>().expect("an id")
        });
        if let Some(account) = account {
            match state.accounts.get(account) {
                Some(account) if account.is_closed => {
                    return problem(403, "unauthorized", "the account is closed");
                }
                Some(_) => {}
                None => return problem(400, "accountDoesNotExist", "no such account"),
            }
        }
        match (step, id) {
            ("account", None) => {
                assert_eq!(payload["termsOfServiceAgreed"], true);
                let jwk = &protected["jwk"];
                let key = jwk.to_string();
                let known = state.accounts.iter().position(|known| known.key == key);
                if known.is_some_and(|id| state.accounts[id].is_closed) {
                    return problem(403, "unauthorized", "the account of this key is closed");
                }
                let id = known.unwrap_or_else(|| {
                    // Its members in this order, without a space.
                    let canonical = format!(
                        r#"{{"crv":{},"kty":{},"x":{},"y":{}}}"#,
                        jwk["crv"], jwk["kty"], jwk["x"], jwk["y"]
                    );
                    state.accounts.push(Account {
                        key,
                        thumbprint: to_base64url(&sha256(canonical.as_bytes())),
                        is_closed: false,
                    });
                    state.accounts.len() - 1
                });
                located(
                    ok(&json!({"status": "valid"})),
                    &format!("{base}/account/{id}"),
                )
            }
            ("account", Some(_)) => {
                let contact = payload["contact"][0]
                    .as_str()
                    .expect("a contact")
                    .to_owned();
                if state.refuses_contacts {
                    // As it was sent, and in another form.
                    let other = contact.replace('@', " at ");
                    let detail = format!("the contact {contact} ({other}) is refused");
                    return problem(400, "invalidContact", &detail);
                }
                state.contacts.push(contact);
                ok(&json!({"status": "valid"}))
            }
            ("order", None) => {
                let id = state.orders.len();
                let names: BTreeSet<String> = payload["identifiers"]
                    .as_array()
                    .expect("identifiers")
                    .iter()
                    .map(|identifier| identifier["value"].as_str().expect("a name").to_owned())
                    .collect();
                if let Some(refusal) = state.forbidden("order", &names) {
                    return refusal;
                }
                for name in &names {
                    let valid = state.known.contains(name) && !state.forgets_names;
                    state.authorizations.push(Authorization {
                        order: id,
                        account: account.expect("a key id"),
                        name: name.clone(),
                        asked: None,
                        failed: None,
                        valid,
                    });
                }
                state.orders.push(names);
                located(ok(&state.order(id, &base)), &format!("{base}/order/{id}"))
            }
            ("order", Some(_)) if state.loses_orders => problem(404, "malformed", "no such order"),
            ("order", Some(id)) => ok(&state.order(id, &base)),
            ("authorization", Some(id)) => ok(&state.authorization(id, &base)),
            ("alpn" | "http" | "dns", Some(id)) => {
                let (at, kind) = match step {
                    "alpn" => (0, ALPN),
                    "http" => (1, HTTP),
                    _ => (2, DNS),
                };
                // As late as a real one, which queues it.
                state.authorizations[id].asked = Some((kind, 1));
                ok(&state.authorization(id, &base)["challenges"][at])
            }
            ("finalize", Some(id)) => {
                let request = base64url(payload["csr"].as_str().expect("a request"));
                let names = state.orders[id].clone();
                if let Some(refusal) = state.forbidden("finalize", &names) {
                    return refusal;
                }
                for name in &names {
                    assert!(contains(&request, name.as_bytes()), "{name} is requested");
                }
                let chain = match state.sends {
                    Sends::Certificate => self.issue_for(
                        state.lifetime.unwrap_or(LIFETIME),
                        state.backdates_seconds,
                        &Requested::of(&request),
                        names,
                    ),
                    Sends::OfAnotherKey => {
                        self.issue(&KeyPair::generate().expect("generated"), names)
                    }
                    Sends::WithoutTheNames => {
                        self.issue(&Requested::of(&request), [HOST.to_owned()].into())
                    }
                    Sends::TooLong => {
                        " ".repeat(ACME_REPLY_MAX_BYTES)
                            + &self.issue(&Requested::of(&request), names)
                    }
                    Sends::NotPem => "<html>a certificate</html>".to_owned(),
                };
                state.chains.insert(id, chain);
                ok(&state.order(id, &base))
            }
            ("certificate", Some(id)) => Response::new(state.chains[&id].clone().into_bytes()),
            _ => problem(404, "malformed", "no such page"),
        }
    }

    /// Verifies the challenge asked for the authorization `id`, once its
    /// turn has come.
    async fn verify(&self, id: usize) {
        let (name, kind, expected, is_unreachable) = {
            let mut state = self.state();
            if state.stuck == Some(Stuck::Verifying) {
                return;
            }
            let authorization = &mut state.authorizations[id];
            let Some((kind, polls)) = authorization.asked else {
                return;
            };
            authorization.asked = polls.checked_sub(1).map(|polls| (kind, polls));
            if authorization.asked.is_some() {
                return;
            }
            let (name, account) = (authorization.name.clone(), authorization.account);
            if state.never_verified.contains(name.as_str()) {
                state.authorizations[id].asked = Some((kind, 0));
                return;
            }
            let expected = format!("{}.{}", token(id), state.accounts[account].thumbprint);
            let is_unreachable = state.unreachable.contains(&(name.clone(), kind));
            (name, kind, expected, is_unreachable)
        };
        let (http, tls) = self.answers();
        let read = match kind {
            HTTP => read_http(&http, id, &expected),
            DNS => read_dns(&self.state().records, &name, &expected),
            _ => read_tls(&tls, &name, &expected).await,
        };
        let mut state = self.state();
        if kind == HTTP {
            state.responses.push(expected.clone());
        }
        let authorization = &mut state.authorizations[id];
        // As a real one does, it repeats what it expected.
        let problem = read
            .err()
            .map(|problem| format!("{name}: {problem}"))
            .or_else(|| is_unreachable.then(|| format!("{name}: \"{expected}\" was not found")));
        if let Some(problem) = problem {
            authorization.failed = Some((kind, problem));
        } else {
            authorization.valid = true;
            state.known.insert(name.clone());
            state.verified.push((name, kind));
        }
    }
}

/// Reads the answer to HTTP-01 on port 80 (RFC 8555, section 8.3).
fn read_http(answers: &HttpChallenges, id: usize, expected: &str) -> Result<(), String> {
    match answers.get(&token(id)) {
        Some(body) if body == expected => Ok(()),
        other => Err(format!("port 80 answers {other:?}")),
    }
}

/// Reads the record that answers DNS-01 (RFC 8555, section 8.4) on the
/// nameserver that lacks it, if there is one.
fn read_dns(
    records: &BTreeMap<String, Vec<(&'static str, ServerSays)>>,
    name: &str,
    expected: &str,
) -> Result<(), String> {
    let value = to_base64url(&sha256(expected.as_bytes()));
    let servers = records.get(&format!("_acme-challenge.{name}"));
    let servers = servers.ok_or("no such record")?;
    let has = |says: &ServerSays| match says {
        ServerSays::Values(values) => values.contains(&value),
        _ => false,
    };
    match servers.iter().find(|(_, says)| !has(says)) {
        Some((server, says)) => Err(format!("{server} answers {says:?}")),
        None => Ok(()),
    }
}

/// Reads the certificate that answers TLS-ALPN-01 on port 443 (RFC 8737,
/// section 3).
async fn read_tls(tls: &ServerTls, name: &str, expected: &str) -> Result<(), String> {
    let (near, far) = duplex(64 * 1024);
    let (_, shown) = tokio::join!(
        tls.accept(far, Serves::Https),
        challenge_certificate(name, near)
    );
    let shown = shown.map_err(|error| format!("port 443 answers nothing: {error}"))?;
    // subjectAltName, of one name, and critical beside an empty subject.
    let length = u8::try_from(name.len()).expect("a short name");
    let mut alternative = vec![0x55, 0x1d, 0x11, 1, 1, 0xff, 4, length + 4];
    alternative.extend([0x30, length + 2, 0x82, length]);
    alternative.extend(name.as_bytes());
    // id-pe-acmeIdentifier, critical, with the digest.
    let mut identifier = vec![0x2b, 6, 1, 5, 5, 7, 1, 31, 1, 1, 0xff, 4, 34, 4, 32];
    identifier.extend(sha256(expected.as_bytes()));
    for (part, what) in [(alternative, "its name"), (identifier, "the digest")] {
        if !contains(&shown, &part) {
            return Err(format!("the certificate on port 443 lacks {what}"));
        }
    }
    Ok(())
}

impl State {
    /// The refusal of `names` at `step`. As Boulder does, it names a single
    /// one in its text alone, and several in subproblems too.
    fn forbidden(&self, step: &str, names: &BTreeSet<String>) -> Option<Response<Vec<u8>>> {
        let forbidden = self.forbids.iter();
        let forbidden = forbidden.filter(|(at, name)| *at == step && names.contains(*name));
        let forbidden: Vec<&str> = forbidden.map(|(_, name)| *name).collect();
        let (first, others) = forbidden.split_first()?;
        let mut detail = match step {
            _ if self.is_vague => "a name is forbidden by policy".to_owned(),
            "order" => format!("Cannot issue for \"{first}\": forbidden by policy"),
            _ => format!("Error finalizing order :: While processing CAA for {first}: refused"),
        };
        if self.is_vague || others.is_empty() {
            return Some(problem(403, "rejectedIdentifier", &detail));
        }
        detail += &format!(" (and {} more problems)", others.len());
        let refusal = refusal(403, "rejectedIdentifier", &detail, None);
        Some(refusal.blaming("rejectedIdentifier", &forbidden).into())
    }

    fn order(&self, id: usize, base: &str) -> Value {
        let own = || {
            self.authorizations
                .iter()
                .enumerate()
                .filter(move |(_, authorization)| authorization.order == id)
        };
        let is_requested = self.chains.contains_key(&id);
        let is_issued = is_requested && self.stuck != Some(Stuck::Issuing);
        let status = if is_issued {
            "valid"
        } else if is_requested {
            "processing"
        } else if self.ended.contains(&id)
            || own().any(|(_, authorization)| authorization.failed.is_some())
        {
            "invalid"
        } else if own().all(|(_, authorization)| authorization.valid) {
            "ready"
        } else {
            "pending"
        };
        let urls: Vec<String> = own()
            .map(|(id, _)| format!("{base}/authorization/{id}"))
            .collect();
        json!({
            "status": status,
            "authorizations": urls,
            "finalize": format!("{base}/finalize/{id}"),
            "certificate": is_issued.then(|| format!("{base}/certificate/{id}")),
        })
    }

    fn authorization(&self, id: usize, base: &str) -> Value {
        let authorization = &self.authorizations[id];
        let status = match (&authorization.failed, authorization.valid) {
            (Some(_), _) => "invalid",
            (None, true) => "valid",
            (None, false) => "pending",
        };
        let challenge = |kind: &str, path: &str| {
            let failed = authorization
                .failed
                .as_ref()
                .filter(|(failed, _)| *failed == kind);
            json!({
                "type": kind,
                "url": format!("{base}/{path}/{id}"),
                "token": token(id),
                "status": if failed.is_some() { "invalid" } else { "pending" },
                "error": failed.map(|(_, detail)| json!({
                    "type": "urn:ietf:params:acme:error:unauthorized",
                    "detail": detail,
                })),
            })
        };
        let name = if self.shouts {
            authorization.name.to_uppercase()
        } else {
            authorization.name.clone()
        };
        json!({
            "status": status,
            "identifier": {"type": "dns", "value": name},
            "challenges": [
                challenge(ALPN, "alpn"),
                challenge(HTTP, "http"),
                challenge(DNS, "dns"),
            ],
        })
    }
}

fn token(id: usize) -> String {
    format!("token-{id}")
}

impl Refusal {
    /// The same with a subproblem `class` about each of `names`.
    pub(super) fn blaming(mut self, class: &str, names: &[&str]) -> Self {
        let mut problem: Value = serde_json::from_str(&self.body).expect("a problem");
        let parts = names.iter().map(|name| {
            json!({
                "type": format!("urn:ietf:params:acme:error:{class}"),
                "detail": format!("no certificate for {name}"),
                "identifier": {"type": "dns", "value": name},
            })
        });
        problem["subproblems"] = parts.collect();
        self.body = problem.to_string();
        self
    }
}

impl From<Refusal> for Response<Vec<u8>> {
    fn from(refusal: Refusal) -> Self {
        let mut response = Response::builder()
            .status(refusal.status)
            .header("content-type", refusal.content);
        if let Some(wait) = refusal.retry_after {
            response = response.header("retry-after", wait);
        }
        response
            .body(refusal.body.into_bytes())
            .expect("a response")
    }
}

fn ok(body: &Value) -> Response<Vec<u8>> {
    Response::new(body.to_string().into_bytes())
}

fn located(mut response: Response<Vec<u8>>, url: &str) -> Response<Vec<u8>> {
    *response.status_mut() = StatusCode::CREATED;
    response
        .headers_mut()
        .insert("location", url.parse().expect("a value"));
    response
}

fn problem(status: u16, class: &str, detail: &str) -> Response<Vec<u8>> {
    refusal(status, class, detail, None).into()
}

/// The problem `class` of ACME (RFC 8555, section 6.7) with `detail`.
pub(super) fn refusal(
    status: u16,
    class: &str,
    detail: &str,
    retry_after: Option<&'static str>,
) -> Refusal {
    Refusal {
        status,
        retry_after,
        content: "application/problem+json",
        body: json!({
            "type": format!("urn:ietf:params:acme:error:{class}"),
            "detail": detail,
        })
        .to_string(),
    }
}

/// The public key a certificate request holds.
struct Requested {
    point: Vec<u8>,
    algorithm: &'static rcgen::SignatureAlgorithm,
}

impl Requested {
    fn of(request: &[u8]) -> Self {
        // A BIT STRING without unused bits, of an uncompressed point.
        for (algorithm, length) in [
            (&rcgen::PKCS_ECDSA_P256_SHA256, 65),
            (&rcgen::PKCS_ECDSA_P384_SHA384, 97),
        ] {
            let start = [3, length + 1, 0, 4];
            if let Some(at) = request.windows(4).position(|window| window == start) {
                let point = request[at + 3..at + 3 + usize::from(length)].to_vec();
                return Self { point, algorithm };
            }
        }
        panic!("no public key in the request");
    }
}

impl PublicKeyData for Requested {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
}

pub(super) fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

pub(super) fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

async fn read(mut body: Incoming) -> Vec<u8> {
    let mut read = Vec::new();
    while let Some(Ok(frame)) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        read.extend_from_slice(&frame.into_data().unwrap_or_default());
    }
    read
}

const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64url(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let (mut bits, mut held) = (0_u32, 0);
    for byte in text.bytes() {
        let standard = match byte {
            b'-' => b'+',
            b'_' => b'/',
            byte => byte,
        };
        let digit = DIGITS.iter().position(|digit| *digit == standard);
        bits = bits << 6 | digit.expect("base64url") as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    bytes
}

fn to_base64url(bytes: &[u8]) -> String {
    let mut text = String::new();
    let (mut bits, mut held) = (0_u32, 0);
    for &byte in bytes {
        bits = bits << 8 | u32::from(byte);
        held += 8;
        while held >= 6 {
            held -= 6;
            text.push(char::from(DIGITS[(bits >> held & 63) as usize]));
        }
        bits &= (1 << held) - 1;
    }
    if held > 0 {
        text.push(char::from(DIGITS[(bits << (6 - held) & 63) as usize]));
    }
    text.replace('+', "-").replace('/', "_")
}

fn pem(der: &[u8]) -> String {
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
