//! What an attempt to deliver holds in memory at most, against what is reserved
//! for it: alone in its process, whose memory it measures. The mail servers,
//! and whoever queues the mail, are processes of their own.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
#[expect(dead_code, reason = "the tests of the signatures use the rest")]
mod hosted;
#[path = "../../types/tests/support/memory.rs"]
mod memory;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Lines};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use hosted::Hosted;
use memory::private_memory;
use peers::{
    END, Gate, MAIL_HOST, Net, Peer, Say, Shake, der, message, name, registry, shows, token,
};
use tabellarius_crypto::sha256;
use tabellarius_dns::rdata::{MX, TLSA};
use tabellarius_dns::{Answer, Dane, Found, HostAddresses, RData, TlsaRecords, Undecided};
use tabellarius_fetch::{
    Failure, FailureKind, Found as Policy, KeepError, KeptPolicy, Policy as Document, PolicyId,
};
use tabellarius_identity::{Identities, LimitsAsked, NewIdentity};
use tabellarius_queue::{OriginalRecipient, Outbound, Source, TlsRequirement, submit};
use tabellarius_smtp::outbound::{Delivery, Event, Network, Signatures, Signer, Site, Sources};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{DatabaseName, PausePoint, Store};
use tabellarius_tls::{ClientTls, PolicyText, TrustAnchors, TrustAnchorsError};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    DKIM_SIGNATURE_MAX_BYTES, DNS_ANSWER_MAX_BYTES, DNS_ANSWER_RECORDS_MAX, GLIBC_MALLOC_ARENAS,
    MTA_STS_FAILURE_MAX_CHARS, OUTBOUND_ADDRESSES_PER_TRY_MAX, OUTBOUND_ANSWER_TEXT_MAX_BYTES,
    OUTBOUND_ATTEMPT_ROWS_BYTES, OUTBOUND_RECIPIENTS_MAX, OUTBOUND_SIGNING_BYTES,
    OUTBOUND_SIGNINGS_MAX, OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES, OUTBOUND_TRANSACTION_BYTES,
    OUTBOUND_TRANSACTIONS_BYTES, OUTBOUND_TRANSACTIONS_MAX, SENDING_DOMAIN_MAX_LEN,
    TRUST_ANCHORS_BYTES,
};
use tabellarius_types::sending::{AllowedSender, SendingIdentityName, SendingIdentityType};
use tabellarius_types::{Clock, SystemClock};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_util::sync::CancellationToken;

/// What a child process is to do, and where; unset in the parent.
const ROLE: &str = "TABELLARIUS_OUTBOUND_MEMORY_ROLE";
const ROOT: &str = "TABELLARIUS_OUTBOUND_MEMORY_ROOT";
/// Whether the second server takes every recipient, or the last one alone.
const TAKES_ALL: &str = "TABELLARIUS_OUTBOUND_MEMORY_TAKES_ALL";
/// Whether it is List mail of a domain with its keys: a copy for each recipient.
const IS_LIST: &str = "TABELLARIUS_OUTBOUND_MEMORY_IS_LIST";
const QUEUES: &str = "queues";
const SERVES: &str = "serves";
const MEASURES: &str = "measures";
/// What the servers print before their ports and the digest of their certificate,
/// and for each message whose last recipient waits for its last reply: the others
/// have theirs.
const PORTS: &str = "ports ";
const HELD: &str = "a message is held";

/// The attempts under way before the measure: what the first ones take once and
/// for all is not theirs.
const WARM_UP: usize = 8;

/// How long a commit is held up, so that all the attempts wait for it at once.
const HELD_UP: Duration = Duration::from_secs(3);

/// What a server says at most in one reply.
const LONGEST_ID: usize = 4_000;

/// The servers of every domain by their preference, each with as many addresses:
/// one whose handshakes all fail, then one that puts each recipient off, and one
/// that takes or refuses them, and has the message once it is told. An attempt
/// goes to no more addresses than these.
const SERVERS: [(u16, usize); 3] = [(1, OUTBOUND_ADDRESSES_PER_TRY_MAX - 2), (2, 1), (3, 1)];

/// The addresses of the server with this preference, which the third byte has.
fn addresses(preference: u16, count: usize) -> Vec<IpAddr> {
    let [_, server] = preference.to_be_bytes();
    let all = (1..=count).map(|number| {
        let number = u8::try_from(number).expect("few");
        Ipv4Addr::new(192, 0, server, number).into()
    });
    all.collect()
}

/// Reads at once, more than the store has connections for.
const READS: usize = 64;

/// Where the servers are, and the TLSA records of each.
struct ToTheServers([SocketAddr; 3], Vec<TLSA>);

/// As many records as an answer has, and as long: the last one vouches for the
/// certificate with this `digest`, and the others could vouch for another.
fn largest_records(digest: Vec<u8>) -> Vec<TLSA> {
    // The name, which points at another one, the fixed fields of a record, and
    // those of this type.
    const BESIDE_THE_DATA: usize = 2 + 10 + 3;
    let long = DNS_ANSWER_MAX_BYTES / DNS_ANSWER_RECORDS_MAX - BESIDE_THE_DATA;
    let others = (1..DNS_ANSWER_RECORDS_MAX).map(|number| {
        let data = vec![u8::try_from(number).expect("few"); long];
        TLSA::new(2.into(), 1.into(), 0.into(), data)
    });
    let matching = TLSA::new(3.into(), 0.into(), 1.into(), digest);
    others.chain([matching]).collect()
}

impl Network for ToTheServers {
    type Stream = TcpStream;

    async fn ready(&self) {}

    async fn servers_of(&self, domain: &DomainName) -> (Answer, String) {
        let records = SERVERS.map(|(preference, _)| {
            let server = format!("mx{preference}.{domain}.");
            RData::MX(MX::new(preference, server.parse().expect("a name")))
        });
        let found = Found::Records(records.into_iter().collect());
        (Answer::Insecure(found), domain.to_string())
    }

    async fn dane(&self, host: &DomainName) -> Result<Dane, Undecided> {
        // Each row has the longest text there is of them, and each connection
        // holds them all.
        Ok(Dane::Applies(TlsaRecords {
            base: host.to_string(),
            records: self.1.clone(),
        }))
    }

    async fn addresses_of(&self, host: &DomainName) -> HostAddresses {
        let of = |(preference, _): &&(u16, usize)| {
            host.as_str().starts_with(&format!("mx{preference}."))
        };
        let &(preference, count) = SERVERS.iter().find(of).expect("one of them");
        HostAddresses {
            found: addresses(preference, count),
            missing: None,
        }
    }

    async fn policy_of(&self, _: &DomainName) -> Result<Arc<Policy>, KeepError> {
        // One that is tested, so that the records are applied, and has a reason
        // as long as it gets in each row.
        let text = b"version: STSv1\nmode: testing\nmx: mx.example.org\nmax_age: 86400\n";
        let reason = "\u{1f980}".repeat(MTA_STS_FAILURE_MAX_CHARS);
        Ok(Arc::new(Policy {
            policy: Some(KeptPolicy {
                id: PolicyId::parse(&"a".repeat(32)).expect("an id"),
                policy: Document::parse(text).expect("a policy"),
                fetched_at_unix_ms: SystemClock.now_unix_ms(),
            }),
            failure: Some(Failure {
                kind: FailureKind::Fetch,
                reason,
            }),
            not_kept: None,
            unread: None,
        }))
    }

    async fn authorities(&self) -> Result<TrustAnchors, TrustAnchorsError> {
        Err(TrustAnchorsError::NoBundle(Vec::new()))
    }

    fn is_own(&self, _: IpAddr) -> bool {
        false
    }

    async fn connect(&self, to: IpAddr, _: Option<IpAddr>) -> io::Result<TcpStream> {
        let at = SERVERS
            .iter()
            .position(|&(preference, count)| addresses(preference, count).contains(&to));
        let server = self.0[at.expect("one of them")];
        TcpSocket::new_v4()?.connect(server).await
    }
}

fn child(role: &str, root: &Path) -> Command {
    let mut child = Command::new(std::env::current_exe().expect("this binary"));
    child
        .args(["--exact", "child_process", "--nocapture"])
        .env(ROLE, role)
        .env(ROOT, root)
        // As the server runs; what the allocator holds beyond what is in use has
        // a line of its own in the budget.
        .env("MALLOC_ARENA_MAX", GLIBC_MALLOC_ARENAS.to_string())
        .stdout(Stdio::piped());
    child
}

/// Not a test on its own: a process beside the one that is measured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn child_process() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    match role.as_str() {
        SERVES => serve_mail(&PathBuf::from(std::env::var_os(ROOT).expect("set"))).await,
        MEASURES => measure(&PathBuf::from(std::env::var_os(ROOT).expect("set"))).await,
        _ => queue(&PathBuf::from(std::env::var_os(ROOT).expect("set"))).await,
    }
}

/// The file whose presence has the servers say that they have the messages.
fn go_on(root: &Path) -> PathBuf {
    root.join("go")
}

async fn serve_mail(root: &Path) {
    let takes_all = std::env::var_os(TAKES_ALL).is_some();
    let go_on = go_on(root);
    let gate = Gate::new(move || go_on.exists());
    let last = format!("250 2.0.0 Ok: queued as {}", "i".repeat(LONGEST_ID));
    // As long as a server may make it.
    let long = "a".repeat(OUTBOUND_ANSWER_TEXT_MAX_BYTES);
    let (later, never) = (format!("451 4.2.1 {long}"), format!("550 5.1.1 {long}"));
    let offers = ["PIPELINING", "SIZE", "8BITMIME", "DSN"];
    let (tls, pem) = shows("mx.example.org", |_| ());
    let puts_off = Peer::new(&offers).with(tls.clone()).but(move |line| {
        let is_recipient = line.starts_with("RCPT");
        is_recipient.then(|| Say::Reply(later.clone()))
    });
    let fails = Peer::new(&offers).with(tls.clone().by_length(Shake::Cut, Shake::Cut));
    let holds = Peer::new(&offers).with(tls);
    let of_the_last = format!("<{}r", OUTBOUND_RECIPIENTS_MAX - 1);
    // Each connection has come to its last recipient, or not.
    let to_its_last = move |peer: Peer| {
        let is_at_last = AtomicBool::new(false);
        let (gate, last, never) = (gate.clone(), last.clone(), never.clone());
        let of_the_last = of_the_last.clone();
        peer.but(move |line| match line {
            END if is_at_last.load(Ordering::Relaxed) => {
                println!("{HELD}");
                Some(Say::Once(gate.clone(), last.clone()))
            }
            END => Some(Say::Reply(last.clone())),
            line if line.starts_with("RCPT") => {
                let is_last = line.contains(&of_the_last);
                is_at_last.store(is_last, Ordering::Relaxed);
                (!is_last && !takes_all).then(|| Say::Reply(never.clone()))
            }
            _ => None,
        })
    };
    let net = Net::default();
    let mut ports = Vec::new();
    for (peer, holds) in [(fails, false), (puts_off, false), (holds, true)] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
        let listener = listener.expect("bound");
        ports.push(
            listener
                .local_addr()
                .expect("an address")
                .port()
                .to_string(),
        );
        let (net, to_its_last) = (net.clone(), to_its_last.clone());
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accepted");
                let peer = match holds {
                    true => to_its_last(peer.clone()),
                    false => peer.clone(),
                };
                net.answer(peer, None, None, stream);
            }
        });
    }
    let digest = sha256(&der(&pem)).map(|byte| byte.to_string());
    println!("\n{PORTS}{} {}", ports.join(" "), digest.join(" "));
    std::future::pending::<()>().await;
}

async fn open(root: &Path) -> Arc<Store> {
    let store = Store::open(
        root.join("data"),
        test_master_keys(&root.join("credentials")).expect("KEK"),
        Arc::new(registry()),
        Arc::new(SystemClock),
    );
    Arc::new(store.await.expect("opened"))
}

/// A Sending identity of List mail for `domain`, which gets its keys.
async fn list_of(store: &Arc<Store>, domain: &str) -> Source {
    Hosted::load(store).await.with_keys(domain).await;
    let name = SendingIdentityName::parse_typed("news").expect("a name");
    let sender = AllowedSender::parse_typed(&format!("shop@{domain}"));
    let identity = NewIdentity {
        name: name.clone(),
        kind: SendingIdentityType::List,
        senders: BTreeSet::from([sender.expect("a sender")]),
        sources: BTreeSet::new(),
        limits: LimitsAsked::default(),
    };
    let identities = Identities::load(store).await.expect("loaded");
    let system = Actor::new(Principal::System);
    let created = identities.create(store, system, SystemClock.now_unix_ms(), identity);
    created.await.expect("created");
    let (id, _) = identities.snapshot().named(&name).expect("there");
    Source::Identity(id)
}

/// Queues as many messages as leave at once, each with the longest envelope and
/// a body that needs a file. Those of the warm-up are due first.
async fn queue(root: &Path) {
    let store = open(root).await;
    let line = "0123456789abcdef0123456789abcd\r\n";
    // With the longest return path there is.
    let domain = format!("{}.{}", ["d"; 90].join("."), "d".repeat(15));
    assert_eq!(domain.len(), SENDING_DOMAIN_MAX_LEN);
    let list = match std::env::var_os(IS_LIST) {
        Some(_) => Some(list_of(&store, &domain).await),
        None => None,
    };
    let text = format!("From: shop@{domain}\r\n\r\n")
        + &line.repeat(2 * OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES / line.len());
    let now = SystemClock.now_unix_ms();
    for number in 0..OUTBOUND_TRANSACTIONS_MAX {
        let labels = ["d"; 80].join(".");
        let to: Vec<String> = (0..OUTBOUND_RECIPIENTS_MAX)
            .map(|user| format!("{user}{}@{labels}.d{number}.example", "r".repeat(60)))
            .collect();
        let to: Vec<&str> = to.iter().map(String::as_str).collect();
        // An hour apart: the clock of the measure comes to the others later.
        let due = now + if number < WARM_UP { 0 } else { 3_600_000 };
        let tls = TlsRequirement::Opportunistic;
        let mut message = message(&to, text.as_bytes(), tls, due);
        message.envelope.id = Some("e".repeat(100));
        if let Some(list) = list {
            message.source = list;
            message.kind = SendingIdentityType::List;
        }
        for recipient in &mut message.recipients {
            recipient.recipient.original = Some(OriginalRecipient {
                kind: "rfc822".to_owned(),
                address: "o".repeat(490),
            });
        }
        let system = Actor::new(Principal::System);
        let submitted = submit(&store, system, message, |_, batch| {
            store.submit(DatabaseName::Queue, batch)
        });
        submitted.await.expect("queued");
    }
    let store = Arc::into_inner(store).expect("no other holds it");
    store.close().await.expect("closed");
}

/// Has every connection of the store that reads hold all the pages of the queue
/// it ever will: what the cache of a database takes is counted with the
/// databases.
async fn read_the_queue(store: &Arc<Store>) {
    let mut reads = tokio::task::JoinSet::new();
    for _ in 0..READS {
        let store = Arc::clone(store);
        reads.spawn(async move {
            let read = store.read(DatabaseName::Queue, |connection| {
                let mut bytes = 0;
                for table in [
                    "outbound_messages",
                    "outbound_recipients",
                    "delivery_records",
                ] {
                    let mut all = connection.prepare(&format!("SELECT * FROM {table}"))?;
                    let columns = all.column_count();
                    let mut rows = all.query([])?;
                    while let Some(row) = rows.next()? {
                        for column in 0..columns {
                            bytes += row
                                .get_ref(column)?
                                .as_bytes_or_null()
                                .map_or(0, |value| value.map_or(0, <[u8]>::len));
                        }
                    }
                }
                Ok(bytes)
            });
            read.await.expect("read")
        });
    }
    let read = reads.join_all().await;
    assert!(read.iter().all(|&bytes| bytes > 0), "{read:?}");
}

fn await_held(lines: &mut Lines<BufReader<ChildStdout>>, count: usize) {
    let held = lines.filter(|line| line.as_ref().expect("read").ends_with(HELD));
    assert_eq!(held.take(count).count(), count, "the servers ended");
}

#[test]
fn an_attempt_holds_no_more_than_what_is_reserved() {
    for (takes_all, is_list) in [(false, false), (true, false), (false, true), (true, true)] {
        let root = std::env::temp_dir().join(format!("tabellarius-memory-{}", std::process::id()));
        std::fs::create_dir_all(root.join("data")).expect("created");
        let (mut queueing, mut measuring) = (child(QUEUES, &root), child(MEASURES, &root));
        if is_list {
            queueing.env(IS_LIST, "1");
            measuring.env(IS_LIST, "1");
        }
        let queued = queueing.spawn().expect("started").wait();
        let queued = queued.expect("ended");
        assert!(queued.success(), "{queued}");
        if takes_all {
            measuring.env(TAKES_ALL, "1");
        }
        let measured = measuring.spawn().expect("started").wait_with_output();
        let measured = measured.expect("ended");
        let said = String::from_utf8_lossy(&measured.stdout);
        println!("takes all: {takes_all}, List mail: {is_list}: {said}");
        let _ = std::fs::remove_dir_all(&root);
        assert!(measured.status.success(), "{}", measured.status);
        assert!(said.contains(" for each attempt"), "nothing was measured");
    }
}

async fn measure(root: &Path) {
    let mut servers: Child = child(SERVES, root).spawn().expect("started");
    let mut lines = BufReader::new(servers.stdout.take().expect("piped")).lines();
    let ports = lines
        .find_map(|line| Some(line.expect("read").strip_prefix(PORTS)?.to_owned()))
        .expect("the ports");
    let ports: Vec<u16> = ports
        .split(' ')
        .map(|number| number.parse().expect("a number"))
        .collect();
    let digest = ports[SERVERS.len()..].iter().map(|&byte| byte.try_into());
    let digest: Result<Vec<u8>, _> = digest.collect();
    let records = largest_records(digest.expect("bytes"));
    let servers_at = [ports[0], ports[1], ports[2]].map(|port| (Ipv4Addr::LOCALHOST, port).into());

    let store = open(root).await;
    let clock = Arc::new(tabellarius_types::ManualClock::new(
        SystemClock.now_unix_ms(),
    ));
    let clock_of_all = Arc::clone(&clock) as Arc<dyn Clock>;
    let outbound = Arc::new(Outbound::new(Arc::clone(&clock_of_all)));
    let identities = Identities::load(&store).await.expect("loaded");
    let unsubscribes = peers::unsubscribes(&store, &Arc::new(identities), &outbound).await;
    let results = Arc::new(AtomicUsize::new(0));
    let committed = Arc::clone(&results);
    let copies = Arc::new(AtomicUsize::new(0));
    let signed = Arc::clone(&copies);
    let hosted = Hosted::load(&store).await;
    let worker = Delivery::new(
        Arc::clone(&store),
        Arc::clone(&outbound),
        Arc::default(),
        Arc::clone(&clock_of_all),
        ClientTls::new(Arc::new(PolicyText::default), clock_of_all),
        ToTheServers(servers_at, records),
        Site {
            mail_host: name(MAIL_HOST),
            is_on: Box::new(|| true),
            sources: Box::new(Sources::default),
            is_hosted: Box::new(|_| false),
            signer: Arc::new(Signer::new(
                Arc::clone(&hosted.keys),
                Arc::clone(&hosted.alerts) as _,
            )),
            bounce_token: Box::new(|delivery| Ok(Some(token(delivery)))),
            unsubscribes,
            web_host: name(MAIL_HOST),
            happened: Box::new(move |event| match event {
                Event::Recipient { .. } => {
                    committed.fetch_add(1, Ordering::Relaxed);
                }
                Event::Signed(Signatures::Both) => {
                    signed.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }),
        },
    );
    let stop = CancellationToken::new();
    let worker = tokio::spawn(worker.run(stop.clone(), || Duration::ZERO));
    let mut lines = tokio::task::spawn_blocking(move || {
        await_held(&mut lines, WARM_UP);
        lines
    })
    .await
    .expect("held");
    read_the_queue(&store).await;
    let before = private_memory();
    clock.elapse(Duration::from_secs(3_600));
    outbound.queued();
    let more = OUTBOUND_TRANSACTIONS_MAX - WARM_UP;
    tokio::task::spawn_blocking(move || await_held(&mut lines, more))
        .await
        .expect("held");
    let all = private_memory();
    assert_eq!(store.outbound_spool().memory_in_use(), 0);
    // One commit is held up, and the others wait for it with all they have.
    store.arm_pause(PausePoint::WriterCommit).expect("open");
    std::fs::write(go_on(root), "").expect("written");
    let begun = SystemClock.monotonic();
    let mut peak = all;
    while SystemClock.monotonic() - begun < HELD_UP {
        peak = peak.max(private_memory());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let is_held_up = store.wait_paused(PausePoint::WriterCommit, Duration::ZERO);
    assert!(is_held_up.expect("open"));
    let all_but_the_last = OUTBOUND_TRANSACTIONS_MAX * (OUTBOUND_RECIPIENTS_MAX - 1);
    assert_eq!(results.load(Ordering::Relaxed), all_but_the_last);
    let held =
        all.saturating_sub(before) / more as u64 + (peak - all) / OUTBOUND_TRANSACTIONS_MAX as u64;
    let of_the_spool = OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES as u64;
    // A signature is a text in the same head. Of List mail the one of a copy is
    // there with it, and that of no other copy.
    let of_the_signatures = (DkimKeyType::ALL.len() * DKIM_SIGNATURE_MAX_BYTES) as u64;
    let reserved = match std::env::var_os(IS_LIST) {
        Some(_) => {
            let copies = copies.load(Ordering::Relaxed);
            let all = OUTBOUND_TRANSACTIONS_MAX * OUTBOUND_RECIPIENTS_MAX;
            assert!(copies >= all, "{copies} copies were made");
            OUTBOUND_TRANSACTION_BYTES + of_the_signatures
        }
        None => OUTBOUND_TRANSACTION_BYTES,
    };
    println!("{held} bytes for each attempt, {reserved} reserved");
    // The addresses of the recipients alone.
    assert!(held > 30_000, "nothing was measured");
    // Before the reserve is passed.
    let most = reserved - reserved / 32;
    assert!(held <= most, "{held} bytes of {most}");
    assert_eq!(
        OUTBOUND_TRANSACTIONS_BYTES,
        OUTBOUND_TRANSACTIONS_MAX as u64
            * (OUTBOUND_TRANSACTION_BYTES + of_the_signatures + of_the_spool)
            + OUTBOUND_ATTEMPT_ROWS_BYTES as u64
            + OUTBOUND_SIGNINGS_MAX as u64 * OUTBOUND_SIGNING_BYTES
            + TRUST_ANCHORS_BYTES
    );
    store.release_pause(PausePoint::WriterCommit).expect("open");
    while results.load(Ordering::Relaxed) != OUTBOUND_TRANSACTIONS_MAX * OUTBOUND_RECIPIENTS_MAX {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    stop.cancel();
    worker.await.expect("no panic");
    servers.kill().expect("killed");
    servers.wait().expect("ended");
    drop(store);
}
