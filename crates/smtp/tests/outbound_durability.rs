//! Mail on its way out of a server that is killed at any moment (NFR-11). The
//! loop is `#[ignore]`: it runs in the nightly tier (`sh scripts/check.sh
//! kills`).
//!
//! The loop starts this test binary as a child process, [`child_process`], that
//! queues messages and delivers them to a mail server the parent runs, over the
//! loopback. The child appends the seed of each message it was told is queued to
//! a side channel, fsynced. It is killed with SIGKILL, and the parent reads
//! which messages are delivered by then: none of them may come again. Once every
//! kill is done the parent delivers what is left, and checks that each message
//! the side channel has was received whole, that none was received again but for
//! a kill, and that the queue is empty.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
#[path = "../../types/tests/support/cut_line.rs"]
mod cut_line;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use cut_line::drop_cut_line;
use peers::{MAIL_HOST, message, name, nobody_signs, registry, token};
use tabellarius_dns::{Absence, Answer, Dane, Found, HostAddresses, Undecided};
use tabellarius_fetch::{Found as Policy, KeepError};
use tabellarius_identity::Identities;
use tabellarius_queue::{DeliveryStatus, Outbound, TlsRequirement, submit};
use tabellarius_smtp::outbound::{Delivery, Network, Site, Sources};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{DatabaseName, Store};
use tabellarius_tls::{ClientTls, PolicyText, TrustAnchors, TrustAnchorsError};
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::host::DomainName;
use tabellarius_types::{Clock, SystemClock};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_util::sync::CancellationToken;

/// The directory of the files of a child process; unset in the parent.
const CHILD: &str = "TABELLARIUS_OUTBOUND_DURABILITY_CHILD";
/// Where the mail server of the parent listens.
const SERVER: &str = "TABELLARIUS_OUTBOUND_DURABILITY_SERVER";
/// Where the draws of a child process begin, which no other one of the run has.
const CHILD_SEED: &str = "TABELLARIUS_OUTBOUND_DURABILITY_CHILD_SEED";
/// The number of forced kills, as for the loop of `store`.
const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";

/// The kills land within this time of the first message a child delivers.
const WITHIN_MS: u64 = 300;
/// How long a child may take to deliver one, and the parent to deliver the rest.
const PATIENCE: Duration = Duration::from_secs(120);
/// How many messages a child queues at once, with a pause after them.
const AT_ONCE: u64 = 8;
const LONGEST_LINES: u64 = 2_000;

/// A splitmix64 generator: the test needs reproducible draws, not
/// cryptographic ones.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }
}

/// The message drawn from `seed`, which its first line has.
fn text(seed: u64) -> String {
    let mut rng = Rng(seed);
    let lines = rng.next() % LONGEST_LINES;
    let lines = (0..lines).map(|_| format!("{:032x}\r\n", rng.next()));
    format!(
        "Seed: {seed}\r\nFrom: shop@example.org\r\n\r\n{}",
        lines.collect::<String>()
    )
}

/// The processes each message was received whole from, by seed. A process is
/// named by how many were killed before it.
type Received = Arc<Mutex<BTreeMap<u64, Vec<u64>>>>;

/// Takes the mail of one connection of `process`, and notes a message before its
/// reply.
async fn take(stream: TcpStream, process: u64, received: Received) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    stream.write_all(b"220 mx ESMTP\r\n").await?;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let reply = match line.trim_end() {
            "DATA" => "354 go on\r\n",
            _ => "250 ok\r\n",
        };
        stream.write_all(reply.as_bytes()).await?;
        if !reply.starts_with('3') {
            continue;
        }
        let mut body = String::new();
        loop {
            let begins = body.len();
            if stream.read_line(&mut body).await? == 0 {
                return Ok(());
            }
            if &body[begins..] == ".\r\n" {
                body.truncate(begins);
                break;
            }
        }
        let begins = body.find("Seed: ").expect("the text comes after a header");
        let sent = &body[begins..];
        let seed = sent["Seed: ".len()..].lines().next().expect("a line");
        let seed = seed.parse().expect("a seed");
        assert!(sent == text(seed), "message {seed} is not as it was queued");
        {
            let mut received = received.lock().unwrap_or_else(PoisonError::into_inner);
            received.entry(seed).or_default().push(process);
        }
        stream.write_all(b"250 ok\r\n").await?;
    }
}

/// Every domain has the server of the parent.
struct ToTheParent(SocketAddr);

impl Network for ToTheParent {
    type Stream = TcpStream;

    async fn ready(&self) {}

    async fn servers_of(&self, domain: &DomainName) -> (Answer, String) {
        let found = Found::Absent(Absence::Records);
        (Answer::Insecure(found), domain.to_string())
    }

    async fn dane(&self, _: &DomainName) -> Result<Dane, Undecided> {
        Ok(Dane::DoesNotApply)
    }

    async fn addresses_of(&self, _: &DomainName) -> HostAddresses {
        HostAddresses {
            found: vec![Ipv4Addr::new(192, 0, 2, 1).into()],
            missing: None,
        }
    }

    async fn policy_of(&self, _: &DomainName) -> Result<Arc<Policy>, KeepError> {
        Ok(Arc::new(Policy {
            policy: None,
            failure: None,
            not_kept: None,
            unread: None,
        }))
    }

    async fn authorities(&self) -> Result<TrustAnchors, TrustAnchorsError> {
        TrustAnchors::of_system().await
    }

    fn is_own(&self, _: IpAddr) -> bool {
        false
    }

    async fn connect(&self, _: IpAddr, _: Option<IpAddr>) -> io::Result<TcpStream> {
        TcpSocket::new_v4()?.connect(self.0).await
    }
}

/// The files of a run, removed on drop.
struct Files(PathBuf);

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn side_channel(root: &Path) -> PathBuf {
    root.join("queued")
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

async fn delivery(
    store: &Arc<Store>,
    outbound: &Arc<Outbound>,
    to: SocketAddr,
) -> Delivery<ToTheParent> {
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let identities = Identities::load(store).await.expect("loaded");
    let unsubscribes = peers::unsubscribes(store, &Arc::new(identities), outbound).await;
    let site = Site {
        mail_host: name(MAIL_HOST),
        is_on: Box::new(|| true),
        sources: Box::new(Sources::default),
        is_hosted: Box::new(|_| false),
        signer: nobody_signs(),
        bounce_token: Box::new(|delivery| Ok(Some(token(delivery)))),
        unsubscribes,
        web_host: name(MAIL_HOST),
        happened: Box::new(|_| ()),
    };
    let tls = ClientTls::new(Arc::new(PolicyText::default), Arc::clone(&clock));
    let (store, outbound) = (Arc::clone(store), Arc::clone(outbound));
    let fallbacks = Arc::default();
    Delivery::new(
        store,
        outbound,
        fallbacks,
        clock,
        tls,
        ToTheParent(to),
        site,
    )
}

/// The seeds of the messages whose delivery is committed.
async fn delivered(store: &Store) -> Vec<u64> {
    let read = store.read(DatabaseName::Queue, |connection| {
        connection
            .prepare("SELECT recipient FROM delivery_records WHERE status = ?1")?
            .query_map([u8::from(DeliveryStatus::Delivered)], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()
    });
    let recipients = read.await.expect("read").into_iter();
    let seeds = recipients.map(|to| {
        let (seed, _) = to.split_once('@').expect("an address");
        seed.parse().expect("a seed")
    });
    let seeds: Vec<u64> = seeds.collect();
    let distinct: BTreeSet<_> = seeds.iter().collect();
    assert_eq!(distinct.len(), seeds.len(), "a message was queued twice");
    seeds
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// Not a test on its own: the process the loop starts and kills.
#[test]
fn child_process() {
    let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let server = std::env::var(SERVER).expect("set by the parent");
    let server = server.parse().expect("an address");
    let file = OpenOptions::new().append(true).open(side_channel(&root));
    let mut queued = file.expect("side channel");
    let mut seeds = Rng(number(CHILD_SEED).expect("set by the parent"));
    runtime().block_on(async {
        let store = open(&root).await;
        let outbound = Arc::new(Outbound::new(Arc::new(SystemClock)));
        let worker = delivery(&store, &outbound, server).await;
        tokio::spawn(worker.run(CancellationToken::new(), || Duration::ZERO));
        loop {
            for _ in 0..AT_ONCE {
                let seed = seeds.next();
                // Of several domains, so that their messages go at once.
                let to = format!("{seed}@d{}.example", seed % 16);
                let now = SystemClock.now_unix_ms();
                let text = text(seed);
                let tls = TlsRequirement::Opportunistic;
                let message = message(&[&to], text.as_bytes(), tls, now);
                let system = Actor::new(Principal::System);
                let submitted = submit(&store, system, message, |_, batch| {
                    store.submit(DatabaseName::Queue, batch)
                });
                submitted.await.expect("queued");
                outbound.queued();
                writeln!(queued, "{seed}").expect("written");
                queued.sync_data().expect("synced");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
}

fn number(variable: &str) -> Option<u64> {
    let value = std::env::var(variable).ok()?;
    Some(value.parse().expect("a number"))
}

#[test]
#[ignore = "kills processes for minutes: sh scripts/check.sh kills"]
fn outbound_mail_survives_forced_kills() {
    let kills = number(KILLS).unwrap_or(DEFAULT_KILLS);
    let seed = number(SEED).unwrap_or_else(|| SystemClock.now_unix_ms().cast_unsigned());
    println!("{kills} kills, {SEED}={seed}");
    let mut rng = Rng(seed);
    let directory = format!("tabellarius-outbound-kills-{}", std::process::id());
    let files = Files(std::env::temp_dir().join(directory));
    let root = &files.0;
    std::fs::create_dir_all(root.join("data")).expect("created");
    File::create(side_channel(root)).expect("side channel");
    let received = Received::default();
    let count = |received: &Received| -> usize {
        let received = received.lock().unwrap_or_else(PoisonError::into_inner);
        received.values().map(Vec::len).sum()
    };

    let mut settled: BTreeMap<u64, usize> = BTreeMap::new();
    runtime().block_on(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
        let listener = listener.expect("bound");
        let server = listener.local_addr().expect("an address");
        let process = Arc::new(AtomicU64::new(0));
        let (from, taken) = (Arc::clone(&process), Arc::clone(&received));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accepted");
                let from = from.load(Ordering::Relaxed);
                tokio::spawn(take(stream, from, Arc::clone(&taken)));
            }
        });
        let holders = Arc::strong_count(&received);
        for kill in 0..kills {
            let before = count(&received);
            let mut child = Command::new(std::env::current_exe().expect("this binary"))
                .args(["--exact", "child_process", "--nocapture"])
                .env(CHILD, root)
                .env(SERVER, server.to_string())
                // Each draw moves the generator by a step that is huge beside
                // the number of kills: those of two children never meet.
                .env(CHILD_SEED, seed.wrapping_add(kill).to_string())
                .stdout(Stdio::null())
                .spawn()
                .expect("started");
            let delivers = async {
                while count(&received) == before {
                    assert!(
                        child.try_wait().expect("asked").is_none(),
                        "child {kill} ended"
                    );
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let delivers = tokio::time::timeout(PATIENCE, delivers).await;
            delivers.expect("a child delivers in time");
            tokio::time::sleep(Duration::from_millis(rng.next() % WITHIN_MS)).await;
            child.kill().expect("killed");
            let status = child.wait().expect("ended");
            assert_eq!(status.signal(), Some(9), "child {kill}: {status}");
            drop_cut_line(&side_channel(root));
            // What it sent may still be in the sockets: read after the next
            // child delivered the same message, it would count as a receipt
            // past the commit. A connection that is not accepted yet had no
            // greeting, so it has no message.
            let taken = async {
                while Arc::strong_count(&received) > holders {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let taken = tokio::time::timeout(PATIENCE, taken).await;
            taken.expect("what a child sent is read in time");
            process.store(kill + 1, Ordering::Relaxed);
            let store = open(root).await;
            for seed in delivered(&store).await {
                let received = received.lock().unwrap_or_else(PoisonError::into_inner);
                let from = received.get(&seed).map_or(&[][..], Vec::as_slice);
                // What the first look after its commit found.
                let then = *settled.entry(seed).or_insert(from.len());
                assert!(
                    0 < then && then == from.len(),
                    "message {seed} came again: from {from:?}, {then} by its commit"
                );
            }
            let store = Arc::into_inner(store).expect("no other holds it");
            store.close().await.expect("closed");
        }

        let store = open(root).await;
        let outbound = Arc::new(Outbound::new(Arc::new(SystemClock)));
        let stop = CancellationToken::new();
        let worker = delivery(&store, &outbound, server)
            .await
            .run(stop.clone(), || PATIENCE);
        let worker = tokio::spawn(worker);
        let emptied = async {
            loop {
                let waiting = outbound.count(&store, SystemClock.now_unix_ms()).await;
                if waiting.expect("counted").waiting == 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let emptied = tokio::time::timeout(PATIENCE, emptied).await;
        emptied.expect("the rest is delivered in time");
        stop.cancel();
        worker.await.expect("no panic");
    });

    let received = received.lock().unwrap_or_else(PoisonError::into_inner);
    let queued = std::fs::read_to_string(side_channel(root)).expect("read");
    let queued: Vec<u64> = queued
        .lines()
        .map(|seed| seed.parse().expect("a seed"))
        .collect();
    assert!(queued.len() as u64 >= kills, "nothing was tested");
    for seed in &queued {
        assert!(received.contains_key(seed), "message {seed} is lost");
    }
    assert!(!settled.is_empty(), "nothing was delivered before a kill");
    for (seed, times) in &settled {
        let from = &received[seed];
        assert_eq!(from.len(), *times, "message {seed} came again: {from:?}");
    }
    for (seed, from) in received.iter() {
        // Only a kill has a message sent again.
        let distinct: BTreeSet<_> = from.iter().collect();
        assert_eq!(distinct.len(), from.len(), "message {seed}: {from:?}");
    }
    // A kill has at most the transactions under way then made again.
    let again: usize = received.values().map(|from| from.len() - 1).sum();
    let most = kills as usize * tabellarius_types::limits::OUTBOUND_TRANSACTIONS_MAX;
    println!("{} messages, {again} received again", received.len());
    assert!(again <= most, "{again} messages came again");
}
