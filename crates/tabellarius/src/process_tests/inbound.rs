//! Mail sent to port 25 of a server that runs as a process: stopped, killed,
//! cut from its power, or given more than it takes at once.
//!
//! Every message has a number, which its text tells. In the loops, the peer
//! notes a number before it sends the message, and notes the `250` when it
//! has read it: a message acknowledged is in the account once, and any other
//! at most once. The peer is this process, which nobody kills.

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};
use tabellarius_types::id::MessageId;
use tabellarius_types::limits::{PEAK_MEMORY_CEILING_BYTES, SMTP_CONNECTIONS_PER_ADDRESS_MAX};

use super::*;

#[path = "../../../store/tests/lazyfs/mod.rs"]
mod lazyfs;

use lazyfs::{DEFAULT_POWER_CUTS, LazyFs, POWER_CUTS};

#[path = "inbound/relayed.rs"]
mod relayed;

const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";
/// The kills, or the power cuts, of one data directory. The next starts with
/// none, so that the checks do not grow with the loop.
const KILLS_PER_DIRECTORY: u64 = 10;
/// A kill lands within this time of the first message.
const SENDING_WITHIN_MS: u64 = 400;
/// From this many kills or power cuts on, one of them must have landed in a
/// message: nearly each one does.
const IN_MESSAGE_FROM_CUTS: u64 = 5;
/// From this many kills on, one of them must have left a file in the spool:
/// more than one in three does.
const IN_THE_SPOOL_FROM_KILLS: u64 = 40;
/// The peers that send at once.
const PEERS: usize = 4;
/// The longest text of a loop, which goes to a file of the spool.
const LONGEST: u64 = 1_500_000;

const LARGEST_SETTING: &str = "smtp.inbound.max_message_size";
const TRUSTED_RELAYS: &str = "smtp.inbound.trusted_relays";

/// A splitmix64 generator: the tests need reproducible draws, not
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

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// Message `number`, of `size` bytes or a few more, as it is sent: its lines
/// are of hexadecimal digits, so none begins with a dot.
fn text_of(number: u64, size: u64) -> String {
    let mut rng = Rng(number);
    let mut text = format!("Message-ID: <{number}@mail.example.net>\r\nSubject: Mail\r\n\r\n");
    while (text.len() as u64) < size {
        let line = [rng.next(), rng.next(), rng.next(), rng.next()];
        text.extend(line.map(|word| format!("{word:016x}")));
        text.push_str("\r\n");
    }
    text
}

/// Message `number` of a loop. Most are small, so that a kill lands in every
/// step, and some go to a file while they are received.
fn text_in_loop(number: u64) -> String {
    let mut rng = Rng(number);
    let size = rng.below(LONGEST) >> rng.below(12);
    text_of(number, size)
}

/// `text` as it follows the reply to `DATA`, its end included.
fn on_the_wire(text: &str) -> String {
    let text = text.replace("\r\n.", "\r\n..");
    format!("{text}.\r\n")
}

/// The number of the message a server stored as `stored`.
fn number_of(stored: &str) -> u64 {
    let id = stored.split_once("\r\nMessage-ID: <").map(|(_, id)| id);
    id.and_then(|id| id.split_once('@'))
        .and_then(|(number, _)| number.parse().ok())
        .unwrap_or_else(|| panic!("no number: {}", &stored[..stored.len().min(500)]))
}

/// A mail server that sends. What it reads is `None` once the connection is
/// gone.
struct Peer(BufReader<TcpStream>);

impl Peer {
    /// Connects and introduces itself; `None` when the server takes nobody.
    fn connect(to: SocketAddr) -> Option<Self> {
        let stream = TcpStream::connect_timeout(&to, harness::PATIENCE).ok()?;
        stream.set_read_timeout(Some(harness::PATIENCE)).ok()?;
        let mut peer = Self(BufReader::new(stream));
        peer.reply().filter(|reply| reply.starts_with("220 "))?;
        peer.say("EHLO client.example.net\r\n")?;
        Some(peer)
    }

    /// The last line of the next reply.
    fn reply(&mut self) -> Option<String> {
        loop {
            let mut line = String::new();
            let read = self.0.read_line(&mut line).ok()?;
            if read == 0 || !line.ends_with('\n') {
                return None;
            }
            if line.as_bytes().get(3) != Some(&b'-') {
                return Some(line);
            }
        }
    }

    fn say(&mut self, text: &str) -> Option<String> {
        self.0.get_mut().write_all(text.as_bytes()).ok()?;
        self.reply()
    }

    /// Comes to where the text of a message for `recipient` is waited for;
    /// `None` when the server defers it.
    fn begin(&mut self, recipient: &str) -> Option<()> {
        for (command, code) in [
            ("MAIL FROM:<sender@example.net>\r\n".to_owned(), "250 "),
            (format!("RCPT TO:<{recipient}>\r\n"), "250 "),
            ("DATA\r\n".to_owned(), "354 "),
        ] {
            let reply = self.say(&command)?;
            if reply.starts_with('4') {
                return None;
            }
            assert!(reply.starts_with(code), "{command}: {reply}");
        }
        Some(())
    }

    /// Sends `text` to `recipient`, and gives the reply to its end.
    fn send(&mut self, recipient: &str, text: &str) -> Option<String> {
        self.begin(recipient)?;
        self.say(&on_the_wire(text))
    }
}

/// Has the server of `site` listen at the address given, with the account
/// [`USER`], and stops it.
fn prepare(site: &Site) -> (SocketAddr, AccountId) {
    let at = free_address();
    site.configure(&listener("smtp", at));
    (at, add_user(site))
}

fn add_user(site: &Site) -> AccountId {
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let account = printed_id(&site.administer(&["account", "create", USER]));
    server.stop();
    account
}

/// The messages of `account` in the data directory `data`, whose server
/// ended, once its databases passed their checks.
fn mail_in(data: &Path, account: AccountId) -> Vec<String> {
    let copy = Site::new();
    copy_files(data, &copy.data());
    current_thread().block_on(async {
        let store = open_store(&copy, Registries::assemble(), Arc::new(SystemClock)).await;
        let name = DatabaseName::Account(account);
        for database in [DatabaseName::Global, DatabaseName::Queue, name] {
            let found: Vec<String> = store
                .read(database, |reader| {
                    reader
                        .prepare("SELECT * FROM pragma_integrity_check")?
                        .query_map([], |row| row.get(0))?
                        .collect()
                })
                .await
                .expect("read");
            assert_eq!(found, ["ok"], "{database}");
        }
        let ids: Vec<i64> = store
            .read(name, |reader| {
                reader
                    .prepare("SELECT id FROM messages ORDER BY id")?
                    .query_map([], |row| row.get(0))?
                    .collect()
            })
            .await
            .expect("read");
        let mut mail = Vec::new();
        for id in ids {
            let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
            let message = store.message(account, MessageId::from_allocated(id)).await;
            let blob = message.expect("read").expect("it is there").blob;
            let opened = store.open_account_blob(account, blob, Vec::new()).await;
            let (_, bytes) = opened.expect("every message has its blob");
            mail.push(String::from_utf8(bytes).expect("text"));
        }
        store.close().await.expect("closed");
        mail
    })
}

#[test]
fn port_25_follows_the_directory_and_the_settings() {
    let site = Site::new();
    let at = free_address();
    site.configure(&listener("smtp", at));
    let mut server = site.serve();
    server.wait_ready();
    let mut peer = Peer::connect(at).expect("connected");
    let mut say = |text: &str| peer.say(&format!("{text}\r\n")).expect("a reply");
    say("MAIL FROM:<sender@example.net>");
    let user = format!("RCPT TO:<{USER}>");
    // Nothing is hosted: that is no reason to take mail for anybody.
    assert!(say(&user).starts_with("550 5.7.1 "));
    site.administer(&["domain", "add", DOMAIN]);
    assert!(say(&user).starts_with("550 5.1.1 "));
    let account = printed_id(&site.administer(&["account", "create", USER]));
    assert!(say(&user).starts_with("250 "));
    assert!(say("RCPT TO:<user01@elsewhere.example>").starts_with("550 5.7.1 "));

    say("RSET");
    let largest = SMTP_MESSAGE_SIZE_MIN_BYTES;
    let mail = format!("MAIL FROM:<sender@example.net> SIZE={}", largest + 1);
    assert!(say(&mail).starts_with("250 "));
    say("RSET");
    site.administer(&["config", "set", LARGEST_SETTING, &largest.to_string()]);
    assert!(say(&mail).starts_with("552 "));

    let text = text_of(1, 1_000);
    let reply = peer.send(USER, &text).expect("a reply");
    assert!(reply.starts_with("250 "), "{reply}");
    let own = peer.0.get_ref().local_addr().expect("connected").ip();
    let log = server.stop();
    let line = log.lines().find(|line| line.contains("message stored"));
    let line = line.unwrap_or_else(|| panic!("not logged: {log}"));
    for field in ["id=", "protocol=\"smtp\"", "peer-", "account-"] {
        assert!(line.contains(field), "{line}");
    }
    for unwanted in ["withheld", &own.to_string()] {
        assert!(!line.contains(unwanted), "{line}");
    }
    let mail = mail_in(&site.data(), account);
    let [stored] = &mail[..] else {
        panic!("{mail:?}");
    };
    assert!(stored.ends_with(&text), "{stored}");
}

#[test]
fn a_message_under_way_at_the_signal_is_stored_and_acknowledged() {
    let site = Site::new();
    let (at, account) = prepare(&site);
    let mut server = site.serve();
    server.wait_ready();
    // Enough for any machine.
    site.administer(&["config", "set", DRAIN, "20s"]);
    let mut peer = Peer::connect(at).expect("connected");
    let mut idle = Peer::connect(at).expect("connected");
    peer.begin(USER).expect("begun");
    server.signal(Signal::TERM);
    assert!(idle.reply().expect("told").starts_with("421 "));
    // Past what a stop leaves unless the setting says more.
    std::thread::sleep(DRAIN_DEADLINE_DEFAULT);
    let reply = peer.say(&format!("{}.\r\n", text_of(1, 1_000)));
    assert!(reply.expect("a reply").starts_with("250 "));
    assert!(peer.reply().expect("told").starts_with("421 "));
    drop((peer, idle));
    let (status, log) = server.wait_exit();
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(!log.contains("drain deadline"), "{log}");
    assert_eq!(mail_in(&site.data(), account).len(), 1);
}

/// The list is asked once, when a connection opens. That it is audited is in
/// the test of the settings.
#[test]
fn a_change_of_the_trusted_relays_is_for_the_connections_opened_after_it() {
    let site = Site::new();
    let at = free_address();
    site.configure(&listener("smtp", at));
    let mut server = site.serve();
    server.wait_ready();
    let is_relay = |peer: &mut Peer| {
        let reply = peer.say("XFORWARD ADDR=192.0.2.7\r\n").expect("a reply");
        assert!(["250 ", "502 "].contains(&&reply[..4]), "{reply}");
        reply.starts_with("250 ")
    };
    let mut before = Peer::connect(at).expect("connected");
    let own = before.0.get_ref().local_addr().expect("connected").ip();
    assert!(!is_relay(&mut before));
    site.administer(&["config", "set", TRUSTED_RELAYS, &own.to_string()]);
    assert!(!is_relay(&mut before));
    let mut listed = Peer::connect(at).expect("connected");
    assert!(is_relay(&mut listed));
    site.administer(&["config", "set", TRUSTED_RELAYS, ""]);
    assert!(is_relay(&mut listed), "it keeps its right until it leaves");
    let mut after = Peer::connect(at).expect("connected");
    assert!(!is_relay(&mut after));
    drop((before, listed, after));
    server.stop();
}

/// What a peer of a loop knows of a message it began to send.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Known {
    Begun,
    /// Its text is on its way, or the answer to it is.
    UnderWay,
    Acknowledged,
}

/// What the peers of a loop know.
#[derive(Default)]
struct Ledger {
    next: AtomicU64,
    messages: Mutex<BTreeMap<u64, Known>>,
}

/// What a loop saw, to tell that its cuts landed where they should.
#[derive(Default)]
struct Seen {
    acknowledged: usize,
    /// Messages whose text was under way at the cut that are there.
    committed: usize,
    /// And those that are not.
    lost: usize,
    /// Cuts that left a file in the spool: a long message was on its way.
    in_the_spool: usize,
}

impl Seen {
    fn add(&mut self, other: &Self) {
        self.acknowledged += other.acknowledged;
        self.committed += other.committed;
        self.lost += other.lost;
    }

    /// Fails when `cuts` of them tested nothing.
    fn assert_worth(&self, cuts: u64) {
        if cuts >= IN_MESSAGE_FROM_CUTS {
            assert!(self.acknowledged > 0, "nothing was acknowledged");
            let in_message = self.committed + self.lost;
            assert!(in_message > 0, "nothing was cut in a message");
        }
    }
}

impl Ledger {
    fn note(&self, number: u64, known: Known) {
        let mut messages = self.messages.lock().expect("no peer panicked");
        messages.insert(number, known);
    }

    /// Sends one message after another to `at`, until the server is gone.
    /// Whatever else ends the connection, or defers a message, is a fault:
    /// the peers are fewer than the limits allow.
    fn send_until_cut(&self, at: SocketAddr, is_cut: &AtomicBool) {
        let ended = Peer::connect(at).and_then(|mut peer| self.send_all(&mut peer));
        assert_eq!(ended, None);
        assert!(
            is_cut.load(Ordering::SeqCst),
            "the server left a peer before it was killed"
        );
    }

    /// Never gives anything but `None`, once the peer is answered no more.
    fn send_all(&self, peer: &mut Peer) -> Option<()> {
        loop {
            let number = self.next.fetch_add(1, Ordering::Relaxed);
            let text = on_the_wire(&text_in_loop(number));
            // Before the message can be stored.
            self.note(number, Known::Begun);
            peer.begin(USER)?;
            self.note(number, Known::UnderWay);
            let reply = peer.say(&text)?;
            assert!(reply.starts_with("250 "), "{reply}");
            self.note(number, Known::Acknowledged);
        }
    }

    /// Fails unless `mail` is what the ledger says.
    fn check(&self, mail: &[String]) -> Seen {
        let messages = self.messages.lock().expect("no peer panicked");
        let mut stored = BTreeMap::new();
        for text in mail {
            let number = number_of(text);
            assert!(messages.contains_key(&number), "nobody sent {number}");
            assert!(
                text.ends_with(&text_in_loop(number)),
                "the text of {number}"
            );
            let other = stored.insert(number, ());
            assert!(other.is_none(), "message {number} is there twice");
        }
        let mut seen = Seen::default();
        for (number, known) in &*messages {
            match (known, stored.contains_key(number)) {
                (Known::Acknowledged, true) => seen.acknowledged += 1,
                (Known::Acknowledged, false) => {
                    panic!("message {number} was acknowledged and is lost")
                }
                (Known::UnderWay, true) => seen.committed += 1,
                (Known::UnderWay, false) => seen.lost += 1,
                (Known::Begun, true) => panic!("message {number} is there without its text"),
                (Known::Begun, false) => {}
            }
        }
        seen
    }
}

/// Starts the server of `site`, has the peers send to it, and kills it so
/// long after they began. Says whether a file was left in the spool of
/// `data`.
fn run_and_kill(
    site: &Site,
    at: SocketAddr,
    ledger: &Arc<Ledger>,
    data: &Path,
    after: Duration,
) -> bool {
    let files_in_the_spool = || {
        let entries = std::fs::read_dir(data.join("spool")).expect("listed");
        entries.count()
    };
    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(files_in_the_spool(), 0, "the start leaves nothing there");
    let is_cut = Arc::new(AtomicBool::new(false));
    let peers: Vec<_> = (0..PEERS)
        .map(|_| {
            let (ledger, is_cut) = (Arc::clone(ledger), Arc::clone(&is_cut));
            std::thread::spawn(move || ledger.send_until_cut(at, &is_cut))
        })
        .collect();
    std::thread::sleep(after);
    is_cut.store(true, Ordering::SeqCst);
    server.signal(Signal::KILL);
    let (status, log) = server.wait_exit();
    for peer in peers {
        peer.join().expect("a peer");
    }
    // One that failed ended before the kill, by itself or by another signal.
    assert_eq!(status.signal(), Some(Signal::KILL.as_raw()), "{log}");
    assert!(!log.contains("not stored"), "{log}");
    files_in_the_spool() > 0
}

fn count(variable: &str, default: u64) -> u64 {
    std::env::var(variable).map_or(default, |count| count.parse().expect("a number"))
}

fn seeded(what: &str) -> Rng {
    let seed = count(SEED, SystemClock.now_unix_ms().cast_unsigned());
    println!("{what}: seed {seed} (replay with {SEED}={seed})");
    Rng(seed)
}

/// NFR-11, for the mail that comes in on port 25.
#[test]
#[ignore = "slow: sh scripts/check.sh kills"]
fn received_mail_survives_forced_kills() {
    let kills = count(KILLS, DEFAULT_KILLS);
    let mut rng = seeded("received mail");
    let mut total = Seen::default();
    let mut kill = 0;
    while kill < kills {
        let site = Site::new();
        let (at, account) = prepare(&site);
        let ledger = Arc::new(Ledger::default());
        let mut seen = Seen::default();
        let until = kills.min(kill + KILLS_PER_DIRECTORY);
        while kill < until {
            let after = Duration::from_millis(rng.below(SENDING_WITHIN_MS));
            println!("kill {kill}: after {after:?}");
            if run_and_kill(&site, at, &ledger, &site.data(), after) {
                total.in_the_spool += 1;
            }
            seen = ledger.check(&mail_in(&site.data(), account));
            kill += 1;
        }
        total.add(&seen);
    }
    println!(
        "received mail: {kills} kills, {} messages acknowledged and there; {} cut in their \
         text or before the answer are there, {} are not; {} kills left a file in the spool",
        total.acknowledged, total.committed, total.lost, total.in_the_spool
    );
    total.assert_worth(kills);
    if kills >= IN_THE_SPOOL_FROM_KILLS {
        assert!(total.in_the_spool > 0, "no kill left a file in the spool");
    }
}

/// NFR-12, for the mail that comes in on port 25.
#[test]
#[ignore = "the release-tier power-loss test: sh scripts/check.sh powerloss"]
fn received_mail_survives_power_cuts() {
    let cuts = count(POWER_CUTS, DEFAULT_POWER_CUTS);
    let mut rng = seeded("received mail");
    let site = Site::new();
    let mut lazy = LazyFs::start(site.root(), Some(SERVICE_UID));
    lazy.assert_that_cuts_lose_what_was_not_synced();
    let mut total = Seen::default();
    let mut cut = 0;
    while cut < cuts {
        let data = lazy.mount.join(format!("data-{cut}"));
        std::fs::create_dir(&data).expect("created");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let at = free_address();
        site.write_config(&format!(
            "data_directory = \"{}\"\nhost_name = \"{MAIL_HOST}\"\n{}",
            data.display(),
            listener("smtp", at)
        ));
        let account = add_user(&site);
        lazy.cut_power();
        let ledger = Arc::new(Ledger::default());
        let mut seen = Seen::default();
        let until = cuts.min(cut + KILLS_PER_DIRECTORY);
        while cut < until {
            let after = Duration::from_millis(SENDING_WITHIN_MS + rng.below(SENDING_WITHIN_MS));
            println!("cut {cut}: after {after:?}");
            run_and_kill(&site, at, &ledger, &data, after);
            lazy.cut_power();
            seen = ledger.check(&mail_in(&data, account));
            cut += 1;
        }
        total.add(&seen);
        std::fs::remove_dir_all(&data).expect("removed");
    }
    println!(
        "received mail: {cuts} power cuts, {} messages acknowledged and there; {} cut in \
         their text or before the answer are there, {} are not",
        total.acknowledged, total.committed, total.lost
    );
    total.assert_worth(cuts);
}

/// The burst of NFR-2.
const BURST_PER_SECOND: u32 = 50;
const BURST_SECONDS: u32 = 60;
/// The sizes of the burst, each as often as the others: this one, then each
/// twice the one before.
const SMALLEST: u64 = 4_000;
const DOUBLINGS: u64 = 9;
/// How long a peer that is turned away waits before it comes back.
const COMES_BACK_AFTER: Duration = Duration::from_secs(1);
/// How long the server may take for all of it, from the first message on. One
/// that takes half of what is offered needs twice the time it is offered in,
/// and the memory it then holds is not that of the burst.
const BURST_TAKEN_WITHIN: Duration = Duration::from_secs(BURST_SECONDS as u64 * 3 / 2);
/// The part of the messages that may be brought again: a hiccup of the
/// machine turns some away.
const BROUGHT_AGAIN_AT_MOST: f64 = 0.25;

/// The anonymous resident memory of the process `pid` (`proc(5)`).
fn anonymous_memory(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"));
    let kib = line?.trim().strip_suffix(" kB")?;
    Some(kib.parse::<u64>().ok()? * 1024)
}

/// Connects to `to` from the address `from`, both of this host.
fn connect_from(from: Ipv4Addr, to: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let (family, flags) = (AddressFamily::INET, SocketFlags::CLOEXEC);
    let socket = rustix::net::socket_with(family, SocketType::STREAM, flags, None)?;
    sockopt::set_socket_reuseaddr(&socket, true)?;
    rustix::net::bind(&socket, &SocketAddr::from((from, 0)))?;
    rustix::net::connect(&socket, &to)?;
    let stream = TcpStream::from(socket);
    stream.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(stream)
}

/// Sends message `number` to `address` over a connection of its own, from
/// one of many addresses. `None` when the server does not take it now.
async fn bring(number: u64, to: SocketAddr, address: &str) -> Option<()> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Each address has fewer connections than it may have.
    let peer = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let from = Ipv4Addr::new(127, 200, peer[3], 1);
    let mut stream = tokio::io::BufReader::new(connect_from(from, to).ok()?);
    let text = text_of(number, SMALLEST << (number % (DOUBLINGS + 1)));
    let commands = [
        (String::new(), "220 "),
        ("EHLO client.example.net\r\n".to_owned(), "250 "),
        ("MAIL FROM:<sender@example.net>\r\n".to_owned(), "250 "),
        (format!("RCPT TO:<{address}>\r\n"), "250 "),
        ("DATA\r\n".to_owned(), "354 "),
        (format!("{text}.\r\n"), "250 "),
    ];
    for (command, code) in commands {
        stream.write_all(command.as_bytes()).await.ok()?;
        let line = loop {
            let mut line = String::new();
            let read = tokio::io::AsyncBufReadExt::read_line(&mut stream, &mut line);
            if read.await.ok()? == 0 {
                return None;
            }
            if line.as_bytes().get(3) != Some(&b'-') {
                break line;
            }
        };
        if line.starts_with('4') {
            return None;
        }
        assert!(line.starts_with(code), "{line}");
    }
    Some(())
}

/// NFR-2: what a burst of mail has the server hold.
#[test]
#[ignore = "takes minutes, on a release build: sh scripts/check.sh burst"]
fn a_burst_of_mail_stays_within_the_memory_ceiling() {
    let site = Site::new();
    let at = free_address();
    site.configure(&listener("smtp", at));
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let addresses: Vec<String> = (1..=REFERENCE_ACCOUNTS)
        .map(|number| format!("user{number:02}@{DOMAIN}"))
        .collect();
    for address in &addresses {
        site.administer(&["account", "create", address]);
    }
    let pid = server.pid();
    let idle = anonymous_memory(pid).expect("it runs");
    let is_over = Arc::new(AtomicBool::new(false));
    let watched_until = Arc::clone(&is_over);
    let watching = std::thread::spawn(move || {
        let mut peak = 0;
        while !watched_until.load(Ordering::Relaxed) {
            peak = peak.max(anonymous_memory(pid).expect("it runs"));
            std::thread::sleep(Duration::from_millis(10));
        }
        peak
    });

    let count = u64::from(BURST_PER_SECOND * BURST_SECONDS);
    let begun = now();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (offered_in, brought_again) = runtime.block_on(async {
        let brought_again = Arc::new(AtomicU64::new(0));
        let mut ticks = tokio::time::interval(Duration::from_secs(1) / BURST_PER_SECOND);
        // A tick that comes late does not move the next ones.
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
        let mut messages = JoinSet::new();
        for number in 0..count {
            ticks.tick().await;
            let address = addresses[number as usize % addresses.len()].clone();
            let brought_again = Arc::clone(&brought_again);
            messages.spawn(async move {
                while bring(number, at, &address).await.is_none() {
                    brought_again.fetch_add(1, Ordering::Relaxed);
                    sleep(COMES_BACK_AFTER).await;
                }
            });
        }
        let offered_in = now() - begun;
        let left = BURST_TAKEN_WITHIN.saturating_sub(offered_in);
        let taken = timeout(left, async {
            while let Some(message) = messages.join_next().await {
                message.expect("a message");
            }
        });
        taken.await.expect("the burst is taken");
        (offered_in, brought_again.load(Ordering::Relaxed))
    });
    let taken_in = now() - begun;
    is_over.store(true, Ordering::Relaxed);
    let peak = watching.join().expect("watched");
    println!(
        "burst: {count} messages offered in {offered_in:?} and taken in {taken_in:?}, \
         {brought_again} brought again; anonymous memory {idle} bytes before, {peak} at most, \
         for a ceiling of {PEAK_MEMORY_CEILING_BYTES}"
    );
    let log = server.stop();
    let stored = log.matches("message stored").count() as u64;
    assert!(stored >= count, "{stored} stored");
    let most = count as f64 * BROUGHT_AGAIN_AT_MOST;
    assert!(
        (brought_again as f64) < most,
        "{brought_again} brought again"
    );
    assert!(peak < PEAK_MEMORY_CEILING_BYTES, "{peak} bytes");
}

/// Or the peers of the burst would be turned away for their address.
#[test]
fn the_peers_of_the_burst_are_as_many_as_it_takes() {
    let connections = tabellarius_types::limits::SMTP_CONNECTIONS_MAX;
    assert!(connections <= 256 * SMTP_CONNECTIONS_PER_ADDRESS_MAX);
}
