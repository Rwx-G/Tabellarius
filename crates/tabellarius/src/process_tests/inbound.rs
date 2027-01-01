//! Mail sent to port 25 of a server that runs as a process: stopped, killed,
//! cut from its power, or given more than it takes at once.
//!
//! Every message has a number, which its text tells. In the loops, the peer
//! notes a number before it sends the message, and notes the `250` when it
//! has read it: a message acknowledged is once in each account its recipients
//! lead to, one or several, and any other is so too or is nowhere. The peer is
//! this process, which nobody kills.

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};
use tabellarius_delivery::Reception;
use tabellarius_store::StoredMessage;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::id::MessageId;
use tabellarius_types::limits::{
    INBOUND_OPEN_RECORDS_MAX, MAINTENANCE_INTERVAL, PEAK_MEMORY_CEILING_BYTES,
    SMTP_CONNECTIONS_MAX, SMTP_CONNECTIONS_PER_ADDRESS_MAX, TRUSTED_RELAYS_MAX,
};

use super::submission::{self, Desk};
use super::*;

#[path = "../../../store/tests/lazyfs/mod.rs"]
mod lazyfs;

use lazyfs::{DEFAULT_POWER_CUTS, LazyFs, POWER_CUTS};

#[path = "../../../types/tests/support/memory.rs"]
#[expect(dead_code, reason = "the memory measured here is that of a child")]
mod memory;

#[path = "inbound/arenas.rs"]
mod arenas;
#[path = "inbound/costly.rs"]
mod costly;
#[path = "inbound/endless.rs"]
pub(super) mod endless;
#[path = "inbound/kept.rs"]
mod kept;
#[path = "inbound/relayed.rs"]
mod relayed;
#[path = "inbound/shadow.rs"]
mod shadow;
#[path = "inbound/spam.rs"]
mod spam;
#[path = "inbound/submitted.rs"]
mod submitted;

/// Who sends the mail: of a domain that never exists (RFC 2606), so that no
/// record of the DNS decides what becomes of it.
pub(super) const SENDER: &str = "sender@example.invalid";

const KILLS: &str = "TABELLARIUS_KILLS";
const DEFAULT_KILLS: u64 = 20;
/// The seed of a run, printed so a failure can be replayed.
const SEED: &str = "TABELLARIUS_DURABILITY_SEED_OVERRIDE";
/// The kills, or the power cuts, of one data directory. The next starts with
/// none, so that the checks do not grow with the loop.
const KILLS_PER_DIRECTORY: u64 = 10;
/// A kill lands within this time of the first message.
const SENDING_WITHIN_MS: u64 = 400;
/// The peers that send at once.
const PEERS: usize = 4;
/// The longest text of a loop, which goes to a file of the spool.
const LONGEST: u64 = 1_500_000;

/// How long the server may take to have a record open at a moment it is
/// stopped at.
const PLACED_WITHIN: Duration = Duration::from_secs(120);

/// The accounts of a loop, and an Alias of all of them.
const USERS: [&str; 3] = [USER, "user02@example.org", "user03@example.org"];
const TEAM: &str = "team@example.org";

/// The recipients of message `number` of a loop, and which of [`USERS`] they
/// lead to: one, some or all.
fn recipients_of(number: u64) -> (&'static [&'static str], &'static [usize]) {
    match number % 4 {
        0 => (&USERS[..1], &[0]),
        1 => (&USERS[1..2], &[1]),
        2 => (&USERS[..2], &[0, 1]),
        _ => (&[TEAM], &[0, 1, 2]),
    }
}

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
    let mut text = format!(
        "Message-ID: <{number}@mail.example.net>\r\nFrom: <{SENDER}>\r\nSubject: Mail\r\n\r\n"
    );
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
        self.say_bytes(text.as_bytes())
    }

    fn say_bytes(&mut self, bytes: &[u8]) -> Option<String> {
        self.0.get_mut().write_all(bytes).ok()?;
        self.reply()
    }

    /// Comes to where the text of a message for `recipients` is waited for;
    /// `None` when the server defers it.
    fn begin(&mut self, recipients: &[&str]) -> Option<()> {
        let mut commands = vec![(format!("MAIL FROM:<{SENDER}>\r\n"), "250 ")];
        commands.extend(
            recipients
                .iter()
                .map(|recipient| (format!("RCPT TO:<{recipient}>\r\n"), "250 ")),
        );
        commands.push(("DATA\r\n".to_owned(), "354 "));
        for (command, code) in commands {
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
        self.begin(&[recipient])?;
        self.say(&on_the_wire(text))
    }
}

/// Has the server of `site` listen at the address given, with the accounts of
/// a loop, and stops it.
fn prepare(site: &Site) -> (SocketAddr, Vec<AccountId>) {
    let at = free_address();
    site.configure(&listener("smtp", at));
    (at, add_users(site))
}

/// Adds the accounts of [`USERS`], and [`TEAM`].
fn add_users(site: &Site) -> Vec<AccountId> {
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let accounts = USERS.map(|user| printed_id(&site.administer(&["account", "create", user])));
    site.administer(&[&["alias", "create", TEAM], &USERS[..]].concat());
    server.stop();
    accounts.into()
}

/// What a data directory whose server ended holds.
struct Found {
    /// The records some account of which had no copy.
    open_records: usize,
    /// The messages of each account asked for, with their bytes, once every
    /// record had its copies made.
    messages: Vec<Vec<(StoredMessage, String)>>,
}

impl Found {
    /// The bytes of the messages of each account.
    fn mail(self) -> Vec<Vec<String>> {
        let bytes = |messages: Vec<(_, String)>| messages.into_iter().map(|(_, bytes)| bytes);
        let mail = self.messages.into_iter();
        mail.map(|messages| bytes(messages).collect()).collect()
    }
}

/// The messages of `account` in the data directory `data`.
pub(super) fn mail_in(data: &Path, account: AccountId) -> Vec<String> {
    found_in(data, &[account]).mail().remove(0)
}

/// What a copy of the data directory `data` holds, whose server ended, once
/// its databases passed their checks. The copies its records promise are made
/// first, as the next start of the server does.
fn found_in(data: &Path, accounts: &[AccountId]) -> Found {
    found_by(Registries::assemble(), data, accounts)
}

/// [`found_in`], for a server that had other `registries`.
fn found_by(
    registries: Result<Registries, InvalidRegistry>,
    data: &Path,
    accounts: &[AccountId],
) -> Found {
    let copy = Site::new();
    copy_files(data, &copy.data());
    current_thread().block_on(async {
        let store = open_store(&copy, registries, Arc::new(SystemClock)).await;
        let store = Arc::new(store);
        check_databases(&store, accounts).await;
        let open_records = make_the_copies(&store).await;
        let mut messages = Vec::new();
        for &account in accounts {
            let of_account = messages_of(&store, account).await.into_iter();
            let with_text = of_account
                .map(|(_, message, bytes)| (message, String::from_utf8(bytes).expect("text")));
            messages.push(with_text.collect());
        }
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("closed");
        Found {
            open_records,
            messages,
        }
    })
}

/// Fails unless the databases of the server and those of `accounts` pass the
/// checks of SQLite.
async fn check_databases(store: &Store, accounts: &[AccountId]) {
    let of_accounts = accounts
        .iter()
        .map(|&account| DatabaseName::Account(account));
    let of_server = [DatabaseName::Global, DatabaseName::Queue];
    for database in of_server.into_iter().chain(of_accounts) {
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
}

/// The records of `store` that have copies to make.
async fn open_records(store: &Store) -> usize {
    let mut count = 0;
    let mut page = store.owned_flows::<FanOut>(None).await.expect("read");
    while !page.is_empty() {
        assert!(page.unreadable.is_empty(), "{:?}", page.unreadable);
        count += page.flows.len();
        page = store.owned_flows(Some(&page)).await.expect("read");
    }
    count
}

/// Has every record of `store` make its copies, and says how many had some to
/// make. Fails when none of them ends for [`harness::PATIENCE`]: a server that is
/// killed soon after each start leaves more of them every time.
async fn make_the_copies(store: &Arc<Store>) -> usize {
    let open_records = open_records(store).await;
    let host = HostSet::new(DomainName::parse(MAIL_HOST).expect("a name")).expect("short");
    let directory = Directory::load(host, Vec::new(), store).await;
    let directory = Arc::new(directory.expect("loaded"));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let delivery = Arc::new(Delivery::new(Arc::clone(&clock)));
    let reception = Reception::new(clock, delivery, Arc::clone(&directory));
    let are_made = async {
        let (mut left, mut since) = (open_records, now());
        while left > 0 {
            sleep(Duration::from_millis(1)).await;
            let before = std::mem::replace(&mut left, self::open_records(store).await);
            if left < before {
                since = now();
            }
            let waited = now() - since;
            assert!(
                waited < harness::PATIENCE,
                "{left} records of {open_records} are left"
            );
        }
    };
    tokio::select! {
        () = reception.run(store, &NoAlerts, Duration::from_millis(10)) => {
            unreachable!("it never ends")
        }
        () = are_made => {}
    }
    reception.finish().await;
    directory.finish().await;
    open_records
}

/// The messages of `account`, with their numbers and their bytes.
async fn messages_of(store: &Store, account: AccountId) -> Vec<(u64, StoredMessage, Vec<u8>)> {
    let ids: Vec<i64> = store
        .read(DatabaseName::Account(account), |reader| {
            reader
                .prepare("SELECT id FROM messages ORDER BY id")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    let mut messages = Vec::new();
    for id in ids {
        let id = NonZeroU64::new(id.cast_unsigned()).expect("not zero");
        let message = store.message(account, MessageId::from_allocated(id)).await;
        let message = message.expect("read").expect("it is there");
        let opened = store
            .open_account_blob(account, message.blob, Vec::new())
            .await;
        let (_, bytes) = opened.expect("every message has its blob");
        messages.push((id.get(), message, bytes));
    }
    messages
}

/// The mail of port 25 and the fan-out go through one reception. With two, a
/// message would have its copies at the next pass only, and the gauge, which is
/// that of port 25, would count every one of them for ever.
#[test]
fn a_message_for_several_accounts_is_fanned_out_as_soon_as_it_is_accepted() {
    // More than a machine that is busy for a moment makes slow.
    const TRIES: usize = 6;
    // The second one is this same server, which also shows its metrics.
    for shows_metrics in [false, true] {
        let site = Site::new();
        let (at, _) = prepare(&site);
        let server = if shows_metrics {
            breakable_server(&site, None)
        } else {
            let mut server = site.serve();
            server.wait_ready();
            server
        };
        let mut peer = Peer::connect(at).expect("connected");
        let mut sent = 0;
        let mut send = || {
            let reply = peer.send(TEAM, &text_of(1, 1_000)).expect("a reply");
            assert!(reply.starts_with("250 "), "{reply}");
            sent += 1;
            wait_until("the copies are made", || {
                server.log().matches("inbound record done").count() == sent
            });
        };
        // The first pass is over then, and the next one an interval away.
        send();
        let took = (0..TRIES).map(|_| {
            let begun = now();
            send();
            now() - begun
        });
        let quickest = took.min().expect("some");
        assert!(quickest < MAINTENANCE_INTERVAL / 2, "{quickest:?}");
        if shows_metrics {
            let metrics = server.request("GET", "/metrics");
            let (code, metrics) = metrics.expect("an answer");
            assert_eq!(code, 200);
            for line in [
                "tabellarius_inbound_records_open 0",
                "tabellarius_inbound_copies_in_hand 0",
            ] {
                assert!(metrics.lines().any(|shown| shown == line), "{metrics}");
            }
        }
        drop(peer);
        server.stop();
    }
}

/// The disk does not give what the spool has of a message for several
/// accounts, which is being recorded. Its peer is told to come back. The
/// reading cannot be ended, so the store is not closed, and the process ends
/// all the same, in time.
#[test]
fn a_recording_that_hangs_at_a_stop_is_given_up_within_the_drain_deadline() {
    let ends_with = "stopped at the drain deadline, before the store closed";
    assert_a_hung_reading_is_given_up("second-reading", ends_with);
}

/// The same while the message is read to be judged. This reading does not hold
/// the store.
#[test]
fn a_judgement_that_hangs_at_a_stop_is_given_up_within_the_drain_deadline() {
    assert_a_hung_reading_is_given_up("first-reading", " INFO stopped\n");
}

/// Stops a server while `reading` of a message hangs. The last line of its log
/// has `ends_with`.
fn assert_a_hung_reading_is_given_up(reading: &str, ends_with: &str) {
    assert_a_drain_ends_in_time(|| {
        let site = Site::in_memory();
        let (at, accounts) = prepare(&site);
        let server = breakable_server(&site, None);
        let mut peer = Peer::connect(at).expect("connected");
        assert_eq!(
            server
                .request("POST", &format!("/hang/{reading}"))
                .map(|(code, _)| code),
            Some(200)
        );
        peer.begin(&[TEAM]).expect("begun");
        let text = on_the_wire(&text_of(1, LONGEST));
        peer.0.get_mut().write_all(text.as_bytes()).expect("sent");
        wait_until("the recording hangs", || {
            let hung = server
                .request("GET", &format!("/hung/{reading}"))
                .expect("an answer");
            hung == (200, "1".to_owned())
        });
        let signalled = now();
        server.signal(Signal::TERM);
        for code in ["451 4.3.0 ", "421 4.3.2 "] {
            let reply = peer.reply().expect("told");
            assert!(reply.starts_with(code), "{reply}");
        }
        let (status, log) = server.wait_exit();
        let elapsed = now() - signalled;
        assert_eq!(status.code(), Some(0), "{log}");
        let given_up = "a message waited too long to be stored and is given up";
        assert!(log.contains(given_up), "{log}");
        let found = found_by(test_registries(), &site.data(), &accounts);
        assert_eq!(found.open_records, 0);
        assert_eq!(found.mail(), vec![Vec::<String>::new(); accounts.len()]);
        if log.contains(ends_with) {
            Ok(elapsed)
        } else {
            Err(log)
        }
    });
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
    say(&format!("MAIL FROM:<{SENDER}>"));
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
    let mail = format!("MAIL FROM:<{SENDER}> SIZE={}", largest + 1);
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
    let (at, accounts) = prepare(&site);
    let mut server = site.serve();
    server.wait_ready();
    // Enough for any machine.
    site.administer(&["config", "set", DRAIN, "20s"]);
    let mut peer = Peer::connect(at).expect("connected");
    let mut idle = Peer::connect(at).expect("connected");
    let mut to_several = Peer::connect(at).expect("connected");
    peer.begin(&[USER]).expect("begun");
    to_several.begin(&[TEAM]).expect("begun");
    server.signal(Signal::TERM);
    assert!(idle.reply().expect("told").starts_with("421 "));
    // Past what a stop leaves unless the setting says more.
    std::thread::sleep(DRAIN_DEADLINE_DEFAULT);
    for peer in [&mut peer, &mut to_several] {
        let reply = peer.say(&format!("{}.\r\n", text_of(1, 1_000)));
        assert!(reply.expect("a reply").starts_with("250 "));
        assert!(peer.reply().expect("told").starts_with("421 "));
    }
    drop((peer, idle, to_several));
    let (status, log) = server.wait_exit();
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(!log.contains("drain deadline"), "{log}");
    let mail = found_in(&site.data(), &accounts).mail();
    let counts: Vec<_> = mail.iter().map(Vec::len).collect();
    assert_eq!(counts, [2, 1, 1]);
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
    /// Cuts that left a record open: some account had no copy yet.
    in_the_fan_out: usize,
}

impl Seen {
    fn add(&mut self, other: &Self) {
        self.acknowledged += other.acknowledged;
        self.committed += other.committed;
        self.lost += other.lost;
    }

    /// Whether a cut landed in a message, and one left a record with copies to
    /// make.
    fn has_both(&self) -> bool {
        self.acknowledged > 0 && self.committed + self.lost > 0 && self.in_the_fan_out > 0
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

    /// Sends the first half of a message that goes to a file of the spool, and
    /// gives the peer that never sends the rest.
    fn send_half(&self, at: SocketAddr) -> Peer {
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let mut peer = Peer::connect(at).expect("connected");
        self.note(number, Known::Begun);
        peer.begin(recipients_of(number).0).expect("begun");
        self.note(number, Known::UnderWay);
        let text = on_the_wire(&text_of(number, LONGEST));
        let half = &text.as_bytes()[..text.len() / 2];
        peer.0.get_mut().write_all(half).expect("sent");
        peer
    }

    fn has_acknowledged(&self) -> bool {
        let messages = self.messages.lock().expect("no peer panicked");
        messages.values().any(|known| *known == Known::Acknowledged)
    }

    /// Never gives anything but `None`, once the peer is answered no more.
    fn send_all(&self, peer: &mut Peer) -> Option<()> {
        loop {
            let number = self.next.fetch_add(1, Ordering::Relaxed);
            let text = on_the_wire(&text_in_loop(number));
            // Before the message can be stored.
            self.note(number, Known::Begun);
            peer.begin(recipients_of(number).0)?;
            self.note(number, Known::UnderWay);
            let reply = peer.say(&text)?;
            assert!(reply.starts_with("250 "), "{reply}");
            self.note(number, Known::Acknowledged);
        }
    }

    /// Fails unless `mail`, that of each of [`USERS`], is what the ledger says,
    /// each message with the `ending` of its number.
    fn check(&self, mail: &[Vec<String>], ending: impl Fn(u64) -> String) -> Seen {
        let messages = self.messages.lock().expect("no peer panicked");
        let mut stored: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for (user, mail) in mail.iter().enumerate() {
            for text in mail {
                let number = number_of(text);
                assert!(messages.contains_key(&number), "nobody sent {number}");
                assert!(text.ends_with(&ending(number)), "the text of {number}");
                stored.entry(number).or_default().push(user);
            }
        }
        for (&number, users) in &stored {
            // Once each, and all of them if one.
            assert_eq!(users, recipients_of(number).1, "who has message {number}");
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

/// Stops the server at one moment after another until a record has copies to
/// make in its data directory `data`, and leaves it stopped then: what is
/// found is what a kill leaves.
fn stop_with_an_open_record(server: &Server, data: &Path) {
    let deadline = now() + PLACED_WITHIN;
    loop {
        server.signal(Signal::STOP);
        wait_until("every thread of the server is stopped", || {
            server.is_stopped()
        });
        let copy = Site::new();
        copy_files(data, &copy.data());
        let open = current_thread().block_on(async {
            let store = open_store(&copy, Registries::assemble(), Arc::new(SystemClock)).await;
            let open = open_records(&store).await;
            store.close().await.expect("closed");
            open
        });
        if open > 0 {
            return;
        }
        assert!(now() < deadline, "no record was open");
        server.signal(Signal::CONT);
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Starts the server of `site`, has the peers send to it, and kills it so
/// long after they began. Says whether a file was left in the spool of
/// `data`.
///
/// How fast the machine is decides what a random moment lands in. So a kill
/// that `is_placed` comes with a message acknowledged, one whose text is
/// halfway, in the spool, and a record that has copies to make.
fn run_and_kill(
    site: &Site,
    at: SocketAddr,
    ledger: &Arc<Ledger>,
    data: &Path,
    after: Duration,
    is_placed: bool,
) -> bool {
    let files_in_the_spool = || {
        let entries = std::fs::read_dir(data.join("spool")).expect("listed");
        entries.count()
    };
    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(files_in_the_spool(), 0, "the start leaves nothing there");
    let halfway = is_placed.then(|| ledger.send_half(at));
    if is_placed {
        wait_until("the half is in the spool", || files_in_the_spool() > 0);
    }
    let is_cut = Arc::new(AtomicBool::new(false));
    let peers: Vec<_> = (0..PEERS)
        .map(|_| {
            let (ledger, is_cut) = (Arc::clone(ledger), Arc::clone(&is_cut));
            std::thread::spawn(move || ledger.send_until_cut(at, &is_cut))
        })
        .collect();
    std::thread::sleep(after);
    if is_placed {
        wait_until("a message is acknowledged", || ledger.has_acknowledged());
        stop_with_an_open_record(&server, data);
    }
    is_cut.store(true, Ordering::SeqCst);
    server.signal(Signal::KILL);
    let (status, log) = server.wait_exit();
    drop(halfway);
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
        let (at, accounts) = prepare(&site);
        let ledger = Arc::new(Ledger::default());
        let mut seen = Seen::default();
        let until = kills.min(kill + KILLS_PER_DIRECTORY);
        while kill < until {
            let after = Duration::from_millis(rng.below(SENDING_WITHIN_MS));
            let is_placed = kill == 0;
            println!("kill {kill}: after {after:?}, placed: {is_placed}");
            if run_and_kill(&site, at, &ledger, &site.data(), after, is_placed) {
                total.in_the_spool += 1;
            }
            let found = found_in(&site.data(), &accounts);
            total.in_the_fan_out += usize::from(found.open_records > 0);
            seen = ledger.check(&found.mail(), text_in_loop);
            kill += 1;
        }
        total.add(&seen);
    }
    println!(
        "received mail: {kill} kills, {} messages acknowledged and there; {} cut in their \
         text or before the answer are there, {} are not; {} kills left a file in the spool, \
         {} a record with copies to make",
        total.acknowledged, total.committed, total.lost, total.in_the_spool, total.in_the_fan_out
    );
    assert!(
        total.has_both() && total.in_the_spool > 0,
        "no kill landed in a message, or none left a file in the spool, or a record open"
    );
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
        let accounts = add_users(&site);
        lazy.cut_power();
        let ledger = Arc::new(Ledger::default());
        let mut seen = Seen::default();
        let until = cuts.min(cut + KILLS_PER_DIRECTORY);
        while cut < until {
            let after = Duration::from_millis(SENDING_WITHIN_MS + rng.below(SENDING_WITHIN_MS));
            // The commit that opened the record may not be on the disk yet:
            // the next cut is placed too then.
            let is_placed = total.in_the_fan_out == 0;
            println!("cut {cut}: after {after:?}, placed: {is_placed}");
            run_and_kill(&site, at, &ledger, &data, after, is_placed);
            lazy.cut_power();
            let found = found_in(&data, &accounts);
            total.in_the_fan_out += usize::from(found.open_records > 0);
            seen = ledger.check(&found.mail(), text_in_loop);
            cut += 1;
        }
        total.add(&seen);
        std::fs::remove_dir_all(&data).expect("removed");
    }
    println!(
        "received mail: {cuts} power cuts, {} messages acknowledged and there; {} cut in \
         their text or before the answer are there, {} are not; {} cuts left a record with \
         copies to make",
        total.acknowledged, total.committed, total.lost, total.in_the_fan_out
    );
    assert!(
        total.has_both(),
        "no cut landed in a message, or none left a record open"
    );
}

/// The burst of NFR-2.
const BURST_PER_SECOND: u32 = 50;
const BURST_SECONDS: u32 = 60;
const _: () = assert!(
    (BURST_PER_SECOND * BURST_SECONDS) as u64 <= INBOUND_OPEN_RECORDS_MAX,
    "a burst of mail for several accounts is put off"
);
/// The sizes of the burst, each as often as the others: this one, then each
/// twice the one before.
const SMALLEST: u64 = 4_000;
const DOUBLINGS: u64 = 9;
/// One message in so many is for an Alias of [`BURST_TEAM`] accounts. Every
/// size comes, for this has no divisor in common with the number of sizes.
const TO_SEVERAL_EVERY: u64 = 7;
const BURST_TEAM: usize = 4;
/// How long a peer that is turned away waits before it comes back.
const COMES_BACK_AFTER: Duration = Duration::from_secs(1);
/// How long the server may take for all of it, from the first message on. One
/// that takes half of what is offered needs twice the time it is offered in,
/// and the memory it then holds is not that of the burst.
const BURST_TAKEN_WITHIN: Duration = Duration::from_secs(BURST_SECONDS as u64 * 3 / 2);
/// The same when each message waits for answers that do not come. The connections
/// and the memory for messages that are judged are then taken for seconds each:
/// the server puts off what is above them, and the peers come back.
const BURST_WITHOUT_DNS_TAKEN_WITHIN: Duration = Duration::from_secs(BURST_SECONDS as u64 * 5);
/// The part of the messages that may be brought again: a hiccup of the
/// machine turns some away.
const BROUGHT_AGAIN_AT_MOST: f64 = 0.25;

/// The anonymous resident memory of the process `pid` (`proc(5)`).
pub(super) fn anonymous_memory(pid: u32) -> Option<u64> {
    memory::size(&pid.to_string(), "RssAnon:")
}

/// Connects to `to` from the address `from`, both of this host.
pub(crate) fn connect_from(
    from: Ipv4Addr,
    to: SocketAddr,
) -> std::io::Result<tokio::net::TcpStream> {
    let (family, flags) = (AddressFamily::INET, SocketFlags::CLOEXEC);
    let socket = rustix::net::socket_with(family, SocketType::STREAM, flags, None)?;
    sockopt::set_socket_reuseaddr(&socket, true)?;
    rustix::net::bind(&socket, &SocketAddr::from((from, 0)))?;
    rustix::net::connect(&socket, &to)?;
    let stream = TcpStream::from(socket);
    stream.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(stream)
}

/// Who brings the messages of a burst.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Clients {
    /// Peers of the loopback network, about which nobody is asked.
    Peers,
    /// Hosts of the Internet, one for each message, as [`RELAYS`] Trusted relays
    /// tell: each is asked about.
    BehindRelays,
}

/// As many as the setting takes. Together they may have every connection.
const RELAYS: u8 = TRUSTED_RELAYS_MAX as u8;
const _: () =
    assert!(TRUSTED_RELAYS_MAX * SMTP_CONNECTIONS_PER_ADDRESS_MAX >= SMTP_CONNECTIONS_MAX);

fn relay(number: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 200, number, 1)
}

/// Sends `text` to `address` over a connection of its own, from one of many
/// addresses. `None` when the server does not take it now.
pub(super) async fn bring(text: &str, to: SocketAddr, address: &str) -> Option<()> {
    bring_from(Clients::Peers, text, to, address).await
}

async fn bring_from(clients: Clients, text: &str, to: SocketAddr, address: &str) -> Option<()> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Each address has fewer connections than it may have.
    let peer = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let (from, sender, tells) = match clients {
        Clients::Peers => (relay(peer[3]), SENDER, None),
        Clients::BehindRelays => {
            // Of the form of the Internet, and of no host: 6to4 of a range of the
            // documentation.
            let [_, _, high, low] = peer;
            let client = format!("2002:c000:2{low:02x}:{high:x}::1");
            (
                relay(peer[3] % RELAYS),
                // Whose domain is asked about too.
                "sender@example.net",
                Some(format!(
                    "XFORWARD ADDR=IPV6:{client} HELO=client.example.net\r\n"
                )),
            )
        }
    };
    let mut stream = tokio::io::BufReader::new(connect_from(from, to).ok()?);
    let commands = [
        (String::new(), "220 "),
        ("EHLO client.example.net\r\n".to_owned(), "250 "),
        (tells.unwrap_or_else(|| "NOOP\r\n".to_owned()), "250 "),
        (format!("MAIL FROM:<{sender}>\r\n"), "250 "),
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

/// Has the server of `site` host [`DOMAIN`] with the accounts of the
/// reference load, and gives their addresses.
fn add_the_reference_accounts(site: &Site) -> Vec<String> {
    site.administer(&["domain", "add", DOMAIN]);
    let addresses: Vec<String> = (1..=REFERENCE_ACCOUNTS)
        .map(|number| format!("user{number:02}@{DOMAIN}"))
        .collect();
    for address in &addresses {
        site.administer(&["account", "create", address]);
    }
    addresses
}

/// Adds an Alias for each [`BURST_TEAM`] of `addresses`, and gives those of
/// the Aliases.
fn add_the_teams(site: &Site, addresses: &[String]) -> Vec<String> {
    let mut teams = Vec::new();
    for (number, targets) in addresses.as_chunks::<BURST_TEAM>().0.iter().enumerate() {
        let team = format!("team{number:02}@{DOMAIN}");
        let targets: Vec<_> = targets.iter().map(String::as_str).collect();
        site.administer(&[&["alias", "create", &team], &targets[..]].concat());
        teams.push(team);
    }
    teams
}

/// Runs `load`, and gives what it gives with the most anonymous memory the
/// process `pid` had meanwhile.
pub(super) fn with_peak_memory<T>(pid: u32, load: impl FnOnce() -> T) -> (T, u64) {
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
    let given = load();
    is_over.store(true, Ordering::Relaxed);
    (given, watching.join().expect("watched"))
}

/// NFR-2: what a burst of mail has the server hold.
#[test]
#[ignore = "takes minutes, on a release build: sh scripts/check.sh burst"]
fn a_burst_of_mail_stays_within_the_memory_ceiling() {
    assert_within_the_ceiling(Clients::Peers);
}

/// How often a burst is brought before the test says that it is not carried: other
/// work of the disk may have kept it from being so.
const BURST_TRIES: usize = 3;

/// Too much memory fails the first burst that has it.
fn assert_within_the_ceiling(clients: Clients) {
    for tries_left in (0..BURST_TRIES).rev() {
        let site = Site::new();
        let memory = bring_the_burst(&site, site.serve_command(), clients);
        memory.assert_under_the_ceiling();
        if memory.not_carried.is_empty() || tries_left == 0 {
            memory.assert_carried();
            println!("the memory stayed under the ceiling, and {}", memory.disk);
            return;
        }
        println!("not carried, brought again: {:?}", memory.not_carried);
    }
}

/// The same when nobody answers the questions about the clients and the senders,
/// and each message waits for them. All of them are taken, later.
#[test]
#[ignore = "takes minutes, on a release build: sh scripts/check.sh burst"]
fn a_burst_that_waits_for_a_silent_nameserver_stays_within_the_memory_ceiling() {
    const SILENT: Ipv4Addr = Ipv4Addr::new(127, 0, 53, 44);
    let nameserver = std::net::UdpSocket::bind((SILENT, 53)).expect("bound");
    // The server under test reads this file, which no other test has.
    let resolv_conf = Path::new(harness::NO_RESOLV_CONF);
    let directory = resolv_conf.parent().expect("a directory");
    std::fs::create_dir_all(directory).expect("created");
    std::fs::write(resolv_conf, format!("nameserver {SILENT}\n")).expect("written");
    assert_within_the_ceiling(Clients::BehindRelays);
    std::fs::remove_dir_all(directory).expect("removed");
    nameserver.set_nonblocking(true).expect("set");
    let asked = nameserver.recv(&mut [0; 512]);
    assert!(asked.is_ok(), "the server asked nobody: {asked:?}");
}

/// The anonymous memory of a server, in bytes.
struct BurstMemory {
    before: u64,
    peak: u64,
    after: u64,
    /// Why the burst was not carried, if it was not: the memory is then not that
    /// of the burst, and may be too much all the same.
    not_carried: Vec<String>,
    disk: Disk,
}

impl BurstMemory {
    /// Too much memory is a fault of the server whatever the machine did, and is
    /// told as one. A burst that was not carried says no more than that it was not.
    #[track_caller]
    fn assert_under_the_ceiling(&self) {
        let Self { peak, .. } = self;
        assert!(
            *peak < PEAK_MEMORY_CEILING_BYTES,
            "too much memory: {peak} bytes"
        );
    }

    #[track_caller]
    fn assert_carried(&self) {
        let Self { peak, disk, .. } = self;
        let why = self.not_carried.join(", ");
        assert!(
            why.is_empty(),
            "the burst was not carried, with {peak} bytes at most: {why}; {disk}, to compare with \
             a run that was carried"
        );
    }
}

/// How long the disk took for one small write and its sync, beside the burst.
struct Disk {
    median: Duration,
    longest: Duration,
}

impl std::fmt::Display for Disk {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { median, longest } = self;
        write!(
            formatter,
            "one synced write to the same disk took {median:?}, and {longest:?} at most"
        )
    }
}

/// Runs `load`, and gives what it gives with what the disk of `directory` did
/// meanwhile.
fn with_the_disk<T>(directory: &Path, load: impl FnOnce() -> T) -> (T, Disk) {
    let path = directory.join("disk-probe");
    let (over, is_over) = std::sync::mpsc::channel::<()>();
    let watching = std::thread::spawn(move || {
        let mut file = std::fs::File::create(path).expect("created");
        let mut times = Vec::new();
        loop {
            let begun = now();
            std::io::Write::write_all(&mut file, &[0; 4096]).expect("written");
            file.sync_data().expect("synced");
            times.push(now() - begun);
            let pause = is_over.recv_timeout(Duration::from_millis(100));
            if pause != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                break;
            }
        }
        times.sort_unstable();
        Disk {
            median: times[times.len() / 2],
            longest: times[times.len() - 1],
        }
    });
    let given = load();
    drop(over);
    (given, watching.join().expect("watched"))
}

/// Brings the burst to the server `command` starts on `site`, and says when it
/// was not carried.
fn bring_the_burst(site: &Site, command: Command, clients: Clients) -> BurstMemory {
    let at = free_address();
    let desk = Desk::open(site, &listener("smtp", at));
    let mut server = site.start(command);
    server.wait_ready();
    let addresses = add_the_reference_accounts(site);
    let teams = add_the_teams(site, &addresses);
    let secret = submission::add_the_shop(site);
    if clients == Clients::BehindRelays {
        let relays: Vec<_> = (0..RELAYS)
            .map(|number| relay(number).to_string())
            .collect();
        site.administer(&["config", "set", TRUSTED_RELAYS, &relays.join(",")]);
    }
    let pid = server.pid();
    let before = anonymous_memory(pid).expect("it runs");
    let count = u64::from(BURST_PER_SECOND * BURST_SECONDS);
    let begun = now();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let is_over = AtomicBool::new(false);
    let burst = async {
        let brought_again = Arc::new(AtomicU64::new(0));
        let mut ticks = tokio::time::interval(Duration::from_secs(1) / BURST_PER_SECOND);
        // A tick that comes late does not move the next ones.
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
        let mut messages = JoinSet::new();
        for number in 0..count {
            ticks.tick().await;
            let of = if number.is_multiple_of(TO_SEVERAL_EVERY) {
                &teams
            } else {
                &addresses
            };
            let address = of[number as usize % of.len()].clone();
            let brought_again = Arc::clone(&brought_again);
            messages.spawn(async move {
                let text = text_of(number, SMALLEST << (number % (DOUBLINGS + 1)));
                while bring_from(clients, &text, at, &address).await.is_none() {
                    brought_again.fetch_add(1, Ordering::Relaxed);
                    sleep(COMES_BACK_AFTER).await;
                }
            });
        }
        let offered_in = now() - begun;
        let within = match clients {
            Clients::Peers => BURST_TAKEN_WITHIN,
            Clients::BehindRelays => BURST_WITHOUT_DNS_TAKEN_WITHIN,
        };
        let left = within.saturating_sub(offered_in);
        let taken = timeout(left, async {
            while let Some(message) = messages.join_next().await {
                message.expect("a message");
            }
        });
        let is_taken = taken.await.is_ok();
        let not_taken = messages.len();
        messages.shutdown().await;
        is_over.store(true, Ordering::Relaxed);
        let not_taken = (!is_taken)
            .then(|| format!("{not_taken} of {count} messages were not taken within {within:?}"));
        (offered_in, brought_again.load(Ordering::Relaxed), not_taken)
    };
    let load = || {
        let beside = desk.submit_until(&secret, &addresses[0], &is_over);
        let ((offered_in, brought_again, not_taken), beside) =
            runtime.block_on(async { tokio::join!(burst, beside) });
        let taken_in = now() - begun;
        let (recorded, not_copied) = match wait_for_the_copies(&server) {
            Ok(recorded) => (recorded, None),
            Err((recorded, why)) => (recorded, Some(why)),
        };
        let (beside, is_in_time) = submission::judged(&beside);
        let late = (!is_in_time).then(|| beside.clone());
        let not_carried = [not_taken, not_copied, late].into_iter().flatten();
        let not_carried: Vec<String> = not_carried.collect();
        let copied_in = now() - begun;
        (
            offered_in,
            taken_in,
            brought_again,
            recorded,
            copied_in,
            beside,
            not_carried,
        )
    };
    let ((load, peak), disk) = with_the_disk(site.root(), || with_peak_memory(pid, load));
    let (offered_in, taken_in, brought_again, recorded, copied_in, beside, mut not_carried) = load;
    let after = anonymous_memory(pid).expect("it runs");
    println!(
        "burst: {count} messages offered in {offered_in:?} and taken in {taken_in:?}, \
         {brought_again} brought again; {recorded} of them for {BURST_TEAM} accounts, which had \
         their copies after {copied_in:?}; {beside}; anonymous memory {before} bytes before, {peak} at \
         most, {after} after, for a ceiling of {PEAK_MEMORY_CEILING_BYTES}; {disk}"
    );
    let log = server.stop();
    if not_carried.is_empty() {
        let stored = log.matches("message stored").count() as u64;
        assert!(stored >= count, "{stored} stored");
        assert!(recorded >= count / TO_SEVERAL_EVERY, "{recorded} recorded");
    }
    let most = count as f64 * BROUGHT_AGAIN_AT_MOST;
    if clients == Clients::Peers && brought_again as f64 >= most {
        not_carried.push(format!("{brought_again} messages were brought again"));
    }
    BurstMemory {
        before,
        peak,
        after,
        not_carried,
        disk,
    }
}

/// Waits until `server` made the copies of every message it recorded, and says
/// how many of these peers brought. They may come after the burst, but one after the other: else
/// it says why it waits no longer.
fn wait_for_the_copies(server: &Server) -> Result<u64, (u64, String)> {
    let lines = |line: &str| server.log().matches(line).count();
    let done_now = || lines("inbound record done");
    // What is submitted beside is for an account, and has a record too.
    let of_peers = || lines("inbound record accepted");
    let accepted = || of_peers() + lines("submission queued");
    let (mut done, mut since) = (0, now());
    while done < accepted() {
        std::thread::sleep(Duration::from_millis(100));
        let before = std::mem::replace(&mut done, done_now());
        if done > before {
            since = now();
        }
        if now() - since >= harness::PATIENCE {
            let accepted = accepted();
            println!("{}", server.log());
            let why = format!("{done} of {accepted} records were done and no other one came");
            return Err((done as u64, why));
        }
    }
    Ok(of_peers() as u64)
}

#[test]
fn the_messages_of_the_burst_for_several_accounts_have_every_size() {
    let sizes = (0..u64::from(BURST_PER_SECOND * BURST_SECONDS))
        .step_by(TO_SEVERAL_EVERY as usize)
        .map(|number| number % (DOUBLINGS + 1));
    let sizes: std::collections::BTreeSet<_> = sizes.collect();
    assert_eq!(sizes.len() as u64, DOUBLINGS + 1);
}

/// Or the peers of the burst would be turned away for their address.
#[test]
fn the_peers_of_the_burst_are_as_many_as_it_takes() {
    let connections = tabellarius_types::limits::SMTP_CONNECTIONS_MAX;
    assert!(connections <= 256 * SMTP_CONNECTIONS_PER_ADDRESS_MAX);
}
