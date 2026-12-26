//! What is made of a client, and who has to come back, in whole sessions, with the
//! layers of the server that is released and a nameserver of the test. No test has a
//! socket at the addresses of these clients, and a resolver does not ask the DNS for
//! the names of the loopback: `run.sh mail` has clients of real networks.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use tabellarius_dns::{Dns, TrustAnchor};
use tabellarius_sandbox::{Program, Role, Sandbox};
use tabellarius_spam::{Connection, Greylist, KnownCorrespondents, Protection, ServerRound};
use tabellarius_store::JOURNAL_COMMIT_INTERVAL;
use tabellarius_types::limits::{
    GREYLIST_ATTEMPTS_MAX, GREYLIST_WAIT, SPAM_STANDING_SENDER_WAIT_MAX,
};

use super::judged::Told;
use super::*;
use crate::test_nameserver::{Nameserver, Reply};

/// A client whose name leads back, and one that has none.
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
pub(super) const NAMELESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 8);
/// The first reply of the greylist, and that for an account that cannot tell whom
/// it knows.
const COME_BACK: &str = "451 4.7.1 ";
const NOBODY_TOLD: &str = "451 4.3.0 ";
const USERS: [&str; 2] = ["user01@example.org", "user02@example.org"];

/// What the DNS says: `example.net` sends from both addresses, and a list has
/// `listed.example`. The names of the clients take a while, as they do on a busy
/// machine, so that whoever does not wait for them is seen.
fn zones(name: &str) -> Reply {
    if name.ends_with(".in-addr.arpa") {
        std::thread::sleep(Duration::from_millis(100));
    }
    match name {
        "7.2.0.192.in-addr.arpa" => Reply::Host("mail.example.net"),
        "mail.example.net" => Reply::Addresses(vec![SERVER]),
        "example.net" => Reply::Text("v=spf1 ip4:192.0.2.7 ip4:192.0.2.8 -all"),
        // The test entries of two services, and what they have.
        "2.0.0.127.zen.spamhaus.org" => {
            let codes = [2, 4, 10].map(|code| Ipv4Addr::new(127, 0, 0, code));
            Reply::Addresses(codes.into())
        }
        "dbltest.com.dbl.spamhaus.org" | "listed.example.dbl.spamhaus.org" => {
            Reply::Addresses(vec![Ipv4Addr::new(127, 0, 1, 2)])
        }
        _ => Reply::NoName,
    }
}

/// The DNS of a server, and the services it asks.
pub(super) struct Internet {
    nameserver: Nameserver,
    dns: Arc<Dns>,
    services: Arc<Reputation>,
    running: JoinHandle<()>,
    resolv_conf: PathBuf,
    /// What counts the lookups.
    metrics: Metrics,
    /// Tells of a change of the settings, which there is none of.
    _changes: watch::Sender<u64>,
}

impl Drop for Internet {
    fn drop(&mut self) {
        self.running.abort();
        let _ = std::fs::remove_file(&self.resolv_conf);
    }
}

impl Internet {
    /// The names it was asked for so far, once each.
    pub(super) fn asked(&self) -> std::collections::BTreeSet<String> {
        self.nameserver.asked().into_iter().collect()
    }

    /// Asked at `nameserver`, an address of the loopback.
    pub(super) async fn at(nameserver: &'static str) -> Self {
        let server = Nameserver::on(nameserver, zones);
        let file = format!("tabellarius-greylisted-{nameserver}-{}", std::process::id());
        let resolv_conf = std::env::temp_dir().join(file);
        server.name_in(&resolv_conf);
        let dns = Arc::new(Dns::new(tabellarius_dns::Settings {
            resolv_conf: resolv_conf.clone(),
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(SystemClock),
            cache_usage: Box::new(|_| ()),
        }));
        dns.check().await;
        let changes = watch::Sender::new(0);
        let metrics = Metrics::new();
        let asks = Arc::clone(&dns) as _;
        let services = services_counted(asks, changes.subscribe(), &metrics);
        let services = Arc::new(services.with_test_addresses());
        let running = tokio::spawn(Arc::clone(&services).run());
        services.test(None).await.expect("known");
        Self {
            nameserver: server,
            dns,
            services,
            running,
            resolv_conf,
            metrics,
            _changes: changes,
        }
    }

    /// The server that is released, there.
    pub(super) async fn stage(&self) -> Stage {
        self.stage_and_names().await.0
    }

    /// The same, and the names of its layers.
    async fn stage_and_names(&self) -> (Stage, Vec<&'static str>) {
        let mut names = Vec::new();
        let senders = SenderChecks::new(Arc::clone(&self.dns) as _, Arc::new(SystemClock));
        let (services, of_layers) = (Arc::clone(&self.services), senders.clone());
        let sandbox = Sandbox::new(
            Program::this_one(Role::Image),
            CancellationToken::new(),
            |_| (),
        );
        let settings = crate::settings::assemble().expect("settings").spam;
        let stage = Stage::with_directory(|store, directory| {
            let sandbox = Arc::new(sandbox);
            let layers = crate::spam::server_layers(
                of_layers,
                services,
                sandbox,
                &settings,
                || 1,
                store,
                directory,
            );
            names.extend(layers.names());
            layers
        });
        let stage = self.around(stage.await, senders);
        (stage, names)
    }

    /// One whose first layer says what a message tells it of its author, with the
    /// greylist and the Known correspondents. The greylist waits for no name: the
    /// layer of the round before does.
    pub(super) async fn told(&self) -> Stage {
        let clients = Connection::new(Arc::clone(&self.services));
        let stage = Stage::with_filter(|store| {
            protecting(store)
                .then_server(ServerRound::new().with(Told).with(clients))
                .then_server(ServerRound::new().with(Greylist::new(store)))
        });
        let senders = SenderChecks::new(Arc::clone(&self.dns) as _, Arc::new(SystemClock));
        self.around(stage.await, senders)
    }

    fn around(&self, mut stage: Stage, senders: SenderChecks) -> Stage {
        let resolver = Arc::clone(&self.dns);
        stage.clients = ClientChecks::new(Arc::clone(&self.services), resolver);
        stage.senders = senders;
        stage
    }
}

impl Stage {
    /// Writes what the greylist is to remember.
    pub(super) async fn remember(&self) {
        sleep(JOURNAL_COMMIT_INTERVAL).await;
        self.store.commit_due_journals().await.expect("committed");
    }

    /// How many messages each of the two accounts has.
    async fn copies(&self) -> [usize; 2] {
        self.fan_out().await;
        let (first, second) = (self.stored(self.account), self.stored(self.other));
        [first.await.len(), second.await.len()]
    }

    /// The greylist as the metrics show it.
    pub(super) fn assert_greylist(&self, expected: &[(&str, u32)]) {
        let metrics = self.metrics.exposed();
        let shown = metrics.lines();
        let mut shown: Vec<_> = shown
            .filter(|line| line.starts_with("tabellarius_greylist_total{"))
            .collect();
        shown.sort_unstable();
        let expected = expected.iter().map(|(client, count)| {
            format!("tabellarius_greylist_total{{client=\"{client}\"}} {count}")
        });
        let mut expected: Vec<_> = expected.collect();
        expected.sort_unstable();
        assert_eq!(shown, expected);
    }
}

/// A session of `client` with the server, once it is greeted.
pub(super) async fn session_of(
    smtp: &Smtp,
    client: tabellarius_types::peer::Peer,
) -> (Peer, JoinHandle<()>) {
    let (stream, served) = tokio::io::duplex(1 << 12);
    let (goodbye, cut) = (CancellationToken::new(), CancellationToken::new());
    let server = Arc::clone(&smtp.server);
    let session = tokio::spawn(serve(served, client, server, goodbye, cut));
    let mut peer = Peer(BufReader::new(Box::new(stream)));
    assert_starts(&peer.reply().await, "220 ");
    (peer, session)
}

/// The reply to `text` for `recipients`, from `client`.
async fn send(smtp: &Smtp, client: Ipv4Addr, recipients: &[&str], text: &str) -> String {
    let client = tabellarius_types::peer::Peer::direct(client.into());
    let (mut peer, session) = session_of(smtp, client).await;
    peer.begin_for(recipients).await;
    let reply = peer.say(&whole(text)).await;
    assert_starts(&peer.say("QUIT\r\n").await, "221 ");
    session.await.expect("ended");
    reply
}

#[track_caller]
pub(super) fn assert_starts(reply: &str, expected: &str) {
    assert!(reply.starts_with(expected), "{expected}: {reply}");
}

const FROM_THERE: &str = "From: codes@example.net\r\nSubject: Your code\r\n\r\n123456\r\n";
pub(super) const FROM_ELSEWHERE: &str =
    "From: a@example.com\r\nSubject: Hello\r\n\r\nThe text.\r\n";

/// Nobody can wait minutes for the code of a sign-up. The name of the client leads
/// back, and its domain says that it sends from there.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_from_a_sender_nobody_knows_comes_at_once() {
    let internet = Internet::at("127.0.53.46").await;
    for way in WAYS {
        let stage = internet.stage().await;
        let smtp = stage.smtp(PATIENCE);
        let reply = send(&smtp, SERVER, way.recipients(), FROM_THERE).await;
        assert_starts(&reply, "250 ");
        stage.assert_stored(way, 1).await;
        stage.assert_greylist(&[]);
        drop(smtp);
        stage.close().await;
    }
}

/// The same author from a client that looks like no server: it waits once, and
/// for no message after that.
#[tokio::test(flavor = "multi_thread")]
async fn a_suspicious_client_is_taken_once_it_came_back() {
    let internet = Internet::at("127.0.53.47").await;
    for way in WAYS {
        let stage = internet.stage().await;
        let smtp = stage.smtp(PATIENCE);
        let try_again = async || send(&smtp, NAMELESS, way.recipients(), FROM_THERE).await;
        assert_starts(&try_again().await, COME_BACK);
        stage.remember().await;
        // Soon again does not have it wait longer.
        stage.elapse(GREYLIST_WAIT / 2);
        assert_starts(&try_again().await, COME_BACK);
        stage.remember().await;
        stage.assert_nothing_was_written().await;
        assert_eq!(stage.rejections().await, []);

        stage.elapse(GREYLIST_WAIT / 2);
        assert_starts(&try_again().await, "250 ");
        stage.assert_stored(way, 1).await;
        stage.remember().await;
        let other = send(&smtp, NAMELESS, way.recipients(), FROM_ELSEWHERE).await;
        assert_starts(&other, "250 ");
        stage.assert_stored(way, 2).await;
        stage.assert_greylist(&[("has_to_wait", 2), ("waited", 1), ("known", 1)]);
        stage.assert_shown("tabellarius_spam_verdicts_total{decision=\"deferred\"} 2");
        drop(smtp);
        stage.close().await;
    }
}

/// A sender that was put off for several recipients tries again for all of them,
/// in one transaction or in one for each.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_for_several_is_there_once_for_each_whoever_waited() {
    let internet = Internet::at("127.0.53.48").await;
    let [one, other] = USERS;
    for (first, again) in [
        // Whole, as most do.
        (vec![one, other], vec![vec![one, other]]),
        (vec![one, other], vec![vec![one], vec![other]]),
        // One recipient was put off alone, and the other has not waited.
        (vec![one], vec![vec![one, other]]),
    ] {
        let stage = internet.stage().await;
        let smtp = stage.smtp(PATIENCE);
        let reply = send(&smtp, NAMELESS, &first, FROM_THERE).await;
        assert_starts(&reply, COME_BACK);
        stage.assert_nothing_was_written().await;
        stage.remember().await;
        stage.elapse(GREYLIST_WAIT);
        // Whether what the first of them left is written yet or not.
        for recipients in &again {
            let reply = send(&smtp, NAMELESS, recipients, FROM_THERE).await;
            assert_starts(&reply, "250 ");
        }
        assert_eq!(stage.copies().await, [1, 1], "{first:?} {again:?}");
        drop(smtp);
        stage.close().await;
    }
}

/// The greylist and an account that cannot say whom it knows: a message has one
/// of the two replies, and the time of one is not lost to the other.
#[tokio::test(flavor = "multi_thread")]
async fn neither_of_two_waits_starts_the_other_again() {
    let internet = Internet::at("127.0.53.49").await;
    let text = |proof| {
        format!("From: friend@example.net\r\nX-Proof: {proof}\r\nSubject: points 7\r\n\r\nHi\r\n")
    };
    // The account is asked for a proven author alone, and only who is not proved
    // has to come back while it is silent.
    let (forged, aligned) = (text("forged"), text("aligned"));
    for is_greylisted_first in [true, false] {
        let stage = internet.told().await;
        let broken = stage.store.tamper(
            DatabaseName::Account(stage.account),
            "ALTER TABLE contact_addresses RENAME TO elsewhere",
        );
        broken.await.expect("altered");
        let smtp = stage.smtp(PATIENCE);
        let try_again = async |text: &str| {
            let reply = send(&smtp, NAMELESS, &USERS[..1], text).await;
            stage.remember().await;
            reply
        };
        if is_greylisted_first {
            assert_starts(&try_again(&forged).await, COME_BACK);
            stage.elapse(GREYLIST_WAIT);
            assert_starts(&try_again(&aligned).await, NOBODY_TOLD);
        } else {
            assert_starts(&try_again(&aligned).await, NOBODY_TOLD);
            assert_starts(&try_again(&forged).await, COME_BACK);
        }
        // Whatever it is told in between, each wait is over at its time.
        stage.elapse(SPAM_STANDING_SENDER_WAIT_MAX / 2);
        assert_starts(&try_again(&aligned).await, NOBODY_TOLD);
        stage.elapse(SPAM_STANDING_SENDER_WAIT_MAX / 2);
        stage.assert_nothing_was_written().await;
        assert_starts(&try_again(&aligned).await, "250 ");
        // It was the message that waited, and its client is known from now on.
        assert_starts(&try_again(&forged).await, "250 ");
        assert_eq!(stage.copies().await, [2, 0]);
        stage.assert_shown("tabellarius_greylist_total{client=\"has_to_wait\"} 1");
        stage.assert_shown("tabellarius_greylist_total{client=\"known\"} 1");
        drop(smtp);
        stage.close().await;
    }
}

/// The address of the client and the domains of the author and of the sender, each
/// asked about once.
#[tokio::test(flavor = "multi_thread")]
async fn each_lookup_about_a_message_is_counted() {
    let internet = Internet::at("127.0.53.52").await;
    let stage = internet.stage().await;
    let smtp = stage.smtp(PATIENCE);
    let lookups = || {
        let metrics = internet.metrics.exposed();
        let lines = metrics.lines();
        let mut lines: Vec<_> = lines
            .filter_map(|line| line.strip_prefix("tabellarius_reputation_answers_total"))
            .map(str::to_owned)
            .collect();
        lines.sort_unstable();
        lines
    };
    assert_eq!(lookups(), Vec::<String>::new());
    let text = "From: a@listed.example\r\nSubject: Hello\r\n\r\nThe text.\r\n";
    let reply = send(&smtp, SERVER, &USERS[..1], text).await;
    assert_starts(&reply, "250 ");
    let expected = [
        "{service=\"spamhaus-dbl\",answer=\"listed\"} 1",
        "{service=\"spamhaus-dbl\",answer=\"not_listed\"} 1",
        "{service=\"spamhaus-zen\",answer=\"not_listed\"} 1",
    ];
    assert_eq!(lookups(), expected);
    drop(smtp);
    stage.close().await;
}

/// A Trusted relay tries again for whoever wrote.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_behind_a_relay_does_not_wait() {
    let internet = Internet::at("127.0.53.50").await;
    let stage = internet.stage().await;
    let smtp = stage.smtp(PATIENCE);
    let relay = IpAddr::from([192, 0, 2, 25]);
    let relays = TrustedRelays::parse(&relay.to_string()).expect("a list");
    let (mut peer, session) = session_of(&smtp, relays.peer(relay)).await;
    assert_starts(&peer.say("EHLO relay.example.net\r\n").await, "250 ");
    let [user, _] = USERS;
    for command in [
        format!("XFORWARD ADDR={NAMELESS} HELO=a\r\n"),
        "MAIL FROM:<sender@example.net>\r\n".to_owned(),
        format!("RCPT TO:<{user}>\r\n"),
    ] {
        assert_starts(&peer.say(&command).await, "250 ");
    }
    assert_starts(&peer.say("DATA\r\n").await, "354 ");
    assert_starts(&peer.say(&whole(FROM_ELSEWHERE)).await, "250 ");
    let messages = stage.messages(stage.account).await;
    let [(message, _)] = &messages[..] else {
        panic!("{} messages", messages.len());
    };
    assert_eq!(message.client.address, Some(IpAddr::V4(NAMELESS)));
    stage.assert_greylist(&[]);
    assert_starts(&peer.say("QUIT\r\n").await, "221 ");
    session.await.expect("ended");
    drop(smtp);
    stage.close().await;
}

/// To forget a sender that waits would have it wait for ever.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_waits_once_the_table_is_full_and_it_is_counted() {
    let internet = Internet::at("127.0.53.51").await;
    let stage = internet.stage().await;
    let now = SystemClock.now_unix_ms();
    // Twice as many, for no part of it to have room.
    let rows = 2 * GREYLIST_ATTEMPTS_MAX;
    let filled = stage.store.tamper(
        DatabaseName::Global,
        format!(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows})
             INSERT INTO spam_greylist (name, at, network)
             SELECT randomblob(16), {now}, randomblob(16) FROM n"
        ),
    );
    filled.await.expect("filled");
    let smtp = stage.smtp(PATIENCE);
    let reply = send(&smtp, NAMELESS, &USERS[..1], FROM_THERE).await;
    assert_starts(&reply, "250 ");
    stage.assert_greylist(&[("no_room", 1)]);
    drop(smtp);
    stage.close().await;
}

/// The guide of the Operator says of each layer that `explain` may show what it does,
/// and what a message goes without it.
#[tokio::test]
async fn the_guide_names_every_layer() {
    const GUIDE: &str = include_str!("../../../../../docs/operations/interim-host.md");
    let (_stage, names) = Internet::at("127.0.53.65").await.stage_and_names().await;
    assert!(!names.is_empty());
    let (_, section) = GUIDE.split_once("\n### Spam\n\n").expect("a section");
    let (section, _) = section.split_once("\n### ").expect("another section");
    let (first, _) = section.split_once('\n').expect("a paragraph");
    let names = names.into_iter().chain([KnownCorrespondents::NAME]);
    let names: BTreeSet<_> = names.collect();
    for name in &names {
        assert!(first.contains(&format!("`{name}`")), "{name}");
    }
    let rows = section.lines().filter_map(|line| line.strip_prefix("| `"));
    let rows = rows.filter_map(|row| Some(row.split_once('`')?.0));
    assert_eq!(rows.collect::<BTreeSet<_>>(), names);
}
