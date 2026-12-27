//! What the spam filter decides, over real sockets, with layers written here:
//! that of the server that is released gives no points. The Known correspondents
//! of the server are protected.

use tabellarius_sandbox::{Answer, HASH_VERSION, Program, REPLY_BYTES, Sandbox, Unknown};
use tabellarius_spam::{
    AlignedBy, AuthorProof, Cause, Compute, Decision, HardSignal, Logged, LoggedRejection, Mail,
    Pictures, RefusalReason, RejectionQuery, Score, ServerFindings, ServerLayer, ServerReport,
    ServerRound, Standing, VerdictRecord,
};
use tabellarius_store::{JOURNAL_COMMIT_INTERVAL, JudgedMessage, WhichMessage};
use tabellarius_types::ManualClock;
use tabellarius_types::limits::{
    REJECTION_LOG_TIME_MAX, REJECTIONS_PER_NETWORK_PER_HOUR, SANDBOX_MESSAGE_TIME_MAX,
};

use super::*;

/// Finds what the subject of a message says, and what `X-Proof` says of its
/// author.
pub(super) struct Told;

impl ServerLayer for Told {
    const NAME: &'static str = "told";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let text = String::from_utf8_lossy(mail.bytes());
        let of_subject = text.lines().find_map(|line| line.strip_prefix("Subject: "));
        let subject = of_subject.unwrap_or_default();
        let report = match text.lines().find_map(|line| line.strip_prefix("X-Proof: ")) {
            Some("aligned") => ServerReport::new().author_proof(ALIGNED),
            Some("forged") => ServerReport::new().author_proof(AuthorProof::NotAligned),
            _ => ServerReport::new(),
        };
        Ok(match subject.strip_prefix("points ") {
            Some(points) => {
                let points = Score::points(points.parse().expect("a number"));
                report.signal("points", points, Some("the subject"))
            }
            None if subject == "malicious" => report.refuse(HardSignal::MaliciousHash, None),
            None if subject == "later" => report.defer("first-contact", None),
            None => report,
        })
    }
}

/// Fails for every message.
struct Broken;

impl ServerLayer for Broken {
    const NAME: &'static str = "broken";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        panic!("a broken layer")
    }
}

/// Never answers.
struct Silent<const MILLIS: u64>;

impl<const MILLIS: u64> ServerLayer for Silent<MILLIS> {
    const NAME: &'static str = "silent";
    const TIME: Duration = Duration::from_millis(MILLIS);

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        std::future::pending().await
    }
}

const ALIGNED: AuthorProof = AuthorProof::Aligned(AlignedBy::SpfAndDkim);

pub(super) fn told() -> Layers {
    Layers::none().then_server(ServerRound::new().with(Told))
}

/// Its Message-ID tells it from those with another subject.
pub(super) fn text(subject: &str) -> String {
    format!(
        "Message-ID: <{}>\r\nSubject: {subject}\r\n\r\nThe text.\r\n",
        message_id(subject)
    )
}

fn message_id(subject: &str) -> String {
    format!("{}@example.net", subject.replace(' ', "-"))
}

impl Stage {
    /// The message [`text`] makes of `subject`, as `account` has it, with its
    /// verdict.
    async fn judged(&self, account: AccountId, subject: &str) -> (JudgedMessage, VerdictRecord) {
        let which = WhichMessage::Identifier(message_id(subject));
        let found = self.store.judged_messages(account, which).await;
        let [message] = &found.expect("read")[..] else {
            panic!("one message");
        };
        let verdict = message.verdict.as_ref().expect("it was judged");
        let verdict = VerdictRecord::from_bytes(verdict).expect("of this build");
        (message.clone(), verdict)
    }

    pub(super) async fn rejections(&self) -> Vec<LoggedRejection> {
        sleep(JOURNAL_COMMIT_INTERVAL).await;
        self.store.commit_due_journals().await.expect("committed");
        let page = tabellarius_spam::rejections(&self.store, RejectionQuery::default(), None);
        page.await.expect("read").rejections
    }

    /// Nothing of a message is left in the data directory: neither a blob nor
    /// a record.
    pub(super) async fn assert_nothing_was_written(&self) {
        for account in [self.account, self.other] {
            assert_eq!(self.stored(account).await, Vec::<String>::new());
        }
        let flows = self.store.owned_flows::<FanOut>(None).await.expect("read");
        assert!(flows.is_empty());
        let mut directories = vec![self.root.join("data")];
        while let Some(directory) = directories.pop() {
            let is_of_blobs = directory
                .components()
                .any(|part| part.as_os_str() == "blobs");
            for entry in std::fs::read_dir(directory).expect("listed") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    directories.push(path);
                } else {
                    assert!(!is_of_blobs, "{}", path.display());
                }
            }
        }
    }
}

/// What the account commits when it sends a message is what the filter goes by
/// when the answer comes.
#[tokio::test]
async fn the_answer_of_whom_a_user_wrote_to_is_never_lost_to_its_score() {
    for way in WAYS {
        let stage = Stage::with_filter(|store| {
            protecting(store).then_server(ServerRound::new().with(Told))
        })
        .await;
        stage.writes_to("friend@example.net").await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let from = |author: &str, proof: &str, subject: &str| {
            whole(&format!(
                "From: {author}\r\nX-Proof: {proof}\r\n{}",
                text(subject)
            ))
        };
        for (author, proof, reply) in [
            ("friend@example.net", "forged", "550 5.7.1 "),
            ("stranger@example.net", "aligned", "550 5.7.1 "),
            ("Friend@Example.net", "aligned", "250 "),
        ] {
            let mut peer = Peer::ready_to_send(listening.at, way).await;
            let answer = peer.say(&from(author, proof, "points 40")).await;
            assert!(answer.starts_with(reply), "{author} {proof}: {answer}");
        }
        // Below the score that refuses, the proof decides alone.
        for (proof, subject) in [("forged", "points 7"), ("none", "points 8")] {
            let mut peer = Peer::ready_to_send(listening.at, way).await;
            let answer = peer.say(&from("friend@example.net", proof, subject)).await;
            assert!(answer.starts_with("250 "), "{proof}: {answer}");
        }
        stage.assert_stored(way, 3).await;
        for account in stage.accounts(way) {
            for (subject, proof, mailbox) in [
                ("points 40", ALIGNED, "Inbox"),
                ("points 7", AuthorProof::NotAligned, "Junk"),
                ("points 8", AuthorProof::Undetermined, "Junk"),
            ] {
                let (message, verdict) = stage.judged(account, subject).await;
                let (mailbox, standing) = if account == stage.account {
                    (mailbox, Standing::Known(proof))
                } else {
                    ("Junk", Standing::NotKnown)
                };
                let place = message.places[0].0.as_str();
                assert_eq!(place, mailbox, "{way:?} {subject}");
                assert_eq!(verdict.standing, Some(standing));
            }
        }
        listening.stop().await;
        stage.close().await;
    }
}

/// A refusal would have the server of a friend give the message up: it is told
/// to come again, and the text is not told why.
#[tokio::test]
async fn the_mail_of_a_proven_author_comes_again_when_the_books_cannot_be_read() {
    let stage =
        Stage::with_filter(|store| protecting(store).then_server(ServerRound::new().with(Told)))
            .await;
    let of_the_user = DatabaseName::Account(stage.account);
    let damage = "ALTER TABLE contact_addresses RENAME TO away";
    let damaged = stage.store.tamper(of_the_user, damage).await;
    damaged.expect("altered");
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mail = text("points 7");
    let mail = whole(&format!(
        "From: friend@example.net\r\nX-Proof: aligned\r\n{mail}"
    ));
    let mut peer = Peer::ready_to_send(listening.at, Way::OneAccount).await;
    let reply = peer.say(&mail).await;
    assert!(reply.starts_with("451 4.3.0 "), "{reply}");
    stage.assert_nothing_was_written().await;
    drop(peer);
    listening.stop().await;
    stage.close().await;
}

/// A forged sender that asked for every report has none: the listener stands
/// for its mail server, which hears of nothing.
#[tokio::test]
async fn a_message_above_the_refusal_threshold_is_refused_and_nobody_is_written_to() {
    for way in WAYS {
        let stage = Stage::judged_by(told()).await;
        let victim = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let port = victim.local_addr().expect("an address").port();
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::connect(listening.at).await;
        assert!(peer.reply().await.starts_with("220 "));
        let sender = format!("victim.{port}@[127.0.0.1]");
        let recipients = way.recipients().iter();
        let recipients = recipients.map(|to| format!("RCPT TO:<{to}> NOTIFY=SUCCESS,FAILURE\r\n"));
        for command in [
            "EHLO client.example.net\r\n".to_owned(),
            format!("MAIL FROM:<{sender}>\r\n"),
        ]
        .into_iter()
        .chain(recipients)
        {
            let reply = peer.say(&command).await;
            assert!(reply.starts_with("250 "), "{command}: {reply}");
        }
        assert!(peer.say("DATA\r\n").await.starts_with("354 "));
        let reply = peer.say(&whole(&text("points 15"))).await;
        assert!(reply.starts_with("550 5.7.1 "), "{reply}");
        for secret in ["15", "points", "told"] {
            assert!(!reply.contains(secret), "{reply}");
        }
        stage.assert_nothing_was_written().await;

        let rejections = stage.rejections().await;
        let [rejection] = &rejections[..] else {
            panic!("{rejections:?}");
        };
        assert_eq!(rejection.reason, RefusalReason::ScoreTooHigh.code());
        let Logged::One(details) = &rejection.of else {
            panic!("{rejection:?}");
        };
        assert_eq!(details.sender.as_deref(), Some(&*sender));
        assert_eq!(details.recipients, way.recipients());
        assert_eq!(details.score, Score::points(15));
        assert_eq!(details.signals.len(), 1);
        let client = details.client.as_deref().expect("a pseudonym");
        assert_eq!(client, stage.pseudonyms().of(Kind::Peer, "127.0.0.1"));
        assert!(!client.contains("127.0.0.1"), "{client}");

        stage.assert_shown("tabellarius_spam_verdicts_total{decision=\"refused\"} 1");
        stage.assert_shown("tabellarius_smtp_events_total{event=\"message_refused\"} 1");
        // One point less goes to Junk.
        peer.begin(way).await;
        let reply = peer.say(&whole(&text("points 14"))).await;
        assert!(reply.starts_with("250 "), "{reply}");
        stage.fan_out().await;
        let called = timeout(Duration::from_millis(100), victim.accept()).await;
        assert!(called.is_err(), "the server wrote to the sender");
        drop(peer);
        listening.stop().await;
        stage.close().await;
    }
}

/// The message is judged by the others, and each account has it with the same
/// findings, also from a record.
#[tokio::test]
async fn a_layer_that_panics_or_is_late_leaves_the_others_to_decide() {
    for way in WAYS {
        let round = ServerRound::new()
            .with(Broken)
            .with(Silent::<50>)
            .with(Told);
        let stage = Stage::judged_by(Layers::none().then_server(round)).await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        let reply = peer.say(&whole(&text("points 7"))).await;
        assert!(reply.starts_with("250 "), "{reply}");
        stage.assert_stored(way, 1).await;
        for account in stage.accounts(way) {
            let (message, verdict) = stage.judged(account, "points 7").await;
            let places: Vec<_> = message
                .places
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            assert_eq!(places, ["Junk"], "{way:?}");
            assert_eq!(verdict.decision, Decision::Junk);
            assert_eq!(verdict.score, Score::points(7));
            let layers = verdict.layers.iter();
            let layers: Vec<_> = layers
                .map(|layer| (&*layer.name, layer.not_evaluated.as_deref()))
                .collect();
            let expected = [
                ("broken", Some(Cause::Panicked.name())),
                ("silent", Some(Cause::Late.name())),
                ("told", None),
            ];
            assert_eq!(layers, expected);
        }
        for (layer, cause) in [("broken", Cause::Panicked), ("silent", Cause::Late)] {
            let cause = cause.name();
            stage.assert_shown(&format!(
                "tabellarius_spam_layer_failures_total{{layer=\"{layer}\",cause=\"{cause}\"}} 1"
            ));
        }
        let copies = stage.accounts(way).len();
        stage.assert_shown(&format!(
            "tabellarius_spam_verdicts_total{{decision=\"junk\"}} {copies}"
        ));
        listening.stop().await;
        stage.close().await;
    }
}

/// What reports a wrong refusal must get through.
#[tokio::test]
async fn a_message_to_a_reserved_address_goes_to_junk_in_the_place_of_a_refusal() {
    let stage = Stage::judged_by(told()).await;
    let domain = user().domain().clone();
    let set = stage
        .directory
        .set_postmaster(&stage.store, system(), 0, domain, user());
    set.await.expect("set");
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    for (subject, reason) in [
        ("malicious", RefusalReason::Hard(HardSignal::MaliciousHash)),
        ("points 99", RefusalReason::ScoreTooHigh),
    ] {
        let mut peer = Peer::connect(listening.at).await;
        assert!(peer.reply().await.starts_with("220 "));
        peer.begin_for(&["abuse@example.org"]).await;
        let reply = peer.say(&whole(&text(subject))).await;
        assert!(reply.starts_with("250 "), "{reply}");
        // The same message is refused to anybody else.
        peer.begin(Way::OneAccount).await;
        let reply = peer.say(&whole(&text(subject))).await;
        assert!(reply.starts_with("550 5.7.1 "), "{reply}");

        let (message, verdict) = stage.judged(stage.account, subject).await;
        assert_eq!(message.places[0].0.as_str(), "Junk");
        let withheld = verdict.withheld.expect("a refusal");
        assert_eq!(withheld.reason, reason.code());
    }
    listening.stop().await;
    stage.close().await;
}

/// No row of the rejection log, and no error: it comes back.
#[tokio::test]
async fn a_message_that_is_deferred_is_to_come_again_and_is_no_refusal() {
    let (captured, _guard) = capture();
    for way in WAYS {
        let stage = Stage::judged_by(told()).await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        let reply = peer.say(&whole(&text("later"))).await;
        assert!(reply.starts_with("451 4.7.1 "), "{reply}");
        assert!(!reply.contains("contact"), "{reply}");
        stage.assert_nothing_was_written().await;
        assert_eq!(stage.rejections().await, []);
        stage.assert_shown("tabellarius_spam_verdicts_total{decision=\"deferred\"} 1");
        stage.assert_shown("tabellarius_smtp_events_total{event=\"message_deferred\"} 1");
        // The session goes on.
        peer.begin(way).await;
        let reply = peer.say(&whole(&text("points 1"))).await;
        assert!(reply.starts_with("250 "), "{reply}");
        drop(peer);
        listening.stop().await;
        stage.close().await;
    }
    let logged = captured.text();
    assert!(!logged.contains("ERROR"), "{logged}");
    // It was judged.
    assert!(!logged.contains(PUT_OFF), "{logged}");
}

/// What the log says of a message that a layer had to judge and did not.
const PUT_OFF: &str = "a message is put off that a spam layer did not judge";

/// Has to judge every message, and never does.
struct Guarding<const PANICS: bool>;

impl<const PANICS: bool> ServerLayer for Guarding<PANICS> {
    const NAME: &'static str = if PANICS { "guards" } else { "waits" };
    const TIME: Duration = Duration::from_millis(50);
    const MUST_JUDGE: bool = true;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        assert!(!PANICS, "on purpose");
        std::future::pending().await
    }
}

/// Nothing is kept of such a message. The operator finds whose it is by its id, which the
/// line of its end has beside the peer.
#[tokio::test]
async fn the_log_names_a_message_that_is_put_off_unjudged() {
    const GUIDE: &str = include_str!("../../../../../docs/operations/interim-host.md");
    assert!(GUIDE.contains(&format!("`{PUT_OFF}`")));
    let (captured, _guard) = capture();
    for way in WAYS {
        let round = ServerRound::new()
            .with(Guarding::<true>)
            .with(Guarding::<false>)
            .with(Broken);
        let stage = Stage::judged_by(Layers::none().then_server(round)).await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        let read = captured.text().len();
        let reply = peer.say(&whole(&text("points 1"))).await;
        assert!(reply.starts_with("451 4.7.1 "), "{reply}");
        let logged = captured.text().split_off(read);
        let line = |what: &str| {
            let mut lines = logged.lines().filter(|line| line.contains(what));
            let line = lines.next().unwrap_or_else(|| panic!("{what}: {logged}"));
            assert_eq!(lines.next(), None);
            line
        };
        let id = |line: &str| {
            let (_, id) = line.split_once(" id=").expect("an id");
            id.split(' ').next().expect("a word").to_owned()
        };
        let put_off = line(PUT_OFF);
        // The third one need not judge it.
        let layers = "layers=\"guards (panicked), waits (late)\"";
        assert!(put_off.contains(layers), "{put_off}");
        assert_eq!(id(put_off), id(line("message refused")));
        drop(peer);
        listening.stop().await;
        stage.close().await;
    }
}

/// The rows of the hour before midnight are of one day, whenever they are
/// written: a network has one share of them, and a client one name.
#[tokio::test]
async fn midnight_gives_a_network_no_second_share_of_an_hour() {
    use tabellarius_types::clock::DAY_MS;
    let stage = Stage::judged_by(told()).await;
    let midnight = (SystemClock.now_unix_ms() / DAY_MS) * DAY_MS;
    let share = REJECTIONS_PER_NETWORK_PER_HOUR;
    let clock = Arc::new(ManualClock::new(midnight - 1));
    let pseudonyms = Arc::new(Pseudonyms::new(clock.clone()));
    pseudonyms.use_store(&stage.store);
    let log = crate::spam::RejectionLog {
        pseudonyms: Arc::clone(&pseudonyms),
        metrics: Arc::clone(&stage.metrics),
    };
    let client = OriginalClient {
        address: Some("192.0.2.10".parse().expect("an address")),
        ..OriginalClient::default()
    };
    let name = pseudonyms.of(Kind::Peer, "192.0.2.10");
    for place in 0..share + 3 {
        if place == share / 2 {
            clock.elapse(Duration::from_secs(1));
            assert_ne!(pseudonyms.of(Kind::Peer, "192.0.2.10"), name);
        }
        let envelope = tabellarius_spam::Envelope {
            client: client.clone(),
            received_at_unix_ms: midnight - 1,
            ..tabellarius_spam::Envelope::default()
        };
        let refused = tabellarius_delivery::Refused {
            reason: RefusalReason::ScoreTooHigh,
            findings: Arc::default(),
            envelope: Arc::new(envelope),
        };
        log.note(&stage.store, "id", &refused).await;
    }
    let rejections = stage.rejections().await;
    let names = rejections.iter().filter_map(|row| match &row.of {
        Logged::One(details) => details.client.clone(),
        _ => None,
    });
    assert_eq!(names.collect::<Vec<_>>(), vec![name; share as usize]);
    let others = rejections.last().expect("rows");
    assert_eq!((&others.of, others.count), (&Logged::Others, 3));
    stage.close().await;
}

/// An IPv6 client has as many addresses as it likes, all in one /64.
#[tokio::test]
async fn the_addresses_of_one_network_share_its_rows() {
    let stage = Stage::judged_by(told()).await;
    let log = crate::spam::RejectionLog {
        pseudonyms: stage.pseudonyms(),
        metrics: Arc::clone(&stage.metrics),
    };
    let received_at_unix_ms = SystemClock.now_unix_ms();
    let share = REJECTIONS_PER_NETWORK_PER_HOUR;
    let of_one = (0..share + 2).map(|host| format!("2001:db8::{host:x}"));
    let of_another = ["2001:db8:0:1::1".to_owned()];
    for address in of_one.chain(of_another) {
        let address = address.parse().expect("an address");
        let envelope = tabellarius_spam::Envelope {
            client: OriginalClient {
                address: Some(address),
                ..OriginalClient::default()
            },
            received_at_unix_ms,
            ..tabellarius_spam::Envelope::default()
        };
        let refused = tabellarius_delivery::Refused {
            reason: RefusalReason::ScoreTooHigh,
            findings: Arc::default(),
            envelope: Arc::new(envelope),
        };
        log.note(&stage.store, "id", &refused).await;
    }
    let rejections = stage.rejections().await;
    let (counts, rows): (Vec<_>, Vec<_>) =
        rejections.iter().partition(|row| row.of == Logged::Others);
    assert_eq!(rows.len(), share as usize + 1);
    assert_eq!(counts.iter().map(|row| row.count).sum::<u64>(), 2);
    stage.close().await;
}

/// The log is written by a disk that does not answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejection_log_that_hangs_does_not_keep_the_sender_waiting() {
    let stage = Stage::judged_by(told()).await;
    let (hung, is_hung) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let rows = tabellarius_store::JournalRows::new::<tabellarius_spam::SpamFamily>(
        "spam_rejections",
        move |_| {
            let _ = hung.send(());
            let _ = released.recv();
            Ok(())
        },
    );
    let store = Arc::clone(&stage.store);
    let hanging = tokio::spawn(async move {
        let handed_over = store.journal(DatabaseName::Global, rows).await;
        handed_over.expect("handed over");
        sleep(JOURNAL_COMMIT_INTERVAL).await;
        store.commit_due_journals().await.expect("committed");
    });
    is_hung.await.expect("the log hangs");
    // The next row asks for a commit, which waits for that one.
    sleep(JOURNAL_COMMIT_INTERVAL).await;
    let deliveries = stage.deliveries();
    let text = text("points 20");
    let message = stage.message(vec![stage.account], text.as_bytes()).await;
    let began = sleep(Duration::ZERO).deadline();
    let answer = timeout(2 * REJECTION_LOG_TIME_MAX, deliveries.store(message)).await;
    let refused = Outcome::Rejected(RefusalReason::ScoreTooHigh);
    assert_eq!(answer.expect("in time"), refused);
    let waited = sleep(Duration::ZERO).deadline() - began;
    assert!(waited >= REJECTION_LOG_TIME_MAX, "it hung: {waited:?}");
    release.send(()).expect("it waits");
    hanging.await.expect("no panic");
    drop(deliveries);
    stage.close().await;
}

/// The peer may have had the answer or not: it is stored once, and never twice
/// by the server.
#[tokio::test]
async fn a_peer_that_leaves_while_its_message_is_judged_loses_nothing() {
    for way in WAYS {
        let round = ServerRound::new().with(Told).with(Silent::<300>);
        let stage = Stage::judged_by(Layers::none().then_server(round)).await;
        for (subject, stored) in [("points 1", 1), ("points 15", 1)] {
            let smtp = stage.smtp(PATIENCE);
            let listening = Listening::start(Arc::clone(&smtp)).await;
            let mut peer = Peer::ready_to_send(listening.at, way).await;
            peer.send(&whole(&text(subject))).await;
            let mut under_way = smtp.deliveries.under_way.subscribe();
            let are_there = under_way.wait_for(|count| *count == 1);
            soon("1 deliveries", are_there).await.expect("one");
            drop(peer);
            let are_there = under_way.wait_for(|count| *count == 0);
            soon("0 deliveries", are_there).await.expect("over");
            drop((under_way, smtp));
            stage.assert_stored(way, stored).await;
            listening.stop().await;
        }
        assert_eq!(stage.rejections().await.len(), 1);
        stage.close().await;
    }
}

#[tokio::test]
async fn a_refusal_that_cannot_be_logged_is_a_refusal_and_says_so_in_the_logs() {
    let (captured, _guard) = capture();
    let stage = Stage::judged_by(told()).await;
    let deliveries = stage.deliveries();
    let full = stage
        .store
        .tamper(DatabaseName::Global, "DROP TABLE spam_rejections");
    full.await.expect("altered");
    let refused = Outcome::Rejected(RefusalReason::ScoreTooHigh);
    let text = text("points 20");
    for _ in 0..2 {
        let message = stage.message(vec![stage.account], text.as_bytes());
        assert_eq!(deliveries.store(message.await).await, refused);
        sleep(JOURNAL_COMMIT_INTERVAL).await;
    }
    let failures = stage.store.journal_failures(DatabaseName::Global);
    let failures = failures.expect("open");
    let is_told = captured.text().contains("not in the rejection log");
    assert!(is_told || failures.count > 0, "{failures:?}");
    drop(deliveries);
    stage.close().await;
}

/// The peer keeps the message, and sends it to the server that starts next.
#[tokio::test]
async fn a_message_being_judged_at_a_stop_is_given_up_and_never_stored() {
    for way in WAYS {
        // A busy machine answers late now and then, and a server that waits for the
        // layer each time.
        let mut is_given_up = false;
        for _ in 0..4 {
            is_given_up = is_given_up_before_its_layer(way).await;
            if is_given_up {
                break;
            }
        }
        assert!(is_given_up, "{way:?}");
    }
}

/// Whether the peer of a message on its `way`, which a silent layer judges at a
/// stop, has its answer before that layer is given up. The message is stored in no
/// case.
async fn is_given_up_before_its_layer(way: Way) -> bool {
    let stage =
        Stage::judged_by(Layers::none().then_server(ServerRound::new().with(Silent::<4_000>)))
            .await;
    let smtp = stage.smtp(Duration::ZERO);
    let listening = Listening::start(Arc::clone(&smtp)).await;
    let mut peer = Peer::ready_to_send(listening.at, way).await;
    peer.send(&whole(TEXT)).await;
    let mut under_way = smtp.deliveries.under_way.subscribe();
    let are_there = under_way.wait_for(|count| *count == 1);
    soon("1 deliveries", are_there).await.expect("one");
    drop((under_way, smtp));
    until("it is judged", || stage.reception.memory_in_use() > 0).await;
    listening.stop.cancel();
    let reply = timeout(Duration::from_secs(3), peer.reply()).await;
    if let Ok(reply) = &reply {
        assert!(reply.starts_with("451 4.3.0 "), "{reply}");
    }
    listening.stop().await;
    stage.assert_nothing_was_written().await;
    stage.close().await;
    reply.is_ok()
}

/// A child that says it is confined, is sent the picture, and never answers.
fn hanging_decoder() -> Program {
    let ready = [&[0, HASH_VERSION][..], &[0; REPLY_BYTES - 2]].concat();
    let length = u32::try_from(REPLY_BYTES).expect("short").to_le_bytes();
    let frame = length.iter().chain(&ready);
    let frame: String = frame.map(|byte| format!("\\{byte:03o}")).collect();
    // The socket is its standard input.
    let script = format!("printf '{frame}' >&0; while :; do :; done");
    Program::new("/bin/sh", ["-c", &script])
}

/// The peer has its answer once the time of the pictures is over, and the
/// message is where it would be without them.
#[tokio::test]
async fn a_picture_that_hangs_its_decoder_does_not_keep_the_sender_waiting() {
    for way in WAYS {
        let told: Arc<std::sync::Mutex<Vec<Answer>>> = Arc::default();
        let tell = Arc::clone(&told);
        let sandbox = Arc::new(Sandbox::new(
            hanging_decoder(),
            CancellationToken::new(),
            move |answer| tell.lock().expect("told").push(answer),
        ));
        let pictures = Pictures::new(Arc::clone(&sandbox));
        let round = ServerRound::new().with(pictures).with(Told);
        let stage = Stage::judged_by(Layers::none().then_server(round)).await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::ready_to_send(listening.at, way).await;
        let picture = "R0lGODlhQAHwAIAAAA==";
        let subject = "points 7";
        let mail = format!(
            "Message-ID: <{}>\r\nSubject: {subject}\r\nContent-Type: image/gif\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{picture}\r\n",
            message_id(subject)
        );
        let sent = SystemClock.monotonic();
        let reply = peer.say(&whole(&mail)).await;
        let took = SystemClock.monotonic() - sent;
        assert!(reply.starts_with("250 "), "{reply}");
        assert!(
            took >= SANDBOX_MESSAGE_TIME_MAX,
            "it was looked at: {took:?}"
        );
        let answers = told.lock().expect("told").clone();
        assert_eq!(answers, [Answer::Unknown(Unknown::Late)], "{took:?}");
        stage.assert_stored(way, 1).await;
        for account in stage.accounts(way) {
            let (message, verdict) = stage.judged(account, subject).await;
            assert_eq!(message.places[0].0.as_str(), "Junk");
            assert_eq!(verdict.score, Score::points(7));
            // The layer ended by itself, and was not cut at the end of its time. How
            // long the answer took says less: the disk has a part in it.
            let causes = verdict.layers.iter().map(|layer| &layer.not_evaluated);
            let causes: Vec<_> = causes.collect();
            assert_eq!(causes, [&None, &None], "{took:?}: {verdict:?}");
            assert_eq!(verdict.signals.len(), 1, "a picture is no signal");
        }
        listening.stop().await;
        sandbox.finish().await;
        stage.close().await;
    }
}
