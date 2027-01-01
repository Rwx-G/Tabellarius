//! The copies of the mail another server delivers, in whole sessions: what they
//! come to, and that nothing but the sample knows of them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use tabellarius_spam::learning::Votes;
use tabellarius_spam::shadow::{self, Counted, Missed, Report};
use tabellarius_spam::statistics::{AccountStatistics, Label};
use tabellarius_spam::{
    AccountLayer, AddSpamText, Cause, Files, KnownCorrespondents, OrdinarySigns, Protection,
    Relationship, ServerLayer, ServerRound, SpamFamily, SpamOp, Standing, Texts, VerdictRecord,
    Warning,
};
use tabellarius_store::{JOURNAL_COMMIT_INTERVAL, MailboxName, WhichMessage};
use tabellarius_types::actor::Origin;
use tabellarius_types::alert::AlertKey;
use tabellarius_types::limits::{
    SHADOW_END_ALERT, SHADOW_JUDGED_AT_ONCE, SHADOW_LIFE, SHADOW_SILENCE_ALERT,
    SHADOW_WRITE_FAILURES_MAX, SHADOW_WRITE_RETRY, SPAM_LEFT_AFTER_DAYS,
    SPAM_TEXT_HASHED_MIN_BYTES, WALL_CLOCK_JUMP_HELD,
};

use super::authenticated::SIGNED;
use super::greylisted::{FROM_ELSEWHERE, Internet, NAMELESS, assert_starts, session_of};
use super::judged::{Told, text, told};
use super::moved::{market, of_the_votes};
use super::*;
use crate::imap::tests::Stage as Client;
use crate::settings::ShadowSettings;
use crate::shadow::Watch;

/// The live server.
const LIVE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 25);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The mark on a recipient.
fn copy_for(recipient: &str) -> String {
    format!("{recipient}{}", tabellarius_types::shadow::COPY_SUFFIX)
}

type Rows = BTreeMap<(DatabaseName, String), Vec<String>>;

impl Stage {
    async fn set(&self, key: &str, value: &str) {
        let set = self.settings.set(&self.store, system(), 0, key, value);
        set.await.expect("set");
    }

    async fn shadows(&self) {
        let live = LIVE.to_string();
        self.set("smtp.inbound.trusted_relays", &live).await;
        self.set(ShadowSettings::KEY, &live).await;
    }

    /// The messages of the sample that are caught, or the rest.
    async fn sampled(&self, is_caught: bool) -> Vec<i64> {
        let read = self.store.read(DatabaseName::Shadow, move |connection| {
            connection
                .prepare("SELECT id FROM spam_shadow_messages WHERE is_caught = ?1")?
                .query_map([is_caught], |row| row.get(0))?
                .collect()
        });
        read.await.expect("read")
    }

    /// A session of the live server, which speaks for `client`.
    async fn relayed(&self, smtp: &Smtp, client: Option<Ipv4Addr>) -> (Peer, JoinHandle<()>) {
        let live = self.inbound.trusted_relays().peer(LIVE.into());
        let (mut peer, session) = session_of(smtp, live).await;
        assert_starts(&peer.say("EHLO live.example.org\r\n").await, "250 ");
        if let Some(client) = client {
            let forward = format!("XFORWARD ADDR={client} HELO=client.example.net\r\n");
            assert_starts(&peer.say(&forward).await, "250 ");
        }
        (peer, session)
    }

    /// The reply to `text` for `recipients`, relayed for `client`.
    async fn relay(
        &self,
        smtp: &Smtp,
        client: Option<Ipv4Addr>,
        recipients: &[String],
        text: &str,
    ) -> String {
        let (mut peer, session) = self.relayed(smtp, client).await;
        let from = "MAIL FROM:<codes@example.net>\r\n";
        assert_starts(&peer.say(from).await, "250 ");
        for recipient in recipients {
            let reply = peer.say(&format!("RCPT TO:<{recipient}>\r\n")).await;
            assert_starts(&reply, "250 ");
        }
        assert_starts(&peer.say("DATA\r\n").await, "354 ");
        let reply = peer.say(&whole(text)).await;
        assert_starts(&peer.say("QUIT\r\n").await, "221 ");
        session.await.expect("ended");
        reply
    }

    async fn report(&self) -> Report {
        shadow::report(&self.store).await.expect("read")
    }

    /// Every row of every table there is but those of the sample.
    async fn rows(&self) -> Rows {
        sleep(JOURNAL_COMMIT_INTERVAL).await;
        self.store.commit_due_journals().await.expect("committed");
        let mut rows = Rows::new();
        let databases = DatabaseName::SERVER.into_iter();
        for name in databases.chain([self.account, self.other].map(DatabaseName::Account)) {
            let read = self.store.read(name, |connection| {
                let tables: Vec<String> = connection
                    .prepare(
                        "SELECT name FROM sqlite_schema
                         WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL%'",
                    )?
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                let mut read = Vec::new();
                for table in tables {
                    let columns: Vec<String> = connection
                        .prepare("SELECT 'quote(\"' || name || '\")' FROM pragma_table_info(?1)")?
                        .query_map([&table], |row| row.get(0))?
                        .collect::<Result<_, _>>()?;
                    let all = format!("SELECT {} FROM \"{table}\"", columns.join(" || ' ' || "));
                    let mut select = connection.prepare(&all)?;
                    let found = select.query_map([], |row| row.get(0))?;
                    let mut found: Vec<String> = found.collect::<Result<_, _>>()?;
                    found.sort_unstable();
                    read.push((table, found));
                }
                Ok(read)
            });
            for (table, found) in read.await.expect("read") {
                rows.insert((name, table), found);
            }
        }
        rows
    }

    /// Has `time` pass, which the store keeps as its maintenance does.
    async fn later(&self, time: Duration) {
        // The store takes no more time than passed since it last looked.
        self.maintain().await;
        self.elapse(time);
        self.maintain().await;
    }

    async fn maintain(&self) {
        let report = self.store.maintain(&NoAlerts).await.expect("open");
        assert_eq!(report.wall_clock_anomaly, None);
    }

    /// Has the store follow a clock that jumped ahead and keeps its new time.
    async fn follow(&self) {
        let is_behind = async || {
            let report = self.store.maintain(&NoAlerts).await.expect("open");
            report.wall_clock_anomaly.is_some()
        };
        while is_behind().await {
            self.elapse(WALL_CLOCK_JUMP_HELD);
        }
    }

    /// How many files of messages the sample has.
    fn files(&self) -> usize {
        let blobs = self.root.join("data").join("shadow").join("blobs");
        std::fs::read_dir(blobs).map_or(0, Iterator::count)
    }

    /// What the metrics count of the mail and of what was learned from it.
    fn counts_of_mail(&self) -> Vec<String> {
        let metrics = self.metrics.exposed();
        let lines = metrics.lines().filter(|line| {
            let is_of = |name| line.starts_with(name);
            is_of("tabellarius_spam_") || is_of("tabellarius_greylist")
        });
        lines.map(str::to_owned).collect()
    }

    async fn missed(&self, what: Missed) -> u64 {
        let missed = &self.shadow.missed;
        let now = self.clock.now_unix_ms();
        missed.write(&self.store, now).await.expect("written");
        let report = self.report().await;
        let counts = report.counts.iter();
        let of_it = counts
            .filter(|count| count.what == Counted::Missed.name() && count.name == what.name());
        of_it.map(|count| count.count).sum()
    }

    async fn end(&self) {
        let ended = tabellarius_admin::end_shadow(
            &self.settings,
            &self.store,
            ShadowSettings::KEY,
            (system(), Origin::System),
            self.clock.now_unix_ms(),
            false,
        );
        let ended = ended.await.expect("ended");
        assert!(ended.files_left.is_none());
    }
}

/// Which tables changed.
fn changed(before: &Rows, after: &Rows) -> BTreeSet<String> {
    let names = before.keys().chain(after.keys());
    let changed = names.filter(|name| before.get(name) != after.get(name));
    changed.map(|(_, table)| table.clone()).collect()
}

fn outcomes(report: &Report) -> BTreeMap<&str, u64> {
    let counts = report.counts.iter();
    let verdicts = counts.filter(|count| count.what == Counted::Verdict.name());
    verdicts
        .map(|count| (count.name.as_str(), count.count))
        .collect()
}

/// Whatever would become of it, a copy leaves the rest of the server as it was,
/// and is told that it is well.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_changes_nothing_but_the_sample() {
    let stage =
        Stage::with_filter(|store| protecting(store).then_server(ServerRound::new().with(Told)));
    let stage = stage.await;
    stage.shadows().await;
    let domain = user().domain().clone();
    let postmaster = stage
        .directory
        .set_postmaster(&stage.store, system(), 0, domain, user());
    postmaster.await.expect("set");
    let smtp = stage.smtp(PATIENCE);
    let to = [
        "user01+Shop@example.org",
        "abuse@example.org",
        "team@example.org",
    ]
    .map(copy_for);
    let untouched = stage.rows().await;
    let reply = stage
        .relay(&smtp, Some(NAMELESS), &to, &text("points 0"))
        .await;
    assert_starts(&reply, "250 2.0.0 Copy ");
    let begun = stage.rows().await;
    // The key, and what every op is written to.
    assert_eq!(
        changed(&untouched, &begun),
        BTreeSet::from(
            [
                "keyring_keys",
                "oplog",
                "sqlite_sequence",
                "store_freshness"
            ]
            .map(str::to_owned)
        )
    );

    for subject in ["points 7", "points 20", "malicious", "later"] {
        let reply = stage
            .relay(&smtp, Some(NAMELESS), &to, &text(subject))
            .await;
        assert_starts(&reply, "250 2.0.0 Copy ");
    }
    assert_eq!(changed(&begun, &stage.rows().await), BTreeSet::new());
    let report = stage.report().await;
    assert_eq!(report.count(Counted::Message), 5);
    assert_eq!(report.count(Counted::WithoutClient), 0);
    assert_eq!(report.count(Counted::RefusalWithheld), 2);
    assert_eq!(report.count(Counted::AnswerWithheld), 1);
    // `user01` twice, for what is refused to others is taken for `abuse@`, and
    // `user02`.
    let found = outcomes(&report);
    assert_eq!(
        found,
        BTreeMap::from([("inbox", 6), ("junk", 5), ("refused", 4)])
    );

    let metrics = stage.metrics.exposed();
    let of_the_mail = metrics.lines().filter(|line| {
        ["tabellarius_spam_", "tabellarius_greylist"]
            .iter()
            .any(|name| line.starts_with(name))
    });
    assert_eq!(of_the_mail.collect::<Vec<_>>(), Vec::<&str>::new());
    stage.assert_shown("tabellarius_shadow_copies_total{message=\"in-the-sample\"} 5");
    stage.assert_shown("tabellarius_shadow_verdicts_total{outcome=\"refused\"} 4");
    drop(smtp);
    stage.close().await;
}

/// The live server has accounts that are not here, and mail of its own besides.
#[tokio::test(flavor = "multi_thread")]
async fn recipients_nobody_has_here_are_judged_and_real_mail_is_delivered() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = ["user01@example.org", "a@live.example", "b@live.example"].map(copy_for);
    let reply = stage.relay(&smtp, None, &to, &text("points 7")).await;
    assert_starts(&reply, "250 2.0.0 Copy ");
    let report = stage.report().await;
    assert_eq!(outcomes(&report), BTreeMap::from([("junk", 2)]));
    assert_eq!(report.count(Counted::WithoutClient), 1);
    assert_eq!(stage.stored(stage.account).await, Vec::<String>::new());

    let real = ["user01@example.org".to_owned()];
    let reply = stage.relay(&smtp, None, &real, &text("points 0")).await;
    assert_starts(&reply, "250 2.0.0 Message ");
    assert_eq!(stage.stored(stage.account).await.len(), 1);
    assert_eq!(stage.report().await.count(Counted::Message), 1);
    drop(smtp);
    stage.close().await;
}

/// The setting counts at each recipient, and so does the list of the relays.
#[tokio::test(flavor = "multi_thread")]
async fn no_copy_is_taken_once_the_mode_is_off() {
    let stage = Stage::judged_by(told()).await;
    let smtp = stage.smtp(PATIENCE);
    stage.shadows().await;
    let (mut peer, session) = stage.relayed(&smtp, Some(NAMELESS)).await;
    let copy = format!("RCPT TO:<{}>\r\n", copy_for("user01@example.org"));
    let live = LIVE.to_string();
    for (key, value, taken) in [
        (ShadowSettings::KEY, live.as_str(), true),
        (ShadowSettings::KEY, "", false),
        (ShadowSettings::KEY, live.as_str(), true),
        ("smtp.inbound.trusted_relays", "", false),
    ] {
        stage.set(key, value).await;
        assert_starts(&peer.say("MAIL FROM:<>\r\n").await, "250 ");
        let expected = if taken { "250 " } else { "550 5.7.1 " };
        assert_starts(&peer.say(&copy).await, expected);
        assert_starts(&peer.say("RSET\r\n").await, "250 ");
    }
    assert_starts(&peer.say("QUIT\r\n").await, "221 ");
    session.await.expect("ended");
    stage
        .shown("tabellarius_smtp_events_total{event=\"copy_refused\"} 2")
        .await;
    assert!(!stage.store.has_shadow_sample().await.expect("read"));
    drop(smtp);
    stage.close().await;
}

/// The layers of the server that is released say the same of a copy as of the mail
/// it is of, and ask the DNS the same. The answer that would have its client wait
/// is counted, and the greylist does not know of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_is_judged_as_the_mail_it_is_of() {
    for nameservers in [
        ["127.0.53.61", "127.0.53.62"],
        ["127.0.53.66", "127.0.53.67"],
        ["127.0.53.68", "127.0.53.69"],
    ] {
        if judged_alike(nameservers).await {
            return;
        }
    }
    panic!("a layer ran out of time in each try");
}

/// Compares a copy and the mail it is of. False when a layer ran out of time
/// for one of them, on a host that is busy: they say nothing then.
async fn judged_alike([for_mail, for_copies]: [&'static str; 2]) -> bool {
    let recipient = "user01@example.org".to_owned();
    let of_mail = Internet::at(for_mail).await;
    let stage = of_mail.stage().await;
    stage
        .set("smtp.inbound.trusted_relays", &LIVE.to_string())
        .await;
    let smtp = stage.smtp(PATIENCE);
    let to = std::slice::from_ref(&recipient);
    let reply = stage.relay(&smtp, Some(NAMELESS), to, FROM_ELSEWHERE).await;
    assert_starts(&reply, "250 ");
    let which = WhichMessage::Place {
        mailbox: MailboxName::parse("INBOX").expect("a name"),
        uid: 1,
    };
    let found = stage.store.judged_messages(stage.account, which).await;
    let mail = found.expect("read").remove(0).verdict.expect("judged");
    let mail = VerdictRecord::from_bytes(&mail).expect("of this build");
    stage.assert_greylist(&[]);
    drop(smtp);
    stage.close().await;

    let of_copies = Internet::at(for_copies).await;
    let stage = of_copies.stage().await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let copies = [copy_for(&recipient)];
    let reply = stage
        .relay(&smtp, Some(NAMELESS), &copies, FROM_ELSEWHERE)
        .await;
    assert_starts(&reply, "250 2.0.0 Copy ");
    let sample = stage.sampled(false).await;
    let copy = shadow::message(&stage.store, sample[0])
        .await
        .expect("read")
        .expect("there");
    let copy = copy
        .verdict
        .expect("of this build")
        .verdicts
        .remove(0)
        .record;
    let ran_out = |record: &VerdictRecord| {
        let mut layers = record.layers.iter();
        layers.any(|layer| layer.not_evaluated.as_deref() == Some(Cause::Late.name()))
    };
    if ran_out(&copy) || ran_out(&mail) {
        drop(smtp);
        stage.close().await;
        return false;
    }
    assert_eq!(copy.score, mail.score);
    let found = |record: &VerdictRecord| {
        let signals = record.signals.iter();
        signals
            .map(|signal| (signal.layer.clone(), signal.name.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(found(&copy), found(&mail));
    assert_eq!(copy.authentication, mail.authentication);
    assert_eq!(of_copies.asked(), of_mail.asked());
    assert!(
        of_copies.asked().contains("example.net"),
        "{:?}",
        of_copies.asked()
    );

    let report = stage.report().await;
    assert_eq!(
        report.count(Counted::AnswerWithheld),
        1,
        "it would have waited"
    );
    stage.remember().await;
    stage.assert_greylist(&[]);
    let known = stage.store.read(DatabaseName::Global, |connection| {
        connection.query_row("SELECT count(*) FROM spam_greylist", [], |row| {
            row.get::<_, i64>(0)
        })
    });
    assert_eq!(known.await.expect("read"), 0);
    drop(smtp);
    stage.close().await;
    true
}

/// An advertisement with a page attached.
fn offer() -> String {
    let words = "Buy the best cheap watches online today with a large discount before the weekend ";
    format!(
        "From: Offers <offers@friend.example>\r\nSubject: Cheap watches\r\n\
         Content-Type: multipart/mixed; boundary=b\r\n\r\n\
         --b\r\n\r\n{}\r\n\
         --b\r\nContent-Type: text/html\r\n\
         Content-Disposition: attachment; filename=\"offer.html\"\r\n\r\n<p>Watches</p>\r\n\
         --b--\r\n",
        words.repeat(SPAM_TEXT_HASHED_MIN_BYTES / words.len() + 1)
    )
}

/// What a copy meets when every layer that is released has something to say: the
/// account has learned from the same message and knows its author, its text is on the
/// list of the server, and its file and its client share one bound. It is judged as
/// the mail is, and nobody has learned or noted anything of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_through_every_layer_leaves_no_trace() {
    let internet = Internet::at("127.0.53.63").await;
    let stage = internet.stage().await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = ["user01@example.org".to_owned()];
    let offer = offer();
    let mail = async |text: &str| {
        let reply = stage.relay(&smtp, Some(NAMELESS), &to, text).await;
        assert_starts(&reply, "250 2.0.0 Message ");
    };
    mail(&offer).await;
    mail(FROM_ELSEWHERE).await;
    let spam = stage.verdict_at("Inbox", 1).await;
    let wanted = stage.verdict_at("Inbox", 2).await;
    stage.learn(&offer, &spam, Label::Spam, 1_000).await;
    stage
        .learn(FROM_ELSEWHERE, &wanted, Label::Wanted, 5_000)
        .await;
    stage.writes_to("offers@friend.example").await;
    let text = spam.facts.text_hash().expect("a long text");
    // Whoever dated it anew would be seen.
    let listed = SpamOp::AddSpamText(AddSpamText::new(text, 1));
    let mut batch = Batch::new(system(), Origin::System, 0);
    batch.push::<SpamFamily>(listed);
    let listed = stage.store.submit(DatabaseName::Global, batch).await;
    listed.expect("committed");
    mail(&offer).await;
    let mail = stage.verdict_at("Junk", 1).await;

    let copies = ["user01@example.org", "a@live.example"].map(copy_for);
    let copy = async || {
        let reply = stage.relay(&smtp, Some(NAMELESS), &copies, &offer).await;
        assert_starts(&reply, "250 2.0.0 Copy ");
    };
    // The first one has the sample made, with its key.
    copy().await;
    stage.learn_as_each_day().await;
    let (rows, metrics) = (stage.rows().await, stage.counts_of_mail());
    assert!(!metrics.is_empty(), "the mail is counted");
    copy().await;
    assert_eq!(changed(&rows, &stage.rows().await), BTreeSet::new());
    stage.learn_as_each_day().await;
    assert_eq!(changed(&rows, &stage.rows().await), BTreeSet::new());
    assert_eq!(stage.counts_of_mail(), metrics);

    let sample = stage.sampled(true).await;
    assert!(!sample.is_empty());
    for sampled in sample {
        let copy = shadow::message(&stage.store, sampled).await;
        let copy = copy.expect("read").expect("there").verdict;
        let [here, elsewhere] = &copy.expect("of this build").verdicts[..] else {
            panic!("one for the account, one for the others");
        };
        let judged = &here.record;
        assert_eq!(judged.signals, mail.signals);
        assert_eq!(judged.layers, mail.layers);
        assert_eq!(judged.standing, mail.standing);
        assert_eq!((judged.score, judged.decision), (mail.score, mail.decision));
        let of_no_account = elsewhere.record.signals.iter();
        let mut of_no_account = of_no_account.map(|signal| &*signal.layer);
        assert!(!of_no_account.any(|layer| layer == AccountStatistics::NAME));
    }
    assert!(matches!(mail.standing, Some(Standing::Known(_))));
    let of = |layer: &str| mail.signals.iter().any(|signal| signal.layer == layer);
    for layer in [
        AccountStatistics::NAME,
        Files::NAME,
        OrdinarySigns::NAME,
        Texts::NAME,
    ] {
        assert!(of(layer), "{layer} says nothing: {:?}", mail.signals);
    }
    // What could not judge is counted: the account layers, for those without one.
    let report = stage.report().await;
    let of_copies = report.count(Counted::Message);
    let named = |what: Counted, name: &str| {
        let counts = report.counts.iter();
        let of_it = counts.filter(|count| count.what == what.name() && count.name == name);
        of_it.map(|count| count.count).sum::<u64>()
    };
    let no_account = Cause::NoAccount.name();
    let of_accounts = [
        AccountStatistics::NAME,
        Relationship::NAME,
        Votes::NAME,
        KnownCorrespondents::NAME,
    ];
    for layer in of_accounts {
        let without = named(Counted::NotEvaluated, &format!("{layer} {no_account}"));
        assert_eq!(without, of_copies, "{layer}");
    }
    assert_eq!(
        named(Counted::Evaluated, AccountStatistics::NAME),
        of_copies
    );
    drop(smtp);
    stage.close().await;
}

/// Whoever is in copies alone never wrote to the account, whatever their number: the
/// first message of theirs that is no copy says that it is the first.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_makes_nobody_somebody_who_wrote() {
    let (stage, _) = Stage::that_asks().await;
    stage.shadows().await;
    stage.writes_to("ann@supplier.example").await;
    let smtp = stage.smtp(PATIENCE);
    let copies = [copy_for("user01@example.org")];
    let rows = async || {
        let reply = stage.relay(&smtp, Some(NAMELESS), &copies, SIGNED).await;
        assert_starts(&reply, "250 2.0.0 Copy ");
        stage.rows().await
    };
    let first = rows().await;
    for table in ["message_authors", "contact_index"] {
        let of = (DatabaseName::Account(stage.account), table.to_owned());
        assert!(first.contains_key(&of), "{table}");
    }
    assert_eq!(changed(&first, &rows().await), BTreeSet::new());

    let to = ["user01@example.org".to_owned()];
    let reply = stage.relay(&smtp, Some(NAMELESS), &to, SIGNED).await;
    assert_starts(&reply, "250 2.0.0 Message ");
    let mail = stage.verdict_at("Inbox", 1).await;
    let told = mail.facts.warnings();
    assert!(told.contains(&Warning::FirstFromTheAddress), "{told:?}");
    let sample = stage.sampled(false).await;
    assert_eq!(sample.len(), 2);
    for sampled in sample {
        let copy = shadow::message(&stage.store, sampled).await;
        let copy = copy.expect("read").expect("there").verdict;
        let judged = &copy.expect("of this build").verdicts[0].record;
        assert_eq!(judged.facts, mail.facts);
    }
    drop(smtp);
    stage.close().await;
}

/// What the Users said by moving their mail is said of a copy as well, and the copy
/// says nothing: neither to the learner that reads on, nor to the one that goes through
/// the mail nobody moved when all of it is old enough.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_is_judged_by_what_was_learned_and_teaches_nothing() {
    let internet = Internet::at("127.0.53.95").await;
    let stage = internet.stage().await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let users = ["user01@example.org", "user02@example.org"].map(str::to_owned);
    let mail = async |to: &str, text: &str| {
        let to = [to.to_owned()];
        let reply = stage.relay(&smtp, Some(NAMELESS), &to, text).await;
        assert_starts(&reply, "250 2.0.0 Message ");
    };
    for (sender, name) in [("a@friend.example", "Alice"), ("b@other.example", "Bob")] {
        mail(&users[0], &market(sender, name)).await;
    }
    let server = Client::of(
        (Arc::clone(&stage.store), Arc::clone(&stage.directory)),
        stage.account,
    );
    let server = server.await;
    let mut client = server.client().await;
    client.done("LOGIN user01 right").await;
    client.done("SELECT INBOX").await;
    client.done("UID MOVE 1:* Junk").await;
    stage.learn_as_each_day().await;
    let third = market("c@third.example", "Charlotte");
    mail(&users[1], &third).await;
    let of_the_mail = stage.verdict_for(stage.other, "Inbox", 1).await;
    let of_the_mail = of_the_mail.expect("it is in the Inbox");
    let said = of_the_votes(&of_the_mail).map(|(name, _)| name);
    assert_eq!(said, Some("votes-on-text"));

    // What is learned of the mail itself is learned before.
    let old = u64::try_from(SPAM_LEFT_AFTER_DAYS + 1).expect("days");
    let copies = users.map(|user| copy_for(&user));
    let copy = async || {
        let reply = stage.relay(&smtp, Some(NAMELESS), &copies, &third).await;
        assert_starts(&reply, "250 2.0.0 Copy ");
    };
    copy().await;
    let sample = stage.sampled(false).await;
    assert_eq!(sample.len(), 1);
    let kept = shadow::message(&stage.store, sample[0]).await;
    let kept = kept.expect("read").expect("there").verdict;
    let verdicts = kept.expect("of this build").verdicts;
    let of_the_other = verdicts.iter().find(|verdict| {
        verdict.record.signals == of_the_mail.signals && verdict.record.layers == of_the_mail.layers
    });
    assert!(of_the_other.is_some(), "a copy is judged as the mail is");
    stage.later(DAY * u32::try_from(old).expect("days")).await;
    stage.learn_as_each_day().await;
    let (rows, metrics) = (stage.rows().await, stage.counts_of_mail());
    let learned = metrics
        .iter()
        .any(|line| line.starts_with("tabellarius_spam_learned_total{") && !line.ends_with(" 0"));
    assert!(learned, "the mail teaches: {metrics:?}");
    for table in [
        "spam_examples",
        "spam_votes",
        "spam_texts",
        "spam_learning",
        "spam_mistakes",
        "spam_judged",
        "spam_weeks",
        "spam_metric",
    ] {
        let mut of_it = rows.iter().filter(|((_, name), _)| name == table);
        assert!(of_it.any(|(_, rows)| !rows.is_empty()), "{table} is empty");
    }
    copy().await;
    stage.learn_as_each_day().await;
    assert_eq!(changed(&rows, &stage.rows().await), BTreeSet::new());
    // Once a copy would be old enough, the learner says how far it went, and no more.
    stage.later(DAY * u32::try_from(old).expect("days")).await;
    stage.learn_as_each_day().await;
    // The maintenance of the store has its own work after such a time.
    let of_the_learner_and_the_time = [
        "oplog",
        "spam_learning",
        "sqlite_sequence",
        "store_applied_intents",
        "store_consumer_watermarks",
        "store_freshness",
        "store_intents",
        "store_page_keys",
        "store_wall_clock",
    ];
    let changed = changed(&rows, &stage.rows().await);
    let others: Vec<_> = changed
        .iter()
        .filter(|table| !of_the_learner_and_the_time.contains(&table.as_str()))
        .collect();
    assert!(others.is_empty(), "{others:?}");
    assert_eq!(stage.counts_of_mail(), metrics);
    drop((smtp, client));
    server.stop().await;
    stage.close().await;
}

/// The one received whole and not judged: its sender may bring it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_waits_when_the_server_stops_is_not_counted() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let held = stage.hold_the_turns(Way::OneAccount).await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    let body = text("points 0");
    let relay = stage.relay(&smtp, None, &to, &body);
    let stop = async {
        until("the copy is under way", || {
            *smtp.deliveries.under_way.borrow() == 1 && stage.store.shadow_mark().is_some()
        })
        .await;
        smtp.deliveries.giving_up.cancel();
    };
    let (reply, ()) = tokio::join!(relay, stop);
    assert_starts(&reply, "451 ");
    stage
        .shown("tabellarius_smtp_events_total{event=\"copy_not_judged\"} 1")
        .await;
    held.release().await;
    assert_eq!(stage.report().await.count(Counted::Message), 0);
    drop(smtp);
    stage.close().await;
}

/// The one that is being counted when the server stops comes to its end, and its
/// sender hears that it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_is_being_counted_when_the_server_stops_is_counted() {
    const POINT: PausePoint = PausePoint::ShadowWrite;
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    // The first has the sample made.
    let reply = stage.relay(&smtp, None, &to, &text("points 0")).await;
    assert_starts(&reply, "250 2.0.0 Copy ");
    stage.store.arm_pause(POINT).expect("armed");
    let body = text("points 1");
    {
        let mut relay = pin!(stage.relay(&smtp, None, &to, &body));
        tokio::select! {
            reply = &mut relay => panic!("it is not counted yet: {reply}"),
            () = stage.paused_at(POINT) => {}
        }
        smtp.deliveries.giving_up.cancel();
        let early = tokio::time::timeout(Duration::from_millis(500), &mut relay).await;
        assert!(
            early.is_err(),
            "it is given up while it is counted: {early:?}"
        );
        stage.store.release_pause(POINT).expect("open");
        assert_starts(&relay.await, "250 2.0.0 Copy ");
    }
    assert_eq!(stage.report().await.count(Counted::Message), 2);
    drop(smtp);
    stage.close().await;
}

/// It was judged, and its sender can do nothing about the sample.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_the_sample_cannot_count_is_well_all_the_same() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    let broken = "ALTER TABLE spam_shadow_counts RENAME TO elsewhere";
    let broken = stage.store.tamper(DatabaseName::Shadow, broken);
    broken.await.expect("altered");
    let reply = stage.relay(&smtp, None, &to, &text("points 1")).await;
    assert_starts(&reply, "250 2.0.0 Copy ");
    stage.assert_shown("tabellarius_shadow_copies_total{message=\"not-counted\"} 1");
    drop(smtp);
    stage.close().await;
}

/// One that was taken just before the end does not begin the mode again, and
/// nothing of the sample is left.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_under_way_at_the_end_begins_no_other_sample() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    let (mut peer, session) = stage.relayed(&smtp, None).await;
    assert_starts(&peer.say("MAIL FROM:<>\r\n").await, "250 ");
    let copy = format!("RCPT TO:<{}>\r\n", to[0]);
    assert_starts(&peer.say(&copy).await, "250 ");
    assert_starts(&peer.say("DATA\r\n").await, "354 ");
    stage.end().await;
    let reply = peer.say(&whole(&text("points 0"))).await;
    assert_starts(&reply, "451 ");
    drop(peer);
    session.await.expect("ended");

    assert!(!stage.store.has_shadow_sample().await.expect("read"));
    let left = std::fs::read_dir(stage.root.join("data").join("shadow"));
    assert_eq!(left.expect("listed").count(), 0);
    let reports = shadow::reports(&stage.store).await.expect("read");
    let [(_, Ok(report))] = &reports[..] else {
        panic!("one report");
    };
    assert_eq!(report.count(Counted::Message), 1);
    // The setting is empty for the next start too.
    assert_eq!(stage.shadow.source.source(), None);
    let stored = stage.store.read(DatabaseName::Global, |connection| {
        connection.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [ShadowSettings::KEY],
            |row| row.get::<_, String>(0),
        )
    });
    assert_eq!(stored.await.expect("stored"), "");
    drop(smtp);
    stage.close().await;
}

/// What the watch raises and clears, day after day, and the end that comes by
/// itself, though the setting was emptied before.
#[tokio::test(flavor = "multi_thread")]
async fn the_mode_says_when_nothing_comes_and_ends_by_itself() {
    let stage = Stage::judged_by(told()).await;
    let mut watch = Watch::default();
    let looked = async |watch: &mut Watch| {
        let alerts = RecordingAlerts::default();
        stage.shadow.look(watch, &alerts).await;
        (alerts.raised(), alerts.cleared())
    };
    let (silent, ends) = (AlertKey::shadow_copies(), AlertKey::shadow_end());
    let nothing = (Vec::new(), vec![silent.clone(), ends.clone()]);
    assert_eq!(looked(&mut watch).await, nothing, "it is off");

    stage.shadows().await;
    assert_eq!(looked(&mut watch).await, nothing, "it is just on");
    stage.later(SHADOW_SILENCE_ALERT).await;
    let missing = |last_at_unix_ms| Alert::ShadowCopiesMissing { last_at_unix_ms };
    let expected = (vec![missing(None)], vec![ends.clone()]);
    assert_eq!(looked(&mut watch).await, expected);

    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    drop(smtp);
    let report = stage.report().await;
    let first = report.first_at_unix_ms.expect("a copy");
    assert_eq!(looked(&mut watch).await, nothing);
    stage.later(SHADOW_SILENCE_ALERT + DAY).await;
    let expected = (vec![missing(report.last_at_unix_ms)], vec![ends.clone()]);
    assert_eq!(looked(&mut watch).await, expected);

    stage.set(ShadowSettings::KEY, "").await;
    assert_eq!(looked(&mut watch).await, nothing, "it is off");
    let left = SHADOW_LIFE - SHADOW_END_ALERT - SHADOW_SILENCE_ALERT - DAY;
    stage.later(left).await;
    let at_unix_ms = first + i64::try_from(SHADOW_LIFE.as_millis()).expect("days");
    let (raised, cleared) = looked(&mut watch).await;
    let [Alert::ShadowEndsSoon { at_unix_ms: said }] = raised[..] else {
        panic!("one alert: {raised:?}");
    };
    // What the looks and the reset of the clock took of the time.
    assert!((said - at_unix_ms).abs() < 60_000, "{said} {at_unix_ms}");
    assert_eq!(cleared, vec![silent.clone()]);
    assert!(stage.store.has_shadow_sample().await.expect("read"));

    // A start in between takes nothing of the time the alert had.
    stage.later(SHADOW_END_ALERT / 2).await;
    looked(&mut watch).await;
    watch = Watch::default();
    looked(&mut watch).await;
    assert!(stage.store.has_shadow_sample().await.expect("read"));
    stage.later(SHADOW_END_ALERT / 2).await;
    let (raised, cleared) = looked(&mut watch).await;
    assert_eq!(raised, []);
    assert!(cleared.contains(&ends) && cleared.contains(&silent));
    assert!(!stage.store.has_shadow_sample().await.expect("read"));
    assert_eq!(shadow::reports(&stage.store).await.expect("read").len(), 1);
    assert_eq!(looked(&mut watch).await, nothing);
    stage.close().await;
}

/// A clock that jumps ages nothing: neither one that is ahead for a moment, nor one
/// that is ahead for good, until its alert had its time.
#[tokio::test(flavor = "multi_thread")]
async fn no_clock_ends_the_mode_before_its_alert_had_its_time() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    stage.later(Duration::ZERO).await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    drop(smtp);
    let mut watch = Watch::default();
    let is_there = async |watch: &mut Watch| {
        let alerts = RecordingAlerts::default();
        stage.shadow.look(watch, &alerts).await;
        let raised = alerts.raised();
        let ends_soon = raised
            .iter()
            .any(|alert| matches!(alert, Alert::ShadowEndsSoon { .. }));
        (
            ends_soon,
            stage.store.has_shadow_sample().await.expect("read"),
        )
    };
    assert_eq!(is_there(&mut watch).await, (false, true));
    // The wall clocks alone, which the store does not follow.
    let jump = |ahead: Duration| {
        for clock in [&stage.clock, &stage.of_store] {
            *clock.jumped.lock().expect("held") = ahead;
        }
    };
    jump(SHADOW_LIFE);
    assert_eq!(is_there(&mut watch).await, (false, true));
    // Now it does.
    stage.follow().await;
    assert_eq!(is_there(&mut watch).await, (true, true));
    stage.later(SHADOW_END_ALERT - DAY).await;
    assert_eq!(is_there(&mut watch).await, (true, true));
    // Set right, with the store, it takes the end away, and the time of the
    // alert with it.
    jump(Duration::ZERO);
    assert_eq!(is_there(&mut watch).await, (true, true));
    stage.store.reset_wall_clock().await.expect("set back");
    assert_eq!(is_there(&mut watch).await, (false, true));
    jump(SHADOW_LIFE);
    stage.follow().await;
    assert_eq!(is_there(&mut watch).await, (true, true));
    stage.later(SHADOW_END_ALERT - DAY).await;
    assert_eq!(is_there(&mut watch).await, (true, true));
    stage.later(DAY).await;
    assert_eq!(is_there(&mut watch).await, (false, false));
    stage.close().await;
}

/// The clock is behind for one copy, as at a start before the time is set.
#[tokio::test(flavor = "multi_thread")]
async fn one_copy_of_a_clock_behind_does_not_age_the_mode() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    stage.later(2 * SHADOW_LIFE).await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    let begun = stage.report().await.first_at_unix_ms;
    *stage.of_sessions.ahead.lock().expect("held") = Duration::ZERO;
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    drop(smtp);
    assert_eq!(stage.report().await.first_at_unix_ms, begun);
    stage.close().await;
}

/// A mode that a clock ahead dated ends all the same: it began when it was seen.
#[tokio::test(flavor = "multi_thread")]
async fn a_mode_dated_ahead_lives_no_longer() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    stage.later(Duration::ZERO).await;
    let smtp = stage.smtp(PATIENCE);
    let jump = |ahead| {
        for clock in [&stage.clock, &stage.of_store, &stage.of_sessions] {
            *clock.jumped.lock().expect("held") = ahead;
        }
    };
    jump(9 * SHADOW_LIFE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    drop(smtp);
    jump(Duration::ZERO);
    let mut watch = Watch::default();
    stage
        .shadow
        .look(&mut watch, &RecordingAlerts::default())
        .await;
    let first = stage.report().await.first_at_unix_ms.expect("begun");
    assert!(first <= stage.clock.now_unix_ms());

    // The last copy is dated ahead still, and does not hide the silence.
    stage.later(SHADOW_SILENCE_ALERT).await;
    let alerts = RecordingAlerts::default();
    stage.shadow.look(&mut watch, &alerts).await;
    let missing = Alert::ShadowCopiesMissing {
        last_at_unix_ms: None,
    };
    assert_eq!(alerts.raised(), [missing]);
    stage.close().await;
}

/// The clocks are behind for one look, as at a start before the time is set: the mode
/// is as young as before, and its alert keeps the time it had.
#[tokio::test(flavor = "multi_thread")]
async fn a_look_with_the_clock_behind_shortens_nothing() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    stage.later(2 * SHADOW_LIFE).await;
    let jump_behind = |is_behind: bool| {
        for clock in [&stage.clock, &stage.of_store] {
            let mut ahead = clock.ahead.lock().expect("held");
            *ahead = if is_behind {
                *ahead - 2 * SHADOW_LIFE
            } else {
                *ahead + 2 * SHADOW_LIFE
            };
        }
    };
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    // It begins with the clock behind, too.
    jump_behind(true);
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    jump_behind(false);
    drop(smtp);
    let look = async |watch: &mut Watch| {
        let alerts = RecordingAlerts::default();
        stage.shadow.look(watch, &alerts).await;
        let ends = |alert: &Alert| matches!(alert, Alert::ShadowEndsSoon { .. });
        alerts.raised().iter().any(ends)
    };
    let age = async || {
        let age = shadow::span(&stage.store).await.expect("read");
        age.expect("a mode")
    };
    let begun = age().await;
    let behind = async || {
        jump_behind(true);
        // As after a start.
        let is_raised = look(&mut Watch::default()).await;
        jump_behind(false);
        is_raised
    };
    assert!(!behind().await);
    assert_eq!(age().await.first_at_unix_ms, begun.first_at_unix_ms);
    assert!(!look(&mut Watch::default()).await, "it has just begun");

    stage.later(SHADOW_LIFE - SHADOW_END_ALERT).await;
    let mut watch = Watch::default();
    assert!(look(&mut watch).await);
    stage.later(SHADOW_END_ALERT / 2).await;
    assert!(look(&mut watch).await);
    let half = age().await;
    assert!(half.alerted >= Some(SHADOW_END_ALERT / 2));
    assert!(behind().await);
    assert_eq!(age().await, half);
    stage.close().await;
}

/// What cannot be counted leaves no file, and after some failures nobody tries for
/// a while. The copies are told all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_sample_that_cannot_be_written_costs_the_disk_nothing() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    let files = stage.files();
    assert_eq!(files, 1);
    let name = |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        stage.store.tamper(DatabaseName::Shadow, sql)
    };
    let (table, away) = ("spam_shadow_counts", "elsewhere");
    name(table, away).await.expect("altered");
    let failures = u64::from(SHADOW_WRITE_FAILURES_MAX);
    for _ in 0..failures {
        let reply = stage.relay(&smtp, None, &to, &text("points 1")).await;
        assert_starts(&reply, "250 2.0.0 Copy ");
    }
    assert_eq!(stage.files(), files);
    assert_eq!(stage.shadow.missed.unwritten(Missed::NotCounted), failures);
    name(away, table).await.expect("altered");
    // It would work, and is not tried yet.
    stage.relay(&smtp, None, &to, &text("points 1")).await;
    assert_eq!(stage.report().await.count(Counted::Message), 1);
    stage.elapse(SHADOW_WRITE_RETRY);
    stage.relay(&smtp, None, &to, &text("points 1")).await;
    assert_eq!(stage.report().await.count(Counted::Message), 2);
    assert_eq!(stage.files(), 2);
    assert_eq!(stage.missed(Missed::NotCounted).await, failures + 1);

    // The failures of one mode are not those of the next.
    name(table, away).await.expect("altered");
    for _ in 0..failures {
        stage.relay(&smtp, None, &to, &text("points 1")).await;
    }
    let ended = tabellarius_admin::end_shadow(
        &stage.settings,
        &stage.store,
        ShadowSettings::KEY,
        (system(), Origin::System),
        stage.clock.now_unix_ms(),
        true,
    );
    ended.await.expect("ended");
    stage.shadows().await;
    stage.relay(&smtp, None, &to, &text("points 1")).await;
    assert_eq!(stage.report().await.count(Counted::Message), 1);
    assert_eq!(stage.missed(Missed::NotCounted).await, 0);
    drop(smtp);
    stage.close().await;
}

/// The recipients were taken before, and the sample is there: the Administrator
/// said that no copy is taken any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_ends_after_the_setting_is_emptied_is_not_judged() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    let (mut peer, session) = stage.relayed(&smtp, None).await;
    assert_starts(&peer.say("MAIL FROM:<>\r\n").await, "250 ");
    let copy = format!("RCPT TO:<{}>\r\n", to[0]);
    assert_starts(&peer.say(&copy).await, "250 ");
    assert_starts(&peer.say("DATA\r\n").await, "354 ");
    stage.set(ShadowSettings::KEY, "").await;
    let reply = peer.say(&whole(&text("points 0"))).await;
    assert_starts(&reply, "451 ");
    drop(peer);
    session.await.expect("ended");
    assert_eq!(stage.report().await.count(Counted::Message), 1);
    assert_eq!(stage.missed(Missed::NotJudged).await, 1);
    drop(smtp);
    stage.close().await;
}

/// A Trusted relay that is not the source brings no copy, and the server knows
/// which one tried.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_source_brings_copies() {
    let stage = Stage::judged_by(told()).await;
    let other = Ipv4Addr::new(192, 0, 2, 26);
    stage.shadows().await;
    let both = format!("{LIVE}, {other}");
    stage.set("smtp.inbound.trusted_relays", &both).await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    let relay = stage.inbound.trusted_relays().peer(other.into());
    assert!(relay.is_trusted_relay());
    let (mut peer, session) = session_of(&smtp, relay).await;
    assert_starts(&peer.say("EHLO other.example.org\r\n").await, "250 ");
    assert_starts(&peer.say("MAIL FROM:<>\r\n").await, "250 ");
    let copy = format!("RCPT TO:<{}>\r\n", to[0]);
    assert_starts(&peer.say(&copy).await, "550 5.7.1 ");
    assert_starts(&peer.say("QUIT\r\n").await, "221 ");
    session.await.expect("ended");
    assert_eq!(stage.shadow.missed.last_refused(), Some(other.into()));
    assert!(!stage.store.has_shadow_sample().await.expect("read"));

    // It is not of the mode that begins now.
    let reply = stage.relay(&smtp, None, &to, &text("points 0")).await;
    assert_starts(&reply, "250 2.0.0 Copy ");
    assert_eq!(stage.missed(Missed::Refused).await, 0);
    drop(smtp);
    stage.close().await;
}

/// Somebody who is no relay tells the Operator nothing by naming a marked address.
#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_is_told_apart() {
    let stage = Stage::judged_by(told()).await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    let stranger = Ipv4Addr::new(203, 0, 113, 9);
    let stranger = stage.inbound.trusted_relays().peer(stranger.into());
    let (mut peer, session) = session_of(&smtp, stranger).await;
    assert_starts(&peer.say("EHLO x.example.net\r\n").await, "250 ");
    assert_starts(&peer.say("MAIL FROM:<>\r\n").await, "250 ");
    let copy = format!("RCPT TO:<{}>\r\n", to[0]);
    assert_starts(&peer.say(&copy).await, "550 5.7.1 ");
    drop(peer);
    session.await.expect("ended");
    assert_eq!(stage.shadow.missed.last_refused(), None);
    assert_eq!(stage.missed(Missed::Refused).await, 0);
    assert_eq!(stage.missed(Missed::RefusedToStranger).await, 1);
    drop(smtp);
    stage.close().await;
}

/// The server is killed between the key of a sample and its first row, or that row
/// cannot be written: nothing was lost, and nobody is told so.
#[tokio::test(flavor = "multi_thread")]
async fn a_mode_whose_beginning_was_cut_is_not_restored() {
    for starts_again in [true, false] {
        let stage = Stage::judged_by(told()).await;
        stage.shadows().await;
        let origin = Origin::System;
        let begun = stage.store.begin_shadow(system(), origin, 0).await;
        begun.expect("begun");
        if starts_again {
            stage.shadow.announce().await;
            assert!(shadow::span(&stage.store).await.expect("read").is_some());
        }
        let smtp = stage.smtp(PATIENCE);
        let to = [copy_for("user01@example.org")];
        stage.relay(&smtp, None, &to, &text("points 0")).await;
        let report = stage.report().await;
        assert_eq!(report.count(Counted::Message), 1);
        assert_eq!(report.count(Counted::Restored), 0);
        drop(smtp);
        stage.close().await;
    }
}

/// The mail that is delivered keeps its place, however many copies come.
#[tokio::test(flavor = "multi_thread")]
async fn no_more_copies_are_judged_at_once_than_the_limit() {
    let stage = Stage::judged_by(told()).await;
    let taken = async || {
        let turn = tokio::time::timeout(Duration::ZERO, stage.shadow.turns.0.acquire());
        turn.await.ok().and_then(Result::ok)
    };
    let mut held = Vec::new();
    while let Some(turn) = taken().await {
        held.push(turn);
        assert!(held.len() <= SHADOW_JUDGED_AT_ONCE);
    }
    assert_eq!(held.len(), SHADOW_JUDGED_AT_ONCE);
    drop(held);

    // A copy has its place until it is counted.
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    stage.relay(&smtp, None, &to, &text("points 0")).await;
    const POINT: PausePoint = PausePoint::ShadowWrite;
    stage.store.arm_pause(POINT).expect("armed");
    let body = text("points 1");
    {
        let mut relay = pin!(stage.relay(&smtp, None, &to, &body));
        tokio::select! {
            reply = &mut relay => panic!("it is not counted yet: {reply}"),
            () = stage.paused_at(POINT) => {}
        }
        let left = stage.shadow.turns.0.available_permits();
        stage.store.release_pause(POINT).expect("open");
        assert_starts(&relay.await, "250 2.0.0 Copy ");
        assert_eq!(left, SHADOW_JUDGED_AT_ONCE - 1);
    }
    drop(smtp);
    stage.close().await;
}

/// Mail of somebody a recipient knows is not deferred, so its copy is not said to
/// be.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_from_a_correspondent_would_not_have_waited() {
    let internet = Internet::at("127.0.53.71").await;
    let stage = internet.told().await;
    stage.shadows().await;
    let smtp = stage.smtp(PATIENCE);
    let to = [copy_for("user01@example.org")];
    let text = "From: friend@example.net\r\nX-Proof: aligned\r\nSubject: points 0\r\n\r\nHi\r\n";
    for expected in [1, 1] {
        let reply = stage.relay(&smtp, Some(NAMELESS), &to, text).await;
        assert_starts(&reply, "250 2.0.0 Copy ");
        assert_eq!(
            stage.report().await.count(Counted::AnswerWithheld),
            expected
        );
        stage.writes_to("friend@example.net").await;
    }
    drop(smtp);
    stage.close().await;
}
