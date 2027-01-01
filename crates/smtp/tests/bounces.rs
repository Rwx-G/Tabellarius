//! The bounces of what this server sent: what a peer is answered, and what each
//! report changes of its Delivery record.

#![forbid(unsafe_code)]

mod logs;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::collections::BTreeSet;
use std::future::poll_fn;
use std::io::Cursor;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::task::Poll;

use logs::Lines;
use scratch::Scratch;
use support::{
    EARLY, NO_RECORD, NOT_FOUND_NOW, NOW_UNIX_MS, PEER, SENT, Script, Stage, found, return_path,
};
use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_delivery::Delivery;
use tabellarius_directory::{
    AccountState, CreateAccountStore, Directory, DirectoryFamily, Resolution,
};
use tabellarius_identity::{
    BounceKeys, Identities, IdentityFamily, LimitsAsked, NewIdentity, RemoveSuppressionList,
    uses_of_domain,
};
use tabellarius_queue::{
    Answer, AnsweredCommand, AttemptResult, BounceReport, DeliveryRecord, DeliveryStatus,
    EnhancedCode, Envelope, Findings, Outbound, OutboundMessage, OutboundRecipient, OwnCause,
    QueueFamily, Recipient, Reply, Route, Source, TlsRequirement, delivery_record, submit,
};
use tabellarius_smtp::{BounceOutcome, Bounces, Event, Server};
use tabellarius_store::{
    DatabaseName, IntentRegistry, KeyringFamily, LifecycleRegistry, MailboxFamily, Registry,
    SequenceFamily, Spool, SpoolWriter, Store,
};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId};
use tabellarius_types::limits::{
    BOUNCE_KEY_TAKEN_AFTER, DELIVERY_REPORT_SOURCE_MAX_BYTES, SMTP_GUESSES_MAX, SPOOL_MEMORY_BYTES,
    SPOOL_PIECE_BYTES, SUPPRESSION_LIST_RETENTION,
};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::sending::{AllowedSender, SendingIdentityName, SendingIdentityType};

const QUEUE: DatabaseName = DatabaseName::Queue;
const TO: &str = "User01@example.net";
const IDENTITY: &str = "shop";

fn actor() -> Actor {
    Actor::new(Principal::LocalPeer { uid: 1000 })
}

fn named(name: &str) -> SendingIdentityName {
    SendingIdentityName::parse_typed(name).expect("a name")
}

fn delivery(number: u64) -> DeliveryId {
    DeliveryId::from_allocated(NonZeroU64::new(number).expect("not 0"))
}

fn registry() -> Registry {
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .family::<AuditFamily>()
        .family::<DirectoryFamily>()
        .family::<MailboxFamily>()
        .family::<AuthFamily>()
        .family::<IdentityFamily>()
        .family::<QueueFamily>();
    registry.build().expect("a registry")
}

/// A server that sent mail for the Sending identity [`IDENTITY`].
struct Site {
    scratch: Scratch,
    stage: Stage,
    keys: Arc<BounceKeys>,
    identities: Arc<Identities>,
    queue: Arc<Outbound>,
    outcomes: Arc<Mutex<Vec<BounceOutcome>>>,
}

impl Site {
    async fn open(test: &str) -> Self {
        let intents = IntentRegistry::builder()
            .handler(CreateAccountStore)
            .owned_flow::<RemoveSuppressionList>();
        let intents = intents.build().expect("a handler");
        let scratch = Scratch::open_with(std::env::temp_dir(), test, registry(), intents).await;
        let store = &scratch.store;
        let mail_host = DomainName::parse(support::MAIL_HOST).expect("a name");
        let hosts = HostSet::new(mail_host).expect("short");
        let directory = Directory::load(hosts, vec![uses_of_domain], store).await;
        let domain = DomainName::parse("example.org").expect("a name");
        let directory = directory.expect("loaded");
        let hosted = directory.create_domain(store, actor(), NOW_UNIX_MS, domain, None);
        hosted.await.expect("hosted");
        let identities = Identities::load(store).await.expect("loaded");
        let sender = AllowedSender::parse_typed("shop@example.org");
        let identity = NewIdentity {
            name: named(IDENTITY),
            kind: SendingIdentityType::Transactional,
            senders: BTreeSet::from([sender.expect("a sender")]),
            sources: BTreeSet::new(),
            limits: LimitsAsked::default(),
        };
        let created = identities.create(store, actor(), NOW_UNIX_MS, identity);
        created.await.expect("created");
        let keys = BounceKeys::load(store, NOW_UNIX_MS).await.expect("loaded");
        let (keys, identities) = (Arc::new(keys), Arc::new(identities));
        let mut stage = Stage::new(store.spool().clone());
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let counted = Arc::clone(&outcomes);
        let clock = Arc::clone(&stage.clock) as Arc<dyn Clock>;
        let queue = Outbound::new(Arc::clone(&clock)).with_suppressions(
            Arc::clone(&identities),
            Box::new(|| SUPPRESSION_LIST_RETENTION),
        );
        let queue = Arc::new(queue);
        let bounces = Bounces {
            store: Arc::clone(store),
            keys: Arc::clone(&keys),
            identities: Arc::clone(&identities),
            queue: Arc::clone(&queue),
            delivery: Arc::new(Delivery::new(Arc::clone(&clock))),
            clock,
            happened: Box::new(move |outcome| counted.lock().unwrap().push(outcome)),
        };
        let server = &stage.server;
        stage.server = Arc::new(Server {
            site: server.site.clone(),
            delivery: server.delivery.clone(),
            bounces: Arc::new(bounces),
            unsubscribes: server.unsubscribes.clone(),
            spool: server.spool.clone(),
            clock: server.clock.clone(),
            tls: server.tls.clone(),
            guesses: server.guesses.clone(),
            open: Default::default(),
        });
        Self {
            scratch,
            stage,
            keys,
            identities,
            queue,
            outcomes,
        }
    }

    fn store(&self) -> &Arc<Store> {
        &self.scratch.store
    }

    /// Queues a message to `recipients`, which are tried with `result` if there
    /// is any: a store gives their records the numbers from 1.
    async fn send(&self, recipients: &[&str], result: Option<AttemptResult>) {
        let recipient = |to: &&str| OutboundRecipient {
            recipient: Recipient {
                address: (*to).to_owned(),
                notify: None,
                original: None,
            },
            route: Route::External,
        };
        let message = OutboundMessage {
            source: Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN)),
            kind: SendingIdentityType::Transactional,
            envelope: Envelope {
                peer: PEER,
                hello: "client.example.org".to_owned(),
                client: OriginalClient {
                    address: None,
                    helo: None,
                },
                received_id: "a2b3c4d5e6f7".to_owned(),
                received: vec!["from client.example.org".to_owned()],
                size: 3,
                sender: Some("shop@example.org".to_owned()),
                smtputf8: false,
                returned: None,
                id: None,
                recipients: Vec::new(),
            },
            recipients: recipients.iter().map(recipient).collect(),
            findings: Findings::default(),
            tls: TlsRequirement::Opportunistic,
            submitted_at_unix_ms: NOW_UNIX_MS,
            expires_at_unix_ms: NOW_UNIX_MS + 1_000_000,
            body: || Cursor::new(b"a\r\n".to_vec()),
        };
        let store = self.store();
        let queued = submit(store, actor(), message, |_, batch| {
            store.submit(QUEUE, batch)
        });
        queued.await.expect("queued");
        if let Some(result) = result {
            self.finish(result).await;
        }
    }

    /// Records `result` for the recipients that are due.
    async fn finish(&self, result: AttemptResult) {
        let outbound = &self.queue;
        let busy = BTreeSet::new();
        let claim = outbound.claim(self.store(), NOW_UNIX_MS, &busy);
        let claim = claim.await.expect("read").expect("something is due");
        let results = claim.recipients.iter();
        let results = results.map(|recipient| (recipient.delivery, result.clone()));
        let results = results.collect();
        let finished = outbound.finish(self.store(), &claim, NOW_UNIX_MS, results);
        finished.await.expect("recorded");
    }

    /// The return path of the delivery `number`.
    fn return_path(&self, number: u64) -> String {
        let token = self.keys.token(self.store(), delivery(number));
        let token = token.expect("the store is open").expect("a key signs");
        format!("{token}@example.org")
    }

    async fn record(&self, number: u64) -> DeliveryRecord {
        let found = delivery_record(self.store(), delivery(number)).await;
        found.expect("read").expect("there")
    }

    /// What the last event of the delivery `number` keeps of a report.
    async fn reported(&self, number: u64) -> BounceReport {
        let record = self.record(number).await;
        assert_eq!(record.status, DeliveryStatus::BouncedAsync);
        let last = record.events.last().expect("an event");
        assert_eq!(last.kind, DeliveryStatus::BouncedAsync);
        let report = last.detail.report.clone();
        *report.expect("a report")
    }

    /// The delivery that put `address` on the Suppression list of the identity, if
    /// one did.
    async fn suppressed_by(&self, address: &str) -> Option<DeliveryId> {
        let identity = Source::Identity(SendingIdentityId::from_allocated(NonZeroU64::MIN));
        let address = AddressKey::of(address).expect("an address");
        let found = self
            .queue
            .suppression(self.store(), identity, &address, false);
        found.await.expect("read").map(|entry| entry.failure)
    }

    /// Everything `queue.db` holds that an op wrote.
    async fn dump(&self) -> String {
        let lifecycle = LifecycleRegistry::builder(&registry()).build();
        let lifecycle = lifecycle.expect("lifecycle");
        let dump = self.store().logical_dump(QUEUE, &lifecycle).await;
        dump.expect("dumped")
    }

    fn outcomes(&self) -> Vec<BounceOutcome> {
        std::mem::take(&mut *self.outcomes.lock().unwrap())
    }

    /// The codes a peer hears that brings `text` from `sender` to `to`: of the
    /// recipient, and of what follows. Nothing of it is left in the spool.
    async fn bring(&self, sender: &str, to: &str, text: &str) -> Vec<String> {
        let codes = self.hear(sender, to, text).await;
        self.scratch.assert_spool_is_empty();
        codes
    }

    /// The same, while others may have the spool.
    async fn hear(&self, sender: &str, to: &str, text: &str) -> Vec<String> {
        let said = format!(
            "EHLO a\r\nMAIL FROM:<{sender}>\r\nRCPT TO:<{to}>\r\nDATA\r\n{text}\r\n.\r\nQUIT\r\n"
        );
        *self.stage.site.max_message_size.lock().unwrap() = 10_000_000;
        let heard = self.stage.say(&said).await;
        assert_eq!((heard.delivered, heard.judged), (Vec::new(), Vec::new()));
        // Nobody is asked about its client, its sender or its text.
        assert_eq!(*self.stage.site.checked.lock().unwrap(), []);
        assert_eq!(*self.stage.site.looked_up.lock().unwrap(), []);
        let mut codes = codes_of(&heard.lines).split_off(3);
        codes.pop();
        if codes.get(1).is_some_and(|code| code != "354") {
            // The lines of the text are no commands.
            codes.truncate(2);
        }
        codes
    }

    /// Brings `text` from nobody to the return path of `number`, which is taken;
    /// gives what it came to.
    async fn bounce(&self, number: u64, text: &str) -> BounceOutcome {
        let heard = self.bring("", &self.return_path(number), text).await;
        assert_eq!(heard, TAKEN);
        let outcomes = self.outcomes();
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        outcomes[0]
    }
}

const TAKEN: [&str; 3] = ["250 2.1.5", "354", "250 2.0.0"];
const LATER: [&str; 3] = ["250 2.1.5", "354", "451 4.3.0"];
/// The recipient is refused, and so is its message.
const UNKNOWN: [&str; 2] = ["550 5.1.1", "554 5.5.1"];

fn codes_of(lines: &[String]) -> Vec<String> {
    support::codes(lines)
}

fn delivered() -> AttemptResult {
    AttemptResult::Delivered(Answer::from(Reply {
        host: "mx.example.net".into(),
        command: AnsweredCommand::EndOfData,
        code: 250,
        enhanced: None,
        text: "ok".to_owned(),
        remote_id: None,
    }))
}

/// A report with these groups of fields, one for each recipient.
fn report(recipients: &[&str]) -> String {
    format!(
        "From: MAILER-DAEMON@relay.example.net\r\n\
         Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n\
         --b\r\n\r\nSorry, secret-words.\r\n\
         --b\r\nContent-Type: message/delivery-status\r\n\r\n\
         Reporting-MTA: dns; relay.example.net\r\n\r\n{}\r\n\
         --b\r\nContent-Type: message/rfc822\r\n\r\nSubject: secret-subject\r\n\r\n\
         --b--",
        recipients.join("\r\n")
    )
}

/// The fields of a recipient that failed.
fn failed(original: Option<&str>, address: &str) -> String {
    let original = original.map_or(String::new(), |original| {
        format!("Original-Recipient: rfc822; {original}\r\n")
    });
    format!(
        "{original}Final-Recipient: rfc822; {address}\r\nAction: failed\r\nStatus: 5.1.1\r\n\
         Remote-MTA: dns; mx.example.net\r\n\
         Diagnostic-Code: smtp; 550 5.1.1 <{address}> is gone\r\n"
    )
}

fn went(action: &str, address: &str) -> String {
    format!("Final-Recipient: rfc822; {address}\r\nAction: {action}\r\nStatus: 4.4.1\r\n")
}

/// What is kept of [`failed`].
fn kept(text: Option<&str>) -> BounceReport {
    let code = EnhancedCode {
        class: 5,
        subject: 1,
        detail: 1,
    };
    BounceReport {
        reporting_host: Some("relay.example.net".to_owned()),
        remote_host: Some("mx.example.net".to_owned()),
        status: Some(code),
        code: Some(550),
        enhanced: Some(code),
        text: text.map(str::to_owned),
        is_another_address: text.is_none(),
    }
}

// ---------------------------------------------------------------------------
// The session

#[tokio::test]
async fn the_dialogues_have_the_tokens_of_the_stage() {
    let known = [SENT, NO_RECORD, NOT_FOUND_NOW, EARLY];
    for (number, name) in
        known
            .into_iter()
            .zip(["bounces", "refused-bounces", "refused-bounces", "bounces"])
    {
        let (_, stream) = support::DIALOGUES
            .iter()
            .find(|(known, _)| *known == name)
            .expect("a dialogue");
        assert!(stream.contains(&return_path(number)), "{number}");
    }
}

#[tokio::test]
async fn a_bounce_is_alone_in_its_transaction() {
    let scratch = Scratch::open("bounce-alone").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let ours = return_path(SENT);
    let with_copy = "user01@example.org.shadow.invalid";
    for other in ["user01@example.org", &ours, with_copy] {
        for (first, second) in [(ours.as_str(), other), (other, ours.as_str())] {
            let said = format!(
                "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{first}>\r\nRCPT TO:<{second}>\r\n\
                 DATA\r\na\r\n.\r\nQUIT\r\n"
            );
            let heard = stage
                .hear_from(support::RELAY, &[said.as_bytes()], false)
                .await;
            let codes = heard.codes();
            assert_eq!(codes[3..5], ["250 2.1.5", "452 4.5.3"], "{first} {second}");
            let taken = [
                heard.bounced.len(),
                heard.delivered.len() + heard.judged.len(),
            ];
            let is_ours = first == ours;
            assert_eq!(taken, [usize::from(is_ours), usize::from(!is_ours)]);
        }
    }
}

#[tokio::test]
async fn a_forged_token_is_refused_as_an_address_there_is_not_and_not_looked_up() {
    let scratch = Scratch::open("bounce-forged").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let forged = BounceToken::signed(1, delivery(SENT), |_| [0; BounceToken::MAC_BYTES]);
    let say = async |address: &str| {
        let said = format!("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{address}>\r\n");
        stage.say(&said).await
    };
    let guess = say("nobody@example.org").await;
    // Each is a guess, too: the peer has to wait after as many of them.
    for _ in 1..SMTP_GUESSES_MAX {
        assert_eq!(say(&format!("{forged}@example.org")).await, guess);
    }
    assert!(stage.bounces.sought.lock().unwrap().is_empty());
    let too_many = say(&format!("{forged}@example.org")).await;
    let expected = [Event::TooManyUnknownRecipients, Event::RecipientRefused];
    assert_eq!(too_many.events, expected);

    // No domain of this server: nobody relays for it either.
    let elsewhere = say(&format!("{forged}@elsewhere.example")).await;
    assert_eq!(elsewhere.codes().last().expect("a code"), "550 5.7.1");
}

#[tokio::test]
async fn an_address_that_looks_like_a_token_is_an_ordinary_one() {
    let scratch = Scratch::open("bounce-account").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let found = |tag| found(&[1], AccountState::Active, tag);
    stage.resolve_with(move |local_part, _| match local_part {
        "b+news" => found(Some("news")),
        _ => Resolution::Unknown,
    });
    let heard = stage
        .say("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<b+news@example.org>\r\nDATA\r\na\r\n.\r\n")
        .await;
    assert_eq!(heard.delivered.len(), 1);
    assert!(heard.bounced.is_empty());
}

#[tokio::test]
async fn the_start_of_a_long_message_is_kept_alone_and_in_memory() {
    let scratch = Scratch::open("bounce-long").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let size = 2 * DELIVERY_REPORT_SOURCE_MAX_BYTES;
    *stage.site.max_message_size.lock().unwrap() = size;
    let text: String = (0..)
        .map(|line| format!("line {line}\r\n"))
        .take(60_000)
        .collect();
    for (text, is_taken) in [(&text[..size], true), (&text[..size + 1], false)] {
        let said = format!(
            "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{}>\r\nBDAT {} LAST\r\n{text}QUIT\r\n",
            return_path(SENT),
            text.len()
        );
        let heard = stage.say(&said).await;
        let last = if is_taken { "250 2.0.0" } else { "552 5.3.4" };
        assert_eq!(heard.codes()[4], last);
        let kept: Vec<_> = heard.bounced.iter().map(|one| &one.text[..]).collect();
        let expected = &text.as_bytes()[..DELIVERY_REPORT_SOURCE_MAX_BYTES];
        assert_eq!(kept, vec![expected; usize::from(is_taken)]);
        scratch.assert_spool_is_empty();
        let not_received = std::mem::take(&mut *stage.bounces.not_received.lock().unwrap());
        assert_eq!(not_received, vec![SENT; usize::from(!is_taken)]);
    }
}

/// A bounce that has begun takes the memory of what came of it, and no more.
#[tokio::test]
async fn slow_senders_of_bounces_leave_the_memory_to_the_others() {
    let scratch = Scratch::open("bounce-slow").await;
    let spool = scratch.store.spool().clone();
    let stage = Stage::new(spool.clone());
    let begun = format!(
        "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{}>\r\nDATA\r\nSubject: a\r\n",
        return_path(SENT)
    );
    let many = SPOOL_MEMORY_BYTES / DELIVERY_REPORT_SOURCE_MAX_BYTES;
    let stays = || Script::new(&[begun.as_bytes()], true);
    let mut slow: Vec<_> = (0..many)
        .map(|_| Box::pin(stage.serve(stays(), PEER)))
        .collect();
    while spool.memory_in_use() < many * SPOOL_PIECE_BYTES {
        for session in &mut slow {
            let polled = poll_fn(|context| Poll::Ready(session.as_mut().poll(context))).await;
            assert!(polled.is_pending());
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(spool.memory_in_use(), many * SPOOL_PIECE_BYTES);
    let heard = stage.say(&format!("{begun}.\r\n")).await;
    assert_eq!(heard.codes().last().expect("a code"), "250 2.0.0");
    drop(slow);
}

/// Takes all the memory `spool` has left.
fn fill(spool: &Spool) -> Vec<SpoolWriter> {
    std::iter::from_fn(|| spool.receive_in_memory(SPOOL_PIECE_BYTES)).collect()
}

// ---------------------------------------------------------------------------
// What a report changes

#[tokio::test]
async fn a_failure_is_attributed_once_to_its_delivery_whoever_sends_it() {
    let site = Site::open("bounce-once").await;
    site.send(&[TO, "other@example.net"], Some(delivered()))
        .await;
    let text = report(&[&failed(Some("user01@EXAMPLE.net"), "user01@example.net")]);
    let to = site.return_path(1).to_uppercase();
    // A relay may put a sender of its own on a report.
    let heard = site.bring("relay@example.net", &to, &text).await;
    assert_eq!(heard, TAKEN);
    assert_eq!(site.outcomes(), [BounceOutcome::Attributed]);
    let expected = kept(Some("550 5.1.1 <user01@example.net> is gone"));
    assert_eq!(site.reported(1).await, expected);
    assert_eq!(site.record(2).await.status, DeliveryStatus::Delivered);
    assert_eq!(site.suppressed_by(TO).await, Some(delivery(1)));
    assert_eq!(site.suppressed_by("other@example.net").await, None);

    let before = site.dump().await;
    assert!(!before.contains("secret"), "{before}");
    assert_eq!(site.bounce(1, &text).await, BounceOutcome::FailedAlready);
    assert_eq!(site.dump().await, before);
}

#[tokio::test]
async fn a_failure_of_another_address_it_was_sent_on_to_says_so_and_has_no_text() {
    let site = Site::open("bounce-forwarded").await;
    site.send(&[TO], Some(delivered())).await;
    let text = report(&[&failed(
        Some("User01@example.net"),
        "hidden@elsewhere.example",
    )]);
    assert_eq!(site.bounce(1, &text).await, BounceOutcome::Attributed);
    assert_eq!(site.reported(1).await, kept(None));
    let dump = site.dump().await;
    assert!(!dump.contains("hidden"), "{dump}");
    for address in [TO, "hidden@elsewhere.example"] {
        assert_eq!(site.suppressed_by(address).await, None);
    }
}

#[tokio::test]
async fn ours_alone_is_taken_of_a_report_on_several_and_its_own_address_first() {
    let site = Site::open("bounce-several").await;
    site.send(&[TO, TO], Some(delivered())).await;
    let others = failed(None, "someone@example.net");
    let sent_on = failed(Some(TO), "hidden@elsewhere.example");
    let ours = failed(None, "user01@example.net");
    let text = report(&[&others, &sent_on, &ours]);
    assert_eq!(site.bounce(1, &text).await, BounceOutcome::Attributed);
    let expected = kept(Some("550 5.1.1 <user01@example.net> is gone"));
    assert_eq!(site.reported(1).await, expected);

    // The local part of a token forwarded in the encoding of RFC 3461.
    let encoded = failed(Some("User01+40example.net"), "hidden@elsewhere.example");
    let text = report(&[&others, &encoded]);
    let outcome = site.bounce(2, &text).await;
    assert_eq!(outcome, BounceOutcome::Attributed);
}

#[tokio::test]
async fn what_is_no_failure_of_ours_changes_nothing() {
    let site = Site::open("bounce-nothing").await;
    site.send(&[TO], Some(delivered())).await;
    let before = site.dump().await;
    let others = failed(None, "someone@example.net");
    let ours_late = went("delayed", TO);
    let answer = "From: user01@example.net\r\nAuto-Submitted: auto-replied\r\n\
                  Subject: Away\r\n\r\nI am away.";
    for (text, expected) in [
        (report(&[&others]), BounceOutcome::AnotherRecipient),
        (report(&[&ours_late]), BounceOutcome::NoFailure),
        (report(&[&went("relayed", TO)]), BounceOutcome::NoFailure),
        (report(&[&went("delivered", TO)]), BounceOutcome::NoFailure),
        (report(&[&others, &ours_late]), BounceOutcome::NoFailure),
        (report(&[]), BounceOutcome::NoReport),
        (answer.to_owned(), BounceOutcome::NoReport),
        (String::new(), BounceOutcome::NoReport),
    ] {
        assert_eq!(site.bounce(1, &text).await, expected, "{text}");
        // The Suppression lists are in it.
        assert_eq!(site.dump().await, before);
    }
}

#[tokio::test]
async fn a_report_in_words_alone_counts_from_nobody_only() {
    let site = Site::open("bounce-words").await;
    site.send(&[TO], Some(delivered())).await;
    let words = "From: MAILER-DAEMON@relay.example.net\r\nSubject: failure notice\r\n\r\n\
                 Hi. This is the qmail-send program at relay.example.net.\r\n\
                 I'm afraid I wasn't able to deliver your message to the following addresses.\r\n\
                 This is a permanent error; I've given up. Sorry it didn't work out.\r\n\r\n\
                 <user01@example.net>:\r\nSorry, no mailbox here by that name. (#5.1.1)\r\n\r\n\
                 --- Below this line is a copy of the message.\r\n\r\nSubject: a\r\n";
    let to = site.return_path(1);
    let heard = site.bring("user01@example.net", &to, words).await;
    assert_eq!(heard, TAKEN);
    assert_eq!(site.outcomes(), [BounceOutcome::NoReport]);
    assert_eq!(site.record(1).await.status, DeliveryStatus::Delivered);
    assert_eq!(site.bounce(1, words).await, BounceOutcome::Attributed);
    assert!(!site.reported(1).await.is_another_address);
}

#[tokio::test]
async fn one_that_failed_stays_as_it_is() {
    let site = Site::open("bounce-failed").await;
    let refused = AttemptResult::Refused(Answer::Own(OwnCause::NoMx));
    site.send(&[TO], Some(refused)).await;
    let before = site.dump().await;
    let text = report(&[&failed(None, TO)]);
    assert_eq!(site.bounce(1, &text).await, BounceOutcome::FailedAlready);
    assert_eq!(site.dump().await, before);
    let record = site.record(1).await;
    assert_eq!(record.status, DeliveryStatus::BouncedSync);
}

/// A receiver may ask whether the return path works before it answers us: that
/// has to be a yes.
#[tokio::test]
async fn one_that_waits_for_its_result_is_known_and_its_bounce_comes_again() {
    let site = Site::open("bounce-early").await;
    site.send(&[TO], None).await;
    let to = site.return_path(1);
    let call = format!("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{to}>\r\nQUIT\r\n");
    let heard = site.stage.say(&call).await;
    assert_eq!(heard.codes()[3], "250 2.1.5");
    assert_eq!(site.outcomes(), []);

    let text = report(&[&failed(None, TO)]);
    let before = site.dump().await;
    assert_eq!(site.bring("", &to, &text).await, LATER);
    assert_eq!(site.outcomes(), [BounceOutcome::Early]);
    assert_eq!(site.dump().await, before);
    site.finish(delivered()).await;
    assert_eq!(site.bounce(1, &text).await, BounceOutcome::Attributed);
}

// ---------------------------------------------------------------------------
// Whose token it is

#[tokio::test]
async fn a_forged_bounce_changes_nothing_and_has_a_count_of_its_own() {
    let site = Site::open("bounce-forgeries").await;
    site.send(&[TO], Some(delivered())).await;
    let before = site.dump().await;
    let text = report(&[&failed(None, TO)]);
    let key = site.keys.shown()[0].version;
    let signed = |version| BounceToken::signed(version, delivery(1), |_| [7; 16]);
    for (token, expected) in [
        (signed(key), BounceOutcome::Forged),
        (signed(key + 1), BounceOutcome::UnknownKey),
    ] {
        let to = format!("{token}@example.org");
        assert_eq!(site.bring("", &to, &text).await, UNKNOWN);
        assert_eq!(site.outcomes(), [expected]);
    }
    // As one whose record was pruned.
    let to = site.return_path(99);
    assert_eq!(site.bring("", &to, &text).await, UNKNOWN);
    assert_eq!(site.outcomes(), [BounceOutcome::UnknownRecord]);
    assert_eq!(site.dump().await, before);
}

/// Without the table of the records, whatever reads it fails.
#[tokio::test]
async fn a_flood_of_forged_tokens_reads_nothing_of_the_queue() {
    let site = Site::open("bounce-flood").await;
    site.send(&[TO], Some(delivered())).await;
    let gone = "ALTER TABLE delivery_records RENAME TO gone";
    site.store().tamper(QUEUE, gone).await.expect("renamed");
    let version = site.keys.shown()[0].version;
    for mac in 0..SMTP_GUESSES_MAX as u8 {
        let token = BounceToken::signed(version, delivery(1), |_| [mac; 16]);
        let to = format!("{token}@example.org");
        assert_eq!(site.bring("", &to, "a").await, UNKNOWN);
        assert_eq!(site.outcomes(), [BounceOutcome::Forged]);
    }
    let heard = site.bring("", &site.return_path(1), "a").await;
    assert_eq!(heard[0], "451 4.3.0");
    assert_eq!(site.outcomes(), [BounceOutcome::StoreFailed]);
}

#[tokio::test]
async fn a_report_that_cannot_be_committed_comes_again() {
    let site = Site::open("bounce-store-down").await;
    site.send(&[TO], Some(delivered())).await;
    let gone = "ALTER TABLE delivery_events RENAME TO gone";
    site.store().tamper(QUEUE, gone).await.expect("renamed");
    let text = report(&[&failed(None, TO)]);
    let heard = site.bring("", &site.return_path(1), &text).await;
    assert_eq!(heard, LATER);
    assert_eq!(site.outcomes(), [BounceOutcome::StoreFailed]);
}

#[tokio::test]
async fn a_token_of_the_key_before_is_taken_for_its_time() {
    let site = Site::open("bounce-rotated").await;
    site.send(&[TO, TO], Some(delivered())).await;
    let [first, second] = [1, 2].map(|number| site.return_path(number));
    let rotated = site.keys.rotate(site.store(), actor(), NOW_UNIX_MS);
    rotated.await.expect("rotated");
    let text = report(&[&failed(None, TO)]);
    site.stage.clock.elapse(BOUNCE_KEY_TAKEN_AFTER);
    assert_eq!(site.bring("", &first, &text).await, TAKEN);
    assert_eq!(site.outcomes(), [BounceOutcome::Attributed]);
    site.stage.clock.elapse(std::time::Duration::from_millis(1));
    assert_eq!(site.bring("", &second, &text).await, UNKNOWN);
    assert_eq!(site.outcomes(), [BounceOutcome::UnknownKey]);
    assert_eq!(site.bounce(2, &text).await, BounceOutcome::Attributed);
}

#[tokio::test]
async fn a_suspended_identity_has_its_bounces_and_a_deleted_one_has_none() {
    let site = Site::open("bounce-identity").await;
    site.send(&[TO, TO], Some(delivered())).await;
    let text = report(&[&failed(None, TO)]);
    let (store, identities) = (site.store(), &site.identities);
    let suspended = identities.suspend(store, actor(), NOW_UNIX_MS, named(IDENTITY));
    suspended.await.expect("suspended");
    assert_eq!(site.bounce(1, &text).await, BounceOutcome::Attributed);
    let deleted = identities.delete(store, actor(), NOW_UNIX_MS, named(IDENTITY));
    deleted.await.expect("deleted");
    let heard = site.bring("", &site.return_path(2), &text).await;
    assert_eq!(heard, UNKNOWN);
    assert_eq!(site.outcomes(), [BounceOutcome::IdentityDeleted]);
    assert_eq!(site.record(2).await.status, DeliveryStatus::Delivered);
}

#[tokio::test]
async fn the_log_of_a_bounce_names_its_delivery_and_nobody() {
    let site = Site::open("bounce-logs").await;
    site.send(&[TO], Some(delivered())).await;
    let (lines, _guards) = Lines::capture();
    let text = report(&[&failed(None, TO)]);
    assert_eq!(site.bounce(1, &text).await, BounceOutcome::Attributed);
    let logged = lines.take();
    assert_eq!(logged.lines().count(), 1, "{logged}");
    let (id, outcome) = (delivery(1).to_string(), BounceOutcome::Attributed.name());
    assert!(logged.contains(&id) && logged.contains(outcome), "{logged}");
    for secret in ["example", "user01", "gone", "192.0.2", "b+", IDENTITY] {
        assert!(!logged.contains(secret), "{logged}");
    }
}

/// Each outcome there is happens here, so one that is added needs its case.
#[tokio::test]
async fn each_outcome_is_counted_when_it_happens_under_a_name_of_its_own() {
    let site = Site::open("bounce-outcomes").await;
    site.send(&[TO, TO], Some(delivered())).await;
    site.send(&[TO], None).await;
    let [first, second, early] = [1, 2, 3].map(|number| site.return_path(number));
    let version = site.keys.shown()[0].version;
    let signed = |version| BounceToken::signed(version, delivery(1), |_| [7; 16]).to_string();
    let forged = format!("{}@example.org", signed(version));
    let unknown_key = format!("{}@example.org", signed(version + 1));
    let text = report(&[&failed(None, TO)]);
    let others = report(&[&failed(None, "someone@example.net")]);
    let late = report(&[&went("delayed", TO)]);
    for (to, text) in [
        (&first, &*text),
        (&first, &text),
        (&second, ""),
        (&second, &late),
        (&second, &others),
        (&early, &text),
        (&forged, ""),
        (&unknown_key, ""),
        (&site.return_path(99), ""),
    ] {
        site.bring("", to, text).await;
    }
    let held = fill(site.store().spool());
    let heard = site.hear("", &second, &text).await;
    assert_eq!(heard, LATER);
    drop(held);
    let deleted = site
        .identities
        .delete(site.store(), actor(), NOW_UNIX_MS, named(IDENTITY));
    deleted.await.expect("deleted");
    site.bring("", &second, &text).await;
    let gone = "ALTER TABLE delivery_records RENAME TO gone";
    site.store().tamper(QUEUE, gone).await.expect("renamed");
    site.bring("", &second, &text).await;

    let names = |outcomes: &[BounceOutcome]| -> Vec<_> {
        let mut names: Vec<_> = outcomes.iter().map(|one| one.name()).collect();
        names.sort_unstable();
        names
    };
    let happened = names(&site.outcomes());
    assert_eq!(happened, names(BounceOutcome::ALL));
    let apart: BTreeSet<_> = happened.iter().collect();
    assert_eq!(apart.len(), happened.len());
}
