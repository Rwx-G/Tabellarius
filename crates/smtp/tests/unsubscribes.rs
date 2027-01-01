//! The mail to the addresses by which a recipient of List mail unsubscribes: what
//! a peer is answered, and what it changes.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the signatures use the rest")]
mod hosted;
mod logs;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::collections::BTreeSet;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use logs::Lines;
use scratch::Scratch;
use support::{
    EARLY, NO_RECORD, NOT_FOUND_NOW, NOW_UNIX_MS, SENT, certificate, found, unsubscribe_address,
};
use tabellarius_directory::{AccountState, Resolution};
use tabellarius_identity::{
    LimitsAsked, ListRecipients, NewIdentity, RemoveSuppressionList, SuppressionCause,
    SuppressionPeriod,
};
use tabellarius_queue::{DeliveryStatus, QueueFamily, Source, TlsRequirement, UnsubscribeWay};
use tabellarius_smtp::{Event, MailedUnsubscribes, Server};
use tabellarius_store::{DatabaseName, IntentRegistry, PausePoint};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId, SendingRecipientId};
use tabellarius_types::limits::{SMTP_GUESSES_MAX, SPOOL_PIECE_BYTES, SUPPRESSION_LIST_RETENTION};
use tabellarius_types::sending::{AllowedSender, SendingIdentityName, SendingIdentityType};
use tabellarius_types::unsubscribe::{UnsubscribeOutcome, UnsubscribeToken, Unsubscriber};
use tokio::time::timeout;

const IDENTITY: &str = "news";
const TO: &str = "User01@example.net";

// ---------------------------------------------------------------------------
// The session

#[tokio::test]
async fn the_dialogues_have_the_tokens_of_the_stage() {
    let (taken, refused) = ("unsubscribes", "refused-unsubscribes");
    for (number, name) in [
        (SENT, taken),
        (EARLY, taken),
        (NO_RECORD, refused),
        (NOT_FOUND_NOW, refused),
    ] {
        let mut dialogues = support::DIALOGUES.iter();
        let (_, stream) = dialogues.find(|(known, _)| *known == name).expect("there");
        assert!(stream.contains(&unsubscribe_address(number)), "{number}");
    }
}

/// Whoever sends it, whatever it says, and in any case of the address.
#[tokio::test]
async fn any_message_to_the_address_unsubscribes_and_none_of_it_is_kept() {
    let scratch = Scratch::open("unsubscribe-any").await;
    let stage = support::Stage::new(scratch.store.spool().clone());
    let ours = unsubscribe_address(SENT);
    let long = "a\r\n".repeat(1_000);
    *stage.site.max_message_size.lock().unwrap() = long.len();
    for (sender, to, text) in [
        ("", ours.clone(), ""),
        (
            "user01@example.net",
            ours.clone(),
            "Subject: unsubscribe\r\n\r\n",
        ),
        (
            "other@elsewhere.example",
            ours.to_uppercase(),
            "Subject: no\r\n",
        ),
        ("user01@example.net", ours, &long),
    ] {
        let said = format!(
            "EHLO a\r\nMAIL FROM:<{sender}>\r\nRCPT TO:<{to}>\r\nDATA\r\n{text}.\r\nQUIT\r\n"
        );
        let heard = stage.say(&said).await;
        assert_eq!(heard.codes()[3..6], ["250 2.1.5", "354", "250 2.0.0"]);
        assert_eq!(heard.unsubscribed, [(SENT, NOW_UNIX_MS)]);
        assert!(heard.delivered.is_empty() && heard.bounced.is_empty());
        // Nobody is asked about its client, its sender or its text.
        assert_eq!(*stage.site.checked.lock().unwrap(), []);
        assert_eq!(*stage.site.looked_up.lock().unwrap(), []);
        scratch.assert_spool_is_empty();
    }
}

/// Next to a bounce, which holds what came of it.
#[tokio::test]
async fn a_message_that_is_on_its_way_takes_no_memory() {
    let scratch = Scratch::open("unsubscribe-slow").await;
    let spool = scratch.store.spool().clone();
    let stage = support::Stage::new(spool.clone());
    let begun = [unsubscribe_address(SENT), support::return_path(SENT)].map(|to| {
        let text = "Subject: a\r\n";
        let said = format!("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{to}>\r\nDATA\r\n{text}");
        support::Script::new(&[said.as_bytes()], true)
    });
    let mut sessions = begun.map(|script| Box::pin(stage.serve(script, support::PEER)));
    let mut rounds_left = None;
    while rounds_left != Some(0) {
        for session in &mut sessions {
            let polled = poll_fn(|context| Poll::Ready(session.as_mut().poll(context))).await;
            assert!(polled.is_pending());
        }
        assert!(spool.memory_in_use() <= SPOOL_PIECE_BYTES);
        rounds_left = match rounds_left {
            None if spool.memory_in_use() == 0 => None,
            left => Some(left.unwrap_or(100) - 1),
        };
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn such_a_recipient_is_alone_in_its_transaction() {
    let scratch = Scratch::open("unsubscribe-alone").await;
    let stage = support::Stage::new(scratch.store.spool().clone());
    let ours = unsubscribe_address(SENT);
    let bounce = support::return_path(SENT);
    let with_copy = "user01@example.org.shadow.invalid";
    for other in ["user01@example.org", &ours, &bounce, with_copy] {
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
            let others = heard.delivered.len() + heard.judged.len() + heard.bounced.len();
            let is_ours = first == ours;
            let taken = [heard.unsubscribed.len(), others];
            assert_eq!(taken, [usize::from(is_ours), usize::from(!is_ours)]);
        }
    }
}

/// Who guesses costs a row by its key each time, and no more than so many.
#[tokio::test]
async fn a_forged_token_is_a_guess_and_learns_what_an_unknown_recipient_does() {
    let scratch = Scratch::open("unsubscribe-forged").await;
    let stage = support::Stage::new(scratch.store.spool().clone());
    let of = Unsubscriber {
        recipient: SendingRecipientId::from_allocated(std::num::NonZeroU64::MIN),
        delivery: peers::delivery(SENT),
    };
    let address = AddressKey::of("user01@example.net").expect("an address");
    let mac = [0; UnsubscribeToken::MAC_BYTES];
    let forged = UnsubscribeToken::signed(1, of, support::id_holder(&address), |_| mac);
    let forged = forged.local_part();
    let sought = || stage.unsubscribes.sought.lock().unwrap().len();
    let say = async |address: &str| {
        let said = format!("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{address}>\r\n");
        stage.say(&said).await
    };
    let guess = say("nobody@example.org").await;
    for _ in 1..SMTP_GUESSES_MAX {
        assert_eq!(say(&format!("{forged}@example.org")).await, guess);
    }
    assert_eq!(sought(), SMTP_GUESSES_MAX - 1);
    let too_many = say(&format!("{forged}@example.org")).await;
    let expected = [Event::TooManyUnknownRecipients, Event::RecipientRefused];
    assert_eq!(too_many.events, expected);
    let elsewhere = say(&format!("{forged}@elsewhere.example")).await;
    assert_eq!(elsewhere.codes().last().expect("a code"), "550 5.7.1");
    assert_eq!(sought(), SMTP_GUESSES_MAX, "another domain is not ours");

    // That it would have to be alone tells that a token is one of ours.
    let first = "user01@example.org>\r\nRCPT TO:<";
    let with_another = say(&format!("{first}{forged}@example.org")).await;
    let codes = with_another.codes();
    assert_eq!(codes[3..], ["250 2.1.5", "550 5.1.1"]);
}

#[tokio::test]
async fn an_address_that_looks_like_a_token_is_an_ordinary_one() {
    let scratch = Scratch::open("unsubscribe-account").await;
    let stage = support::Stage::new(scratch.store.spool().clone());
    let found = |tag| found(&[1], AccountState::Active, tag);
    stage.resolve_with(move |local_part, _| match local_part {
        "u+news" => found(Some("news")),
        _ => Resolution::Unknown,
    });
    let said = "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<u+news@example.org>\r\nDATA\r\na\r\n.\r\n";
    let heard = stage.say(said).await;
    assert_eq!(heard.delivered.len(), 1);
    assert!(heard.unsubscribed.is_empty());
}

/// The recipient alone is a call-back, and a message that is cut is none.
#[tokio::test]
async fn what_ends_before_its_message_is_there_changes_nothing() {
    let scratch = Scratch::open("unsubscribe-cut").await;
    let stage = support::Stage::new(scratch.store.spool().clone());
    let ours = unsubscribe_address(SENT);
    let begun = format!("EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<{ours}>\r\n");
    for end in [
        "QUIT\r\n",
        "RSET\r\n",
        "DATA\r\n",
        "DATA\r\na\r\n",
        "BDAT 9 LAST\r\na\r\n",
    ] {
        let heard = stage.say(&format!("{begun}{end}")).await;
        assert_eq!(heard.codes()[3], "250 2.1.5");
        assert_eq!(heard.unsubscribed, [], "{end:?}");
        scratch.assert_spool_is_empty();
    }
    let most = *stage.site.max_message_size.lock().unwrap();
    let too_long = format!("{begun}BDAT {} LAST\r\n{}", most + 1, "a".repeat(most + 1));
    let heard = stage.say(&too_long).await;
    assert_eq!(heard.codes()[4], "552 5.3.4");
    assert_eq!(heard.unsubscribed, []);
    let not_received = stage.unsubscribes.not_received.lock().unwrap();
    assert_eq!(not_received.last(), Some(&SENT));
}

// ---------------------------------------------------------------------------
// What it changes

fn actor() -> Actor {
    Actor::new(Principal::System)
}

fn named() -> SendingIdentityName {
    SendingIdentityName::parse_typed(IDENTITY).expect("a name")
}

/// A server that sent List mail of [`IDENTITY`] to [`TO`].
struct Site {
    sent: peers::Stage,
    stage: support::Stage,
    identity: SendingIdentityId,
    outcomes: Arc<Mutex<Vec<UnsubscribeOutcome>>>,
}

impl Site {
    async fn open(test: &str) -> Self {
        let registry = hosted::families().family::<QueueFamily>().build();
        let intents = IntentRegistry::builder()
            .handler(tabellarius_directory::CreateAccountStore)
            .owned_flow::<RemoveSuppressionList>();
        let intents = intents.build().expect("handlers");
        let sent = peers::Stage::open_with(test, registry.expect("a registry"), intents).await;
        let store = &sent.scratch.store;
        let hosted = hosted::Hosted::load(store).await;
        hosted.host("example.org").await;
        let sender = AllowedSender::parse_typed("news@example.org");
        let identity = NewIdentity {
            name: named(),
            kind: SendingIdentityType::List,
            senders: BTreeSet::from([sender.expect("a sender")]),
            sources: BTreeSet::new(),
            limits: LimitsAsked::default(),
        };
        let now = sent.clock.now_unix_ms();
        let created = sent.identities.create(store, actor(), now, identity);
        created.await.expect("created");
        let (identity, _) = sent.identities.snapshot().named(&named()).expect("there");
        let text = b"From: news@example.org\r\n\r\na\r\n";
        let tls = TlsRequirement::Opportunistic;
        let mut message = peers::message(&[TO], text, tls, now);
        message.source = Source::Identity(identity);
        message.kind = SendingIdentityType::List;
        sent.queue(message).await;

        let mut stage = support::Stage::new(store.spool().clone());
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let counted = Arc::clone(&outcomes);
        let server = &stage.server;
        stage.server = Arc::new(Server {
            site: server.site.clone(),
            delivery: server.delivery.clone(),
            bounces: server.bounces.clone(),
            unsubscribes: Arc::new(MailedUnsubscribes {
                store: Arc::clone(store),
                unsubscribes: Arc::clone(&sent.unsubscribes),
                happened: Arc::new(move |outcome| counted.lock().unwrap().push(outcome)),
            }),
            spool: server.spool.clone(),
            clock: server.clock.clone(),
            tls: server.tls.clone(),
            guesses: server.guesses.clone(),
            open: Default::default(),
        });
        Self {
            sent,
            stage,
            identity,
            outcomes,
        }
    }

    async fn tamper(&self, database: DatabaseName, change: &'static str) {
        let store = &self.sent.scratch.store;
        store.tamper(database, change).await.expect("changed");
    }

    /// The address of the copy of [`TO`].
    async fn address(&self) -> String {
        let (store, unsubscribes) = (&self.sent.scratch.store, &self.sent.unsubscribes);
        let source = Source::Identity(self.identity);
        let to = vec![AddressKey::of(TO).expect("an address")];
        let listed = unsubscribes.recipients(store, source, to).await;
        let ListRecipients::Of(listed) = listed.expect("read") else {
            panic!("the identity sends List mail");
        };
        let of = Unsubscriber {
            recipient: listed[0].expect("noted"),
            delivery: peers::delivery(1),
        };
        let address = AddressKey::of(TO).expect("an address");
        let token = unsubscribes.token(of, source, &address);
        let token = token.expect("a key signs");
        format!("{}@example.org", token.local_part())
    }

    /// The codes a peer hears that sends to `to`, and what it came to.
    async fn bring(&self, to: &str) -> (Vec<String>, Vec<UnsubscribeOutcome>) {
        let said = format!(
            "EHLO a\r\nMAIL FROM:<user01@example.net>\r\nRCPT TO:<{to}>\r\nDATA\r\n.\r\nQUIT\r\n"
        );
        let codes = self.stage.say(&said).await.codes();
        self.sent.scratch.assert_spool_is_empty();
        let outcomes = std::mem::take(&mut *self.outcomes.lock().unwrap());
        (codes[3..codes.len() - 1].to_vec(), outcomes)
    }

    async fn cause(&self) -> Option<SuppressionCause> {
        let (store, key) = (&self.sent.scratch.store, AddressKey::of(TO).expect("one"));
        let period = SuppressionPeriod {
            now_unix_ms: self.sent.clock.now_unix_ms(),
            lasts: SUPPRESSION_LIST_RETENTION,
        };
        let identities = &self.sent.identities;
        let entry = identities.suppression(store, self.identity, &key, period);
        entry.await.expect("read").map(|entry| entry.cause)
    }
}

const TAKEN: [&str; 3] = ["250 2.1.5", "354", "250 2.0.0"];
const LATER: [&str; 3] = ["250 2.1.5", "354", "451 4.3.0"];

#[tokio::test]
async fn a_message_puts_its_recipient_on_the_list_and_another_one_changes_nothing() {
    let site = Site::open("mailed").await;
    let to = site.address().await;
    assert_eq!(site.cause().await, None);
    let (lines, _guards) = Lines::capture();
    let (codes, outcomes) = site.bring(&to).await;
    let logged = lines.take();
    assert_eq!(codes, TAKEN);
    assert_eq!(outcomes, [UnsubscribeOutcome::Unsubscribed]);
    assert_eq!(site.cause().await, Some(SuppressionCause::Unsubscribed));
    let record = site.sent.record(1).await;
    // It waited still: that copy does not leave.
    assert_eq!(record.status, DeliveryStatus::Suppressed);
    let [.., asked, ended] = &record.events[..] else {
        panic!("two events");
    };
    assert_eq!(asked.detail.unsubscribed_by, Some(UnsubscribeWay::Mail));
    let by = ended.detail.suppressed_by.expect("the entry");
    assert_eq!(by.cause, SuppressionCause::Unsubscribed);

    // The log names the delivery and nobody.
    let id: DeliveryId = peers::delivery(1);
    assert!(logged.contains(&id.to_string()), "{logged}");
    let (local_part, _) = to.split_once('@').expect("a domain");
    for secret in [
        "example", "user01", "User01", "192.0.2", local_part, IDENTITY,
    ] {
        assert!(!logged.contains(secret), "{logged}");
    }

    let (codes, outcomes) = site.bring(&to).await;
    assert_eq!(codes, TAKEN);
    assert_eq!(outcomes, [UnsubscribeOutcome::Again]);
    assert_eq!(site.sent.record(1).await.events, record.events);
}

/// A session may end, or its time be over, while the commit waits for the disk.
#[tokio::test]
async fn one_whose_session_goes_away_is_counted_and_logged_all_the_same() {
    let site = Site::open("mailed-gone").await;
    let to = site.address().await;
    let store = &site.sent.scratch.store;
    let (lines, _guards) = Lines::capture();
    store.arm_pause(PausePoint::WriterCommit).expect("open");
    {
        let mut bringing = pin!(site.bring(&to));
        let is_paused = || store.wait_paused(PausePoint::WriterCommit, Duration::ZERO);
        while !is_paused().expect("open") {
            let early = timeout(Duration::from_millis(1), bringing.as_mut()).await;
            assert!(early.is_err(), "it waits for the commit");
        }
    }
    assert_eq!(*site.outcomes.lock().unwrap(), []);
    store.release_pause(PausePoint::WriterCommit).expect("open");
    site.sent.unsubscribes.finish().await;
    let outcomes = std::mem::take(&mut *site.outcomes.lock().unwrap());
    assert_eq!(outcomes, [UnsubscribeOutcome::Unsubscribed]);
    assert!(lines.take().contains("unsubscribe received"));
    assert_eq!(site.cause().await, Some(SuppressionCause::Unsubscribed));
}

/// The Delivery history is kept for a month, and the links work for half a year.
#[tokio::test]
async fn an_unsubscribe_outlives_the_history_of_its_message() {
    let site = Site::open("mailed-pruned").await;
    let to = site.address().await;
    for change in [
        "DELETE FROM delivery_events",
        "DELETE FROM outbound_recipients",
        "DELETE FROM delivery_records",
    ] {
        site.tamper(DatabaseName::Queue, change).await;
    }
    let (codes, outcomes) = site.bring(&to).await;
    assert_eq!(codes, TAKEN);
    assert_eq!(outcomes, [UnsubscribeOutcome::Unsubscribed]);
    assert_eq!(site.cause().await, Some(SuppressionCause::Unsubscribed));
}

#[tokio::test]
async fn one_that_cannot_be_written_comes_again() {
    let site = Site::open("mailed-down").await;
    let to = site.address().await;
    let gone = "ALTER TABLE delivery_events RENAME TO gone";
    site.tamper(DatabaseName::Queue, gone).await;
    let (codes, outcomes) = site.bring(&to).await;
    assert_eq!(codes, LATER);
    assert_eq!(outcomes, [UnsubscribeOutcome::StoreFailed]);
    assert_eq!(site.cause().await, None, "both or nothing");
    let back = "ALTER TABLE gone RENAME TO delivery_events";
    site.tamper(DatabaseName::Queue, back).await;
    assert_eq!(site.bring(&to).await.1, [UnsubscribeOutcome::Unsubscribed]);
}

/// A database that is put back gives the same ids again. A mail of before does
/// nothing to whoever has the id then, in any of its forms.
#[tokio::test]
async fn an_address_of_before_is_of_nobody_once_another_has_the_id() {
    let site = Site::open("mailed-again").await;
    let to = site.address().await;
    for change in [
        "UPDATE sending_recipients SET address = 'other@example.net', recipient = 'other'",
        "UPDATE sending_recipients SET address = 'user01@example.net', identity = identity + 1",
    ] {
        site.tamper(DatabaseName::Queue, change).await;
        let before = site.sent.record(1).await;
        let (codes, outcomes) = site.bring(&to).await;
        assert_eq!(codes[0], "550 5.1.1");
        assert_eq!(outcomes, [UnsubscribeOutcome::Forged]);
        let listed = site.sent.scratch.store.read(DatabaseName::Queue, |reader| {
            reader.query_row("SELECT count(*) FROM sending_suppressions", [], |row| {
                row.get(0)
            })
        });
        let listed: i64 = listed.await.expect("read");
        assert_eq!(listed, 0);
        assert_eq!(site.sent.record(1).await, before);
    }
}

#[tokio::test]
async fn a_recipient_who_is_not_known_any_more_is_refused_like_a_forged_token() {
    let site = Site::open("mailed-unknown").await;
    let to = site.address().await;
    let (local_part, _) = to.split_once('@').expect("a domain");
    let token = UnsubscribeToken::read_local_part(local_part).expect("a token");
    let of = site
        .sent
        .unsubscribes
        .find(&site.sent.scratch.store, &token);
    let of = of.await.expect("ours");
    let version = token.key_version();
    let address = AddressKey::of(TO).expect("an address");
    let holder = support::id_holder(&address);
    let mac = [7; UnsubscribeToken::MAC_BYTES];
    let forged = UnsubscribeToken::signed(version, of, holder, |_| mac);
    let forged = format!("{}@example.org", forged.local_part());
    let (refused, outcomes) = site.bring(&forged).await;
    assert_eq!(refused[0], "550 5.1.1");
    assert_eq!(outcomes, [UnsubscribeOutcome::Forged]);

    let (store, now) = (&site.sent.scratch.store, site.sent.clock.now_unix_ms());
    let deleted = site.sent.identities.delete(store, actor(), now, named());
    deleted.await.expect("deleted");
    let (codes, outcomes) = site.bring(&to).await;
    assert_eq!(codes, refused);
    assert_eq!(outcomes, [UnsubscribeOutcome::NotKnown]);

    // A deletion that stopped before its end leaves some of them for a while.
    let left = "INSERT INTO sending_recipients VALUES (1, 1, 'user01@example.net', 'user01', 1)";
    site.tamper(DatabaseName::Queue, left).await;
    let (codes, outcomes) = site.bring(&to).await;
    assert_eq!(codes, refused);
    assert_eq!(outcomes, [UnsubscribeOutcome::NotKnown]);
}
