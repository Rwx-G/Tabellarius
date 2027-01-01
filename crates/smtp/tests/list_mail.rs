//! The copies of List mail, through the queue and the delivery: the link and the
//! address of each recipient, under the signatures, and what none of it changes.

#![forbid(unsafe_code)]

#[path = "support/certificate.rs"]
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod certificate;
#[expect(dead_code, reason = "the tests of the signatures use the rest")]
mod hosted;
#[expect(dead_code, reason = "the tests of the delivery use the rest")]
mod peers;
#[expect(dead_code, reason = "the tests of the server use the rest")]
mod scratch;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use hosted::{Hosted, families};
use peers::{
    CONNECT, Conversation, END, Gate, Peer, Say, Shake, Stage, Tls, WEB_HOST, reply, works,
};
use tabellarius_identity::{
    LimitsAsked, ListRecipients, NewIdentity, RemoveSuppressionList, SuppressionPeriod,
    known_recipient,
};
use tabellarius_queue::{
    Answer, DeliveryStatus, FallbackCause, Outbound, OwnCause, QueueFamily, Source, TlsFallback,
    TlsRequirement, TlsWay, UnsubscribeWay,
};
use tabellarius_smtp::outbound::{Signer, signatures_of};
use tabellarius_store::{DatabaseName, IntentRegistry};
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AllocatedId, SendingIdentityId};
use tabellarius_types::limits::{
    OUTBOUND_RECIPIENTS_MAX, SUPPRESSION_LIST_RETENTION, outbound_retry_pause,
};
use tabellarius_types::sending::{AllowedSender, SendingIdentityName, SendingIdentityType};
use tabellarius_types::unsubscribe::{
    UNSUBSCRIBE_PATH, UnsubscribeOutcome, UnsubscribeToken, Unsubscriber,
};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const DOMAIN: &str = "example.org";
const TEXT: &str = "From: News <news@example.org>\r\nSubject: hello\r\nList-Id: <news>\r\n\r\n\
                    hello\r\n";

fn actor() -> Actor {
    Actor::new(Principal::System)
}

struct Site {
    stage: Stage,
    hosted: Hosted,
}

/// A copy, as a server had it.
struct Copy {
    /// Its one recipient, and what it bounces to.
    to: String,
    return_path: String,
    text: String,
}

impl Site {
    /// A server that hosts [`DOMAIN`] with its keys, and whose mail goes to one
    /// that answers as `peer` for two domains.
    async fn start(test: &str, peer: Peer) -> Self {
        let registry = families().family::<QueueFamily>().build();
        let intents_of_all = IntentRegistry::builder()
            .handler(tabellarius_directory::CreateAccountStore)
            .owned_flow::<RemoveSuppressionList>();
        let intents_of_all = intents_of_all.build().expect("handlers");
        let registry = registry.expect("a registry");
        let mut stage = Stage::open_with(test, registry, intents_of_all).await;
        let hosted = Hosted::load(&stage.scratch.store).await;
        hosted.with_keys(DOMAIN).await;
        stage.signer = Arc::new(Signer::new(
            Arc::clone(&hosted.keys),
            Arc::clone(&hosted.alerts) as _,
        ));
        let outbound = Outbound::new(Arc::clone(&stage.clock) as _);
        let lasts = Box::new(|| SUPPRESSION_LIST_RETENTION);
        let identities = Arc::clone(&stage.identities);
        stage.outbound = Arc::new(outbound.with_suppressions(identities, lasts));
        let (store, identities) = (&stage.scratch.store, &stage.identities);
        stage.unsubscribes = peers::unsubscribes(store, identities, &stage.outbound).await;
        stage.net.domain("example.net", 1, peer.clone());
        stage.net.domain("other.example", 2, peer);
        stage.deliver(Duration::from_secs(60));
        Self { stage, hosted }
    }

    async fn identity(&self, name: &str, kind: SendingIdentityType) -> SendingIdentityId {
        let (stage, name) = (&self.stage, SendingIdentityName::parse_typed(name));
        let name = name.expect("a name");
        let sender = AllowedSender::parse_typed("news@example.org");
        let identity = NewIdentity {
            name: name.clone(),
            kind,
            senders: BTreeSet::from([sender.expect("a sender")]),
            sources: BTreeSet::new(),
            limits: LimitsAsked::default(),
        };
        let now = stage.clock.now_unix_ms();
        let created = stage
            .identities
            .create(&stage.scratch.store, actor(), now, identity);
        created.await.expect("created");
        let (id, _) = stage
            .identities
            .snapshot()
            .named(&name)
            .map(|(id, it)| (id, Arc::clone(it)))
            .expect("there");
        id
    }

    /// Queues `text` of `identity`, and returns the number of the first recipient.
    async fn send(
        &self,
        identity: SendingIdentityId,
        kind: SendingIdentityType,
        recipients: &[&str],
        text: &str,
    ) -> u64 {
        let now = self.stage.clock.now_unix_ms();
        let tls = TlsRequirement::Opportunistic;
        let mut message = peers::message(recipients, text.as_bytes(), tls, now);
        message.source = Source::Identity(identity);
        message.kind = kind;
        self.stage.queue(message).await
    }

    /// The same of List mail, once each of `recipients` was tried.
    async fn send_list(&self, identity: SendingIdentityId, to: &[&str], text: &str) -> u64 {
        let first = self
            .send(identity, SendingIdentityType::List, to, text)
            .await;
        for number in first..first + to.len() as u64 {
            self.stage.tried(number).await;
        }
        first
    }

    /// What the servers had, by recipient.
    fn copies(&self) -> Vec<Copy> {
        self.stage.net.heard().iter().flat_map(copies).collect()
    }

    /// `text` of each copy is signed by both keys of the domain over all that is
    /// there.
    async fn assert_signed(&self, copy: &Copy) {
        let signers = self.hosted.signers(DOMAIN).await;
        let (signatures, rest) = split(&copy.text);
        let signed_at: i64 = {
            let (_, after) = signatures.split_once("t=").expect("a time");
            let (seconds, _) = after.split_once(';').expect("an end");
            seconds.parse::<i64>().expect("a number") * 1_000
        };
        let domain = DomainName::parse(DOMAIN).expect("a name");
        let made = signatures_of([rest.as_bytes()], &domain, &signers, signed_at);
        let made = made.expect("signed");
        assert_eq!(made.len(), DkimKeyType::ALL.len());
        assert_eq!(signatures, made.concat(), "{}", copy.text);
        let plain = signatures.replace("\r\n\t", "");
        let named = "List-Unsubscribe:List-Unsubscribe-Post;";
        assert_eq!(plain.matches(named).count(), made.len(), "{plain}");
    }
}

/// The signatures on top of `message`, and the rest of it.
fn split(message: &str) -> (&str, &str) {
    message.split_at(message.find("Received: ").expect("a trace"))
}

fn copies(heard: &Conversation) -> Vec<Copy> {
    let argument = |line: &String, verb: &str| {
        let (_, rest) = line.strip_prefix(verb)?.split_once('<')?;
        rest.split_once('>').map(|(address, _)| address.to_owned())
    };
    let of = |verb: &str| -> Vec<String> {
        let lines = heard.lines.iter();
        lines.filter_map(|line| argument(line, verb)).collect()
    };
    let (from, to) = (of("MAIL"), of("RCPT"));
    // One transaction for each.
    assert_eq!(from.len(), to.len(), "{:?}", heard.lines);
    let bodies = heard.bodies.iter().map(|body| {
        // Without the dots added on the wire.
        format!("\r\n{body}").replace("\r\n.", "\r\n")[2..].to_owned()
    });
    let envelopes = from.into_iter().zip(to);
    envelopes
        .zip(bodies)
        .map(|((return_path, to), text)| Copy {
            to,
            return_path,
            text,
        })
        .collect()
}

/// The values of the fields `name` of `text`, unfolded.
fn fields(text: &str, name: &str) -> Vec<String> {
    let (header, _) = text.split_once("\r\n\r\n").expect("a header");
    let header = header.replace("\r\n ", " ").replace("\r\n\t", " ");
    let of_it = header.split("\r\n").filter_map(|line| {
        let (named, value) = line.split_once(':')?;
        named
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    });
    of_it.collect()
}

/// The token of `copy`, whose link and address both have it.
fn token(copy: &Copy) -> UnsubscribeToken {
    let links = fields(&copy.text, "List-Unsubscribe");
    let [links] = &links[..] else {
        panic!("one field: {links:?}");
    };
    let (link, address) = links.split_once(", ").expect("two");
    let link = link.strip_prefix(&format!("<https://{WEB_HOST}{UNSUBSCRIBE_PATH}"));
    let token = link
        .and_then(|link| link.strip_suffix('>'))
        .expect("a link");
    let address = address.strip_prefix("<mailto:").expect("an address");
    let (local_part, domain) = address.split_once('@').expect("a domain");
    // Where its bounces go.
    let (_, returned_to) = copy.return_path.split_once('@').expect("a domain");
    assert_eq!(domain.strip_suffix('>'), Some(returned_to));
    let token = UnsubscribeToken::read(token).expect("a token");
    assert_eq!(UnsubscribeToken::read_local_part(local_part), Some(token));
    let one_click = fields(&copy.text, "List-Unsubscribe-Post");
    assert_eq!(one_click, ["List-Unsubscribe=One-Click"]);
    token
}

#[tokio::test]
async fn each_recipient_has_a_copy_with_a_link_of_their_own_under_each_signature() {
    let site = Site::start("list", Peer::new(&["8BITMIME"])).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let to = ["a@example.net", "B@example.net", "c@other.example"];
    let first = site.send_list(news, &to, TEXT).await;
    let copies = site.copies();
    let recipients: BTreeSet<&str> = copies.iter().map(|copy| copy.to.as_str()).collect();
    assert_eq!(recipients, to.into());
    assert_eq!(copies.len(), to.len());

    let (store, unsubscribes) = (&site.stage.scratch.store, &site.stage.unsubscribes);
    let (mut tokens, mut paths) = (BTreeSet::new(), BTreeSet::new());
    for copy in &copies {
        site.assert_signed(copy).await;
        assert!(copy.text.ends_with(TEXT), "{}", copy.text);
        let token = token(copy);
        let of = unsubscribes.find(store, &token).await.expect("ours");
        let known = known_recipient(store, of.recipient).await;
        let known = known.expect("read").expect("known");
        assert_eq!((known.identity, &known.recipient), (news, &copy.to));
        let at = to
            .iter()
            .position(|to| *to == copy.to)
            .expect("one of them");
        assert_eq!(of.delivery, peers::delivery(first + at as u64));
        tokens.insert(token.to_string());
        paths.insert(copy.return_path.clone());
    }
    assert_eq!((tokens.len(), paths.len()), (to.len(), to.len()));
    assert_eq!(site.stage.counts.of("Signed(Both)"), to.len());
    // Nobody is named in the copy of another.
    for copy in &copies {
        let others = to.iter().filter(|other| **other != copy.to);
        assert_eq!(
            others.filter(|other| copy.text.contains(**other)).count(),
            0
        );
    }
}

#[tokio::test]
async fn what_the_application_wrote_of_it_is_left_out_and_nothing_else() {
    let site = Site::start("list-own", Peer::new(&["8BITMIME"])).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let kept = "List-Help: <https://shop.example.org/help>\r\n\
                From: news@example.org\r\n";
    let text = format!(
        "List-Unsubscribe: <https://shop.example.org/a>,\r\n\t<mailto:a@example.org>\r\n{kept}\
         list-unsubscribe-post : List-Unsubscribe=One-Click\r\n\
         LIST-UNSUBSCRIBE:\r\n <https://shop.example.org/b>\r\n\r\n\
         List-Unsubscribe: in the text\r\n"
    );
    site.send_list(news, &["a@example.net"], &text).await;
    let copies = site.copies();
    let [copy] = &copies[..] else {
        panic!("{}", copies.len());
    };
    token(copy);
    site.assert_signed(copy).await;
    let rest = format!("{kept}\r\nList-Unsubscribe: in the text\r\n");
    assert!(copy.text.ends_with(&rest), "{}", copy.text);
    assert!(!copy.text.contains("shop.example.org/a"));
    assert!(!copy.text.contains("shop.example.org/b"));
}

/// Another day, the same recipient: whichever copy they have, its link works.
#[tokio::test]
async fn a_copy_that_is_sent_again_is_of_the_same_recipient() {
    let first = AtomicBool::new(true);
    let busy = Peer::new(&[]).but(move |line| {
        let is_first = line == END && first.swap(false, Ordering::Relaxed);
        is_first.then(|| Say::Reply("451 4.3.2 later".to_owned()))
    });
    let site = Site::start("list-retry", busy).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let number = site.send_list(news, &["a@example.net"], TEXT).await;
    site.stage.elapse(outbound_retry_pause(1));
    let record = site.stage.once_not(number, DeliveryStatus::Deferred).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let copies = site.copies();
    assert_eq!(copies.len(), 2);
    let mut found = Vec::new();
    for copy in &copies {
        let (stage, token) = (&site.stage, token(copy));
        let of = stage.unsubscribes.find(&stage.scratch.store, &token).await;
        found.push(of.expect("ours"));
    }
    assert_eq!(found[0], found[1]);
    site.assert_signed(&copies[1]).await;
}

#[tokio::test]
async fn mail_that_is_to_no_list_leaves_as_it_was_written() {
    let site = Site::start("list-none", Peer::new(&[])).await;
    let kind = SendingIdentityType::Transactional;
    let shop = site.identity("shop", kind).await;
    let text = format!("List-Unsubscribe: <https://shop.example.org/a>\r\n{TEXT}");
    let number = site
        .send(shop, kind, &["a@example.net", "b@example.net"], &text)
        .await;
    for number in [number, number + 1] {
        let record = site.stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::Delivered);
    }
    for copy in site.copies() {
        assert!(copy.text.ends_with(&text), "{}", copy.text);
        let links = fields(&copy.text, "List-Unsubscribe");
        assert_eq!(links, ["<https://shop.example.org/a>"]);
        assert_eq!(fields(&copy.text, "List-Unsubscribe-Post"), [""; 0]);
    }
    assert_eq!(site.stage.counts.of("Signed(Both)"), 1, "once for both");
}

/// Its message goes on, and nobody could stop another one by a link of it.
#[tokio::test]
async fn the_last_message_of_a_deleted_identity_has_no_link() {
    let mut site = Site::start("list-deleted", Peer::new(&[])).await;
    *site.stage.is_on.lock().unwrap() = false;
    let (list, store) = (
        SendingIdentityType::List,
        Arc::clone(&site.stage.scratch.store),
    );
    let news = site.identity("news", list).await;
    let number = site.send(news, list, &["a@example.net"], TEXT).await;
    let name = SendingIdentityName::parse_typed("news").expect("a name");
    let now = site.stage.clock.now_unix_ms();
    let deleted = site.stage.identities.delete(&store, actor(), now, name);
    deleted.await.expect("deleted");
    site.stage.stop().await;
    *site.stage.is_on.lock().unwrap() = true;
    site.stage.deliver(Duration::from_secs(60));
    let record = site.stage.tried(number).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let copies = site.copies();
    assert_eq!(fields(&copies[0].text, "List-Unsubscribe"), [""; 0]);
    assert!(copies[0].text.ends_with(TEXT));
}

/// A recipient the commit of the message did not note, which no op leaves so.
#[tokio::test]
async fn no_copy_leaves_without_its_link() {
    let site = Site::start("list-unknown", Peer::new(&[])).await;
    *site.stage.is_on.lock().unwrap() = false;
    let list = SendingIdentityType::List;
    let news = site.identity("news", list).await;
    let to = ["a@example.net", "b@example.net"];
    let number = site.send(news, list, &to, TEXT).await;
    let change = "DELETE FROM sending_recipients WHERE address LIKE 'b@%'";
    let store = &site.stage.scratch.store;
    store
        .tamper(DatabaseName::Queue, change)
        .await
        .expect("changed");
    *site.stage.is_on.lock().unwrap() = true;
    site.stage.outbound.queued();
    for number in [number, number + 1] {
        let record = site.stage.tried(number).await;
        assert_eq!(record.status, DeliveryStatus::Deferred);
        let answers = record.events.iter().rev();
        let answer = answers
            .filter_map(|event| event.detail.answer.clone())
            .next();
        assert_eq!(answer, Some(Answer::Own(OwnCause::Internal)));
    }
    assert_eq!(site.copies().len(), 0);
}

/// The largest list a transaction can have: each link is that of its recipient.
#[tokio::test]
async fn as_many_recipients_as_go_at_once_have_their_links_in_one_connection() {
    let site = Site::start("list-many", Peer::new(&["PIPELINING"])).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let to: Vec<String> = (0..OUTBOUND_RECIPIENTS_MAX)
        .map(|number| format!("user{number}@example.net"))
        .collect();
    let to: Vec<&str> = to.iter().map(String::as_str).collect();
    site.send_list(news, &to, TEXT).await;
    let copies = site.copies();
    assert_eq!(copies.len(), to.len());
    let store = &site.stage.scratch.store;
    let mut seen = BTreeMap::new();
    for copy in &copies {
        let of = site.stage.unsubscribes.find(store, &token(copy)).await;
        let of = of.expect("ours");
        let known = known_recipient(store, of.recipient).await;
        assert_eq!(known.expect("read").expect("known").recipient, copy.to);
        seen.insert(of.recipient.allocated(), ());
    }
    assert_eq!(seen.len(), to.len());
}

/// One body is stored for them all, and it is not there any more once the first
/// of them has their copy.
#[tokio::test]
async fn the_text_is_stored_once_and_read_once_for_all_the_copies() {
    let bodies: Arc<OnceLock<PathBuf>> = Arc::default();
    let found = Arc::new(Mutex::new(Vec::new()));
    let (place, removed) = (Arc::clone(&bodies), Arc::clone(&found));
    let removes = Peer::new(&[]).but(move |line| {
        if line == END {
            let bodies = std::fs::read_dir(place.get().expect("set")).expect("read");
            let mut count = 0;
            for body in bodies {
                std::fs::remove_file(body.expect("listed").path()).expect("removed");
                count += 1;
            }
            removed.lock().unwrap().push(count);
        }
        None
    });
    let site = Site::start("list-once", removes).await;
    let queue = site
        .stage
        .scratch
        .store
        .data_directory()
        .join("queue/blobs");
    bodies.set(queue).expect("once");
    let news = site.identity("news", SendingIdentityType::List).await;
    let to = ["a@example.net", "b@example.net", "c@example.net"];
    // More than is kept in memory.
    let text = format!("{TEXT}{}", "a line of it\r\n".repeat(20_000));
    let first = site.send_list(news, &to, &text).await;
    for number in first..first + to.len() as u64 {
        let record = site.stage.record(number).await;
        assert_eq!(record.status, DeliveryStatus::Delivered);
    }
    assert_eq!(*found.lock().unwrap(), [1, 0, 0]);
    for copy in site.copies() {
        assert!(copy.text.ends_with(&text));
        site.assert_signed(&copy).await;
    }
}

/// The whole way round: who asks by the link of a copy is on the list, for good,
/// and the history of that message says so.
#[tokio::test]
async fn the_link_of_a_copy_puts_its_recipient_on_the_list() {
    let site = Site::start("list-round", Peer::new(&[])).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let first = site
        .send_list(news, &["a@example.net", "b@example.net"], TEXT)
        .await;
    let copies = site.copies();
    let asked = copies.iter().find(|copy| copy.to == "b@example.net");
    let token = token(asked.expect("sent"));
    let Site { stage, .. } = &site;
    let (store, unsubscribes) = (&stage.scratch.store, &stage.unsubscribes);
    let of = unsubscribes.find(store, &token).await.expect("ours");
    let now = stage.clock.now_unix_ms();
    for (way, expected) in [
        (UnsubscribeWay::Link, UnsubscribeOutcome::Unsubscribed),
        (UnsubscribeWay::Mail, UnsubscribeOutcome::Again),
    ] {
        let outcome = unsubscribes.unsubscribe(store, of, way, now, |_| ()).await;
        assert_eq!(outcome, expected);
    }
    let period = SuppressionPeriod {
        now_unix_ms: now,
        lasts: SUPPRESSION_LIST_RETENTION,
    };
    for (to, is_there) in [("a@example.net", false), ("b@example.net", true)] {
        let key = AddressKey::of(to).expect("an address");
        let entry = stage
            .identities
            .suppression(store, news, &key, period)
            .await;
        assert_eq!(entry.expect("read").is_some(), is_there, "{to}");
    }
    let record = stage.record(first + 1).await;
    assert_eq!(record.status, DeliveryStatus::Delivered);
    let last = record.events.last().expect("an event");
    assert_eq!(last.kind, DeliveryStatus::Unsubscribed);
    assert_eq!(last.detail.unsubscribed_by, Some(UnsubscribeWay::Link));
    let events = record.events.iter();
    let times = events.filter(|event| event.kind == DeliveryStatus::Unsubscribed);
    assert_eq!(times.count(), 1);
    let record = stage.record(first).await;
    assert_ne!(
        record.events.last().expect("one").kind,
        DeliveryStatus::Unsubscribed
    );
}

/// A rule of a server that says `text` at `line` once the test has the flag set,
/// and who tells the test that it came there.
fn held_at(
    line: &'static str,
    text: &'static str,
) -> (
    impl Fn(&str) -> Option<Say> + Send + Sync + 'static,
    UnboundedReceiver<()>,
    Arc<AtomicBool>,
) {
    let (asks, asked) = unbounded_channel();
    let is_done = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&is_done);
    let rule = move |said: &str| {
        let is_held = said == line && !done.load(Ordering::Relaxed);
        is_held.then(|| {
            asks.send(()).expect("the test waits");
            let done = Arc::clone(&done);
            let is_open = move || done.load(Ordering::Relaxed);
            Say::Once(Gate::new(is_open), text.to_owned())
        })
    };
    (rule, asked, is_done)
}

/// A slow server may take an hour for the copies before theirs.
#[tokio::test]
async fn whoever_unsubscribes_before_their_turn_gets_no_copy_of_that_message_either() {
    let (held, mut asked, is_done) = held_at(END, "250 2.0.0 ok");
    let slow = Peer::new(&["PIPELINING"]).but(held);
    let site = Site::start("list-turn", slow).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let to = ["a@example.net", "b@example.net", "c@example.net"];
    let list = SendingIdentityType::List;
    let first = site.send(news, list, &to, TEXT).await;
    asked.recv().await.expect("the first copy is there");
    let stage = &site.stage;
    let outcome = stage_unsubscribes(stage, news, to[1], first + 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    is_done.store(true, Ordering::Relaxed);
    for (number, status) in [
        (first, DeliveryStatus::Delivered),
        (first + 1, DeliveryStatus::Suppressed),
        (first + 2, DeliveryStatus::Delivered),
    ] {
        assert_eq!(stage.tried(number).await.status, status, "{number}");
    }
    let sent: Vec<String> = site.copies().into_iter().map(|copy| copy.to).collect();
    assert_eq!(sent, [to[0], to[2]]);
    assert_eq!(stage.counts.of("Signed(Both)"), 2);
    assert_eq!(
        stage.counts.suppressed(),
        1,
        "told by whoever had it in hand"
    );
    // Their delivery is over, and nobody comes back to it.
    let store = &stage.scratch.store;
    let left = store.read(DatabaseName::Queue, |reader| {
        reader.query_row("SELECT count(*) FROM outbound_recipients", [], |row| {
            row.get(0)
        })
    });
    let left: i64 = left.await.expect("read");
    assert_eq!(left, 0);
}

/// A connection nobody was left for had no mail, so a server that closes it while
/// it waits could not be told from one that refuses the next message.
#[tokio::test]
async fn a_connection_nobody_is_left_for_is_ended_and_not_used_for_another_message() {
    let (held, mut asked, is_done) = held_at(CONNECT, "220 hello");
    let site = Site::start("list-nobody", Peer::new(&[]).but(held)).await;
    let (stage, list) = (&site.stage, SendingIdentityType::List);
    let news = site.identity("news", list).await;
    let first = site.send(news, list, &["b@example.net"], TEXT).await;
    asked.recv().await.expect("a connection is there");
    let outcome = stage_unsubscribes(stage, news, "b@example.net", first).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    is_done.store(true, Ordering::Relaxed);
    let is_ended = async {
        while stage.net.heard()[0].count("QUIT") == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let is_ended = tokio::time::timeout(Duration::from_secs(20), is_ended).await;
    is_ended.expect("the connection waits for other mail");
    assert_eq!(stage.net.heard()[0].count("MAIL"), 0);
    let next = site.send_list(news, &["a@example.net"], TEXT).await;
    assert_eq!(stage.record(next).await.status, DeliveryStatus::Delivered);
    assert_eq!(stage.net.dialed().len(), 2);
}

/// A turn they wait for no more keeps nobody from the next server.
#[tokio::test]
async fn whoever_unsubscribes_before_their_turn_holds_up_none_of_the_others() {
    let (held, mut asked, is_done) = held_at(END, "250 2.0.0 ok");
    let slow = Peer::new(&[]).but(move |line| match line.contains("<c@") {
        true => reply("451 4.2.1 later"),
        false => held(line),
    });
    let site = Site::start("list-others", slow).await;
    let stage = &site.stage;
    let (first_host, second_host) = ("mx1.example.net", "mx2.example.net");
    stage
        .net
        .mx("example.net", &[(10, first_host), (20, second_host)]);
    stage.net.a(first_host, &[peers::address(1)]);
    stage.net.a(second_host, &[peers::address(2)]);
    stage.net.peer(peers::address(2), Peer::new(&[]));
    let list = SendingIdentityType::List;
    let news = site.identity("news", list).await;
    // The last one has their turn after the second, which is put off.
    let to = ["a@example.net", "c@example.net", "b@example.net"];
    let first = site.send(news, list, &to, TEXT).await;
    asked.recv().await.expect("the first copy is there");
    let outcome = stage_unsubscribes(stage, news, to[2], first + 2).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    is_done.store(true, Ordering::Relaxed);
    for (number, status) in [
        (first, DeliveryStatus::Delivered),
        (first + 1, DeliveryStatus::Delivered),
        (first + 2, DeliveryStatus::Suppressed),
    ] {
        assert_eq!(stage.tried(number).await.status, status, "{number}");
    }
}

/// A handshake may take a minute to fail. Who unsubscribes meanwhile needs no other
/// connection: none is made for them, and those for the others are not theirs.
#[tokio::test]
async fn whoever_unsubscribes_while_a_handshake_fails_is_in_no_other_connection() {
    const OFFERED: TlsWay = TlsWay::Offered;
    const CLASSICAL: TlsWay = TlsWay::Classical(FallbackCause::Failure);
    const PLAINTEXT: TlsWay = TlsWay::Plaintext(FallbackCause::Failure);
    let (may, must) = (TlsRequirement::Opportunistic, TlsRequirement::Required);
    let cut = works().by_length(Shake::Cut, Shake::Cut);
    let (a, b) = ("a@example.net", "b@example.net");
    // The last one is who unsubscribes. The ways are those of the first one.
    for (case, tls, requirement, to, ways) in [
        ("alone", Tls::Old, may, &[b][..], &[OFFERED][..]),
        (
            "alone, kept from plaintext",
            Tls::Old,
            must,
            &[b],
            &[OFFERED],
        ),
        ("one goes on", Tls::Old, may, &[a, b], &[OFFERED, PLAINTEXT]),
        ("one waits", cut, must, &[a, b], &[OFFERED, CLASSICAL]),
    ] {
        let (held, mut asked, is_done) = held_at(CONNECT, "220 hello");
        let slow = Peer::new(&[]).with(tls).but(held);
        let site = Site::start("list-ways", slow).await;
        let (stage, list) = (&site.stage, SendingIdentityType::List);
        // Another server of the domain, which would take it all.
        let (first_host, second_host) = ("mx1.example.net", "mx2.example.net");
        stage
            .net
            .mx("example.net", &[(10, first_host), (20, second_host)]);
        stage.net.a(first_host, &[peers::address(1)]);
        stage.net.a(second_host, &[peers::address(2)]);
        let news = site.identity("news", list).await;
        let now = stage.clock.now_unix_ms();
        let mut message = peers::message(to, TEXT.as_bytes(), requirement, now);
        (message.source, message.kind) = (Source::Identity(news), list);
        let first = stage.queue(message).await;
        asked.recv().await.expect("a connection is there");
        let last = first + to.len() as u64 - 1;
        let outcome = stage_unsubscribes(stage, news, b, last).await;
        assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed, "{case}");
        is_done.store(true, Ordering::Relaxed);

        let is_alone = to.len() == 1;
        let attempts = stage.addresses(last, 1).await;
        let theirs: Vec<_> = attempts.iter().map(|attempt| attempt.detail.way).collect();
        assert_eq!(theirs, [OFFERED], "{case}");
        let record = stage.record(last).await;
        assert_eq!(record.status, DeliveryStatus::Suppressed, "{case}");
        let mut events = record.events.iter();
        assert!(events.all(|event| event.kind != DeliveryStatus::Deferred));
        let attempts = stage.addresses(first, 1).await;
        let to_first = attempts
            .iter()
            .filter(|attempt| attempt.detail.mx == first_host);
        let of_first: Vec<_> = to_first.map(|attempt| attempt.detail.way).collect();
        assert_eq!(of_first, ways, "{case}");

        let heard = stage.net.heard();
        let named = |to: &str| {
            heard
                .iter()
                .flat_map(|one| &one.lines)
                .any(|line| line.contains(to))
        };
        assert!(!named("<b@"), "{case}");
        assert_eq!(named("<a@"), !is_alone && requirement == may, "{case}");
        let dialed = stage.net.dialed();
        let to_second = dialed.iter().filter(|at| **at == peers::address(2)).count();
        let expected = if requirement == must && !is_alone {
            2
        } else {
            0
        };
        assert_eq!(
            (dialed.len(), to_second),
            (ways.len() + expected, expected),
            "{case}"
        );
        // A copy is made for a session that is there, and learned from with it.
        let is_sent = ways.contains(&PLAINTEXT);
        assert_eq!(
            stage.counts.of("Signed(Both)"),
            usize::from(is_sent),
            "{case}"
        );
        let host = DomainName::parse(first_host).expect("a name");
        let (store, now) = (&stage.scratch.store, stage.clock.now_unix_ms());
        let kept = stage.fallbacks.read(store, &host, now).await.expect("read");
        assert_eq!(kept, is_sent.then_some(TlsFallback::Plaintext), "{case}");
    }
}

/// The copy for the next server is the same, to the time under its signatures.
#[tokio::test]
async fn a_copy_is_made_once_for_each_session_that_is_open_and_is_the_same_each_time() {
    let busy = |line: &str| (line == "DATA").then(|| reply("451 4.3.2 later")).flatten();
    let cut = works().by_length(Shake::Cut, Shake::Cut);
    let site = Site::start("list-same", Peer::new(&[]).with(cut).but(busy)).await;
    let (stage, clock) = (&site.stage, Arc::clone(&site.stage.clock));
    let good = Peer::new(&[]).but(move |line| {
        // Another second than that of the first copy.
        if line == CONNECT {
            clock.elapse(Duration::from_secs(5));
        }
        None
    });
    stage.net.mx(
        "example.net",
        &[(10, "mx1.example.net"), (20, "mx2.example.net")],
    );
    stage.net.a("mx1.example.net", &[peers::address(1)]);
    stage.net.a("mx2.example.net", &[peers::address(2)]);
    stage.net.peer(peers::address(2), good);
    let news = site.identity("news", SendingIdentityType::List).await;
    let begun = stage.clock.now_unix_ms() / 1_000;
    let number = site.send_list(news, &["a@example.net"], TEXT).await;
    assert_eq!(stage.record(number).await.status, DeliveryStatus::Delivered);
    let heard = stage.net.heard();
    let asked: Vec<_> = heard.iter().map(|one| one.count("DATA")).collect();
    assert_eq!(asked, [0, 0, 1, 1], "two handshakes fail first");
    assert_eq!(stage.counts.of("Signed(Both)"), 2);
    let taken = heard.iter().filter(|one| !one.bodies.is_empty());
    let [copy] = &taken.flat_map(copies).collect::<Vec<_>>()[..] else {
        panic!("one copy arrived");
    };
    site.assert_signed(copy).await;
    assert!(stage.clock.now_unix_ms() / 1_000 >= begun + 5);
    assert!(copy.text.contains(&format!("t={begun};")), "{}", copy.text);
}

/// The one who got the delivery `number` of `identity` at `address` unsubscribes.
async fn stage_unsubscribes(
    stage: &Stage,
    identity: SendingIdentityId,
    address: &str,
    number: u64,
) -> UnsubscribeOutcome {
    let key = vec![AddressKey::of(address).expect("an address")];
    let (store, unsubscribes) = (&stage.scratch.store, &stage.unsubscribes);
    let listed = unsubscribes.recipients(store, Source::Identity(identity), key);
    let ListRecipients::Of(listed) = listed.await.expect("read") else {
        panic!("the identity sends List mail");
    };
    let of = Unsubscriber {
        recipient: listed[0].expect("noted"),
        delivery: peers::delivery(number),
    };
    let now = stage.clock.now_unix_ms();
    let way = UnsubscribeWay::Link;
    let outcome = unsubscribes.unsubscribe(store, of, way, now, |_| ());
    outcome.await
}

/// Its list goes with it, and its mail does not.
#[tokio::test]
async fn whoever_unsubscribed_is_not_written_to_once_the_identity_is_deleted() {
    let busy = Peer::new(&[]).but(|line| {
        let is_named = line.starts_with("RCPT");
        is_named.then(|| Say::Reply("450 4.2.1 later".to_owned()))
    });
    let site = Site::start("list-deleted-after", busy).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let to = ["a@example.net", "b@example.net"];
    let first = site.send_list(news, &to, TEXT).await;
    let stage = &site.stage;
    let outcome = stage_unsubscribes(stage, news, to[1], first + 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);
    let name = SendingIdentityName::parse_typed("news").expect("a name");
    let (store, now) = (&stage.scratch.store, stage.clock.now_unix_ms());
    let deleted = stage.identities.delete(store, actor(), now, name);
    deleted.await.expect("deleted");

    let named = |to: &str| {
        let heard = stage.net.heard();
        let lines = heard.iter().flat_map(|heard| &heard.lines);
        lines.filter(|line| line.contains(to)).count()
    };
    assert_eq!((named("<a@"), named("<b@")), (1, 1));
    stage.elapse(outbound_retry_pause(1));
    while named("<a@") < 2 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(named("<b@"), 1);
    let record = stage.record(first + 1).await;
    assert_eq!(record.status, DeliveryStatus::Suppressed);
}

/// Neither what waits already nor what comes later goes to a server.
#[tokio::test]
async fn whoever_unsubscribed_is_written_to_no_more_at_once() {
    let busy = Peer::new(&[]).but(|line| {
        let is_theirs = line.contains("<b@");
        is_theirs.then(|| Say::Reply("450 4.2.1 later".to_owned()))
    });
    let site = Site::start("list-at-once", busy).await;
    let news = site.identity("news", SendingIdentityType::List).await;
    let to = ["a@example.net", "b@example.net"];
    let first = site.send_list(news, &to, TEXT).await;
    let Site { stage, .. } = &site;
    let waits = stage.record(first + 1).await;
    assert_eq!(waits.status, DeliveryStatus::Deferred);
    let named = || {
        let heard = stage.net.heard();
        let lines = heard.iter().flat_map(|heard| &heard.lines);
        lines.filter(|line| line.contains("<b@")).count()
    };
    assert_eq!(named(), 1);

    let outcome = stage_unsubscribes(stage, news, to[1], first + 1).await;
    assert_eq!(outcome, UnsubscribeOutcome::Unsubscribed);

    let ended = stage.record(first + 1).await;
    assert_eq!(ended.status, DeliveryStatus::Suppressed);
    stage.elapse(outbound_retry_pause(1));
    let next = site.send_list(news, &to, TEXT).await;
    for (number, status) in [
        (next, DeliveryStatus::Delivered),
        (next + 1, DeliveryStatus::Suppressed),
    ] {
        assert_eq!(stage.record(number).await.status, status);
    }
    assert_eq!(named(), 1, "the first time alone");
    // The first one was ended by the unsubscribe, which the web counts.
    assert_eq!(stage.counts.suppressed(), 1);
}
