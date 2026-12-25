//! What the lookups of the keys and the policies of one message hold in memory at
//! most, against what is counted for them: alone in its process, whose memory it
//! measures.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the checks of senders use the rest")]
mod nameserver;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nameserver::{Says, TXT, most_held, private_memory, resolver, text};
use tabellarius_spam::{
    Borrowed, Envelope, Filter, Greylisting, Layers, Lender, Mail, Refusals, SenderAuthentication,
    SenderChecks, ServerRound, Session, Thresholds, TrustedForwarders,
};
use tabellarius_store::test_families::test_master_keys;
use tabellarius_store::{KeyringFamily, Registry, SequenceFamily, Store};
use tabellarius_types::SystemClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ARC_SETS_MAX, AUTHENTICATION_KEYS_AT_ONCE, AUTHOR_DOMAINS_MAX, DKIM_SIGNATURES_MAX,
    KEY_ANSWER_MAX_BYTES, KEY_LOOKUP_BYTES, KEY_LOOKUPS_BYTES,
};
use tabellarius_types::peer::Peer;

/// The messages judged at once.
const MESSAGES: usize = 24;

/// Whether the policy no message has an answer about has one.
static ARE_ALL_ANSWERED: AtomicBool = AtomicBool::new(false);

/// The zones of a stranger. No name below `silent.example` has an answer. Each one
/// below `long.example` has the longest that is kept, but for one policy: until it is
/// given up, the message holds the others, and nothing of what it is judged by.
fn zone(labels: &[String], kind: u8) -> Says {
    let has = |label: &str| labels.iter().any(|one| one == label);
    // Of `m0.long.example`, for the first message.
    let is_policy = matches!(labels, [first, _, third, _] if first == "_dmarc" && third == "long");
    if has("silent") || (is_policy && !ARE_ALL_ANSWERED.load(Ordering::Relaxed)) {
        Says::Nothing
    } else if has("long") && kind == TXT {
        Says::Records(vec![text(&"x".repeat(KEY_ANSWER_MAX_BYTES - 100))])
    } else {
        Says::Absent
    }
}

/// Lends all that is asked for, and says how much was.
#[derive(Default)]
struct Purse(AtomicUsize);

impl Lender for Purse {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        self.0.fetch_add(bytes, Ordering::Relaxed);
        Some(Borrowed::new(()))
    }
}

/// Lends nothing.
struct Nothing;

impl Lender for Nothing {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        None
    }
}

/// A message with the most signatures and authors, and a chain of `sets`, whose
/// keys and policies are at as many names of `zone`.
fn message(zone: &str, sets: usize) -> String {
    // The hashes of an empty body.
    const EMPTY: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    let below = format!("{}.{zone}", "n".repeat(60));
    let tags = |number: usize| {
        format!("a=rsa-sha256; c=relaxed/relaxed; d=k{number}.{below}; h=From; bh={EMPTY}; b=AAAA")
    };
    let mut header = String::new();
    for set in (1..=sets).rev() {
        let state = if set == 1 { "none" } else { "pass" };
        let of_message = tags(100 + set);
        header += &format!(
            "ARC-Seal: i={set}; a=rsa-sha256; cv={state}; d=k{set}.{below}; s=s{set}; b=AAAA\r\n\
             ARC-Message-Signature: i={set}; s=s{set}; {of_message}\r\n\
             ARC-Authentication-Results: i={set}; mx.example.net; spf=pass\r\n"
        );
    }
    for number in 0..DKIM_SIGNATURES_MAX {
        header += &format!(
            "DKIM-Signature: v=1; s=s{number}; {}\r\n",
            tags(300 + number)
        );
    }
    let authors = (0..AUTHOR_DOMAINS_MAX).map(|number| format!("a@a.b.c.d.e.f.a{number}.{zone}"));
    let authors: Vec<_> = authors.collect();
    format!("{header}From: {}\r\n\r\n", authors.join(", "))
}

// One thread: what the allocator keeps for others would count as held.
#[tokio::test]
async fn the_lookups_of_a_message_hold_no_more_than_what_is_counted() {
    let root = std::env::temp_dir().join(format!("tabellarius-keys-{}", std::process::id()));
    std::fs::create_dir_all(root.join("data")).expect("created");
    let registry = Registry::builder()
        .family::<KeyringFamily>()
        .family::<SequenceFamily>()
        .build()
        .expect("registry");
    let keys = test_master_keys(&root.join("credentials")).expect("KEK");
    let clock = Arc::new(SystemClock);
    let store = Store::open(
        root.join("data"),
        keys,
        Arc::new(registry),
        Arc::clone(&clock) as _,
    );
    let store = store.await.expect("opened");
    let dns = resolver(Ipv4Addr::new(127, 0, 53, 63), zone).await;
    let filter = |lender: Arc<dyn Lender>| {
        let checks = SenderChecks::new(Arc::clone(&dns) as _, Arc::clone(&clock) as _);
        let layer = SenderAuthentication::new(checks, TrustedForwarders::default);
        let layers = Layers::none().then_server(ServerRound::new().with(layer));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        Arc::new(filter.borrowing_from(lender))
    };
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 25));
    let judge = |filter: &Arc<Filter>, zone: &str, sets: usize| {
        let text = message(zone, sets);
        let read = Arc::new(tabellarius_mime::read(text.as_bytes()));
        let envelope = Envelope {
            client: Peer::direct(address).original_client("h.example.org"),
            session: Some(Session {
                mail_host: DomainName::parse("mail.example.org").expect("a name"),
                tls_version: None,
                sender_check: None,
                client_check: None,
                talked_early: false,
                greylisting: Greylisting::default(),
            }),
            ..Envelope::default()
        };
        let mail = Arc::new(Mail::new(text.into_bytes(), read, Arc::new(envelope)));
        let (filter, pool) = (Arc::clone(filter), store.blocking());
        tokio::spawn(async move {
            drop(
                filter
                    .judge_message(&pool, &mail, &[], Refusals::Made)
                    .await,
            );
        })
    };
    let purse = Arc::new(Purse::default());
    let (rich, poor) = (filter(Arc::clone(&purse) as _), filter(Arc::new(Nothing)));
    // What the first message takes once and for all is not its own. What a message
    // gives back may stay with the process, and counts for those after it.
    // The answers the caches of the resolver keep are not its own either, and have a
    // budget: they are there before.
    judge(&poor, "warm.example", 0).await.expect("judged");
    ARE_ALL_ANSWERED.store(true, Ordering::Relaxed);
    for number in 0..MESSAGES {
        let judged = judge(&poor, &format!("m{number}.long.example"), 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        judged.abort();
    }
    ARE_ALL_ANSWERED.store(false, Ordering::Relaxed);
    let before = private_memory();
    // What is read of a long chain takes memory too, which is not for its lookups.
    for (filter, manner, sets) in [
        (&poor, "silent.example", 0),
        (&poor, "long.example", 0),
        (&rich, "silent.example", ARC_SETS_MAX),
        (&rich, "long.example", ARC_SETS_MAX),
    ] {
        purse.0.store(0, Ordering::Relaxed);
        let text = message(&format!("m0.{manner}"), sets);
        let read = tabellarius_mime::read(text.as_bytes()).memory();
        // Its bytes, what is read of it and a copy of its header are counted
        // apart.
        let of_the_message = 2 * text.len() + read;
        let mut judged = Vec::new();
        let most = most_held(Duration::from_millis(2_500), || {
            let zones = (0..MESSAGES).map(|number| format!("m{number}.{manner}"));
            judged.extend(zones.map(|zone| judge(filter, &zone, sets)));
        })
        .await;
        // Before the signatures are checked, which takes memory that is counted
        // apart.
        for one in judged {
            assert!(!one.is_finished(), "{manner}: it waits for no answer");
            one.abort();
        }
        let lent = purse.0.load(Ordering::Relaxed) / MESSAGES;
        let counted = KEY_LOOKUPS_BYTES + lent;
        let held = (most - before) as usize / MESSAGES;
        let held = held.saturating_sub(of_the_message);
        println!("{manner}: {held} bytes a message, {counted} counted, of them {lent} lent");
        assert!(held <= counted, "{manner}: {held}");
        if Arc::ptr_eq(filter, &rich) {
            let answers = (DKIM_SIGNATURES_MAX + 2 * ARC_SETS_MAX) * KEY_ANSWER_MAX_BYTES;
            assert!(
                lent > answers + DKIM_SIGNATURES_MAX * KEY_LOOKUP_BYTES,
                "{lent}"
            );
            // Otherwise the zones are not what they are meant to be.
            assert!(
                held > AUTHENTICATION_KEYS_AT_ONCE * KEY_LOOKUP_BYTES,
                "{held}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
