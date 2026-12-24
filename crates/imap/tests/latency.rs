//! What a client that comes back to a Mailbox of 50,000 messages waits for
//! what it missed. The test is `#[ignore]`: it is meant for a release build,
//! on as many cores as the reference host has.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::time::Duration;

use client::{Site, user};
use mail_store::{MailStore, named};
use tabellarius_store::{FlagAction, MailboxKey, MailboxOp};
use tabellarius_types::limits::REFERENCE_LARGEST_MAILBOX_MESSAGES;
use tabellarius_types::{Clock, SystemClock};

/// Of a resynchronization, from the command to its answer: the 99th
/// percentile.
const LONGEST: Duration = Duration::from_millis(50);
const TIMES: usize = 1_000;
/// What happens while the client is away: so many messages arrive, as many get
/// a flag and as many leave.
const CHANGES: u32 = 10;

async fn modseq(mail: &MailStore) -> u64 {
    let key = MailboxKey::Name(named("INBOX"));
    let inbox = mail.store.mailbox(user(), key).await.expect("read");
    inbox.expect("there").highest_modseq
}

#[tokio::test]
#[ignore = "slow: sh scripts/check.sh latency"]
async fn a_client_is_soon_back_in_step_with_a_large_mailbox() {
    let site = Site::open().await;
    let there = REFERENCE_LARGEST_MAILBOX_MESSAGES;
    site.mail.fill(user(), "INBOX", there).await;
    let inbox = site.mail.mailbox(user(), "INBOX").await;
    let mut client = site.client().await;
    client.hear("ENABLE QRESYNC").await;
    client.hear("SELECT INBOX").await;
    let mut took = Vec::with_capacity(TIMES);
    for time in 0..TIMES as u32 {
        client.hear("UNSELECT").await;
        let known = modseq(&site.mail).await;
        let arrived = vec![&[][..]; CHANGES as usize];
        site.mail.append(user(), "INBOX", &arrived).await;
        // All over the Mailbox, and never the same twice.
        let every = |first: u32| -> Vec<u32> {
            let step = there as u32 / CHANGES;
            (0..CHANGES).map(|at| first + time + at * step).collect()
        };
        let change = (FlagAction::Add, &["$seen"][..], false);
        site.mail.flag(user(), inbox, &every(1), change).await;
        let left = MailboxOp::remove_messages(inbox, every(2_001));
        site.mail.act(user(), [left]).await;

        let command = format!("SELECT INBOX (QRESYNC (1 {known}))");
        let from = SystemClock.monotonic();
        let told = client.hear(&command).await;
        took.push(SystemClock.monotonic() - from);
        let changed = told.iter().filter(|line| line.contains(" FETCH "));
        assert_eq!(changed.count(), 2 * CHANGES as usize);
        assert!(
            told.iter()
                .any(|line| line.contains(" VANISHED (EARLIER) "))
        );
    }
    took.sort_unstable();
    let at = |percent: usize| took[(took.len() * percent).div_ceil(100) - 1];
    println!(
        "latency: a resynchronization of {there} messages: {TIMES} times, p50 {:?}, p99 {:?}, longest {:?}",
        at(50),
        at(99),
        at(100)
    );
    assert!(at(99) <= LONGEST, "{:?}", at(99));
}
