//! The deletion of a large Mailbox: others are served meanwhile, one that is
//! refused removes nothing, and one that is cut leaves what it did not reach.

#![forbid(unsafe_code)]

mod client;
mod grammar;
mod mail_store;
#[expect(dead_code, reason = "the tests of the answers use the rest")]
mod support;

use std::pin::pin;
use std::time::Duration;

use client::{Client, Site, USER, user};
use mail_store::named;
use tabellarius_store::{
    Asked, DatabaseName, MailboxFamily, MailboxKey, MailboxOp, OpFamily, StatusItem,
};
use tabellarius_types::limits::{
    CHANGE_RECORDS_PER_PRUNE, MAIL_OP_MESSAGES_MAX, REFERENCE_LARGEST_MAILBOX_MESSAGES,
};
use tokio::time::timeout;

impl Site {
    /// How many messages `mailbox` has, or `None` when there is none.
    async fn count(&self, mailbox: &str) -> Option<u64> {
        let mut asked = Asked::default();
        asked.add(StatusItem::Messages);
        let key = MailboxKey::Name(named(mailbox));
        let found = self.mail.store.mailbox_status(user(), key, asked).await;
        let (_, counts) = found.expect("read")?;
        counts.of(StatusItem::Messages)
    }

    /// With `mailbox`, which has `count` messages.
    async fn with(users: &[u64], mailbox: &str, count: u64) -> Self {
        let site = Self::of(users).await;
        let create = MailboxOp::create_mailbox(named(mailbox));
        site.mail.act(user(), [create]).await;
        site.mail.fill(user(), mailbox, count).await;
        site
    }
}

#[tokio::test]
async fn others_are_served_while_the_largest_mailbox_is_deleted() {
    let all = REFERENCE_LARGEST_MAILBOX_MESSAGES;
    let site = Site::with(&[USER, USER + 1], "Old", all).await;
    let mut other = Client::connect(&site.stage, USER + 1).await;
    let mut client = site.client().await;
    client.send("DELETE Old").await;
    let mut answered = pin!(client.told());
    let mut served = 0;
    let (_, answer) = loop {
        let serve_others = async {
            for probe in site.mail.store.probe_writers().expect("open") {
                probe.answered().await.expect("the writer lives");
            }
            other.hear("SUBSCRIBE INBOX").await;
            other.hear("UNSUBSCRIBE INBOX").await;
            site.count("Old").await
        };
        tokio::select! {
            answer = &mut answered => break answer,
            // In one transaction, all of them would be there, or none.
            left = serve_others => {
                served += usize::from(left.is_some_and(|left| 0 < left && left < all));
            }
        }
    };
    assert_eq!(answer, "OK Done");
    assert!(served > 0, "nobody was served meanwhile");
    assert_eq!(site.count("Old").await, None);
    assert_eq!(site.count("Trash").await, Some(all));
    // Nor did the deletion forget all that left the Mailbox at once.
    let family = u32::from(MailboxFamily::ID.code());
    let mut variants = MailboxFamily::VARIANTS.iter();
    let prune = variants.find(|variant| variant.name == "PruneChanges");
    let prune = u32::from(prune.expect("a variant").number);
    let database = DatabaseName::Account(user());
    let forgotten = site.mail.store.read(database, move |tables| {
        let count = "SELECT count(*) FROM oplog WHERE family = ?1 AND variant = ?2";
        tables.query_row(count, (family, prune), |row| row.get::<_, u32>(0))
    });
    let before_the_last = all as u32 - MAIL_OP_MESSAGES_MAX as u32;
    let expected = before_the_last / CHANGE_RECORDS_PER_PRUNE;
    assert_eq!(forgotten.await.expect("read"), expected);
}

#[tokio::test]
async fn a_deletion_that_is_refused_removes_nothing() {
    let all = 2 * MAIL_OP_MESSAGES_MAX as u64 + 1;
    let site = Site::with(&[USER], "Work", all).await;
    let mut client = site.client().await;
    client.hear("CREATE Work/2026").await;
    let answer = client.ask("DELETE Work").await;
    assert!(answer.starts_with("NO [HASCHILDREN] "), "{answer}");
    assert_eq!(site.count("Work").await, Some(all));
    client.hear("DELETE Work/2026").await;
    client.hear("DELETE Work").await;
    let answer = client.ask("DELETE Trash").await;
    assert!(answer.starts_with("NO [CANNOT] "), "{answer}");
    assert_eq!(site.count("Trash").await, Some(all));
}

/// The client would wait for its answer for ever, and the op log would grow.
#[tokio::test]
async fn a_deletion_that_cannot_forget_what_left_the_mailbox_is_answered() {
    let all = u64::from(CHANGE_RECORDS_PER_PRUNE) + MAIL_OP_MESSAGES_MAX as u64;
    let site = Site::with(&[USER], "Old", all).await;
    let database = DatabaseName::Account(user());
    let stays = "CREATE TRIGGER stays BEFORE DELETE ON vanished
                 BEGIN SELECT RAISE(IGNORE); END";
    let tamper = async |sql: &'static str| {
        let done = site.mail.store.tamper(database, sql).await;
        done.expect("changed");
    };
    tamper(stays).await;
    let mut client = site.client().await;
    let answer = timeout(Duration::from_secs(60), client.ask("DELETE Old")).await;
    let answer = answer.expect("answered");
    assert!(answer.starts_with("NO [UNAVAILABLE]"), "{answer}");
    tamper("DROP TRIGGER stays").await;
    client.hear("DELETE Old").await;
    assert_eq!(site.count("Old").await, None);
}

#[tokio::test]
async fn a_deletion_cut_by_a_stop_leaves_the_rest_to_the_next_one() {
    let all = 20 * MAIL_OP_MESSAGES_MAX as u64;
    let site = Site::with(&[USER], "Old", all).await;
    let mut client = site.client().await;
    client.send("DELETE Old").await;
    while site.count("Old").await == Some(all) {
        tokio::task::yield_now().await;
    }
    site.stage.goodbye.cancel();
    let goodbye = client.response().await;
    assert!(goodbye.starts_with("* BYE "), "{goodbye}");
    let left = site.count("Old").await.expect("it is there");
    assert!(0 < left && left < all, "{left}");
    assert_eq!(site.count("Trash").await, Some(all - left));

    let Site { mail, .. } = site;
    let site = Site::over(mail);
    site.client().await.hear("DELETE Old").await;
    assert_eq!(site.count("Old").await, None);
    assert_eq!(site.count("Trash").await, Some(all));
}
