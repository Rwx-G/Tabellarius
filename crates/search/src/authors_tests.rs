use tabellarius_store::{MailboxOp, MailboxRole};

use super::*;
use crate::support::{Site, Unbounded};
use crate::tend;
use Wrote::{Deleted, Kept, Never};

fn key(address: &str) -> AddressKey {
    AddressKey::of(address).expect("a key")
}

fn from(address: &str) -> String {
    format!("From: \"bob@example.net\" <{address}>\n\nHello\n")
}

async fn wrote(site: &Site, address: &str) -> (Wrote, Wrote) {
    let history = author_history(site.store(), site.account, &key(address)).await;
    let history = history.expect("read").expect("built");
    (history.address, history.domain)
}

async fn rows(site: &Site) -> Vec<(i64, String)> {
    let read = site.store().read(site.database(), |connection| {
        connection
            .prepare("SELECT message_id, author FROM message_authors ORDER BY message_id")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    });
    read.await.expect("read")
}

/// Whoever empties Junk has its messages go to Trash: there they speak for nobody.
#[tokio::test(flavor = "multi_thread")]
async fn an_author_wrote_when_a_message_is_kept() {
    let site = Site::open("authors").await;
    let junk = site.role(MailboxRole::Junk).await;
    let trash = site.role(MailboxRole::Trash).await;
    let ann = "ann@mail.example.org";
    let inbox = site.inbox().await;
    assert_eq!(wrote(&site, ann).await, (Never, Never));
    site.add(junk, &from(ann)).await;
    assert_eq!(wrote(&site, ann).await, (Never, Never));
    let empty = MailboxOp::remove_messages(junk, vec![1]);
    site.submit(empty).await;
    assert_eq!(wrote(&site, ann).await, (Deleted, Deleted));
    let added = site.add(inbox, &from("Ann@Mail.Example.org")).await;
    assert_eq!(wrote(&site, ann).await, (Kept, Kept));
    // The name beside an address is nobody's, and a domain that starts the same is
    // another one.
    for (other, expected) in [
        ("carol@example.org", (Never, Kept)),
        ("bob@example.net", (Never, Never)),
        ("ann@example.org.example", (Never, Never)),
        ("ann@example.orgs", (Never, Never)),
    ] {
        assert_eq!(wrote(&site, other).await, expected, "{other}");
    }
    let two = "From: dan@example.com, eve@example.com\n\nHello\n";
    site.add(inbox, two).await;
    assert_eq!(wrote(&site, "dan@example.com").await, (Never, Never));
    site.add(inbox, &from("zed@example.comet")).await;
    assert_eq!(wrote(&site, "zed@example.com").await, (Never, Never));

    let delete = MailboxOp::remove_messages(inbox, vec![added.uid]);
    site.submit(delete).await;
    assert_eq!(wrote(&site, ann).await, (Deleted, Deleted));
    let destroy = MailboxOp::remove_messages(trash, vec![1, 2]);
    site.submit(destroy).await;
    assert_eq!(wrote(&site, ann).await, (Never, Never));
    assert_eq!(rows(&site).await.len(), 1);
}

/// What the steps write is what the batches carry of the same messages.
#[tokio::test(flavor = "multi_thread")]
async fn the_table_is_built_in_steps_for_the_messages_that_were_there() {
    let messages = 2 * SEARCH_AUTHORS_STEP_MESSAGES + 3;
    let mail = |n: usize| from(&format!("user{n}@d{}.example", n % 7));
    let mut site = Site::open_without_index("authors-built").await;
    let inbox = site.inbox().await;
    site.add_all(inbox, (0..messages).map(mail)).await;
    site.restart().await;
    let history = author_history(site.store(), site.account, &key("user1@d1.example")).await;
    assert_eq!(history.expect("read"), None);
    // A new one is written at once, and the builder comes to it as well.
    site.add(inbox, &mail(messages)).await;
    let tended = tend(site.store(), &*site.clock, &Unbounded, site.account).await;
    tended.expect("built");
    let built = rows(&site).await;
    assert_eq!(built.len(), messages + 1);
    assert_eq!(wrote(&site, "user1@d1.example").await, (Kept, Kept));
    let version = site.store().read(site.database(), |connection| {
        let version = "SELECT builder_version FROM store_derived_builders WHERE derived_table = ?1";
        connection.query_row(version, [AUTHORS], |row| row.get::<_, u32>(0))
    });
    let expected = tabellarius_types::registered::VERSION;
    assert_eq!(version.await.expect("read"), expected);

    let carried = Site::open("authors-carried").await;
    let inbox = carried.inbox().await;
    carried.add_all(inbox, (0..=messages).map(mail)).await;
    assert!(rows(&carried).await == built);
}

/// However much an address or a domain sent, so many of its messages are read, by the
/// index. A flood in the name of somebody has to be larger to hide what that one wrote.
#[tokio::test(flavor = "multi_thread")]
async fn a_history_is_read_by_the_index_and_stops() {
    let site = Site::open("authors-many").await;
    site.add(site.inbox().await, &from("ann@example.org")).await;
    // Of the shape the store gives them, which would take minutes one by one.
    let flood = format!(
        "WITH RECURSIVE number(id) AS
             (SELECT 2 UNION ALL SELECT id + 1 FROM number WHERE id <= {SEARCH_AUTHOR_MESSAGES_READ_MAX})
         INSERT INTO messages (id, thread_id, blob_id, size, received_at, base_subject, details)
             SELECT number.id, thread_id, blob_id, size, received_at, base_subject, details
             FROM number, messages WHERE messages.id = 1;
         INSERT INTO memberships
             SELECT mailboxes.id, messages.id, messages.id, 1, 0, 0
             FROM mailboxes, messages WHERE role = 'junk' AND messages.id > 1;
         INSERT INTO message_authors
             SELECT messages.id, author FROM message_authors, messages WHERE messages.id > 1;"
    );
    let run = async |sql: &str| {
        let written = site.store().tamper(site.database(), sql).await;
        written.expect("written");
    };
    run(&flood).await;
    assert_eq!(wrote(&site, "ann@example.org").await.0, Never);
    run("DELETE FROM message_authors WHERE message_id = 2").await;
    assert_eq!(wrote(&site, "ann@example.org").await.0, Kept);
    let of_address = "message_authors_author (author=?)";
    let of_domain = "message_authors_author (author>? AND author<?)";
    for (sql, index) in [
        (ADDRESS_KEPT, of_address),
        (ADDRESS_DELETED, of_address),
        (DOMAIN_KEPT, of_domain),
        (DOMAIN_DELETED, of_domain),
        (KEPT_OF_DOMAIN, of_domain),
    ] {
        let read = site.store().read(site.database(), move |connection| {
            connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
                .query_map(("example.org", 100), |row| row.get(3))?
                .collect::<Result<Vec<String>, _>>()
        });
        let plan = read.await.expect("a plan");
        let has = |text: &str| plan.iter().any(|step| step.contains(text));
        assert!(has(index), "{plan:?}");
        assert!(!has("TEMP B-TREE"), "{plan:?}");
        for table in ["message_authors", "memberships", "mailboxes"] {
            assert!(!has(&format!("SCAN {table}")), "{plan:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_mail_that_is_kept_of_a_domain_says_since_when_and_what_was_taken_out_of_junk() {
    let site = Site::open("authors-kept").await;
    let (inbox, junk) = (site.inbox().await, site.role(MailboxRole::Junk).await);
    let trash = site.role(MailboxRole::Trash).await;
    let kept = async || {
        let domain = DomainName::parse("mail.example.org").expect("a name");
        let is_junk = |verdict: &[u8]| verdict == b"junk";
        let kept = kept_mail_of(site.store(), site.account, &domain, is_junk).await;
        let kept = kept.expect("read").expect("built");
        (kept.oldest_at_unix_ms, kept.was_in_junk)
    };
    let judged = async |mailbox, received_at, verdict: &str| {
        let mail = from("ann@example.org");
        let added = site.add_with(mailbox, &mail, received_at, &[]).await;
        let id = row_id(added.id);
        let sql = format!("INSERT INTO verdicts VALUES ({id}, CAST('{verdict}' AS BLOB))");
        site.store()
            .tamper(site.database(), &sql)
            .await
            .expect("written");
    };
    assert_eq!(kept().await, (None, false));
    judged(junk, 1, "junk").await;
    judged(trash, 2, "junk").await;
    assert_eq!(kept().await, (None, false));
    judged(inbox, 9, "inbox").await;
    judged(inbox, 5, "inbox").await;
    site.add_with(inbox, &from("ann@example.org"), 7, &[]).await;
    assert_eq!(kept().await, (Some(5), false));
    let move_back = MailboxOp::move_messages(junk, inbox, vec![1]);
    site.submit(move_back).await;
    assert!(kept().await.1);
}

/// Words that are there do not hide authors that are not: they are tried again soon.
#[tokio::test]
async fn authors_that_could_not_be_written_are_tried_again_soon() {
    let mut site = Site::open_without_index("authors-again").await;
    site.add(site.inbox().await, &from("ann@example.org")).await;
    site.restart().await;
    // It has the account open.
    site.store().mailboxes(site.account).await.expect("read");
    let run = |sql: &'static str| site.store().tamper(site.database(), sql);
    let refuse = "CREATE TRIGGER refuses BEFORE INSERT ON message_authors
                  BEGIN SELECT RAISE(ABORT, 'full'); END;";
    run(refuse).await.expect("altered");
    let round = async || {
        let unbuilt =
            crate::upkeep::round(site.store(), &*site.clock, &Unbounded, vec![site.account]);
        let unbuilt = unbuilt.await.expect("the store is open");
        let words = crate::upkeep::build_of(site.store(), site.account).await;
        assert!(matches!(words, Ok(DerivedBuild::Done)));
        let is_built = is_built(site.store(), site.account).await;
        (unbuilt, is_built.expect("read"))
    };
    for _ in 0..2 {
        assert_eq!(round().await, (vec![site.account], false));
    }
    run("DROP TRIGGER refuses").await.expect("altered");
    assert_eq!(round().await, (Vec::new(), true));
}
