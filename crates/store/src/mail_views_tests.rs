//! The reads of a protocol that shows a Mailbox for long.

use tabellarius_types::actor::Origin;
use tabellarius_types::limits::{
    MAIL_OP_MESSAGES_MAX, MAIL_SLICE_ROWS_MAX, MAIL_SLICE_TEXT_BYTES, MAILBOX_NAME_MAX_BYTES,
};

use crate::change_flags::{FlagAction, FlagChange};
use crate::mail_test_support::{AT, Site, account, keywords_of, named, run};
use crate::{
    Asked, ChangePosition, DatabaseName, Listed, MailboxKey, MailboxOp, MailboxRole, MessageFlags,
    Selecting, StatusItem,
};

fn asked(items: &[StatusItem]) -> Asked {
    let mut asked = Asked::default();
    items.iter().for_each(|item| asked.add(*item));
    asked
}

#[test]
fn a_status_has_the_items_asked_for_alone() {
    run(async {
        let site = Site::open("status").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        for (fill, keywords) in [(b'a', &["$seen"][..]), (b'b', &[]), (b'c', &["$flagged"])] {
            site.append(AT, inbox, fill, keywords).await;
        }
        let mark = FlagChange {
            action: FlagAction::Add,
            keywords: keywords_of(&[]),
            deleted: true,
        };
        let op = MailboxOp::change_flags(inbox, vec![2], mark);
        site.act(AT, op).await.expect("marked");
        let expected = |item| match item {
            StatusItem::Messages => 3,
            StatusItem::Unseen => 2,
            StatusItem::Deleted => 1,
            StatusItem::Bytes => 30,
            StatusItem::DeletedBytes => 10,
        };
        // Every set of items.
        for set in 0..1_u32 << StatusItem::ALL.len() {
            let wanted = |item: &StatusItem| set & (1 << *item as u32) != 0;
            let items: Vec<_> = StatusItem::ALL.iter().copied().filter(wanted).collect();
            for key in [MailboxKey::Id(inbox), MailboxKey::Name(named("INBOX"))] {
                let read = site.store().mailbox_status(account(), key, asked(&items));
                let (mailbox, counts) = read.await.expect("read").expect("there");
                assert_eq!(mailbox.id, inbox);
                for item in StatusItem::ALL {
                    let expected = items.contains(item).then(|| expected(*item));
                    assert_eq!(counts.of(*item), expected, "{items:?}: {item:?}");
                }
            }
        }
        let empty = site.role(MailboxRole::Sent).await;
        let read =
            site.store()
                .mailbox_status(account(), MailboxKey::Id(empty), asked(StatusItem::ALL));
        let (_, counts) = read.await.expect("read").expect("there");
        assert!(
            StatusItem::ALL
                .iter()
                .all(|item| counts.of(*item) == Some(0))
        );
        let key = MailboxKey::Name(named("Nowhere"));
        let read = site.store().mailbox_status(account(), key, asked(&[]));
        assert_eq!(read.await.expect("read"), None);
    });
}

#[test]
fn the_marked_messages_come_in_slices_an_op_takes() {
    run(async {
        let site = Site::open("marked").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        let marked = async |after| {
            let read = site.store().marked_uids(account(), inbox, after);
            let slice = read.await.expect("read");
            (slice.rows, slice.has_more)
        };
        for fill in *b"abc" {
            site.append(AT, inbox, fill, &[]).await;
        }
        assert_eq!(marked(0).await, (vec![], false));
        let mark = FlagChange {
            action: FlagAction::Add,
            keywords: keywords_of(&[]),
            deleted: true,
        };
        let op = MailboxOp::change_flags(inbox, vec![1, 3], mark);
        site.act(AT, op).await.expect("marked");
        assert_eq!(marked(0).await, (vec![1, 3], false));
        assert_eq!(marked(1).await, (vec![3], false));
        assert_eq!(marked(3).await, (vec![], false));

        // One more than an op takes.
        let count = MAIL_OP_MESSAGES_MAX + 1;
        let sql = format!(
            "CREATE TEMP TABLE numbers AS
                 WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})
                 SELECT 100 + i AS i FROM n;
             INSERT INTO messages (id, thread_id, blob_id, size, received_at, base_subject, details)
                 SELECT i, thread_id, blob_id || i, size, received_at, base_subject, details
                 FROM messages, numbers WHERE id = 1;
             INSERT INTO memberships
                 SELECT mailbox_id, i, i, modseq, received_at, 1
                 FROM memberships, numbers WHERE uid = 1;
             DROP TABLE numbers;"
        );
        let database = DatabaseName::Account(account());
        site.store().tamper(database, sql).await.expect("filled");
        let (rows, has_more) = marked(100).await;
        assert_eq!((rows.len(), rows[0], has_more), (count - 1, 101, true));
        let last = 100 + count as u32;
        assert_eq!(marked(rows[count - 2]).await, (vec![last], false));
    });
}

#[test]
fn a_mailbox_opens_with_its_uids_once_there_is_room_for_them() {
    run(async {
        let site = Site::open("open").await;
        let work = site.create("Work").await;
        for (fill, keywords) in [
            (b'a', &["$seen"][..]),
            (b'b', &["$seen"]),
            (b'c', &["$seen"]),
            (b'd', &[]),
            (b'e', &[]),
        ] {
            site.append(AT, work, fill, keywords).await;
        }
        site.act(AT, MailboxOp::remove_messages(work, vec![2]))
            .await
            .expect("removed");
        let open = |name: &str, room: usize| {
            let reserve = move |count| (count <= room).then_some(count);
            site.store().open_mailbox(account(), named(name), reserve)
        };
        let Selecting::Opened(opened) = open("Work", 4).await.expect("read") else {
            panic!("it is there");
        };
        assert_eq!(opened.uids, [1, 3, 4, 5]);
        let highest = async |mailbox| site.store().highest_uid(account(), mailbox).await;
        assert_eq!(highest(work).await.expect("read"), Some(5));
        let inbox = site.role(MailboxRole::Inbox).await;
        assert_eq!(highest(inbox).await.expect("read"), None);
        assert_eq!(opened.uids.capacity(), opened.uids.len());
        assert_eq!(opened.first_unseen, Some(2));
        assert_eq!(opened.room, 4);
        let read = site.store().mailbox(account(), MailboxKey::Id(work)).await;
        assert_eq!(Some(opened.mailbox), read.expect("read"));

        let refused = open("Work", 3).await.expect("read");
        assert!(matches!(refused, Selecting::NoRoom), "{refused:?}");
        let missing = open("work", 9).await.expect("read");
        assert!(matches!(missing, Selecting::NotFound), "{missing:?}");
        let Selecting::Opened(empty) = open("Sent", 0).await.expect("read") else {
            panic!("it is there");
        };
        assert_eq!((empty.uids, empty.first_unseen), (vec![], None));
    });
}

#[test]
fn the_changes_come_in_slices_of_few_rows_and_little_text() {
    run(async {
        let site = Site::open("slices").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        let long = "k".repeat(200);
        let count = MAIL_SLICE_ROWS_MAX + 9;
        let mut ops = Vec::new();
        for at in 0..2 * count {
            let keywords: &[&str] = if at < count {
                &["$seen"]
            } else {
                &["$seen", &long]
            };
            ops.push(site.append_op(inbox, (3, b'a'), keywords, None).await);
        }
        site.submit(AT, Origin::User, ops).await.expect("appended");

        let mut after = ChangePosition::after_modseq(0);
        let mut all: Vec<MessageFlags> = Vec::new();
        let mut lengths = Vec::new();
        loop {
            let read = site.store().changed_flags(account(), inbox, after).await;
            let slice = read.expect("read");
            let text =
                |row: &MessageFlags| row.keywords().map(|word| word.len() + 1).sum::<usize>();
            let before_last = slice.rows.iter().rev().skip(1).map(text).sum::<usize>();
            assert!(before_last < MAIL_SLICE_TEXT_BYTES + slice.rows.len());
            lengths.push(slice.rows.len());
            after = slice.rows.last().expect("one at least").into();
            all.extend(slice.rows);
            if !slice.has_more {
                break;
            }
        }
        assert_eq!(lengths.iter().max(), Some(&MAIL_SLICE_ROWS_MAX));
        assert!(lengths[1..lengths.len() - 1].iter().any(|&rows| rows < 20));
        let members = site.members(inbox).await;
        assert_eq!(all.len(), members.len());
        for (row, member) in all.iter().zip(&members) {
            assert_eq!((row.uid, row.modseq), (member.uid, member.modseq));
            assert_eq!(row.deleted, member.deleted);
            assert_eq!(
                keywords_of(&row.keywords().collect::<Vec<_>>()),
                member.keywords
            );
        }
        let nothing = site.store().changed_flags(account(), inbox, after).await;
        let nothing = nothing.expect("read");
        assert!(nothing.rows.is_empty() && !nothing.has_more);
    });
}

#[test]
fn the_mailboxes_are_listed_in_slices_with_what_is_below_each() {
    run(async {
        let site = Site::open("list").await;
        // Names that sort between one and those below it.
        for name in ["A/B/C", "A-B", "A0", "A!"] {
            site.create(name).await;
        }
        // So long that a slice has a few.
        let long = |at: usize| format!("L/{at:03}{}", "x".repeat(MAILBOX_NAME_MAX_BYTES - 5));
        for at in 0..9 {
            site.create(&long(at)).await;
        }
        for at in 0..MAIL_SLICE_ROWS_MAX + 3 {
            site.create(&format!("S{at:03}")).await;
        }
        let hidden = MailboxKey::Name(named("A/B/C"));
        let read = site.store().mailbox(account(), hidden).await;
        let id = read.expect("read").expect("there").id;
        site.act(AT, MailboxOp::subscribe_mailbox(id, false))
            .await
            .expect("no more");

        let mailboxes = site.store().mailboxes(account()).await.expect("read");
        let mut after = None;
        let mut seen = 0_usize;
        let mut rows = Vec::new();
        let mut slices = 0;
        loop {
            let read = site
                .store()
                .list_mailboxes(account(), after, seen, |seen, row, below| {
                    *seen += 1;
                    let has_unsubscribed = below.any(|child| !child.subscribed);
                    Listed::Kept((row.clone(), below.any(|_| true), has_unsubscribed))
                })
                .await;
            let (back, slice) = read.expect("read");
            seen = back;
            slices += 1;
            assert!(slice.rows.len() <= MAIL_SLICE_ROWS_MAX);
            rows.extend(slice.rows);
            after = slice.last;
            if after.is_none() {
                break;
            }
        }
        assert!(slices > 2, "{slices}");
        assert_eq!((seen, rows.len()), (mailboxes.len(), mailboxes.len()));
        for ((row, has_below, has_unsubscribed), mailbox) in rows.iter().zip(&mailboxes) {
            assert_eq!((row.id, &row.name), (mailbox.id, &mailbox.name));
            assert_eq!(
                (row.role, row.subscribed),
                (mailbox.role, mailbox.subscribed)
            );
            let name = row.name.as_str();
            let has_children = ["A", "A/B", "L"].contains(&name);
            assert_eq!(row.has_children, has_children, "{name}");
            assert_eq!(*has_below, has_children, "{name}");
            assert_eq!(*has_unsubscribed, ["A", "A/B"].contains(&name), "{name}");
        }

        let stopped = site
            .store()
            .list_mailboxes(account(), None, (), |(), row, _| match row.name.as_str() {
                "A!" => Listed::Skipped,
                "A0" => Listed::Stopped,
                name => Listed::Kept(name.to_owned()),
            });
        let ((), slice) = stopped.await.expect("read");
        assert_eq!(slice.last, None);
        assert_eq!(slice.rows, ["A", "A-B", "A/B", "A/B/C"]);
    });
}
