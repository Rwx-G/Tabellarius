//! The ops of the Mailboxes one by one: what each does and refuses (matrix of
//! story 3.7), its bounds, and what it costs in a large Mailbox. Random
//! sequences of them are in `mail_model_tests`.

use std::time::Duration;

use tabellarius_types::actor::Origin;
use tabellarius_types::id::{AllocatedId, MailboxId};
use tabellarius_types::limits::{
    KEYWORD_MAX_BYTES, MAIL_OP_MESSAGES_MAX, MAIL_PAGE_MESSAGES_MAX, MAILBOX_NAME_MAX_BYTES,
    MAILBOXES_PER_ACCOUNT_MAX, MESSAGE_KEYWORDS_MAX, MESSAGE_KEYWORDS_MAX_BYTES,
    REFERENCE_LARGEST_MAILBOX_MESSAGES,
};

use crate::blobs::CollectionSettings;
use crate::mail_test_support::{
    AT, Site, account, database, keywords_of, metadata, named, refusal, run,
};
use crate::{
    ChangePosition, FlagAction, FlagChange, MailboxError, MailboxFamily, MailboxNameError,
    MailboxOp, MailboxRole, Membership, OpFamily,
};

fn flags(action: FlagAction, keywords: &[&str], deleted: bool) -> FlagChange {
    FlagChange {
        action,
        keywords: keywords_of(keywords),
        deleted,
    }
}

fn mark() -> FlagChange {
    flags(FlagAction::Add, &[], true)
}

/// The UIDs a copy or a move answers.
fn copied(op: MailboxOp) -> Vec<(u32, u32)> {
    match op {
        MailboxOp::CopyMessages(op) | MailboxOp::MoveMessages(op) => op.uids().collect(),
        other => panic!("{other:?}"),
    }
}

fn removed(op: MailboxOp) -> Vec<u32> {
    match op {
        MailboxOp::RemoveMessages(op) => op.removed().collect(),
        other => panic!("{other:?}"),
    }
}

fn keywords(member: &Membership) -> Vec<&str> {
    member.keywords.iter().map(crate::Keyword::as_str).collect()
}

#[test]
fn a_change_of_flags_says_what_it_follows() {
    run(async {
        let site = Site::open("follows").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        site.append(AT, inbox, b'a', &[]).await;
        for change in [mark(), mark(), flags(FlagAction::Add, &["work"], false)] {
            let before = site.mail().await[&inbox].mailbox.highest_modseq;
            let op = MailboxOp::change_flags(inbox, vec![1, 9], change);
            let MailboxOp::ChangeFlags(op) = site.act(AT, op).await.expect("done") else {
                panic!("another op");
            };
            let expected = crate::FlagOutcome {
                follows: before,
                passed_over: 1,
            };
            assert_eq!(op.outcome(), Some(expected));
        }
    });
}

#[test]
fn keywords_show_in_every_mailbox_and_the_mark_in_one() {
    run(async {
        let site = Site::open("flags").await;
        let (inbox, archive) = (
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Archive).await,
        );
        site.append(AT, inbox, b'a', &[]).await;
        site.append(AT, inbox, b'b', &[]).await;
        site.act(AT, MailboxOp::copy_messages(inbox, archive, vec![1]))
            .await
            .expect("copied");
        let before = site.mail().await;

        let change = flags(FlagAction::Add, &["$Seen", "work"], true);
        // Named twice, and one that is not there.
        let op = MailboxOp::change_flags(inbox, vec![1, 9, 1], change.clone());
        site.act(AT, op).await.expect("changed");
        let after = site.mail().await;
        let (here, there) = (&after[&inbox], &after[&archive]);
        for member in [&here.members[0], &there.members[0]] {
            assert_eq!(keywords(member), ["$seen", "work"]);
            assert_eq!(member.modseq, here.mailbox.highest_modseq);
        }
        assert!(here.members[0].deleted && !there.members[0].deleted);
        assert!(there.mailbox.highest_modseq > before[&archive].mailbox.highest_modseq);
        assert_eq!(here.members[1], before[&inbox].members[1], "not named");

        // The flags it has already change nothing.
        let op = MailboxOp::change_flags(inbox, vec![1], change);
        site.act(AT, op).await.expect("nothing to do");
        assert_eq!(site.mail().await, after);

        // The mark alone is of one Mailbox.
        let unmark = flags(FlagAction::Remove, &[], true);
        site.act(AT, MailboxOp::change_flags(inbox, vec![1], unmark))
            .await
            .expect("changed");
        let mail = site.mail().await;
        assert!(!mail[&inbox].members[0].deleted);
        assert_eq!(mail[&archive], after[&archive]);

        let replace = flags(FlagAction::Replace, &["$flagged"], true);
        site.act(AT, MailboxOp::change_flags(archive, vec![1], replace))
            .await
            .expect("changed");
        let mail = site.mail().await;
        assert_eq!(keywords(&mail[&inbox].members[0]), ["$flagged"]);
        assert!(!mail[&inbox].members[0].deleted && mail[&archive].members[0].deleted);
        site.check().await;
        site.assert_replays("flags-replayed").await;
    });
}

#[test]
fn a_message_has_so_many_keywords_and_no_more() {
    run(async {
        let site = Site::open("keywords").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        site.append(AT, inbox, b'a', &[]).await;
        let long = |number: usize| format!("{number:0>width$}", width = KEYWORD_MAX_BYTES);
        let most = MESSAGE_KEYWORDS_MAX_BYTES / KEYWORD_MAX_BYTES;
        let all: Vec<String> = (0..=most).map(long).collect();
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let add = |keywords| {
            MailboxOp::change_flags(inbox, vec![1], flags(FlagAction::Add, keywords, false))
        };
        site.act(AT, add(&all[..most])).await.expect("they fit");
        let mail = site.mail().await;
        let error = site.act(AT, add(&all[most..])).await.expect_err("refused");
        assert!(matches!(error, MailboxError::TooManyKeywords), "{error}");
        let append = site.append_op(inbox, (1, b'b'), &all, None).await;
        let error = site.act(AT, append).await.expect_err("refused");
        assert!(matches!(error, MailboxError::TooManyKeywords), "{error}");
        assert_eq!(site.mail().await, mail);

        // Short ones: their number counts too.
        let all: Vec<String> = (0..=MESSAGE_KEYWORDS_MAX).map(|n| n.to_string()).collect();
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let replace = |keywords| {
            let change = flags(FlagAction::Replace, keywords, false);
            MailboxOp::change_flags(inbox, vec![1], change)
        };
        let error = site.act(AT, replace(&all)).await.expect_err("refused");
        assert!(matches!(error, MailboxError::TooManyKeywords), "{error}");
        site.act(AT, replace(&all[1..])).await.expect("they fit");
    });
}

#[test]
fn a_copy_adds_a_membership_and_no_message() {
    run(async {
        let site = Site::open("copy").await;
        let (inbox, archive) = (
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Archive).await,
        );
        for fill in *b"abc" {
            site.append(AT, inbox, fill, &[]).await;
        }
        site.act(AT, MailboxOp::change_flags(inbox, vec![2], mark()))
            .await
            .expect("marked");
        let usage = site.usage().await;
        let copy = |uids| MailboxOp::copy_messages(inbox, archive, uids);
        let op = site.act(AT, copy(vec![2, 1, 2])).await.expect("copied");
        assert_eq!(copied(op), [(1, 1), (2, 2)]);
        assert_eq!(site.usage().await, usage);
        let mail = site.mail().await;
        let marks: Vec<bool> = mail[&archive].members.iter().map(|m| m.deleted).collect();
        assert_eq!(marks, [false, true], "the mark goes with the copy");

        // One that is there keeps its UID and loses the mark.
        let op = site.act(AT, copy(vec![1, 2, 3])).await.expect("copied");
        assert_eq!(copied(op), [(1, 1), (2, 2), (3, 3)]);
        let again = site.mail().await;
        let members = &again[&archive].members;
        assert!(members.iter().all(|member| !member.deleted));
        assert_eq!(members[0], mail[&archive].members[0], "nothing changed");
        assert!(members[1].modseq > mail[&archive].members[1].modseq);
        assert!(again[&inbox].members[1].deleted, "the other mark stays");

        // Into the same Mailbox too.
        let op = MailboxOp::copy_messages(inbox, inbox, vec![2]);
        assert_eq!(copied(site.act(AT, op).await.expect("copied")), [(2, 2)]);
        assert!(!site.members(inbox).await[1].deleted);
        site.check().await;
        site.assert_replays("copy-replayed").await;
    });
}

#[test]
fn a_move_takes_the_first_membership_away() {
    run(async {
        let site = Site::open("move").await;
        let (inbox, junk) = (
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Junk).await,
        );
        for fill in *b"abc" {
            site.append(AT, inbox, fill, &[]).await;
        }
        site.act(AT, MailboxOp::copy_messages(inbox, junk, vec![3]))
            .await
            .expect("copied");
        site.act(AT, MailboxOp::change_flags(junk, vec![1], mark()))
            .await
            .expect("marked");
        let op = MailboxOp::move_messages(inbox, junk, vec![3, 1]);
        let moved = copied(site.act(AT, op).await.expect("moved"));
        assert_eq!(moved, [(1, 2), (3, 1)], "the third was there");
        assert_eq!(site.uids(inbox).await, [2]);
        assert!(site.members(junk).await.iter().all(|m| !m.deleted));

        // Into the same Mailbox: a new UID, and the old one is gone.
        site.act(AT, MailboxOp::change_flags(inbox, vec![2], mark()))
            .await
            .expect("marked");
        let op = MailboxOp::move_messages(inbox, inbox, vec![2]);
        assert_eq!(copied(site.act(AT, op).await.expect("moved")), [(2, 4)]);
        let mail = site.mail().await;
        assert_eq!(site.uids(inbox).await, [4]);
        assert!(mail[&inbox].members[0].deleted, "the mark is carried");
        let vanished: Vec<u32> = mail[&inbox].vanished.iter().map(|v| v.uid).collect();
        assert_eq!(vanished, [1, 3, 2], "in the order they left");
        site.check().await;
        site.assert_replays("move-replayed").await;
    });
}

/// `COPY`, `MOVE` and `APPEND` answer `[TRYCREATE]` then.
#[test]
fn nothing_changes_when_a_mailbox_is_gone() {
    run(async {
        let site = Site::open("gone").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        site.append(AT, inbox, b'a', &[]).await;
        let gone = site.create("Gone").await;
        site.act(AT, MailboxOp::delete_mailbox(gone))
            .await
            .expect("deleted");
        let mail = site.mail().await;
        let append = site.append_op(gone, (1, b'b'), &[], None).await;
        for op in [
            append,
            MailboxOp::copy_messages(inbox, gone, vec![1]),
            MailboxOp::move_messages(inbox, gone, vec![1]),
            MailboxOp::copy_messages(gone, inbox, vec![1]),
            MailboxOp::change_flags(gone, vec![1], mark()),
            MailboxOp::expunge(gone, vec![1]),
            MailboxOp::rename_mailbox(gone, named("Other")),
            MailboxOp::delete_mailbox(gone),
            MailboxOp::subscribe_mailbox(gone, false),
        ] {
            let error = site.submit(AT, Origin::User, [op]).await;
            let error = error.err().expect("refused");
            let refused = error.mailbox_refusal();
            assert!(
                matches!(refused, Some(MailboxError::NoSuchMailbox { mailbox }) if *mailbox == gone),
                "{error}"
            );
        }
        assert_eq!(site.mail().await, mail);
    });
}

#[test]
fn a_mailbox_without_enough_uids_takes_none_of_the_messages() {
    run(async {
        let site = Site::open("uids").await;
        let (inbox, trash) = (
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Trash).await,
        );
        for fill in *b"abc" {
            site.append(AT, inbox, fill, &[]).await;
        }
        site.store()
            .tamper(
                database(),
                "UPDATE mailboxes SET uid_next = 4294967293 WHERE role = 'trash'",
            )
            .await
            .expect("changed");
        let mail = site.mail().await;
        for op in [
            MailboxOp::copy_messages(inbox, trash, vec![1, 2, 3]),
            MailboxOp::move_messages(inbox, trash, vec![1, 2, 3]),
            MailboxOp::remove_messages(inbox, vec![1, 2, 3]),
        ] {
            let error = site.act(AT, op).await.expect_err("refused");
            assert!(matches!(error, MailboxError::UidsExhausted), "{error}");
        }
        // In two ops of one batch, the first of which would fit.
        let copy = |uids| MailboxOp::copy_messages(inbox, trash, uids);
        let batch = [copy(vec![1, 2]), copy(vec![3])];
        let error = site.submit(AT, Origin::User, batch).await;
        let error = refusal(error.err().expect("refused"));
        assert!(matches!(error, MailboxError::UidsExhausted), "{error}");
        assert_eq!(site.mail().await, mail);
        // The last two there are.
        let op = site.act(AT, copy(vec![1, 2])).await.expect("copied");
        assert_eq!(copied(op), [(1, u32::MAX - 2), (2, u32::MAX - 1)]);
    });
}

#[test]
fn an_expunge_takes_what_is_marked_and_the_last_copy_goes_to_trash() {
    run(async {
        let site = Site::open("expunge").await;
        let [inbox, archive, trash] = [
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Archive).await,
            site.role(MailboxRole::Trash).await,
        ];
        for fill in *b"abc" {
            site.append(AT, inbox, fill, &["$flagged"]).await;
        }
        site.act(AT, MailboxOp::copy_messages(inbox, archive, vec![1]))
            .await
            .expect("copied");
        site.act(AT, MailboxOp::change_flags(inbox, vec![1, 2], mark()))
            .await
            .expect("marked");
        let usage = site.usage().await;
        let op = MailboxOp::expunge(inbox, vec![1, 2, 2, 3, 8]);
        assert_eq!(removed(site.act(AT, op).await.expect("expunged")), [1, 2]);
        assert_eq!(site.uids(inbox).await, [3], "it was not marked");
        let archived = site.members(archive).await;
        assert!(archived.len() == 1 && !archived[0].deleted);
        let trashed = site.members(trash).await;
        assert_eq!(trashed.len(), 1, "the copy keeps the other one out");
        assert_eq!((trashed[0].uid, trashed[0].deleted), (1, false));
        assert_eq!(keywords(&trashed[0]), ["$flagged"]);
        assert_eq!(site.usage().await, usage);

        // From Trash it is destroyed, with its thread.
        site.act(AT, MailboxOp::change_flags(trash, vec![1], mark()))
            .await
            .expect("marked");
        let destroys = |op: &MailboxOp| match op {
            MailboxOp::RemoveMessages(op) => op.destroyed().collect::<Vec<_>>(),
            other => panic!("another op: {other:?}"),
        };
        let expunged = site.act(AT, MailboxOp::expunge(trash, vec![1])).await;
        assert_eq!(destroys(&expunged.expect("expunged")), [trashed[0].message]);
        assert_eq!(site.usage().await, usage - 10);
        let gone = site.store().message(account(), trashed[0].message).await;
        assert_eq!(gone.expect("read"), None);
        let logged = "SELECT type, change FROM changelog
                      WHERE seq = (SELECT max(seq) FROM changelog) ORDER BY type";
        assert_eq!(
            site.rows(logged).await,
            [
                ["Email", "destroyed"],
                ["Mailbox", "updated"],
                ["Thread", "destroyed"]
            ]
        );
        site.check().await;
        site.assert_replays("expunge-replayed").await;
    });
}

#[test]
fn an_import_destroys_what_its_source_no_longer_has() {
    run(async {
        let site = Site::open("import").await;
        let [inbox, archive, trash] = [
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Archive).await,
            site.role(MailboxRole::Trash).await,
        ];
        site.append(AT, inbox, b'a', &[]).await;
        site.append(AT, inbox, b'b', &[]).await;
        site.act(AT, MailboxOp::copy_messages(inbox, archive, vec![1]))
            .await
            .expect("copied");
        let op = MailboxOp::remove_messages(inbox, vec![1, 2]);
        site.submit(AT, Origin::Import, [op]).await.expect("gone");
        assert_eq!(site.uids(archive).await, [1], "it is there too");
        assert_eq!(site.uids(trash).await, [0u32; 0]);
        assert_eq!(site.usage().await, 10);
        site.check().await;
    });
}

/// Some clients delete a folder that way, then empty it.
#[test]
fn a_mailbox_below_trash_counts_as_trash() {
    run(async {
        let site = Site::open("below-trash").await;
        let trash = site.role(MailboxRole::Trash).await;
        let old = site.create("Old").await;
        let beside = site.create("Trash-2").await;
        for (mailbox, fill) in [(old, b'a'), (old, b'b'), (beside, b'c')] {
            site.append(AT, mailbox, fill, &[]).await;
        }
        let rename = MailboxOp::rename_mailbox(old, named("Trash/2026/Old"));
        site.act(AT, rename).await.expect("moved");
        for (mailbox, uid) in [(old, 1), (beside, 1)] {
            site.act(AT, MailboxOp::remove_messages(mailbox, vec![uid]))
                .await
                .expect("removed");
        }
        assert_eq!(site.members(trash).await.len(), 1, "the one beside alone");
        assert_eq!(site.usage().await, 20);
        site.act(AT, MailboxOp::delete_mailbox(old))
            .await
            .expect("deleted");
        assert_eq!(site.members(trash).await.len(), 1);
        assert_eq!(site.usage().await, 10);
        site.check().await;
    });
}

/// A client saves a draft again and again: it appends the new version, marks
/// the old one and expunges it.
#[test]
fn draft_saves_leave_nothing_in_trash_and_the_last_draft_goes_there() {
    run(async {
        let site = Site::open("drafts").await;
        let (drafts, trash) = (
            site.role(MailboxRole::Drafts).await,
            site.role(MailboxRole::Trash).await,
        );
        let mut now = AT;
        let expunge = async |now, uid| {
            for op in [
                MailboxOp::change_flags(drafts, vec![uid], mark()),
                MailboxOp::expunge(drafts, vec![uid]),
            ] {
                site.act(now, op).await.expect("done");
            }
        };
        for save in 1..=10 {
            now += 30_000;
            let fill = b'a' + save as u8;
            site.append(now, drafts, fill, &["$draft", "$seen"]).await;
            if save > 1 {
                expunge(now + 200, save - 1).await;
            }
        }
        assert_eq!(site.uids(drafts).await, [10]);
        assert_eq!(site.uids(trash).await, [0u32; 0]);
        assert_eq!(site.usage().await, 10);
        expunge(now + 61_000, 10).await;
        assert_eq!(site.uids(drafts).await, [0u32; 0]);
        assert_eq!(site.members(trash).await.len(), 1);
        site.check().await;
        site.assert_replays("drafts-replayed").await;
    });
}

/// What an expunge of the first message of Drafts does after the second one
/// came, in each case that must not destroy it, and in the one that does.
#[test]
fn only_a_draft_that_another_one_just_replaced_is_destroyed() {
    run(async {
        // Whether the old one is a draft, whether the new one is, and how long
        // after the latter the former is removed.
        let cases = [
            ("replaced", true, true, 60_000, true),
            ("late", true, true, 60_001, false),
            ("before", true, true, -1, false),
            ("old-is-none", false, true, 1_000, false),
            ("new-is-none", true, false, 1_000, false),
            ("neither", false, false, 1_000, false),
        ];
        for (label, old, new, after, is_destroyed) in cases {
            let keywords = |is_draft| if is_draft { &["$draft"][..] } else { &[] };
            let site = Site::open(&format!("draft-{label}")).await;
            let (drafts, trash) = (
                site.role(MailboxRole::Drafts).await,
                site.role(MailboxRole::Trash).await,
            );
            let saved_at = AT + 100_000;
            site.append(AT, drafts, b'a', keywords(old)).await;
            site.append(saved_at, drafts, b'b', keywords(new)).await;
            let remove = MailboxOp::remove_messages(drafts, vec![1]);
            site.act(saved_at + after, remove).await.expect("removed");
            let trashed = site.members(trash).await.len();
            assert_eq!(trashed == 0, is_destroyed, "{label}");
        }
        // The only draft, soon after its save.
        let site = Site::open("draft-only").await;
        let (drafts, trash) = (
            site.role(MailboxRole::Drafts).await,
            site.role(MailboxRole::Trash).await,
        );
        site.append(AT, drafts, b'a', &["$draft"]).await;
        let remove = MailboxOp::remove_messages(drafts, vec![1]);
        site.act(AT + 10_000, remove).await.expect("removed");
        assert_eq!(site.members(trash).await.len(), 1);
        // A draft that a move brings, as when a User takes one back from Trash,
        // is no save: it replaces nothing.
        site.append(AT, drafts, b'b', &["$draft"]).await;
        site.act(
            AT + 50_000,
            MailboxOp::move_messages(trash, drafts, vec![1]),
        )
        .await
        .expect("moved");
        let remove = MailboxOp::remove_messages(drafts, vec![2]);
        site.act(AT + 100_000, remove).await.expect("removed");
        assert_eq!(site.usage().await, 20, "in Trash");
        let trashed = site.uids(trash).await;
        site.act(AT, MailboxOp::remove_messages(trash, trashed))
            .await
            .expect("destroyed");
        // A draft the User deletes leaves by a move, whatever the time.
        let deleted = site.append(AT + 100_000, drafts, b'c', &["$draft"]).await;
        let op = MailboxOp::move_messages(drafts, trash, vec![deleted.uid]);
        site.act(AT + 100_001, op).await.expect("moved");
        assert_eq!(site.members(trash).await.len(), 1);
        // Nor is one that moves within Drafts, or is copied where it is.
        let older = site.append(AT, drafts, b'd', &["$draft"]).await;
        site.append(AT, drafts, b'e', &["$draft"]).await;
        let rows = "SELECT uid, saved_at FROM draft_saves";
        let latest = site.rows(rows).await;
        for op in [
            MailboxOp::move_messages(drafts, drafts, vec![older.uid]),
            MailboxOp::copy_messages(drafts, drafts, vec![older.uid + 2]),
        ] {
            site.act(AT + 1, op).await.expect("done");
        }
        assert_eq!(site.uids(drafts).await.last(), Some(&(older.uid + 2)));
        assert_eq!(site.rows(rows).await, latest);
        site.check().await;
    });
}

/// The drafts a User deletes go to Trash (FR-54), whatever was just saved:
/// one save replaces one draft at most, and what may be another draft than
/// the one saved again is kept.
#[test]
fn a_save_destroys_no_draft_but_the_one_it_replaces() {
    run(async {
        const DRAFTS: u8 = 5;
        let day = 86_400_000;
        let last = AT + i64::from(DRAFTS - 1) * day;
        let all: Vec<u32> = (1..=u32::from(DRAFTS)).collect();
        let write = async |label: &str, origin| {
            let site = Site::open(&format!("unrelated-{label}")).await;
            let (drafts, trash) = (
                site.role(MailboxRole::Drafts).await,
                site.role(MailboxRole::Trash).await,
            );
            for number in 0..DRAFTS {
                let content = (10, b'a' + number);
                let op = site.append_op(drafts, content, &["$draft"], None).await;
                let at = AT + i64::from(number) * day;
                site.submit(at, origin, [op]).await.expect("appended");
            }
            (site, drafts, trash)
        };
        let now = last + 30_000;
        let remove = |drafts, uids: &[u32]| MailboxOp::remove_messages(drafts, uids.to_vec());

        // All together, then those before the last save.
        for (label, uids) in [("all", &all[..]), ("others", &all[..4])] {
            let (site, drafts, trash) = write(label, Origin::User).await;
            site.act(now, remove(drafts, uids)).await.expect("removed");
            assert_eq!(site.members(trash).await.len(), uids.len(), "{label}");
            // The save has served, though it replaced none.
            let saves = site.rows("SELECT uid FROM draft_saves").await;
            assert!(saves.is_empty(), "{label}");
        }
        // One by one: nothing tells the first from an earlier version.
        let (site, drafts, trash) = write("one-by-one", Origin::User).await;
        for &uid in &all[..4] {
            site.act(now, remove(drafts, &[uid]))
                .await
                .expect("removed");
        }
        assert_eq!(site.uids(trash).await, [1, 2, 3]);
        site.check().await;
        site.assert_replays("unrelated-replayed").await;
        // In slices, whose last one has one draft alone.
        let (site, drafts, trash) = write("slices", Origin::User).await;
        let slices = [&all[..3], &all[3..4]].map(|uids| remove(drafts, uids));
        site.submit(now, Origin::User, slices)
            .await
            .expect("removed");
        assert_eq!(site.members(trash).await.len(), 4);
        // In a full slice, after which others may come.
        let (site, drafts, trash) = write("full-slice", Origin::User).await;
        let full = (4..4 + MAIL_OP_MESSAGES_MAX as u32).filter(|&uid| uid != 5);
        let full: Vec<u32> = full.chain([10_000]).collect();
        assert_eq!(full.len(), MAIL_OP_MESSAGES_MAX);
        site.act(now, remove(drafts, &full)).await.expect("removed");
        assert_eq!(site.members(trash).await.len(), 1);
        // After the import of the drafts of another server.
        let (site, drafts, trash) = write("imported", Origin::Import).await;
        site.act(now, remove(drafts, &[4])).await.expect("removed");
        assert_eq!(site.members(trash).await.len(), 1);
        // One that came back after the save, or the save itself being gone.
        let (site, drafts, trash) = write("back", Origin::User).await;
        for op in [
            MailboxOp::move_messages(drafts, trash, vec![4]),
            MailboxOp::move_messages(trash, drafts, vec![1]),
            remove(drafts, &[6]),
        ] {
            site.act(now, op).await.expect("done");
        }
        assert_eq!(site.members(trash).await.len(), 1);
        let (site, drafts, trash) = write("save-gone", Origin::User).await;
        for op in [
            MailboxOp::move_messages(drafts, trash, vec![5]),
            remove(drafts, &[4]),
        ] {
            site.act(now, op).await.expect("done");
        }
        assert_eq!(site.members(trash).await.len(), 2);
    });
}

/// What tells a version of the draft just saved from another draft: its
/// Message-ID, or its subject with what it answers.
#[test]
fn only_a_version_of_the_draft_just_saved_is_destroyed() {
    run(async {
        let first = ("1", "lunch", Some("x"));
        for (label, versions, is_destroyed) in [
            ("same", [first, ("2", "lunch", Some("x"))], true),
            ("answers", [first, ("2", "lunch", Some("y"))], false),
            ("no-answer", [first, ("2", "lunch", None)], false),
            ("subject", [first, ("2", "dinner", Some("x"))], false),
            (
                "new-subject",
                [("1", "", None), ("2", "lunch", None)],
                false,
            ),
            ("no-subject", [("1", "", None), ("2", "", None)], true),
            ("same-id", [first, ("1", "dinner", None)], true),
            (
                "empty-id",
                [("", "lunch", None), ("", "dinner", None)],
                false,
            ),
        ] {
            let site = Site::open(&format!("version-{label}")).await;
            let (drafts, trash) = (
                site.role(MailboxRole::Drafts).await,
                site.role(MailboxRole::Trash).await,
            );
            for (message_id, subject, answers) in versions {
                let mut version = site.message(drafts, (10, b'a'), &["$draft"], None).await;
                version.message.metadata = metadata(message_id, subject, answers);
                let append = MailboxOp::append_message(version);
                site.act(AT, append).await.expect("appended");
            }
            let remove = MailboxOp::remove_messages(drafts, vec![1]);
            site.act(AT + 1, remove).await.expect("removed");
            let trashed = site.members(trash).await.len();
            assert_eq!(trashed == 0, is_destroyed, "{label}");
        }
    });
}

#[test]
fn a_blob_stays_as_long_as_a_message_names_it() {
    run(async {
        let site = Site::open("shared-blob").await;
        let trash = site.role(MailboxRole::Trash).await;
        let first = site.append(AT, trash, b'a', &[]).await;
        let second = site.append(AT, trash, b'a', &[]).await;
        let blob = async |id| {
            let row = site.store().message(account(), id).await.expect("read");
            row.expect("it is there").blob
        };
        let shared = blob(first.id).await;
        assert_eq!(blob(second.id).await, shared);
        let collect = async || {
            let settings = CollectionSettings {
                grace: Duration::ZERO,
                min_interval: Duration::ZERO,
                ..CollectionSettings::DEFAULT
            };
            site.store()
                .collect_blobs_with(database(), settings)
                .await
                .expect("collected");
        };
        let open = async || {
            let opened = site
                .store()
                .open_account_blob(account(), shared, Vec::new());
            opened.await.map(|(_, bytes)| bytes)
        };
        for (uid, is_there) in [(first.uid, true), (second.uid, false)] {
            site.act(AT, MailboxOp::remove_messages(trash, vec![uid]))
                .await
                .expect("destroyed");
            collect().await;
            collect().await;
            assert_eq!(open().await.is_ok(), is_there);
        }
        assert_eq!(site.usage().await, 0);
    });
}

#[test]
fn a_thread_stays_as_long_as_it_has_a_message() {
    run(async {
        let site = Site::open("thread").await;
        let trash = site.role(MailboxRole::Trash).await;
        let first = site.append(AT, trash, b'a', &[]).await;
        let reply = site.append_op(trash, (10, b'b'), &[], Some("a")).await;
        site.act(AT, reply).await.expect("appended");
        let threads = "SELECT id FROM threads";
        assert_eq!(
            site.rows(threads).await,
            [[first.thread.allocated().to_string()]]
        );
        site.act(AT, MailboxOp::remove_messages(trash, vec![1]))
            .await
            .expect("destroyed");
        assert_eq!(site.rows(threads).await.len(), 1);
        site.act(AT, MailboxOp::remove_messages(trash, vec![2]))
            .await
            .expect("destroyed");
        assert_eq!(site.rows(threads).await.len(), 0);
    });
}

async fn names(site: &Site) -> Vec<String> {
    let mailboxes = site.store().mailboxes(account()).await.expect("read");
    let own = mailboxes.iter().filter(|mailbox| mailbox.role.is_none());
    own.map(|mailbox| mailbox.name.as_str().to_owned())
        .collect()
}

#[test]
fn a_mailbox_is_created_with_those_above_it() {
    run(async {
        let site = Site::open("create").await;
        let lists = site.create("Lists").await;
        let rust = site.create("Lists/2026/Rust").await;
        assert_eq!(
            names(&site).await,
            ["Lists", "Lists/2026", "Lists/2026/Rust"]
        );
        let mailboxes = site.store().mailboxes(account()).await.expect("read");
        let of = |id: MailboxId| mailboxes.iter().find(|m| m.id == id).expect("there");
        assert_eq!(of(lists).uid_validity, 1_796_515_200, "the time in seconds");
        assert_eq!(of(rust).uid_validity, 1_796_515_202);
        assert!(mailboxes.iter().all(|mailbox| mailbox.subscribed));
        for name in ["Lists", "INBOX", "Trash"] {
            let create = MailboxOp::create_mailbox(named(name));
            let error = site.act(AT, create).await.expect_err("refused");
            assert!(matches!(error, MailboxError::MailboxExists), "{error}");
        }
        // The value of a Mailbox that is gone is not given again.
        site.act(AT, MailboxOp::delete_mailbox(rust))
            .await
            .expect("deleted");
        let again = site.create("Lists/2026/Rust").await;
        let mailbox = site.mailbox(again).await;
        assert!(again != rust && mailbox.uid_validity > 1_796_515_202);
        site.assert_replays("create-replayed").await;
    });
}

#[test]
fn a_renamed_mailbox_keeps_all_but_its_name_and_takes_the_others_along() {
    run(async {
        let site = Site::open("rename").await;
        let work = site.create("Work").await;
        let deep = site.create("Work/a/b").await;
        site.create("Work-2").await;
        site.append(AT, deep, b'a', &[]).await;
        let before = site.mail().await;
        site.act(AT, MailboxOp::rename_mailbox(work, named("Old/2026/Work")))
            .await
            .expect("renamed");
        assert_eq!(
            names(&site).await,
            [
                "Old",
                "Old/2026",
                "Old/2026/Work",
                "Old/2026/Work/a",
                "Old/2026/Work/a/b",
                "Work-2"
            ]
        );
        let mut after = site.mail().await;
        for (id, name) in [(work, "Work"), (deep, "Work/a/b")] {
            let mailbox = after.get_mut(&id).expect("there");
            mailbox.mailbox.name = named(name);
            assert_eq!(*mailbox, before[&id]);
        }
        let inbox = site.role(MailboxRole::Inbox).await;
        type Expected = fn(&MailboxError) -> bool;
        let refused: [(MailboxId, &str, Expected); 5] = [
            (inbox, "Mail", |e| matches!(e, MailboxError::InboxRenamed)),
            (work, "Old/2026/Work/a/c", |e| {
                matches!(e, MailboxError::RenamedBelowItself)
            }),
            (work, "Old/2026/Work", |e| {
                matches!(e, MailboxError::MailboxExists)
            }),
            (work, "Trash", |e| matches!(e, MailboxError::MailboxExists)),
            (work, "Old", |e| matches!(e, MailboxError::MailboxExists)),
        ];
        for (mailbox, name, expected) in refused {
            let rename = MailboxOp::rename_mailbox(mailbox, named(name));
            let error = site.act(AT, rename).await.expect_err("refused");
            assert!(expected(&error), "{name}: {error}");
        }
        // One below it would have a name too long.
        let long = "x".repeat(MAILBOX_NAME_MAX_BYTES - 2);
        let rename = MailboxOp::rename_mailbox(work, named(&long));
        let error = site.act(AT, rename).await.expect_err("refused");
        assert!(
            matches!(error, MailboxError::Name(MailboxNameError::TooLong)),
            "{error}"
        );
        // One with a role takes another name, and keeps the role.
        let trash = site.role(MailboxRole::Trash).await;
        site.act(AT, MailboxOp::rename_mailbox(trash, named("Bin")))
            .await
            .expect("renamed");
        assert_eq!(site.role(MailboxRole::Trash).await, trash);
        site.check().await;
        site.assert_replays("rename-replayed").await;
    });
}

/// What is expunged below Trash is destroyed: no Mailbox with a role goes
/// there, by its own name or with one above it.
#[test]
fn a_mailbox_with_a_role_never_comes_below_trash() {
    run(async {
        let site = Site::open("role-below-trash").await;
        let (archive, junk, trash) = (
            site.role(MailboxRole::Archive).await,
            site.role(MailboxRole::Junk).await,
            site.role(MailboxRole::Trash).await,
        );
        let rename = |mailbox, name| MailboxOp::rename_mailbox(mailbox, named(name));
        site.act(AT, rename(archive, "Work/2026/Archive"))
            .await
            .expect("renamed");
        site.act(AT, rename(junk, "Bin/Junk"))
            .await
            .expect("renamed");
        let mailboxes = site.store().mailboxes(account()).await.expect("read");
        let id_of = |name: &str| {
            let mut all = mailboxes.iter();
            all.find(|mailbox| mailbox.name.as_str() == name)
                .expect("there")
                .id
        };
        let (work, year, bin) = (id_of("Work"), id_of("Work/2026"), id_of("Bin"));
        let before = site.mail().await;
        for (mailbox, name) in [
            (archive, "Trash/Archive"),
            (junk, "Trash/a/Junk"),
            (work, "Trash/Work"),
            (year, "Trash/2026"),
        ] {
            let error = site.act(AT, rename(mailbox, name)).await;
            let error = error.expect_err("refused");
            assert!(matches!(error, MailboxError::RoleBelowTrash), "{name}");
        }
        assert_eq!(site.mail().await, before);
        // Trash cannot take a name above one either: it is taken.
        for name in ["Bin", "Work/2026"] {
            let error = site.act(AT, rename(trash, name)).await;
            let error = error.expect_err("refused");
            assert!(matches!(error, MailboxError::MailboxExists), "{name}");
        }
        // Trash may move beside them or below them, and what has no role may
        // go below it.
        site.act(AT, rename(trash, "Work/2026/Archive/Bin"))
            .await
            .expect("renamed");
        let error = site.act(AT, rename(bin, "Work/2026/Archive/Bin/Old")).await;
        let error = error.expect_err("refused");
        assert!(matches!(error, MailboxError::RoleBelowTrash), "{error}");
        site.act(AT, rename(junk, "Junk")).await.expect("renamed");
        site.act(AT, rename(bin, "Work/2026/Archive/Bin/Old"))
            .await
            .expect("renamed");
        site.check().await;
    });
}

#[test]
fn the_messages_of_a_deleted_mailbox_leave_it_like_any_other() {
    run(async {
        let site = Site::open("delete").await;
        let [inbox, trash] = [
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Trash).await,
        ];
        let work = site.create("Work").await;
        let child = site.create("Work/a").await;
        for fill in *b"abc" {
            site.append(AT, work, fill, &[]).await;
        }
        site.act(AT, MailboxOp::copy_messages(work, inbox, vec![1]))
            .await
            .expect("copied");
        site.act(AT, MailboxOp::remove_messages(work, vec![2]))
            .await
            .expect("removed");
        site.act(AT, MailboxOp::subscribe_mailbox(work, false))
            .await
            .expect("unsubscribed");
        let delete = |mailbox| MailboxOp::delete_mailbox(mailbox);
        let error = site.act(AT, delete(work)).await.expect_err("refused");
        assert!(matches!(error, MailboxError::MailboxHasChildren), "{error}");
        for role in MailboxRole::ALL {
            let mailbox = site.role(role).await;
            let error = site.act(AT, delete(mailbox)).await.expect_err("refused");
            assert!(matches!(error, MailboxError::MailboxHasRole), "{error}");
        }
        site.act(AT, delete(child)).await.expect("deleted");
        site.act(AT, delete(work)).await.expect("deleted");
        assert_eq!(site.uids(inbox).await, [1]);
        assert_eq!(site.uids(trash).await, [1, 2]);
        assert_eq!(site.usage().await, 30);
        for table in ["vanished", "unsubscribed"] {
            let rows = site.rows(format!("SELECT * FROM {table}")).await;
            assert!(rows.is_empty(), "{table}");
        }
        site.check().await;
        site.assert_replays("delete-replayed").await;
    });
}

#[test]
fn a_subscription_is_changed_once() {
    run(async {
        let site = Site::open("subscribe").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        let entries = "SELECT count(*) FROM changelog";
        for (subscribed, logged) in [(true, "0"), (false, "1"), (false, "1"), (true, "2")] {
            site.act(AT, MailboxOp::subscribe_mailbox(inbox, subscribed))
                .await
                .expect("set");
            let mailbox = site.mailbox(inbox).await;
            assert_eq!(mailbox.subscribed, subscribed);
            assert_eq!(site.rows(entries).await, [[logged]]);
        }
    });
}

#[test]
fn an_account_has_so_many_mailboxes_and_no_more() {
    run(async {
        let site = Site::open("many-mailboxes").await;
        let own = MAILBOXES_PER_ACCOUNT_MAX - MailboxRole::ALL.len() - 1;
        let create = |number| MailboxOp::create_mailbox(named(&format!("m{number}")));
        site.submit(AT, Origin::User, (0..own).map(create))
            .await
            .expect("created");
        let two = MailboxOp::create_mailbox(named("x/y"));
        let error = site.act(AT, two).await.expect_err("refused");
        assert!(matches!(error, MailboxError::TooManyMailboxes), "{error}");
        site.create("x").await;
        let one = MailboxOp::create_mailbox(named("y"));
        let error = site.act(AT, one).await.expect_err("refused");
        assert!(matches!(error, MailboxError::TooManyMailboxes), "{error}");
        // A rename that creates none goes on.
        let rename = MailboxOp::rename_mailbox(site.role(MailboxRole::Junk).await, named("Spam"));
        site.act(AT, rename).await.expect("renamed");
    });
}

/// Whoever reads an op from a log can build one, but not submit it.
#[test]
fn an_op_read_from_a_log_is_not_a_new_one() {
    run(async {
        let site = Site::open("decoded").await;
        for sample in MailboxFamily::golden_samples() {
            let number = MailboxFamily::variant(&sample);
            let error = site.act(AT, sample).await.expect_err("refused");
            assert!(
                matches!(
                    error,
                    MailboxError::CreatedAlready
                        | MailboxError::DeliveredAlready
                        | MailboxError::ChangedAlready
                ),
                "variant {number}: {error}"
            );
        }
    });
}

/// Puts `count` messages in the Inbox by hand: the ops would take minutes.
pub(crate) async fn fill(site: &Site, count: u64) {
    let inbox = site.role(MailboxRole::Inbox).await.allocated();
    site.store()
        .tamper(
            database(),
            format!(
                "CREATE TEMP TABLE numbers AS
                     WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})
                     SELECT i FROM n;
                 INSERT INTO threads SELECT i FROM numbers;
                 INSERT INTO messages (id, thread_id, blob_id, size, received_at, base_subject, details)
                     SELECT i, i, 'b' || i, 10, {AT} + i, '', x'00' FROM numbers;
                 INSERT INTO memberships SELECT {inbox}, i, i, 1, {AT} + i, 0 FROM numbers;
                 UPDATE mailboxes SET uid_next = {count} + 1 WHERE id = {inbox};
                 DROP TABLE numbers;"
            ),
        )
        .await
        .expect("filled");
}

/// Every statement that runs for each message of an op, or for each page of a
/// read, finds its rows by an index. A time would depend on the machine.
#[test]
fn no_message_costs_a_scan() {
    run(async {
        let site = Site::open("plans").await;
        let mut every_item = crate::Asked::default();
        for item in crate::StatusItem::ALL {
            every_item.add(*item);
        }
        let status = every_item.sql().expect("items");
        let listed = crate::mail_views::LISTED;
        let listed_after = format!("{listed} WHERE name > ?1 ORDER BY name");
        let listed_below = format!("{listed} WHERE name > ?1 AND name < ?2 ORDER BY name");
        let statements = [
            &status,
            &listed_after,
            &listed_below,
            crate::mail_views::UIDS,
            crate::mail_views::HIGHEST_UID,
            crate::mail_views::MARKED,
            crate::mail_views::FIRST_UNSEEN,
            crate::change_flags::MEMBERSHIP,
            crate::change_flags::KEYWORDS_OF,
            crate::change_flags::MAILBOXES_OF,
            crate::change_flags::BUMP_MEMBERSHIPS,
            crate::transfer_messages::SOURCE,
            crate::transfer_messages::UID_IN,
            crate::remove_messages::LEAVING,
            crate::whereabouts::PLACES,
            crate::remove_messages::DELETE_EMPTY_THREAD,
            crate::remove_messages::CHILD,
            crate::mailbox_change::BELOW,
            crate::mail_reads::CHANGED,
            crate::mail_reads::VANISHED,
            crate::prune_changes::LAST_OF_A_SLICE,
            crate::prune_changes::FORGET_VANISHED,
            crate::prune_changes::FORGET_CHANGELOG,
            crate::prune_changes::FORGET_FLOORS,
            crate::resync_reads::FLOOR,
            crate::resync_reads::PRESENT,
            crate::message_reads::ROW,
            // What a foreign key looks for when its parent goes.
            "SELECT 1 FROM memberships WHERE message_id = ?1",
            "SELECT 1 FROM keywords WHERE message_id = ?1",
            "SELECT 1 FROM messages WHERE thread_id = ?1",
        ];
        for sql in statements {
            let plan = site.rows(format!("EXPLAIN QUERY PLAN {sql}")).await;
            let steps: Vec<&str> = plan.iter().map(|step| step[3].as_str()).collect();
            for step in &steps {
                let is_bounded = step.starts_with("SEARCH ") || step.contains("SCALAR SUBQUERY");
                assert!(is_bounded, "{sql}: {step}");
            }
        }
        // It goes from Mailbox to Mailbox, and reads the days asked for in each.
        let sql = crate::verdicts::JUDGED_BETWEEN;
        let plan = site.rows(format!("EXPLAIN QUERY PLAN {sql}")).await;
        let by_date = "SEARCH memberships USING COVERING INDEX memberships_by_date \
                       (mailbox_id=? AND received_at>?";
        let is_by_date = |step: &Vec<String>| step[3].starts_with(by_date);
        assert!(plan.iter().any(is_by_date), "{plan:?}");
    });
}

/// A large Mailbox is worked on in slices, whole when they are in one batch.
#[test]
fn a_mailbox_of_the_reference_size_is_moved_and_deleted_in_slices() {
    run(async {
        let site = Site::open("large").await;
        let count = REFERENCE_LARGEST_MAILBOX_MESSAGES;
        fill(&site, count).await;
        let [inbox, trash] = [
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Trash).await,
        ];
        let work = site.create("Work").await;
        let all: Vec<u32> = (1..=u32::try_from(count).expect("small")).collect();
        let too_many = all[..=MAIL_OP_MESSAGES_MAX].to_vec();
        for op in [
            MailboxOp::change_flags(inbox, too_many.clone(), mark()),
            MailboxOp::copy_messages(inbox, work, too_many.clone()),
            MailboxOp::move_messages(inbox, work, too_many.clone()),
            MailboxOp::expunge(inbox, too_many),
        ] {
            let error = site.act(AT, op).await.expect_err("refused");
            assert!(matches!(error, MailboxError::TooManyMessages), "{error}");
        }
        let slices = || all.chunks(MAIL_OP_MESSAGES_MAX).map(<[u32]>::to_vec);
        let moves = slices().map(|uids| MailboxOp::move_messages(inbox, work, uids));
        site.submit(AT, Origin::User, moves).await.expect("moved");
        assert_eq!(site.uids(work).await, all);
        assert_eq!(site.uids(inbox).await, [0u32; 0]);
        assert_eq!(site.usage().await, 10 * count, "none was counted before");

        // A page is as long as it may be, and the next goes on after it.
        let start = ChangePosition::after_modseq(0);
        let page = site.store().vanished(account(), inbox, start).await;
        let page = page.expect("read");
        assert_eq!(page.len(), MAIL_PAGE_MESSAGES_MAX);
        let next = page.last().expect("one").into();
        let next = site.store().vanished(account(), inbox, next).await;
        assert_eq!(
            next.expect("read")[0].uid,
            page.last().expect("one").uid + 1
        );

        let delete = MailboxOp::delete_mailbox(work);
        let error = site.act(AT, delete.clone()).await.expect_err("refused");
        assert!(matches!(error, MailboxError::TooManyMessages), "{error}");
        let removals = slices().map(|uids| MailboxOp::remove_messages(work, uids));
        site.submit(AT, Origin::User, removals.chain([delete]))
            .await
            .expect("deleted");
        assert_eq!(site.members(trash).await.len() as u64, count);
        assert_eq!(names(&site).await, [""; 0]);
        site.check().await;
    });
}

/// A slice that goes before the deletion knows what the deletion is refused
/// for, whatever happened since the one before it.
#[test]
fn a_removal_before_a_deletion_is_refused_as_the_deletion_is() {
    run(async {
        let site = Site::open("before-deletion").await;
        fill(&site, 3).await;
        let inbox = site.role(MailboxRole::Inbox).await;
        let work = site.create("Work").await;
        let take = MailboxOp::move_messages(inbox, work, vec![2, 3]);
        site.act(AT, take).await.expect("moved");
        let remove = |mailbox| MailboxOp::remove_before_deletion(mailbox, vec![1]);
        site.act(AT, remove(work)).await.expect("removed");
        site.create("Work/2026").await;
        for mailbox in [inbox, work] {
            let deletion = site.act(AT, MailboxOp::delete_mailbox(mailbox)).await;
            let removal = site.act(AT, remove(mailbox)).await;
            let [deletion, removal] =
                [deletion, removal].map(|done| done.expect_err("refused").to_string());
            assert_eq!(removal, deletion);
        }
        assert_eq!(site.uids(inbox).await, [1]);
        assert_eq!(site.uids(work).await, [2]);
    });
}

/// Until an op counts them, the messages of an account are added up.
#[test]
fn usage_is_the_sum_of_the_messages_before_and_after_it_is_counted() {
    run(async {
        let site = Site::open("usage").await;
        assert_eq!(site.usage().await, 0);
        fill(&site, 5).await;
        assert!(site.rows("SELECT * FROM mail_usage").await.is_empty());
        assert_eq!(site.usage().await, 50);
        // The one that counts them removes one.
        let inbox = site.role(MailboxRole::Inbox).await;
        let op = MailboxOp::remove_messages(inbox, vec![2]);
        site.submit(AT, Origin::Import, [op]).await.expect("gone");
        assert_eq!(site.rows("SELECT bytes FROM mail_usage").await, [["40"]]);
        assert_eq!(site.usage().await, 40);
    });
}
