//! What a reader of the log learns of the moves of messages, which accounts are
//! told to have some, and the reads that whoever learns from them makes.

use std::collections::BTreeSet;
use std::pin::{Pin, pin};
use std::task::Poll;

use tabellarius_types::actor::Origin;
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::peer::OriginalClient;

use crate::envelope::Envelope;
use crate::mail_test_support::{AT, Site, account, keywords_of, metadata, run};
use crate::{
    FlagAction, FlagChange, JudgedCopy, MailboxFamily, MailboxOp, MailboxRole, MessageMove, Move,
    NewMessage, OpFamily, PlaceKind, Presence, Received,
};

fn mark(action: FlagAction) -> FlagChange {
    FlagChange {
        action,
        keywords: BTreeSet::new(),
        deleted: true,
    }
}

/// What `op` moved, as a reader of the log has it, and where the message was then.
fn moves(op: &MailboxOp) -> Vec<(Move, Presence, Presence)> {
    let payload = MailboxFamily::encode(op).expect("prepared");
    let variant = MailboxFamily::variant(op);
    let of_variant = |known: &&crate::Variant| known.number == variant;
    let known = MailboxFamily::VARIANTS.iter().find(of_variant);
    let version = known.expect("registered").version;
    let read = MailboxFamily::decode(variant, version, &payload).expect("decoded");
    assert_eq!(read.moves(), op.moves());
    let first = MessageId::from_allocated(std::num::NonZeroU64::MIN);
    let of_the_message = |it: MessageMove| {
        assert_eq!(it.message, first);
        (it.what, it.whereabouts.junk, it.whereabouts.kept)
    };
    read.moves().into_iter().map(of_the_message).collect()
}

#[test]
fn an_op_says_where_its_messages_went_and_where_they_are_since() {
    use PlaceKind::{Junk, JunkByName, Kept, Trash};
    use Presence::{Absent, Marked, Seen};
    run(async {
        let site = Site::open("moves").await;
        let of = async |role| site.role(role).await;
        let (inbox, junk) = (of(MailboxRole::Inbox).await, of(MailboxRole::Junk).await);
        let trash = of(MailboxRole::Trash).await;
        let below_trash = site.create("Trash/old").await;
        let (projects, spam) = (site.create("Projects").await, site.create("Spam").await);
        let act = async |op| site.act(AT, op).await.expect("done");
        let change = async |mailbox, action| {
            let change = MailboxOp::change_flags(mailbox, vec![1], mark(action));
            moves(&act(change).await)
        };
        let put = |from, to| Move::Put { from, to };
        let from_inbox = |to| put(Some(Kept), to);

        // Between Mailboxes that keep mail nothing is moved, nor is it by a mark there, but
        // for what is to be seen again.
        let appended = act(site.append_op(inbox, (10, b'a'), &[], None).await).await;
        assert_eq!(moves(&appended), []);
        assert_eq!(change(inbox, FlagAction::Add).await, []);
        let back = change(inbox, FlagAction::Remove).await;
        let again = (Move::Back(Kept), Absent, Seen);
        assert_eq!(back, [again]);
        let copied = act(MailboxOp::copy_messages(inbox, projects, vec![1])).await;
        assert_eq!(moves(&copied), []);
        // The other copy shows it all the while.
        assert_eq!(change(inbox, FlagAction::Add).await, []);
        assert_eq!(change(inbox, FlagAction::Remove).await, []);
        let removed = act(MailboxOp::remove_messages(projects, vec![1])).await;
        assert_eq!(moves(&removed), []);

        // A copy to Junk, and all its marks.
        let copied = act(MailboxOp::copy_messages(inbox, junk, vec![1])).await;
        assert_eq!(moves(&copied), [(from_inbox(Junk), Seen, Seen)]);
        let (left, back) = (Move::Left, Move::Back);
        for (mailbox, action, moved) in [
            (inbox, FlagAction::Add, (left(Kept), Seen, Marked)),
            (junk, FlagAction::Add, (left(Junk), Marked, Marked)),
            (inbox, FlagAction::Remove, (back(Kept), Marked, Seen)),
            (junk, FlagAction::Remove, (back(Junk), Seen, Seen)),
        ] {
            assert_eq!(change(mailbox, action).await, [moved]);
            assert_eq!(change(mailbox, action).await, [], "it is so already");
        }

        // One that keeps it is enough, and the mark of the copy goes with a new one.
        act(MailboxOp::copy_messages(inbox, projects, vec![1])).await;
        let marked = change(inbox, FlagAction::Add).await;
        assert_eq!(marked, [(left(Kept), Seen, Seen)]);
        let copied = act(MailboxOp::copy_messages(projects, inbox, vec![2])).await;
        assert_eq!(moves(&copied), [(from_inbox(Kept), Seen, Seen)]);
        let removed = act(MailboxOp::remove_messages(projects, vec![2])).await;
        assert_eq!(moves(&removed), [(left(Kept), Seen, Seen)]);

        // Neither Trash, nor what is below it, nor what is for spam by its name keeps it.
        for (place, kind) in [(trash, Trash), (below_trash, Trash), (spam, JunkByName)] {
            let copied = act(MailboxOp::copy_messages(junk, place, vec![1])).await;
            assert_eq!(moves(&copied), [(put(Some(Junk), kind), Seen, Seen)]);
        }
        let moved = act(MailboxOp::move_messages(inbox, trash, vec![1])).await;
        assert_eq!(moves(&moved), [(from_inbox(Trash), Seen, Absent)]);
        change(junk, FlagAction::Add).await;
        let expunged = act(MailboxOp::expunge(junk, vec![1])).await;
        assert_eq!(moves(&expunged), [(left(Junk), Absent, Absent)]);
        let moved = act(MailboxOp::move_messages(spam, projects, vec![1])).await;
        let from_spam = put(Some(JunkByName), Kept);
        assert_eq!(moves(&moved), [(from_spam, Absent, Seen)]);

        // A Mailbox that goes takes its places with it.
        act(MailboxOp::copy_messages(projects, junk, vec![3])).await;
        let deleted = act(MailboxOp::delete_mailbox(projects)).await;
        assert_eq!(moves(&deleted), [(left(Kept), Seen, Absent)]);
        let appended = site.append_op(junk, (10, b'a'), &[], None).await;
        let appended = act(appended).await.moves();
        assert_eq!(appended.len(), 1);
        assert_eq!(appended[0].what, put(None, Junk));
        assert_eq!(appended[0].whereabouts.junk, Seen);
        site.check().await;
        site.assert_replays("moves-replayed").await;
    });
}

/// A copy to where a message is takes the mark away there: it is to be seen again, which
/// may undo that it was junked, wherever that copy is since.
#[test]
fn a_message_that_is_kept_again_is_a_move() {
    use Presence::{Absent, Seen};
    run(async {
        for is_moved in [false, true] {
            let site = Site::open("kept-again").await;
            let inbox = site.role(MailboxRole::Inbox).await;
            let projects = site.create("Projects").await;
            let act = async |op| moves(&site.act(AT, op).await.expect("done"));
            let transfer = || match is_moved {
                true => MailboxOp::move_messages(inbox, projects, vec![1]),
                false => MailboxOp::copy_messages(inbox, projects, vec![1]),
            };
            let appended = site.append_op(inbox, (10, b'a'), &[], None).await;
            act(appended).await;
            act(MailboxOp::copy_messages(inbox, projects, vec![1])).await;
            for mailbox in [inbox, projects] {
                act(MailboxOp::change_flags(
                    mailbox,
                    vec![1],
                    mark(FlagAction::Add),
                ))
                .await;
            }
            let put = Move::Put {
                from: Some(PlaceKind::Kept),
                to: PlaceKind::Kept,
            };
            assert_eq!(act(transfer()).await, [(put, Absent, Seen)]);
            site.check().await;
        }
    });
}

/// The first version of each payload, as the fixtures of that time have it, says no
/// move, and is read in no other version.
#[test]
fn an_op_of_the_first_version_says_no_move() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixtures = fixtures.join("tests/fixtures/ops/mailbox");
    let mut moved = 0;
    for op in MailboxFamily::golden_samples() {
        let number = MailboxFamily::variant(&op);
        let of_variant = |known: &&crate::Variant| known.number == number;
        let variant = MailboxFamily::VARIANTS.iter().find(of_variant);
        let variant = variant.expect("registered");
        if op.moves().is_empty() {
            continue;
        }
        moved += 1;
        let name = format!("{}.v1.hex", variant.name);
        let old = std::fs::read_to_string(fixtures.join(name)).expect("a fixture");
        let old = crate::registry::from_hex(old.trim()).expect("hex");
        let old = Envelope::decode(&old).expect("an op").payload;
        let read = MailboxFamily::decode(number, 1, &old).expect("read");
        assert_eq!(read.moves(), [], "{}", variant.name);
        assert!(MailboxFamily::decode(number, 2, &old).is_err());
    }
    assert!(moved > 0);
}

/// What `future` gives without waiting.
async fn now<T>(future: &mut Pin<&mut impl Future<Output = T>>) -> Option<T> {
    std::future::poll_fn(|context| {
        Poll::Ready(match future.as_mut().poll(context) {
            Poll::Ready(given) => Some(given),
            Poll::Pending => None,
        })
    })
    .await
}

#[test]
fn the_accounts_whose_user_moved_something_are_told_once() {
    run(async {
        let site = Site::open("told").await;
        let (inbox, junk) = (
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Junk).await,
        );
        let told = async || {
            let mut moved = pin!(site.store().moved_accounts());
            now(&mut moved).await.map(|moved| moved.expect("open"))
        };
        let is_told = Some(BTreeSet::from([account()]));
        let op = site.append_op(inbox, (10, b'a'), &[], None).await;
        site.submit(AT, Origin::Import, [op])
            .await
            .expect("imported");
        assert_eq!(told().await, None);
        let seen = FlagChange {
            action: FlagAction::Add,
            keywords: keywords_of(&["$seen"]),
            deleted: false,
        };
        let read = MailboxOp::change_flags(inbox, vec![1], seen);
        site.act(AT, read).await.expect("read");
        assert_eq!(told().await, None, "a message that is read");
        let moved = MailboxOp::move_messages(inbox, junk, vec![1]);
        site.act(AT, moved).await.expect("moved");
        assert_eq!(told().await, is_told);
        assert_eq!(told().await, None);
        let back = MailboxOp::move_messages(junk, inbox, vec![1]);
        site.submit(AT, Origin::System, [back])
            .await
            .expect("moved");
        assert_eq!(told().await, None, "nobody but the User");
        // Whoever waits is woken.
        let mut waiting = pin!(site.store().moved_accounts());
        assert!(now(&mut waiting).await.is_none());
        let moved = MailboxOp::move_messages(inbox, junk, vec![2]);
        site.act(AT, moved).await.expect("moved");
        assert_eq!(Some(waiting.await.expect("open")), is_told);
    });
}

#[test]
fn judged_messages_are_read_by_when_they_came_and_where_they_are() {
    run(async {
        let site = Site::open("judged").await;
        let (inbox, trash) = (
            site.role(MailboxRole::Inbox).await,
            site.role(MailboxRole::Trash).await,
        );
        let deliver = async |fill: u8, at, verdict: Option<Vec<u8>>| {
            let blob = std::io::Cursor::new(vec![fill; 10]);
            let blob = site.store().write_account_blob(account(), blob).await;
            let message = NewMessage {
                blob: blob.expect("written"),
                received_at_unix_ms: at,
                client: OriginalClient::default(),
                metadata: metadata(&char::from(fill).to_string(), "", None),
                answers: Vec::new(),
            };
            let op = MailboxOp::deliver_message(message, MailboxRole::Inbox, verdict);
            let delivered = site.submit(AT, Origin::Delivery, [op]).await;
            delivered.expect("delivered");
        };
        deliver(b'a', 10, Some(vec![1])).await;
        deliver(b'b', 20, Some(vec![2])).await;
        deliver(b'c', 20, Some(vec![3])).await;
        deliver(b'd', 20, None).await;
        deliver(b'e', 30, Some(vec![5])).await;
        let id = |number| {
            let number = std::num::NonZeroU64::new(number).expect("not zero");
            MessageId::from_allocated(number)
        };
        let between = async |range, before, limit| -> Vec<Received> {
            let found = site
                .store()
                .judged_between(account(), range, before, limit)
                .await;
            let found = found.expect("read").into_iter();
            found.map(|(received, _)| received).collect()
        };
        let at = |at_unix_ms, message| Received {
            at_unix_ms,
            message: id(message),
        };
        assert_eq!(
            between((10, 30), None, 9).await,
            [at(20, 3), at(20, 2), at(10, 1)]
        );
        assert_eq!(between((11, 31), None, 2).await, [at(30, 5), at(20, 3)]);
        let after_that = between((11, 31), Some(at(20, 3)), 2).await;
        assert_eq!(after_that, [at(20, 2)]);

        // In two places it is found once.
        let below = site.create("Trash/old").await;
        for place in [trash, below] {
            let copy = MailboxOp::copy_messages(inbox, place, vec![1]);
            site.act(AT, copy).await.expect("copied");
        }
        assert_eq!(between((10, 11), None, 9).await, [at(10, 1)]);
        let flagged = FlagChange {
            action: FlagAction::Add,
            keywords: keywords_of(&["$Flagged"]),
            deleted: true,
        };
        let change = MailboxOp::change_flags(inbox, vec![1], flagged);
        site.act(AT, change).await.expect("changed");
        let copy = site.store().judged_copy(account(), id(1)).await;
        let JudgedCopy {
            places,
            keywords,
            verdict,
            ..
        } = copy.expect("read").expect("there");
        assert_eq!(
            (keywords, verdict),
            (vec!["$flagged".into()], Some(vec![1]))
        );
        let places: Vec<_> = places
            .iter()
            .map(|it| (it.mailbox, it.role, it.kind, it.is_deleted))
            .collect();
        let expected = [
            (inbox, Some(MailboxRole::Inbox), PlaceKind::Kept, true),
            (trash, Some(MailboxRole::Trash), PlaceKind::Trash, false),
            (below, None, PlaceKind::Trash, false),
        ];
        assert_eq!(places.len(), expected.len());
        assert!(expected.iter().all(|place| places.contains(place)));
        let copy = site.store().judged_copy(account(), id(4)).await;
        assert_eq!(copy.expect("read").expect("there").verdict, None);
        let copy = site.store().judged_copy(account(), id(9)).await;
        assert!(copy.expect("read").is_none());
        let there = site.store().still_there(account(), vec![id(9), id(2)]);
        assert_eq!(there.await.expect("read"), BTreeSet::from([id(2)]));
        site.check().await;
    });
}
