//! What a client that was away is told: the condition on a MODSEQ, the
//! records that are pruned and the floors they leave, and the UIDs that have
//! no message. A simulated client that comes back from any MODSEQ ends with
//! what the store has.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::time::Duration;

use tabellarius_types::actor::Origin;
use tabellarius_types::id::{AccountId, AllocatedId, MailboxId};
use tabellarius_types::limits::{
    CHANGE_LOG_RETENTION, CHANGE_RECORDS_PER_PRUNE, MAIL_OP_MESSAGES_MAX, MAIL_PAGE_MESSAGES_MAX,
};

use crate::mail_model_tests::{Generator, SEED_VARIABLE, SeedReport, seed};
use crate::mail_ops_tests::fill;
use crate::mail_test_support::{AT, ReadFlags, Site, account, database, keywords_of, run};
use crate::{
    ACCOUNT_IDLE_CLOSE, ChangePosition, Departed, FlagAction, FlagChange, Keyword, MailboxOp,
    MailboxRole, StoreError, VanishedUid,
};

const DAY: i64 = 86_400_000;

fn retention() -> i64 {
    i64::try_from(CHANGE_LOG_RETENTION.as_millis()).expect("small")
}

fn number(mailbox: MailboxId) -> u64 {
    mailbox.allocated().get()
}

fn flag(keyword: &str) -> FlagChange {
    FlagChange {
        action: FlagAction::Add,
        keywords: keywords_of(&[keyword]),
        deleted: false,
    }
}

impl Site {
    async fn prune(&self, now: i64) {
        let pruned = self.store().prune_changes(account(), now).await;
        pruned.expect("pruned");
    }

    async fn vanished_uids(&self, mailbox: MailboxId) -> Vec<u32> {
        let start = ChangePosition::after_modseq(0);
        let vanished = self.store().vanished(account(), mailbox, start).await;
        vanished
            .expect("read")
            .iter()
            .map(|gone| gone.uid)
            .collect()
    }

    async fn departed(&self, mailbox: MailboxId, after: ChangePosition) -> Departed {
        let departed = self.store().departed(account(), mailbox, after).await;
        departed.expect("read")
    }

    async fn highest_modseq(&self, mailbox: MailboxId) -> u64 {
        self.mailbox(mailbox).await.highest_modseq
    }

    /// The highest position in the op log.
    async fn head(&self) -> u64 {
        self.rows("SELECT max(seq) FROM oplog").await[0][0]
            .parse()
            .expect("a number")
    }

    /// Every absent UID of `uids`, and the pages it took.
    async fn absent(
        &self,
        mailbox: MailboxId,
        uids: RangeInclusive<u32>,
    ) -> (Vec<RangeInclusive<u32>>, usize) {
        let (mut ranges, mut pages) = (Vec::new(), 0);
        let mut next = Some(*uids.start());
        while let Some(first) = next {
            let page = self
                .store()
                .absent_uids(account(), mailbox, first..=*uids.end())
                .await
                .expect("read")
                .expect("the Mailbox is there");
            assert!(page.next.is_none_or(|next| next > first), "it advances");
            ranges.extend(page.ranges);
            next = page.next;
            pages += 1;
        }
        (ranges, pages)
    }
}

/// The condition is judged on what the op finds, not on what the client saw.
#[test]
fn a_flag_is_not_changed_over_a_change_the_client_does_not_know() {
    run(async {
        let site = Site::open("condition").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        let archive = site.role(MailboxRole::Archive).await;
        for fill in b'a'..=b'c' {
            site.append(AT, inbox, fill, &[]).await;
        }
        let copy = MailboxOp::copy_messages(inbox, archive, vec![2]);
        site.act(AT, copy).await.expect("copied");
        let known = site.highest_modseq(inbox).await;
        // Another session, through another Mailbox, after the client read.
        let other = MailboxOp::change_flags(archive, vec![1], flag("$flagged"));
        site.act(AT, other).await.expect("changed");

        let change = async |uids: Vec<u32>, unchanged_since| {
            let op = flag("work");
            let op = MailboxOp::change_flags_unchanged_since(inbox, uids, op, unchanged_since);
            match site.act(AT, op).await.expect("committed") {
                MailboxOp::ChangeFlags(op) => op.modified().to_vec(),
                other => panic!("{other:?}"),
            }
        };
        let with_work = async || -> Vec<u32> {
            let work = Keyword::parse("work").expect("a keyword");
            let members = site.members(inbox).await;
            let changed = members.iter().filter(|m| m.keywords.contains(&work));
            changed.map(|member| member.uid).collect()
        };
        // One that is not there is not modified: it is gone, which is told
        // otherwise.
        let before = site.mail().await;
        assert_eq!(change(vec![3, 2, 1, 9], 0).await, [1, 2, 3]);
        assert_eq!(site.mail().await, before, "0 is below every message");
        assert_eq!(change(vec![1, 2, 9], known).await, [2]);
        assert_eq!(with_work().await, [1]);
        let kept = &site.members(inbox).await[1];
        assert_eq!(kept, &before[&inbox].members[1]);
        // Its own change is one more, which the client is told the MODSEQ of.
        assert_eq!(change(vec![1, 3], known).await, [1]);
        assert_eq!(change(vec![2], kept.modseq).await, [0u32; 0]);
        assert_eq!(change(vec![1], u64::MAX).await, [0u32; 0]);
        assert_eq!(with_work().await, [1, 2, 3]);
        site.assert_replays("condition-replayed").await;
    });
}

/// Matrix of the pruning: what is old goes, what is not stays, and nothing
/// else moves.
#[test]
fn old_records_go_and_leave_a_floor() {
    run(async {
        let site = Site::open("prune").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        let archive = site.role(MailboxRole::Archive).await;
        for fill in b'a'..=b'f' {
            site.append(AT, inbox, fill, &[]).await;
        }
        let remove = |at, uid| {
            let op = MailboxOp::remove_messages(inbox, vec![uid]);
            let site = &site;
            async move {
                site.act(at, op).await.expect("removed");
                site.highest_modseq(inbox).await
            }
        };
        let first = remove(AT, 1).await;
        // The clock went ahead, then back.
        remove(AT + 9 * DAY, 2).await;
        let third = remove(AT + DAY, 3).await;
        remove(AT + 5 * DAY, 4).await;
        let before = site.mail().await;
        let floors = "SELECT mailbox_id, vanished_floor, import_modseq FROM mailbox_floors";
        let changelog_floor = "SELECT seq FROM changelog_floor";
        let oldest = "SELECT min(changed_at) FROM changelog";

        // On the day, nothing is older than the retention yet.
        let head = site.head().await;
        site.prune(AT + retention()).await;
        assert_eq!(site.head().await, head, "nothing is logged for nothing");
        assert!(site.rows(floors).await.is_empty());

        site.prune(AT + retention() + 1).await;
        assert_eq!(site.vanished_uids(inbox).await, [2, 3, 4]);
        let floor = [number(inbox), first, 0].map(|value| value.to_string());
        assert_eq!(site.rows(floors).await, [floor]);
        assert_eq!(
            site.rows(changelog_floor).await,
            [[first.to_string()]],
            "the removal was the last change of that day"
        );
        assert_eq!(site.rows(oldest).await, [[(AT + DAY).to_string()]]);

        site.prune(AT + 2 * DAY + retention()).await;
        assert_eq!(site.vanished_uids(inbox).await, [2, 4], "2 is not old yet");
        let raised = [number(inbox), third, 0].map(|value| value.to_string());
        assert_eq!(site.rows(floors).await, std::slice::from_ref(&raised));
        assert_eq!(site.rows(changelog_floor).await, [[third.to_string()]]);

        // A cutoff from before, and an old record below the floor.
        site.prune(AT + DAY + retention()).await;
        assert_eq!(site.rows(floors).await, [raised]);
        site.prune(AT + 20 * DAY + retention()).await;
        assert_eq!(site.vanished_uids(inbox).await, [0u32; 0]);
        assert!(site.rows("SELECT * FROM changelog").await.is_empty());
        let after = site.mail().await;
        for (id, was) in &before {
            assert_eq!(after[id].mailbox, was.mailbox, "no MODSEQ moved");
            assert_eq!(after[id].members, was.members);
        }
        // One nothing left has no floor.
        let start = ChangePosition::after_modseq(0);
        assert_eq!(
            site.departed(archive, start).await,
            Departed::Recorded(vec![])
        );
        assert_eq!(site.departed(inbox, start).await, Departed::Unknown);
        site.check().await;
        site.assert_replays("prune-replayed").await;
    });
}

/// Records of one Mailbox and of the change log go in slices, and its floor
/// goes with the Mailbox.
#[test]
fn many_records_are_pruned_in_slices() {
    run(async {
        let site = Site::open("prune-slices").await;
        let work = site.create("Work").await;
        let id = number(work);
        let count = 2 * u64::from(CHANGE_RECORDS_PER_PRUNE) + 1;
        let records = format!(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})"
        );
        let sql = format!(
            "{records} INSERT INTO vanished SELECT {id}, i, i, {AT} FROM n;
             DELETE FROM changelog;
             {records} INSERT INTO changelog SELECT i, 'Email', i, 'updated', {AT} FROM n;"
        );
        site.store().tamper(database(), sql).await.expect("filled");
        let head = site.head().await;
        site.prune(AT + retention() + 1).await;
        assert_eq!(site.head().await - head, 3, "one op for each slice");
        assert_eq!(site.vanished_uids(work).await, [0u32; 0]);
        let floors = "SELECT vanished_floor, seq FROM mailbox_floors, changelog_floor";
        let last = count.to_string();
        assert_eq!(site.rows(floors).await, [[last.clone(), last]]);
        site.act(AT, MailboxOp::delete_mailbox(work))
            .await
            .expect("deleted");
        assert!(site.rows("SELECT * FROM mailbox_floors").await.is_empty());
        site.check().await;
    });
}

/// The maintenance waits for it: a prune whose ops remove nothing ends.
#[test]
fn a_prune_that_removes_nothing_is_an_error_and_no_endless_loop() {
    run(async {
        let site = Site::open("prune-stuck").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        site.append(AT, inbox, b'a', &[]).await;
        let stays = "CREATE TRIGGER stays BEFORE DELETE ON changelog
                     BEGIN SELECT RAISE(IGNORE); END";
        site.store().tamper(database(), stays).await.expect("added");
        let pruned = site.store().prune_changes(account(), i64::MAX);
        let pruned = tokio::time::timeout(Duration::from_secs(20), pruned).await;
        let pruned = pruned.expect("it ends");
        assert!(
            matches!(pruned, Err(StoreError::NothingCleared)),
            "{pruned:?}"
        );
    });
}

/// The daily work neither keeps an account open nor makes one.
#[test]
fn a_prune_is_no_use_of_an_account() {
    run(async {
        let site = Site::open("prune-idle").await;
        let store = site.store();
        let inbox = site.role(MailboxRole::Inbox).await;
        site.append(AT, inbox, b'a', &[]).await;
        site.append(AT + DAY, inbox, b'b', &[]).await;
        let head = site.head().await;
        let close_idle = async || {
            store.wait_released(account());
            let closed = store.close_idle_accounts().await.expect("closed");
            closed.closed
        };
        let last_second = Duration::from_secs(1);
        site.clock.elapse(ACCOUNT_IDLE_CLOSE - last_second);
        site.prune(AT + retention() + 1).await;
        site.clock.elapse(last_second);
        assert_eq!(close_idle().await, [account()]);
        // A closed one is opened, and closes again.
        site.prune(AT + DAY + retention() + 1).await;
        site.clock.elapse(ACCOUNT_IDLE_CLOSE);
        assert_eq!(close_idle().await, [account()]);
        let nobody = AccountId::from_allocated(std::num::NonZeroU64::MAX);
        store.prune_changes(nobody, AT).await.expect("nothing");
        assert_eq!(store.open_accounts().expect("open"), []);
        assert_eq!(site.head().await, head + 2, "both pruned something");
    });
}

/// The first page tells of what a prune then removes: the next one must not
/// pass for the end.
#[test]
fn a_prune_between_two_pages_is_seen() {
    run(async {
        let site = Site::open("prune-pages").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        let work = site.create("Work").await;
        fill(&site, 3 * MAIL_OP_MESSAGES_MAX as u64).await;
        let all: Vec<u32> = site.uids(inbox).await;
        for uids in all.chunks(MAIL_OP_MESSAGES_MAX) {
            let op = MailboxOp::move_messages(inbox, work, uids.to_vec());
            site.act(AT, op).await.expect("moved");
        }
        let start = ChangePosition::after_modseq(0);
        let Departed::Recorded(first) = site.departed(inbox, start).await else {
            panic!("nothing was pruned");
        };
        assert_eq!(first.len(), MAIL_PAGE_MESSAGES_MAX);
        let next = first.last().expect("a page").into();
        let Departed::Recorded(second) = site.departed(inbox, next).await else {
            panic!("nothing was pruned");
        };
        assert_eq!(second.len(), MAIL_PAGE_MESSAGES_MAX);
        site.prune(AT + retention() + 1).await;
        assert_eq!(site.departed(inbox, next).await, Departed::Unknown);
        let (absent, _) = site.absent(inbox, 1..=u32::MAX).await;
        assert_eq!(uids_of(&absent), all);
        assert_eq!(absent.len(), 1);
        // A client that knows the last MODSEQ lacks nothing.
        let latest = site.highest_modseq(inbox).await;
        let known = site.departed(inbox, ChangePosition::after_modseq(latest));
        assert_eq!(known.await, Departed::Recorded(vec![]));
    });
}

/// A session whose Mailbox was deleted must not take it for one that nothing
/// left, with records of what did or without, pruned or not.
#[test]
fn a_mailbox_that_was_deleted_is_gone() {
    run(async {
        let site = Site::open("gone").await;
        let work = site.create("Work").await;
        site.append(AT, work, b'a', &[]).await;
        site.append(AT, work, b'b', &[]).await;
        let remove = MailboxOp::remove_messages(work, vec![1]);
        site.act(AT, remove).await.expect("removed");
        site.prune(AT + retention() + 1).await;
        let start = ChangePosition::after_modseq(0);
        let latest = ChangePosition::after_modseq(site.highest_modseq(work).await);
        assert_eq!(site.departed(work, start).await, Departed::Unknown);
        assert_eq!(
            site.departed(work, latest).await,
            Departed::Recorded(vec![])
        );
        let delete = MailboxOp::delete_mailbox(work);
        site.act(AT, delete).await.expect("deleted");
        for after in [start, latest] {
            assert_eq!(site.departed(work, after).await, Departed::Gone);
        }
        let absent = site.store().absent_uids(account(), work, 1..=u32::MAX);
        assert_eq!(absent.await.expect("read"), None);
    });
}

/// The UIDs `ranges` has.
fn uids_of(ranges: &[RangeInclusive<u32>]) -> Vec<u32> {
    ranges.iter().cloned().flatten().collect()
}

#[test]
fn the_absent_uids_are_those_below_uidnext_without_a_message() {
    run(async {
        let site = Site::open("absent").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        assert_eq!(site.absent(inbox, 0..=u32::MAX).await, (vec![], 1), "empty");

        // Two pages and one more message, as far apart as they can be.
        let count = 2 * MAIL_PAGE_MESSAGES_MAX as u64 + 1;
        fill(&site, count).await;
        let spread = u64::from(u32::MAX - 1) / count;
        site.store()
            .tamper(
                database(),
                format!(
                    "UPDATE memberships SET uid = uid * {spread};
                     UPDATE mailboxes SET uid_next = {} WHERE id = {}",
                    u32::MAX,
                    number(inbox)
                ),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        let present = site.uids(inbox).await;
        let (ranges, pages) = site.absent(inbox, 0..=u32::MAX).await;
        assert_eq!(pages, 3, "by the messages, not by the UIDs");
        assert_eq!(ranges.len(), present.len() + 1);
        let mut from = 1;
        for (range, &uid) in ranges.iter().zip(&present) {
            assert_eq!(*range, from..=uid - 1);
            from = uid + 1;
        }
        assert_eq!(ranges.last(), Some(&(from..=u32::MAX - 1)));

        // What a client names bounds the answer, whatever its ends fall on.
        for uids in [
            present[3]..=present[3],
            present[3] + 1..=present[3] + 1,
            present[3]..=present[5],
            present[3] + 1..=present[5] - 1,
        ] {
            let (ranges, _) = site.absent(inbox, uids.clone()).await;
            let named = |uid: &u32| uids.contains(uid);
            let there = present.iter().filter(|uid| named(uid)).count();
            let absent: usize = ranges.iter().map(|range| range.clone().count()).sum();
            assert_eq!(absent + there, uids.clone().count());
            assert!(ranges.iter().all(|r| named(r.start()) && named(r.end())));
        }
    });
}

/// What a client keeps of a Mailbox, with the MODSEQ it knows.
#[derive(Clone, Debug)]
struct Client {
    mailbox: MailboxId,
    known: u64,
    members: BTreeMap<u32, ReadFlags>,
}

/// How a client learned of what left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    ByRecords,
    ByAbsence,
}

impl Client {
    /// Comes back: reads what changed, then what left, as a session would.
    async fn come_back(&mut self, site: &Site) -> Told {
        let known = ChangePosition::after_modseq(self.known);
        let changed = site.changed(self.mailbox, known).await;
        let changed = changed.into_iter().map(|flags| (flags.uid, flags));
        self.members.extend(changed);
        let mut from = ChangePosition::after_modseq(self.known);
        while let Departed::Recorded(page) = site.departed(self.mailbox, from).await {
            let Some(last) = page.last() else {
                return Told::ByRecords;
            };
            from = last.into();
            for VanishedUid { uid, .. } in page {
                self.members.remove(&uid);
            }
        }
        let (absent, _) = site.absent(self.mailbox, 1..=u32::MAX).await;
        for uid in uids_of(&absent) {
            self.members.remove(&uid);
        }
        Told::ByAbsence
    }
}

/// Every client of `clients` ends with what the store has, told by the
/// records from the floor on and by the absent UIDs below it. Gives how many
/// were told by the latter.
async fn all_come_back(site: &Site, clients: &[Client]) -> usize {
    let mail = site.mail().await;
    let floors = site
        .rows("SELECT mailbox_id, max(vanished_floor, import_modseq) FROM mailbox_floors")
        .await;
    let floor_of = |mailbox: MailboxId| -> u64 {
        let id = number(mailbox).to_string();
        let found = floors.iter().find(|row| row[0] == id);
        found.map_or(0, |row| row[1].parse().expect("a number"))
    };
    let mut told_by_absence = 0;
    for client in clients {
        let mut client = client.clone();
        let known = client.known;
        let told = client.come_back(site).await;
        let is_above = known >= floor_of(client.mailbox);
        assert_eq!(told == Told::ByRecords, is_above, "from {known}");
        let there = mail[&client.mailbox].members.iter().map(ReadFlags::from);
        let members = client.members.into_values();
        assert_eq!(
            members.collect::<Vec<_>>(),
            there.collect::<Vec<_>>(),
            "from {known}"
        );
        told_by_absence += usize::from(!is_above);
    }
    told_by_absence
}

/// What left a Mailbox is forgotten some at a time before its deletion,
/// however recent, and a client that has it open is told all the same.
#[test]
fn the_records_of_a_mailbox_to_be_deleted_go_in_slices() {
    run(async {
        let site = Site::open("records-in-slices").await;
        let work = site.create("Work").await;
        let archive = site.role(MailboxRole::Archive).await;
        let slice = u64::from(CHANGE_RECORDS_PER_PRUNE);
        // As many as an op leaves at once share a MODSEQ.
        let together = MAIL_OP_MESSAGES_MAX as u64;
        let all = 2 * slice + 10;
        for (mailbox, count) in [(work, all), (archive, slice - 1)] {
            let mailbox = number(mailbox);
            let sql = format!(
                "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})
                 INSERT INTO vanished SELECT {mailbox}, i, (i + 499) / {together} + 1, {AT} FROM n"
            );
            site.store().tamper(database(), sql).await.expect("written");
        }
        let next = |mailbox| site.store().next_records_to_forget(account(), mailbox);
        assert_eq!(next(archive).await.expect("read"), None);
        let mut left = all;
        while let Some(forget) = next(work).await.expect("read") {
            site.act(AT, forget).await.expect("forgotten");
            let count = format!(
                "SELECT count(*) FROM vanished WHERE mailbox_id = {}",
                number(work)
            );
            let now: u64 = site.rows(count).await[0][0].parse().expect("a number");
            assert!(
                (slice..slice + together).contains(&(left - now)),
                "{left} to {now}"
            );
            left = now;
        }
        assert!(left < slice);
        let start = ChangePosition::after_modseq(1);
        let told = site.departed(work, start).await;
        assert!(matches!(told, Departed::Unknown), "{told:?}");
        let delete = MailboxOp::delete_mailbox(work);
        site.act(AT, delete).await.expect("deleted");
        site.check().await;
    });
}

const CASES: u64 = 3;
const OPS: u64 = 80;

async fn run_case(label: &str, generator: &mut Generator) {
    let site = Site::open(label).await;
    let boxes = [
        site.role(MailboxRole::Inbox).await,
        site.role(MailboxRole::Archive).await,
        site.role(MailboxRole::Trash).await,
    ];
    let mut clients = Vec::new();
    let mut at = AT;
    for _ in 0..OPS {
        at += generator.below(DAY as u64).cast_signed() - DAY / 8;
        let from = generator.one_of(&boxes);
        let to = generator.one_of(&boxes);
        let there = site.uids(from).await;
        let uids = generator.some_of(&there);
        let keywords = ["$seen", "$flagged", "work"];
        let op = match generator.below(8) {
            0..=2 => {
                let fill = b'a' + generator.below(4) as u8;
                site.append_op(from, (10, fill), &[], None).await
            }
            3 => MailboxOp::change_flags(from, uids, flag(generator.one_of(&keywords))),
            4 => MailboxOp::copy_messages(from, to, uids),
            5 => MailboxOp::move_messages(from, to, uids),
            _ => MailboxOp::remove_messages(from, uids.into_iter().take(3).collect()),
        };
        let origin = generator.one_of(&[Origin::User, Origin::Import]);
        site.submit(at, origin, [op]).await.expect("committed");
        for (mailbox, read) in site.mail().await {
            if boxes.contains(&mailbox) {
                let members = read
                    .members
                    .iter()
                    .map(|member| (member.uid, member.into()));
                clients.push(Client {
                    mailbox,
                    known: read.mailbox.highest_modseq,
                    members: members.collect(),
                });
            }
        }
    }
    assert_eq!(
        all_come_back(&site, &clients).await,
        0,
        "every record is there"
    );

    // Some of the past is forgotten, then more, then an import that never
    // had the records of what left before it.
    let span = u64::try_from((at - AT).max(2)).expect("positive");
    let first = generator.below(span / 2);
    let second = first + generator.below(span / 2);
    for after in [first, second] {
        site.prune(AT + retention() + after.cast_signed()).await;
        all_come_back(&site, &clients).await;
    }
    site.check().await;
    site.assert_replays(&format!("{label}-replayed")).await;

    // No op imports a Mailbox yet: its rows are written by hand.
    let imported = generator.below(site.head().await);
    for mailbox in boxes.map(number) {
        let sql = format!(
            "DELETE FROM vanished WHERE mailbox_id = {mailbox} AND modseq <= {imported};
             INSERT INTO mailbox_floors (mailbox_id, import_modseq) VALUES ({mailbox}, {imported})
             ON CONFLICT (mailbox_id) DO UPDATE SET import_modseq = excluded.import_modseq"
        );
        let tampered = site.store().tamper(database(), sql).await;
        tampered.expect("written");
    }
    all_come_back(&site, &clients).await;
}

#[test]
fn a_client_that_comes_back_from_any_modseq_ends_with_what_the_store_has() {
    let seed = seed();
    println!("{SEED_VARIABLE}={seed}");
    let _report = SeedReport(seed);
    run(async {
        for case in 0..CASES {
            let mut generator = Generator(seed.wrapping_add(case));
            run_case(&format!("resync-{case}"), &mut generator).await;
        }
    });
}
