//! The index is built where it is missing and merged after deletions, in
//! steps that a stop may cut and that others commit between.

#![forbid(unsafe_code)]

mod support;

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use support::{Site, Unbounded};
use tabellarius_query::{Flag, Query};
use tabellarius_search::{ReadingTurns, SearchError, SearchFamily, Tended, tend};
use tabellarius_store::{DerivedBuild, MailboxOp, MailboxRole, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    SEARCH_BUILD_RETRY_INTERVAL, SEARCH_MERGE_AFTER, SEARCH_MERGE_FRACTION,
    SEARCH_REBUILD_STEP_MESSAGES, SEARCH_UNREAD_GIVEN_UP_AFTER, SEARCH_UNREAD_MESSAGES_MAX,
    SEARCH_UNREAD_TRIES_MIN, SEARCH_UPKEEP_INTERVAL,
};
use tokio::sync::oneshot;

fn mail(number: usize) -> String {
    format!("Subject: letter {number}\n\nword{number} for all\n")
}

/// Turns for some messages, then none, as when the server stops.
struct UpTo(AtomicU64);

impl ReadingTurns for UpTo {
    type Turn = ();

    async fn turn(&self, _size: usize) -> Option<()> {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .ok()
            .map(drop)
    }
}

async fn finish(site: &Site) -> Tended {
    tend(site.store(), &*site.clock, &Unbounded, site.account)
        .await
        .expect("done")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_index_is_built_the_newest_messages_first_and_goes_on_after_a_stop() {
    let mut site = Site::open_without_index("build").await;
    let inbox = site.inbox().await;
    let messages = SEARCH_REBUILD_STEP_MESSAGES + 8;
    site.add_all(inbox, (1..=messages).map(mail)).await;
    site.restart().await;
    let unavailable = |found| assert!(matches!(found, Err(SearchError::Unavailable)));

    let first = AtomicU64::new(SEARCH_REBUILD_STEP_MESSAGES as u64);
    let stopped = tend(site.store(), &*site.clock, &UpTo(first), site.account).await;
    assert!(matches!(stopped, Err(StoreError::Closed)), "{stopped:?}");
    let indexed: Vec<i64> = site
        .store()
        .read(site.database(), |connection| {
            connection
                .prepare("SELECT id FROM search_words_docsize ORDER BY id")?
                .query_map([], |row| row.get(0))?
                .collect()
        })
        .await
        .expect("read");
    assert_eq!(indexed, (9..=messages as i64).collect::<Vec<_>>());

    // Nothing says that messages are missing: no answer, unless the query has
    // no text.
    unavailable(site.try_find(inbox, Query::subject("letter")).await);
    let unseen = Query::flag(Flag::Seen).denied().expect("small");
    assert_eq!(site.find(inbox, unseen).await.len(), messages);

    site.restart().await;
    unavailable(site.try_find(inbox, Query::body("word3")).await);
    assert_eq!(finish(&site).await.indexed, 8);
    assert_eq!(
        site.find(inbox, Query::subject("letter")).await.len(),
        messages
    );
    assert_eq!(site.find(inbox, Query::subject("letter 40")).await, [40]);
    site.check_index().await;
    assert_eq!(finish(&site).await, Tended::default());
}

/// Destroys a message and adds another while the first messages are read.
struct Between<'a> {
    site: &'a Site,
    asked: AtomicU64,
}

impl ReadingTurns for Between<'_> {
    type Turn = ();

    async fn turn(&self, _size: usize) -> Option<()> {
        if self.asked.fetch_add(1, Ordering::Relaxed) == 2 {
            // The first was read, the last was not, and the third is next.
            self.site.destroy(vec![1, 3, 5]).await;
            self.site.add(self.site.inbox().await, &mail(6)).await;
        }
        Some(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_destroyed_while_the_index_is_built_does_not_come_back() {
    let mut site = Site::open_without_index("build-destroyed").await;
    let trash = site.role(MailboxRole::Trash).await;
    site.add_all(trash, (1..=5).map(mail)).await;
    site.restart().await;
    let turns = Between {
        site: &site,
        asked: AtomicU64::new(0),
    };
    let tended = tend(site.store(), &*site.clock, &turns, site.account).await;
    let tended = tended.expect("built");
    assert_eq!((tended.indexed, tended.unreadable), (2, 0));
    assert_eq!(site.find(trash, Query::subject("letter")).await, [2, 4]);
    let inbox = site.inbox().await;
    assert_eq!(site.find(inbox, Query::subject("letter")).await, [1]);
    site.check_index().await;
}

fn files(directory: PathBuf) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(directory).expect("a directory");
    entries
        .map(|entry| entry.expect("an entry").path())
        .flat_map(|path| {
            if path.is_dir() {
                files(path)
            } else {
                vec![path]
            }
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_cannot_be_read_leaves_the_others_found() {
    let mut site = Site::open_without_index("build-unreadable").await;
    let inbox = site.inbox().await;
    site.add(inbox, &mail(1)).await;
    // Longer than what a row of the database could hold instead of a file.
    let long = format!("Subject: letter 2\n\n{}\n", "gone ".repeat(100_000));
    let blob = blob_of(&site, async { site.add(inbox, &long).await }).await;
    let whole = std::fs::read(&blob).expect("read");
    let mut bytes = whole.clone();
    *bytes.last_mut().expect("some") ^= 1;
    std::fs::write(&blob, bytes).expect("damaged");
    site.add(inbox, &mail(3)).await;
    site.restart().await;
    let tended = finish(&site).await;
    assert_eq!((tended.indexed, tended.unreadable), (2, 1));
    assert_eq!(site.find(inbox, Query::subject("letter")).await, [1, 3]);
    site.check_index().await;
    assert_eq!(finish(&site).await, Tended::default());

    // The file is put back, from a copy of the disk for instance.
    std::fs::write(&blob, whole).expect("written");
    assert_eq!(finish(&site).await.indexed, 1);
    assert_eq!(site.find(inbox, Query::body("gone")).await, [2]);
    site.check_index().await;
    assert_eq!(finish(&site).await, Tended::default());
}

/// The one file `add` leaves in the store that was not there.
async fn blob_of(site: &Site, add: impl Future) -> PathBuf {
    let before = files(site.root.join("data"));
    add.await;
    files(site.root.join("data"))
        .into_iter()
        .filter(|path| !before.contains(path))
        .max_by_key(|path| path.metadata().expect("a file").len())
        .expect("the blob")
}

/// What fails for now is tried again soon, and leaves no message out.
#[tokio::test(start_paused = true)]
async fn a_message_that_cannot_be_read_for_now_is_indexed_some_minutes_later() {
    let mut site = Site::open_without_index("build-retried").await;
    let inbox = site.inbox().await;
    let long = format!("Subject: letter\n\n{}\n", "late ".repeat(100_000));
    let blob = blob_of(&site, async { site.add(inbox, &long).await }).await;
    site.restart().await;
    let bytes = std::fs::read(&blob).expect("read");
    // A version of the format that this build does not have.
    std::fs::write(&blob, [&[0xff], &bytes[1..]].concat()).expect("written");
    let account = site.account;
    let upkeep = tabellarius_search::run(site.store(), &*site.clock, &Unbounded, move || {
        vec![account]
    });
    // A second at a time: the clock runs on while the store works.
    let is_built = async || {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let build = site
            .store()
            .derived_build::<SearchFamily>(site.database(), "search_words");
        build.await.expect("read") == DerivedBuild::Done
    };
    tokio::select! {
        () = upkeep => panic!("it stopped"),
        () = async {
            for _ in 0..SEARCH_BUILD_RETRY_INTERVAL.as_secs() * 3 / 2 {
                assert!(!is_built().await, "a message is left out");
            }
            // At once, as a disk that answers again: a build that reads a file
            // half written would take the message for a damaged one, for good.
            let whole = site.root.join("whole");
            // With the permissions of the blob, which the store looks at.
            std::fs::copy(&blob, &whole).expect("copied");
            std::fs::write(&whole, &bytes).expect("written");
            std::fs::rename(&whole, &blob).expect("in its place");
            let mut seconds = 0;
            while !is_built().await {
                seconds += 1;
                assert!(seconds < SEARCH_UPKEEP_INTERVAL.as_secs() / 2, "it waits for a day");
            }
        } => {}
    }
    tokio::time::resume();
    assert_eq!(site.find(inbox, Query::body("late")).await, [1]);
}

/// The files of the messages of `site`.
fn blobs(site: &Site) -> Vec<PathBuf> {
    let mut files = files(site.root.join("data"));
    files.retain(|path| path.components().any(|part| part.as_os_str() == "blobs"));
    files
}

/// Has the store fail to read `blob`, for a reason that may pass, and gives
/// what makes it readable again: a version of the format that this build does
/// not have.
fn fail_to_read(blob: &PathBuf) -> Vec<u8> {
    let bytes = std::fs::read(blob).expect("read");
    std::fs::write(blob, [&[0xff], &bytes[1..]].concat()).expect("written");
    bytes
}

/// A site without an index whose INBOX has a message that cannot be read for
/// now, between two others, and what makes it readable again.
async fn with_an_unreadable_one(label: &str) -> (Site, PathBuf, Vec<u8>) {
    let mut site = Site::open_without_index(label).await;
    let inbox = site.inbox().await;
    site.add(inbox, &mail(1)).await;
    let late = "Subject: letter\n\nlate\n";
    let blob = blob_of(&site, async { site.add(inbox, late).await }).await;
    site.add(inbox, &mail(3)).await;
    site.restart().await;
    let bytes = fail_to_read(&blob);
    (site, blob, bytes)
}

/// What one try does, or `None` when the account waits for some messages.
async fn try_to_build(site: &Site) -> Option<Tended> {
    let tended = finish(site).await;
    (tended.awaited == 0).then_some(tended)
}

/// Fails to build the index: nothing can be read.
async fn fail_to_build(site: &Site) {
    let tended = tend(site.store(), &*site.clock, &Unbounded, site.account).await;
    let error = tended.expect_err("nothing can be read");
    assert!(!matches!(error, StoreError::Closed), "it is open");
}

/// The messages that are noted.
async fn noted(site: &Site) -> usize {
    let read = site.store().read(site.database(), |connection| {
        connection.query_row("SELECT count(*) FROM search_unread", [], |row| {
            row.get::<_, i64>(0)
        })
    });
    read.await.expect("read") as usize
}

const HOUR: i64 = 60 * 60 * 1_000;

/// The time counts from the first failure, whatever restarts between, and so do
/// the tries: neither alone is enough.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_never_read_for_a_day_is_given_up_by_a_server_restarted_each_night() {
    let (mut site, _, _) = with_an_unreadable_one("build-given-up").await;
    let inbox = site.inbox().await;
    let day = SEARCH_UNREAD_GIVEN_UP_AFTER.as_millis() as i64;
    for _ in 0..SEARCH_UNREAD_TRIES_MIN {
        assert_eq!(try_to_build(&site).await, None);
    }
    site.restart().await;
    site.clock.advance(day - 1);
    assert_eq!(try_to_build(&site).await, None);
    let found = site.try_find(inbox, Query::subject("letter")).await;
    assert!(matches!(found, Err(SearchError::Unavailable)));
    site.restart().await;
    site.clock.advance(1);
    let tended = try_to_build(&site).await.expect("built");
    assert_eq!((tended.indexed, tended.unreadable), (0, 1));
    assert_eq!(site.find(inbox, Query::subject("letter")).await, [1, 3]);
    site.check_index().await;

    // A clock that leaps to the end of the day.
    let (site, _, _) = with_an_unreadable_one("build-leap").await;
    assert_eq!(try_to_build(&site).await, None);
    site.clock.advance(day);
    for _ in 2..SEARCH_UNREAD_TRIES_MIN {
        assert_eq!(try_to_build(&site).await, None);
    }
    assert!(try_to_build(&site).await.is_some());

    // One that was ten days ahead, and is set right.
    let (site, _, _) = with_an_unreadable_one("build-set-back").await;
    site.clock.advance(10 * day);
    assert_eq!(try_to_build(&site).await, None);
    site.clock.advance(-10 * day);
    for _ in 1..SEARCH_UNREAD_TRIES_MIN {
        assert_eq!(try_to_build(&site).await, None);
    }
    site.clock.advance(day);
    assert!(try_to_build(&site).await.is_some());
}

/// The upkeep of every account waits for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_note_that_stays_is_an_error_and_no_endless_loop() {
    let (site, blob, bytes) = with_an_unreadable_one("build-note-stays").await;
    assert_eq!(try_to_build(&site).await, None);
    std::fs::write(&blob, bytes).expect("written");
    let stays = "CREATE TRIGGER stays BEFORE DELETE ON search_unread
                 BEGIN SELECT RAISE(IGNORE); END";
    let added = site.store().tamper(site.database(), stays).await;
    added.expect("added");
    let tended = tend(site.store(), &*site.clock, &Unbounded, site.account);
    let tended = tokio::time::timeout(Duration::from_secs(20), tended).await;
    let tended = tended.expect("it ends");
    assert!(
        matches!(tended, Err(StoreError::NothingCleared)),
        "{tended:?}"
    );
}

/// Nothing says that a disk is well again but reading it: a message the index
/// does without is tried again for as long as it is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_was_given_up_is_found_once_it_can_be_read() {
    let (mut site, blob, bytes) = with_an_unreadable_one("build-comes-back").await;
    let inbox = site.inbox().await;
    for _ in 0..SEARCH_UNREAD_TRIES_MIN {
        assert_eq!(try_to_build(&site).await, None);
    }
    site.clock.advance(24 * HOUR);
    let tended = try_to_build(&site).await.expect("built");
    assert_eq!((tended.indexed, tended.unreadable), (0, 1));
    // Said once.
    assert_eq!(try_to_build(&site).await, Some(Tended::default()));
    assert_eq!(site.find(inbox, Query::body("late")).await, []);
    site.restart().await;
    std::fs::write(&blob, &bytes).expect("written");
    let tended = try_to_build(&site).await.expect("built");
    assert_eq!((tended.indexed, tended.unreadable), (1, 0));
    assert_eq!(site.find(inbox, Query::body("late")).await, [2]);
    assert_eq!(noted(&site).await, 0);
    site.check_index().await;
}

/// A disk that reads nothing says nothing of a message, however long it lasts,
/// and holds up no merge.
#[tokio::test(flavor = "multi_thread")]
async fn an_outage_leaves_no_message_out() {
    let mut site = Site::open_without_index("build-outage").await;
    let (inbox, trash) = (site.inbox().await, site.role(MailboxRole::Trash).await);
    let messages = SEARCH_REBUILD_STEP_MESSAGES + 8;
    site.add_all(inbox, (1..=messages).map(mail)).await;
    // Without that of the message below, whose file outlives it for a while.
    let blobs = blobs(&site);
    assert_eq!(blobs.len(), messages);
    site.restart().await;
    let secret = format!("Bcc: q{SECRET}\n\nq{SECRET}\n");
    let uid = site.add(trash, &secret).await.uid;
    site.destroy(vec![uid]).await;
    assert!(site.has_on_a_page(SECRET).await, "the test sees nothing");
    let outage = || blobs.iter().map(fail_to_read).collect::<Vec<_>>();

    let kept = outage();
    site.clock.advance(SEARCH_MERGE_AFTER.as_millis() as i64);
    for _ in 0..25 {
        fail_to_build(&site).await;
        site.clock.advance(HOUR);
    }
    assert!(!site.has_on_a_page(SECRET).await, "the merge waits");
    assert_eq!(noted(&site).await, 0);
    // One is on a part of the disk that stays out of reach. The next outage
    // says no more of it.
    for (blob, bytes) in blobs.iter().zip(&kept).skip(1) {
        std::fs::write(blob, bytes).expect("written");
    }
    assert_eq!(try_to_build(&site).await, None);
    assert_eq!(noted(&site).await, 1);
    for (blob, bytes) in blobs.iter().zip(&kept) {
        std::fs::write(blob, bytes).expect("written");
    }
    outage();
    for _ in 0..25 {
        fail_to_build(&site).await;
        site.clock.advance(HOUR);
    }
    for (blob, bytes) in blobs.iter().zip(&kept).skip(1) {
        std::fs::write(blob, bytes).expect("written");
    }
    assert_eq!(try_to_build(&site).await, None, "it was tried twice");
    std::fs::write(&blobs[0], &kept[0]).expect("written");
    assert_eq!(try_to_build(&site).await.expect("built").indexed, 1);
    let found = site.find(inbox, Query::subject("letter")).await;
    assert_eq!(found.len(), messages);
    site.check_index().await;
}

/// The merges have their own time, whatever the build waits for.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_of_destroyed_messages_leave_while_a_message_cannot_be_read() {
    let (site, _, _) = with_an_unreadable_one("merge-unread").await;
    let trash = site.role(MailboxRole::Trash).await;
    let secret = format!("Bcc: q{SECRET}\n\nq{SECRET}\n");
    let uid = site.add(trash, &secret).await.uid;
    site.destroy(vec![uid]).await;
    assert!(site.has_on_a_page(SECRET).await, "the test sees nothing");
    let tended = finish(&site).await;
    assert_eq!(tended.awaited, 1);
    assert!(tended.merge_steps > 0);
    assert!(!site.has_on_a_page(SECRET).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_read_again_or_destroyed_is_noted_no_more() {
    let (site, blob, bytes) = with_an_unreadable_one("build-read-again").await;
    let inbox = site.inbox().await;
    for _ in 0..3 {
        assert_eq!(try_to_build(&site).await, None);
        assert_eq!(noted(&site).await, 1);
        site.check_index().await;
    }
    std::fs::write(&blob, &bytes).expect("written");
    let tended = try_to_build(&site).await.expect("built");
    assert_eq!((tended.indexed, tended.unreadable), (1, 0));
    assert_eq!(site.find(inbox, Query::body("late")).await, [2]);
    site.check_index().await;

    let (site, _, _) = with_an_unreadable_one("build-gone").await;
    assert_eq!(try_to_build(&site).await, None);
    site.submit(MailboxOp::move_messages(
        site.inbox().await,
        site.role(MailboxRole::Trash).await,
        vec![2],
    ))
    .await;
    site.destroy(vec![1]).await;
    let tended = try_to_build(&site).await.expect("built");
    assert_eq!((tended.indexed, tended.unreadable), (0, 0));
    assert_eq!(noted(&site).await, 0);
    site.check_index().await;
}

/// Destroys the message of Trash once it failed to be read, while another one
/// is read to know whether the disk works.
struct AfterFailure<'a> {
    site: &'a Site,
    asked: AtomicU64,
}

impl ReadingTurns for AfterFailure<'_> {
    type Turn = ();

    async fn turn(&self, _size: usize) -> Option<()> {
        if self.asked.fetch_add(1, Ordering::Relaxed) == 1 {
            self.site.destroy(vec![1]).await;
        }
        Some(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_destroyed_as_it_fails_to_be_read_is_not_noted() {
    let mut site = Site::open_without_index("build-gone-meanwhile").await;
    site.add(site.inbox().await, &mail(1)).await;
    let trash = site.role(MailboxRole::Trash).await;
    let blob = blob_of(&site, async { site.add(trash, &mail(2)).await }).await;
    site.restart().await;
    fail_to_read(&blob);
    let turns = AfterFailure {
        site: &site,
        asked: AtomicU64::new(0),
    };
    let tended = tend(site.store(), &*site.clock, &turns, site.account).await;
    let tended = tended.expect("built");
    assert_eq!((tended.indexed, tended.awaited), (1, 0));
    assert_eq!(noted(&site).await, 0);
    site.check_index().await;
}

/// Each try goes on without more of them, so that they have their day together,
/// and reads a bounded number of them again.
#[tokio::test(flavor = "multi_thread")]
async fn many_messages_that_cannot_be_read_are_waited_for_together() {
    let mut site = Site::open_without_index("build-many-unread").await;
    let inbox = site.inbox().await;
    let messages = SEARCH_UNREAD_MESSAGES_MAX + 20;
    site.add_all(inbox, (1..=messages).map(mail)).await;
    let blobs = blobs(&site);
    assert_eq!(blobs.len(), messages);
    let kept: Vec<_> = blobs.iter().map(fail_to_read).collect();
    // So many that some are among those read to know whether the disk works.
    let others = 60;
    site.add_all(inbox, (0..others).map(|other| mail(1_000 + other)))
        .await;
    site.restart().await;
    assert_eq!(try_to_build(&site).await, None);
    assert_eq!(noted(&site).await, SEARCH_UNREAD_MESSAGES_MAX);
    assert_eq!(try_to_build(&site).await, None);
    assert_eq!(noted(&site).await, messages);
    // Each of them once when it was noted, then as many as a try reads again.
    assert_eq!(try_to_build(&site).await, None);
    let failures = site.store().read(site.database(), |connection| {
        connection.query_row("SELECT sum(failures) FROM search_unread", [], |row| {
            row.get::<_, i64>(0)
        })
    });
    let expected = messages + 2 * SEARCH_UNREAD_MESSAGES_MAX;
    assert_eq!(failures.await.expect("read") as usize, expected);
    let mut hours = 0;
    while try_to_build(&site).await.is_none() {
        site.clock.advance(2 * HOUR);
        hours += 2;
        assert!(hours <= 28, "each has a day of its own");
    }
    let found = site.find(inbox, Query::subject("letter")).await;
    assert_eq!(found.len(), others);
    // All are there at once when the disk is well again.
    for (blob, bytes) in blobs.iter().zip(kept) {
        std::fs::write(blob, bytes).expect("written");
    }
    assert_eq!(finish(&site).await.indexed as usize, messages);
    let found = site.find(inbox, Query::subject("letter")).await;
    assert_eq!(found.len(), messages + others);
}

/// A clock on which the first step of all takes an hour, for which the next
/// one waits, and that says when it was read after this step.
struct LongFirstStep {
    readings: AtomicU64,
    first_step_over: Mutex<Option<oneshot::Sender<()>>>,
}

impl Clock for LongFirstStep {
    fn now_unix_ms(&self) -> i64 {
        support::AT
    }

    fn monotonic(&self) -> Duration {
        match self.readings.fetch_add(1, Ordering::Relaxed) {
            0 => Duration::ZERO,
            _ => {
                if let Some(over) = self.first_step_over.lock().expect("not poisoned").take() {
                    let _ = over.send(());
                }
                Duration::from_secs(3_600)
            }
        }
    }
}

/// Runs one step, or gives what was done when nothing was left to do.
async fn one_step(site: &Site) -> Option<Tended> {
    let (sender, over) = oneshot::channel();
    let clock = LongFirstStep {
        readings: AtomicU64::new(0),
        first_step_over: Mutex::new(Some(sender)),
    };
    tokio::select! {
        biased;
        tended = tend(site.store(), &clock, &Unbounded, site.account) => {
            Some(tended.expect("done"))
        }
        _ = over => None,
    }
}

const SECRET: &str = "7ylophone";

/// An account of `messages` messages, of which the last ones, in Trash, have
/// a word of their own. It is where only the index has it: `support` leaves
/// `Bcc` out of the row, and the rest of the header is in the operation log
/// too, until that is truncated.
async fn site_with_secrets(label: &str, messages: usize, secrets: usize) -> Site {
    let site = Site::open(label).await;
    let (inbox, trash) = (site.inbox().await, site.role(MailboxRole::Trash).await);
    site.add_all(inbox, (secrets..messages).map(mail)).await;
    let secret = |number| format!("Bcc: q{SECRET}\n\nq{SECRET} {number}\n");
    site.add_all(trash, (0..secrets).map(secret)).await;
    site
}

/// The merge that takes the words of destroyed messages out is for the upkeep: a batch that
/// destroys messages would wait for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_that_destroys_messages_merges_nothing() {
    // Two batches of the site, so two segments: FTS5 puts four together.
    let messages = 200;
    let site = site_with_secrets("merges-nothing", messages, messages).await;
    let leaves = async || {
        let read = site.store().read(site.database(), |tables| {
            let count = "SELECT count(*) FROM search_words_idx";
            tables.query_row(count, [], |row| row.get::<_, i64>(0))
        });
        read.await.expect("read")
    };
    let before = leaves().await;
    let all: Vec<u32> = (1..=messages as u32).collect();
    for slice in all.chunks(messages / 10) {
        site.destroy(slice.to_vec()).await;
        assert_eq!(leaves().await, before);
    }
    assert!(finish(&site).await.merge_steps > 0);
    assert!(leaves().await < before);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_words_of_destroyed_messages_leave_the_database_though_each_step_is_cut() {
    let secrets = 5;
    let messages = secrets * SEARCH_MERGE_FRACTION as usize;
    let mut site = site_with_secrets("merge", messages, secrets).await;
    let trash = site.role(MailboxRole::Trash).await;
    let inbox = site.inbox().await;
    assert_eq!(site.find(trash, Query::body("q7ylo")).await.len(), secrets);
    site.destroy((1..=secrets as u32).collect()).await;
    assert!(site.has_on_a_page(SECRET).await, "the test sees nothing");

    let mut steps = 0;
    while one_step(&site).await.is_none() {
        steps += 1;
        assert!(steps < 50, "the merge does not end");
        // It would wait for an hour: another batch passes, and brings a new
        // segment. Then the server stops.
        site.add(inbox, &mail(1_000 + steps)).await;
        site.restart().await;
    }
    assert!(steps > 2, "{steps}");
    assert!(!site.has_on_a_page(SECRET).await);
    site.check_index().await;
    let all = messages - secrets + steps;
    assert_eq!(site.find(inbox, Query::subject("letter")).await.len(), all);
    // All of it is in the one file once the store is closed.
    site.restart().await;
    assert!(!site.has_on_a_page(SECRET).await);
    assert_eq!(finish(&site).await, Tended::default());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_few_deletions_wait_for_the_oldest_of_them_across_a_restart() {
    let mut site = site_with_secrets("merge-age", 100, 2).await;
    let after = SEARCH_MERGE_AFTER.as_millis() as i64;
    site.destroy(vec![1]).await;
    site.clock.advance(after - 1);
    site.destroy(vec![2]).await;
    assert_eq!(finish(&site).await, Tended::default());
    site.restart().await;
    assert!(site.has_on_a_page(SECRET).await);
    site.clock.advance(1);
    assert!(finish(&site).await.merge_steps > 0);
    assert!(!site.has_on_a_page(SECRET).await);
    // What was merged does not wait again.
    site.clock.advance(after);
    assert_eq!(finish(&site).await, Tended::default());
    site.check_index().await;
}

/// A replay empties every table of the index, what the merges go by too.
#[tokio::test(flavor = "multi_thread")]
async fn the_words_of_destroyed_messages_leave_an_account_that_was_replayed() {
    let source = site_with_secrets("replay-source", 2, 1).await;
    let log = source.store().recorded_oplog(source.database()).await;
    let site = Site::open_bare("replay").await;
    let replayed = site.store().replay(site.database(), log.expect("read"));
    replayed.await.expect("replayed");
    // The bytes of the messages did not come with the log.
    assert_eq!(finish(&site).await.unreadable, 2);
    let trash = site.role(MailboxRole::Trash).await;
    let secret = format!("Bcc: q{SECRET}\n\nq{SECRET}\n");
    let uid = site.add(trash, &secret).await.uid;
    site.destroy(vec![uid]).await;
    assert!(site.has_on_a_page(SECRET).await, "the test sees nothing");
    assert!(finish(&site).await.merge_steps > 0);
    assert!(!site.has_on_a_page(SECRET).await);
    site.check_index().await;
}

/// A leaf of the index that is larger than what a page takes is cut in two, and
/// a search waits twice for the disk.
#[tokio::test(flavor = "multi_thread")]
async fn a_leaf_of_the_index_is_in_one_page() {
    /// The bytes of a page SQLite uses, less what it needs for the only row of
    /// one: the seal takes 32, and a row past 35 less than that goes over.
    const ROW_MAX: i64 = 4_096 - 32 - 35;
    let site = Site::open("leaves").await;
    let words: String = (0..40_000).map(|word| format!("w{word} ")).collect();
    site.add(site.inbox().await, &format!("Subject: s\n\n{words}\n"))
        .await;
    let read = site.store().read(site.database(), |connection| {
        connection.query_row(
            "SELECT max(length(block)) FROM search_words_data",
            [],
            |row| row.get(0),
        )
    });
    let longest: i64 = read.await.expect("read");
    // Its header: its own length, a key that is elsewhere, and two bytes for
    // the length of the leaf.
    assert!((3_900..=ROW_MAX - 4).contains(&longest), "{longest}");
}

/// The one task of the server, with an account that is no more.
#[tokio::test(flavor = "multi_thread")]
async fn the_upkeep_goes_through_the_accounts_until_the_store_closes() {
    let mut site = Site::open_without_index("upkeep").await;
    let inbox = site.inbox().await;
    site.add(inbox, &mail(1)).await;
    site.restart().await;
    let gone = AccountId::from_allocated(NonZeroU64::MAX);
    let account = site.account;
    let accounts = move || vec![gone, account];
    tokio::select! {
        () = tabellarius_search::run(site.store(), &*site.clock, &Unbounded, accounts) => {
            panic!("it stopped");
        }
        () = async {
            while matches!(
                site.try_find(inbox, Query::subject("letter")).await,
                Err(SearchError::Unavailable)
            ) {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    assert_eq!(site.find(inbox, Query::subject("letter")).await, [1]);
}
