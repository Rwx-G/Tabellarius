//! What a search, a sort and the Conversations take in an account of 50,000
//! messages (NFR-6), with what the index costs beside it: its size, the time to
//! build and to merge it, and how long these keep a change of the account
//! waiting. The test is `#[ignore]`: it runs in the nightly tier
//! (`sh scripts/check.sh latency`), on as many cores as the reference host has.
//!
//! The messages are written to memory, `/dev/shm`, which has to take 2 GB, then
//! moved to the disk: 50,000 syncs are what the deliveries are measured for.
//!
//! The texts are made of words drawn as those of a language are: the n-th word
//! is n times rarer than the first.

#![forbid(unsafe_code)]

mod support;

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use support::{Site, Unbounded};
use tabellarius_query::{AddressField, Day, Days, Flag, HeaderName, Number, NumberSet, Query, Uid};
use tabellarius_search::{Known, SearchError, SearchMemory, SortBy, SortKey, tend};
use tabellarius_store::{
    FileRead, FileRole, FlagAction, FlagChange, Keyword, MailboxOp, MailboxRole, start_read_log,
    take_read_log,
};
use tabellarius_types::limits::{
    SEARCH_DEADLINE, SEARCH_HEADERS_READ_MAX, SEARCH_MEMORY_BYTES, SEARCH_MERGE_FRACTION,
    SEARCH_TEXT_WORDS_MAX,
};
use tabellarius_types::{Clock, SystemClock};
use tokio::task::JoinSet;

/// The reference account of NFR-6.
const MESSAGES: usize = 50_000;
/// Of a search in an account that is in use: the 99th percentile.
const WARM_MAX: Duration = Duration::from_millis(200);

/// What the machine `docs/testing.md` names takes in an account that is in use,
/// where nothing waits for a disk: the 99th percentile of the searches, and the
/// median of each sort and of the Conversations. The tier allows
/// [`MACHINE_ROOM`] times as much.
const SEARCH_IN_USE: Duration = Duration::from_millis(70);
const INDEX_IN_USE: Duration = Duration::from_millis(12);
const KEY_IN_USE: Duration = Duration::from_millis(80);
const KEYS_IN_USE: Duration = Duration::from_millis(100);
const THREADS_IN_USE: Duration = Duration::from_millis(80);
const _: () = assert!(SEARCH_IN_USE.as_millis() * MACHINE_ROOM as u128 <= WARM_MAX.as_millis());

/// Of the first one after an hour, when the account is closed and the system
/// may have dropped its pages.
///
/// Two times make it up: the one a disk takes for the reads, and the one of the
/// processor, which is that of a first search of files the system holds. Their
/// sum is printed, and is within this on the machine `docs/testing.md` names.
/// It does not fail the tier, for each has a limit of its own. What is read is
/// the same on any machine, so that one is tight: [`SEARCH_DISK_MAX`] and those
/// beside it. What the disk leaves of this is for the processor, with
/// [`MACHINE_ROOM`].
const COLD_MAX: Duration = Duration::from_millis(500);
/// How many times longer the processor may take than on the machine of the
/// measures: a hosted runner is taken to have two thirds of its speed. With more
/// room, something that takes three times as long would pass there.
const MACHINE_ROOM: u32 = 2;
/// The time itself says as much of the machine as of the search: how fast its
/// disk is, and who else uses it. The 99th percentile has to be within so many
/// times [`COLD_MAX`], and the median within [`MACHINE_ROOM`] of it.
const COLD_ROOM: u32 = 4;

/// The time the disk below takes for the search with the most to read.
const SEARCH_DISK_MAX: Duration = Duration::from_millis(360);
/// For the dates received, which an index has.
const INDEX_DISK_MAX: Duration = Duration::from_millis(95);
/// For a key that is in the row of each message.
const ROWS_DISK_MAX: Duration = Duration::from_millis(315);
/// For the Conversations: every row, and the index by Conversation.
const THREADS_DISK_MAX: Duration = Duration::from_millis(335);

/// An ordinary SSD, on SATA: what one read of a few pages takes when no other
/// waits, and what it gives in a row, a little under what the makers say.
const DISK_WAIT: Duration = Duration::from_micros(150);
const DISK_BYTES_PER_MS: u64 = 400_000;

const SEARCHES: usize = 1_000;
const COLD_SEARCHES: usize = 100;

/// The times each sort is done, and the Conversations are asked for.
const ORDERINGS: usize = 20;
const COLD_ORDERINGS: usize = 5;
/// The messages of a Conversation.
const CONVERSATION: usize = 4;

const WORDS: usize = 60_000;
/// The words of a body, on average.
const LENGTH: usize = 600;
/// Those of the messages that are destroyed, and only theirs.
const SECRET: &str = "7ylophone";

/// Counts what the searches take.
#[derive(Default)]
struct Counting(AtomicU64);

impl SearchMemory for Counting {
    type Taken = ();

    async fn take(&self, bytes: u64) -> Option<()> {
        self.0.fetch_add(bytes, Ordering::Relaxed);
        Some(())
    }
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        ((self.0 >> 33) as usize) % bound
    }

    /// The number of a word from 1 on: each one is as likely as its rank says.
    fn word(&mut self) -> usize {
        let part = self.below(1 << 20) as f64 / f64::from(1 << 20);
        (((WORDS as f64).powf(part)) as usize).min(WORDS - 1)
    }
}

/// The word of this rank, of two syllables or more.
fn word(rank: usize) -> String {
    const SYLLABLES: [&str; 40] = [
        "ba", "ce", "di", "fo", "gu", "la", "me", "ni", "po", "ru", "sa", "te", "vi", "zo", "cha",
        "bra", "tri", "plo", "gru", "man", "ter", "lin", "son", "dur", "pal", "ver", "mil", "con",
        "sul", "par", "ent", "ion", "eur", "oir", "age", "ble", "que", "ner", "sta", "pre",
    ];
    let mut rank = rank + SYLLABLES.len();
    let mut word = String::new();
    while rank > 0 {
        word.push_str(SYLLABLES[rank % SYLLABLES.len()]);
        rank /= SYLLABLES.len();
    }
    word
}

fn words(rng: &mut Rng, count: usize) -> String {
    let words: Vec<String> = (0..count).map(|_| word(rng.word())).collect();
    words.join(" ")
}

fn sender(number: usize) -> String {
    let person = number % 2_000;
    format!(
        "{} {} <{}{person}@example.org>",
        word(person),
        word(person + 7),
        word(person)
    )
}

/// The identifier of a message. They are in no order, as those of a day of mail
/// are.
fn identifier(number: usize) -> String {
    let drawn = Rng(number as u64).below(1 << 30);
    format!("<{drawn:08x}.{number:08x}@mail.example.org>")
}

/// One of a Conversation of [`CONVERSATION`], which answers the one before.
fn mail(number: usize) -> String {
    let rng = &mut Rng(number as u64 + 1);
    let conversation = (number / CONVERSATION) as u64;
    let (subject, answers) = match number % CONVERSATION {
        0 => ("", String::new()),
        _ => ("Re: ", identifier(number - 1)),
    };
    let subject = format!("{subject}{}", words(&mut Rng(conversation << 32), 6));
    let length = LENGTH / 4 + rng.below(LENGTH * 3 / 2);
    format!(
        "Message-ID: {}\nIn-Reply-To: {answers}\nReferences: {answers}\n\
         From: {}\nTo: {}\nSubject: {subject}\nDate: {} Nov 2026 10:00:00 +0000\n\
         X-Tag: tag{}\n\n{}\n",
        identifier(number),
        sender(rng.below(100_000)),
        sender(rng.below(100_000)),
        number % 28 + 1,
        number % 50,
        words(rng, length),
    )
}

struct Took(Vec<Duration>);

impl Took {
    fn at(&self, percent: usize) -> Duration {
        let mut all = self.0.clone();
        all.sort_unstable();
        all[(all.len() * percent).div_ceil(100) - 1]
    }

    fn report(&self, what: &str) {
        println!(
            "latency: {what}: {} times, p50 {:?}, p99 {:?}, longest {:?}",
            self.0.len(),
            self.at(50),
            self.at(99),
            self.at(100)
        );
    }
}

/// The kinds of searches an account gets, each for other words.
fn query(rng: &mut Rng) -> (&'static str, Query) {
    let one = word(rng.word());
    let and = |queries: Vec<Query>| Query::and(queries).expect("small");
    match rng.below(8) {
        0 => ("a word of the body", Query::body(&one)),
        1 => ("the start of a word", Query::body(&one[..one.len().min(3)])),
        2 => {
            let two = format!("{one} {}", word(rng.word()));
            ("two words in a row", Query::anywhere(&two))
        }
        3 => ("part of a subject", Query::subject(&one[1..])),
        4 => {
            let name = word(rng.below(2_000));
            (
                "part of a sender",
                Query::address(AddressField::From, &name),
            )
        }
        5 => ("a word anywhere", Query::anywhere(&one)),
        6 => {
            let unseen = Query::flag(Flag::Seen).denied().expect("small");
            let day = Day::from_date(2026, 11, 20).expect("a day");
            let sent = Query::sent(Days::Since(day));
            (
                "unseen, since, two words",
                and(vec![
                    unseen,
                    sent,
                    Query::body(&one),
                    Query::body(&word(rng.word())),
                ]),
            )
        }
        _ => ("without a word", Query::body(&one).denied().expect("small")),
    }
}

/// Runs `searches`, of all kinds, and gives what each took.
async fn search(site: &Site, rng: &mut Rng, searches: usize) -> Took {
    let inbox = site.inbox().await;
    let mut all = Vec::new();
    let mut slowest = (Duration::ZERO, "");
    for _ in 0..searches {
        let (kind, query) = query(rng);
        let from = SystemClock.monotonic();
        site.find(inbox, query).await;
        let took = SystemClock.monotonic() - from;
        slowest = slowest.max((took, kind));
        all.push(took);
    }
    println!("latency: the slowest is {} in {:?}", slowest.1, slowest.0);
    Took(all)
}

/// Changes a flag again and again until `stop`, as a session does while the
/// index is worked on, and gives what each change took.
async fn change_flags(site: &Site, stop: &AtomicBool) -> Took {
    let inbox = site.inbox().await;
    let mut took = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let change = FlagChange {
            action: if took.len() % 2 == 0 {
                FlagAction::Add
            } else {
                FlagAction::Remove
            },
            keywords: [Keyword::SEEN].into(),
            deleted: false,
        };
        let from = SystemClock.monotonic();
        let uid = 1 + (took.len() as u32 / 2) % 1_000;
        site.submit(MailboxOp::change_flags(inbox, vec![uid], change))
            .await;
        took.push(SystemClock.monotonic() - from);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Took(took)
}

/// Has the index looked after, and gives what that took with what the
/// changes that a session makes meanwhile did.
async fn work(site: &Site, what: &str) {
    let stop = AtomicBool::new(false);
    let from = SystemClock.monotonic();
    let (tended, changes) = tokio::join!(
        async {
            let tended = tend(site.store(), &SystemClock, &Unbounded, site.account).await;
            stop.store(true, Ordering::Relaxed);
            tended.expect("done")
        },
        change_flags(site, &stop),
    );
    println!(
        "latency: {what}: {tended:?} in {:?}",
        SystemClock.monotonic() - from
    );
    changes.report(&format!("a change of a flag during {what}"));
}

async fn size(site: &Site) -> i64 {
    let size = "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size";
    let read = site.store().read(site.database(), |connection| {
        connection.query_row(size, [], |row| row.get(0))
    });
    read.await.expect("read")
}

/// The private memory of this process, in bytes.
fn private_memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
    kib.and_then(|kib| kib.parse::<u64>().ok())
        .expect("a number")
        * 1_024
}

/// What a search has a disk do, when the system holds nothing of the files.
/// Unlike a time, it is the same whatever else the machine does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct DiskWork {
    /// The reads that do not go on where the last one ended.
    waits: u64,
    bytes: u64,
}

impl DiskWork {
    /// That of `reads`. What was read once is in the memory of the system.
    fn of(reads: &[FileRead]) -> Self {
        const PAGE: u64 = 4_096;
        let mut held = HashSet::new();
        let mut work = Self::default();
        let mut end = None;
        for read in reads {
            let last = read.offset + read.len as u64 - 1;
            let pages = read.offset / PAGE..=last / PAGE;
            let new = pages.filter(|page| held.insert((read.role == FileRole::Wal, *page)));
            let new = new.count() as u64;
            if new > 0 {
                work.bytes += new * PAGE;
                work.waits += u64::from(end != Some((read.role, read.offset)));
                end = Some((read.role, last + 1));
            }
        }
        work
    }

    /// The time it takes the disk of [`DISK_WAIT`] and [`DISK_BYTES_PER_MS`].
    fn time(self) -> Duration {
        let bytes = Duration::from_millis(self.bytes / DISK_BYTES_PER_MS);
        DISK_WAIT * u32::try_from(self.waits).expect("few") + bytes
    }
}

/// Runs `work`, and gives how much more private memory the process had at most
/// meanwhile than before.
async fn peak_memory<T>(work: impl Future<Output = T>) -> (T, u64) {
    let stop = Arc::new(AtomicBool::new(false));
    let before = private_memory();
    let is_over = Arc::clone(&stop);
    let watch = std::thread::spawn(move || {
        let mut peak = 0;
        while !is_over.load(Ordering::Relaxed) {
            peak = private_memory().max(peak);
            std::thread::sleep(Duration::from_micros(100));
        }
        peak
    });
    let done = work.await;
    stop.store(true, Ordering::Relaxed);
    let peak = watch.join().expect("it only reads");
    (done, peak.saturating_sub(before))
}

/// Searches for the texts that take the most memory: the commonest word, and
/// the longest texts. None may take more than what is counted for it.
async fn check_memory(site: &Site, when: &str) {
    let inbox = site.inbox().await;
    let segments = site.store().read(site.database(), |connection| {
        let segments = "SELECT max((SELECT count(DISTINCT segid) FROM search_words_idx),
                                   (SELECT count(DISTINCT segid) FROM search_parts_idx))";
        connection.query_row(segments, [], |row| row.get::<_, i64>(0))
    });
    let segments = segments.await.expect("read");
    let common: String = (1..)
        .flat_map(|rank| [word(rank), " ".to_owned()])
        .take(2 * SEARCH_TEXT_WORDS_MAX)
        .collect();
    let letters: String = common.chars().take(SEARCH_TEXT_WORDS_MAX + 2).collect();
    for (what, query) in [
        ("the commonest word", Query::body(&word(1))),
        ("the most words", Query::body(&common)),
        ("the longest subject", Query::subject(letters.trim_end())),
    ] {
        let memory = Counting::default();
        let find = site
            .search
            .find(site.store(), &memory, site.account, inbox, query);
        let (found, peak) = peak_memory(find).await;
        let counted = SEARCH_MEMORY_BYTES + memory.0.into_inner();
        println!(
            "latency: {when}, in {segments} segments: {what} is in {} messages and takes {} KB of {}",
            found.expect("found").len(),
            peak / 1_000,
            counted / 1_000
        );
        assert!(peak <= counted, "{what}: {peak} bytes of {counted}");
    }
}

/// What puts messages in order: the keys of a sort, or `None` for the
/// Conversations.
type Ordered = Option<Vec<SortBy>>;

/// What the disk may take for it, and what it takes in an account in use.
fn limits_of(ordered: &Ordered) -> (Duration, Duration) {
    match ordered.as_deref() {
        None => (THREADS_DISK_MAX, THREADS_IN_USE),
        Some([by]) if by.key == SortKey::Arrival => (INDEX_DISK_MAX, INDEX_IN_USE),
        Some([_]) => (ROWS_DISK_MAX, KEY_IN_USE),
        Some(_) => (ROWS_DISK_MAX, KEYS_IN_USE),
    }
}

/// Holds what was `measured` in an account in use to what it takes `there`, on
/// the machine of the measures.
fn check_in_use(what: &str, measured: Duration, there: Duration) {
    let room = there * MACHINE_ROOM;
    assert!(
        measured <= room,
        "{what} is slower: {measured:?} of {room:?}"
    );
}

/// Holds the first access to an account to [`COLD_MAX`] in its two parts: the
/// work of the `disk`, and what the `processor` took.
fn check_first(what: &str, disk: Duration, disk_max: Duration, processor: Duration) {
    let both = disk + processor;
    println!("latency: the first time, {what}: {both:?} of {COLD_MAX:?} with the disk");
    assert!(disk <= disk_max, "{what} reads more: {disk:?}");
    let room = COLD_MAX.saturating_sub(disk) * MACHINE_ROOM;
    assert!(processor <= room, "{what}: {processor:?} of {room:?}");
}

/// Puts every message of the Inbox in that order. One that passes its deadline
/// is one more that took too long, which the times say.
async fn order(site: &Site, memory: &Counting, ordered: &Ordered) {
    let known = Known::all_of(site.inbox().await);
    let (search, store, account) = (&site.search, site.store(), site.account);
    let all = Query::all();
    let count = match ordered {
        Some(by) => {
            let sorted = search.sort(store, memory, account, known, all, by);
            sorted.await.map(|uids| uids.len())
        }
        None => {
            let threads = search.thread(store, memory, account, known, all);
            threads.await.map(|messages| messages.len())
        }
    };
    assert!(
        matches!(count, Ok(MESSAGES) | Err(SearchError::TooCostly)),
        "{count:?}"
    );
}

/// Sorts all the messages by each key and by all of them, and asks for their
/// Conversations: in an account in use, then just after it is opened.
async fn check_orderings(site: &mut Site) {
    let by = |key| SortBy {
        key,
        is_reversed: false,
    };
    let mut all: Vec<(String, Ordered)> = SortKey::ALL
        .iter()
        .map(|key| (format!("a sort by {key:?}"), Some(vec![by(*key)])))
        .collect();
    let every = SortKey::ALL.map(by).into();
    all.push(("a sort by every key".to_owned(), Some(every)));
    all.push(("the Conversations".to_owned(), None));
    for (what, ordered) in &all {
        let memory = Counting::default();
        let ((), peak) = peak_memory(order(site, &memory, ordered)).await;
        let counted = SEARCH_MEMORY_BYTES + memory.0.into_inner();
        println!(
            "latency: {what} takes {} KB of {}",
            peak / 1_000,
            counted / 1_000
        );
        assert!(peak <= counted, "{what}: {peak} bytes of {counted}");
        let mut took = Vec::new();
        for _ in 0..ORDERINGS {
            let from = SystemClock.monotonic();
            order(site, &Counting::default(), ordered).await;
            took.push(SystemClock.monotonic() - from);
        }
        let warm = Took(took);
        warm.report(what);
        let (disk_max, there) = limits_of(ordered);
        // The median: the longest of so few says what else the machine did.
        check_in_use(what, warm.at(50), there);

        let (mut took, mut works) = (Vec::new(), Vec::new());
        for _ in 0..COLD_ORDERINGS {
            site.restart().await;
            evict(site);
            start_read_log();
            let from = SystemClock.monotonic();
            order(site, &Counting::default(), ordered).await;
            took.push(SystemClock.monotonic() - from);
            let work = DiskWork::of(&take_read_log());
            works.push((work.time(), work));
        }
        let cold = Took(took);
        cold.report(&format!("the first time, {what}"));
        let mut took = Vec::new();
        for _ in 0..ORDERINGS {
            site.restart().await;
            let from = SystemClock.monotonic();
            order(site, &Counting::default(), ordered).await;
            took.push(SystemClock.monotonic() - from);
        }
        let opened = Took(took);
        opened.report(&format!(
            "the first time, of files the system holds, {what}"
        ));
        let (disk, work) = works.into_iter().max().expect("some");
        println!("latency: the first time, {what}: {disk:?} on an SSD, {work:?}");
        assert!(work.waits > 0, "no read was seen");
        check_first(what, disk, disk_max, opened.at(50));
        assert!(
            cold.at(50) <= SEARCH_DEADLINE / 2,
            "{what}: {:?}",
            cold.at(50)
        );
    }
}

/// Searches the Inbox. One that passes its deadline is one more that took too
/// long, which the times say.
async fn try_search(site: &Site, query: Query) {
    let found = site.try_find(site.inbox().await, query).await;
    assert!(
        matches!(found, Ok(_) | Err(SearchError::TooCostly)),
        "{found:?}"
    );
}

/// Has the system forget the pages of the database of the account.
fn evict(site: &Site) {
    let account = site
        .root
        .join("data/accounts")
        .join(site.account.to_string());
    let mut evicted = 0;
    for entry in std::fs::read_dir(account).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            continue;
        }
        // Reads nothing and advises the system that the file is not needed.
        let dropped = Command::new("dd")
            .arg(format!("if={}", path.display()))
            .args(["iflag=nocache", "count=0", "status=none"])
            .status();
        assert!(dropped.expect("GNU dd").success());
        evicted += 1;
    }
    assert!(evicted > 0, "no database there");
}

/// Adds `mails` to `mailbox`, several batches at once.
async fn fill(site: &Arc<Site>, mailbox: MailboxRole, mails: Vec<String>) {
    let mailbox = site.role(mailbox).await;
    let mut chunks = JoinSet::new();
    for mails in mails.chunks(100).map(<[String]>::to_vec) {
        let site = Arc::clone(site);
        if chunks.len() == 8 {
            chunks.join_next().await.expect("one").expect("added");
        }
        chunks.spawn(async move {
            let (mut ops, mut texts) = (Vec::new(), Vec::new());
            for mail in mails {
                let (op, text) = site.append_op(mailbox, &mail, support::AT, &[]).await;
                ops.push(op);
                texts.push(text);
            }
            site.submit_all(ops, texts).await;
        });
    }
    while let Some(added) = chunks.join_next().await {
        added.expect("added");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow: sh scripts/check.sh latency"]
async fn a_search_of_a_large_account_is_quick_enough() {
    let in_memory = PathBuf::from("/dev/shm");
    let site = Arc::new(Site::open_without_index_in(in_memory, "latency").await);
    for first in (0..MESSAGES).step_by(5_000) {
        // Not all at once in memory.
        let mails = (first..first + 5_000).map(mail).collect();
        fill(&site, MailboxRole::Inbox, mails).await;
    }
    let mut site = Arc::into_inner(site).expect("no task left");
    let without = size(&site).await;
    site.restart_on_disk().await;
    work(&site, "the build").await;
    println!(
        "latency: the index takes {} MB beside {} MB",
        (size(&site).await - without) / 1_000_000,
        without / 1_000_000
    );

    let secrets = MESSAGES / (SEARCH_MERGE_FRACTION as usize - 1);
    let site = Arc::new(site);
    let secret =
        |number| mail(MESSAGES + number).replace("X-Tag", "Bcc: q7ylophone\nX-Tag") + " q7ylophone";
    fill(
        &site,
        MailboxRole::Trash,
        (0..secrets).map(secret).collect(),
    )
    .await;
    let mut site = Arc::into_inner(site).expect("no task left");
    check_memory(&site, "before the merge").await;
    let before = size(&site).await;
    let from = SystemClock.monotonic();
    let uids: Vec<u32> = (1..=secrets as u32).collect();
    for uids in uids.chunks(500) {
        site.destroy(uids.to_vec()).await;
    }
    println!(
        "latency: {secrets} messages destroyed in {:?}",
        SystemClock.monotonic() - from
    );
    println!(
        "latency: {} pages have their word",
        site.pages_with(SECRET).await
    );
    work(&site, "the merge").await;
    println!(
        "latency: {} pages have it after the merge, {} MB before and {} MB after",
        site.pages_with(SECRET).await,
        before / 1_000_000,
        size(&site).await / 1_000_000
    );
    site.check_index().await;

    let rng = &mut Rng(9);
    let inbox = site.inbox().await;
    search(&site, rng, 20).await;
    check_memory(&site, "after the merge").await;
    let warm = {
        let stop = AtomicBool::new(false);
        let (warm, changes) = tokio::join!(
            async {
                let warm = search(&site, rng, SEARCHES).await;
                stop.store(true, Ordering::Relaxed);
                warm
            },
            change_flags(&site, &stop)
        );
        changes.report("a change of a flag during the searches");
        warm
    };
    warm.report("a search of an account in use");
    check_in_use("a search", warm.at(99), SEARCH_IN_USE);

    let tag = Query::header(HeaderName::new("X-Tag").expect("a name"), "tag7");
    let from = SystemClock.monotonic();
    let one = Number::Is(NonZeroU32::MIN);
    let last = NonZeroU32::new(SEARCH_HEADERS_READ_MAX as u32).expect("some");
    let numbers: NumberSet = [(one, Number::Is(last))].into_iter().collect();
    let session: Vec<Uid> = (1..=last.get()).filter_map(Uid::new).collect();
    let some = Query::uids(numbers.uids(&session));
    let found = site
        .try_find(inbox, Query::and([tag, some]).expect("small"))
        .await;
    println!(
        "latency: a header of {SEARCH_HEADERS_READ_MAX} messages: {:?} in {:?}",
        found.map(|uids| uids.len()),
        SystemClock.monotonic() - from
    );

    check_orderings(&mut site).await;

    let (mut cold, mut opened) = (Vec::new(), Vec::new());
    let (mut works, mut kinds) = (Vec::new(), Vec::new());
    for _ in 0..COLD_SEARCHES {
        site.restart().await;
        evict(&site);
        let (kind, query) = query(rng);
        let again = query.clone();
        start_read_log();
        let from = SystemClock.monotonic();
        try_search(&site, query).await;
        cold.push(SystemClock.monotonic() - from);
        let work = DiskWork::of(&take_read_log());
        works.push((work.time(), work, kind));
        site.restart().await;
        let from = SystemClock.monotonic();
        try_search(&site, again).await;
        opened.push(SystemClock.monotonic() - from);
        kinds.push((SystemClock.monotonic() - from, kind));
    }
    works.sort_unstable_by(|one, other| other.cmp(one));
    println!(
        "latency: the first searches with the most to read, and the time an SSD takes: {:?}",
        &works[..5]
    );
    println!("latency: the median one: {:?}", works[works.len() / 2]);
    let cold = Took(cold);
    cold.report("a first search, of files the system does not hold");
    let opened = Took(opened);
    opened.report("a first search, of files the system holds");
    kinds.sort_unstable_by(|one, other| other.cmp(one));
    println!("latency: the longest of them: {:?}", &kinds[..5]);

    assert!(works[0].1.waits > 0, "no read was seen");
    // They are of all kinds, so it is the slowest ones that count.
    check_first("a search", works[0].0, SEARCH_DISK_MAX, opened.at(99));
    let median_max = COLD_MAX * MACHINE_ROOM;
    assert!(cold.at(50) <= median_max, "{:?}", cold.at(50));
    assert!(cold.at(99) <= COLD_ROOM * COLD_MAX, "{:?}", cold.at(99));
}

/// The reads of one page twice, of two in a row and of a block that holds
/// pages read before.
#[test]
fn the_work_of_a_disk_is_what_was_not_read_before() {
    let read = |page: u64, pages: usize| FileRead {
        role: FileRole::Database,
        offset: page * 4_096,
        len: pages * 4_096,
    };
    let work = |waits, pages: u64| DiskWork {
        waits,
        bytes: pages * 4_096,
    };
    assert_eq!(DiskWork::of(&[]), work(0, 0));
    assert_eq!(DiskWork::of(&[read(5, 1), read(6, 1)]), work(1, 2));
    assert_eq!(
        DiskWork::of(&[read(5, 1), read(3, 1), read(5, 1)]),
        work(2, 2)
    );
    assert_eq!(DiskWork::of(&[read(0, 16), read(5, 1)]), work(1, 16));
    assert_eq!(DiskWork::of(&[read(5, 1), read(0, 16)]), work(2, 16));
    let wal = FileRead {
        role: FileRole::Wal,
        ..read(6, 1)
    };
    assert_eq!(DiskWork::of(&[read(5, 1), wal]), work(2, 2));
    assert_eq!(work(100, 10_000).time(), Duration::from_millis(15 + 102));
}
