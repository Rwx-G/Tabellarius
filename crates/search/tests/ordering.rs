//! The order a sort gives and the Conversations, by themselves and against a
//! model that works them out of the same messages without a database.

#![forbid(unsafe_code)]

mod support;

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};

use support::{AT, Site};
use tabellarius_query::{Flag, Number, NumberSet, Query, Uid};
use tabellarius_search::{Known, SearchMemory, SortBy, SortKey};
use tabellarius_store::MailboxRole;
use tabellarius_types::id::AllocatedId;
use tabellarius_types::limits::SEARCH_SORT_TEXT_MAX_BYTES;

fn by(key: SortKey) -> SortBy {
    SortBy {
        key,
        is_reversed: false,
    }
}

fn reversed(key: SortKey) -> SortBy {
    SortBy {
        key,
        is_reversed: true,
    }
}

/// The messages with these UIDs, of a session that knows them all.
fn numbered(uids: impl IntoIterator<Item = u32>) -> Query {
    let number = |uid| Number::Is(NonZeroU32::new(uid).expect("not zero"));
    let uids: NumberSet = uids
        .into_iter()
        .map(|uid| (number(uid), number(uid)))
        .collect();
    Query::uids(uids.uids(&[Uid::MAX]))
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_are_sorted_as_the_specification_has_it() {
    let site = Site::open("sorted").await;
    let inbox = site.inbox().await;
    let long = "s".repeat(SEARCH_SORT_TEXT_MAX_BYTES);
    let mails = [
        // 1: sent last by its own clock, and second in UTC.
        "From: Zoe <bob@example.org>\nTo: friends: ;, X <c@example.org>\nSubject: Re: Plan\n\
         Date: Sun, 6 Dec 2026 11:00:00 +0300\n\nb\n"
            .to_owned(),
        // 2
        "From: Al <Carl@example.org>\nCc: b@example.org, a@example.org\nSubject: plan\n\
         Date: Sun, 6 Dec 2026 07:59:59 +0000\n\nlonger than the others by far\n"
            .to_owned(),
        // 3: no date that can be read.
        "From: \"al ice\"@example.org\nTo: B@example.org\nSubject: Fwd: [list] PLAN (fwd)\n\
         Date: some day\n\nb\n"
            .to_owned(),
        // 4 and 5: the same as far as it is compared.
        format!("Subject: {long}b\nDate: Sun, 6 Dec 2026 09:00:00 +0000\n\nb\n"),
        format!("Subject: {long}a\nDate: Sun, 6 Dec 2026 09:00:00 +0000\n\nb\n"),
    ];
    // The second one is received first; the last two within one second.
    let received = [5_000, 1_000, 3_000, 7_900, 7_100];
    for (mail, after) in mails.iter().zip(received) {
        site.add_with(inbox, mail, AT + after, &[]).await;
    }
    let cases: &[(&[SortBy], [u32; 5])] = &[
        (&[], [1, 2, 3, 4, 5]),
        (&[by(SortKey::Arrival)], [2, 3, 1, 4, 5]),
        (&[reversed(SortKey::Arrival)], [4, 5, 1, 3, 2]),
        (&[by(SortKey::Date)], [3, 2, 1, 4, 5]),
        (&[by(SortKey::From)], [4, 5, 3, 1, 2]),
        (&[by(SortKey::To)], [2, 4, 5, 3, 1]),
        (&[by(SortKey::Cc)], [1, 3, 4, 5, 2]),
        (&[by(SortKey::Subject)], [1, 2, 3, 4, 5]),
        (&[reversed(SortKey::Subject)], [4, 5, 1, 2, 3]),
        (
            &[reversed(SortKey::Subject), by(SortKey::Arrival)],
            [4, 5, 2, 3, 1],
        ),
        // A key that comes again decides nothing.
        (
            &[by(SortKey::Arrival), reversed(SortKey::Arrival)],
            [2, 3, 1, 4, 5],
        ),
    ];
    for (by, expected) in cases {
        let sorted = site.sort(inbox, Query::all(), by).await;
        assert_eq!(sorted, expected, "{by:?}");
    }
    let some = Query::subject("plan");
    let largest = [reversed(SortKey::Size)];
    assert_eq!(site.sort(inbox, some, &largest).await[0], 2);
    let none = Query::flag(Flag::Seen);
    assert_eq!(site.sort(inbox, none.clone(), &largest).await, []);
    assert_eq!(site.thread(inbox, none).await, "");
}

/// As the holders of the addresses write them, whatever an envelope makes of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_correspondent_is_sorted_without_quotes_and_without_case() {
    let site = Site::open("sorted-correspondents").await;
    let inbox = site.inbox().await;
    for from in [
        "\"zoe\"",
        "adam",
        "zoe",
        "\"al\\\"x\"",
        "\u{39f}\u{394}\u{39f}\u{3a3}",
        "\u{3bf}\u{3b4}\u{3bf}\u{3c2}",
        "\u{3bf}\u{3b4}\u{3bf}\u{3c3}",
        // After any sigma, before the next letter.
        "\u{3bf}\u{3b4}\u{3bf}\u{3c3}a",
    ] {
        site.add(inbox, &format!("From: {from}@example.org\n\nb\n"))
            .await;
    }
    let sorted = site.sort(inbox, Query::all(), &[by(SortKey::From)]).await;
    assert_eq!(sorted, [2, 4, 1, 3, 5, 6, 7, 8]);
}

/// A message with this identifier, sent at that hour, which answers and names
/// others.
fn mail(id: &str, hour: u32, answers: &str, references: &str) -> String {
    let list = |ids: &str| -> String {
        let ids = ids.split_whitespace();
        ids.map(|id| format!(" <{id}@example.org>")).collect()
    };
    format!(
        "Message-ID: <{id}@example.org>\nIn-Reply-To:{}\nReferences:{}\nSubject: one\n\
         Date: Sun, 6 Dec 2026 {hour:02}:00:00 +0000\n\nb\n",
        list(answers),
        list(references)
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn conversations_are_the_stored_ones_and_messages_below_what_they_answer() {
    // The identifier, the hour, `In-Reply-To` and `References` of each
    // message, those that are found, and the answer.
    type Message = (&'static str, u32, &'static str, &'static str);
    let every: &[u32] = &[1, 2, 3, 4, 5, 6];
    let cases: &[(&str, &[Message], &[u32], &str)] = &[
        (
            "a parent that never came",
            &[("a", 1, "x", "")],
            every,
            "(1)",
        ),
        (
            "a parent that was not found",
            &[("a", 1, "", ""), ("b", 2, "a", ""), ("c", 3, "b", "")],
            &[1, 3],
            "(1 3)",
        ),
        (
            "two at the top",
            &[("a", 1, "x", ""), ("b", 2, "y", "a")],
            every,
            "((1)(2))",
        ),
        (
            "two at the top with one below the first",
            &[("a", 1, "x", ""), ("b", 2, "y", "a"), ("c", 3, "a", "")],
            every,
            "((1 3)(2))",
        ),
        (
            "a circle",
            &[("a", 2, "b", ""), ("b", 1, "a", "")],
            every,
            "(2 1)",
        ),
        (
            "one that answers itself",
            &[("a", 1, "a", "")],
            every,
            "(1)",
        ),
        (
            "answers in the order they were sent, whenever they came",
            &[
                ("a", 1, "", ""),
                ("b", 9, "a", ""),
                ("c", 3, "a", ""),
                ("d", 4, "c", ""),
                ("e", 4, "c", ""),
            ],
            every,
            "(1 (3 (4)(5))(2))",
        ),
        (
            "the first identifier that names a message",
            &[("a", 1, "", ""), ("b", 2, "a", ""), ("c", 3, "x b a", "")],
            every,
            "(1 2 3)",
        ),
        (
            "a copy that was found before one that was not",
            &[("a", 1, "", ""), ("a", 2, "", ""), ("b", 3, "a", "")],
            &[2, 3],
            "(2)(3)",
        ),
        (
            "Conversations by their first message",
            &[("a", 5, "", ""), ("b", 4, "", ""), ("c", 6, "b", "")],
            every,
            "(2 3)(1)",
        ),
        (
            "`References` alone",
            &[("a", 1, "", ""), ("b", 2, "", "a")],
            every,
            "((1)(2))",
        ),
    ];
    for (number, (label, messages, found, expected)) in cases.iter().enumerate() {
        let site = Site::open(&format!("threaded-{number}")).await;
        let inbox = site.inbox().await;
        for (id, hour, answers, references) in *messages {
            site.add(inbox, &mail(id, *hour, answers, references)).await;
        }
        let query = || numbered(found.iter().copied());
        let threads = site.thread(inbox, query()).await;
        assert_eq!(threads, *expected, "{label}");
        assert_eq!(site.thread(inbox, query()).await, threads, "{label}");
    }
}

/// A message that was sent is in another Mailbox than its answers.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_leads_through_the_other_mailboxes() {
    let site = Site::open("threaded-through").await;
    let inbox = site.inbox().await;
    let sent = site.role(MailboxRole::Sent).await;
    site.add(inbox, &mail("a", 1, "", "")).await;
    site.add(sent, &mail("b", 2, "a", "")).await;
    site.add(inbox, &mail("c", 3, "b", "")).await;
    assert_eq!(site.thread(inbox, Query::all()).await, "(1 2)");
    assert_eq!(site.thread(sent, Query::all()).await, "(1)");
    // One above the last is passed over, as one that was not found.
    for (last, sorted, threads) in [(2, vec![1, 2], "(1 2)"), (1, vec![1], "(1)")] {
        let known = Known {
            mailbox: inbox,
            last: Uid::new(last).expect("not zero"),
        };
        let by_date = [by(SortKey::Date)];
        assert_eq!(site.sort_known(known, Query::all(), &by_date).await, sorted);
        assert_eq!(site.thread_known(known, Query::all()).await, threads);
    }
}

/// Counts what is taken, and holds it until it is given back.
struct Counting(AtomicU64);

impl SearchMemory for Counting {
    type Taken = ();

    async fn take(&self, bytes: u64) -> Option<()> {
        self.0.fetch_add(bytes, Ordering::Relaxed);
        Some(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_keys_of_the_messages_found_are_counted() {
    let site = Site::open("ordering-memory").await;
    let inbox = site.inbox().await;
    for id in ["a", "b", "c"] {
        site.add(inbox, &mail(id, 1, "", "")).await;
    }
    let taken = async |found: u32, by: &[SortBy]| {
        let memory = Counting(AtomicU64::new(0));
        let query = numbered(1..=found);
        let known = Known::all_of(inbox);
        let sorted = site
            .search
            .sort(site.store(), &memory, site.account, known, query, by)
            .await;
        assert_eq!(sorted.expect("sorted").len(), found as usize);
        memory.0.into_inner()
    };
    let one = taken(1, &[by(SortKey::Subject)]).await;
    assert!(one > SEARCH_SORT_TEXT_MAX_BYTES as u64);
    assert_eq!(taken(3, &[by(SortKey::Subject)]).await, 3 * one);
    let two = [by(SortKey::Subject), by(SortKey::From)];
    assert!(taken(1, &two).await > one + SEARCH_SORT_TEXT_MAX_BYTES as u64);
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 33) as usize % bound
    }

    fn one_of<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.below(all.len())]
    }
}

/// A message as the model knows it: what was written in it.
#[derive(Clone, Debug)]
struct Written {
    key: i64,
    /// Zero in another Mailbox than the one that is searched.
    uid: u32,
    id: Option<usize>,
    answers: Vec<usize>,
    base: &'static str,
    from: &'static str,
    to: &'static str,
    cc: &'static str,
    size: usize,
    received: i64,
    sent: Option<i64>,
    /// That of the store.
    thread: i64,
}

impl Written {
    fn date(&self) -> (i64, u32) {
        (self.sent.unwrap_or(self.received), self.uid)
    }

    fn draw(rng: &mut Rng) -> (Self, String) {
        const PEOPLE: [&str; 5] = ["", "ann", "Bob", "BOB", "\u{e9}ve"];
        let written = Self {
            key: 0,
            uid: 0,
            // Some come twice, and some have none.
            id: (rng.below(8) > 0).then(|| rng.below(60)),
            answers: (0..rng.below(4)).map(|_| rng.below(60)).collect(),
            base: rng.one_of(&["lunch", "plan b", "\u{e9}t\u{e9}"]),
            from: rng.one_of(&PEOPLE),
            to: rng.one_of(&PEOPLE),
            cc: rng.one_of(&PEOPLE),
            size: 0,
            received: AT / 1_000 + rng.below(20) as i64,
            sent: (rng.below(4) > 0).then(|| AT / 1_000 + rng.below(20) as i64),
            thread: 0,
        };
        let mut mail = String::new();
        let mut line = |name: &str, value: &str| {
            if !value.is_empty() {
                writeln!(mail, "{name}: {value}").expect("memory");
            }
        };
        let id = |id: &usize| format!("<{id}@example.org> ");
        line("Message-ID", &written.id.iter().map(id).collect::<String>());
        let answers: String = written.answers.iter().map(id).collect();
        // Some are in the Conversation of a message they do not answer.
        line("In-Reply-To", &answers);
        line("References", &id(&rng.below(60)));
        for (name, person) in [
            ("From", written.from),
            ("To", written.to),
            ("Cc", written.cc),
        ] {
            let list = format!("{person}@example.org, z@example.org");
            line(name, if person.is_empty() { "" } else { &list });
        }
        let prefix = rng.one_of(&["", "Re: ", "FWD: [list] "]);
        line(
            "Subject",
            &format!("{prefix}{}", written.base.to_uppercase()),
        );
        if let Some(sent) = written.sent {
            let second = sent - AT / 1_000;
            line("Date", &format!("Sun, 6 Dec 2026 02:00:{second:02} +0200"));
        }
        write!(mail, "\n{}\n", "b".repeat(rng.below(5))).expect("memory");
        (
            Self {
                size: mail.len(),
                ..written
            },
            mail,
        )
    }
}

/// The messages `found`, sorted by the plain comparison of what was written in
/// them.
fn sorted_by_the_model(found: &[&Written], by: &[SortBy]) -> Vec<u32> {
    let mut found = found.to_vec();
    found.sort_by_key(|message| message.uid);
    // The last key first, each time without a change between equal ones.
    for by in by.iter().rev() {
        let value = |message: &Written| match by.key {
            SortKey::Arrival => (message.received, String::new()),
            SortKey::Date => (message.date().0, String::new()),
            SortKey::Size => (message.size as i64, String::new()),
            SortKey::Subject => (0, message.base.to_owned()),
            SortKey::From => (0, message.from.to_lowercase()),
            SortKey::To => (0, message.to.to_lowercase()),
            SortKey::Cc => (0, message.cc.to_lowercase()),
        };
        if by.is_reversed {
            found.sort_by_key(|message| Reverse(value(message)));
        } else {
            found.sort_by_key(|message| value(message));
        }
    }
    found.iter().map(|message| message.uid).collect()
}

/// The Conversations of the messages `found` among `all`, as trees written by
/// recursion.
fn threaded_by_the_model(all: &[Written], found: &[&Written]) -> String {
    let is_found = |message: &Written| found.iter().any(|found| found.key == message.key);
    let answered = |message: &Written| -> Option<&Written> {
        let others = message.answers.iter().filter(|id| Some(**id) != message.id);
        others
            .filter_map(|id| {
                all.iter()
                    .filter(|other| other.thread == message.thread && other.id == Some(*id))
                    .min_by_key(|other| (!is_found(other), other.key))
            })
            .next()
    };
    let nearest = |message: &Written| -> Option<&Written> {
        let mut next = answered(message);
        for _ in all {
            next = match next {
                Some(other) if is_found(other) => break,
                Some(other) => answered(other),
                None => break,
            };
        }
        next.filter(|other| is_found(other) && other.key != message.key)
    };
    let mut parents: BTreeMap<i64, Option<&Written>> = found
        .iter()
        .map(|message| (message.key, nearest(message)))
        .collect();
    for message in found {
        // The circle this one is in, if it is in one.
        let mut circle = vec![*message];
        let mut next = parents[&message.key];
        while let Some(other) = next
            && other.key != message.key
            && circle.len() <= found.len()
        {
            circle.push(other);
            next = parents[&other.key];
        }
        if next.is_some_and(|other| other.key == message.key) {
            let first = circle.iter().min_by_key(|message| message.date());
            parents.insert(first.expect("one").key, None);
        }
    }
    let below = |parent: Option<i64>, thread: i64| {
        let mut below: Vec<&Written> = found
            .iter()
            .copied()
            .filter(|message| message.thread == thread)
            .filter(|message| parents[&message.key].map(|parent| parent.key) == parent)
            .collect();
        below.sort_by_key(|message| message.date());
        below
    };
    fn write<'a>(
        message: &'a Written,
        below: &dyn Fn(Option<i64>, i64) -> Vec<&'a Written>,
    ) -> String {
        let answers = below(Some(message.key), message.thread);
        let written: Vec<String> = answers.iter().map(|answer| write(answer, below)).collect();
        match &written[..] {
            [] => message.uid.to_string(),
            [one] => format!("{} {one}", message.uid),
            several => format!("{} ({})", message.uid, several.join(")(")),
        }
    }
    let mut threads: Vec<i64> = found.iter().map(|message| message.thread).collect();
    threads.sort_unstable();
    threads.dedup();
    let mut conversations: Vec<Vec<&Written>> =
        threads.iter().map(|thread| below(None, *thread)).collect();
    conversations.sort_by_key(|tops| tops[0].date());
    let mut text = String::new();
    for tops in conversations {
        let written: Vec<String> = tops.iter().map(|top| write(top, &below)).collect();
        match &written[..] {
            [one] => write!(text, "({one})"),
            several => write!(text, "(({}))", several.join(")(")),
        }
        .expect("memory");
    }
    text
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_are_those_of_a_model_without_a_database() {
    let site = Site::open("ordering-model").await;
    let inbox = site.inbox().await;
    let archive = site.role(MailboxRole::Archive).await;
    let rng = &mut Rng(3_10);
    let mut all = Vec::new();
    for _ in 0..200 {
        let (mut written, mail) = Written::draw(rng);
        let mailbox = if rng.below(4) == 0 { archive } else { inbox };
        let added = site
            .add_with(mailbox, &mail, written.received * 1_000, &[])
            .await;
        written.key = added.id.allocated().get().cast_signed();
        if mailbox == inbox {
            written.uid = added.uid;
        }
        all.push(written);
    }
    let threads = site.store().read(site.database(), |connection| {
        connection
            .prepare("SELECT id, thread_id FROM messages")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<BTreeMap<i64, i64>, _>>()
    });
    let threads = threads.await.expect("read");
    for message in &mut all {
        message.thread = threads[&message.key];
    }
    let sizes = threads.values().fold(BTreeMap::new(), |mut sizes, thread| {
        *sizes.entry(*thread).or_insert(0) += 1;
        sizes
    });
    let largest = sizes.values().max().expect("some");
    assert!(*largest > 10, "Conversations of {largest} show little");

    for round in 0..120 {
        // All of them, then fewer and fewer.
        let of = 1 + round / 20;
        let found: Vec<&Written> = all
            .iter()
            .filter(|message| message.uid != 0 && rng.below(of) == 0)
            .collect();
        let query = || numbered(found.iter().map(|message| message.uid));
        let by: Vec<SortBy> = (0..rng.below(5))
            .map(|_| SortBy {
                key: SortKey::ALL[rng.below(SortKey::ALL.len())],
                is_reversed: rng.below(2) == 0,
            })
            .collect();
        assert_eq!(
            site.sort(inbox, query(), &by).await,
            sorted_by_the_model(&found, &by),
            "{by:?}"
        );
        assert_eq!(
            site.thread(inbox, query()).await,
            threaded_by_the_model(&all, &found)
        );
    }
}
