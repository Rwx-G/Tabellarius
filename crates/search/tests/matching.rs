//! What a search finds.

#![forbid(unsafe_code)]

mod support;

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};

use support::{AT, Site};
use tabellarius_query::{
    AddressField, Day, Days, Flag, HeaderName, Keyword, Number, NumberSet, Query, Uid,
};
use tabellarius_search::{SearchError, SearchMemory};
use tabellarius_store::{MailboxOp, MailboxRole};
use tabellarius_types::limits::{
    MIME_HEADER_BLOCK_MAX_BYTES, SEARCH_HEADERS_READ_MAX, SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT,
    SEARCH_TEXT_MAX_BYTES, SEARCH_TEXT_WORDS_MAX,
};

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

fn header(name: &str, text: &str) -> Query {
    Query::header(HeaderName::new(name).expect("a name"), text)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_is_found_as_the_specification_has_it() {
    let site = Site::open("matching").await;
    let inbox = site.inbox().await;
    let mails = [
        // 1
        "From: J. Martin <jmartin@example.org>\nTo: Ann <ann@example.org>\n\
         Subject: R\u{e9}union de rentr\u{e9}e\n\nLa r\u{e9}union est \u{e0} midi, au c\u{153}ur de la ville.\n",
        // 2
        "From: bob@example.org\nCc: eve@example.org\nSubject: REUNION\n\
         X-Foo: some bar here\nContent-Type: multipart/mixed; boundary=b\n\n\
         --b\n\nSee the file: a\" OR *\n\
         --b\nContent-Disposition: attachment; filename=\"quarterly-report.pdf\"\n\nx\n--b--\n",
        // 3
        "From: Martine\nBcc: x@example.org\nSubject: Re\u{301}union in\u{202e}voice ab\n\
         X-Foo: =?utf-8?q?B=C3=81R?=\n\nin\u{ad}voice and Stra\u{df}e\n",
        // 4
        "Subject: other\nX-Foo:\n\nnothing of note at all\n",
    ];
    for mail in mails {
        site.add(inbox, mail).await;
    }
    let from = |text: &str| Query::address(AddressField::From, text);
    let cases: &[(&str, Query, &[u32])] = &[
        ("accents", Query::subject("r\u{e9}union"), &[1, 2, 3]),
        ("case", Query::subject("REUNION"), &[1, 2, 3]),
        (
            "a mark after its letter",
            Query::subject("re\u{301}union"),
            &[1, 2, 3],
        ),
        ("accents in the body", Query::body("REUNION"), &[1]),
        ("inside a word of an address", from("martin"), &[1, 3]),
        ("an address", from("martin@example"), &[1]),
        ("as it is written", from("martin <jmartin@"), &[1]),
        ("inside a word of the body", Query::body("union"), &[]),
        (
            "inside a word of a subject",
            Query::subject("union"),
            &[1, 2, 3],
        ),
        (
            "the start of the last word",
            Query::body("est \u{e0} mid"),
            &[1],
        ),
        ("the start of another word", Query::body("reun est"), &[]),
        ("a short last word is whole", Query::body("mi"), &[]),
        (
            "the start of a word with its marks apart",
            Query::body("re\u{301}u"),
            &[1],
        ),
        ("a short text is a word", Query::subject("ab"), &[3]),
        ("a short text is no part", Query::subject("re"), &[]),
        ("the syntax of FTS5", Query::anywhere("a\" OR *"), &[2]),
        ("two letters for one", Query::body("coeur"), &[1]),
        ("one letter for two", Query::body("c\u{153}ur"), &[1]),
        ("another one", Query::body("STRASSE"), &[3]),
        ("what shows nothing", Query::body("invoice"), &[3]),
        ("what turns a line", Query::subject("invoice"), &[3]),
        ("the name of a file", Query::attachment_name("ly-rep"), &[2]),
        ("a file in the body", Query::body("quarterly"), &[2]),
        ("a file anywhere", Query::anywhere("report"), &[2]),
        ("an address anywhere", Query::anywhere("jmartin"), &[1]),
        ("another header is nowhere", Query::anywhere("bar"), &[]),
        ("to", Query::address(AddressField::To, "ann"), &[1]),
        ("cc", Query::address(AddressField::Cc, "eve"), &[2]),
        ("bcc", Query::address(AddressField::Bcc, "x@ex"), &[3]),
        ("no text", Query::anywhere(""), &[1, 2, 3, 4]),
        ("a header with a column", header("subject", "rentree"), &[1]),
        ("another header", header("X-Foo", "BAR"), &[2]),
        (
            "another header with an accent",
            header("x-foo", "b\u{e1}r"),
            &[3],
        ),
        ("a header that is there", header("X-Foo", ""), &[2, 3, 4]),
        (
            "a subject that is there",
            header("Subject", ""),
            &[1, 2, 3, 4],
        ),
        (
            "two headers",
            Query::and([header("X-Foo", "bar"), header("Cc", "")]).unwrap(),
            &[2],
        ),
        (
            "neither",
            Query::or([header("X-Foo", ""), Query::subject("other")])
                .unwrap()
                .denied()
                .unwrap(),
            &[1],
        ),
    ];
    for (label, query, expected) in cases {
        assert_eq!(site.find(inbox, query.clone()).await, *expected, "{label}");
    }
    site.check_index().await;
}

/// FTS5 ends a word at some characters the standard library calls letters: the
/// last word is then a short one, which is whole. As the start of others it
/// would find them, and take the memory of every word that starts so.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_word_is_the_one_fts5_sees() {
    let site = Site::open("last-word").await;
    let inbox = site.inbox().await;
    let body =
        |text: &str| format!("Subject: s\nContent-Type: text/plain; charset=utf-8\n\n{text}\n");
    site.add(inbox, &body("apple")).await;
    site.add(
        inbox,
        &body("\u{915}\u{93e}\u{92e} \u{915}\u{93e}\u{92e}\u{932}"),
    )
    .await;
    for (text, expected) in [
        ("app", &[1][..]),
        ("\u{24d0}\u{24d0}a", &[]),
        ("a\u{24d0}\u{24d0}", &[]),
        ("\u{915}\u{93e}\u{92e}", &[2]),
        ("\u{92e}\u{932}", &[2]),
        ("\u{915}\u{93e}", &[2]),
    ] {
        assert_eq!(
            site.find(inbox, Query::body(text)).await,
            expected,
            "{text:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn signs_alone_are_found_in_a_header_and_refused_where_words_are_searched() {
    let site = Site::open("signs").await;
    let inbox = site.inbox().await;
    site.add(inbox, "Subject: *** new ***\n\n*** body\n").await;
    site.add(inbox, "Subject: other\n\n--\n").await;
    let stars = Query::subject("***");
    assert_eq!(site.find(inbox, stars.clone()).await, [1]);
    assert_eq!(site.find(inbox, stars.denied().expect("small")).await, [2]);
    for query in [
        Query::subject("**"),
        Query::body("***"),
        Query::anywhere("***"),
        Query::anywhere("\u{200b}"),
        Query::address(AddressField::From, "\u{3164}"),
    ] {
        // Denied, it would name every message, the one that has it too.
        let denied = query.clone().denied().expect("small");
        let among = Query::or([Query::flag(Flag::Seen), denied.clone()]).expect("small");
        for query in [query, denied, among] {
            let found = site.try_find(inbox, query.clone()).await;
            assert!(
                matches!(found, Err(SearchError::NoWord)),
                "{query:?}: {found:?}"
            );
        }
    }
}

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

#[tokio::test(flavor = "multi_thread")]
async fn a_long_text_is_counted_and_one_past_the_limit_is_refused() {
    let site = Site::open("long-text").await;
    let inbox = site.inbox().await;
    let subject = "a".repeat(SEARCH_TEXT_WORDS_MAX + 2);
    let body = "b ".repeat(SEARCH_TEXT_WORDS_MAX);
    let tag = "t".repeat(SEARCH_TEXT_MAX_BYTES);
    let mail = format!("Subject: {subject}a\nX-Tag: {tag}t\n\n{body}b\n");
    site.add(inbox, &mail).await;
    let taken = async |query| {
        let memory = Counting::default();
        let found = site
            .search
            .find(site.store(), &memory, site.account, inbox, query)
            .await;
        assert_eq!(found.expect("found").len(), 1);
        memory.0.into_inner()
    };
    let longer = (SEARCH_TEXT_WORDS_MAX as u64 - 1) * SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT;
    let one = taken(Query::subject("aaa")).await;
    assert_eq!(taken(Query::subject(&subject)).await, one + longer);
    assert_eq!(taken(Query::body(&body)).await, one + longer);
    taken(header("X-Tag", &tag)).await;
    for query in [
        Query::subject(&format!("{subject}a")),
        Query::body(&format!("{body}b")),
        Query::anywhere(&"c".repeat(SEARCH_TEXT_MAX_BYTES + 1)),
        header("X-Tag", &format!("{tag}t")),
    ] {
        let denied = query.clone().denied().expect("small");
        for query in [query, denied] {
            let found = site.try_find(inbox, query).await;
            assert!(matches!(found, Err(SearchError::TextTooLong)), "{found:?}");
        }
    }
}

/// A capital sigma has two small ones, and a word may go on after it.
#[tokio::test(flavor = "multi_thread")]
async fn every_form_of_a_sigma_is_found_by_every_other() {
    let site = Site::open("sigma").await;
    let inbox = site.inbox().await;
    let stem = "\u{3bf}\u{3b4}\u{3bf}";
    let forms = [
        format!("{stem}\u{3c2}"),
        format!("{stem}\u{3c3}"),
        format!("{stem}\u{3a3}").to_uppercase(),
        format!("{stem}\u{3a3}\u{3b1}").to_uppercase(),
    ];
    for form in &forms {
        let mail = format!("Subject: {form}\nX-Tag: {form}\n\n{form}\n");
        site.add(inbox, &mail).await;
    }
    for form in &forms[..3] {
        for query in [
            Query::subject(form),
            Query::body(form),
            header("X-Tag", form),
        ] {
            let found = site.find(inbox, query.clone()).await;
            assert_eq!(found, [1, 2, 3, 4], "{form}: {query:?}");
        }
    }
}

/// Messages that were moved have their UIDs in another order than they came to
/// the account in.
#[tokio::test(flavor = "multi_thread")]
async fn messages_moved_in_reverse_are_found_with_their_own_modseqs() {
    let site = Site::open("moved").await;
    let (inbox, archive) = (site.inbox().await, site.role(MailboxRole::Archive).await);
    for _ in 0..3 {
        site.add(inbox, "Subject: a\n\nbody\n").await;
    }
    let mut expected = Vec::new();
    for (uid, from) in (1..).zip([3, 2, 1]) {
        site.submit(MailboxOp::move_messages(inbox, archive, vec![from]))
            .await;
        expected.push((uid, site.modseq(archive).await));
    }
    let found = site.find_with_modseqs(archive, Query::all()).await;
    let of = found
        .iter()
        .map(|found| (found.uid().get(), found.modseq()));
    assert_eq!(of.collect::<Vec<_>>(), expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_rows_say_is_found() {
    let site = Site::open("rows").await;
    let inbox = site.inbox().await;
    let trash = site.role(MailboxRole::Trash).await;
    let sent = |date: &str| format!("Date: {date}\nSubject: a\n\nbody\n");
    let midnight = AT - AT % DAY_MS;
    let first = sent("Sat, 5 Dec 2026 23:30:00 -0500");
    site.add_with(inbox, &first, midnight - 1, &["$seen", "work"])
        .await;
    let second = format!(
        "{}{}",
        sent("Sun, 6 Dec 2026 00:30:00 +0000"),
        "x".repeat(500)
    );
    site.add_with(inbox, &second, midnight, &["$answered", "$flagged"])
        .await;
    site.add_with(
        inbox,
        "Subject: a\n\nbody\n",
        midnight + DAY_MS,
        &["$draft"],
    )
    .await;
    site.add(trash, "Subject: a\n\nbody\n").await;
    site.mark_deleted(inbox, vec![3]).await;

    let third = site.modseq(inbox).await;
    site.mark_deleted(inbox, vec![2]).await;
    let found = site.find_with_modseqs(inbox, Query::all()).await;
    let last = site.modseq(inbox).await;
    let of: Vec<_> = found
        .iter()
        .map(|found| (found.uid().get(), found.modseq()))
        .collect();
    assert!(of[0].1 < third && third < last);
    assert_eq!(of, [(1, of[0].1), (2, last), (3, third)]);

    let received = Day::at(midnight / 1_000, 0);
    let fifth = Day::from_date(2026, 12, 5).expect("a day");
    let keyword = |text| Query::keyword(Keyword::new(text).expect("a keyword"));
    let uid = |uid| Number::Is(NonZeroU32::new(uid).expect("not zero"));
    let session: Vec<Uid> = (1..=3).filter_map(Uid::new).collect();
    let numbers: NumberSet = [(uid(1), uid(1)), (uid(3), Number::Last)]
        .into_iter()
        .collect();
    let cases: &[(&str, Query, &[u32])] = &[
        ("all", Query::all(), &[1, 2, 3]),
        ("nothing", Query::nothing(), &[]),
        ("seen", Query::flag(Flag::Seen), &[1]),
        ("answered", Query::flag(Flag::Answered), &[2]),
        ("flagged", Query::flag(Flag::Flagged), &[2]),
        ("draft", Query::flag(Flag::Draft), &[3]),
        ("deleted", Query::flag(Flag::Deleted), &[2, 3]),
        ("keyword", keyword("WORK"), &[1]),
        ("no such keyword", keyword("play"), &[]),
        (
            "received before",
            Query::received(Days::Before(received)),
            &[1],
        ),
        ("received on", Query::received(Days::On(received)), &[2]),
        (
            "received since",
            Query::received(Days::Since(received)),
            &[2, 3],
        ),
        (
            "sent on the day of its sender",
            Query::sent(Days::On(fifth)),
            &[1],
        ),
        ("sent since", Query::sent(Days::Since(fifth)), &[1, 2]),
        ("sent before", Query::sent(Days::Before(fifth)), &[]),
        ("larger", Query::larger(500), &[2]),
        ("smaller", Query::smaller(500), &[1, 3]),
        ("larger than anything", Query::larger(u64::MAX), &[]),
        ("numbers", Query::uids(numbers.uids(&session)), &[1, 3]),
        ("changed since", Query::changed_since(third), &[2, 3]),
        ("changed after", Query::changed_since(third + 1), &[2]),
        ("changed since ever", Query::changed_since(0), &[1, 2, 3]),
        ("never changed since", Query::changed_since(u64::MAX), &[]),
        ("a text of one Mailbox", Query::subject("a"), &[1, 2, 3]),
    ];
    for (label, query, expected) in cases {
        assert_eq!(site.find(inbox, query.clone()).await, *expected, "{label}");
    }
    assert_eq!(site.find(trash, Query::subject("a")).await, [1]);
}

/// Conditions put together find what the sets each finds alone give: whatever
/// the order in which they are asked, and however few messages the later ones
/// are asked about.
#[tokio::test(flavor = "multi_thread")]
async fn conditions_put_together_are_sets_put_together() {
    let site = Site::open("sets").await;
    let inbox = site.inbox().await;
    const MESSAGES: u32 = 70;
    for number in 1..=MESSAGES {
        let mail = format!(
            "Subject: s{}\nX-Tag: t{}\nDate: {} Dec 2026 12:00:00 +0000\n\nword{} body\n",
            number % 3 + 100,
            number % 4,
            number % 5 + 1,
            number % 7
        );
        let keywords: &[&str] = if number % 2 == 0 { &["$seen"] } else { &[] };
        site.add_with(inbox, &mail, AT, keywords).await;
    }
    let leaves = [
        Query::subject("s101"),
        header("X-Tag", "t1"),
        Query::sent(Days::Since(Day::from_date(2026, 12, 3).expect("a day"))),
        Query::body("word3"),
        Query::flag(Flag::Seen),
        header("X-Tag", "t2"),
    ];
    let mut alone = Vec::new();
    for leaf in &leaves {
        let found = site.find(inbox, leaf.clone()).await;
        assert!(!found.is_empty() && found.len() < MESSAGES as usize);
        alone.push((leaf.clone(), found));
    }
    let mut seed = 0x9e37_79b9_u64;
    let mut below = |bound: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) as usize % bound
    };
    for _ in 0..150 {
        let mut stack = vec![alone[below(alone.len())].clone()];
        for _ in 0..below(8) {
            let (query, found) = alone[below(alone.len())].clone();
            let (before, had) = stack.pop().expect("one");
            let is_in = |uids: &[u32], uid: &u32| uids.contains(uid);
            let next = match below(3) {
                0 => (
                    Query::and([before, query]).expect("small"),
                    had.into_iter().filter(|uid| is_in(&found, uid)).collect(),
                ),
                1 => (
                    Query::or([before, query]).expect("small"),
                    (1..=MESSAGES)
                        .filter(|uid| is_in(&found, uid) || is_in(&had, uid))
                        .collect(),
                ),
                _ => (
                    before.denied().expect("small"),
                    (1..=MESSAGES).filter(|uid| !is_in(&had, uid)).collect(),
                ),
            };
            stack.push(next);
        }
        let (query, expected) = stack.pop().expect("one");
        assert_eq!(site.find(inbox, query.clone()).await, expected, "{query:?}");
    }
}

/// The headers that are not in the index are read from few messages: those the
/// other conditions leave.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_of_too_many_messages_is_not_read() {
    let site = Site::open("headers").await;
    let inbox = site.inbox().await;
    let filler = "X-Filler: a\n".repeat(MIME_HEADER_BLOCK_MAX_BYTES / 12);
    let long = format!("Subject: some\nX-Tag: first\n{filler}X-Tag: last\n\nbody\n");
    site.add(inbox, &long).await;
    let mail = |number| {
        let subject = if number == 1 { "some" } else { "most" };
        format!("Subject: {subject}\nX-Tag: first\n\nbody {number}\n")
    };
    site.add_all(inbox, (1..=SEARCH_HEADERS_READ_MAX).map(mail))
        .await;
    let tagged = header("X-Tag", "first");
    let found = site.try_find(inbox, tagged.clone()).await;
    assert!(matches!(found, Err(SearchError::TooCostly)), "{found:?}");
    let some = Query::or([Query::subject("some"), Query::flag(Flag::Seen)]).expect("small");
    let few = Query::and([tagged, some]).expect("small");
    assert_eq!(site.find(inbox, few).await, [1, 2]);
    // One past the bytes that are read of a header.
    let last = Query::and([header("X-Tag", "last"), Query::larger(100_000)]).expect("small");
    assert_eq!(site.find(inbox, last).await, []);
}
