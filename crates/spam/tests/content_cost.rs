//! What the texts of a message cost a spam layer, in time and in memory. Ignored:
//! `docs/testing.md` says how to run it and what it gave. Each message has a
//! process of its own.

#![forbid(unsafe_code)]

#[path = "../../mime/tests/support/looks.rs"]
mod looks;
#[path = "../../mime/tests/support/memory.rs"]
mod memory;
#[path = "../../mime/tests/support/pages.rs"]
mod pages;
#[path = "../../mime/tests/support/processor.rs"]
mod processor;

use std::env;
use std::process::Command;
use std::time::Duration;

use looks::Looks;
use memory::peak_of;
use pages::{SHAPES, filled, numbered};
use processor::processor_time;
use tabellarius_spam::content::Content;
use tabellarius_types::limits::{
    SPAM_CONTENT_MAX_BYTES, SPAM_TEXT_PASSED_MAX_BYTES, SPAM_TEXT_SOURCE_MAX_BYTES,
    SPAM_TEXT_SOURCE_MIN_BYTES, spam_text_memory_bytes,
};

/// The most it may take of a processor.
const TIME: Duration = Duration::from_secs(1);

/// The longest that reading may go on without asking whether to stop. The parser of
/// pages reads a tag at once, however long, and the decoder of a charset a page.
const STRETCH: Duration = Duration::from_millis(50);

/// How many times each message is measured: the shortest time counts, and the
/// most memory.
const RUNS: usize = 3;

/// What the measure of the system may add to that of the code: it counts whole
/// pages, and the stack.
const SLACK: usize = 256 * 1024;

/// The sizes of the texts: the most that is read, then less, as when there is
/// not the memory, down to the least, and a short message.
const SIZES: [usize; 8] = [
    SPAM_TEXT_SOURCE_MAX_BYTES,
    SPAM_TEXT_SOURCE_MAX_BYTES / 2,
    SPAM_TEXT_SOURCE_MAX_BYTES / 4,
    SPAM_TEXT_SOURCE_MAX_BYTES / 8,
    SPAM_TEXT_SOURCE_MAX_BYTES / 16,
    SPAM_TEXT_SOURCE_MAX_BYTES / 32,
    SPAM_TEXT_SOURCE_MIN_BYTES,
    SPAM_TEXT_SOURCE_MIN_BYTES / 4,
];

/// A smaller message is made of its size, and is also the start of one of this
/// size: when there is not the memory, the start of a page is what is read.
const CUT_FROM: usize = SPAM_TEXT_SOURCE_MAX_BYTES / 4;

fn typed(kind: &str, text: &str) -> Vec<u8> {
    format!("Content-Type: text/{kind}; charset=utf-8\r\n\r\n{text}").into_bytes()
}

type Shape = (&'static str, fn(usize) -> Vec<u8>);

/// The messages that cost the reading of the filter the most, beside those that
/// cost the page itself.
const MESSAGES: &[Shape] = &[
    ("links that all differ", |size| {
        let link = |at| format!("<a href=//h{at}.example/{at}>w{at} b{at}</a> ");
        typed("html", &numbered("", size, link))
    }),
    ("links that lead to one place", |size| {
        let start = format!("<a href='//h.example/{}'>", "a".repeat(size / 4));
        typed("html", &numbered(&start, size, |at| format!("<p>w{at}")))
    }),
    ("links below a base", |size| {
        let start = format!(
            "<base href=//h.example/{}/>",
            "a".repeat(size.min(4_096) / 2)
        );
        let link = |at| format!("<a href=../{at}>a</a>");
        typed("html", &numbered(&start, size, link))
    }),
    ("links below a base with a long user", |size| {
        let start = format!("<base href='http://{}@h.example/'>", "a".repeat(size / 2));
        typed("html", &filled(&start, "<a href/>", size))
    }),
    ("links in a drawing below such a base", |size| {
        let start = format!(
            "<base href='http://{}@h.example/'><svg>",
            "a".repeat(size / 2)
        );
        typed("html", &filled(&start, "<a href/>", size))
    }),
    ("forms and links in drawings", |size| {
        typed(
            "html",
            &filled(
                "",
                "<form action=//a.example><svg><a href=//b.example></svg></form>",
                size,
            ),
        )
    }),
    ("a text after a comment", |size| {
        // Beyond what is read, as much as is passed over.
        let is_most = size == SPAM_TEXT_SOURCE_MAX_BYTES;
        let past = if is_most {
            SPAM_TEXT_PASSED_MAX_BYTES - size
        } else {
            0
        };
        let comment = format!("<!--{}-->", "- ".repeat((past + size / 2) / 2));
        typed("html", &filled(&comment, "<p>a", past + size))
    }),
    ("short comments in a text", |size| {
        typed("html", &filled("", "a<!-- -->b<!---->", size))
    }),
    ("a text in Chinese", |size| {
        let word = |at: usize| {
            let letter = |at: usize| char::from_u32(0x4e00 + (at % 20_000) as u32).unwrap_or('a');
            [letter(at), letter(at / 7)].iter().collect()
        };
        let shown = numbered("<p>", size / 2, word);
        let hidden = |at: usize| word(at * 3 + 1);
        typed(
            "html",
            &numbered(&format!("{shown}<p hidden>"), size, hidden),
        )
    }),
    ("lines of a header", |size| {
        typed("html", &filled("", "<p>a: b<p>c", size))
    }),
    ("pictures that all differ", |size| {
        let picture = |at| format!("<img src=//h{at}.example/{at} width={at}>");
        typed("html", &numbered("", size, picture))
    }),
    ("words that all differ, hidden after shown", |size| {
        let shown = numbered("<p>", size / 2, |at| format!("a{at} "));
        let page = numbered(&format!("{shown}<p hidden>"), size, |at| format!("b{at} "));
        typed("html", &page)
    }),
    ("a plain text of words that all differ", |size| {
        typed("plain", &numbered("", size, |at| format!("{at:x} ")))
    }),
    ("a plain text of addresses", |size| {
        typed(
            "plain",
            &numbered("", size, |at| format!("www.a{at}.example ")),
        )
    }),
    ("a plain text of the start of an address", |size| {
        typed("plain", &filled("", "www.www.http:/", size))
    }),
    ("a plain text of brackets after an address", |size| {
        typed("plain", &filled("http://h.example/", ")]}", size))
    }),
    ("a plain text of one word", |size| {
        typed("plain", &filled("", "abcdefgh", size))
    }),
    ("a text that takes three times its bytes", |size| {
        let start = b"Content-Type: text/html; charset=windows-1252\r\n\r\n".to_vec();
        [start, b"\x80".repeat(size)].concat()
    }),
    ("a page of many parts", |size| {
        let part = "--b\r\nContent-Type: text/html\r\n\r\n";
        let count = 900;
        let page = filled("", "<p>a ", size / count);
        let parts = format!("{part}{page}\r\n").repeat(count);
        format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n{parts}--b--\r\n").into_bytes()
    }),
];

type Mail = Box<dyn Fn(usize) -> Vec<Vec<u8>>>;

/// Every message by its name.
fn messages() -> impl Iterator<Item = (&'static str, Mail)> {
    let of_pages = SHAPES.iter().map(|&(name, page)| {
        let mail = move |size: usize| {
            let whole = page(size);
            let longer = page(size.max(CUT_FROM));
            let start = &longer[..longer.floor_char_boundary(size)];
            vec![typed("html", &whole), typed("html", start)]
        };
        (name, Box::new(mail) as Mail)
    });
    let own = MESSAGES
        .iter()
        .map(|&(name, mail)| (name, Box::new(move |size| vec![mail(size)]) as Mail));
    of_pages.chain(own)
}

/// Reads the message, prints its line of the table and checks its cost.
fn measure(name: &str, mail: &Mail, size: usize) {
    let (mut time, mut without_a_look) = (Duration::ZERO, Duration::ZERO);
    let (mut most, mut kept) = (0, 0);
    for bytes in mail(size) {
        let message = tabellarius_mime::read(&bytes);
        let (mut shortest, mut longest) = (Duration::MAX, Duration::MAX);
        for _ in 0..RUNS {
            let start = processor_time();
            let (content, peak) = peak_of(|| Content::of(&message, &bytes));
            shortest = shortest.min(processor_time() - start);
            let looks = Looks::new();
            let whole = Content::of_while(&message, &bytes, &mut || looks.go_on());
            longest = longest.min(looks.longest());
            assert!(whole.is_some());
            most = most.max(peak);
            kept = kept.max(content.memory());
        }
        time = time.max(shortest);
        without_a_look = without_a_look.max(longest);
    }
    println!(
        "\n| {name} | {} | {:.1} | {:.1} | {:.2} | {:.1} | {:.2} |",
        size / 1024,
        time.as_secs_f64() * 1e3,
        without_a_look.as_secs_f64() * 1e3,
        most as f64 / 1e6,
        most as f64 / size as f64,
        kept as f64 / 1e6,
    );
    assert!(time <= TIME, "{time:?}");
    let is_soon = without_a_look <= STRETCH;
    assert!(is_soon, "{without_a_look:?} without a look");
    assert!(most <= spam_text_memory_bytes(size) + SLACK, "{most} bytes");
    assert!(kept <= SPAM_CONTENT_MAX_BYTES, "{kept} bytes are kept");
}

/// Names the message a process started by the test reads, and its size.
const MESSAGE: &str = "TABELLARIUS_CONTENT_COST_MESSAGE";
const SIZE: &str = "TABELLARIUS_CONTENT_COST_SIZE";

#[test]
#[ignore = "measures a release build, on a machine that does nothing else"]
fn reading_the_texts_costs_no_more_than_is_borrowed() {
    if let (Ok(wanted), Ok(size)) = (env::var(MESSAGE), env::var(SIZE)) {
        let mut all = messages();
        let (name, mail) = all.find(|(name, _)| *name == wanted).expect("one of them");
        return measure(name, &mail, size.parse().expect("a size"));
    }
    println!("| message | KiB | ms | without a look, ms | memory, MB | per byte | kept, MB |");
    println!("| --- | --- | --- | --- | --- | --- | --- |");
    let mut failures = Vec::new();
    for (name, _) in messages() {
        for size in SIZES {
            let output = Command::new(env::current_exe().expect("this test"))
                .args(["--ignored", "--exact", "--nocapture"])
                .arg("reading_the_texts_costs_no_more_than_is_borrowed")
                .env(MESSAGE, name)
                .env(SIZE, size.to_string())
                .envs(memory::GIVE_BACK)
                .output()
                .expect("the test starts again");
            let printed = String::from_utf8_lossy(&output.stdout);
            printed
                .lines()
                .filter(|line| line.starts_with('|'))
                .for_each(|line| println!("{line}"));
            if !output.status.success() {
                let error = String::from_utf8_lossy(&output.stderr).into_owned();
                failures.push((name, size, error));
            }
        }
    }
    assert!(failures.is_empty(), "too much for: {failures:#?}");
}
