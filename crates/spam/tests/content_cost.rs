//! What the texts of a message cost a spam layer, in time and in memory. Ignored:
//! `docs/testing.md` says how to run it and what it gave. Each message has a
//! process of its own.

#![forbid(unsafe_code)]

#[path = "../../mime/tests/support/memory.rs"]
mod memory;
#[path = "../../mime/tests/support/pages.rs"]
mod pages;

use std::env;
use std::process::Command;
use std::time::{Duration, Instant};

use memory::peak_of;
use pages::{SHAPES, filled, numbered};
use tabellarius_spam::content::Content;
use tabellarius_types::limits::{
    SPAM_CONTENT_MAX_BYTES, SPAM_TEXT_SOURCE_MAX_BYTES, SPAM_TEXT_SOURCE_MIN_BYTES,
    spam_text_memory_bytes,
};

/// The most it may take, on a machine that does nothing else.
const TIME: Duration = Duration::from_secs(1);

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

/// No page is made smaller: what some start with would not fit. A smaller one is
/// the start of one of this size.
const MADE_MIN: usize = SPAM_TEXT_SOURCE_MAX_BYTES / 4;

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

type Mail = Box<dyn Fn(usize) -> Vec<u8>>;

/// Every message by its name.
fn messages() -> impl Iterator<Item = (&'static str, Mail)> {
    let of_pages = SHAPES.iter().map(|&(name, page)| {
        let mail = move |size: usize| {
            let page = page(size.max(MADE_MIN));
            typed("html", &page[..page.floor_char_boundary(size)])
        };
        (name, Box::new(mail) as Mail)
    });
    let own = MESSAGES
        .iter()
        .map(|&(name, mail)| (name, Box::new(mail) as Mail));
    of_pages.chain(own)
}

/// Reads the message, prints its line of the table and checks its cost.
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn measure(name: &str, mail: &Mail, size: usize) {
    let bytes = mail(size);
    let message = tabellarius_mime::read(&bytes);
    let mut time = Duration::MAX;
    let (mut most, mut kept) = (0, 0);
    for _ in 0..RUNS {
        let start = Instant::now();
        let (content, peak) = peak_of(|| Content::of(&message, &bytes));
        time = time.min(start.elapsed());
        most = most.max(peak);
        kept = kept.max(content.memory());
    }
    println!(
        "\n| {name} | {} | {:.1} | {:.2} | {:.1} | {:.2} |",
        size / 1024,
        time.as_secs_f64() * 1e3,
        most as f64 / 1e6,
        most as f64 / size as f64,
        kept as f64 / 1e6,
    );
    assert!(time <= TIME, "{time:?}");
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
    println!("| message | KiB | ms | memory, MB | per byte | kept, MB |");
    println!("| --- | --- | --- | --- | --- | --- |");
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
