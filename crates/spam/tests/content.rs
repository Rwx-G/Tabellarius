//! What is read of the texts of a message, on the pages and the messages the
//! tests of `mime` have.

#![forbid(unsafe_code)]

#[path = "support/links.rs"]
mod links;
#[path = "support/content.rs"]
mod support;

use std::fs;
use std::path::PathBuf;

fn files(directory: &str) -> Vec<(String, Vec<u8>)> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../mime/tests")
        .join(directory);
    let entries = fs::read_dir(directory).expect("a directory of `mime`");
    let files: Vec<_> = entries
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_file())
        .map(|path| {
            let name = path.display().to_string();
            (name, fs::read(path).expect("a file"))
        })
        .collect();
    assert!(!files.is_empty());
    files
}

fn typed(page: &[u8]) -> Vec<u8> {
    [&b"Content-Type: text/html; charset=utf-8\r\n\r\n"[..], page].concat()
}

#[test]
fn what_is_read_of_any_message_holds() {
    for directory in ["markup/attacks", "markup/mail"] {
        for (name, page) in files(directory) {
            println!("{name}");
            support::check(&typed(&page));
            for length in (0..page.len()).step_by(page.len() / 16 + 1) {
                support::check(&typed(&page[..length]));
            }
        }
    }
    for (name, mail) in files("fixtures") {
        println!("{name}");
        support::check(&mail);
    }
}

#[test]
fn where_any_address_leads_holds() {
    for text in [
        "https://www.google.com/url?q=https://www.google.com/url?q=//example.org",
        "https://www.google.com/amp/s/",
        "https://urldefense.com/v3/__",
        "https://www.bing.com/ck/a?u=a1%00",
        "//example.org?a=http://%40@[::1]:1/&b=https://",
    ] {
        links::check(text);
    }
}

/// An ordinary newsletter, as `mime` has one.
#[test]
fn a_newsletter_has_nothing_hidden_but_its_start() {
    let page = include_bytes!("../../mime/tests/markup/mail/newsletter.html");
    let content = support::check(&typed(page));
    let hidden = content.hidden;
    assert_eq!((hidden.surely, hidden.maybe, hidden.doubtful), (0, 0, 0));
    assert!((1..150).contains(&hidden.at_the_start), "{hidden:?}");
    assert!(content.text.contains("March is"));
    assert!(!content.links.is_empty() && !content.pictures.is_empty());
}
