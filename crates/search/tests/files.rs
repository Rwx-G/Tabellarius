//! The index holds the words of the mail, and its files show none of them.

#![forbid(unsafe_code)]

mod support;

use std::collections::BTreeMap;
use std::path::Path;

use support::Site;
use tabellarius_query::Query;

/// Every file under `directory` by its name, with its bytes.
fn files(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut directories = vec![directory.to_owned()];
    let mut files = BTreeMap::new();
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).expect("read") {
            let path = entry.expect("read").path();
            if path.is_dir() {
                directories.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read");
                files.insert(path.display().to_string(), bytes);
            }
        }
    }
    files
}

/// No file of `site` shows one of `words`, wherever the index would put them.
/// Its two databases are among those that were looked at, with something in
/// them.
fn assert_none_shows(site: &Site, words: &[&str]) {
    let files = files(&site.root.join("data"));
    for name in ["account.db", "account.db-wal"] {
        let is_filled = |(path, bytes): (&String, &Vec<u8>)| {
            path.ends_with(&format!("/{name}")) && !bytes.is_empty()
        };
        assert!(files.iter().any(is_filled), "no {name}, or it is empty");
    }
    for (path, bytes) in &files {
        for word in words {
            let shows = bytes
                .windows(word.len())
                .any(|part| part.eq_ignore_ascii_case(word.as_bytes()));
            assert!(!shows, "{word} is in {path}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_word_of_a_body_is_found_and_no_file_shows_it() {
    // The index leaves out the letters a word shares with the one before it,
    // which are among the first.
    const FIRST: &str = "elmorath";
    const SECOND: &str = "ustrine";
    let mut site = Site::open("files").await;
    let inbox = site.inbox().await;
    site.add(inbox, &format!("Subject: one\n\nThe k9v{FIRST} is here.\n"))
        .await;
    assert_none_shows(&site, &[FIRST]);
    // It goes from the WAL to the database, and the next one is in the WAL.
    site.restart().await;
    site.add(inbox, &format!("Subject: two\n\nThe w4d{SECOND} too.\n"))
        .await;
    assert_none_shows(&site, &[FIRST, SECOND]);
    for (number, word, whole) in [
        (1, FIRST, format!("k9v{FIRST}")),
        (2, SECOND, format!("w4d{SECOND}")),
    ] {
        assert_eq!(site.find(inbox, Query::body(&whole)).await, [number]);
        assert!(site.has_on_a_page(word).await, "the test sees nothing");
    }
}
