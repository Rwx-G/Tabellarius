//! What it costs to say what the files of a message are, in time and in memory.
//! Ignored: `docs/testing.md` says how to run it and what it gave. Each message
//! is read in a process of its own, which did not make it: what an allocator
//! keeps of the making would hide the memory of the reading.

#![forbid(unsafe_code)]

#[path = "support/files.rs"]
mod files;
#[path = "support/looks.rs"]
mod looks;
#[path = "support/memory.rs"]
mod memory;
#[expect(dead_code, reason = "the tests of the messages use the rest")]
#[path = "support/shapes.rs"]
mod shapes;

use std::env;
use std::fs;
use std::process::{self, Command};
use std::time::{Duration, Instant};

use files::{Zipped, zip_body, zip_end, zipped};
use looks::Looks;
use memory::peak_of;
use tabellarius_mime::{Bodies, Content, Source, examine, read};
use tabellarius_types::limits::{ARCHIVE_ENTRIES_MAX, MESSAGE_SIZE_MAX_DEFAULT_BYTES};

/// The most all the files of one message may take, on a machine that does
/// nothing else.
const TIME: Duration = Duration::from_secs(5);

/// The longest that reading may go on without asking whether to stop, on such a
/// machine: whoever waits for the next file waits for as long.
const STRETCH: Duration = Duration::from_millis(10);

/// How many times the longest stretch is measured. The least counts: what else the
/// machine does only adds to it.
const RUNS: usize = 3;

/// The most memory it may take beside the message, however large that is, and beside the
/// message in it that is encoded, which is held whole.
const MEMORY: usize = 12 << 20;

/// The bytes of a file that fills a message of the default size in base64.
const LARGEST: usize = MESSAGE_SIZE_MAX_DEFAULT_BYTES / 78 * 57 - 1024;

/// `start` followed by `piece` as often as it fits.
fn filled(start: &[u8], piece: &[u8]) -> Vec<u8> {
    let mut file = start.to_vec();
    file.extend(piece.repeat((LARGEST - start.len()) / piece.len()));
    file
}

/// Files as far from each other as the message allows, `ends` times the end of
/// their directory.
fn scattered(count: usize, ends: usize) -> Vec<u8> {
    let file = Zipped {
        content: vec![b'x'; (LARGEST / count).saturating_sub(200)],
        ..zipped("a.txt")
    };
    let (mut bytes, start) = zip_body(&vec![file; count]);
    let size = bytes.len() - start;
    const END: usize = 22;
    for left in (0..ends).rev() {
        let end = zip_end(count, size, start, &vec![0; left * END]);
        bytes.extend_from_slice(&end[..END]);
    }
    bytes
}

/// Every entry of a directory points to the start of the file.
fn all_the_same() -> Vec<u8> {
    let (first, start) = zip_body(&[zipped("a.txt")]);
    let (file, entry) = first.split_at(start);
    let count = ARCHIVE_ENTRIES_MAX;
    let mut bytes = [file, &entry.repeat(count)].concat();
    let end = zip_end(count, bytes.len() - start, start, b"");
    bytes.extend(end);
    bytes
}

type Shape = (&'static str, fn() -> Vec<u8>);

const SHAPES: &[Shape] = &[
    ("a text", || filled(b"", b"an ordinary line of text\n")),
    ("a PDF", || filled(b"%PDF-1.7\n", b"content")),
    ("a zip of 1,000 files", || scattered(1_000, 1)),
    ("a zip of as many files as are read", || {
        scattered(ARCHIVE_ENTRIES_MAX, 1)
    }),
    ("the same with four ends", || {
        scattered(ARCHIVE_ENTRIES_MAX / 5, 4)
    }),
    ("a zip with as many ends as fit", || scattered(1_000, 2_900)),
    ("a zip whose entries are one file", all_the_same),
    ("a zip whose entries are one name of NULs", || {
        files::zip_of_one_header(vec![0; 65_000], 385)
    }),
    ("a zip whose entries are one name of short names", || {
        files::zip_of_one_header(b"a\0".repeat(32_500), 385)
    }),
    ("a tar of names of NULs", || {
        let name = format!("path={}", "\0".repeat(1_000_000));
        let one = files::tar_attributes(&[&name]);
        filled(&files::tar_file("a.txt", b""), &one)
    }),
    ("a RAR 5 of names of NULs", || {
        filled(files::RAR5_START, &files::rar5_file(&vec![0; 2_000_000]))
    }),
    ("a winmail.dat of names of NULs", || {
        let title = files::tnef_attribute(0x0001_8010, &vec![0; 1 << 20]);
        filled(b"\x78\x9f\x3e\x22\0\0", &title)
    }),
    ("a zip whose headers hold each other", || {
        // Each header is in the name of the one before it.
        let mut name = vec![b'/'; 65_000];
        let file = |name: &[u8]| {
            let file = Zipped {
                local_name: name.to_vec(),
                content: Vec::new(),
                ..zipped("")
            };
            let (bytes, start) = zip_body(&[file]);
            bytes.split_at(start).0[..30].to_vec()
        };
        let count = 380;
        for at in (0..count).rev() {
            let header = file(&name[..64_000]);
            name[at * 40..at * 40 + 30].copy_from_slice(&header);
        }
        let header = file(&name);
        let start = header.len() + name.len();
        let (entry, at) = zip_body(&[zipped("")]);
        let entry = &entry[at..];
        let entries = (0..count).flat_map(|at| {
            let place = u32::try_from(30 + at * 40).expect("a short file");
            [&entry[..42], &place.to_le_bytes()].concat()
        });
        let entries: Vec<u8> = entries.collect();
        let end = zip_end(count, entries.len(), start, b"");
        [header, name, entries, end].concat()
    }),
    ("a tar of folders", || {
        let name = format!("path={}", "a/".repeat(500_000));
        let one = files::tar_attributes(&[&name]);
        filled(&files::tar_file("a.txt", b""), &one)
    }),
    ("a RAR 5 of short records", || {
        let file = files::rar5_with_records(&[0; 2_000_000]);
        filled(files::RAR5_START, &file)
    }),
    ("a winmail.dat of long names", || {
        let name = b"a\0".repeat(500_000);
        let units = [&1_u32.to_le_bytes()[..], &[0x1f, 0, 0x07, 0x37, 1, 0, 0, 0]].concat();
        let length = u32::try_from(name.len()).expect("a short name");
        let list = [&units[..], &length.to_le_bytes(), &name].concat();
        filled(
            b"\x78\x9f\x3e\x22\0\0",
            &files::tnef_attribute(0x0006_9005, &list),
        )
    }),
    ("a zip without a directory", || {
        let (bytes, start) = zip_body(&[zipped("a.txt")]);
        filled(b"", &bytes[..start])
    }),
    ("ends of a directory", || {
        filled(b"PK\x03\x04", b"PK\x05\x06")
    }),
    ("a tar of empty files", || {
        // As one a tool wrote, whose first header is that of a file.
        let tar = include_bytes!("files/ustar.tar");
        filled(b"", &tar[..1024])
    }),
    ("a tar that is damaged after its first file", || {
        let tar = include_bytes!("files/ustar.tar");
        filled(&tar[..1024], b"x")
    }),
    ("a RAR 4 of empty files", || {
        filled(files::RAR4_START, &files::rar4_file(b"a.txt", 0, b""))
    }),
    ("a winmail.dat of titles", || {
        let title = files::tnef_attribute(0x0001_8010, b"a.txt\0");
        filled(b"\x78\x9f\x3e\x22\0\0", &title)
    }),
    ("a winmail.dat of messages", || {
        let held = files::tnef_attribute(0x0001_8010, b"a.txt\0").repeat(4_000);
        let held = [b"\x78\x9f\x3e\x22\0\0", &held[..]].concat();
        let one = files::tnef_holding(&held);
        filled(&one, &one[6..])
    }),
    ("a tar of attributes", || {
        let records = vec!["path=a.txt"; 40_000];
        let one = files::tar_attributes(&records);
        filled(&files::tar_file("a.txt", b""), &one)
    }),
    ("an old presentation", || {
        let names = [files::OLD_DOCUMENT, &[("PowerPoint Document", 2)]].concat();
        filled(&files::compound(&names, [0; 16]), b"\xff\x03\x14\0\0\0\x02")
    }),
    ("entries of an old document", || {
        let document = files::compound(files::OLD_DOCUMENT, [0; 16]);
        filled(&document, &document[1024..1152])
    }),
    ("a drawing of names that start as events do", || {
        filled(b"<svg", &[&b" on"[..], &[b'a'; 61]].concat())
    }),
    ("a drawing of blanks and quotes", || {
        filled(b"<svg", b" a='on' a=\"j\"")
    }),
    ("a drawing of references", || filled(b"<svg a='", b"&#x6A;")),
    ("a drawing of tags", || filled(b"<svg>", b"<g>")),
    ("rich text of objects", || filled(b"{\\rtf1", b"\\obj")),
];

/// The message with these files, and the time and the memory to examine them.
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn measure(name: &str, mail: &[u8]) {
    let message = read(mail);
    let mut stretch = Duration::MAX;
    let mut examined = || {
        let start = Instant::now();
        let looks = Looks::new();
        let goes_on = || looks.go_on();
        let mut is_unread = false;
        let parts = message.parts.iter().enumerate();
        let files = parts.filter(|(_, part)| part.content == Content::Leaf);
        for (part, _) in files {
            let mut bodies = Bodies::new(&message, mail);
            let mut file = bodies.file(part, &goes_on).expect("a part");
            let found = examine(&mut file, &["zip"]).expect("not stopped");
            is_unread |= found.is_unread;
        }
        stretch = stretch.min(looks.longest());
        (start.elapsed(), is_unread)
    };
    let ((time, is_unread), memory) = peak_of(&mut examined);
    for _ in 1..RUNS {
        examined();
    }
    println!(
        "\n| {name} | {:.1} | {:.1} | {:.1} | {:.1} | {} |",
        mail.len() as f64 / 1e6,
        time.as_secs_f64() * 1e3,
        stretch.as_secs_f64() * 1e3,
        memory as f64 / 1e6,
        if is_unread { "unread" } else { "read" },
    );
    assert!(time <= TIME, "{time:?}");
    let holds = |part: &tabellarius_mime::Part| match part.source {
        Source::Message => 0,
        Source::DecodedBody(holder) => message.parts[holder].body.len() / 4 * 3,
    };
    let opened = message.parts.iter().map(holds).max().unwrap_or(0);
    assert!(memory <= MEMORY + opened, "{memory} bytes");
    assert!(stretch <= STRETCH, "{stretch:?} without a look");
}

fn encoded(file: &[u8]) -> String {
    let headers = "Content-Type: a/b\nContent-Transfer-Encoding: base64\n\n";
    headers.to_owned() + &shapes::base64(file)
}

fn in_parts() -> Vec<u8> {
    const PARTS: usize = 999;
    let names = vec!["a.txt"; LARGEST / PARTS / 120];
    let part = format!("--b\n{}", encoded(&files::zip_of(&names)));
    let start = "Content-Type: multipart/mixed; boundary=b\n\n";
    (start.to_owned() + &part.repeat(PARTS)).into_bytes()
}

/// A file in a message that is in base64 itself.
fn in_a_message() -> Vec<u8> {
    let inner = encoded(&vec![b'x'; LARGEST / 78 * 57]);
    let headers = "Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n";
    (headers.to_owned() + &shapes::base64(inner.as_bytes())).into_bytes()
}

/// Names the message a process started by the test reads, and where it is.
const SHAPE: &str = "TABELLARIUS_FILE_COST_SHAPE";
const MAIL: &str = "TABELLARIUS_FILE_COST_MAIL";

#[test]
#[ignore = "measures a release build, on a machine that does nothing else"]
fn examining_costs_the_size_of_the_files() {
    if let (Ok(name), Some(path)) = (env::var(SHAPE), env::var_os(MAIL)) {
        return measure(&name, &fs::read(path).expect("the message"));
    }
    let path = env::temp_dir().join(format!("tabellarius-file-cost-{}", process::id()));
    println!("| file | message, MB | time, ms | without a look, ms | memory, MB | whole |");
    println!("| --- | --- | --- | --- | --- | --- |");
    let mut failures = Vec::new();
    let shapes = SHAPES.iter();
    let mails = shapes.map(|(name, shape)| (*name, encoded(&shape()).into_bytes()));
    for (name, mail) in mails.chain([
        ("1,000 parts, a zip in each", in_parts()),
        ("a file in a message in base64", in_a_message()),
    ]) {
        fs::write(&path, mail).expect("the message is written");
        let output = Command::new(env::current_exe().expect("this test"))
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("examining_costs_the_size_of_the_files")
            .env(SHAPE, name)
            .env(MAIL, &path)
            .envs(memory::GIVE_BACK)
            .output()
            .expect("the test starts again");
        let printed = String::from_utf8_lossy(&output.stdout);
        printed
            .lines()
            .filter(|line| line.starts_with('|'))
            .for_each(|line| println!("{line}"));
        if !output.status.success() {
            failures.push((name, String::from_utf8_lossy(&output.stderr).into_owned()));
        }
    }
    fs::remove_file(&path).expect("the message is removed");
    assert!(failures.is_empty(), "too much for: {failures:#?}");
}
