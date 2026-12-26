//! The messages of an export: a tree of files, a Maildir or an mbox.
//!
//! Why one is not read is told in a few words of this program, never with a name.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tabellarius_types::limits::MESSAGE_SIZE_MAX_DEFAULT_BYTES;

/// The messages no score comes from, by why.
pub type Failures = BTreeMap<&'static str, usize>;

pub fn fails(failures: &mut Failures, why: &'static str) {
    *failures.entry(why).or_default() += 1;
}

const UNREADABLE: &str = "a file that cannot be read";

/// Where a message is.
#[derive(Clone)]
pub struct Place {
    file: Arc<PathBuf>,
    /// Its bytes in an mbox; none when the file is the message.
    of_mbox: Option<Range<u64>>,
}

/// The messages at `root`, a file or a directory, in an order that is always the same.
pub fn places(root: &Path, failures: &mut Failures) -> Vec<Place> {
    let mut found = Vec::new();
    for file in files(root, failures) {
        let file = Arc::new(file);
        match messages_of_mbox(&file) {
            Err(_) => fails(failures, UNREADABLE),
            Ok(None) => found.push(Place {
                file,
                of_mbox: None,
            }),
            Ok(Some(messages)) => found.extend(messages.into_iter().map(|range| Place {
                file: Arc::clone(&file),
                of_mbox: Some(range),
            })),
        }
    }
    found
}

/// Whether `file` is one that a program keeps beside the mail: the index of
/// Thunderbird, or what the Finder of a Mac writes in each folder.
fn is_of_a_program(file: &Path) -> bool {
    file.extension().is_some_and(|it| it == "msf") || file.ends_with(".DS_Store")
}

/// The files at `root` and below it, but for those of programs. Of a Maildir only the
/// messages: the other files are those of its server.
fn files(root: &Path, failures: &mut Failures) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_owned()];
    }
    let mut found = Vec::new();
    let mut left = vec![root.to_owned()];
    while let Some(directory) = left.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            fails(failures, "a directory that cannot be read");
            continue;
        };
        let is_maildir = ["cur", "new"]
            .iter()
            .all(|name| directory.join(name).is_dir());
        for entry in entries {
            let kind = entry.and_then(|entry| Ok((entry.file_type()?, entry.path())));
            match kind {
                Err(_) => fails(failures, UNREADABLE),
                Ok((kind, path)) if kind.is_dir() => {
                    if !(is_maildir && path.ends_with("tmp")) {
                        left.push(path);
                    }
                }
                Ok((kind, path)) if kind.is_file() && !is_maildir => {
                    if !is_of_a_program(&path) {
                        found.push(path);
                    }
                }
                // A link may lead out of what the owner chose.
                Ok(_) => {}
            }
        }
    }
    found.sort();
    found
}

/// Whether `line` starts a header field.
fn is_field(line: &[u8]) -> bool {
    let name = line.iter().position(|&byte| byte == b':');
    name.is_some_and(|end| end > 0 && line[..end].iter().all(u8::is_ascii_graphic))
}

/// Where the messages of `file` are, when it is an mbox. A line that starts with
/// `From ` begins one after an empty line and before a header field: some programs
/// leave such a line of a text as it is.
fn messages_of_mbox(file: &Path) -> io::Result<Option<Vec<Range<u64>>>> {
    /// A longer line is read in pieces.
    const PIECE_MAX_BYTES: u64 = 64 * 1024;
    let mut file = BufReader::with_capacity(1024 * 1024, File::open(file)?);
    if !file.fill_buf()?.starts_with(b"From ") {
        return Ok(None);
    }
    let mut messages: Vec<Range<u64>> = Vec::new();
    let mut piece = Vec::new();
    let mut at = 0;
    let (mut is_line_start, mut is_after_empty) = (true, true);
    // Where a line that may begin a message starts, and where it ends.
    let mut begins: Option<(u64, u64)> = None;
    loop {
        piece.clear();
        (&mut file)
            .take(PIECE_MAX_BYTES)
            .read_until(b'\n', &mut piece)?;
        if piece.is_empty() {
            break;
        }
        let end = at + piece.len() as u64;
        let ends_line = piece.ends_with(b"\n");
        if is_line_start {
            if let Some((from, header)) = begins.take()
                && is_field(&piece)
            {
                if let Some(last) = messages.last_mut() {
                    last.end = from;
                }
                messages.push(header..header);
            }
            if is_after_empty && ends_line && piece.starts_with(b"From ") {
                begins = Some((at, end));
            }
            is_after_empty = piece.trim_ascii().is_empty();
        }
        is_line_start = ends_line;
        at = end;
    }
    if let Some(last) = messages.last_mut() {
        last.end = at;
    }
    Ok(Some(messages))
}

/// The bytes of the message at `place` as a server has them, or why there are none.
pub fn read(place: &Place) -> Result<Vec<u8>, &'static str> {
    let unreadable = |_| UNREADABLE;
    let mut file = File::open(&*place.file).map_err(unreadable)?;
    let mut bytes = Vec::new();
    let most = MESSAGE_SIZE_MAX_DEFAULT_BYTES as u64 + 1;
    let length = match &place.of_mbox {
        Some(range) => {
            file.seek(SeekFrom::Start(range.start))
                .map_err(unreadable)?;
            range.end - range.start
        }
        None => u64::MAX,
    };
    file.take(length.min(most))
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.is_empty() {
        return Err("an empty file");
    }
    if bytes.len() as u64 == most {
        return Err("longer than this server takes");
    }
    /// How a file starts that gzip, bzip2 or zstd made of a message.
    const PACKED: [&[u8]; 3] = [b"\x1f\x8b", b"BZh", b"\x28\xb5\x2f\xfd"];
    if PACKED.iter().any(|start| bytes.starts_with(start)) {
        return Err("a compressed file");
    }
    if !is_field(bytes.split(|&byte| byte == b'\n').next().unwrap_or(&[])) {
        return Err("a file that is no message");
    }
    if is_deleted(&bytes) {
        return Err("deleted, and still in the file of Thunderbird");
    }
    Ok(as_received(&bytes, place.of_mbox.is_some()))
}

/// Whether Thunderbird marked the message as gone: it stays in the file until the
/// folder is compacted.
fn is_deleted(bytes: &[u8]) -> bool {
    const GONE: u32 = 0x0008;
    let mut header = bytes
        .split(|&byte| byte == b'\n')
        .take_while(|line| !line.trim_ascii().is_empty());
    let status = header.find_map(|line| line.strip_prefix(b"X-Mozilla-Status:"));
    let status = status.and_then(|value| std::str::from_utf8(value.trim_ascii()).ok());
    let status = status.and_then(|value| u32::from_str_radix(value, 16).ok());
    status.is_some_and(|status| status & GONE != 0)
}

/// `bytes` with the line ends of SMTP, which files do not keep, and without the `>` an
/// mbox puts before `From `.
fn as_received(bytes: &[u8], is_of_mbox: bool) -> Vec<u8> {
    let mut received = Vec::with_capacity(bytes.len() + bytes.len() / 32);
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        let quotes = line.iter().take_while(|&&byte| byte == b'>').count();
        let is_quoted = is_of_mbox && quotes > 0 && line[quotes..].starts_with(b"From ");
        let line = &line[usize::from(is_quoted)..];
        match line.strip_suffix(b"\n") {
            Some(text) => {
                received.extend_from_slice(text.strip_suffix(b"\r").unwrap_or(text));
                received.extend_from_slice(b"\r\n");
            }
            None => received.extend_from_slice(line),
        }
    }
    received
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(name: &str, bytes: &[u8]) -> Vec<Result<String, &'static str>> {
        let file = format!("tabellarius-mailbox-{}-{name}", std::process::id());
        let file = std::env::temp_dir().join(file);
        fs::write(&file, bytes).expect("written");
        let mut failures = Failures::new();
        let places = places(&file, &mut failures);
        let read = places.iter().map(read);
        let text = |bytes| String::from_utf8(bytes).expect("a text");
        let read = read.map(|bytes| bytes.map(text)).collect();
        let _ = fs::remove_file(&file);
        assert!(failures.is_empty());
        read
    }

    #[test]
    fn an_mbox_is_split_where_its_messages_begin() {
        let mbox = "From - Mon Dec 07 2026\nX-Mozilla-Status: 0001\nSubject: one\n\n\
                    Hello\n\nFrom here on it is a text\n>From me\n>>From you\n\n\
                    From a@b Tue Dec 08 2026\r\nSubject: two\r\n\r\nFrom: no\r\n\r\n\
                    From - Wed Dec 09 2026\nX-Mozilla-Status: 0009\nSubject: gone\n\nHello\n";
        let one = "X-Mozilla-Status: 0001\r\nSubject: one\r\n\r\n\
                   Hello\r\n\r\nFrom here on it is a text\r\nFrom me\r\n>From you\r\n\r\n";
        let two = "Subject: two\r\n\r\nFrom: no\r\n\r\n";
        assert_eq!(
            read_all("split", mbox.as_bytes()),
            [
                Ok(one.to_owned()),
                Ok(two.to_owned()),
                Err("deleted, and still in the file of Thunderbird")
            ]
        );
    }

    #[test]
    fn a_line_longer_than_a_piece_begins_no_message() {
        let long = "x".repeat(200_000);
        let mbox = format!("From a\nSubject: one\n\n{long}From b\n\nFrom c\nSubject: two\n\nHello");
        let read = read_all("long", mbox.as_bytes());
        assert_eq!(read.len(), 2);
        assert_eq!(read[1].as_deref(), Ok("Subject: two\r\n\r\nHello"));
    }

    #[test]
    fn what_is_no_message_is_told() {
        for (bytes, why) in [
            (&b""[..], "an empty file"),
            (b"\x1f\x8b\x08", "a compressed file"),
            (b"version=\"9\"\nlogging: no", "a file that is no message"),
        ] {
            assert_eq!(read_all("no", bytes), [Err(why)]);
        }
        let place = b"Subject: a\n\n>From me\n";
        assert_eq!(
            read_all("file", place),
            [Ok("Subject: a\r\n\r\n>From me\r\n".to_owned())]
        );
    }
}
