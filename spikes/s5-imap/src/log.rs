//! One JSON line per command, per client, for the owner's client week
//! (RUNBOOK.md) and for the imaptest runs. Written to standard output and,
//! when configured, appended to a file. Credentials never reach the log:
//! LOGIN and AUTHENTICATE are logged without their arguments, and an
//! unparsed line is cut before its first argument when it is one of them.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::store::now_ms;

pub struct Log {
    file: Option<Mutex<File>>,
}

impl Log {
    pub fn new(path: Option<&Path>) -> std::io::Result<Log> {
        let file = match path {
            Some(path) => Some(Mutex::new(
                OpenOptions::new().create(true).append(true).open(path)?,
            )),
            None => None,
        };
        Ok(Log { file })
    }

    pub fn write(&self, record: Record) {
        let mut line = record.0;
        line.push_str("}\n");
        print!("{line}");
        let _ = std::io::stdout().flush();
        if let Some(file) = &self.file
            && let Ok(mut file) = file.lock()
        {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

/// Identifies this process in every record: connection numbers restart
/// at 1 when the server restarts, so `(run, conn)` names a connection.
fn run_id() -> i64 {
    static RUN: OnceLock<i64> = OnceLock::new();
    *RUN.get_or_init(now_ms)
}

/// A JSON object under construction.
pub struct Record(String);

impl Record {
    pub fn new(kind: &str) -> Record {
        let mut record = Record(String::from("{"));
        record.num("t", now_ms());
        record.num("run", run_id());
        record.str("kind", kind);
        record
    }

    #[cfg(test)]
    pub fn json(&self) -> &str {
        &self.0
    }

    fn key(&mut self, key: &str) {
        if !self.0.ends_with('{') {
            self.0.push(',');
        }
        push_json_string(&mut self.0, key);
        self.0.push(':');
    }

    pub fn str(&mut self, key: &str, value: &str) -> &mut Record {
        self.key(key);
        push_json_string(&mut self.0, value);
        self
    }

    pub fn opt_str(&mut self, key: &str, value: Option<&str>) -> &mut Record {
        if let Some(value) = value {
            self.str(key, value);
        }
        self
    }

    pub fn num(&mut self, key: &str, value: impl Into<i64>) -> &mut Record {
        self.key(key);
        self.0.push_str(&value.into().to_string());
        self
    }

    pub fn bool(&mut self, key: &str, value: bool) -> &mut Record {
        self.key(key);
        self.0.push_str(if value { "true" } else { "false" });
        self
    }

    pub fn strs<S: AsRef<str>>(&mut self, key: &str, values: &[S]) -> &mut Record {
        self.key(key);
        self.0.push('[');
        for (index, value) in values.iter().enumerate() {
            if index > 0 {
                self.0.push(',');
            }
            push_json_string(&mut self.0, value.as_ref());
        }
        self.0.push(']');
        self
    }
}

pub fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The first line of an unparsed command, at most 200 bytes, cut after
/// the command name when it carries credentials.
pub fn redact_line(bytes: &[u8]) -> String {
    let line = bytes
        .split(|&byte| byte == b'\n')
        .next()
        .unwrap_or_default();
    let line = String::from_utf8_lossy(line).trim_end().to_owned();
    // Words split on any whitespace, so extra or leading spaces cannot
    // shift the password out of the redacted position; a line missing its
    // tag is caught too.
    let words: Vec<&str> = line.split_whitespace().collect();
    let is_credential = |word: &&str| {
        word.eq_ignore_ascii_case("LOGIN") || word.eq_ignore_ascii_case("AUTHENTICATE")
    };
    if let Some(position) = words.iter().take(2).position(is_credential) {
        return format!("{} <redacted>", words[..=position].join(" "));
    }
    line.chars().take(200).collect()
}

/// Compact form of a sorted UID list: `1:3,7,9:10`.
pub fn compact(uids: &[u32]) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < uids.len() {
        let start = uids[index];
        let mut end = start;
        while index + 1 < uids.len() && uids[index + 1] == end + 1 {
            index += 1;
            end = uids[index];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
        index += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_never_reach_the_log() {
        assert_eq!(
            redact_line(b"a1 LOGIN user secret\r\n"),
            "a1 LOGIN <redacted>"
        );
        assert_eq!(
            redact_line(b"a1 authenticate PLAIN AGZvbwBiYXI=\r\n"),
            "a1 authenticate <redacted>"
        );
        assert_eq!(redact_line(b"a1 XLIST \"\" *\r\n"), "a1 XLIST \"\" *");
    }

    #[test]
    fn odd_spacing_does_not_leak_credentials() {
        for line in [
            &b" a1 LOGIN user secret\r\n"[..],
            b"a1  LOGIN user secret\r\n",
            b"a1\tLOGIN  user  secret\r\n",
            b"LOGIN user secret\r\n",
            b"a1 AUTHENTICATE  PLAIN secret\r\n",
        ] {
            let logged = redact_line(line);
            assert!(!logged.contains("secret"), "{logged}");
            assert!(logged.ends_with("<redacted>"), "{logged}");
        }
    }

    #[test]
    fn compact_ranges() {
        assert_eq!(compact(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
        assert_eq!(compact(&[]), "");
    }

    #[test]
    fn json_strings_are_escaped() {
        let mut record = Record(String::from("{"));
        record.str("k", "a\"b\\c\n");
        assert_eq!(record.0, "{\"k\":\"a\\\"b\\\\c\\n\"");
    }
}
