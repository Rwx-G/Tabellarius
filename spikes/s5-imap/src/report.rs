//! `s5-imap report LOG`: a per-client summary of the command log, shaped
//! after the questions of RUNBOOK.md. It prints counts, mailbox names and
//! unparsed command lines (credentials are never in the log), never
//! message contents or Message-IDs, so its output can go into VERDICT.md.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;

/// A value of the flat JSON objects the log writes.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Str(String),
    Num(i64),
    Bool(bool),
    List(Vec<String>),
}

fn parse_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let code: String = (0..4).filter_map(|_| chars.next()).collect();
                    out.push(char::from_u32(u32::from_str_radix(&code, 16).ok()?).unwrap_or('?'));
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
}

fn parse_line(line: &str) -> Option<HashMap<String, Value>> {
    let mut chars = line.trim().chars().peekable();
    if chars.next()? != '{' {
        return None;
    }
    let mut map = HashMap::new();
    loop {
        match chars.peek()? {
            '}' => return Some(map),
            ',' => {
                chars.next();
            }
            _ => {}
        }
        let key = parse_string(&mut chars)?;
        if chars.next()? != ':' {
            return None;
        }
        let value = match chars.peek()? {
            '"' => Value::Str(parse_string(&mut chars)?),
            '[' => {
                chars.next();
                let mut items = Vec::new();
                while *chars.peek()? != ']' {
                    if *chars.peek()? == ',' {
                        chars.next();
                    }
                    items.push(parse_string(&mut chars)?);
                }
                chars.next();
                Value::List(items)
            }
            't' | 'f' => {
                let word: String =
                    std::iter::from_fn(|| chars.next_if(|c| c.is_ascii_alphabetic())).collect();
                Value::Bool(word == "true")
            }
            _ => {
                let number: String =
                    std::iter::from_fn(|| chars.next_if(|c| c.is_ascii_digit() || *c == '-'))
                        .collect();
                Value::Num(number.parse().ok()?)
            }
        };
        map.insert(key, value);
    }
}

fn text<'a>(record: &'a HashMap<String, Value>, key: &str) -> Option<&'a str> {
    match record.get(key) {
        Some(Value::Str(value)) => Some(value),
        _ => None,
    }
}

fn number(record: &HashMap<String, Value>, key: &str) -> i64 {
    match record.get(key) {
        Some(Value::Num(value)) => *value,
        _ => 0,
    }
}

fn list<'a>(record: &'a HashMap<String, Value>, key: &str) -> &'a [String] {
    match record.get(key) {
        Some(Value::List(values)) => values,
        _ => &[],
    }
}

fn is_junk_keyword(flag: &str) -> bool {
    [
        "$junk", "$notjunk", "junk", "notjunk", "nonjunk", "$nonjunk",
    ]
    .contains(&flag.to_ascii_lowercase().as_str())
}

#[derive(Default)]
struct Client {
    connections: BTreeSet<(i64, i64)>,
    commands: BTreeMap<String, u64>,
    unparsed: BTreeMap<String, u64>,
    unsupported: BTreeMap<String, u64>,
    selects: BTreeMap<String, u64>,
    /// Responses for every message of a Mailbox, with message content.
    whole_content_fetches: BTreeMap<String, u64>,
    /// Responses for every message of a Mailbox, flags and metadata only.
    whole_flags_fetches: BTreeMap<String, u64>,
    /// Per UTC hour: SELECT/EXAMINE, whole content fetches, whole flags
    /// fetches. A resync loop is a count that stays high hour after hour.
    hours: BTreeMap<String, [u64; 3]>,
    junk_keywords: Vec<String>,
    into_junk: Vec<String>,
    out_of_junk: Vec<String>,
    appends: BTreeMap<String, u64>,
    append_duplicates: BTreeMap<String, u64>,
    seen_ids: HashMap<(String, String), u64>,
    flag_removals: BTreeMap<String, u64>,
    expunge_fates: BTreeMap<&'static str, i64>,
    idles: u64,
}

/// `YYYY-MM-DD HH` (UTC) of a millisecond timestamp.
fn hour_of(ms: i64) -> String {
    let hours = ms.div_euclid(3_600_000);
    let (year, month, day) = crate::mime::civil_from_days(hours.div_euclid(24));
    format!("{year:04}-{month:02}-{day:02} {:02}", hours.rem_euclid(24))
}

pub fn summarize(log: &str) -> String {
    let records: Vec<HashMap<String, Value>> = log.lines().filter_map(parse_line).collect();
    // A connection is named by the ID its client sent, whenever it sent it.
    // Connection numbers restart with the server, so the key is the
    // process run and the connection number.
    let key = |record: &HashMap<String, Value>| (number(record, "run"), number(record, "conn"));
    let mut names: HashMap<(i64, i64), String> = HashMap::new();
    for record in &records {
        if let Some(client) = text(record, "client") {
            names.insert(key(record), client.to_owned());
        }
    }
    let mut clients: BTreeMap<String, Client> = BTreeMap::new();
    for record in &records {
        if text(record, "kind") != Some("command") {
            continue;
        }
        let connection = key(record);
        let name = names
            .get(&connection)
            .cloned()
            .unwrap_or_else(|| "(no ID)".to_owned());
        let client = clients.entry(name).or_default();
        client.connections.insert(connection);
        let command = text(record, "cmd").unwrap_or("?").to_owned();
        *client.commands.entry(command.clone()).or_default() += 1;
        let when = number(record, "t").to_string();
        let hour = client
            .hours
            .entry(hour_of(number(record, "t")))
            .or_default();
        match command.as_str() {
            "UNPARSED" => {
                *client
                    .unparsed
                    .entry(text(record, "raw").unwrap_or("").to_owned())
                    .or_default() += 1
            }
            "SELECT" | "EXAMINE" => {
                hour[0] += 1;
                *client
                    .selects
                    .entry(text(record, "target").unwrap_or("?").to_owned())
                    .or_default() += 1;
            }
            "FETCH" | "UID FETCH" => {
                if record.get("whole") == Some(&Value::Bool(true)) {
                    let mailbox = text(record, "mailbox").unwrap_or("?").to_owned();
                    if record.get("content") == Some(&Value::Bool(true)) {
                        hour[1] += 1;
                        *client.whole_content_fetches.entry(mailbox).or_default() += 1;
                    } else {
                        hour[2] += 1;
                        *client.whole_flags_fetches.entry(mailbox).or_default() += 1;
                    }
                }
            }
            "STORE" | "UID STORE" => {
                let flags = list(record, "flags");
                let op = text(record, "op").unwrap_or("");
                if flags.iter().any(|flag| is_junk_keyword(flag)) {
                    client.junk_keywords.push(format!(
                        "t={when} {op} {flags:?} in {}",
                        text(record, "mailbox").unwrap_or("?")
                    ));
                }
                if op == "-FLAGS" {
                    for flag in flags {
                        *client.flag_removals.entry(flag.clone()).or_default() += 1;
                    }
                }
            }
            "COPY" | "UID COPY" | "MOVE" | "UID MOVE" => {
                let line = format!(
                    "t={when} {command} {} -> {}",
                    text(record, "mailbox").unwrap_or("?"),
                    text(record, "target").unwrap_or("?")
                );
                // The source is the selected Mailbox, logged by name; the
                // spike's Junk role Mailbox is named Junk.
                if text(record, "role") == Some("junk") {
                    client.into_junk.push(line);
                } else if text(record, "mailbox").is_some_and(|m| m.eq_ignore_ascii_case("junk")) {
                    client.out_of_junk.push(line);
                }
            }
            "APPEND" => {
                let target = text(record, "target").unwrap_or("?").to_owned();
                *client.appends.entry(target.clone()).or_default() += 1;
                if let Some(id) = text(record, "message_id") {
                    let seen = client
                        .seen_ids
                        .entry((target.clone(), id.to_owned()))
                        .or_default();
                    *seen += 1;
                    if *seen > 1 {
                        *client.append_duplicates.entry(target).or_default() += 1;
                    }
                }
            }
            "IDLE" => client.idles += 1,
            "EXPUNGE" | "UID EXPUNGE" | "CLOSE" | "DELETE" => {
                for fate in ["kept", "to_trash", "destroyed", "draft_superseded"] {
                    *client.expunge_fates.entry(fate).or_default() += number(record, fate);
                }
            }
            _ => {}
        }
        if text(record, "result") == Some("BAD") && command != "UNPARSED" {
            *client.unsupported.entry(command).or_default() += 1;
        }
    }
    let mut out = String::new();
    for (name, client) in &clients {
        let _ = writeln!(out, "## {name}\n");
        let _ = writeln!(out, "- connections: {}", client.connections.len());
        let _ = writeln!(out, "- commands: {:?}", client.commands);
        let _ = writeln!(
            out,
            "- unparsed lines (crate gaps or client bugs): {:?}",
            client.unparsed
        );
        let _ = writeln!(out, "- parsed but refused (BAD): {:?}", client.unsupported);
        let _ = writeln!(out, "- SELECT/EXAMINE per mailbox: {:?}", client.selects);
        let _ = writeln!(
            out,
            "- FETCH answered for every message of a mailbox, with content: {:?}",
            client.whole_content_fetches
        );
        let _ = writeln!(
            out,
            "- FETCH answered for every message of a mailbox, flags only: {:?}",
            client.whole_flags_fetches
        );
        let _ = writeln!(
            out,
            "- per hour (UTC): SELECT/EXAMINE, whole content fetches, whole flags fetches"
        );
        for (hour, [selects, content, flags]) in &client.hours {
            let _ = writeln!(out, "  - {hour}: {selects} {content} {flags}");
        }
        let _ = writeln!(out, "- IDLE commands: {}", client.idles);
        let _ = writeln!(
            out,
            "- APPEND per mailbox: {:?}; repeated Message-ID: {:?}",
            client.appends, client.append_duplicates
        );
        let _ = writeln!(
            out,
            "- flags removed with -FLAGS: {:?}",
            client.flag_removals
        );
        let _ = writeln!(out, "- expunge fates: {:?}", client.expunge_fates);
        let _ = writeln!(
            out,
            "- junk keywords set or cleared ({}):",
            client.junk_keywords.len()
        );
        for line in client.junk_keywords.iter().take(50) {
            let _ = writeln!(out, "  - {line}");
        }
        let _ = writeln!(
            out,
            "- COPY or MOVE into Junk ({}):",
            client.into_junk.len()
        );
        for line in client.into_junk.iter().take(50) {
            let _ = writeln!(out, "  - {line}");
        }
        let _ = writeln!(
            out,
            "- COPY or MOVE out of Junk ({}):",
            client.out_of_junk.len()
        );
        for line in client.out_of_junk.iter().take(50) {
            let _ = writeln!(out, "  - {line}");
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(conn: i64, cmd: &str) -> crate::log::Record {
        let mut record = crate::log::Record::new("command");
        record.num("conn", conn).str("cmd", cmd);
        record
    }

    #[test]
    fn the_report_reads_what_the_log_writes() {
        let mut records = Vec::new();
        let mut id = command(1, "ID");
        id.str("client", "Thunderbird/140");
        records.push(id);
        let mut junk = command(1, "UID STORE");
        junk.str("op", "+FLAGS")
            .strs("flags", &["$Junk"])
            .str("mailbox", "INBOX");
        records.push(junk);
        let mut moved = command(1, "UID MOVE");
        moved
            .str("mailbox", "INBOX")
            .str("target", "Junk")
            .str("role", "junk");
        records.push(moved);
        for _ in 0..2 {
            let mut append = command(1, "APPEND");
            append
                .str("target", "Sent")
                .str("message_id", "<m@example.com>");
            records.push(append);
        }
        let mut whole = command(1, "UID FETCH");
        whole
            .str("mailbox", "INBOX")
            .bool("content", true)
            .bool("whole", true);
        records.push(whole);
        let mut changed = command(1, "UID FETCH");
        changed
            .str("mailbox", "INBOX")
            .bool("content", false)
            .bool("whole", false);
        records.push(changed);
        let mut expunge = command(1, "EXPUNGE");
        expunge
            .num("kept", 1)
            .num("to_trash", 2)
            .num("destroyed", 0)
            .num("draft_superseded", 0);
        records.push(expunge);
        let log: String = records
            .iter()
            .map(|record| format!("{}}}\n", record.json()))
            .collect();
        let report = summarize(&log);
        assert!(report.contains("## Thunderbird/140"));
        assert!(report.contains("junk keywords set or cleared (1)"));
        assert!(report.contains("COPY or MOVE into Junk (1)"));
        assert!(report.contains("COPY or MOVE out of Junk (0)"));
        assert!(
            report.contains(r#"repeated Message-ID: {"Sent": 1}"#),
            "{report}"
        );
        assert!(report.contains(r#"with content: {"INBOX": 1}"#), "{report}");
        assert!(report.contains("flags only: {}"), "{report}");
        assert!(
            report.contains(r#""kept": 1"#) && report.contains(r#""to_trash": 2"#),
            "{report}"
        );
        assert!(report.contains(": 0 1 0"), "{report}");
    }

    #[test]
    fn hours_are_utc_calendar_hours() {
        assert_eq!(hour_of(0), "1970-01-01 00");
        assert_eq!(hour_of(3_600_000 * 25 + 1), "1970-01-02 01");
    }
}
