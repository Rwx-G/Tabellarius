//! Hostile MIME through `mail-parser`: each case runs in its own child
//! process under a hard timeout, so a hang, a crash or a memory blow-up is
//! a recorded result and never stops the run.

use crate::json;
use mail_parser::{MessageParser, PartFlags};
use std::{
    io::Write as _,
    os::unix::process::ExitStatusExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// A case is killed past this time.
const TIMEOUT: Duration = Duration::from_secs(60);

/// One hostile input shape and its size.
#[derive(Clone, Copy)]
pub enum Case {
    /// A message whose only part is `message/rfc822` holding the same
    /// message, repeated this many times.
    SelfChain(usize),
    /// `multipart/mixed` whose `message/rfc822` part holds the same message,
    /// same boundary included, repeated this many times.
    SelfMultipart(usize),
    /// A base64 `message/rfc822` part holding the same message, repeated
    /// this many times; each level is a third larger than the one inside.
    SelfBase64(usize),
    /// `multipart/mixed` nested this many levels.
    Nested(usize),
    /// One `multipart/mixed` with this many text parts.
    Wide(usize),
}

/// The self-embedding chains go far past the parser's default depth, so
/// the repetition reaches as far as the parser follows it.
pub const CASES: &[Case] = &[
    Case::SelfChain(4_096),
    Case::SelfMultipart(4_096),
    Case::SelfBase64(24),
    Case::Nested(31),
    Case::Nested(32),
    Case::Nested(33),
    Case::Nested(100),
    Case::Nested(1_000),
    Case::Wide(998),
    Case::Wide(999),
    Case::Wide(1_000),
    Case::Wide(1_001),
    Case::Wide(100_000),
];

impl Case {
    pub fn name(self) -> String {
        match self {
            Case::SelfChain(n) => format!("rfc822-self-chain-{n}"),
            Case::SelfMultipart(n) => format!("rfc822-self-multipart-{n}"),
            Case::SelfBase64(n) => format!("rfc822-self-base64-{n}"),
            Case::Nested(n) => format!("depth-{n}"),
            Case::Wide(n) => format!("width-{n}"),
        }
    }

    fn build(self) -> Vec<u8> {
        match self {
            Case::SelfChain(n) => self_chain(n),
            Case::SelfMultipart(n) => self_multipart(n),
            Case::SelfBase64(n) => self_base64(n),
            Case::Nested(n) => nested(n),
            Case::Wide(n) => wide(n),
        }
    }
}

/// Parser configurations: the crate defaults (`MessageParser::new()`,
/// which is also its `Default`), every limit lifted to see what the parser
/// does on its own, and the guard VERDICT.md recommends for `mime`.
pub const CONFIGS: &[&str] = &["default", "unbounded", "guard"];

/// The guard's limits: nesting depth, parts, transfer-encoded nesting.
const GUARD: Limits = Limits {
    depth: 32,
    parts: 1_000,
    encoded_nesting: 3,
};

struct Limits {
    depth: usize,
    parts: usize,
    encoded_nesting: usize,
}

/// The limits a configuration sets; `None` keeps the crate's own.
fn limits(config: &str) -> Option<Option<Limits>> {
    match config {
        "default" => Some(None),
        "unbounded" => Some(Some(Limits {
            depth: usize::MAX,
            parts: usize::MAX,
            encoded_nesting: usize::MAX,
        })),
        "guard" => Some(Some(GUARD)),
        _ => None,
    }
}

fn parser(limits: Option<&Limits>) -> MessageParser {
    match limits {
        None => MessageParser::new(),
        Some(limits) => MessageParser::new()
            .max_depth(limits.depth)
            .max_parts(limits.parts)
            .max_encoded_nesting(limits.encoded_nesting),
    }
}

fn limits_json(limits: Option<&Limits>) -> String {
    match limits {
        None => "\"crate defaults\"".to_string(),
        Some(limits) => format!(
            "{{\"max_depth\":{},\"max_parts\":{},\"max_encoded_nesting\":{}}}",
            limits.depth, limits.parts, limits.encoded_nesting
        ),
    }
}

const ROOT_HEADERS: &str =
    "From: <a@s6.test>\r\nTo: <b@s6.test>\r\nSubject: s6\r\nMIME-Version: 1.0\r\n";
const LEAF: &str = "From: <a@s6.test>\r\nSubject: leaf\r\nContent-Type: text/plain\r\n\r\nleaf\r\n";

fn self_chain(levels: usize) -> Vec<u8> {
    let level = format!("{ROOT_HEADERS}Content-Type: message/rfc822\r\n\r\n");
    let mut out = level.repeat(levels);
    out.push_str(LEAF);
    out.into_bytes()
}

fn self_multipart(levels: usize) -> Vec<u8> {
    let open = format!(
        "{ROOT_HEADERS}Content-Type: multipart/mixed; boundary=\"self\"\r\n\r\n--self\r\n\
         Content-Type: text/plain\r\n\r\ntext\r\n--self\r\nContent-Type: message/rfc822\r\n\r\n"
    );
    let mut out = open.repeat(levels);
    out.push_str(LEAF);
    out.push_str(&"\r\n--self--\r\n".repeat(levels));
    out.into_bytes()
}

fn self_base64(levels: usize) -> Vec<u8> {
    let mut message = LEAF.as_bytes().to_vec();
    for _ in 0..levels {
        let encoded = json::base64(&message);
        let mut next = format!(
            "{ROOT_HEADERS}Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        )
        .into_bytes();
        for line in encoded.as_bytes().chunks(76) {
            next.extend_from_slice(line);
            next.extend_from_slice(b"\r\n");
        }
        message = next;
    }
    message
}

fn nested(levels: usize) -> Vec<u8> {
    let mut out = String::from(ROOT_HEADERS);
    for level in 0..levels {
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
        ));
    }
    out.push_str("Content-Type: text/plain\r\n\r\ndeep\r\n");
    for level in (0..levels).rev() {
        out.push_str(&format!("--b{level}--\r\n"));
    }
    out.into_bytes()
}

fn wide(parts: usize) -> Vec<u8> {
    let mut out = format!("{ROOT_HEADERS}Content-Type: multipart/mixed; boundary=\"w\"\r\n\r\n");
    for part in 0..parts {
        out.push_str(&format!(
            "--w\r\nContent-Type: text/plain\r\n\r\npart {part}\r\n"
        ));
    }
    out.push_str("--w--\r\n");
    out.into_bytes()
}

fn proc_status_kib(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()
}

/// Child side: builds the input, resets the peak RSS (Linux
/// `/proc/self/clear_refs`, value 5), parses, walks every part the way a
/// consumer would, and prints one JSON line. `decoded_bytes` sums every
/// part, as a consumer that reads each part once would; `leaf_bytes` sums
/// only the parts that are neither multipart nor `message/rfc822`, as the
/// guard's leaf-only walk does. `first_limited_part` is the index of the
/// first part carrying a limit flag.
#[expect(clippy::disallowed_methods, reason = "parse time is the measurement")]
pub fn run_case(name: &str, config: &str) -> Result<String, String> {
    let case = CASES
        .iter()
        .find(|case| case.name() == name)
        .ok_or_else(|| format!("unknown case {name}"))?;
    let limits = limits(config).ok_or_else(|| format!("unknown config {config}"))?;
    let parser = parser(limits.as_ref());
    let input = case.build();

    let rss_before = proc_status_kib("VmRSS:").unwrap_or(0);
    let hwm_reset = std::fs::write("/proc/self/clear_refs", "5").is_ok();

    let start = Instant::now();
    let message = parser.parse(&input);
    let parse_ms = start.elapsed().as_secs_f64() * 1e3;

    let (mut parts, mut messages, mut limited, mut decoded, mut leaf) = (0usize, 0, 0, 0, 0);
    let mut first_limited = None;
    if let Some(message) = &message {
        messages = message.messages().len();
        for (index, part) in message.parts().enumerate() {
            parts += 1;
            if part
                .flags()
                .intersects(PartFlags::LIMIT_REACHED | PartFlags::NESTING_LIMIT)
            {
                limited += 1;
                first_limited.get_or_insert(index);
            }
            decoded += part.decoded_len();
            if !part.is_multipart() && !part.is_message() {
                leaf += part.decoded_len();
            }
        }
    }
    let total_ms = start.elapsed().as_secs_f64() * 1e3;
    let peak = proc_status_kib("VmHWM:").unwrap_or(0);

    Ok(format!(
        "{{\"limits\":{},\"input_bytes\":{},\"parsed\":{},\"parse_ms\":{parse_ms:.3},\"parse_and_walk_ms\":{total_ms:.3},\
         \"rss_before_kib\":{rss_before},\"peak_rss_kib\":{peak},\"peak_delta_kib\":{},\"hwm_reset\":{hwm_reset},\
         \"parts\":{parts},\"messages\":{messages},\"limit_flagged_parts\":{limited},\"first_limited_part\":{},\
         \"decoded_bytes\":{decoded},\"leaf_bytes\":{leaf}}}",
        limits_json(limits.as_ref()),
        input.len(),
        message.is_some(),
        peak.saturating_sub(rss_before),
        first_limited.map_or_else(|| "null".to_string(), |index| index.to_string()),
    ))
}

/// Parent side: runs every case under every configuration and returns one
/// JSON line per run.
#[expect(
    clippy::disallowed_methods,
    reason = "the hard timeout and the wall time are the measurement"
)]
pub fn run_suite() -> Result<Vec<String>, String> {
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let mut lines = Vec::new();
    for case in CASES {
        for config in CONFIGS {
            let name = case.name();
            eprintln!("mime {name} {config}");
            let start = Instant::now();
            let mut child = Command::new(&exe)
                .args(["mime-case", name.as_str(), config])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|err| err.to_string())?;
            let status = loop {
                if let Some(status) = child.try_wait().map_err(|err| err.to_string())? {
                    break Some(status);
                }
                if start.elapsed() >= TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            let wall_ms = start.elapsed().as_millis();
            let output = child.wait_with_output().map_err(|err| err.to_string())?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let outcome = match status {
                None => "timeout".to_string(),
                Some(status) if status.success() => "terminated".to_string(),
                Some(status) => match status.signal() {
                    Some(signal) => format!("killed by signal {signal}"),
                    None => format!("exit {}", status.code().unwrap_or(-1)),
                },
            };
            let measured = stdout
                .lines()
                .find(|line| line.starts_with('{'))
                .map_or_else(|| "null".to_string(), str::to_string);
            lines.push(format!(
                "{{\"kind\":\"mime\",\"case\":{},\"config\":{},\"outcome\":{},\"wall_ms\":{wall_ms},\
                 \"timeout_ms\":{},\"measured\":{measured},\"stderr\":{}}}",
                json::string(&name),
                json::string(config),
                json::string(&outcome),
                TIMEOUT.as_millis(),
                json::string(stderr.lines().last().unwrap_or_default()),
            ));
        }
    }
    Ok(lines)
}

/// Writes `lines` to standard output, one per line.
pub fn print(lines: &[String]) -> Result<(), String> {
    let mut stdout = std::io::stdout().lock();
    for line in lines {
        writeln!(stdout, "{line}").map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Renders `mime.jsonl` as the Markdown table VERDICT.md quotes, so the
/// table is regenerated from the results on every run.
pub fn table(jsonl: &str) -> String {
    let mut out = String::from(
        "| Case | Config | Outcome | Input bytes | Parts | Nested messages | Limit flags | First flagged part \
         | Parse ms | Peak rise KiB | All-parts bytes | x input | Leaf bytes | x input |\n\
         | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for line in jsonl.lines().filter(|line| !line.trim().is_empty()) {
        let text = |key: &str| json::member(line, key).unwrap_or("?").to_string();
        let raw = |key: &str| json::token(line, key).unwrap_or("?").to_string();
        let ratio = |key: &str| match (raw(key).parse::<f64>(), raw("input_bytes").parse::<f64>()) {
            (Ok(value), Ok(input)) if input > 0.0 => format!("{:.2}", value / input),
            _ => "?".to_string(),
        };
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            text("case"),
            text("config"),
            text("outcome"),
            raw("input_bytes"),
            raw("parts"),
            raw("messages"),
            raw("limit_flagged_parts"),
            raw("first_limited_part"),
            raw("parse_ms"),
            raw("peak_delta_kib"),
            raw("decoded_bytes"),
            ratio("decoded_bytes"),
            raw("leaf_bytes"),
            ratio("leaf_bytes"),
        ));
    }
    out
}
