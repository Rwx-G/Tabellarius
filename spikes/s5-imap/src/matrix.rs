//! The story's I/O matrix, driven over IMAP against a running server: a
//! raw client on implicit TLS, trusting only the throwaway certificate.
//! Each row prints one JSON line with its verdict and the protocol
//! evidence (the server lines it relied on).

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::log::Record;
use crate::store::now_ms;

pub struct Target {
    pub host: String,
    pub port: u16,
    pub ca: String,
    pub name: String,
    pub user: String,
    pub password: String,
}

type Result<T> = std::result::Result<T, String>;

struct Reply {
    untagged: Vec<String>,
    status: String,
}

impl Reply {
    fn ok(&self) -> bool {
        self.status.starts_with("OK")
    }

    fn code(&self, name: &str) -> Option<Vec<String>> {
        code_in(&self.status, name)
            .or_else(|| self.untagged.iter().find_map(|line| code_in(line, name)))
    }

    fn search(&self) -> Vec<u32> {
        self.untagged
            .iter()
            .filter_map(|line| line.strip_prefix("* SEARCH"))
            .flat_map(|rest| {
                rest.split_whitespace()
                    .filter_map(|n| n.parse().ok())
                    .collect::<Vec<u32>>()
            })
            .collect()
    }
}

/// The words of response code `[NAME ...]` in `line`.
fn code_in(line: &str, name: &str) -> Option<Vec<String>> {
    let start = line.to_ascii_uppercase().find(&format!("[{name}"))?;
    let rest = &line[start + 1..];
    let end = rest.find(']')?;
    Some(
        rest[..end]
            .split_whitespace()
            .skip(1)
            .map(str::to_owned)
            .collect(),
    )
}

/// The number after `NAME ` or `NAME (` in a response line.
fn number_after(line: &str, name: &str) -> Option<u64> {
    let upper = line.to_ascii_uppercase();
    let start = upper.find(&format!("{name} "))? + name.len() + 1;
    let digits: String = line[start..]
        .trim_start_matches('(')
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn has_flag(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|have| have.eq_ignore_ascii_case(flag))
}

/// The FLAGS list of a FETCH line.
fn flags_of(line: &str) -> Option<Vec<String>> {
    let start = line.to_ascii_uppercase().find("FLAGS (")?;
    let rest = &line[start + 7..];
    let end = rest.find(')')?;
    Some(rest[..end].split_whitespace().map(str::to_owned).collect())
}

struct Client {
    stream: TlsStream<TcpStream>,
    buffer: Vec<u8>,
    next: u32,
    transcript: Vec<String>,
}

impl Client {
    async fn connect(target: &Target) -> Result<Client> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&target.ca).map_err(|e| e.to_string())? {
            roots
                .add(cert.map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        }
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|e| e.to_string())?;
        let name = ServerName::try_from(target.name.clone()).map_err(|e| e.to_string())?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let mut client = Client {
            stream,
            buffer: Vec::new(),
            next: 1,
            transcript: Vec::new(),
        };
        let greeting = client.line().await?;
        if !greeting.starts_with("* OK") {
            return Err(format!("greeting: {greeting}"));
        }
        let login = client
            .command(&format!("LOGIN {} \"{}\"", target.user, target.password))
            .await?;
        if !login.ok() {
            return Err(format!("login: {}", login.status));
        }
        Ok(client)
    }

    async fn raw_line(&mut self) -> Result<String> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|pair| pair == b"\r\n") {
                let line: Vec<u8> = self.buffer.drain(..end + 2).collect();
                return Ok(String::from_utf8_lossy(&line[..end]).into_owned());
            }
            let mut chunk = [0u8; 8192];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| e.to_string())?;
            if read == 0 {
                return Err("connection closed".to_owned());
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    /// One response line, literals inlined.
    async fn line(&mut self) -> Result<String> {
        let mut line = self.raw_line().await?;
        while let Some(size) = line
            .strip_suffix('}')
            .and_then(|head| head.rsplit_once('{'))
            .and_then(|(_, size)| size.parse::<usize>().ok())
        {
            while self.buffer.len() < size {
                let mut chunk = [0u8; 8192];
                let read = self
                    .stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| e.to_string())?;
                if read == 0 {
                    return Err("connection closed".to_owned());
                }
                self.buffer.extend_from_slice(&chunk[..read]);
            }
            let literal: Vec<u8> = self.buffer.drain(..size).collect();
            line.push_str(&String::from_utf8_lossy(&literal));
            line.push_str(&self.raw_line().await?);
        }
        Ok(line)
    }

    async fn send(&mut self, text: &str) -> Result<()> {
        self.stream
            .write_all(format!("{text}\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        self.stream.flush().await.map_err(|e| e.to_string())
    }

    async fn command(&mut self, text: &str) -> Result<Reply> {
        let tag = format!("m{}", self.next);
        self.next += 1;
        let shown = if text.starts_with("LOGIN") {
            "LOGIN <redacted>".to_owned()
        } else {
            text.to_owned()
        };
        self.transcript.push(format!("C: {tag} {shown}"));
        self.send(&format!("{tag} {text}")).await?;
        let mut untagged = Vec::new();
        loop {
            let line = self.line().await?;
            if let Some(status) = line.strip_prefix(&format!("{tag} ")) {
                self.transcript.push(format!("S: {line}"));
                return Ok(Reply {
                    untagged,
                    status: status.to_owned(),
                });
            }
            self.transcript.push(format!("S: {line}"));
            untagged.push(line);
        }
    }

    async fn append(&mut self, mailbox: &str, message: &str, flags: &str) -> Result<u32> {
        let tag = format!("m{}", self.next);
        self.next += 1;
        self.transcript.push(format!(
            "C: {tag} APPEND {mailbox} ({flags}) {{{}+}}",
            message.len()
        ));
        self.send(&format!(
            "{tag} APPEND {mailbox} ({flags}) {{{}+}}\r\n{message}",
            message.len()
        ))
        .await?;
        loop {
            let line = self.line().await?;
            self.transcript.push(format!("S: {line}"));
            if let Some(status) = line.strip_prefix(&format!("{tag} ")) {
                let reply = Reply {
                    untagged: Vec::new(),
                    status: status.to_owned(),
                };
                return reply
                    .code("APPENDUID")
                    .and_then(|words| words.get(1)?.parse().ok())
                    .ok_or_else(|| format!("append: {status}"));
            }
        }
    }

    /// UIDs of the messages with `message_id` in `mailbox` (EXAMINE, so
    /// nothing changes).
    async fn find(&mut self, mailbox: &str, message_id: &str) -> Result<Vec<u32>> {
        let examine = self.command(&format!("EXAMINE {mailbox}")).await?;
        if !examine.ok() {
            return Err(format!("examine {mailbox}: {}", examine.status));
        }
        Ok(self
            .command(&format!("UID SEARCH HEADER Message-ID \"{message_id}\""))
            .await?
            .search())
    }
}

fn message(row: &str) -> (String, String) {
    let id = format!("<s5-{row}-{}@matrix.example.com>", now_ms());
    let body = format!(
        "From: Matrix <matrix@example.com>\r\nTo: owner@example.com\r\nSubject: S5 matrix {row}\r\nMessage-ID: {id}\r\nDate: Sun, 20 Dec 2026 10:00:00 +0000\r\n\r\nrow {row}\r\n"
    );
    (id, body)
}

fn report(row: &str, pass: bool, detail: &str, transcript: &[String]) -> bool {
    let mut record = Record::new("matrix");
    record
        .str("row", row)
        .bool("pass", pass)
        .str("detail", detail)
        .strs("transcript", transcript);
    crate::log::Log::new(None).expect("stdout").write(record);
    pass
}

/// FR-54 testable: copy to Archive, delete and expunge in the Inbox.
async fn fr54(target: &Target) -> Result<(bool, String, Vec<String>)> {
    let mut a = Client::connect(target).await?;
    let (id, body) = message("fr54");
    a.command("SELECT INBOX").await?;
    let uid = a.append("INBOX", &body, "").await?;
    let copy = a.command(&format!("UID COPY {uid} Archive")).await?;
    let archive_uid: u32 = copy
        .code("COPYUID")
        .and_then(|words| words.get(2)?.parse().ok())
        .ok_or("no COPYUID")?;
    a.command(&format!("UID STORE {uid} +FLAGS (\\Deleted)"))
        .await?;
    let expunge = a.command("EXPUNGE").await?;
    let expunged = expunge
        .untagged
        .iter()
        .any(|line| line.ends_with("EXPUNGE"));
    a.command("SELECT Archive").await?;
    let fetch = a
        .command(&format!("UID FETCH {archive_uid} (FLAGS)"))
        .await?;
    let flags = fetch.untagged.iter().find_map(|line| flags_of(line));
    let survived = flags
        .as_ref()
        .is_some_and(|flags| !flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted")));
    let inbox = a.find("INBOX", &id).await?;
    let trash = a.find("Trash", &id).await?;
    let pass = expunged && survived && inbox.is_empty() && trash.is_empty();
    let detail = format!(
        "archive uid {archive_uid}, flags {flags:?}, inbox hits {inbox:?}, trash hits {trash:?}"
    );
    Ok((pass, detail, a.transcript))
}

/// Shared flag: `\Seen` set through the Inbox reaches a session on Archive.
async fn shared_flag(target: &Target) -> Result<(bool, String, Vec<String>)> {
    let mut a = Client::connect(target).await?;
    let mut b = Client::connect(target).await?;
    let (_, body) = message("shared-flag");
    a.command("SELECT INBOX").await?;
    let uid = a.append("INBOX", &body, "").await?;
    let copy = a.command(&format!("UID COPY {uid} Archive")).await?;
    let archive_uid: u32 = copy
        .code("COPYUID")
        .and_then(|words| words.get(2)?.parse().ok())
        .ok_or("no COPYUID")?;
    let mut c = Client::connect(target).await?;
    let select = c.command("SELECT Archive (CONDSTORE)").await?;
    let highest = select
        .code("HIGHESTMODSEQ")
        .and_then(|words| words.first()?.parse::<u64>().ok())
        .ok_or("no HIGHESTMODSEQ on SELECT (CONDSTORE)")?;
    b.command("SELECT Archive").await?;
    b.transcript.push("C: b IDLE".to_owned());
    b.send("b IDLE").await?;
    let continuation = b.line().await?;
    b.transcript.push(format!("S: {continuation}"));
    a.command(&format!("UID STORE {uid} +FLAGS (\\Seen)"))
        .await?;
    let mut pushed = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while pushed.is_none() {
        let Ok(line) = tokio::time::timeout_at(deadline, b.line()).await else {
            break;
        };
        let line = line?;
        b.transcript.push(format!("S: {line}"));
        if line.contains("FETCH")
            && line.contains(&format!("UID {archive_uid} "))
            && flags_of(&line)
                .is_some_and(|flags| flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen")))
        {
            pushed = Some(line);
        }
    }
    b.transcript.push("C: DONE".to_owned());
    b.send("DONE").await?;
    loop {
        let line = b.line().await?;
        b.transcript.push(format!("S: {line}"));
        if line.starts_with("b ") {
            break;
        }
    }
    let fetch = b
        .command(&format!("UID FETCH {archive_uid} (FLAGS)"))
        .await?;
    let seen = fetch
        .untagged
        .iter()
        .filter_map(|line| flags_of(line))
        .any(|flags| flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen")));
    // CONDSTORE on the wire: the Archive membership's MODSEQ moved past
    // the HIGHESTMODSEQ seen at SELECT although the STORE went through
    // INBOX. NOOP first, so the answer below is the CHANGEDSINCE one.
    c.command("NOOP").await?;
    let changed = c
        .command(&format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {highest})"))
        .await?;
    let modseq = changed
        .untagged
        .iter()
        .find(|line| number_after(line, "UID") == Some(u64::from(archive_uid)))
        .and_then(|line| number_after(line, "MODSEQ"));
    let condstore = modseq.is_some_and(|modseq| modseq > highest);
    let pass = pushed.is_some() && seen && condstore;
    let detail = format!(
        "pushed during IDLE: {}; CHANGEDSINCE {highest} on Archive returned UID {archive_uid} with MODSEQ {modseq:?}",
        pushed.as_deref().unwrap_or("nothing within 5 s")
    );
    let mut transcript = a.transcript;
    transcript.extend(b.transcript.into_iter().map(|line| format!("[B] {line}")));
    transcript.extend(c.transcript.into_iter().map(|line| format!("[C] {line}")));
    Ok((pass, detail, transcript))
}

/// Last membership: expunging the only membership outside Trash puts the
/// message in Trash under a new UID; expunging it there destroys it.
async fn last_membership_and_trash(
    target: &Target,
) -> Result<Vec<(String, bool, String, Vec<String>)>> {
    let mut a = Client::connect(target).await?;
    let (id, body) = message("last-membership");
    a.command("SELECT INBOX").await?;
    let uid = a.append("INBOX", &body, "\\Flagged").await?;
    let status = a.command("STATUS Trash (UIDNEXT)").await?;
    let trash_next: u32 = status
        .untagged
        .iter()
        .find_map(|line| {
            line.split("UIDNEXT ")
                .nth(1)?
                .trim_end_matches(')')
                .parse()
                .ok()
        })
        .ok_or("no UIDNEXT")?;
    a.command(&format!("UID STORE {uid} +FLAGS (\\Deleted)"))
        .await?;
    a.command("EXPUNGE").await?;
    let in_inbox = a.find("INBOX", &id).await?;
    let in_trash = a.find("Trash", &id).await?;
    let trash_flags = match in_trash.first() {
        Some(trash_uid) => a
            .command(&format!("UID FETCH {trash_uid} (FLAGS)"))
            .await?
            .untagged
            .iter()
            .find_map(|line| flags_of(line)),
        None => None,
    };
    let flags_kept = trash_flags
        .as_ref()
        .is_some_and(|flags| has_flag(flags, "\\Flagged") && !has_flag(flags, "\\Deleted"));
    let moved =
        in_inbox.is_empty() && in_trash.len() == 1 && in_trash[0] >= trash_next && flags_kept;
    let first = (
        "last-membership".to_owned(),
        moved,
        format!(
            "inbox uid {uid}; trash UIDNEXT before {trash_next}; now in trash {in_trash:?} with flags {trash_flags:?}"
        ),
        std::mem::take(&mut a.transcript),
    );

    let Some(&trash_uid) = in_trash.first() else {
        return Ok(vec![
            first,
            (
                "trash-expunge".to_owned(),
                false,
                "nothing in Trash to expunge".to_owned(),
                Vec::new(),
            ),
        ]);
    };
    a.command("SELECT Trash").await?;
    a.command(&format!("UID STORE {trash_uid} +FLAGS (\\Deleted)"))
        .await?;
    let expunge = a.command(&format!("UID EXPUNGE {trash_uid}")).await?;
    let list = a.command("LIST \"\" *").await?;
    let mut found = Vec::new();
    for line in &list.untagged {
        let Some(name) = line.rsplit(' ').next() else {
            continue;
        };
        let name = name.trim_matches('"');
        let hits = a.find(name, &id).await?;
        if !hits.is_empty() {
            found.push(format!("{name}:{hits:?}"));
        }
    }
    let destroyed = expunge
        .untagged
        .iter()
        .any(|line| line.ends_with("EXPUNGE"))
        && found.is_empty();
    let second = (
        "trash-expunge".to_owned(),
        destroyed,
        format!("searched every mailbox by Message-ID after UID EXPUNGE in Trash: {found:?}"),
        a.transcript,
    );
    Ok(vec![first, second])
}

/// MOVE: UID MOVE Inbox to Archive leaves one membership, in Archive, with
/// COPYUID before the EXPUNGE.
async fn r#move(target: &Target) -> Result<(bool, String, Vec<String>)> {
    let mut a = Client::connect(target).await?;
    let (id, body) = message("move");
    a.command("SELECT INBOX").await?;
    let uid = a.append("INBOX", &body, "").await?;
    let moved = a.command(&format!("UID MOVE {uid} Archive")).await?;
    let copyuid_index = moved
        .untagged
        .iter()
        .position(|line| line.to_ascii_uppercase().contains("[COPYUID "));
    let expunge_index = moved
        .untagged
        .iter()
        .position(|line| line.ends_with("EXPUNGE"));
    let ordered = matches!((copyuid_index, expunge_index), (Some(c), Some(e)) if c < e);
    let destination: Option<u32> = moved
        .code("COPYUID")
        .and_then(|words| words.get(2)?.parse().ok());
    let in_inbox = a.find("INBOX", &id).await?;
    let in_archive = a.find("Archive", &id).await?;
    let pass = moved.ok()
        && ordered
        && in_inbox.is_empty()
        && destination.is_some_and(|d| in_archive == vec![d]);
    let detail = format!(
        "COPYUID before EXPUNGE: {ordered}; inbox {in_inbox:?}; archive {in_archive:?}; COPYUID destination {destination:?}"
    );
    Ok((pass, detail, a.transcript))
}

pub async fn rows(target: &Target) -> bool {
    let mut all = true;
    match fr54(target).await {
        Ok((pass, detail, transcript)) => all &= report("fr54", pass, &detail, &transcript),
        Err(error) => all &= report("fr54", false, &error, &[]),
    }
    match shared_flag(target).await {
        Ok((pass, detail, transcript)) => all &= report("shared-flag", pass, &detail, &transcript),
        Err(error) => all &= report("shared-flag", false, &error, &[]),
    }
    match last_membership_and_trash(target).await {
        Ok(rows) => {
            for (row, pass, detail, transcript) in rows {
                all &= report(&row, pass, &detail, &transcript);
            }
        }
        Err(error) => {
            all &= report("last-membership", false, &error, &[]);
            all &= report("trash-expunge", false, &error, &[]);
        }
    }
    match r#move(target).await {
        Ok((pass, detail, transcript)) => all &= report("move", pass, &detail, &transcript),
        Err(error) => all &= report("move", false, &error, &[]),
    }
    all
}

/// One line per mailbox: name, UIDVALIDITY, UIDNEXT and every UID.
async fn snapshot(target: &Target) -> Result<String> {
    let mut a = Client::connect(target).await?;
    let list = a.command("LIST \"\" *").await?;
    let mut lines = Vec::new();
    for line in &list.untagged {
        let Some(name) = line.rsplit(' ').next() else {
            continue;
        };
        let name = name.trim_matches('"').to_owned();
        let examine = a.command(&format!("EXAMINE {name}")).await?;
        if !examine.ok() {
            return Err(format!("EXAMINE {name}: {}", examine.status));
        }
        let code = |item: &str| {
            examine
                .code(item)
                .and_then(|words| words.first().cloned())
                .ok_or_else(|| format!("EXAMINE {name} without {item}"))
        };
        let validity = code("UIDVALIDITY")?;
        let next = code("UIDNEXT")?;
        let highest = code("HIGHESTMODSEQ")?;
        let mut messages = Vec::new();
        if !a.command("UID SEARCH ALL").await?.search().is_empty() {
            let fetch = a.command("UID FETCH 1:* (FLAGS)").await?;
            if !fetch.ok() {
                return Err(format!("UID FETCH in {name}: {}", fetch.status));
            }
            for line in &fetch.untagged {
                let (Some(uid), Some(mut flags)) = (number_after(line, "UID"), flags_of(line))
                else {
                    continue;
                };
                flags.sort();
                messages.push((uid, flags.join(" ")));
            }
        }
        messages.sort();
        let messages: Vec<String> = messages
            .iter()
            .map(|(uid, flags)| format!("{uid}({flags})"))
            .collect();
        lines.push(format!(
            "{name} uidvalidity={validity} uidnext={next} highestmodseq={highest} messages={}",
            messages.join(",")
        ));
    }
    lines.sort();
    Ok(lines.join("\n") + "\n")
}

pub async fn restart(target: &Target, phase: &str, state: &Path) -> bool {
    let current = match snapshot(target).await {
        Ok(current) => current,
        Err(error) => return report("restart", false, &format!("{phase}: {error}"), &[]),
    };
    if phase == "before" {
        return match fs::write(state, &current) {
            Ok(()) => true,
            Err(error) => report("restart", false, &format!("before: {error}"), &[]),
        };
    }
    let before = fs::read_to_string(state).unwrap_or_default();
    let same = !before.is_empty() && before == current;
    let lines: Vec<String> = current.lines().map(str::to_owned).collect();
    report(
        "restart",
        same,
        &format!(
            "{} mailboxes, UIDVALIDITY, UIDNEXT, HIGHESTMODSEQ, UIDs and flags identical before and after the restart: {same}",
            lines.len()
        ),
        &lines,
    )
}
