//! Inbound port 25: a minimal SMTP server that offers STARTTLS with the
//! AD-10 configuration, accepts mail for its own domains and discards it.
//! A peer whose TLS handshake fails (one that cannot do TLS 1.2 or later)
//! is not refused: its next session, in plaintext, is accepted as usual.
//!
//! One record per session, printed when the session ends. Connections that
//! send no command at all (port scans) leave no record.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use rustls::server::Acceptor;
use rustls::{ServerConfig, ServerConnection};

use crate::record::Record;
use crate::smtp;

/// RFC 5321 section 4.5.3.2 server timeout.
const READ_TIMEOUT: Duration = Duration::from_secs(300);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 64;
/// Larger messages are refused; nothing is stored either way.
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

pub struct Options {
    pub hostname: String,
    pub domains: Vec<String>,
}

pub fn run(listen: &str, config: Arc<ServerConfig>, options: Arc<Options>) -> io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        if active.load(Ordering::SeqCst) >= MAX_SESSIONS {
            let _ = smtp::send(&mut stream, "421 4.3.2 too many sessions");
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (config, options, active) = (
            Arc::clone(&config),
            Arc::clone(&options),
            Arc::clone(&active),
        );
        thread::spawn(move || {
            session(stream, &config, &options);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[derive(Default)]
struct Session {
    peer: Option<String>,
    commands: u64,
    starttls: bool,
    sni: Option<String>,
    client_groups: Option<Vec<String>>,
    version: Option<String>,
    group: Option<String>,
    suite: Option<String>,
    handshake: Option<String>,
    messages: u64,
    from_domain: Option<String>,
    quit: bool,
    detail: Option<String>,
}

impl Session {
    fn record(&self) -> Record {
        let outcome = if self.quit && self.detail.is_none() {
            "ok"
        } else {
            "fail"
        };
        let record = Record::default()
            .opt("peer", self.peer.clone())
            .str("direction", "inbound")
            .str(
                "attempt",
                if self.starttls {
                    "starttls"
                } else {
                    "plaintext"
                },
            )
            .opt("sni", self.sni.clone());
        let record = match &self.client_groups {
            Some(groups) => record.list("client_groups", groups.clone()),
            None => record.opt("client_groups", None),
        };
        record
            .opt("version", self.version.clone())
            .opt("group", self.group.clone())
            .opt("suite", self.suite.clone())
            .opt("handshake", self.handshake.clone())
            .str("outcome", outcome)
            .opt("detail", self.detail.clone())
            .num("messages", self.messages)
            .opt("from_domain", self.from_domain.clone())
    }
}

enum End {
    Quit,
    StartTls,
}

fn session(mut tcp: TcpStream, config: &Arc<ServerConfig>, options: &Options) {
    let mut session = Session::default();
    if let Err(error) = converse(&mut tcp, config, options, &mut session) {
        session.detail = Some(describe(&error));
    }
    if session.commands > 0 || session.starttls {
        session.record().emit();
    }
}

fn converse(
    tcp: &mut TcpStream,
    config: &Arc<ServerConfig>,
    options: &Options,
    session: &mut Session,
) -> io::Result<()> {
    tcp.set_read_timeout(Some(READ_TIMEOUT))?;
    tcp.set_write_timeout(Some(WRITE_TIMEOUT))?;
    smtp::send(tcp, &format!("220 {} ESMTP s3-tls", options.hostname))?;
    if let End::Quit = dialogue(tcp, false, options, session)? {
        return Ok(());
    }
    session.starttls = true;
    let mut connection = handshake(tcp, config, session)?;
    let mut tls = rustls::Stream::new(&mut connection, tcp);
    dialogue(&mut tls, true, options, session)?;
    Ok(())
}

fn handshake(
    tcp: &mut TcpStream,
    config: &Arc<ServerConfig>,
    session: &mut Session,
) -> io::Result<ServerConnection> {
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        if acceptor.read_tls(tcp)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed during the ClientHello",
            ));
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err((error, mut alert)) => {
                let _ = alert.write_all(tcp);
                return Err(io::Error::new(io::ErrorKind::InvalidData, error));
            }
        }
    };
    let hello = accepted.client_hello();
    session.sni = hello.server_name().map(str::to_owned);
    session.client_groups = hello
        .named_groups()
        .map(|groups| groups.iter().map(|group| format!("{group:?}")).collect());
    let mut connection =
        accepted
            .into_connection(Arc::clone(config))
            .map_err(|(error, mut alert)| {
                let _ = alert.write_all(tcp);
                io::Error::new(io::ErrorKind::InvalidData, error)
            })?;
    while connection.is_handshaking() {
        connection.complete_io(tcp)?;
    }
    session.version = connection
        .protocol_version()
        .map(|version| format!("{version:?}"));
    session.group = connection
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()));
    session.suite = connection
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()));
    session.handshake = connection.handshake_kind().map(|kind| format!("{kind:?}"));
    Ok(connection)
}

fn dialogue(
    stream: &mut (impl Read + Write),
    tls: bool,
    options: &Options,
    session: &mut Session,
) -> io::Result<End> {
    let mut recipients = 0u64;
    loop {
        let line = smtp::read_line(stream)?;
        session.commands += 1;
        let verb = line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        match verb.as_str() {
            "EHLO" | "HELO" => {
                session.peer = line.split_whitespace().nth(1).map(str::to_owned);
                recipients = 0;
                if verb == "HELO" {
                    smtp::send(stream, &format!("250 {}", options.hostname))?;
                } else {
                    smtp::send(stream, &format!("250-{}", options.hostname))?;
                    smtp::send(stream, &format!("250-SIZE {MAX_MESSAGE_BYTES}"))?;
                    if !tls {
                        smtp::send(stream, "250-STARTTLS")?;
                    }
                    smtp::send(stream, "250 8BITMIME")?;
                }
            }
            "MAIL" => {
                session.from_domain = address_domain(&line);
                recipients = 0;
                smtp::send(stream, "250 2.1.0 OK")?;
            }
            "RCPT" => {
                let accepted = address_domain(&line).is_some_and(|domain| {
                    options
                        .domains
                        .iter()
                        .any(|own| own.eq_ignore_ascii_case(&domain))
                });
                if accepted {
                    recipients += 1;
                    smtp::send(stream, "250 2.1.5 OK")?;
                } else {
                    // Temporary: during the live window this server stands in
                    // for a backup MX, and the owner's real mail must retry
                    // the primary rather than bounce.
                    smtp::send(stream, "450 4.7.1 try another MX later")?;
                }
            }
            "DATA" if recipients == 0 => smtp::send(stream, "503 5.5.1 no valid recipients")?,
            "DATA" => {
                smtp::send(stream, "354 end with <CRLF>.<CRLF>")?;
                discard_message(stream)?;
                session.messages += 1;
                recipients = 0;
                smtp::send(stream, "250 2.0.0 accepted and discarded")?;
            }
            "RSET" => {
                recipients = 0;
                smtp::send(stream, "250 2.0.0 OK")?;
            }
            "NOOP" => smtp::send(stream, "250 2.0.0 OK")?,
            "QUIT" => {
                session.quit = true;
                // Postfix closes right after QUIT (smtp_skip_quit_response),
                // so the 221 may meet a closed socket; the session is done.
                let _ = smtp::send(stream, "221 2.0.0 bye");
                return Ok(End::Quit);
            }
            "STARTTLS" if tls => smtp::send(stream, "503 5.5.1 TLS already active")?,
            "STARTTLS" => {
                smtp::send(stream, "220 2.0.0 ready to start TLS")?;
                return Ok(End::StartTls);
            }
            _ => smtp::send(stream, "502 5.5.2 command not implemented")?,
        }
    }
}

fn discard_message(stream: &mut impl Read) -> io::Result<()> {
    let mut size = 0usize;
    loop {
        let line = smtp::read_line(stream)?;
        if line == "." {
            return Ok(());
        }
        size += line.len() + 2;
        if size > MAX_MESSAGE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message too large",
            ));
        }
    }
}

/// The lowercased domain of the `<local@domain>` argument of MAIL or RCPT;
/// `None` for the null sender or a malformed path.
fn address_domain(line: &str) -> Option<String> {
    let start = line.find('<')? + 1;
    let end = start + line[start..].find('>')?;
    let (_, domain) = line[start..end].rsplit_once('@')?;
    (!domain.is_empty()).then(|| domain.to_ascii_lowercase())
}

fn describe(error: &io::Error) -> String {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(tls_error) => format!("tls: {tls_error}"),
        None => format!("{:?}: {error}", error.kind()),
    }
}

#[cfg(test)]
mod tests {
    use super::address_domain;

    #[test]
    fn address_domains() {
        assert_eq!(
            address_domain("MAIL FROM:<a@Example.ORG> SIZE=10"),
            Some("example.org".into())
        );
        assert_eq!(
            address_domain("RCPT TO:<test@s3.test>"),
            Some("s3.test".into())
        );
        assert_eq!(address_domain("MAIL FROM:<>"), None);
        assert_eq!(address_domain("MAIL FROM:a@b"), None);
    }
}
