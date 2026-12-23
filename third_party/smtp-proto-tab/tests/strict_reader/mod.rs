//! What a client sends, read twice: by the receivers, from a stream cut into
//! reads, and by a reader so simple that it is seen to be strict, from the
//! whole stream. The two must agree.
//!
//! The strict reader finds by itself where each line, message and chunk ends,
//! and reads `DATA`, `BDAT`, `XCLIENT` and `XFORWARD` by itself. What another
//! command says is read by the parser alone, but for where its address comes
//! from.
//!
//! Shared by `tests/framing.rs` and by the fuzz targets of `fuzz/`.
//!
//! Author: Romain G.

use std::collections::BTreeSet;
use std::net::IpAddr;

use smtp_proto_tab::request::receiver::{BdatReceiver, DataReceiver, RequestReceiver};
use smtp_proto_tab::{Error, Forwarded, ForwardedClient, MailFrom, RcptTo, Request};

const CRLF: &[u8] = b"\r\n";

/// The longest lines of a session, their CRLF included.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub command_line: usize,
    pub text_line: usize,
}

/// What a server learns from a session, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Command(Request<String>),
    /// A command line that is an error.
    Refused(Error),
    /// A message sent after `DATA`, or a chunk and those before it: the
    /// verdict on it, and what was given out.
    Text(Result<(), Error>, Vec<u8>),
}

impl Event {
    /// What a refused message gave out before its fault is left to the
    /// receiver, since the server drops it.
    fn without_refused_text(self) -> Self {
        match self {
            Self::Text(Err(refusal), _) => Self::Text(Err(refusal), Vec::new()),
            event => event,
        }
    }
}

/// Cuts `stream` into reads of 1 to 16 bytes, one division for each `seed`;
/// 0 is byte by byte.
pub fn divide(stream: &[u8], seed: u16) -> Vec<&[u8]> {
    let mut state = seed;
    let mut rest = stream;
    let mut reads = Vec::new();
    while !rest.is_empty() {
        // Xorshift, of full period, of which 0 is the one fixed point.
        state ^= state << 7;
        state ^= state >> 9;
        state ^= state << 8;
        let (read, tail) = rest.split_at(rest.len().min(1 + usize::from(state % 16)));
        reads.push(read);
        rest = tail;
    }
    reads
}

/// Fails unless the receivers read `stream` the same whole and as `reads`,
/// and as the strict reader does.
pub fn assert_read_strictly(limits: Limits, stream: &[u8], reads: &[&[u8]]) -> Vec<Event> {
    let events = receive(limits, &[stream]);
    assert_eq!(
        receive(limits, reads),
        events,
        "{:?} read as {reads:?}",
        stream.escape_ascii().to_string()
    );
    let comparable: Vec<_> = events
        .iter()
        .cloned()
        .map(Event::without_refused_text)
        .collect();
    assert_eq!(
        comparable,
        read_whole(limits, stream),
        "{:?} read strictly",
        stream.escape_ascii().to_string()
    );
    events
}

/// Whether nobody can say what follows a line refused so, which ends the
/// session.
fn closes(refusal: &Error) -> bool {
    matches!(refusal, Error::InvalidFraming | Error::InvalidChunk)
}

/// Whether `request` gives up the chunks sent before it.
fn starts_afresh(request: &Request<String>) -> bool {
    matches!(
        request,
        Request::Ehlo { .. }
            | Request::Helo { .. }
            | Request::Lhlo { .. }
            | Request::Mail { .. }
            | Request::Rset
    )
}

/// The session as the receivers read it, up to where the server closes it or
/// starts TLS.
fn receive(limits: Limits, reads: &[&[u8]]) -> Vec<Event> {
    enum Place {
        Commands,
        Data(Vec<u8>),
        Chunk { is_last: bool },
    }
    let mut commands = RequestReceiver::new(limits.command_line);
    let mut data = DataReceiver::new(limits.text_line);
    let mut chunks = BdatReceiver::new(limits.text_line);
    let mut chunks_text = Vec::new();
    let mut place = Place::Commands;
    // What was said of a message before its end.
    let mut told = None;
    let mut events = Vec::new();

    for read in reads {
        let mut bytes = read.iter();
        loop {
            let (verdict, refusal, text) = match &mut place {
                Place::Commands => {
                    match commands.ingest(&mut bytes).map(Request::into_owned) {
                        Err(Error::NeedsMoreData) => break,
                        Err(refusal) => {
                            let is_over = closes(&refusal);
                            events.push(Event::Refused(refusal));
                            if is_over {
                                return events;
                            }
                        }
                        Ok(Request::StartTls) => {
                            events.push(Event::Command(Request::StartTls));
                            return events;
                        }
                        Ok(request) => {
                            if starts_afresh(&request) {
                                chunks = BdatReceiver::new(limits.text_line);
                                chunks_text.clear();
                            }
                            match request {
                                Request::Data => place = Place::Data(Vec::new()),
                                Request::Bdat {
                                    chunk_size,
                                    is_last,
                                } => {
                                    chunks.start_chunk(chunk_size, is_last);
                                    place = Place::Chunk { is_last };
                                }
                                _ => {}
                            }
                            events.push(Event::Command(request));
                        }
                    }
                    continue;
                }
                Place::Data(message) => {
                    let verdict = data.ingest(&mut bytes, message);
                    (verdict, data.refusal().cloned(), message.clone())
                }
                Place::Chunk { is_last } => {
                    let verdict = chunks.ingest(&mut bytes, &mut chunks_text);
                    let text = chunks_text.clone();
                    if *is_last && verdict != Err(Error::NeedsMoreData) {
                        chunks_text.clear();
                    }
                    (verdict, chunks.refusal().cloned(), text)
                }
            };
            if verdict == Err(Error::NeedsMoreData) {
                told = refusal;
                break;
            }
            match told.take() {
                Some(Error::InvalidFraming) => assert_eq!(verdict, Err(Error::InvalidFraming)),
                Some(_) => assert!(verdict.is_err(), "a message is refused once and for all"),
                None => {}
            }
            events.push(Event::Text(verdict, text));
            place = Place::Commands;
        }
        assert!(bytes.as_slice().is_empty(), "a read is taken in whole");
    }
    events
}

/// The session as RFC 5321 reads it, looking for nothing but CRLF.
fn read_whole(limits: Limits, stream: &[u8]) -> Vec<Event> {
    let mut rest = stream;
    let mut chunks = Vec::new();
    let mut events = Vec::new();
    while let Some(end) = find(rest, CRLF) {
        let (line, after) = rest.split_at(end + CRLF.len());
        rest = after;
        match read_line(limits, &line[..end]) {
            Err(refusal) => {
                let is_over = closes(&refusal);
                events.push(Event::Refused(refusal));
                if is_over {
                    break;
                }
            }
            Ok(request) => {
                events.push(Event::Command(request.clone()));
                if starts_afresh(&request) {
                    chunks.clear();
                }
                match request {
                    Request::StartTls => break,
                    Request::Data => {
                        let Some(end) = end_of_data(rest) else {
                            break;
                        };
                        let (message, after) = rest.split_at(end);
                        rest = &after[b".\r\n".len()..];
                        events.push(text(limits, message, true));
                    }
                    Request::Bdat {
                        chunk_size,
                        is_last,
                    } => {
                        let Some((chunk, after)) = rest.split_at_checked(chunk_size) else {
                            break;
                        };
                        rest = after;
                        chunks.extend_from_slice(chunk);
                        events.push(chunks_so_far(limits, &chunks, is_last));
                        if is_last {
                            chunks.clear();
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    events
}

/// A command line, given without its CRLF.
fn read_line(limits: Limits, line: &[u8]) -> Result<Request<String>, Error> {
    if line.iter().any(|ch| b"\r\n\0".contains(ch)) {
        return Err(Error::InvalidFraming);
    }
    let is_too_long = line.len() + CRLF.len() > limits.command_line;
    let is_blank = |ch: &u8| b" \t".contains(ch);
    let start = line.iter().take_while(|ch| is_blank(ch)).count();
    let end = line.len()
        - line[start..]
            .iter()
            .rev()
            .take_while(|ch| is_blank(ch))
            .count();
    let (before, command) = line[..end].split_at(start);
    // A command may have spaces before it, but no other blank.
    let is_command = !before.contains(&b'\t');
    if command.len() >= 4 && command[..4].eq_ignore_ascii_case(b"BDAT") {
        return if is_command && !is_too_long {
            read_bdat(command)
        } else {
            Err(Error::InvalidChunk)
        };
    }
    if is_too_long {
        return Err(Error::LineTooLong);
    }
    if is_command && command.eq_ignore_ascii_case(b"DATA") {
        return Ok(Request::Data);
    }

    let whole = [line, CRLF].concat();
    let request = RequestReceiver::new(whole.len())
        .ingest(&mut whole.iter())
        .map(Request::into_owned);
    match &request {
        Ok(Request::Data | Request::Bdat { .. }) => {
            panic!("{:?} announces no message", line.escape_ascii().to_string())
        }
        Ok(Request::Mail {
            from: MailFrom { address, .. },
        })
        | Ok(Request::Rcpt {
            to: RcptTo { address, .. },
        }) => assert!(
            is_between_brackets(command, address.as_bytes()),
            "{address:?} is not what {:?} holds",
            line.escape_ascii().to_string()
        ),
        Ok(Request::Xclient { client }) => {
            assert_eq!(client.clone().ok(), read_client(command, "XCLIENT"));
        }
        Ok(Request::Xforward { client }) => {
            assert_eq!(client.clone().ok(), read_client(command, "XFORWARD"));
        }
        Err(Error::UnknownCommand) => {
            for verb in ["XCLIENT", "XFORWARD"] {
                assert_eq!(read_client(command, verb), None);
            }
        }
        _ => {}
    }
    request
}

/// The client that `command` gives with `verb`, which is `XCLIENT` or
/// `XFORWARD`, or `None` when it is another command or a refused one.
fn read_client(command: &[u8], verb: &str) -> Option<ForwardedClient<String>> {
    let command = str::from_utf8(command).ok()?;
    let mut words = command.split(' ').filter(|word| !word.is_empty());
    if !words.next()?.eq_ignore_ascii_case(verb) {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut client = ForwardedClient::default();
    for word in words {
        let (name, value) = word.split_at(word.find('=')?);
        let name = name.to_ascii_uppercase();
        let sent = &value.as_bytes()[1..];
        let is_too_long = sent.len() > 255;
        let value = read_value(sent)?;
        let is_unavailable = value.eq_ignore_ascii_case("[UNAVAILABLE]");
        match (verb, name.as_str()) {
            (_, "ADDR") if is_unavailable => client.address = Forwarded::Unavailable,
            (_, "ADDR") => {
                let address = match value.split_once(':') {
                    Some((tag, address)) if tag.eq_ignore_ascii_case("IPv6") => {
                        IpAddr::V6(address.parse().ok()?)
                    }
                    _ => IpAddr::V4(value.parse().ok()?),
                };
                client.address = Forwarded::Known(address);
            }
            (_, "HELO") => {
                let is_usable = |ch| ('!'..='~').contains(&ch) && !"<>()\\\";@".contains(ch);
                client.helo = if is_unavailable || is_too_long || !value.chars().all(is_usable) {
                    Forwarded::Unavailable
                } else {
                    Forwarded::Known(value)
                };
            }
            (_, "NAME" | "PORT" | "PROTO") | ("XFORWARD", "IDENT" | "SOURCE") => {
                if is_too_long {
                    return None;
                }
            }
            _ => return None,
        }
        if !names.insert(name) {
            return None;
        }
    }
    (!names.is_empty()).then_some(client)
}

/// The value of an attribute, or `None` where it is empty or not xtext. Each
/// byte is a character.
fn read_value(sent: &[u8]) -> Option<String> {
    let mut value = String::new();
    let mut rest = sent;
    while let [first, after @ ..] = rest {
        if !first.is_ascii_graphic() {
            return None;
        }
        let (ch, after) = match (first, after) {
            (b'+', [high, low, after @ ..]) => {
                let digit = |ch: &u8| char::from(*ch).to_digit(16);
                (char::from_u32(digit(high)? * 16 + digit(low)?)?, after)
            }
            (b'+', _) => return None,
            _ => (char::from(*first), after),
        };
        value.push(ch);
        rest = after;
    }
    (!sent.is_empty()).then_some(value)
}

/// A size in digits, then nothing or `LAST`.
fn read_bdat(line: &[u8]) -> Result<Request<String>, Error> {
    let line = str::from_utf8(line).map_err(|_| Error::InvalidChunk)?;
    let words: Vec<_> = line.split(' ').filter(|word| !word.is_empty()).collect();
    let (size, is_last) = match words[..] {
        [verb, size] if verb.len() == 4 => (size, false),
        [verb, size, last] if verb.len() == 4 && last.eq_ignore_ascii_case("LAST") => (size, true),
        _ => return Err(Error::InvalidChunk),
    };
    if !size.bytes().all(|ch| ch.is_ascii_digit()) {
        return Err(Error::InvalidChunk);
    }
    match size.parse() {
        Ok(chunk_size) => Ok(Request::Bdat {
            chunk_size,
            is_last,
        }),
        Err(_) => Err(Error::InvalidChunk),
    }
}

/// Whether `address` is all there is between the brackets of the path in
/// `line`, which has no blank at its end, but for a source route.
fn is_between_brackets(line: &[u8], address: &[u8]) -> bool {
    let Some(start) = find(line, b"<") else {
        return false;
    };
    let mut path = &line[start + 1..];
    if path.starts_with(b"@") {
        let Some(route) = find(path, b":") else {
            return false;
        };
        path = &path[route + 1..];
    }
    // A `>` within quotes would leave one of them open.
    let mut quotes = 0;
    let mut bytes = address.iter();
    while let Some(ch) = bytes.next() {
        match ch {
            b'\\' => {
                bytes.next();
            }
            b'"' => quotes += 1,
            _ => {}
        }
    }
    let after = path
        .strip_prefix(address)
        .and_then(|after| after.strip_prefix(b">"));
    quotes % 2 == 0 && after.is_some_and(|after| after.is_empty() || after.starts_with(b" "))
}

fn find(bytes: &[u8], wanted: &[u8]) -> Option<usize> {
    bytes
        .windows(wanted.len())
        .position(|window| window == wanted)
}

/// Where the line with a dot alone starts.
fn end_of_data(rest: &[u8]) -> Option<usize> {
    (0..rest.len()).find(|&at| {
        let before = &rest[..at];
        rest[at..].starts_with(b".\r\n")
            && (at == 0 || before.ends_with(CRLF) && !before.ends_with(b"\r\r\n"))
    })
}

fn chunks_so_far(limits: Limits, chunks: &[u8], is_last: bool) -> Event {
    match chunks.strip_suffix(b"\r") {
        // The LF may start the next chunk.
        Some(before) if !is_last => match text(limits, before, false) {
            Event::Text(Ok(()), _) => Event::Text(Ok(()), chunks.to_vec()),
            refused => refused,
        },
        _ => text(limits, chunks, false),
    }
}

fn text(limits: Limits, message: &[u8], has_added_dots: bool) -> Event {
    let mut lines = Vec::new();
    let mut rest = message;
    while let Some(end) = find(rest, CRLF) {
        lines.push(&rest[..end]);
        rest = &rest[end + CRLF.len()..];
    }
    lines.push(rest);

    if lines
        .iter()
        .any(|line| line.contains(&b'\r') || line.contains(&b'\n'))
    {
        return Event::Text(Err(Error::InvalidFraming), Vec::new());
    }
    if has_added_dots {
        for line in &mut lines {
            *line = line.strip_prefix(b".").unwrap_or(line);
        }
    }
    if lines
        .iter()
        .any(|line| line.len() + CRLF.len() > limits.text_line)
    {
        return Event::Text(Err(Error::LineTooLong), Vec::new());
    }
    Event::Text(Ok(()), lines.join(CRLF))
}
