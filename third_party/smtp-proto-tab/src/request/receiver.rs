/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Changed for Tabellarius: rewritten so that only CRLF ends a line, that a
 * bare CR or LF is reported wherever it is, that a refused `BDAT` is told
 * apart, that a line and a message tell their refusal before their end, and
 * that the caller gives the longest line, and that of a line that signs in;
 * that a command line is wiped; the receivers that discard, and the one of a
 * plain line, are gone.
 */

//! Cuts what a client sends into commands and message data.
//!
//! Each receiver takes bytes as they are read and answers the same whatever
//! the way they were cut into reads. It leaves in the iterator what comes
//! after the line, the message or the chunk it was reading, and answers
//! [`Error::NeedsMoreData`] when it took in everything.

use std::{borrow::Cow, slice::Iter};

use memchr::{memchr2, memchr3};
use zeroize::{Zeroize, Zeroizing};

use crate::{ClientResponse, Error, Request};

const CR: u8 = b'\r';
const LF: u8 = b'\n';
const CRLF: &[u8] = b"\r\n";
const BDAT: &[u8] = b"BDAT";
const AUTH: &[u8] = b"AUTH";

/// Reads command lines.
///
/// A line ends at its first CRLF. Any other result than
/// [`Error::NeedsMoreData`] is given there, so the next byte is the first of
/// the next line, or of what the command announced: message data after
/// [`Request::Data`] and [`Request::Bdat`], a TLS handshake after
/// [`Request::StartTls`].
///
/// After [`Error::InvalidFraming`] and [`Error::InvalidChunk`] nobody can say
/// what the next byte is, and the connection has to be closed. After any
/// other refusal the next line is a command.
///
/// A line may hold a secret: each is wiped once the next starts, and with the
/// receiver.
pub struct RequestReceiver {
    longest: usize,
    /// The longest line that signs in, for a caller that has one.
    longest_credentials: Option<usize>,
    /// The line read so far, its end excluded; nothing once it is refused.
    line: Zeroizing<Vec<u8>>,
    /// The last line was given out: the next byte starts another.
    is_read: bool,
    /// The last byte is a CR, which is bare unless an LF comes next.
    after_cr: bool,
    /// How many letters of `BDAT` the line starts with, or `None` once it is
    /// another command. Known of a line of any length.
    bdat_letters: Option<usize>,
    refusal: Option<Error>,
}

/// What the line that comes is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    Command,
    /// What a client that signs in answers to a 334.
    Response,
}

impl RequestReceiver {
    /// `longest_line` counts the CRLF, as RFC 5321, section 4.5.3.1.4, does.
    pub fn new(longest_line: usize) -> Self {
        Self {
            longest: longest_line.saturating_sub(CRLF.len()),
            longest_credentials: None,
            line: Zeroizing::default(),
            is_read: false,
            after_cr: false,
            bdat_letters: Some(0),
            refusal: None,
        }
    }

    /// For a server that takes credentials: a line that starts with `AUTH`, and
    /// one of a client that signs in, may have `longest_credentials` bytes, and
    /// past them is refused by [`Error::CredentialsTooLong`].
    pub fn with_credentials(longest_line: usize, longest_credentials: usize) -> Self {
        Self {
            longest_credentials: Some(longest_credentials.saturating_sub(CRLF.len())),
            ..Self::new(longest_line)
        }
    }

    /// Why the line is refused already, though its end is not read. Bad
    /// framing may yet take the place of a line too long.
    pub fn refusal(&self) -> Option<&Error> {
        self.refusal.as_ref()
    }

    /// Reads to the end of one line, or takes in all there is.
    pub fn ingest(&mut self, bytes: &mut Iter<'_, u8>) -> Result<Request<Cow<'_, str>>, Error> {
        let read = self.read_line(bytes, Line::Command);
        if read == Err(Error::NeedsMoreData) {
            return Err(Error::NeedsMoreData);
        }
        let is_bdat = self.bdat_letters.replace(0) == Some(BDAT.len());
        // The client sends its chunk whatever is wrong with the line before it.
        read.and_then(|()| Request::parse(&self.line))
            .map_err(|refusal| {
                if is_bdat && refusal != Error::InvalidFraming {
                    Error::InvalidChunk
                } else {
                    refusal
                }
            })
    }

    /// Reads the line with which a client that signs in answers a 334: no
    /// command, whatever it holds. To be called from there on until it gives
    /// something else than [`Error::NeedsMoreData`].
    pub fn ingest_response(&mut self, bytes: &mut Iter<'_, u8>) -> Result<ClientResponse, Error> {
        self.read_line(bytes, Line::Response)?;
        Ok(ClientResponse::new(&self.line))
    }

    /// Reads to the end of one line, and says what is wrong with it.
    fn read_line(&mut self, bytes: &mut Iter<'_, u8>, kind: Line) -> Result<(), Error> {
        if self.is_read {
            self.is_read = false;
            self.forget_line();
        }

        while let Some(&next) = bytes.as_slice().first() {
            if self.after_cr {
                self.after_cr = false;
                if next == LF {
                    bytes.next();
                    self.is_read = true;
                    return self.refusal.take().map_or(Ok(()), Err);
                }
                self.refuse(Error::InvalidFraming);
            }

            let rest = bytes.as_slice();
            let end = memchr3(CR, LF, 0, rest).unwrap_or(rest.len());
            let (text, tail) = rest.split_at(end);
            self.push(text, kind);
            *bytes = tail.iter();
            match bytes.next() {
                Some(&CR) => self.after_cr = true,
                Some(_) => self.refuse(Error::InvalidFraming),
                None => {}
            }
        }

        Err(Error::NeedsMoreData)
    }

    fn push(&mut self, text: &[u8], kind: Line) {
        if kind == Line::Command {
            self.match_bdat(text);
        }
        if self.refusal.is_some() {
            return;
        }
        let len = self.line.len() + text.len();
        let (longest, refusal) = match self.longest_credentials {
            Some(longest) if kind == Line::Response || self.signs_in(text) => {
                (longest, Error::CredentialsTooLong)
            }
            _ => (self.longest, Error::LineTooLong),
        };
        if len > longest {
            self.refuse(refusal);
            return;
        }
        if len > self.line.capacity() {
            // Grows by doubling, but never past the longest line. To a new
            // buffer: a vector that grows leaves the old one as it was.
            let capacity = len.max(self.line.capacity() * 2).min(longest);
            let mut line = Zeroizing::new(Vec::with_capacity(capacity));
            line.extend_from_slice(&self.line);
            self.line = line;
        }
        self.line.extend_from_slice(text);
    }

    /// Whether the line with `text` after it starts with `AUTH`. Known of every
    /// line long enough to be refused, wherever it is cut.
    fn signs_in(&self, text: &[u8]) -> bool {
        let start = self.line.iter().chain(text).take(AUTH.len());
        start.map(u8::to_ascii_uppercase).eq(AUTH.iter().copied())
    }

    /// Wipes the line, and keeps its buffer for the next one, unless that is
    /// larger than a command needs.
    fn forget_line(&mut self) {
        if self.line.capacity() > self.longest {
            self.line = Zeroizing::default();
        } else {
            self.line.zeroize();
        }
    }

    fn match_bdat(&mut self, text: &[u8]) {
        for ch in text {
            let Some(letters) = self.bdat_letters else {
                return;
            };
            self.bdat_letters = match BDAT.get(letters) {
                None => return,
                Some(letter) if ch.eq_ignore_ascii_case(letter) => Some(letters + 1),
                Some(_) if letters == 0 && matches!(ch, b' ' | b'\t') => Some(0),
                Some(_) => None,
            };
        }
    }

    /// Bad framing outranks a line too long: it may be an attack.
    fn refuse(&mut self, refusal: Error) {
        self.forget_line();
        if self.refusal.is_none() || refusal == Error::InvalidFraming {
            self.refusal = Some(refusal);
        }
    }
}

/// Reads the message that follows [`Request::Data`], up to the line that
/// holds a dot alone.
///
/// The CRLF of the `DATA` command counts as the one before that line, so a
/// message may be empty. Nothing but CRLF `.` CRLF ends a message, and a
/// first CRLF that follows another CR does not count: servers disagree on
/// how many lines `\r\r\n` ends.
///
/// `ingest` appends the message to `message`, without the dots RFC 5321,
/// section 4.5.2, has the client add. At the end it answers `Ok`, or what is
/// wrong with the message as a whole:
///
/// - [`Error::InvalidFraming`]: it holds a bare CR or a bare LF;
/// - [`Error::LineTooLong`]: it holds a text line over the longest.
///
/// Nothing more is appended from there on, but the message is read to its
/// end, since its rest would otherwise be taken for commands. The end may
/// never come: [`refusal`](Self::refusal) tells before it.
pub struct DataReceiver {
    text: TextLines,
    place: Place,
}

/// Where the next byte of a message stands.
#[derive(Clone, Copy)]
enum Place {
    /// At the start of a line.
    LineStart,
    /// After the dot a line starts with.
    Dot,
    /// After that dot and a CR.
    DotCr,
    Within,
}

impl DataReceiver {
    /// `longest_line` counts the CRLF but not the dot the client added, as
    /// RFC 5321, section 4.5.3.1.6, does.
    pub fn new(longest_line: usize) -> Self {
        Self {
            text: TextLines::new(longest_line),
            place: Place::LineStart,
        }
    }

    /// Why the message is refused already, though its end is not read. A
    /// session that answers now has to close the connection: what comes next
    /// is still the message. Bad framing may yet take the place of a line too
    /// long.
    pub fn refusal(&self) -> Option<&Error> {
        self.text.refusal.as_ref()
    }

    pub fn ingest(&mut self, bytes: &mut Iter<'_, u8>, message: &mut Vec<u8>) -> Result<(), Error> {
        while let Some(&next) = bytes.as_slice().first() {
            match (self.place, next) {
                (Place::LineStart, b'.') => {
                    self.place = Place::Dot;
                    bytes.next();
                    continue;
                }
                (Place::Dot, CR) => {
                    self.place = Place::DotCr;
                    bytes.next();
                    continue;
                }
                (Place::DotCr, LF) => {
                    bytes.next();
                    self.place = Place::LineStart;
                    return self.text.end();
                }
                // The CR was not the one of the last line after all.
                (Place::DotCr, _) => {
                    self.text.push(&[CR], message);
                }
                _ => {}
            }
            self.place = if self.text.push_line_of(bytes, message) {
                Place::LineStart
            } else {
                Place::Within
            };
        }
        Err(Error::NeedsMoreData)
    }
}

/// Reads the chunks that follow [`Request::Bdat`] (RFC 3030), one receiver
/// for all those of a message, and a new one for the next message: a client
/// may give one up before its last chunk.
///
/// A chunk is read even when the server refuses it, since it follows the
/// command at once.
///
/// `ingest` appends the chunk to `message` as it came: no dot has a meaning
/// here. At the end of the chunk, which is its size and nothing else, it
/// answers `Ok` or what is wrong with the message so far, as
/// [`DataReceiver`] does. A CRLF may be cut in two by the end of a chunk
/// that is not the last.
pub struct BdatReceiver {
    text: TextLines,
    bytes_left: usize,
    is_last: bool,
}

impl BdatReceiver {
    /// `longest_line` counts the CRLF.
    pub fn new(longest_line: usize) -> Self {
        Self {
            text: TextLines::new(longest_line),
            bytes_left: 0,
            is_last: false,
        }
    }

    /// Starts a chunk, once the one before is read whole. `ingest` must
    /// follow even when nothing was read yet: a chunk may be empty.
    pub fn start_chunk(&mut self, chunk_size: usize, is_last: bool) {
        self.bytes_left = chunk_size;
        self.is_last = is_last;
    }

    /// Why the message is refused already, though the chunk is not read
    /// whole: as [`DataReceiver::refusal`].
    pub fn refusal(&self) -> Option<&Error> {
        self.text.refusal.as_ref()
    }

    pub fn ingest(&mut self, bytes: &mut Iter<'_, u8>, message: &mut Vec<u8>) -> Result<(), Error> {
        let rest = bytes.as_slice();
        let (chunk, tail) = rest.split_at(rest.len().min(self.bytes_left));
        *bytes = tail.iter();
        self.bytes_left -= chunk.len();
        self.text.push(chunk, message);

        if self.bytes_left > 0 {
            Err(Error::NeedsMoreData)
        } else if self.is_last {
            self.text.end()
        } else {
            self.text.verdict()
        }
    }
}

/// The text lines of a message, checked as they are given out.
struct TextLines {
    longest: usize,
    /// The length of the line so far, its end excluded.
    line_len: usize,
    last_cr: LastCr,
    refusal: Option<Error>,
}

/// Whether the last byte is a CR, which is bare unless an LF comes next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LastCr {
    None,
    One,
    /// One that follows another.
    Repeated,
}

impl TextLines {
    fn new(longest_line: usize) -> Self {
        Self {
            longest: longest_line.saturating_sub(CRLF.len()),
            line_len: 0,
            last_cr: LastCr::None,
            refusal: None,
        }
    }

    fn push(&mut self, bytes: &[u8], message: &mut Vec<u8>) {
        let mut bytes = bytes.iter();
        while !bytes.as_slice().is_empty() {
            self.push_line_of(&mut bytes, message);
        }
    }

    /// Takes in the rest of a line, or all there is. Says whether what comes
    /// next follows a CRLF that is one for every reader.
    fn push_line_of(&mut self, bytes: &mut Iter<'_, u8>, message: &mut Vec<u8>) -> bool {
        while !bytes.as_slice().is_empty() {
            let rest = bytes.as_slice();
            let end = memchr2(CR, LF, rest).unwrap_or(rest.len());
            let (text, tail) = rest.split_at(end);
            self.push_text(text, message);
            *bytes = tail.iter();
            match bytes.next() {
                Some(&LF) => return self.push_lf(message),
                Some(_) => self.push_cr(message),
                None => {}
            }
        }
        false
    }

    fn push_text(&mut self, text: &[u8], message: &mut Vec<u8>) {
        if text.is_empty() {
            return;
        }
        if self.last_cr != LastCr::None {
            self.last_cr = LastCr::None;
            self.refusal = Some(Error::InvalidFraming);
        }
        if self.refusal.is_none() {
            let room = self.longest - self.line_len;
            let kept = text.get(..room).unwrap_or(text);
            self.give(kept, message);
            self.line_len += kept.len();
            if kept.len() < text.len() {
                self.refusal = Some(Error::LineTooLong);
            }
        }
    }

    fn push_cr(&mut self, message: &mut Vec<u8>) {
        if self.last_cr == LastCr::None {
            self.last_cr = LastCr::One;
        } else {
            self.last_cr = LastCr::Repeated;
            self.refusal = Some(Error::InvalidFraming);
        }
        self.give(&[CR], message);
    }

    fn push_lf(&mut self, message: &mut Vec<u8>) -> bool {
        let last_cr = self.last_cr;
        self.last_cr = LastCr::None;
        self.line_len = 0;
        if last_cr == LastCr::None {
            self.refusal = Some(Error::InvalidFraming);
        }
        self.give(&[LF], message);
        last_cr == LastCr::One
    }

    fn give(&self, bytes: &[u8], message: &mut Vec<u8>) {
        if self.refusal.is_none() {
            message.extend_from_slice(bytes);
        }
    }

    fn verdict(&self) -> Result<(), Error> {
        self.refusal.clone().map_or(Ok(()), Err)
    }

    /// The message is over: what is wrong with it, and ready for another.
    fn end(&mut self) -> Result<(), Error> {
        if self.last_cr != LastCr::None {
            self.refusal = Some(Error::InvalidFraming);
        }
        self.last_cr = LastCr::None;
        self.line_len = 0;
        self.refusal.take().map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MailFrom, RcptTo};

    /// Longest command line and longest text line of RFC 5321.
    const COMMAND_LINE: usize = 512;
    const TEXT_LINE: usize = 1000;
    /// More than both commands and what they are tested with.
    const CREDENTIALS: usize = 700;

    /// What follows a smuggling attempt in the vectors of the first tests.
    const SMUGGLED: &str = concat!(
        "MAIL FROM:<hello@world.com>\r\n",
        "RCPT TO:<test@domain.com\r\n",
        "DATA\r\n",
    );

    /// Every way tested to cut `stream` into reads: whole, byte by byte, and
    /// in two at every place.
    fn divisions(stream: &[u8]) -> Vec<Vec<&[u8]>> {
        let mut divisions = vec![vec![stream], stream.chunks(1).collect()];
        for at in 0..=stream.len() {
            let (first, second) = stream.split_at(at);
            divisions.push(vec![first, second]);
        }
        divisions
    }

    /// The results of the lines of `stream`, the same for every division.
    fn commands(longest_line: usize, stream: &[u8]) -> Vec<Result<Request<String>, Error>> {
        let mut outcomes = divisions(stream).into_iter().map(|reads| {
            let mut receiver = RequestReceiver::new(longest_line);
            let mut results = Vec::new();
            for read in reads {
                let mut bytes = read.iter();
                loop {
                    match receiver.ingest(&mut bytes).map(Request::into_owned) {
                        Err(Error::NeedsMoreData) => break,
                        result => results.push(result),
                    }
                    assert!(receiver.line.capacity() <= longest_line);
                }
                assert!(bytes.as_slice().is_empty());
                assert!(receiver.line.capacity() <= longest_line);
            }
            results
        });
        let first = outcomes.next().expect("a division");
        for outcome in outcomes {
            assert_eq!(outcome, first, "{:?}", stream.escape_ascii().to_string());
        }
        first
    }

    /// The verdict on the message `stream` starts with, `None` when it does
    /// not end, then what was given out and what comes after the message;
    /// the same for every division.
    type Message = (Option<Result<(), Error>>, String, String);

    fn data(longest_line: usize, stream: &[u8]) -> Message {
        let mut outcomes = divisions(stream).into_iter().map(|reads| {
            let mut receiver = DataReceiver::new(longest_line);
            let mut message = Vec::new();
            let mut verdict = None;
            let mut after = Vec::new();
            for read in reads {
                let mut bytes = read.iter();
                if verdict.is_none() {
                    match receiver.ingest(&mut bytes, &mut message) {
                        Err(Error::NeedsMoreData) => assert!(bytes.as_slice().is_empty()),
                        result => verdict = Some(result),
                    }
                }
                after.extend_from_slice(bytes.as_slice());
            }
            let text = |bytes| String::from_utf8(bytes).expect("ASCII");
            (verdict, text(message), text(after))
        });
        let first = outcomes.next().expect("a division");
        for outcome in outcomes {
            assert_eq!(outcome, first, "{:?}", stream.escape_ascii().to_string());
        }
        first
    }

    fn whole(message: &str) -> Message {
        (Some(Ok(())), message.to_string(), String::new())
    }

    /// What a server that takes credentials reads of `stream`, in which a line
    /// of the client follows each `AUTH`: the same for every division.
    fn signing_in(stream: &[u8]) -> Vec<Result<Request<String>, Error>> {
        let mut outcomes = divisions(stream).into_iter().map(|reads| {
            let mut receiver = RequestReceiver::with_credentials(COMMAND_LINE, CREDENTIALS);
            let mut results = Vec::new();
            let mut is_asked = false;
            for read in reads {
                let mut bytes = read.iter();
                loop {
                    let result = match is_asked {
                        true => {
                            receiver
                                .ingest_response(&mut bytes)
                                .map(|response| Request::Auth {
                                    mechanism: 0,
                                    initial_response: Some(response),
                                })
                        }
                        false => receiver.ingest(&mut bytes).map(Request::into_owned),
                    };
                    assert!(receiver.line.capacity() <= CREDENTIALS);
                    if result == Err(Error::NeedsMoreData) {
                        break;
                    }
                    is_asked = !is_asked && matches!(result, Ok(Request::Auth { .. }));
                    results.push(result);
                }
                assert!(bytes.as_slice().is_empty());
            }
            results
        });
        let first = outcomes.next().expect("a division");
        for outcome in outcomes {
            assert_eq!(outcome, first, "{:?}", stream.escape_ascii().to_string());
        }
        first
    }

    fn response(text: &str) -> Result<Request<String>, Error> {
        Ok(Request::Auth {
            mechanism: 0,
            initial_response: Some(ClientResponse::new(text.as_bytes())),
        })
    }

    fn noop() -> Result<Request<String>, Error> {
        Ok(Request::Noop {
            value: String::new(),
        })
    }

    #[test]
    fn data_receiver() {
        for (stream, message) in [
            (
                vec!["hi\r\n", "..\r\n", ".a\r\n", "\r\n.\r\n"],
                Some("hi\r\n.\r\na\r\n\r\n"),
            ),
            (vec!["\r\na\rb\nc\r\n.d\r\n..\r\n", "\r\n.\r\n"], None),
            // Test SMTP smuggling attempts
            (vec!["\n.\r\n", SMUGGLED, "\r\n.\r\n"], None),
            (vec!["\n.\n", SMUGGLED, "\r\n.\r\n"], None),
            (vec!["\r.\r\n", SMUGGLED, "\r\n.\r\n"], None),
            (vec!["\r.\r", SMUGGLED, "\r\n.\r\n"], None),
        ] {
            let (verdict, given, after) = data(TEXT_LINE, stream.concat().as_bytes());
            match message {
                Some(message) => {
                    assert_eq!((verdict, given.as_str()), (Some(Ok(())), message));
                }
                None => assert_eq!(verdict, Some(Err(Error::InvalidFraming)), "{stream:?}"),
            }
            assert_eq!(after, "", "{stream:?} is read whole");
        }
    }

    #[test]
    fn request_receiver() {
        for (data, expected_requests) in [
            (
                vec![
                    "data\r\n",
                    "start",
                    "tls\r\n",
                    "quit\r\nnoop",
                    " hello\r\nehlo test\r\nvrfy name\r\n",
                    "mail from:<hello",
                    "@world.com>\r\nrcpt to:<",
                    "test@domain.com>\r\n",
                ],
                vec![
                    Request::Data,
                    Request::StartTls,
                    Request::Quit,
                    Request::Noop {
                        value: "hello".to_string(),
                    },
                    Request::Ehlo {
                        host: "test".to_string(),
                    },
                    Request::Vrfy {
                        value: "name".to_string(),
                        smtp_utf8: false,
                    },
                    Request::Mail {
                        from: MailFrom {
                            address: "hello@world.com".to_string(),
                            ..Default::default()
                        },
                    },
                    Request::Rcpt {
                        to: RcptTo {
                            address: "test@domain.com".to_string(),
                            ..Default::default()
                        },
                    },
                ],
            ),
            (
                vec!["d", "a", "t", "a", "\r", "\n", "quit", "\r\n"],
                vec![Request::Data, Request::Quit],
            ),
        ] {
            let mut requests = Vec::new();
            let mut r = RequestReceiver::new(COMMAND_LINE);
            for data in &data {
                let mut bytes = data.as_bytes().iter();
                loop {
                    match r.ingest(&mut bytes) {
                        Ok(request) => {
                            requests.push(request.into_owned());
                            continue;
                        }
                        Err(Error::NeedsMoreData) => {
                            break;
                        }
                        err => panic!("Unexpected error for {data:?}: {err:?}"),
                    }
                }
            }
            assert_eq!(expected_requests, requests);
            let whole: Vec<_> = expected_requests.into_iter().map(Ok).collect();
            assert_eq!(commands(COMMAND_LINE, data.concat().as_bytes()), whole);
        }
    }

    #[test]
    fn only_crlf_ends_a_command_line() {
        let refused = || Err(Error::InvalidFraming);
        for (stream, results) in [
            // Not a line yet, let alone a command.
            ("NOOP\n", vec![]),
            ("NOOP\r", vec![]),
            ("NOOP\nQUIT\n", vec![]),
            ("NOOP\n\r\nNOOP\r\n", vec![refused(), noop()]),
            ("NOOP\nQUIT\r\nNOOP\r\n", vec![refused(), noop()]),
            ("NOOP\rQUIT\r\nNOOP\r\n", vec![refused(), noop()]),
            ("NOOP\r\r\nNOOP\r\n", vec![refused(), noop()]),
            ("\rNOOP\r\nNOOP\r\n", vec![refused(), noop()]),
            ("\nNOOP\r\nNOOP\r\n", vec![refused(), noop()]),
            ("\n\r\nNOOP\r\n", vec![refused(), noop()]),
            ("NO\0OP\r\nNOOP\r\n", vec![refused(), noop()]),
            ("NOOP\r\0\nQUIT\r\nNOOP\r\n", vec![refused(), noop()]),
            ("NOOP\0\r\nNOOP\r\n", vec![refused(), noop()]),
            ("NOOP\r\nNOOP\r\n", vec![noop(), noop()]),
            ("\r\nNOOP\r\n", vec![Err(Error::UnknownCommand), noop()]),
        ] {
            assert_eq!(
                commands(COMMAND_LINE, stream.as_bytes()),
                results,
                "{stream:?}"
            );
        }
    }

    #[test]
    fn a_command_line_has_a_longest_length() {
        let line = |length: usize| format!("NOOP {}\r\n", "a".repeat(length - "NOOP \r\n".len()));
        let longest = Ok(Request::Noop {
            value: "a".repeat(COMMAND_LINE - "NOOP \r\n".len()),
        });
        let stream = format!("{}NOOP\r\n", line(COMMAND_LINE));
        assert_eq!(commands(COMMAND_LINE, stream.as_bytes()), [longest, noop()]);

        for over in [1, 2, 3, 1000] {
            let stream = format!("{}NOOP\r\n", line(COMMAND_LINE + over));
            assert_eq!(
                commands(COMMAND_LINE, stream.as_bytes()),
                [Err(Error::LineTooLong), noop()],
                "{over} bytes over"
            );
        }
        let stream = format!("{}\nNOOP\r\nNOOP\r\n", "a".repeat(COMMAND_LINE));
        assert_eq!(
            commands(COMMAND_LINE, stream.as_bytes()),
            [Err(Error::InvalidFraming), noop()]
        );
    }

    #[test]
    fn an_endless_command_line_takes_no_more_memory_than_the_longest() {
        let mut receiver = RequestReceiver::new(COMMAND_LINE);
        for _ in 0..10_000 {
            assert_eq!(
                receiver.ingest(&mut [b'a'; 100].iter()),
                Err(Error::NeedsMoreData)
            );
            assert!(receiver.line.capacity() <= COMMAND_LINE);
        }
        assert_eq!(
            receiver.ingest(&mut b"\r\n".iter()),
            Err(Error::LineTooLong)
        );
    }

    #[test]
    fn a_line_that_signs_in_has_a_length_of_its_own() {
        // Of a mechanism without a bit, as the one a response is shown with.
        let line = |length: usize| format!("aUtH X {}", "a".repeat(length - 7 - CRLF.len()));
        let longest = line(CREDENTIALS);
        let stream = format!("{longest}\r\n*\r\nNOOP\r\n");
        assert_eq!(
            signing_in(stream.as_bytes()),
            [response(&longest[7..]), response("*"), noop()]
        );
        for (too_long, refusal) in [
            (line(CREDENTIALS + 1), Error::CredentialsTooLong),
            (line(3 * CREDENTIALS), Error::CredentialsTooLong),
            ("NOOP ".repeat(COMMAND_LINE), Error::LineTooLong),
            (
                format!("AUT{}", "H".repeat(CREDENTIALS)),
                Error::CredentialsTooLong,
            ),
        ] {
            let stream = format!("{too_long}\r\nNOOP\r\n");
            assert_eq!(signing_in(stream.as_bytes()), [Err(refusal), noop()]);
        }
        // Whoever takes none has one length for all.
        let stream = format!("{longest}\r\n");
        assert_eq!(
            commands(COMMAND_LINE, stream.as_bytes()),
            [Err(Error::LineTooLong)]
        );
    }

    #[test]
    fn the_answer_of_a_client_that_signs_in_is_no_command() {
        for line in ["", "=", "QUIT", "BDAT 5", "dGVzdA==", "\u{e9}"] {
            let stream = format!("AUTH LOGIN\r\n{line}\r\nNOOP\r\n");
            let asked = Ok(Request::Auth {
                mechanism: crate::AUTH_LOGIN,
                initial_response: None,
            });
            assert_eq!(
                signing_in(stream.as_bytes()),
                [asked, response(line), noop()],
                "{line:?}"
            );
        }
        let too_long = "a".repeat(CREDENTIALS);
        for (line, refusal) in [
            (too_long.as_str(), Error::CredentialsTooLong),
            ("a\nb", Error::InvalidFraming),
            ("a\0b", Error::InvalidFraming),
        ] {
            let stream = format!("AUTH LOGIN\r\n{line}\r\nNOOP\r\n");
            assert_eq!(signing_in(stream.as_bytes())[1..], [Err(refusal), noop()]);
        }
    }

    /// That the bytes are wiped is for `Zeroizing`: no safe code can look.
    #[test]
    fn a_secret_is_not_shown_and_its_buffer_not_kept() {
        let mut receiver = RequestReceiver::with_credentials(COMMAND_LINE, CREDENTIALS);
        let long = format!("AUTH PLAIN {}\r\n", "a".repeat(COMMAND_LINE));
        let taken = receiver.ingest(&mut long.as_bytes().iter());
        assert!(matches!(taken, Ok(Request::Auth { .. })), "{taken:?}");
        assert!(!format!("{taken:?}").contains("aaa"), "{taken:?}");
        assert!(receiver.line.capacity() > COMMAND_LINE);
        assert_eq!(receiver.ingest(&mut b"N".iter()), Err(Error::NeedsMoreData));
        assert!(receiver.line.capacity() <= COMMAND_LINE);
    }

    /// Its chunk follows, and nobody can say how long it is.
    #[test]
    fn a_refused_bdat_is_told_apart_whatever_is_wrong_with_it() {
        let too_long = |start: &str| format!("{start}{}", "a".repeat(COMMAND_LINE));
        for line in [
            "BDAT".to_string(),
            "BDAT x".to_string(),
            "bdat 5 LAST x".to_string(),
            "BDAT\t5".to_string(),
            "\tBDAT 5".to_string(),
            "BDAT 5 \u{e9}".to_string(),
            "BDAT 5\u{1b}".to_string(),
            "BDAT5".to_string(),
            "BDATA 5".to_string(),
            too_long("BDAT 5 "),
            too_long("bDaT"),
            format!("{}BDAT 5", " ".repeat(COMMAND_LINE)),
        ] {
            assert_eq!(
                commands(COMMAND_LINE, format!("{line}\r\n").as_bytes()),
                [Err(Error::InvalidChunk)],
                "{line:?}"
            );
        }
        assert_eq!(
            commands(COMMAND_LINE, b"BDAT 5 \xe9\r\n"),
            [Err(Error::InvalidChunk)]
        );
        for line in ["BDAT 5\nx", "BDAT\0 5", "BDAT 5\r"] {
            assert_eq!(
                commands(COMMAND_LINE, format!("{line}\r\n").as_bytes()),
                [Err(Error::InvalidFraming)],
                "{line:?}"
            );
        }
        for (line, refusal) in [
            ("RCPT TO:<\t>".to_string(), Error::InvalidCharacter),
            ("BDA 5".to_string(), Error::UnknownCommand),
            ("B BDAT 5".to_string(), Error::UnknownCommand),
            ("BDBDAT 5".to_string(), Error::UnknownCommand),
            (too_long("NOOP BDAT 5"), Error::LineTooLong),
        ] {
            // Neither does what one line was tell on the next.
            let stream = format!("BDAT x\r\n{line}\r\nNOOP\r\n");
            assert_eq!(
                commands(COMMAND_LINE, stream.as_bytes()),
                [Err(Error::InvalidChunk), Err(refusal), noop()],
                "{line:?}"
            );
        }
    }

    #[test]
    fn what_follows_a_command_is_left_to_the_caller() {
        let mut receiver = RequestReceiver::new(COMMAND_LINE);
        let mut bytes = b"STARTTLS\r\nNOOP\r\n".iter();
        assert_eq!(receiver.ingest(&mut bytes), Ok(Request::StartTls));
        assert_eq!(bytes.as_slice(), b"NOOP\r\n");
    }

    #[test]
    fn a_dot_alone_after_the_command_ends_an_empty_message() {
        assert_eq!(data(TEXT_LINE, b".\r\n"), whole(""));
        assert_eq!(
            data(TEXT_LINE, b".\r\nQUIT\r\n"),
            (Some(Ok(())), String::new(), "QUIT\r\n".to_string())
        );
    }

    #[test]
    fn a_leading_dot_is_removed() {
        for (stream, message) in [
            ("..\r\n.\r\n", ".\r\n"),
            ("...\r\n.\r\n", "..\r\n"),
            (".a\r\n.\r\n", "a\r\n"),
            ("a.\r\n.\r\n", "a.\r\n"),
            ("a\r\n..b\r\n.\r\n", "a\r\n.b\r\n"),
            ("\r\n\r\n.\r\n", "\r\n\r\n"),
            // Not text, but not a line end either: it is kept.
            ("a\0b\r\n.\r\n", "a\0b\r\n"),
        ] {
            assert_eq!(
                data(TEXT_LINE, stream.as_bytes()),
                whole(message),
                "{stream:?}"
            );
        }
    }

    /// The ways to end a message some server takes, which are not one.
    const FALSE_ENDS: [&str; 18] = [
        "\n.\n",
        "\n.\r",
        "\r.\n",
        "\r.\r",
        "\n.\r\n",
        "\r.\r\n",
        "\r\n.\n",
        "\r\n.\r",
        "\r\n\0.\r\n",
        "\r\n.\0\r\n",
        "\r\r\n.\r\n",
        "\r\r\n.\r\r\n",
        "\r\n.\r\r\n",
        "\r\n\r.\r\n",
        "\r\n\n.\r\n",
        "\n\n.\r\n",
        "\n\r.\r\n",
        "\r\n .\r\n",
    ];

    #[test]
    fn only_a_dot_between_two_crlf_ends_a_message() {
        for start in ["", "text"] {
            for false_end in FALSE_ENDS {
                let without_crlf = false_end.replace("\r\n", "");
                let is_bare = without_crlf.contains(['\r', '\n']) || false_end.contains("\r\r\n");
                let refusal = if is_bare {
                    Err(Error::InvalidFraming)
                } else {
                    Ok(())
                };

                let stream = format!("{start}{false_end}");
                let (verdict, ..) = data(TEXT_LINE, stream.as_bytes());
                assert_eq!(verdict, None, "{stream:?} ends nothing");

                let stream = format!("{start}{false_end}{SMUGGLED}smuggled\r\n.\r\nQUIT\r\n");
                let (verdict, given, after) = data(TEXT_LINE, stream.as_bytes());
                assert_eq!(verdict, Some(refusal), "{stream:?}");
                assert_eq!(after, "QUIT\r\n", "{stream:?}");
                assert_eq!(given.contains("MAIL FROM"), !is_bare, "{stream:?}");
            }
        }
    }

    #[test]
    fn nothing_is_given_out_after_a_bare_line_end() {
        for (stream, given) in [
            ("ab\ncd\r\n.\r\n", "ab"),
            ("ab\rcd\r\n.\r\n", "ab\r"),
            ("ab\r\n.\rcd\r\n.\r\n", "ab\r\n\r"),
        ] {
            assert_eq!(
                data(TEXT_LINE, stream.as_bytes()),
                (
                    Some(Err(Error::InvalidFraming)),
                    given.to_string(),
                    String::new()
                ),
                "{stream:?}"
            );
        }
    }

    #[test]
    fn the_refusal_of_a_line_is_told_before_its_end() {
        let mut receiver = RequestReceiver::new(COMMAND_LINE);
        let long = "a".repeat(COMMAND_LINE);
        // A CR may yet have its LF, and bad framing outranks the length.
        for (part, refusal) in [
            ("NOOP\r", None),
            ("\nNOOP", None),
            ("\0", Some(Error::InvalidFraming)),
            ("\r\nNOOP", None),
            (&*long, Some(Error::LineTooLong)),
            ("\r", Some(Error::LineTooLong)),
            ("a", Some(Error::InvalidFraming)),
            ("\r\nNOOP", None),
            ("\n", Some(Error::InvalidFraming)),
        ] {
            let mut bytes = part.as_bytes().iter();
            while receiver.ingest(&mut bytes) != Err(Error::NeedsMoreData) {}
            assert_eq!(receiver.refusal(), refusal.as_ref(), "{part:?}");
        }
    }

    #[test]
    fn a_refusal_is_told_before_the_end() {
        let long = "a".repeat(TEXT_LINE);
        let too_long = |rest: &str| format!("{long}{rest}");
        for (text, refusal) in [
            ("a\r\nb".to_string(), None),
            ("a\r".to_string(), None),
            // The end of a message whose last line ends in two CR, which
            // only a timeout would tell the session.
            ("a\r\r\n.\r\n".to_string(), Some(Error::InvalidFraming)),
            ("a\n".to_string(), Some(Error::InvalidFraming)),
            ("a\rb".to_string(), Some(Error::InvalidFraming)),
            (too_long(""), Some(Error::LineTooLong)),
            (too_long("\r\nb"), Some(Error::LineTooLong)),
            (too_long("\r\nb\n"), Some(Error::InvalidFraming)),
        ] {
            for reads in divisions(text.as_bytes()) {
                let mut data = DataReceiver::new(TEXT_LINE);
                let mut chunks = BdatReceiver::new(TEXT_LINE);
                chunks.start_chunk(text.len() + 1, true);
                for read in reads {
                    assert_eq!(
                        data.ingest(&mut read.iter(), &mut Vec::new()),
                        Err(Error::NeedsMoreData)
                    );
                    assert_eq!(
                        chunks.ingest(&mut read.iter(), &mut Vec::new()),
                        Err(Error::NeedsMoreData)
                    );
                }
                assert_eq!(data.refusal(), refusal.as_ref(), "{text:?}");
                assert_eq!(chunks.refusal(), refusal.as_ref(), "{text:?}");
            }
        }
    }

    #[test]
    fn a_text_line_has_a_longest_length() {
        let content = "a".repeat(TEXT_LINE - CRLF.len());
        for (stream, message) in [
            (format!("{content}\r\n.\r\n"), format!("{content}\r\n")),
            // The dot the client adds does not count.
            (format!("..{content}\r\n.\r\n").replacen('a', "", 1), {
                format!(".{content}\r\n").replacen('a', "", 1)
            }),
            (
                format!("{content}\r\n{content}\r\n.\r\n"),
                format!("{content}\r\n{content}\r\n"),
            ),
        ] {
            assert_eq!(data(TEXT_LINE, stream.as_bytes()), whole(&message));
        }
        let refused = |refusal| (Some(Err(refusal)), content.clone(), String::new());
        for over in ["a", "aa", "aaa\r\nb"] {
            let stream = format!("{content}{over}\r\n.\r\n");
            assert_eq!(
                data(TEXT_LINE, stream.as_bytes()),
                refused(Error::LineTooLong)
            );
        }
        let stream = format!("{content}a\n\r\n.\r\n");
        assert_eq!(
            data(TEXT_LINE, stream.as_bytes()),
            refused(Error::InvalidFraming)
        );
    }

    #[test]
    fn a_receiver_is_ready_for_another_message() {
        let mut receiver = DataReceiver::new(TEXT_LINE);
        let mut bytes = b"a\nb\r\n.\r\n.\r\nc\r\n.\r\n".iter();
        let mut message = Vec::new();
        assert_eq!(
            receiver.ingest(&mut bytes, &mut message),
            Err(Error::InvalidFraming)
        );
        assert_eq!(receiver.ingest(&mut bytes, &mut message), Ok(()));
        message.clear();
        assert_eq!(receiver.ingest(&mut bytes, &mut message), Ok(()));
        assert_eq!(message, b"c\r\n");
    }

    /// The verdict on each chunk, the message and what comes after it, the
    /// same for every division. The last chunk is the last of the message.
    fn chunks(longest_line: usize, chunks: &[&str]) -> (Vec<Result<(), Error>>, String) {
        let stream = chunks.concat() + "QUIT\r\n";
        let mut outcomes = divisions(stream.as_bytes()).into_iter().map(|reads| {
            let mut receiver = BdatReceiver::new(longest_line);
            let mut message = Vec::new();
            let mut verdicts = Vec::new();
            let mut after = Vec::new();
            for read in reads {
                let mut bytes = read.iter();
                while let Some(chunk) = chunks.get(verdicts.len()) {
                    if receiver.bytes_left == 0 {
                        receiver.start_chunk(chunk.len(), verdicts.len() + 1 == chunks.len());
                    }
                    match receiver.ingest(&mut bytes, &mut message) {
                        Err(Error::NeedsMoreData) => {
                            assert!(bytes.as_slice().is_empty());
                            break;
                        }
                        verdict => verdicts.push(verdict),
                    }
                }
                after.extend_from_slice(bytes.as_slice());
            }
            assert_eq!(after, b"QUIT\r\n", "the sizes of {chunks:?} are honored");
            (verdicts, String::from_utf8(message).expect("ASCII"))
        });
        let first = outcomes.next().expect("a division");
        for outcome in outcomes {
            assert_eq!(outcome, first, "{chunks:?}");
        }
        first
    }

    #[test]
    fn chunks_are_given_as_they_came() {
        for (parts, message) in [
            (&["a\r\n.\r\n..b\r\n"][..], "a\r\n.\r\n..b\r\n"),
            (&["", "a", "", "b\r\n", ""], "ab\r\n"),
            (&["a\r", "\nb\r", "", "\n"], "a\r\nb\r\n"),
            (&["no line end"], "no line end"),
            (&[""], ""),
        ] {
            let (verdicts, given) = chunks(TEXT_LINE, parts);
            assert!(verdicts.iter().all(Result::is_ok), "{parts:?}");
            assert_eq!(given, message);
        }
    }

    #[test]
    fn a_bare_line_end_is_reported_in_and_across_chunks() {
        let refused = || Err(Error::InvalidFraming);
        for (parts, expected) in [
            (&["a\nb\r\n"][..], vec![refused()]),
            (&["a\rb\r\n"], vec![refused()]),
            (&["a\r"], vec![refused()]),
            (&["a\r", ""], vec![Ok(()), refused()]),
            (&["a\r", "b\r\n"], vec![Ok(()), refused()]),
            (&["a\r", "\r\n"], vec![Ok(()), refused()]),
            (&["a", "\nb\r\n"], vec![Ok(()), refused()]),
            (
                &["a\nb", "c\r\n", "d"],
                vec![refused(), refused(), refused()],
            ),
        ] {
            assert_eq!(chunks(TEXT_LINE, parts).0, expected, "{parts:?}");
        }
    }

    #[test]
    fn a_text_line_has_a_longest_length_across_chunks() {
        let half = "a".repeat((TEXT_LINE - CRLF.len()) / 2);
        assert_eq!(
            chunks(TEXT_LINE, &[&half, &half, "\r\n"]).0,
            [Ok(()), Ok(()), Ok(())]
        );
        assert_eq!(
            chunks(TEXT_LINE, &[&half, &half, "a", "\r\n"]).0,
            [
                Ok(()),
                Ok(()),
                Err(Error::LineTooLong),
                Err(Error::LineTooLong)
            ]
        );
    }

    /// Each message leaves something behind: a refusal, a CR, a line length.
    #[test]
    fn nothing_of_a_message_is_left_after_its_last_chunk() {
        let longest = "a".repeat(TEXT_LINE - CRLF.len());
        for (message, verdict) in [
            ("a\nb", Err(Error::InvalidFraming)),
            ("a\r", Err(Error::InvalidFraming)),
            ("a\r\r", Err(Error::InvalidFraming)),
            (longest.as_str(), Ok(())),
        ] {
            for next in ["b\r\n", "\r\n", &longest] {
                let mut receiver = BdatReceiver::new(TEXT_LINE);
                receiver.start_chunk(message.len(), true);
                assert_eq!(
                    receiver.ingest(&mut message.as_bytes().iter(), &mut Vec::new()),
                    verdict,
                    "{message:?}"
                );
                assert_eq!(receiver.refusal(), None);
                let mut given = Vec::new();
                receiver.start_chunk(next.len(), true);
                assert_eq!(
                    receiver.ingest(&mut next.as_bytes().iter(), &mut given),
                    Ok(()),
                    "{next:?} after {message:?}"
                );
                assert_eq!(given, next.as_bytes());
            }
        }
    }

    #[test]
    fn the_largest_chunk_does_not_overflow() {
        let mut receiver = BdatReceiver::new(TEXT_LINE);
        let mut message = Vec::new();
        receiver.start_chunk(usize::MAX, true);
        assert_eq!(
            receiver.ingest(&mut b"abc".iter(), &mut message),
            Err(Error::NeedsMoreData)
        );
        assert_eq!(receiver.bytes_left, usize::MAX - 3);
    }
}
