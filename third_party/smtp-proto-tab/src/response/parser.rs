/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Changed for Tabellarius: a reply is read line by line, within a bound that
 * covers all of it, and holds one code and no control character; an enhanced
 * code is one only when it agrees with the reply; the EHLO reply is read from
 * it, and a keyword is a whole word.
 */

use super::generate::{all_capabilities, is_enhanced_code_of, keyword};
use crate::{request::parser::Rfc5321Parser, *};
use memchr::memchr;
use std::slice::Iter;

/// The longest reply in bytes, all its lines together, their LFs not counted.
pub const MAX_RESPONSE_LENGTH: usize = 4096;

/// Reads the replies of a server.
///
/// An LF ends a line here with or without its CR: nothing in a reply is read
/// as a command, so there is nothing to smuggle into one. After an error the
/// replies cannot be told apart any more, and the connection has to be
/// closed.
#[derive(Default)]
pub struct ResponseReceiver {
    line: Vec<u8>,
    /// The bytes of the lines before.
    bytes_read: usize,
    message: String,
    code: Option<u16>,
    esc: [u16; 3],
}

impl ResponseReceiver {
    /// A receiver of a reply whose code was already read.
    pub fn from_code(code: u16) -> Self {
        Self {
            line: format!("{code:03}").into_bytes(),
            ..Self::default()
        }
    }

    /// Reads one reply, and is ready for the next once it has given it.
    /// What is not UTF-8 in its text shows as U+FFFD, and a control character
    /// as a space: an LF is only ever the end of a line of the reply.
    pub fn parse(&mut self, bytes: &mut Iter<'_, u8>) -> Result<Response<String>, Error> {
        loop {
            let rest = bytes.as_slice();
            let line_end = memchr(LF, rest);
            let (part, tail) = rest.split_at(line_end.unwrap_or(rest.len()));
            *bytes = tail.get(1..).unwrap_or_default().iter();
            if self.bytes_read + self.line.len() + part.len() > MAX_RESPONSE_LENGTH {
                return Err(Error::ResponseTooLong);
            }
            self.line.extend_from_slice(part);
            if line_end.is_none() {
                return Err(Error::NeedsMoreData);
            }

            let line = std::mem::take(&mut self.line);
            self.bytes_read += line.len();
            if let Some(code) = self.push_line(line.strip_suffix(b"\r").unwrap_or(&line))? {
                let response = Response {
                    code,
                    esc: self.esc,
                    message: std::mem::take(&mut self.message),
                };
                self.reset();
                return Ok(response);
            }
        }
    }

    /// Takes in a line, and gives the code of the reply after the last one.
    fn push_line(&mut self, line: &[u8]) -> Result<Option<u16>, Error> {
        let (code, rest) = line
            .split_at_checked(3)
            .filter(|(code, _)| code.iter().all(u8::is_ascii_digit))
            .ok_or(Error::SyntaxError {
                syntax: "Invalid response code",
            })?;
        let code = code
            .iter()
            .fold(0, |code, digit| code * 10 + u16::from(digit - b'0'));
        let (is_last, text) = match rest.split_first() {
            None => (true, rest),
            Some((b' ', text)) => (true, text),
            Some((b'-', text)) => (false, text),
            Some(_) => {
                return Err(Error::SyntaxError {
                    syntax: "Invalid response separator",
                });
            }
        };

        match self.code {
            None => self.code = Some(code),
            Some(first) if first == code => self.message.push('\n'),
            Some(_) => {
                return Err(Error::SyntaxError {
                    syntax: "One code on every line of a response",
                });
            }
        }
        // First: a code that only shows as one would be one to who reads the
        // reply once it is written again.
        let text = shown_on_its_lines(&String::from_utf8_lossy(text));
        self.message
            .push_str(match split_enhanced_code(code, &text) {
                Some((esc, text)) => {
                    self.esc = esc;
                    text
                }
                None => &text,
            });
        Ok(is_last.then_some(code))
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// The enhanced status code `text` starts with, and the text after it. One
/// that contradicts the code of the reply is text.
fn split_enhanced_code(reply_code: u16, text: &str) -> Option<([u16; 3], &str)> {
    let (code, rest) = text.split_once(' ').unwrap_or((text, ""));
    let mut parts = code.split('.').map(|part| {
        part.bytes()
            .all(|ch| ch.is_ascii_digit())
            .then(|| part.parse::<u16>().ok())?
    });
    let esc = [parts.next()??, parts.next()??, parts.next()??];
    if parts.next().is_some() || !is_enhanced_code_of(esc, reply_code) {
        return None;
    }
    Some((esc, rest))
}

impl EhloResponse<String> {
    /// Reads the reply `bytes` starts with, which must be there whole. A
    /// reply that comes in several reads goes through a
    /// [`ResponseReceiver`], then through
    /// [`from_response`](Self::from_response).
    pub fn parse(bytes: &mut Iter<'_, u8>) -> Result<Self, Error> {
        Self::from_response(&ResponseReceiver::default().parse(bytes)?)
    }

    pub fn from_response(reply: &Response<String>) -> Result<Self, Error> {
        if reply.code != 250 {
            return Err(Error::InvalidResponse { code: reply.code });
        }
        let mut response = EhloResponse::default();
        let mut lines = reply.message.split('\n');
        if let Some(greeting) = lines.next() {
            response.hostname = greeting
                .split_once(' ')
                .map_or(greeting, |(hostname, _)| hostname)
                .to_string();
        }
        for line in lines {
            response.push_extension(line);
        }
        Ok(response)
    }

    fn push_extension(&mut self, line: &str) {
        let mut parser = Rfc5321Parser::new(line.as_bytes());
        let word = parser.text();
        let Some(capability) = all_capabilities().find(|&capability| {
            keyword(capability).is_some_and(|keyword| keyword.eq_ignore_ascii_case(&word))
        }) else {
            return;
        };
        self.capabilities |= capability;
        match capability {
            EXT_AUTH => {
                while let Some(mechanism) = parser.mechanism() {
                    self.auth_mechanisms |= mechanism;
                }
            }
            EXT_DELIVER_BY => self.deliver_by = parser.size().unwrap_or(0) as u64,
            EXT_FUTURE_RELEASE => {
                self.future_release_interval = parser.size().unwrap_or(0) as u64;
                self.future_release_datetime = parser
                    .timestamp()
                    .and_then(|datetime| u64::try_from(datetime).ok())
                    .unwrap_or(0);
            }
            EXT_MT_PRIORITY => {
                let name = parser.text();
                self.mt_priority = [MtPriority::Stanag4406, MtPriority::Nsep]
                    .into_iter()
                    .find(|priority| priority.name().eq_ignore_ascii_case(&name))
                    .unwrap_or_default();
            }
            EXT_NO_SOLICITING => {
                let keywords = parser.text();
                self.no_soliciting = (!keywords.is_empty()).then(|| keywords.into_owned());
            }
            EXT_SIZE => self.size = parser.size().unwrap_or(0),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::*;

    use super::{MAX_RESPONSE_LENGTH, ResponseReceiver};
    use crate::response::generate::{BitToString, all_capabilities, keyword};

    #[test]
    fn parse_ehlo() {
        for item in [
            (
                concat!(
                    "250-dbc.mtview.ca.us says hello\n",
                    "250-8BITMIME\n",
                    "250-ATRN\n",
                    "250-AUTH GSSAPI DIGEST-MD5 PLAIN\n",
                    "250-BINARYMIME\n",
                    "250-BURL imap\n",
                    "250-CHECKPOINT\n",
                    "250-CHUNKING\n",
                    "250-CONNEG\n",
                    "250-CONPERM\n",
                    "250-DELIVERBY\n",
                    "250-DSN\n",
                    "250-ENHANCEDSTATUSCODES\n",
                    "250-ETRN\n",
                    "250-EXPN\n",
                    "250-VRFY\n",
                    "250-FUTURERELEASE 1234 2026-08-10T03:00:00Z\n",
                    "250-HELP\n",
                    "250-MT-PRIORITY\n",
                    "250-MTRK\n",
                    "250-NO-SOLICITING net.example:ADV\n",
                    "250-PIPELINING\n",
                    "250-REQUIRETLS\n",
                    "250-RRVS\n",
                    "250-SIZE 1000000\n",
                    "250-SMTPUTF8 ignore\n",
                    "250 STARTTLS\n",
                ),
                Ok(EhloResponse {
                    hostname: "dbc.mtview.ca.us".to_string(),
                    capabilities: EXT_8BIT_MIME
                        | EXT_ATRN
                        | EXT_AUTH
                        | EXT_BINARY_MIME
                        | EXT_BURL
                        | EXT_CHECKPOINT
                        | EXT_CHUNKING
                        | EXT_CONNEG
                        | EXT_CONPERM
                        | EXT_DELIVER_BY
                        | EXT_DSN
                        | EXT_ENHANCED_STATUS_CODES
                        | EXT_ETRN
                        | EXT_EXPN
                        | EXT_VRFY
                        | EXT_FUTURE_RELEASE
                        | EXT_HELP
                        | EXT_MT_PRIORITY
                        | EXT_MTRK
                        | EXT_NO_SOLICITING
                        | EXT_PIPELINING
                        | EXT_REQUIRE_TLS
                        | EXT_RRVS
                        | EXT_SIZE
                        | EXT_SMTP_UTF8
                        | EXT_START_TLS,
                    auth_mechanisms: AUTH_GSSAPI | AUTH_DIGEST_MD5 | AUTH_PLAIN,
                    deliver_by: 0,
                    future_release_interval: 1234,
                    future_release_datetime: 1786330800,
                    mt_priority: MtPriority::Mixer,
                    no_soliciting: Some("net.example:ADV".to_string()),
                    size: 1000000,
                }),
            ),
            (
                concat!(
                    "250-\n",
                    "250-DELIVERBY 240\n",
                    "250-FUTURERELEASE 123\n",
                    "250-MT-PRIORITY MIXER\n",
                    "250-NO-SOLICITING\n",
                    "250-SIZE\n",
                    "250 SMTPUTF8\n",
                ),
                Ok(EhloResponse {
                    hostname: "".to_string(),
                    capabilities: EXT_DELIVER_BY
                        | EXT_FUTURE_RELEASE
                        | EXT_MT_PRIORITY
                        | EXT_NO_SOLICITING
                        | EXT_SIZE
                        | EXT_SMTP_UTF8,
                    auth_mechanisms: 0,
                    deliver_by: 240,
                    future_release_interval: 123,
                    future_release_datetime: 0,
                    mt_priority: MtPriority::Mixer,
                    no_soliciting: None,
                    size: 0,
                }),
            ),
            (
                concat!(
                    "250-dbc.mtview.ca.us says hello\n",
                    "250-FUTURERELEASE\n",
                    "250 MT-PRIORITY STANAG4406\n",
                ),
                Ok(EhloResponse {
                    hostname: "dbc.mtview.ca.us".to_string(),
                    capabilities: EXT_FUTURE_RELEASE | EXT_MT_PRIORITY,
                    auth_mechanisms: 0,
                    deliver_by: 0,
                    future_release_interval: 0,
                    future_release_datetime: 0,
                    mt_priority: MtPriority::Stanag4406,
                    no_soliciting: None,
                    size: 0,
                }),
            ),
            (
                concat!("523-Massive\n", "523-Error\n", "523 Message\n"),
                Err(Error::InvalidResponse { code: 523 }),
            ),
        ] {
            let (response, parsed_response): (&str, Result<EhloResponse<String>, Error>) = item;

            for replacement in ["", "\r\n", " \n", " \r\n"] {
                let response = if !replacement.is_empty() && parsed_response.is_ok() {
                    response.replace('\n', replacement)
                } else {
                    response.to_string()
                };
                assert_eq!(
                    parsed_response,
                    EhloResponse::parse(&mut response.as_bytes().iter()),
                    "failed for {response:?}",
                );
            }
        }
    }

    #[test]
    fn parse_response() {
        let mut all_responses = Vec::new();
        let mut all_parsed_responses = Vec::new();

        for (response, parsed_response, _) in [
            (
                "250 2.1.1 Originator <ned@ymir.claremont.edu> ok\n",
                Response {
                    code: 250,
                    esc: [2, 1, 1],
                    message: "Originator <ned@ymir.claremont.edu> ok".to_string(),
                },
                true,
            ),
            (
                concat!(
                    "551-5.7.1 Forwarding to remote hosts disabled\n",
                    "551 5.7.1 Select another host to act as your forwarder\n"
                ),
                Response {
                    code: 551,
                    esc: [5, 7, 1],
                    message: concat!(
                        "Forwarding to remote hosts disabled\n",
                        "Select another host to act as your forwarder"
                    )
                    .to_string(),
                },
                true,
            ),
            (
                concat!(
                    "550-mailbox unavailable\n",
                    "550 user has moved with no forwarding address\n"
                ),
                Response {
                    code: 550,
                    esc: [0, 0, 0],
                    message: "mailbox unavailable\nuser has moved with no forwarding address"
                        .to_string(),
                },
                false,
            ),
            (
                concat!(
                    "550-mailbox unavailable\n",
                    "550 user has moved with no forwarding address\n"
                ),
                Response {
                    code: 550,
                    esc: [0, 0, 0],
                    message: "mailbox unavailable\nuser has moved with no forwarding address"
                        .to_string(),
                },
                true,
            ),
            (
                concat!(
                    "432-4.8.9\n",
                    "432-4.8.9 Hello\n",
                    "432-4.8.9 \n",
                    "432-4.8.9 ,\n",
                    "432-\n",
                    "432-4\n",
                    "432-4.\n",
                    "432-4.8\n",
                    "432-4.8.9\n",
                    "432 4.8.9 World!\n"
                ),
                Response {
                    code: 432,
                    esc: [4, 8, 9],
                    message: "\nHello\n\n,\n\n4\n4.\n4.8\n\nWorld!".to_string(),
                },
                true,
            ),
            (
                "250 2address.org\n",
                Response {
                    code: 250,
                    esc: [0, 0, 0],
                    message: "2address.org".to_string(),
                },
                true,
            ),
            (
                "250 100.address.org\n",
                Response {
                    code: 250,
                    esc: [0, 0, 0],
                    message: "100.address.org".to_string(),
                },
                true,
            ),
            (
                "250 111111111111\n",
                Response {
                    code: 250,
                    esc: [0, 0, 0],
                    message: "111111111111".to_string(),
                },
                true,
            ),
            (
                "250 99999999999999\n",
                Response {
                    code: 250,
                    esc: [0, 0, 0],
                    message: "99999999999999".to_string(),
                },
                true,
            ),
            (
                "250 2.0.0 Message queued for delivery.\r\n",
                Response {
                    code: 250,
                    esc: [2, 0, 0],
                    message: "Message queued for delivery.".to_string(),
                },
                true,
            ),
            (
                concat!("250-Missing space\n", "250\n", "250 Ignore this"),
                Response {
                    code: 250,
                    esc: [0, 0, 0],
                    message: "Missing space\n".to_string(),
                },
                true,
            ),
        ] {
            assert_eq!(
                parsed_response,
                ResponseReceiver::default()
                    .parse(&mut response.as_bytes().iter())
                    .unwrap(),
                "failed for {response:?}",
            );
            all_responses.extend_from_slice(response.as_bytes());
            all_parsed_responses.push(parsed_response);
        }

        // Test receiver
        for chunk_size in [5, 10, 20, 30, 40, 50, 60] {
            let mut receiver = ResponseReceiver::default();
            let mut parsed_response = all_parsed_responses.clone().into_iter();
            for chunk in all_responses.chunks(chunk_size) {
                let mut bytes = chunk.iter();
                loop {
                    match receiver.parse(&mut bytes) {
                        Ok(response) => {
                            assert_eq!(
                                parsed_response.next(),
                                Some(response),
                                "chunk size {chunk_size}",
                            );
                            receiver.reset();
                        }
                        Err(Error::NeedsMoreData) => {
                            break;
                        }
                        err => panic!("Unexpected error {err:?} for chunk size {chunk_size}"),
                    }
                }
            }
            assert_eq!(parsed_response.next(), None, "chunk size {chunk_size}");
        }
    }

    fn response(bytes: &[u8]) -> Result<Response<String>, Error> {
        ResponseReceiver::default().parse(&mut bytes.iter())
    }

    #[test]
    fn a_reply_reads_the_same_with_crlf_and_in_any_division() {
        let text = concat!(
            "250-2.1.0 one\r\n",
            "250-\r\n",
            "250-2.1\r\n",
            "250-2.1.0\r\n",
            "250 2.1.5 end\r\n",
        );
        let expected = Response {
            code: 250,
            esc: [2, 1, 5],
            message: "one\n\n2.1\n\nend".to_string(),
        };
        assert_eq!(response(text.as_bytes()), Ok(expected.clone()));
        for at in 1..text.len() {
            let mut receiver = ResponseReceiver::default();
            let (first, second) = text.split_at(at);
            assert_eq!(
                receiver.parse(&mut first.as_bytes().iter()),
                Err(Error::NeedsMoreData)
            );
            assert_eq!(
                receiver.parse(&mut second.as_bytes().iter()),
                Ok(expected.clone()),
                "cut at {at}"
            );
        }
    }

    #[test]
    fn a_reply_has_a_longest_length() {
        let longest = MAX_RESPONSE_LENGTH - "250-a\r250 \r".len();
        let of_length = |length: usize| format!("250-a\r\n250 {}\r\n", "b".repeat(length));
        assert!(response(of_length(longest).as_bytes()).is_ok());
        assert_eq!(
            response(of_length(longest + 1).as_bytes()),
            Err(Error::ResponseTooLong)
        );
    }

    #[test]
    fn a_reply_is_bounded_whatever_its_lines_hold() {
        for line in ["250-\r\n", "250-2.0.0\r\n", "250-a\r\n", "2", "250-a"] {
            let mut receiver = ResponseReceiver::default();
            let endless = line.repeat(2 * MAX_RESPONSE_LENGTH);
            let mut bytes = endless.as_bytes().iter();
            assert_eq!(
                receiver.parse(&mut bytes),
                Err(Error::ResponseTooLong),
                "{line:?}"
            );
            assert!(receiver.message.len() + receiver.line.len() <= MAX_RESPONSE_LENGTH);
            assert!(receiver.message.capacity() <= 2 * MAX_RESPONSE_LENGTH);
        }
    }

    #[test]
    fn a_reply_has_one_code() {
        assert!(matches!(
            response(b"250-accepted\r\n550 refused\r\n"),
            Err(Error::SyntaxError { .. })
        ));
        for broken in [
            &b"25\r\n"[..],
            b"\r\n",
            b"2x0 a\r\n",
            b"250+a\r\n",
            b"2500 a\r\n",
        ] {
            assert!(matches!(response(broken), Err(Error::SyntaxError { .. })));
        }
    }

    #[test]
    fn a_status_code_that_does_not_fit_stays_in_the_text() {
        for text in [
            "2.1000.1 a",
            "2.1.1000 a",
            "2.70000.1 a",
            "2.1 a",
            "2.1.5.1 a",
            "2..1 a",
            "+2.1.5 a",
            "2.1.5a",
            // Those of another class than the reply, or of none.
            "5.7.1 a",
            "4.7.1 a",
            "0.0.0 a",
            "3.0.0 a",
        ] {
            assert_eq!(
                response(format!("250 {text}\r\n").as_bytes()),
                Ok(Response {
                    code: 250,
                    esc: [0, 0, 0],
                    message: text.to_string(),
                })
            );
        }
    }

    #[test]
    fn a_part_of_a_status_code_has_three_digits() {
        for (text, esc) in [("5.7.606 a", [5, 7, 606]), ("5.999.999 a", [5, 999, 999])] {
            assert_eq!(
                response(format!("550 {text}\r\n").as_bytes()),
                Ok(Response {
                    code: 550,
                    esc,
                    message: "a".to_string(),
                })
            );
        }
        assert_eq!(
            response(b"354 3.0.0 a\r\n").map(|reply| reply.message),
            Ok("3.0.0 a".to_string())
        );
    }

    #[test]
    fn a_control_character_in_a_reply_shows_as_a_space() {
        assert_eq!(
            response("550-a\0b\u{1b}[2Jc\rd\te\r\r\n550 f\u{85}g\u{202e}h\u{2028}i\r\n".as_bytes())
                .map(|reply| reply.message),
            Ok("a b [2Jc d e \nf g h i".to_string())
        );
        assert_eq!(
            response(b"550 5.7.1\ta\r\n"),
            Ok(Response::new(550, 5, 7, 1, "a".to_string())),
            "what shows as a status code is one"
        );
        let reply = "250-mail\0.example.com\r\n250 NO-SOLICITING a\rb\r\n";
        let parsed = EhloResponse::parse(&mut reply.as_bytes().iter()).expect("a reply");
        assert_eq!(parsed.hostname, "mail");
        assert_eq!(parsed.no_soliciting.as_deref(), Some("a"));
    }

    #[test]
    fn the_severity_is_that_of_the_first_digit() {
        for (codes, severity) in [
            (0..=199, Severity::Invalid),
            (200..=299, Severity::PositiveCompletion),
            (300..=399, Severity::PositiveIntermediate),
            (400..=499, Severity::TransientNegativeCompletion),
            (500..=599, Severity::PermanentNegativeCompletion),
            (600..=999, Severity::Invalid),
        ] {
            for code in [*codes.start(), *codes.end()] {
                let reply = Response::new(code, 0, 0, 0, "");
                assert_eq!(reply.severity(), severity, "{code}");
                assert_eq!(
                    reply.is_positive_completion(),
                    severity == Severity::PositiveCompletion
                );
            }
        }
    }

    #[test]
    fn a_reply_shows_an_enhanced_code_when_it_has_one() {
        assert_eq!(
            Response::new(550, 5, 7, 606, "a").to_string(),
            "Code: 550, Enhanced code: 5.7.606, Message: a"
        );
        assert_eq!(
            Response::new(354, 0, 0, 0, "a").to_string(),
            "Code: 354, Message: a"
        );
    }

    #[test]
    fn text_that_is_not_utf_8_shows_it() {
        assert_eq!(
            response(b"250 a\xe9\r\n").map(|reply| reply.message),
            Ok("a\u{fffd}".to_string())
        );
    }

    #[test]
    fn a_receiver_is_ready_for_the_next_reply() {
        let mut receiver = ResponseReceiver::default();
        let mut bytes = b"250 2.0.0 a\r\n550 b\r\n".iter();
        for expected in [
            Response::new(250, 2, 0, 0, "a".to_string()),
            Response::new(550, 0, 0, 0, "b".to_string()),
        ] {
            assert_eq!(receiver.parse(&mut bytes), Ok(expected));
        }
        assert_eq!(receiver.parse(&mut bytes), Err(Error::NeedsMoreData));
    }

    #[test]
    fn a_reply_may_go_on_after_its_code() {
        let mut receiver = ResponseReceiver::from_code(220);
        assert_eq!(
            receiver.parse(&mut b" mail.example.com\r\n".iter()),
            Ok(Response {
                code: 220,
                esc: [0, 0, 0],
                message: "mail.example.com".to_string(),
            })
        );
    }

    #[test]
    fn an_extension_that_is_cut_does_not_hide_the_next() {
        for line in [
            "ENHANCEDSTATUSCOD",
            "ENHANCEDSTATUSCODE",
            "AUTH",
            "SIZE x",
            "\u{e9}",
        ] {
            let reply = format!("250-mail.example.com\r\n250-{line}\r\n250 STARTTLS\r\n");
            let parsed = EhloResponse::parse(&mut reply.as_bytes().iter()).expect("a reply");
            assert!(parsed.has_capability(EXT_START_TLS), "{line}");
            assert!(!parsed.has_capability(EXT_ENHANCED_STATUS_CODES), "{line}");
        }
    }

    #[test]
    fn a_keyword_is_a_whole_word() {
        for keyword in all_capabilities().filter_map(keyword) {
            for line in [
                format!("{keyword}X"),
                format!("X{keyword}"),
                format!("{keyword}=1"),
                format!("{keyword}\u{e9}"),
                keyword[1..].to_string(),
                keyword[..keyword.len() - 1].to_string(),
            ] {
                let reply = format!("250-mail.example.com\r\n250 {line}\r\n");
                let parsed = EhloResponse::parse(&mut reply.as_bytes().iter()).expect("a reply");
                assert_eq!(parsed.capabilities, 0, "{line}");
            }
        }
    }

    #[test]
    fn a_size_too_large_is_none() {
        let reply = "250-mail.example.com\r\n250 SIZE 184467440737095516155\r\n";
        let parsed = EhloResponse::parse(&mut reply.as_bytes().iter()).expect("a reply");
        assert_eq!((parsed.has_capability(EXT_SIZE), parsed.size), (true, 0));
    }

    /// An offer of every capability, with a value where it has one.
    fn full_offer() -> EhloResponse<String> {
        EhloResponse {
            hostname: "mail.example.com".to_string(),
            capabilities: all_capabilities()
                .filter(|&capability| keyword(capability).is_some())
                .sum(),
            auth_mechanisms: (0..u64::BITS)
                .map(|bit| 1 << bit)
                .filter(|mechanism: &u64| !mechanism.to_mechanism().is_empty())
                .sum(),
            deliver_by: 240,
            future_release_interval: 1234,
            future_release_datetime: 1_786_330_800,
            mt_priority: MtPriority::Nsep,
            no_soliciting: Some("org.example:ADV".to_string()),
            size: 1000,
        }
    }

    fn assert_reads_back(written: &EhloResponse<String>) {
        let mut bytes = Vec::new();
        written.write(&mut bytes).expect("a vector takes it");
        assert_eq!(EhloResponse::parse(&mut bytes.iter()).as_ref(), Ok(written));
        let in_lower_case = bytes.to_ascii_lowercase();
        let parsed = EhloResponse::parse(&mut in_lower_case.iter()).expect("a reply");
        assert_eq!(parsed.capabilities, written.capabilities);
        assert_eq!(parsed.auth_mechanisms, written.auth_mechanisms);
        assert_eq!(parsed.mt_priority, written.mt_priority);
    }

    #[test]
    fn every_offer_reads_back_alone_and_with_the_others() {
        let offer = full_offer();
        assert_reads_back(&offer);
        for capability in all_capabilities() {
            if keyword(capability).is_none() {
                continue;
            }
            let mut alone = EhloResponse::new(offer.hostname.clone());
            alone.capabilities = capability;
            assert_reads_back(&alone);
            match capability {
                EXT_AUTH => alone.auth_mechanisms = offer.auth_mechanisms,
                EXT_DELIVER_BY => alone.deliver_by = offer.deliver_by,
                EXT_FUTURE_RELEASE => {
                    alone.future_release_interval = offer.future_release_interval;
                    alone.future_release_datetime = offer.future_release_datetime;
                }
                EXT_MT_PRIORITY => alone.mt_priority = offer.mt_priority,
                EXT_NO_SOLICITING => alone.no_soliciting = offer.no_soliciting.clone(),
                EXT_SIZE => alone.size = offer.size,
                _ => continue,
            }
            assert_reads_back(&alone);
        }
        for mt_priority in [MtPriority::Mixer, MtPriority::Stanag4406, MtPriority::Nsep] {
            assert_reads_back(&EhloResponse {
                mt_priority,
                ..offer.clone()
            });
        }
    }

    /// A capability that lost its name would be left out of the test above.
    #[test]
    fn every_capability_has_a_name() {
        let first_unnamed = EXT_XFORWARD << 1;
        assert_eq!(full_offer().capabilities, first_unnamed - 1);
    }

    #[test]
    fn the_commands_of_a_relay_are_offered_with_their_attributes() {
        let mut offer = EhloResponse::new("mail.example.com");
        offer.capabilities = EXT_XCLIENT | EXT_XFORWARD;
        let mut bytes = Vec::new();
        offer.write(&mut bytes).expect("a vector takes it");
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            "250-mail.example.com\r\n\
             250-XFORWARD NAME ADDR PORT PROTO HELO IDENT SOURCE\r\n\
             250 XCLIENT NAME ADDR PORT PROTO HELO\r\n"
        );
    }

    #[test]
    fn a_reply_with_the_extensions_of_sendmail_and_of_nsep_is_read() {
        let reply = "250-mail.example.com\r\n250-ONEX\r\n250-VERB\r\n250 MT-PRIORITY NSEP\r\n";
        let parsed = EhloResponse::parse(&mut reply.as_bytes().iter()).expect("a reply");
        assert_eq!(parsed.capabilities, EXT_ONEX | EXT_VERB | EXT_MT_PRIORITY);
        assert_eq!(parsed.mt_priority, MtPriority::Nsep);
    }
}
