/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Changed for Tabellarius: the parser is given one whole line, so it neither
 * looks for the end of it nor reads past it; addresses and the type of ORCPT
 * are kept as they were written, and so is the whole name of EHLO; numbers
 * out of the range of their RFC, dates that are not whole, repeated or
 * contradictory parameters, broken xtext, open quotes and words no command
 * takes are refused; mechanisms are read by the names they are written with;
 * `XCLIENT` and `XFORWARD` are commands; an initial response is told apart from
 * none.
 */

use std::borrow::Cow;
use std::slice::Iter;

use memchr::{memchr, memchr2};

use crate::response::generate::BitToString;
use crate::*;

use super::address::{path_end, recipient, sender};
use super::forwarded::{XCLIENT_ATTRIBUTES, XFORWARD_ATTRIBUTES, forwarded_client};
use super::scan::{TOKEN_UPPER, find_non_atext};
use super::*;

/// The longest name of `EHLO`, `HELO` and `LHLO`: that of a domain.
const MAX_NAME_LEN: usize = 255;
/// The longest string of `VRFY` and `EXPN`, and the longest address, decoded,
/// of the parameter `AUTH`.
const MAX_STRING_LEN: usize = 256;
/// Decoded, as the next (RFC 3461, section 5.4, which counts them encoded:
/// what it has a server take is taken).
const MAX_ENVID_LEN: usize = 100;
const MAX_ORIGINAL_RECIPIENT_LEN: usize = 500;
const MAX_FUTURE_RELEASE_INTERVAL: usize = 999_999_999;
/// The type of an `ORCPT` whose address is not xtext (RFC 6533, section 3).
const ADDRESS_TYPE_UTF_8: &str = "utf-8";

const MAIL_SYNTAX: &str = "MAIL FROM:<reverse-path> [parameters]";
const RCPT_SYNTAX: &str = "RCPT TO:<forward-path> [parameters]";
const XCLIENT_SYNTAX: &str = "XCLIENT attribute=value [attribute=value]";
const XFORWARD_SYNTAX: &str = "XFORWARD attribute=value [attribute=value]";

impl<'a> Request<Cow<'a, str>> {
    /// Parses the text of one command line, without its CRLF.
    pub(crate) fn parse(line: &'a [u8]) -> Result<Request<Cow<'a, str>>, Error> {
        // RFC 5321, section 4.1.1, asks to tolerate white space at the end.
        let text_len = line
            .iter()
            .rposition(|ch| !matches!(ch, b' ' | b'\t'))
            .map_or(0, |last| last + 1);
        let line = line.get(..text_len).unwrap_or_default();
        if !str::from_utf8(line).is_ok_and(|text| !text.contains(is_out_of_line)) {
            return Err(Error::InvalidCharacter);
        }

        let mut parser = Rfc5321Parser::new(line);
        let command = parser.hashed_value();
        if !parser.stop_char.is_ascii_whitespace() {
            return Err(Error::UnknownCommand);
        }

        match command {
            RCPT => {
                let path = parser.path(TO).ok_or(Error::SyntaxError {
                    syntax: RCPT_SYNTAX,
                })?;
                let to = recipient(path).ok_or(Error::InvalidRecipientAddress)?;
                Ok(Request::Rcpt {
                    to: parser.rcpt_to_parameters(to.into())?,
                })
            }
            MAIL => {
                let path = parser.path(FROM).ok_or(Error::SyntaxError {
                    syntax: MAIL_SYNTAX,
                })?;
                let from = sender(path).ok_or(Error::InvalidSenderAddress)?;
                Ok(Request::Mail {
                    from: parser.mail_from_parameters(from.into())?,
                })
            }
            DATA => parser.without_parameters(Request::Data, "DATA"),
            EHLO => match parser.host() {
                Some(host) => Ok(Request::Ehlo { host }),
                None => Err(Error::SyntaxError {
                    syntax: "EHLO domain",
                }),
            },
            BDAT => {
                let chunk_size = parser.size().ok_or(Error::InvalidChunk)?;
                let is_last = parser.stop_char != LF;
                if is_last
                    && (parser.stop_char != b' '
                        || parser.hashed_value() != LAST
                        || parser.stop_char != LF)
                {
                    return Err(Error::InvalidChunk);
                }
                Ok(Request::Bdat {
                    chunk_size,
                    is_last,
                })
            }
            AUTH => {
                if parser.stop_char != LF
                    && let Some(mechanism) = parser.mechanism()
                {
                    parser.skip_spaces();
                    let initial_response = parser.text();
                    if parser.stop_char == LF {
                        return Ok(Request::Auth {
                            mechanism,
                            initial_response: (!initial_response.is_empty())
                                .then(|| ClientResponse::new(initial_response.as_bytes())),
                        });
                    }
                }
                Err(Error::SyntaxError {
                    syntax: "AUTH mechanism [initial-response]",
                })
            }
            EXPN => match parser.mailbox_query() {
                Some((value, smtp_utf8)) => Ok(Request::Expn { value, smtp_utf8 }),
                None => Err(Error::SyntaxError {
                    syntax: "EXPN string",
                }),
            },
            NOOP => match parser.string() {
                Some(value) => Ok(Request::Noop { value }),
                None => Err(Error::SyntaxError {
                    syntax: "NOOP [string]",
                }),
            },
            QUIT => parser.without_parameters(Request::Quit, "QUIT"),
            LHLO => match parser.host() {
                Some(host) => Ok(Request::Lhlo { host }),
                None => Err(Error::SyntaxError {
                    syntax: "LHLO domain",
                }),
            },
            RSET => parser.without_parameters(Request::Rset, "RSET"),
            VRFY => match parser.mailbox_query() {
                Some((value, smtp_utf8)) => Ok(Request::Vrfy { value, smtp_utf8 }),
                None => Err(Error::SyntaxError {
                    syntax: "VRFY string",
                }),
            },
            HELP => match parser.string() {
                Some(value) => Ok(Request::Help { value }),
                None => Err(Error::SyntaxError {
                    syntax: "HELP [string]",
                }),
            },
            STARTTLS => parser.without_parameters(Request::StartTls, "STARTTLS"),
            ETRN => match parser.string() {
                Some(name) if !name.is_empty() && parser.stop_char == LF => {
                    Ok(Request::Etrn { name })
                }
                _ => Err(Error::SyntaxError {
                    syntax: "ETRN name",
                }),
            },
            ATRN => {
                let mut domains = Vec::new();
                loop {
                    let domain = parser.seek_char(b',');
                    if !domain.is_empty() {
                        domains.push(domain);
                    }
                    if parser.stop_char != b',' {
                        break;
                    }
                }
                if !domains.is_empty() && parser.stop_char == LF {
                    return Ok(Request::Atrn { domains });
                }
                Err(Error::SyntaxError {
                    syntax: "ATRN domain[,domain]",
                })
            }
            BURL => {
                let uri = parser.text();
                if !uri.is_empty() {
                    match parser.hashed_value() {
                        LAST if parser.stop_char == LF => {
                            return Ok(Request::Burl { uri, is_last: true });
                        }
                        0 if parser.stop_char == LF => {
                            return Ok(Request::Burl {
                                uri,
                                is_last: false,
                            });
                        }
                        _ => (),
                    }
                }
                Err(Error::SyntaxError {
                    syntax: "BURL absolute-uri [LAST]",
                })
            }
            HELO => match parser.host() {
                Some(host) => Ok(Request::Helo { host }),
                None => Err(Error::SyntaxError {
                    syntax: "HELO domain",
                }),
            },
            XCLIENT => Ok(Request::Xclient {
                client: forwarded_client(XCLIENT_ATTRIBUTES, XCLIENT_SYNTAX, parser.rest()),
            }),
            XFORWARD => Ok(Request::Xforward {
                client: forwarded_client(XFORWARD_ATTRIBUTES, XFORWARD_SYNTAX, parser.rest()),
            }),
            _ => Err(Error::UnknownCommand),
        }
    }
}

/// Reads one line, given without its end, which holds no LF. Each method
/// takes in the byte that stops it and leaves it in `stop_char`: LF once the
/// line is at its end.
pub(crate) struct Rfc5321Parser<'y> {
    bytes: Iter<'y, u8>,
    pub(crate) stop_char: u8,
}

impl<'y> Rfc5321Parser<'y> {
    pub(crate) fn new(line: &'y [u8]) -> Self {
        Rfc5321Parser {
            bytes: line.iter(),
            stop_char: 0,
        }
    }

    pub(crate) fn hashed_value(&mut self) -> u64 {
        let mut value: u64 = 0;
        let mut shift = 0;

        for &ch in &mut self.bytes {
            let token = TOKEN_UPPER[ch as usize];
            if token != 0 && shift < 64 {
                value |= (token as u64) << shift;
                shift += 8;
            } else if ch != b' ' || value != 0 {
                self.stop_char = ch;
                return value;
            }
        }

        self.stop_char = LF;
        value
    }

    pub(crate) fn hashed_value_long(&mut self) -> u128 {
        let mut value: u128 = 0;
        let mut shift = 0;

        for &ch in &mut self.bytes {
            let token = TOKEN_UPPER[ch as usize];
            if token != 0 && shift < 128 {
                value |= (token as u128) << shift;
                shift += 8;
            } else if ch != b' ' || value != 0 {
                self.stop_char = ch;
                return value;
            }
        }

        self.stop_char = LF;
        value
    }

    /// The path of `MAIL FROM` or `RCPT TO`, between its brackets.
    fn path(&mut self, keyword: u64) -> Option<&'y str> {
        if self.hashed_value() != keyword {
            return None;
        }
        // RFC 5321 has no space there, but clients that send one exist.
        if self.stop_char == b' ' {
            self.next_char();
        }
        if self.stop_char != b':' || self.next_char() != b'<' {
            return None;
        }
        let text = self.bytes.as_slice();
        let (path, rest) = text.split_at_checked(path_end(text)?)?;
        let (_, rest) = rest.split_first()?;
        self.bytes = rest.iter();
        if !self.is_after_word() {
            return None;
        }
        str::from_utf8(path).ok()
    }

    /// Whether a word is over: a space, which becomes the stop, or the end of
    /// the line comes next.
    fn is_after_word(&mut self) -> bool {
        self.stop_char = self.bytes.next().copied().unwrap_or(LF);
        self.stop_char.is_ascii_whitespace()
    }

    fn without_parameters<T>(
        &mut self,
        request: Request<T>,
        syntax: &'static str,
    ) -> Result<Request<T>, Error> {
        if self.stop_char == LF {
            Ok(request)
        } else {
            Err(Error::SyntaxError { syntax })
        }
    }

    /// The rest of the line, since some devices send a name with spaces.
    fn host(&mut self) -> Option<Cow<'y, str>> {
        self.skip_spaces();
        let host = self.text_until(None);
        (1..=MAX_NAME_LEN).contains(&host.len()).then_some(host)
    }

    /// The text up to the byte at `end`, which becomes the stop, or up to the
    /// end of the line.
    fn text_until(&mut self, end: Option<usize>) -> Cow<'y, str> {
        let rest = self.bytes.as_slice();
        let (text, tail) = rest
            .split_at_checked(end.unwrap_or(rest.len()))
            .unwrap_or((rest, &[]));
        self.stop_char = tail.first().copied().unwrap_or(LF);
        self.bytes = tail.get(1..).unwrap_or_default().iter();
        // Lossless for a command, which is UTF-8 and is cut at ASCII bytes.
        String::from_utf8_lossy(text)
    }

    /// What is left of the line.
    fn rest(&self) -> &'y str {
        // UTF-8 as the line is, which is cut at ASCII bytes.
        str::from_utf8(self.bytes.as_slice()).unwrap_or_default()
    }

    fn skip_spaces(&mut self) {
        while let Some(rest) = self.bytes.as_slice().strip_prefix(b" ") {
            self.bytes = rest.iter();
        }
    }

    /// A word, or a quoted string without its quotes and escapes. Empty where
    /// there is none, and `None` where quotes are left open or touch anything
    /// but a space.
    fn string(&mut self) -> Option<Cow<'y, str>> {
        self.skip_spaces();
        let Some(quoted) = self.bytes.as_slice().strip_prefix(b"\"") else {
            return Some(self.text()).filter(|word| !word.contains('"'));
        };
        self.bytes = quoted.iter();
        let mut value = Vec::new();
        while let Some(&ch) = self.bytes.next() {
            match ch {
                b'"' => return self.is_after_word().then(|| value.into_string().into()),
                b'\\' => value.push(*self.bytes.next()?),
                _ => value.push(ch),
            }
        }
        None
    }

    /// The argument of `VRFY` and `EXPN`, and whether `SMTPUTF8`, the one
    /// parameter they have (RFC 6531, section 3.1), comes after it.
    fn mailbox_query(&mut self) -> Option<(Cow<'y, str>, bool)> {
        let value = self
            .string()
            .filter(|value| (1..=MAX_STRING_LEN).contains(&value.len()))?;
        let smtp_utf8 = self.stop_char != LF;
        if smtp_utf8 && (self.hashed_value_long() != SMTPUTF8 || self.stop_char != LF) {
            return None;
        }
        Some((value, smtp_utf8))
    }

    /// A word, which a space ends.
    pub(crate) fn text(&mut self) -> Cow<'y, str> {
        let end = memchr(b' ', self.bytes.as_slice());
        self.text_until(end)
    }

    fn original_recipient(&mut self) -> Option<OriginalRecipient<Cow<'y, str>>> {
        let kind = self.text_until(memchr2(b' ', b';', self.bytes.as_slice()));
        if self.stop_char != b';' || kind.is_empty() || !is_ascii_atom(&kind) {
            return None;
        }
        let address = if kind.eq_ignore_ascii_case(ADDRESS_TYPE_UTF_8) {
            decode_embedded_unicode(self.text())
        } else {
            decode_xtext(self.text())
        }?;
        (1..=MAX_ORIGINAL_RECIPIENT_LEN)
            .contains(&address.len())
            .then_some(OriginalRecipient { kind, address })
    }

    fn seek_char(&mut self, stop_char: u8) -> Cow<'y, str> {
        self.skip_spaces();
        let end = memchr2(b' ', stop_char, self.bytes.as_slice());
        self.text_until(end)
    }

    fn next_char(&mut self) -> u8 {
        self.stop_char = self.bytes.find(|&&ch| ch != b' ').copied().unwrap_or(LF);
        self.stop_char
    }

    /// A number, or `None` where there is none or one too large to hold.
    pub(crate) fn size(&mut self) -> Option<usize> {
        let mut value = Some(0usize);
        let mut has_digits = false;

        self.stop_char = LF;
        for &ch in &mut self.bytes {
            if ch.is_ascii_digit() {
                let digit = usize::from(ch - b'0');
                value = value.and_then(|value| value.checked_mul(10)?.checked_add(digit));
                has_digits = true;
            } else if ch != b' ' || has_digits {
                self.stop_char = ch;
                break;
            }
        }
        value.filter(|_| has_digits)
    }

    /// The seconds of `BY`: a sign or none, then one to nine digits (RFC
    /// 2852, section 4).
    fn by_time(&mut self) -> Option<i64> {
        let text = self.text_until(memchr2(b' ', b';', self.bytes.as_slice()));
        let digits = text.strip_prefix(['+', '-']).unwrap_or(&text);
        let is_time =
            (1..=9).contains(&digits.len()) && digits.bytes().all(|ch| ch.is_ascii_digit());
        is_time.then(|| text.parse().ok())?
    }

    /// From -9 to 9, in the one way each is written (RFC 6710, section 7).
    fn priority(&mut self) -> Option<i64> {
        match self.text().as_bytes() {
            [digit @ b'0'..=b'9'] => Some(i64::from(digit - b'0')),
            [b'-', digit @ b'1'..=b'9'] => Some(-i64::from(digit - b'0')),
            _ => None,
        }
    }

    fn one_of(&mut self, wanted: &[u8]) -> Option<u8> {
        self.bytes.next().copied().filter(|ch| wanted.contains(ch))
    }

    /// A number of `count` digits, no more than a `u32` holds.
    fn digits(&mut self, count: usize) -> Option<u32> {
        (0..count).try_fold(0, |value, _| {
            let digit = self.one_of(b"0123456789")?;
            Some(value * 10 + u32::from(digit - b'0'))
        })
    }

    /// A date and time of RFC 3339, all its fields there and each of its own
    /// width. A fraction of a second is left out.
    pub(crate) fn timestamp(&mut self) -> Option<i64> {
        let year = self.digits(4)?;
        self.one_of(b"-")?;
        let month = self.digits(2)?;
        self.one_of(b"-")?;
        let day = self.digits(2)?;
        self.one_of(b"Tt")?;
        let hour = self.digits(2)?;
        self.one_of(b":")?;
        let minute = self.digits(2)?;
        self.one_of(b":")?;
        let second = self.digits(2)?;
        let mut zone = self.one_of(b".Zz+-")?;
        if zone == b'.' {
            self.digits(1)?;
            zone = loop {
                let next = self.one_of(b"0123456789Zz+-")?;
                if !next.is_ascii_digit() {
                    break next;
                }
            };
        }
        let (zone_hour, zone_minute, zone_multiplier) = match zone {
            b'Z' | b'z' => (0, 0, 0),
            sign => {
                let hour = self.digits(2)?;
                self.one_of(b":")?;
                let minute = self.digits(2)?;
                (hour, minute, if sign == b'+' { -1 } else { 1 })
            }
        };
        self.stop_char = self.bytes.next().copied().unwrap_or(LF);

        let is_valid = (1..=days_in_month(year, month)).contains(&day)
            && hour <= 23
            && minute <= 59
            && second <= 60
            && zone_hour <= 23
            && zone_minute <= 59;
        if !is_valid {
            return None;
        }

        // Ported from https://github.com/protocolbuffers/upb/blob/22182e6e/upb/json_decode.c#L982-L992
        let year_base = 4800; /* Before min year, multiple of 400. */
        let m_adj = month.wrapping_sub(3); /* March-based month. */
        let carry = i64::from(m_adj > month);
        let adjust = if carry > 0 { 12 } else { 0 };
        let y_adj = year as i64 + year_base - carry;
        let month_days = ((m_adj.wrapping_add(adjust)).wrapping_mul(62719) + 769) / 2048;
        let leap_days = y_adj / 4 - y_adj / 100 + y_adj / 400;
        Some(
            (y_adj * 365 + leap_days + month_days as i64 + (day as i64 - 1) - 2472632) * 86400
                + hour as i64 * 3600
                + minute as i64 * 60
                + second as i64
                + ((zone_hour as i64 * 3600 + zone_minute as i64 * 60) * zone_multiplier),
        )
    }

    pub fn mail_from_parameters(
        &mut self,
        address: Cow<'y, str>,
    ) -> Result<MailFrom<Cow<'y, str>>, Error> {
        let mut params = MailFrom {
            address,
            ..Default::default()
        };
        let mut seen = Vec::new();
        while self.stop_char != LF {
            let key = self.hashed_value_long();
            refuse_repeated(&mut seen, key)?;
            match key {
                SMTPUTF8 if self.stop_char.is_ascii_whitespace() => {
                    params.flags |= MAIL_SMTPUTF8;
                }
                BODY if self.stop_char == b'=' => {
                    params.flags |= match self.hashed_value_long() {
                        EIGHBITMIME if self.stop_char.is_ascii_whitespace() => MAIL_BODY_8BITMIME,
                        BINARYMIME if self.stop_char.is_ascii_whitespace() => MAIL_BODY_BINARYMIME,
                        SEVENBIT if self.stop_char.is_ascii_whitespace() => MAIL_BODY_7BIT,
                        _ => return Err(Error::InvalidParameter { param: "BODY" }),
                    }
                }
                SIZE if self.stop_char == b'=' => {
                    params.size = self
                        .size()
                        .filter(|_| self.stop_char.is_ascii_whitespace())
                        .ok_or(Error::InvalidParameter { param: "SIZE" })?;
                }
                BY if self.stop_char == b'=' => {
                    params.by = self
                        .by_time()
                        .filter(|_| self.stop_char == b';')
                        .ok_or(Error::InvalidParameter { param: "BY" })?;
                    params.flags |= match self.hashed_value() {
                        N if self.stop_char.is_ascii_whitespace() => MAIL_BY_NOTIFY,
                        NT if self.stop_char.is_ascii_whitespace() => {
                            MAIL_BY_NOTIFY | MAIL_BY_TRACE
                        }
                        R if self.stop_char.is_ascii_whitespace() => MAIL_BY_RETURN,
                        RT if self.stop_char.is_ascii_whitespace() => {
                            MAIL_BY_RETURN | MAIL_BY_TRACE
                        }
                        _ => return Err(Error::InvalidParameter { param: "BY" }),
                    };
                    // A message is not returned before it was sent (RFC 2852,
                    // section 4).
                    if params.by <= 0 && params.flags & MAIL_BY_RETURN != 0 {
                        return Err(Error::InvalidParameter { param: "BY" });
                    }
                }
                // One of the two at most (RFC 4865, section 4).
                HOLDUNTIL if seen.contains(&HOLDFOR) => {
                    return Err(Error::InvalidParameter { param: "HOLDUNTIL" });
                }
                HOLDFOR if seen.contains(&HOLDUNTIL) => {
                    return Err(Error::InvalidParameter { param: "HOLDFOR" });
                }
                HOLDUNTIL if self.stop_char == b'=' => {
                    params.hold_until = self
                        .timestamp()
                        .filter(|_| self.stop_char.is_ascii_whitespace())
                        .and_then(|hold| u64::try_from(hold).ok())
                        .ok_or(Error::InvalidParameter { param: "HOLDUNTIL" })?;
                }
                HOLDFOR if self.stop_char == b'=' => {
                    params.hold_for = self
                        .size()
                        .filter(|hold| {
                            (1..=MAX_FUTURE_RELEASE_INTERVAL).contains(hold)
                                && self.stop_char.is_ascii_whitespace()
                        })
                        .ok_or(Error::InvalidParameter { param: "HOLDFOR" })?
                        as u64;
                }
                RET if self.stop_char == b'=' => {
                    params.flags |= match self.hashed_value() {
                        FULL if self.stop_char.is_ascii_whitespace() => MAIL_RET_FULL,
                        HDRS if self.stop_char.is_ascii_whitespace() => MAIL_RET_HDRS,
                        _ => return Err(Error::InvalidParameter { param: "RET" }),
                    };
                }
                ENVID if self.stop_char == b'=' => {
                    params.env_id = decode_xtext(self.text())
                        .filter(|env_id| (1..=MAX_ENVID_LEN).contains(&env_id.len()))
                        .ok_or(Error::InvalidParameter { param: "ENVID" })?
                        .into();
                }
                REQUIRETLS if self.stop_char.is_ascii_whitespace() => {
                    params.flags |= MAIL_REQUIRETLS;
                }
                SOLICIT if self.stop_char == b'=' => {
                    let solicit = self.text();
                    if solicit.is_empty() {
                        return Err(Error::InvalidParameter { param: "SOLICIT" });
                    }
                    params.solicit = solicit.into();
                }
                TRANSID if self.stop_char == b'=' => {
                    if self.next_char() == b'<' {
                        let transid = self.seek_char(b'>');
                        if self.stop_char == b'>' && !transid.is_empty() && self.is_after_word() {
                            params.trans_id = transid.into();
                            continue;
                        }
                    }
                    return Err(Error::InvalidParameter { param: "TRANSID" });
                }
                MTRK if self.stop_char == b'=' => {
                    let certifier = self.seek_char(b':');
                    let timeout = if self.stop_char == b':' {
                        self.size()
                    } else {
                        Some(0)
                    };
                    match timeout {
                        Some(timeout)
                            if !certifier.is_empty() && self.stop_char.is_ascii_whitespace() =>
                        {
                            params.mtrk = Mtrk {
                                certifier,
                                timeout: timeout as u64,
                            }
                            .into();
                        }
                        _ => return Err(Error::InvalidParameter { param: "MTRK" }),
                    }
                }
                AUTH_ if self.stop_char == b'=' => {
                    params.auth = decode_xtext(self.text())
                        .filter(|mailbox| (1..=MAX_STRING_LEN).contains(&mailbox.len()))
                        .ok_or(Error::InvalidParameter { param: "AUTH" })?
                        .into();
                }
                MT_PRIORITY if self.stop_char == b'=' => {
                    params.mt_priority = self.priority().ok_or(Error::InvalidParameter {
                        param: "MT-PRIORITY",
                    })?;
                }
                CONPERM if self.stop_char.is_ascii_whitespace() => {
                    params.flags |= MAIL_CONPERM;
                }
                // Not a keyword, such as `>` or `!`.
                0 => {
                    return Err(Error::SyntaxError {
                        syntax: MAIL_SYNTAX,
                    });
                }
                unknown => return Err(self.unsupported_parameter(unknown)),
            }
        }

        Ok(params)
    }

    pub fn rcpt_to_parameters(
        &mut self,
        address: Cow<'y, str>,
    ) -> Result<RcptTo<Cow<'y, str>>, Error> {
        let mut params = RcptTo {
            address,
            ..Default::default()
        };
        let mut seen = Vec::new();
        while self.stop_char != LF {
            let key = self.hashed_value_long();
            refuse_repeated(&mut seen, key)?;
            match key {
                NOTIFY if self.stop_char == b'=' => loop {
                    // NEVER stands alone (RFC 3461, section 4.1).
                    params.flags |= match self.hashed_value_long() {
                        NEVER
                            if params.flags & RCPT_NOTIFY == 0
                                && self.stop_char.is_ascii_whitespace() =>
                        {
                            RCPT_NOTIFY_NEVER
                        }
                        SUCCESS => RCPT_NOTIFY_SUCCESS,
                        FAILURE => RCPT_NOTIFY_FAILURE,
                        DELAY => RCPT_NOTIFY_DELAY,
                        _ => return Err(Error::InvalidParameter { param: "NOTIFY" }),
                    };
                    if self.stop_char.is_ascii_whitespace() {
                        break;
                    } else if self.stop_char != b',' {
                        return Err(Error::InvalidParameter { param: "NOTIFY" });
                    }
                },
                ORCPT if self.stop_char == b'=' => {
                    params.orcpt = self
                        .original_recipient()
                        .ok_or(Error::InvalidParameter { param: "ORCPT" })?
                        .into();
                }
                RRVS if self.stop_char == b'=' => {
                    params.rrvs = self
                        .timestamp()
                        .ok_or(Error::InvalidParameter { param: "RRVS" })?;
                    let action = if self.stop_char == b';' {
                        self.hashed_value()
                    } else {
                        R
                    };
                    params.flags |= match action {
                        C if self.stop_char.is_ascii_whitespace() => RCPT_RRVS_CONTINUE,
                        R if self.stop_char.is_ascii_whitespace() => RCPT_RRVS_REJECT,
                        _ => return Err(Error::InvalidParameter { param: "RRVS" }),
                    };
                }
                CONNEG if self.stop_char.is_ascii_whitespace() => {
                    params.flags |= RCPT_CONNEG;
                }
                0 => {
                    return Err(Error::SyntaxError {
                        syntax: RCPT_SYNTAX,
                    });
                }
                unknown => return Err(self.unsupported_parameter(unknown)),
            }
        }

        Ok(params)
    }

    /// The rest of a parameter whose name starts with `key`, to be told.
    fn unsupported_parameter(&mut self, key: u128) -> Error {
        let mut param = token_name(key);
        if !self.stop_char.is_ascii_whitespace() {
            param.push(self.stop_char);
            param.extend(self.bytes.by_ref().take_while(|&&ch| ch != b' '));
        }
        param.make_ascii_uppercase();
        Error::UnsupportedParameter {
            param: param.into_string(),
        }
    }

    /// The mechanism the next word names, 0 for one that has no bit, or
    /// `None` where there is no word.
    pub(crate) fn mechanism(&mut self) -> Option<u64> {
        self.skip_spaces();
        let name = self.text();
        if name.is_empty() {
            return None;
        }
        let known = (0..u64::BITS)
            .map(|bit| 1 << bit)
            .find(|mechanism: &u64| mechanism.to_mechanism().eq_ignore_ascii_case(&name));
        Some(known.unwrap_or(0))
    }
}

const RCPT_NOTIFY: u64 =
    RCPT_NOTIFY_NEVER | RCPT_NOTIFY_SUCCESS | RCPT_NOTIFY_FAILURE | RCPT_NOTIFY_DELAY;

/// Refuses the keyword of a parameter already in `seen`. Only the keywords
/// the parser knows ever get in, since any other ends the command.
fn refuse_repeated(seen: &mut Vec<u128>, key: u128) -> Result<(), Error> {
    if seen.contains(&key) {
        return Err(Error::RepeatedParameter {
            param: token_name(key).into_string(),
        });
    }
    seen.push(key);
    Ok(())
}

fn is_ascii_atom(text: &str) -> bool {
    text.is_ascii() && find_non_atext(text.as_bytes()).is_none()
}

fn token_name(token: u128) -> Vec<u8> {
    token
        .to_le_bytes()
        .into_iter()
        .take_while(|&ch| ch != 0)
        .collect()
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    }
}

/// Decodes xtext (RFC 3461, section 4), or `None` where [`decode_hexchars`]
/// gives none, or where what comes out is not the printable ASCII the section
/// asks for: a CR and an LF would end a line of the report the value goes
/// into.
fn decode_xtext(text: Cow<'_, str>) -> Option<Cow<'_, str>> {
    let decoded = decode_hexchars(text)?;
    decoded
        .bytes()
        .all(|ch| matches!(ch, b' '..=b'~'))
        .then_some(decoded)
}

/// Decodes each `+` of xtext with the two hexadecimal digits after it, or
/// `None` where one is without them. What comes out may be any character up
/// to U+00FF, one for each byte.
pub(super) fn decode_hexchars(text: Cow<'_, str>) -> Option<Cow<'_, str>> {
    let Some((head, encoded)) = text.split_once('+') else {
        return Some(text);
    };
    let mut decoded = head.to_owned();
    for part in encoded.split('+') {
        let (code, rest) = part.split_at_checked(2)?;
        decoded.push(char::from_u32(hexadecimal(code)?)?);
        decoded.push_str(rest);
    }
    Some(Cow::Owned(decoded))
}

/// Decodes the `\x{...}` of an address of type `utf-8` (RFC 6533, section
/// 3), where `+` has no meaning of its own.
fn decode_embedded_unicode(text: Cow<'_, str>) -> Option<Cow<'_, str>> {
    let Some((head, encoded)) = text.split_once('\\') else {
        return Some(text);
    };
    let mut decoded = head.to_owned();
    for part in encoded.split('\\') {
        let (code, rest) = part.strip_prefix("x{")?.split_once('}')?;
        let character = char::from_u32(hexadecimal(code)?)?;
        if is_out_of_line(character) {
            return None;
        }
        decoded.push(character);
        decoded.push_str(rest);
    }
    Some(Cow::Owned(decoded))
}

/// `u32::from_str_radix` takes a sign, which is no digit here.
fn hexadecimal(digits: &str) -> Option<u32> {
    digits
        .bytes()
        .all(|ch| ch.is_ascii_hexdigit())
        .then(|| u32::from_str_radix(digits, 16).ok())?
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use crate::request::receiver::RequestReceiver;
    use crate::response::generate::BitToString;
    use crate::*;

    #[test]
    fn parse_request() {
        for item in [
            // HELO et al.
            (
                "EHLO bar.com",
                Ok(Request::Ehlo {
                    host: Cow::Borrowed("bar.com"),
                }),
            ),
            (
                "EHLO",
                Err(Error::SyntaxError {
                    syntax: "EHLO domain",
                }),
            ),
            (
                "HELO bar.com",
                Ok(Request::Helo {
                    host: "bar.com".into(),
                }),
            ),
            (
                "HELO",
                Err(Error::SyntaxError {
                    syntax: "HELO domain",
                }),
            ),
            (
                "LHLO bar.com",
                Ok(Request::Lhlo {
                    host: "bar.com".into(),
                }),
            ),
            (
                "LHLO",
                Err(Error::SyntaxError {
                    syntax: "LHLO domain",
                }),
            ),
            // VRFY
            (
                "VRFY Hello",
                Ok(Request::Vrfy {
                    value: "Hello".into(),
                    smtp_utf8: false,
                }),
            ),
            (
                "VRFY \"Hello\\\" Wo\\\\rld\"",
                Ok(Request::Vrfy {
                    value: "Hello\" Wo\\rld".into(),
                    smtp_utf8: false,
                }),
            ),
            (
                "VRFY \"\"",
                Err(Error::SyntaxError {
                    syntax: "VRFY string",
                }),
            ),
            (
                "VRFY",
                Err(Error::SyntaxError {
                    syntax: "VRFY string",
                }),
            ),
            (
                "VRFY hello smtputf8",
                Ok(Request::Vrfy {
                    value: "hello".into(),
                    smtp_utf8: true,
                }),
            ),
            // EXPN
            (
                "EXPN \"a list\" SMTPUTF8",
                Ok(Request::Expn {
                    value: "a list".into(),
                    smtp_utf8: true,
                }),
            ),
            (
                "EXPN Hello",
                Ok(Request::Expn {
                    value: "Hello".into(),
                    smtp_utf8: false,
                }),
            ),
            (
                "EXPN \"Hello\\\" Wo\\\\rld\"",
                Ok(Request::Expn {
                    value: "Hello\" Wo\\rld".into(),
                    smtp_utf8: false,
                }),
            ),
            (
                "EXPN \"\"",
                Err(Error::SyntaxError {
                    syntax: "EXPN string",
                }),
            ),
            (
                "EXPN",
                Err(Error::SyntaxError {
                    syntax: "EXPN string",
                }),
            ),
            // NOOP
            ("NOOP", Ok(Request::Noop { value: "".into() })),
            (
                "NOOP Hello",
                Ok(Request::Noop {
                    value: "Hello".into(),
                }),
            ),
            // HELP
            ("HELP", Ok(Request::Help { value: "".into() })),
            (
                "HELP Hello",
                Ok(Request::Help {
                    value: "Hello".into(),
                }),
            ),
            // No param commands
            ("DATA", Ok(Request::Data)),
            ("QUIT", Ok(Request::Quit)),
            ("RSET", Ok(Request::Rset)),
            ("STARTTLS", Ok(Request::StartTls)),
            // BDAT
            (
                "BDAT 0",
                Ok(Request::Bdat {
                    chunk_size: 0,
                    is_last: false,
                }),
            ),
            (
                "BDAT 123456",
                Ok(Request::Bdat {
                    chunk_size: 123456,
                    is_last: false,
                }),
            ),
            (
                "BDAT 123456 LAST",
                Ok(Request::Bdat {
                    chunk_size: 123456,
                    is_last: true,
                }),
            ),
            ("BDAT", Err(Error::InvalidChunk)),
            ("BDAT 123LAST", Err(Error::InvalidChunk)),
            ("BDAT 123x LAST", Err(Error::InvalidChunk)),
            ("BDAT LAST", Err(Error::InvalidChunk)),
            // AUTH
            (
                "AUTH GSSAPI",
                Ok(Request::Auth {
                    mechanism: AUTH_GSSAPI,
                    initial_response: None,
                }),
            ),
            (
                "AUTH ECDSA-NIST256P-CHALLENGE =",
                Ok(Request::Auth {
                    mechanism: AUTH_ECDSA_NIST256P_CHALLENGE,
                    initial_response: Some(ClientResponse::new(b"=")),
                }),
            ),
            (
                "AUTH SCRAM-SHA-256-PLUS base64_goes_here",
                Ok(Request::Auth {
                    mechanism: AUTH_SCRAM_SHA_256_PLUS,
                    initial_response: Some(ClientResponse::new(b"base64_goes_here")),
                }),
            ),
            (
                "AUTH PLAIN  dGVzdA==",
                Ok(Request::Auth {
                    mechanism: AUTH_PLAIN,
                    initial_response: Some(ClientResponse::new(b"dGVzdA==")),
                }),
            ),
            (
                "AUTH LOGIN   dGVzdA==",
                Ok(Request::Auth {
                    mechanism: AUTH_LOGIN,
                    initial_response: Some(ClientResponse::new(b"dGVzdA==")),
                }),
            ),
            (
                "AUTH PLAIN  =",
                Ok(Request::Auth {
                    mechanism: AUTH_PLAIN,
                    initial_response: Some(ClientResponse::new(b"=")),
                }),
            ),
            (
                "AUTH PLAIN   ",
                Ok(Request::Auth {
                    mechanism: AUTH_PLAIN,
                    initial_response: None,
                }),
            ),
            (
                "AUTH ECDSA-NIST256P-CHALLENGE100 abcde",
                Ok(Request::Auth {
                    mechanism: 0,
                    initial_response: Some(ClientResponse::new(b"abcde")),
                }),
            ),
            (
                "AUTH",
                Err(Error::SyntaxError {
                    syntax: "AUTH mechanism [initial-response]",
                }),
            ),
            // ETRN
            (
                "ETRN Hello",
                Ok(Request::Etrn {
                    name: "Hello".into(),
                }),
            ),
            (
                "ETRN \"Hello\\\" Wo\\\\rld\"",
                Ok(Request::Etrn {
                    name: "Hello\" Wo\\rld".into(),
                }),
            ),
            (
                "ETRN \"\"",
                Err(Error::SyntaxError {
                    syntax: "ETRN name",
                }),
            ),
            (
                "ETRN",
                Err(Error::SyntaxError {
                    syntax: "ETRN name",
                }),
            ),
            // ATRN
            (
                "ATRN example.org",
                Ok(Request::Atrn {
                    domains: vec!["example.org".into()],
                }),
            ),
            (
                "ATRN example.org,example.com,example.net",
                Ok(Request::Atrn {
                    domains: vec![
                        "example.org".into(),
                        "example.com".into(),
                        "example.net".into(),
                    ],
                }),
            ),
            (
                "ATRN example.org, example.com, example.net",
                Ok(Request::Atrn {
                    domains: vec![
                        "example.org".into(),
                        "example.com".into(),
                        "example.net".into(),
                    ],
                }),
            ),
            (
                "ATRN",
                Err(Error::SyntaxError {
                    syntax: "ATRN domain[,domain]",
                }),
            ),
            // BURL
            (
                concat!(
                    "BURL imap://harry@gryffindor.example.com/outbox",
                    ";uidvalidity=1078863300/;uid=25;urlauth=submit+harry",
                    ":internal:91354a473744909de610943775f92038 LAST"
                ),
                Ok(Request::Burl {
                    uri: concat!(
                        "imap://harry@gryffindor.example.com/outbox",
                        ";uidvalidity=1078863300/;uid=25;urlauth=submit+harry",
                        ":internal:91354a473744909de610943775f92038"
                    )
                    .into(),
                    is_last: true,
                }),
            ),
            (
                "BURL imap:://test.example.org",
                Ok(Request::Burl {
                    uri: "imap:://test.example.org".into(),
                    is_last: false,
                }),
            ),
            (
                "BURL",
                Err(Error::SyntaxError {
                    syntax: "BURL absolute-uri [LAST]",
                }),
            ),
            // MAIL FROM
            (
                "MAIL FROM:<JQP@bar.com>",
                Ok(Request::Mail {
                    from: "JQP@bar.com".into(),
                }),
            ),
            (
                "MAIL FROM:<@a,@b:user@d>",
                Ok(Request::Mail {
                    from: "user@d".into(),
                }),
            ),
            (
                "MAIL FROM:<\"@a,@b:<user>\"@d>",
                Ok(Request::Mail {
                    from: "\"@a,@b:<user>\"@d".into(),
                }),
            ),
            (
                "MAIL FROM: <\" hi there! \"@d>",
                Ok(Request::Mail {
                    from: "\" hi there! \"@d".into(),
                }),
            ),
            ("MAIL  FROM : <>", Ok(Request::Mail { from: "".into() })),
            (
                "MAIL  FROM : <postmaster>",
                Err(Error::InvalidSenderAddress),
            ),
            ("MAIL  FROM : < >", Err(Error::InvalidSenderAddress)),
            (
                "MAIL FROM:<hi.there@valid.org>",
                Ok(Request::Mail {
                    from: "hi.there@valid.org".into(),
                }),
            ),
            ("MAIL FROM:<@invalid>", Err(Error::InvalidSenderAddress)),
            (
                "MAIL FROM:<hi@@invalid.org>",
                Err(Error::InvalidSenderAddress),
            ),
            (
                "MAIL FROM:<hi..there@invalid.org>",
                Err(Error::InvalidSenderAddress),
            ),
            (
                "MAIL FROM:<hi.there@invalid..org>",
                Err(Error::InvalidSenderAddress),
            ),
            (
                "MAIL FROM:<hi.there@.invalid.org>",
                Err(Error::InvalidSenderAddress),
            ),
            (
                "MAIL FROM:<.hi.there@invalid.org>",
                Err(Error::InvalidSenderAddress),
            ),
            ("MAIL FROM:<@>", Err(Error::InvalidSenderAddress)),
            ("MAIL FROM:<.@.>", Err(Error::InvalidSenderAddress)),
            (
                "RCPT TO:<孫子@áéíóú.org>",
                Ok(Request::Rcpt {
                    to: "孫子@áéíóú.org".into(),
                }),
            ),
            // RCPT TO
            (
                "RCPT TO:<Jones@XYZ.COM>",
                Ok(Request::Rcpt {
                    to: "Jones@XYZ.COM".into(),
                }),
            ),
            ("RCPT TO:<>", Err(Error::InvalidRecipientAddress)),
            // Invalid commands
            ("", Err(Error::UnknownCommand)),
            ("X-SPECIAL", Err(Error::UnknownCommand)),
            ("DATA_", Err(Error::UnknownCommand)),
            // Invalid parameters
            (
                "MAIL FROM:<> HELLO=WORLD",
                Err(Error::UnsupportedParameter {
                    param: "HELLO=WORLD".to_string(),
                }),
            ),
            (
                "MAIL FROM:<> VERY_LONG_AND_INVALID=PARAM",
                Err(Error::UnsupportedParameter {
                    param: "VERY_LONG_AND_INVALID=PARAM".to_string(),
                }),
            ),
            (
                "MAIL FROM:<> SMTPUTF8=YES",
                Err(Error::UnsupportedParameter {
                    param: "SMTPUTF8=YES".to_string(),
                }),
            ),
            (
                "MAIL FROM:<> SMTPUTF8=YES",
                Err(Error::UnsupportedParameter {
                    param: "SMTPUTF8=YES".to_string(),
                }),
            ),
            // Garbage after address path (non-alphanumeric chars that don't
            // form valid parameter keywords should be rejected, not silently
            // consumed)
            (
                "MAIL FROM:<>>>>>",
                Err(Error::SyntaxError {
                    syntax: "MAIL FROM:<reverse-path> [parameters]",
                }),
            ),
            (
                "MAIL FROM:<a@b.com>>>",
                Err(Error::SyntaxError {
                    syntax: "MAIL FROM:<reverse-path> [parameters]",
                }),
            ),
            (
                "RCPT TO:<>>>>>",
                Err(Error::SyntaxError {
                    syntax: "RCPT TO:<forward-path> [parameters]",
                }),
            ),
            // Parameters
            (
                "MAIL FROM:<> SMTPUTF8",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        flags: MAIL_SMTPUTF8,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> SMTPUTF8 REQUIRETLS CONPERM",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        flags: MAIL_SMTPUTF8 | MAIL_REQUIRETLS | MAIL_CONPERM,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> CONNEG",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        flags: RCPT_CONNEG,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BODY=BINARYMIME BODY=7BIT BODY=8BITMIME",
                Err(Error::RepeatedParameter {
                    param: "BODY".to_string(),
                }),
            ),
            (
                "MAIL FROM:<> BODY=OTHER",
                Err(Error::InvalidParameter { param: "BODY" }),
            ),
            (
                "MAIL FROM:<> SIZE=500000",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        size: 500000,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> SIZE=ABC",
                Err(Error::InvalidParameter { param: "SIZE" }),
            ),
            (
                "MAIL FROM:<> SIZE=-100",
                Err(Error::InvalidParameter { param: "SIZE" }),
            ),
            (
                "MAIL FROM:<> SIZE=",
                Err(Error::InvalidParameter { param: "SIZE" }),
            ),
            (
                "MAIL FROM:<> BY=120;R",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        by: 120,
                        flags: MAIL_BY_RETURN,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BY=0;N",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        by: 0,
                        flags: MAIL_BY_NOTIFY,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BY=-10;NT",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        by: -10,
                        flags: MAIL_BY_NOTIFY | MAIL_BY_TRACE,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BY=-10;RT",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=22;RT",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        by: 22,
                        flags: MAIL_BY_RETURN | MAIL_BY_TRACE,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BY=+22;NT",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        by: 22,
                        flags: MAIL_BY_NOTIFY | MAIL_BY_TRACE,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BY=120",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=120;T",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=120;",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=120;0",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=120;;",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=;",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=;R",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> BY=",
                Err(Error::InvalidParameter { param: "BY" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=2026-08-10T03:00:00Z HOLDFOR=67890",
                Err(Error::InvalidParameter { param: "HOLDFOR" }),
            ),
            (
                "MAIL FROM:<> HOLDFOR=67890 HOLDUNTIL=2026-08-10T03:00:00Z",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=2026-08-10T03:00:00Z",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        hold_until: 1786330800,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=1997-11-24t14:22:01-08:00",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        hold_until: 880410121,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=2026-08-10T03:00:00.512z",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        hold_until: 1786330800,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=1786323600",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=2026-08-10",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=2026-08-10T03:00:00",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=2026-13-10T03:00:00Z",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=2026-08-10T25:00:00Z",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=1969-12-31T23:59:59Z",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=0ABC",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDUNTIL=",
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
            ),
            (
                "MAIL FROM:<> HOLDFOR=XYZ",
                Err(Error::InvalidParameter { param: "HOLDFOR" }),
            ),
            (
                "MAIL FROM:<> HOLDFOR=",
                Err(Error::InvalidParameter { param: "HOLDFOR" }),
            ),
            (
                "MAIL FROM:<> HOLDFOR=0",
                Err(Error::InvalidParameter { param: "HOLDFOR" }),
            ),
            (
                "MAIL FROM:<> HOLDFOR=1000000000",
                Err(Error::InvalidParameter { param: "HOLDFOR" }),
            ),
            (
                "MAIL FROM:<> HOLDFOR=999999999",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        hold_for: 999999999,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> NOTIFY=FAILURE",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        flags: RCPT_NOTIFY_FAILURE,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> NOTIFY=FAILURE,DELAY",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        flags: RCPT_NOTIFY_FAILURE | RCPT_NOTIFY_DELAY,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> NOTIFY=SUCCESS,FAILURE,DELAY",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        flags: RCPT_NOTIFY_FAILURE | RCPT_NOTIFY_DELAY | RCPT_NOTIFY_SUCCESS,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> NOTIFY=NEVER",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        flags: RCPT_NOTIFY_NEVER,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> NOTIFY=",
                Err(Error::InvalidParameter { param: "NOTIFY" }),
            ),
            (
                "RCPT TO:<a@b> NOTIFY=FAILURE,NEVER",
                Err(Error::InvalidParameter { param: "NOTIFY" }),
            ),
            (
                "RCPT TO:<a@b> NOTIFY=CHIMICHANGA",
                Err(Error::InvalidParameter { param: "NOTIFY" }),
            ),
            (
                "RCPT TO:<a@b> ORCPT=rfc822;Bob@Example.COM",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        orcpt: Some(OriginalRecipient {
                            kind: "rfc822".into(),
                            address: "Bob@Example.COM".into(),
                        }),
                        ..Default::default()
                    },
                }),
            ),
            (
                concat!("RCPT TO:<a@b> ", "ORCPT=rfc822;George+20@Tax-+20ME+20.GOV"),
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        orcpt: Some(OriginalRecipient {
                            kind: "rfc822".into(),
                            address: "George @Tax- ME .GOV".into(),
                        }),
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> ORCPT=",
                Err(Error::InvalidParameter { param: "ORCPT" }),
            ),
            (
                "RCPT TO:<a@b> ORCPT=;hello@domain.org",
                Err(Error::InvalidParameter { param: "ORCPT" }),
            ),
            (
                "RCPT TO:<a@b> ORCPT=rfc822;",
                Err(Error::InvalidParameter { param: "ORCPT" }),
            ),
            (
                "RCPT TO:<a@b> ORCPT=;",
                Err(Error::InvalidParameter { param: "ORCPT" }),
            ),
            (
                "MAIL FROM:<> BODY=7BIT",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        flags: MAIL_BODY_7BIT,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BODY=8BITMIME",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        flags: MAIL_BODY_8BITMIME,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> BODY=BINARYMIME",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        flags: MAIL_BODY_BINARYMIME,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> RET=FULL",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        flags: MAIL_RET_FULL,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> RET=HDRS",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        flags: MAIL_RET_HDRS,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> RET=HDRS RET=FULL",
                Err(Error::RepeatedParameter {
                    param: "RET".to_string(),
                }),
            ),
            (
                "MAIL FROM:<> RET=",
                Err(Error::InvalidParameter { param: "RET" }),
            ),
            (
                "MAIL FROM:<> RET=ENCHILADA",
                Err(Error::InvalidParameter { param: "RET" }),
            ),
            (
                "MAIL FROM:<> ENVID=QQ314159",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        env_id: Some("QQ314159".into()),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> ENVID=hi+20there",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        env_id: Some("hi there".into()),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> ENVID=",
                Err(Error::InvalidParameter { param: "ENVID" }),
            ),
            (
                "MAIL FROM:<> SOLICIT=org.example:ADV:ADLT",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        solicit: Some("org.example:ADV:ADLT".into()),
                        ..Default::default()
                    },
                }),
            ),
            (
                concat!(
                    "MAIL FROM:<> ",
                    " SOLICIT=net.example:ADV,org.example:ADV:ADLT"
                ),
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        solicit: Some("net.example:ADV,org.example:ADV:ADLT".into()),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> SOLICIT=",
                Err(Error::InvalidParameter { param: "SOLICIT" }),
            ),
            (
                "MAIL FROM:<> TRANSID=<12345@claremont.edu>",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        trans_id: Some("12345@claremont.edu".into()),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> TRANSID=",
                Err(Error::InvalidParameter { param: "TRANSID" }),
            ),
            (
                "MAIL FROM:<> MTRK=my-ceritifier",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        mtrk: Mtrk {
                            certifier: "my-ceritifier".into(),
                            timeout: 0,
                        }
                        .into(),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> MTRK=other-certifier:1234",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        mtrk: Mtrk {
                            certifier: "other-certifier".into(),
                            timeout: 1234,
                        }
                        .into(),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> MTRK=",
                Err(Error::InvalidParameter { param: "MTRK" }),
            ),
            (
                "MAIL FROM:<> MTRK=:",
                Err(Error::InvalidParameter { param: "MTRK" }),
            ),
            (
                "MAIL FROM:<> MTRK=:998",
                Err(Error::InvalidParameter { param: "MTRK" }),
            ),
            (
                "MAIL FROM:<> MTRK=abc:",
                Err(Error::InvalidParameter { param: "MTRK" }),
            ),
            (
                "MAIL FROM:<> MTRK=abc:abc",
                Err(Error::InvalidParameter { param: "MTRK" }),
            ),
            (
                "MAIL FROM:<> AUTH=<>",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        auth: Some("<>".into()),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> AUTH=e+3Dmc2@example.com",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        auth: Some("e=mc2@example.com".into()),
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> AUTH=",
                Err(Error::InvalidParameter { param: "AUTH" }),
            ),
            (
                "MAIL FROM:<> MT-PRIORITY=3",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        mt_priority: 3,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> MT-PRIORITY=-6",
                Ok(Request::Mail {
                    from: MailFrom {
                        address: "".into(),
                        mt_priority: -6,
                        ..Default::default()
                    },
                }),
            ),
            (
                "MAIL FROM:<> MT-PRIORITY=",
                Err(Error::InvalidParameter {
                    param: "MT-PRIORITY",
                }),
            ),
            (
                "MAIL FROM:<> MT-PRIORITY=ab",
                Err(Error::InvalidParameter {
                    param: "MT-PRIORITY",
                }),
            ),
            (
                "MAIL FROM:<> MT-PRIORITY=-",
                Err(Error::InvalidParameter {
                    param: "MT-PRIORITY",
                }),
            ),
            (
                "RCPT TO:<a@b> RRVS=2014-04-03T23:01:00Z",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        rrvs: 1396566060,
                        flags: RCPT_RRVS_REJECT,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> RRVS=1997-11-24T14:22:01-08:00;C",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        rrvs: 880410121,
                        flags: RCPT_RRVS_CONTINUE,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> RRVS=2003-07-01T10:52:37+02:00;R",
                Ok(Request::Rcpt {
                    to: RcptTo {
                        address: "a@b".into(),
                        rrvs: 1057049557,
                        flags: RCPT_RRVS_REJECT,
                        ..Default::default()
                    },
                }),
            ),
            (
                "RCPT TO:<a@b> RRVS=",
                Err(Error::InvalidParameter { param: "RRVS" }),
            ),
            (
                "RCPT TO:<a@b> RRVS=2022-01-02",
                Err(Error::InvalidParameter { param: "RRVS" }),
            ),
            (
                "RCPT TO:<a@b> RRVS=2022-01-02T01:01:01",
                Err(Error::InvalidParameter { param: "RRVS" }),
            ),
            (
                "RCPT TO:<a@b> RRVS=2022-01-02T01:01:01ZZ",
                Err(Error::InvalidParameter { param: "RRVS" }),
            ),
            (
                "RCPT TO:<a@b> RRVS=ABC",
                Err(Error::InvalidParameter { param: "RRVS" }),
            ),
            (
                r#"MAIL FROM:<foo@bar"aa\\" hello world".com>"#,
                Err(Error::SyntaxError {
                    syntax: super::MAIL_SYNTAX,
                }),
            ),
            (
                r#"MAIL FROM:<foo@bar"aa\" hello world".com>"#,
                Err(Error::InvalidSenderAddress),
            ),
        ] {
            let (request, parsed_request): (&str, Result<Request<Cow<'_, str>>, Error>) = item;
            if let Ok(borrowed) = &parsed_request {
                // Every field, with nothing here to forget one of them.
                assert_eq!(
                    format!("{:?}", borrowed.clone().into_owned()),
                    format!("{borrowed:?}")
                );
            }

            for extra in ["\r\n", " \r\n", "\n\r\n", " \n\r\n"] {
                let request = format!("{request}{extra}");
                let expected = if extra.contains("\n\r") {
                    Err(Error::InvalidFraming)
                } else {
                    parsed_request.clone()
                };
                let mut bytes = request.as_bytes().iter();
                assert_eq!(
                    expected,
                    RequestReceiver::new(4096).ingest(&mut bytes),
                    "failed for {request:?}"
                );
                assert!(bytes.as_slice().is_empty(), "{request:?} is read whole");
            }
        }
    }

    #[test]
    fn request_name() {
        assert_eq!(Request::<String>::Quit.name(), "QUIT");
        assert_eq!(Request::<String>::Data.name(), "DATA");
        assert_eq!(Request::<String>::Rset.name(), "RSET");
        assert_eq!(Request::<String>::StartTls.name(), "STARTTLS");
        assert_eq!(
            Request::Ehlo::<Cow<'_, str>> {
                host: "test.com".into()
            }
            .name(),
            "EHLO"
        );
        assert_eq!(
            Request::Helo::<Cow<'_, str>> {
                host: "test.com".into()
            }
            .name(),
            "HELO"
        );
        assert_eq!(
            Request::Mail {
                from: MailFrom::<Cow<'_, str>>::default()
            }
            .name(),
            "MAIL"
        );
        assert_eq!(
            Request::Rcpt {
                to: RcptTo::<Cow<'_, str>>::default()
            }
            .name(),
            "RCPT"
        );
    }

    impl<'a> From<&'a str> for MailFrom<Cow<'a, str>> {
        fn from(value: &'a str) -> Self {
            Self {
                address: value.into(),
                ..Default::default()
            }
        }
    }

    impl<'a> From<&'a str> for RcptTo<Cow<'a, str>> {
        fn from(value: &'a str) -> Self {
            Self {
                address: value.into(),
                ..Default::default()
            }
        }
    }

    fn parse(line: &str) -> Result<Request<Cow<'_, str>>, Error> {
        Request::parse(line.as_bytes())
    }

    fn mail(parameters: &str) -> Result<MailFrom<String>, Error> {
        let line = format!("MAIL FROM:<a@example.com>{parameters}");
        match parse(&line)?.into_owned() {
            Request::Mail { from } => Ok(from),
            other => panic!("{line:?} is read as {other:?}"),
        }
    }

    fn rcpt(parameters: &str) -> Result<RcptTo<String>, Error> {
        let line = format!("RCPT TO:<a@example.com>{parameters}");
        match parse(&line)?.into_owned() {
            Request::Rcpt { to } => Ok(to),
            other => panic!("{line:?} is read as {other:?}"),
        }
    }

    #[test]
    fn commands_are_read_in_any_case() {
        for (line, request) in [
            (
                "ehlo mail.example.com",
                Request::Ehlo {
                    host: "mail.example.com".into(),
                },
            ),
            (
                "mAiL fRoM:<a@example.com> size=5 body=8bitmime",
                Request::Mail {
                    from: MailFrom {
                        address: "a@example.com".into(),
                        size: 5,
                        flags: MAIL_BODY_8BITMIME,
                        ..Default::default()
                    },
                },
            ),
            (
                "rcpt to:<a@example.com> notify=never",
                Request::Rcpt {
                    to: RcptTo {
                        address: "a@example.com".into(),
                        flags: RCPT_NOTIFY_NEVER,
                        ..Default::default()
                    },
                },
            ),
            ("data", Request::Data),
            (
                "bdat 5 last",
                Request::Bdat {
                    chunk_size: 5,
                    is_last: true,
                },
            ),
            ("rset", Request::Rset),
            ("noop", Request::Noop { value: "".into() }),
            ("quit", Request::Quit),
            ("starttls", Request::StartTls),
            (
                "vrfy a",
                Request::Vrfy {
                    value: "a".into(),
                    smtp_utf8: false,
                },
            ),
            ("help", Request::Help { value: "".into() }),
        ] {
            assert_eq!(parse(line), Ok(request));
        }
    }

    #[test]
    fn a_line_cut_short_never_waits_for_more_nor_reads_as_the_whole() {
        for line in [
            "EHLO mail.example.com",
            "MAIL FROM:<\"a b\"@example.com> SIZE=5 BODY=8BITMIME RET=FULL ENVID=a+20b",
            "MAIL FROM:<> BY=-10;NT HOLDFOR=5 AUTH=a+3Db",
            "MAIL FROM:<> HOLDUNTIL=2026-08-10T03:00:00Z",
            "MAIL FROM:<> TRANSID=<a> MTRK=a:5 SOLICIT=a MT-PRIORITY=3 SMTPUTF8 REQUIRETLS",
            "RCPT TO:<@a,@b:a@b> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;a@b RRVS=2026-08-10T03:00:00Z;C",
            "RCPT TO:<a@[IPv6:2001:db8::1]> ORCPT=utf-8;\\x{E9}@b CONNEG",
            "BDAT 12345 LAST",
            "AUTH ECDSA-NIST256P-CHALLENGE abc",
            "VRFY \"a\\\"b\"",
            "EXPN a SMTPUTF8",
            "ATRN a.example,b.example",
            "BURL imap://example.com LAST",
        ] {
            let whole = parse(line);
            assert!(whole.is_ok(), "{line:?}");
            for end in 0..line.len() {
                let cut = &line[..end];
                assert_ne!(parse(cut), Err(Error::NeedsMoreData), "{cut:?}");
                assert_ne!(parse(cut), whole, "{cut:?}");
            }
        }
    }

    #[test]
    fn a_line_holds_text_only() {
        for line in [
            &b"MAIL FROM:<a\xe9@example.com>"[..],
            b"RCPT TO:<a\xe9@example.com>",
            b"EHLO \xff",
            b"MAIL FROM:<\"a\tb\"@example.com>",
            b"MAIL FROM:<\"a\x01b\"@example.com>",
            b"MAIL FROM:<a\x7f@example.com>",
            b"MAIL FROM:<a\xc2\x85@example.com>",
            b"NOOP a\x1b[2J",
            b"NOOP\ta",
            "NOOP a\u{2028}b".as_bytes(),
            "NOOP a\u{2029}b".as_bytes(),
            "MAIL FROM:<a\u{202e}b@example.com>".as_bytes(),
            "RCPT TO:<a@\u{2066}example.com>".as_bytes(),
            "EHLO \u{200f}example".as_bytes(),
        ] {
            assert_eq!(
                Request::parse(line),
                Err(Error::InvalidCharacter),
                "{line:?}"
            );
        }
        assert_eq!(parse("NOOP \t \t"), Ok(Request::Noop { value: "".into() }));
    }

    #[test]
    fn a_command_without_parameters_takes_none() {
        for command in ["DATA", "QUIT", "RSET", "STARTTLS"] {
            let line = format!("{command} x");
            assert_eq!(parse(&line), Err(Error::SyntaxError { syntax: command }));
        }
    }

    #[test]
    fn a_path_needs_its_brackets_and_a_space_after_them() {
        for (command, keyword, syntax) in [
            ("MAIL", "FROM", super::MAIL_SYNTAX),
            ("RCPT", "TO", super::RCPT_SYNTAX),
        ] {
            for rest in [
                "".to_string(),
                format!(" {keyword}"),
                format!(" {keyword}:"),
                format!(" {keyword} :"),
                format!(" {keyword}:a@example.com"),
                format!(" {keyword}:<a@example.com"),
                format!(" {keyword}:<\"a@example.com>"),
                format!(" {keyword}:<a@example.com>SMTPUTF8"),
                format!(" {keyword}:<a@example.com>\u{e9}"),
                format!(" {keyword}<a@example.com>"),
                format!(" {keyword};:<a@example.com>"),
                format!(" {keyword} ;:<a@example.com>"),
                format!(" {keyword}=:<a@example.com>"),
                format!(" {keyword}\u{e9}:<a@example.com>"),
                format!(" {keyword}::<a@example.com>"),
                " XFROM:<a@example.com>".to_string(),
            ] {
                let line = format!("{command}{rest}");
                assert_eq!(parse(&line), Err(Error::SyntaxError { syntax }), "{line:?}");
            }
            for rest in ["  :  ", ": ", " :"] {
                let line = format!("{command} {keyword}{rest}<a@example.com>");
                assert!(parse(&line).is_ok(), "{line:?}");
            }
        }
    }

    #[test]
    fn a_chunk_has_the_size_it_says() {
        for size in [0, 1, usize::MAX] {
            for is_last in [false, true] {
                let line = format!("BDAT {size}{}", if is_last { " LAST" } else { "" });
                assert_eq!(
                    parse(&line),
                    Ok(Request::Bdat {
                        chunk_size: size,
                        is_last
                    })
                );
            }
        }
        for size in [
            // One more than fits, then sizes that wrapped to small ones.
            "18446744073709551616",
            "184467440737095516160",
            "184467440737095516155",
            "99999999999999999999999999999999999999",
            "-1",
            "+1",
            "0x10",
            "5;",
            "5 ;",
            "5 LAST x",
            "5 LAST;",
            "5 LASTS",
        ] {
            assert_eq!(
                parse(&format!("BDAT {size}")),
                Err(Error::InvalidChunk),
                "{size}"
            );
        }
    }

    #[test]
    fn a_number_too_large_is_refused() {
        assert_eq!(
            mail(&format!(" SIZE={}", usize::MAX)).map(|from| from.size),
            Ok(usize::MAX)
        );
        for (parameter, param) in [
            ("SIZE=18446744073709551616", "SIZE"),
            ("SIZE=184467440737095516155", "SIZE"),
            ("HOLDFOR=184467440737095516155", "HOLDFOR"),
            ("MTRK=a:184467440737095516155", "MTRK"),
            // Two parameters without a space between them.
            ("TRANSID=<a>SIZE=5", "TRANSID"),
        ] {
            assert_eq!(
                mail(&format!(" {parameter}")),
                Err(Error::InvalidParameter { param }),
                "{parameter}"
            );
        }
    }

    #[test]
    fn a_delivery_time_has_a_range() {
        for (value, by) in [
            ("999999999;R", 999_999_999),
            ("+999999999;N", 999_999_999),
            ("-999999999;N", -999_999_999),
            ("1;R", 1),
            ("0;N", 0),
            ("-0;NT", 0),
        ] {
            assert_eq!(mail(&format!(" BY={value}")).map(|from| from.by), Ok(by));
        }
        for value in [
            "1000000000;N",
            "-1000000000;N",
            "0000000001;R",
            "9223372036854775808;N",
            // Returned before it was sent.
            "0;R",
            "-0;R",
            "-1;R",
            "-1;RT",
            "--5;N",
            "+-5;N",
            "+;N",
            "-;N",
            "5 ;N",
            "\u{e9};N",
        ] {
            assert_eq!(
                mail(&format!(" BY={value}")),
                Err(Error::InvalidParameter { param: "BY" }),
                "{value}"
            );
        }
    }

    #[test]
    fn a_priority_has_a_range_and_one_way_to_write_it() {
        for priority in -9..=9 {
            assert_eq!(
                mail(&format!(" MT-PRIORITY={priority}")).map(|from| from.mt_priority),
                Ok(priority)
            );
        }
        for value in ["10", "-10", "+3", "-0", "03", "3x", "--3", "\u{663}"] {
            assert_eq!(
                mail(&format!(" MT-PRIORITY={value}")),
                Err(Error::InvalidParameter {
                    param: "MT-PRIORITY"
                }),
                "{value}"
            );
        }
    }

    /// The longest value of each, and one byte more.
    #[test]
    fn a_text_has_a_longest_length() {
        use super::{MAX_ENVID_LEN, MAX_NAME_LEN, MAX_ORIGINAL_RECIPIENT_LEN, MAX_STRING_LEN};
        for (start, longest, refusal) in [
            (
                "MAIL FROM:<> ENVID=",
                MAX_ENVID_LEN,
                Error::InvalidParameter { param: "ENVID" },
            ),
            (
                "MAIL FROM:<> AUTH=",
                MAX_STRING_LEN,
                Error::InvalidParameter { param: "AUTH" },
            ),
            (
                "RCPT TO:<a@b> ORCPT=rfc822;",
                MAX_ORIGINAL_RECIPIENT_LEN,
                Error::InvalidParameter { param: "ORCPT" },
            ),
            (
                "RCPT TO:<a@b> ORCPT=utf-8;",
                MAX_ORIGINAL_RECIPIENT_LEN,
                Error::InvalidParameter { param: "ORCPT" },
            ),
            (
                "VRFY ",
                MAX_STRING_LEN,
                Error::SyntaxError {
                    syntax: "VRFY string",
                },
            ),
            (
                "EXPN ",
                MAX_STRING_LEN,
                Error::SyntaxError {
                    syntax: "EXPN string",
                },
            ),
        ] {
            let of_length = |length: usize| format!("{start}{}", "a".repeat(length));
            assert!(parse(&of_length(longest)).is_ok(), "{start}");
            assert_eq!(parse(&of_length(longest + 1)), Err(refusal), "{start}");
        }
        for command in ["EHLO", "HELO", "LHLO"] {
            let of_length = |length: usize| format!("{command} {}", "a".repeat(length));
            assert!(parse(&of_length(MAX_NAME_LEN)).is_ok());
            assert!(matches!(
                parse(&of_length(MAX_NAME_LEN + 1)),
                Err(Error::SyntaxError { .. })
            ));
        }
    }

    /// What RFC 3461, section 5.4, has a server take at least.
    #[test]
    fn the_longest_line_of_the_dsn_extension_is_taken() {
        let start = "RCPT TO:<a@example.com> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT=rfc822;";
        let line = format!("{start}{}", "a".repeat(500 - "rfc822;".len()));
        let mut receiver = RequestReceiver::new(1036);
        assert!(
            receiver
                .ingest(&mut format!("{line}\r\n").as_bytes().iter())
                .is_ok()
        );
    }

    #[test]
    fn quotes_enclose_the_whole_argument() {
        for command in ["VRFY", "EXPN", "ETRN", "NOOP", "HELP"] {
            for argument in [
                "\"a",
                "\"a b",
                "\"a\\\"",
                "\"a\\",
                "\"",
                "\"a@b\"@c",
                "\"a\"\"b\"",
                "a\"b\"",
                "a\"",
            ] {
                let line = format!("{command} {argument}");
                assert!(
                    matches!(parse(&line), Err(Error::SyntaxError { .. })),
                    "{line:?}"
                );
            }
        }
    }

    #[test]
    fn a_command_takes_no_word_after_its_argument() {
        for line in [
            "AUTH PLAIN dGVzdA== x",
            "ATRN a.example b.example",
            "ATRN a.example ,b.example",
            "ETRN a.example x",
            "ETRN \"a b\" x",
            "VRFY a b",
            "VRFY \"a b\" c",
            "VRFY a SMTPUTF8 b",
            "VRFY a SMTPUTF8=1",
            "EXPN a b",
            "EXPN a SMTPUTF",
        ] {
            assert!(
                matches!(parse(line), Err(Error::SyntaxError { .. })),
                "{line:?}"
            );
        }
        // RFC 5321, section 4.1.1.9: what follows NOOP is of no effect.
        for line in ["NOOP a b", "HELP a b"] {
            assert!(parse(line).is_ok(), "{line:?}");
        }
    }

    #[test]
    fn the_name_of_a_client_is_the_rest_of_the_line() {
        for name in ["my printer", "a  b", "[192.0.2.1", "\"a", "\u{e9}"] {
            for line in [format!("EHLO {name}"), format!("EHLO   {name}  ")] {
                assert_eq!(parse(&line), Ok(Request::Ehlo { host: name.into() }));
            }
            assert_eq!(
                parse(&format!("HELO {name}")),
                Ok(Request::Helo { host: name.into() })
            );
            assert_eq!(
                parse(&format!("LHLO {name}")),
                Ok(Request::Lhlo { host: name.into() })
            );
        }
    }

    #[test]
    fn a_repeated_parameter_is_told() {
        for (parameters, param) in [
            (" SIZE=5 SIZE=6", "SIZE"),
            (" SMTPUTF8 SIZE=5 smtputf8", "SMTPUTF8"),
            (" ENVID=a ENVID=a", "ENVID"),
        ] {
            assert_eq!(
                mail(parameters),
                Err(Error::RepeatedParameter {
                    param: param.to_string()
                })
            );
        }
        for (parameters, param) in [
            (" NOTIFY=SUCCESS NOTIFY=DELAY", "NOTIFY"),
            (" ORCPT=rfc822;a@b NOTIFY=NEVER ORCPT=rfc822;a@b", "ORCPT"),
        ] {
            assert_eq!(
                rcpt(parameters),
                Err(Error::RepeatedParameter {
                    param: param.to_string()
                })
            );
        }
    }

    #[test]
    fn never_stands_alone_in_notify() {
        for value in ["NEVER,SUCCESS", "SUCCESS,NEVER", "NEVER,", "NEVER,NEVER"] {
            assert_eq!(
                rcpt(&format!(" NOTIFY={value}")),
                Err(Error::InvalidParameter { param: "NOTIFY" }),
                "{value}"
            );
        }
    }

    #[test]
    fn xtext_is_decoded_to_text_or_refused() {
        for (encoded, decoded) in [
            ("a+2Bb", "a+b"),
            ("a+2bb", "a+b"),
            ("+3D", "="),
            ("a+20b", "a b"),
            ("+7E", "~"),
        ] {
            assert_eq!(
                rcpt(&format!(" ORCPT=rfc822;{encoded}")).map(|to| to.orcpt),
                Ok(Some(OriginalRecipient {
                    kind: "rfc822".to_string(),
                    address: decoded.to_string(),
                }))
            );
            assert_eq!(
                mail(&format!(" ENVID={encoded}")).map(|from| from.env_id),
                Ok(Some(decoded.to_string()))
            );
        }
        for broken in [
            "a+", "a+4", "a+zz", "a+4z", "a+z4b", "a++41", "+E9", "a+0D+0Ab", "a+00", "a+7F",
            "+C2+85", "+4\u{e9}", "a+C3+A9", "a\u{e9}", "a+09b", "+80",
        ] {
            for (parameter, param) in [("ENVID=", "ENVID"), ("AUTH=", "AUTH")] {
                assert_eq!(
                    mail(&format!(" {parameter}{broken}")),
                    Err(Error::InvalidParameter { param }),
                    "{broken}"
                );
            }
            assert_eq!(
                rcpt(&format!(" ORCPT=rfc822;{broken}")),
                Err(Error::InvalidParameter { param: "ORCPT" }),
                "{broken}"
            );
        }
    }

    #[test]
    fn an_original_recipient_may_be_utf_8() {
        for (encoded, decoded) in [
            ("a@example.com", "a@example.com"),
            ("a\\x{E9}@example.com", "a\u{e9}@example.com"),
            (
                "\\x{5B6B}\\x{5B50}@example.com",
                "\u{5b6b}\u{5b50}@example.com",
            ),
            ("a\u{e9}@example.com", "a\u{e9}@example.com"),
            ("a\\x{2B}b@example.com", "a+b@example.com"),
            ("a+41@example.com", "a+41@example.com"),
        ] {
            for kind in ["utf-8", "UTF-8"] {
                assert_eq!(
                    rcpt(&format!(" ORCPT={kind};{encoded}")).map(|to| to.orcpt),
                    Ok(Some(OriginalRecipient {
                        kind: kind.to_string(),
                        address: decoded.to_string(),
                    }))
                );
            }
        }
        for broken in [
            "",
            "\\",
            "\\x",
            "\\x{",
            "\\x{}",
            "\\x{E9",
            "\\x{+E9}",
            "\\x{D800}",
            "\\x{110000}",
            "\\x{1FFFFFFFF}",
            "\\x{D}",
            "\\x{2028}",
            "\\x{202E}",
            "\\y{E9}",
        ] {
            assert_eq!(
                rcpt(&format!(" ORCPT=utf-8;{broken}")),
                Err(Error::InvalidParameter { param: "ORCPT" }),
                "{broken}"
            );
        }
    }

    #[test]
    fn an_original_recipient_keeps_its_type() {
        for kind in [
            "rfc822",
            "RFC822",
            "x400",
            "a_long_type_that_no_token_holds",
        ] {
            assert_eq!(
                rcpt(&format!(" ORCPT={kind};a+3Db")).map(|to| to.orcpt),
                Ok(Some(OriginalRecipient {
                    kind: kind.to_string(),
                    address: "a=b".to_string(),
                }))
            );
        }
        for value in [
            "x400",
            ";a",
            "x.400;a",
            "x\u{e9};a",
            " rfc822;a",
            "x 400;a",
            "x400; a",
        ] {
            assert_eq!(
                rcpt(&format!(" ORCPT={value}")),
                Err(Error::InvalidParameter { param: "ORCPT" }),
                "{value}"
            );
        }
    }

    #[test]
    fn a_date_is_one_of_the_calendar() {
        for (date, valid) in [
            ("2026-02-28", true),
            ("2026-02-29", false),
            ("2028-02-29", true),
            ("2100-02-29", false),
            ("2000-02-29", true),
            ("2026-04-31", false),
            ("2026-12-31", true),
            ("2026-00-10", false),
            ("2026-13-10", false),
            ("2026-01-00", false),
            ("99999-01-01", false),
        ] {
            let line = format!(" RRVS={date}T00:00:00Z");
            assert_eq!(rcpt(&line).is_ok(), valid, "{date}");
        }
        assert_eq!(
            rcpt(" RRVS=;C"),
            Err(Error::InvalidParameter { param: "RRVS" }),
            "an action without a date"
        );
    }

    #[test]
    fn a_date_has_each_field_whole_and_nothing_else() {
        // The seconds from the epoch to 2026-08-10T03:00:00Z.
        const START: i64 = 1_786_330_800;
        for (date, seconds) in [
            ("2026-08-10T03:00:00Z", START),
            ("2026-08-10t03:00:00z", START),
            ("2026-08-10T03:59:59Z", START + 3599),
            // A leap second.
            ("2026-08-10T03:00:60Z", START + 60),
            ("2026-08-10T03:00:00.5Z", START),
            ("2026-08-10T03:00:00.123456789012Z", START),
            ("2026-08-10T03:00:00+00:00", START),
            ("2026-08-10T03:00:00-00:01", START + 60),
            ("2026-08-10T03:00:00.5+23:59", START - (23 * 60 + 59) * 60),
            ("0001-01-01T00:00:00Z", -62_135_596_800),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
        ] {
            assert_eq!(
                rcpt(&format!(" RRVS={date}")).map(|to| to.rrvs),
                Ok(seconds),
                "{date}"
            );
        }
        for date in [
            "2026-8-10T03:00:00Z",
            "2026-08-1T03:00:00Z",
            "2026-08-10T3:00:00Z",
            "2026-08-10T03:0:00Z",
            "2026-08-10T03:00:0Z",
            "2026-008-10T03:00:00Z",
            "2026-08-10T003:00:00Z",
            "02026-08-10T03:00:00Z",
            "--T::Z",
            "2026-08-10T03:00Z",
            "2026-08-10 03:00:00Z",
            "2026-08-10T03:00:00",
            "2026-08-10T24:00:00Z",
            "2026-08-10T03:60:00Z",
            "2026-08-10T03:00:61Z",
            "2026-08-10T03:00:00.Z",
            "2026-08-10T03:00:00.5",
            "2026-08-10T03:00:00.5.5Z",
            "2026-08-10T03:00:00+1:00",
            "2026-08-10T03:00:00+01:0",
            "2026-08-10T03:00:00+0100",
            "2026-08-10T03:00:00+01",
            "2026-08-10T03:00:00+24:00",
            "2026-08-10T03:00:00+01:60",
            "2026-08-10T03:00:00Z0",
            "2026-08-10T03:00:00Z01:00",
            "2026-08-10T03:00:00ZZ",
            "2026-08-10T03:00:00+01:00Z",
        ] {
            assert_eq!(
                rcpt(&format!(" RRVS={date}")),
                Err(Error::InvalidParameter { param: "RRVS" }),
                "{date}"
            );
            assert_eq!(
                mail(&format!(" HOLDUNTIL={date}")),
                Err(Error::InvalidParameter { param: "HOLDUNTIL" }),
                "{date}"
            );
        }
    }

    #[test]
    fn every_mechanism_reads_back_from_its_name() {
        let mut mechanism = AUTH_SCRAM_SHA_256_PLUS;
        while !mechanism.to_mechanism().is_empty() {
            let name = mechanism.to_mechanism();
            for (name, mechanism) in [
                (name.to_string(), mechanism),
                (name.to_ascii_lowercase(), mechanism),
                (format!("{name}X"), 0),
            ] {
                assert_eq!(
                    parse(&format!("AUTH {name} =")),
                    Ok(Request::Auth {
                        mechanism,
                        initial_response: Some(ClientResponse::new(b"="))
                    }),
                    "{name}"
                );
            }
            mechanism <<= 1;
        }
        assert_eq!(mechanism, AUTH_ANONYMOUS << 1);
    }

    #[test]
    fn a_long_address_is_refused() {
        let line = format!("MAIL FROM:<{}@example.com>", "a".repeat(1000));
        assert_eq!(parse(&line), Err(Error::InvalidSenderAddress));
        let line = format!("RCPT TO:<{}@example.com>", "a".repeat(1000));
        assert_eq!(parse(&line), Err(Error::InvalidRecipientAddress));
    }
}
