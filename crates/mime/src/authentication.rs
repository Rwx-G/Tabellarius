//! `Authentication-Results` (RFC 8601): what one says, and which ones claim to
//! come from a server.

use std::ops::Range;

use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    AUTHENTICATION_PROPERTIES_MAX, AUTHENTICATION_RESULTS_MAX, MIME_HEADER_VALUE_MAX_BYTES,
};

use crate::header_texts::next_field;
use crate::scan::Openings;

/// The name of the header.
const NAME: &[u8] = b"Authentication-Results";

/// What an `Authentication-Results` header says. Whoever wrote it may lie.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AuthenticationResults {
    /// The server that says it, as written.
    pub authserv_id: String,
    /// What it found, in order. Empty when it says `none`.
    pub results: Vec<MethodResult>,
}

/// The result of one method.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct MethodResult {
    /// The method, in lower case, such as `dkim`.
    pub method: String,
    /// Its result, in lower case, such as `pass`.
    pub result: String,
    /// What the result is about: names in lower case, such as `header.d`, and
    /// values as written, without their quotes. A `reason` is one of them.
    pub properties: Vec<(String, String)>,
}

impl MethodResult {
    /// The value of the first property `name`.
    pub fn property(&self, name: &str) -> Option<&str> {
        let mut properties = self.properties.iter();
        let found = properties.find(|(known, _)| known == name)?;
        Some(&found.1)
    }
}

/// What the raw `value` of an `Authentication-Results` header says, comments
/// left out. `None` when it is not written as RFC 8601 (section 2.2) has it,
/// or is longer than [`MIME_HEADER_VALUE_MAX_BYTES`]: no part of it is given
/// then, since readers would disagree on the rest.
///
/// One thing is taken that the RFC does not have, for a large sender writes
/// it: a property without its type, such as `action=none`.
///
/// ```
/// let value = b" mx.example.org 1; dmarc=pass (p=reject)\r\n header.from=example.com";
/// let found = tabellarius_mime::authentication_results(value).expect("read");
/// assert_eq!(found.authserv_id, "mx.example.org");
/// assert_eq!(found.results[0].method, "dmarc");
/// assert_eq!(found.results[0].result, "pass");
/// assert_eq!(found.results[0].property("header.from"), Some("example.com"));
/// ```
pub fn authentication_results(value: &[u8]) -> Option<AuthenticationResults> {
    if value.len() > MIME_HEADER_VALUE_MAX_BYTES {
        return None;
    }
    let mut reader = Reader::new(value);
    let authserv_id = reader.authserv_id()?;
    let mut results = Vec::new();
    while reader.takes(b';') {
        reader.skip()?;
        if reader.is_at_end() {
            break;
        }
        let method = reader.token()?.to_ascii_lowercase();
        reader.skip()?;
        if reader.takes(b'/') {
            reader.skip()?;
            reader.token()?;
            reader.skip()?;
        }
        if !reader.takes(b'=') {
            if method == "none" && results.is_empty() {
                continue;
            }
            return None;
        }
        reader.skip()?;
        let result = reader.token()?.to_ascii_lowercase();
        reader.skip()?;
        let mut properties = Vec::new();
        while !reader.is_at_end() && !reader.is_at(b';') {
            properties.push(reader.property()?);
            if properties.len() > AUTHENTICATION_PROPERTIES_MAX {
                return None;
            }
        }
        results.push(MethodResult {
            method,
            result,
            properties,
        });
        if results.len() > AUTHENTICATION_RESULTS_MAX {
            return None;
        }
    }
    reader.is_at_end().then_some(AuthenticationResults {
        authserv_id,
        results,
    })
}

/// Whether the raw `value` of an `Authentication-Results` header would pass
/// for one of `host`: it names it, in any case, form or quotes, or nobody can
/// read whom it names, and then others may read `host`.
fn claims(value: &[u8], host: &DomainName) -> bool {
    let Some(id) = Reader::new(value).authserv_id() else {
        return true;
    };
    // Quotes may hold blanks, which a reader may drop.
    match DomainName::parse_typed(id.trim()) {
        Ok(name) => name == *host,
        Err(_) => !id.is_ascii(),
    }
}

/// Finds the pieces of a message that are left once the
/// `Authentication-Results` headers that claim to be of a server are taken
/// out of its header (RFC 8601, section 5). The body is never touched.
///
/// It holds a place in the message and no list, since a message may have such
/// headers by the thousand.
///
/// ```
/// use tabellarius_mime::Unclaimed;
/// use tabellarius_types::host::DomainName;
///
/// let host = DomainName::parse("mail.example.org").expect("a name");
/// let mail = b"A: 1\r\nAuthentication-Results: (x) MAIL.example.org; spf=pass\r\nB: 2\r\n\r\nHi";
/// let mut unclaimed = Unclaimed::from(0);
/// let mut left = Vec::new();
/// while let Some(piece) = unclaimed.next(mail, Some(&host)) {
///     left.extend_from_slice(&mail[piece]);
/// }
/// assert_eq!(left, b"A: 1\r\nB: 2\r\n\r\nHi");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unclaimed {
    at: usize,
    is_in_header: bool,
}

impl From<usize> for Unclaimed {
    /// Starts at this place of the message, where a field of its header is.
    fn from(at: usize) -> Self {
        Self {
            at,
            is_in_header: true,
        }
    }
}

impl Unclaimed {
    /// The next piece of `message` to keep, the same message each time. The
    /// headers taken out are those that would pass for one of `host`, or all
    /// of them when it is not known.
    pub fn next(&mut self, message: &[u8], host: Option<&DomainName>) -> Option<Range<usize>> {
        let mut start = self.at;
        while self.is_in_header {
            let field = message.get(self.at..).and_then(next_field);
            let Some((field, _)) = field else {
                self.is_in_header = false;
                break;
            };
            let field_start = self.at;
            self.at += field.len();
            if is_claimed(field, host) {
                if start < field_start {
                    return Some(start..field_start);
                }
                start = self.at;
            }
        }
        self.at = message.len();
        (start < self.at).then_some(start..self.at)
    }
}

fn is_claimed(field: &[u8], host: Option<&DomainName>) -> bool {
    let Some(colon) = field.iter().position(|&byte| byte == b':') else {
        return false;
    };
    let is_one = field[..colon].trim_ascii().eq_ignore_ascii_case(NAME);
    is_one && host.is_none_or(|host| claims(&field[colon + 1..], host))
}

/// Whether `byte` may stand in a token (RFC 2045, section 5.1), or in one
/// that holds other letters (RFC 8601, section 2.2, by RFC 6532).
fn is_of_token(byte: u8) -> bool {
    match byte {
        0x80.. => true,
        _ => byte.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&byte),
    }
}

/// Reads a value from its start on. What each method gives is `None` when it
/// is not there, and the value is then not one of this header.
struct Reader<'v> {
    value: &'v [u8],
    at: usize,
    openings: Openings,
}

impl<'v> Reader<'v> {
    fn new(value: &'v [u8]) -> Self {
        Self {
            value,
            at: 0,
            openings: Openings::default(),
        }
    }

    fn is_at_end(&self) -> bool {
        self.at == self.value.len()
    }

    fn is_at(&self, byte: u8) -> bool {
        self.value.get(self.at) == Some(&byte)
    }

    fn takes(&mut self, byte: u8) -> bool {
        let is_there = self.is_at(byte);
        self.at += usize::from(is_there);
        is_there
    }

    /// Goes past white space and comments. `None` for a comment without an
    /// end.
    fn skip(&mut self) -> Option<()> {
        loop {
            match self.value.get(self.at) {
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.at += 1,
                Some(b'(') => self.at += self.openings.after_comment(&self.value[self.at..])?,
                _ => return Some(()),
            }
        }
    }

    /// The name of the server, up to what comes after it and its version.
    fn authserv_id(&mut self) -> Option<String> {
        self.skip()?;
        let id = if self.is_at(b'"') {
            self.quoted()?
        } else {
            self.token()?
        };
        self.skip()?;
        if !self.is_at_end() && !self.is_at(b';') {
            let version = self.token()?;
            self.skip()?;
            let is_version = version.bytes().all(|byte| byte.is_ascii_digit());
            if !is_version || !self.is_at_end() && !self.is_at(b';') {
                return None;
            }
        }
        Some(id)
    }

    fn token(&mut self) -> Option<String> {
        let rest = &self.value[self.at..];
        let length = rest.iter().take_while(|&&byte| is_of_token(byte)).count();
        self.at += length;
        let token = std::str::from_utf8(&rest[..length]).ok()?;
        (!token.is_empty()).then(|| token.to_owned())
    }

    /// What stands between quotes, folds and escapes taken away.
    fn quoted(&mut self) -> Option<String> {
        let rest = &self.value[self.at..];
        let length = self.openings.after_quoted(rest)?;
        self.at += length;
        let mut text = Vec::new();
        let mut is_escaped = false;
        for &byte in rest.get(1..length - 1)? {
            match byte {
                b'\r' | b'\n' => {}
                b'\\' if !is_escaped => is_escaped = true,
                b'\t' | b' '.. => {
                    text.push(byte);
                    is_escaped = false;
                }
                _ => return None,
            }
        }
        String::from_utf8(text).ok()
    }

    /// `name=value`, and what comes before the next one.
    fn property(&mut self) -> Option<(String, String)> {
        let mut name = self.token()?;
        self.skip()?;
        // Blanks may stand around the dot of `header.d`.
        while !self.takes(b'=') {
            let more = self.token()?;
            if !name.ends_with('.') && !more.starts_with('.') {
                return None;
            }
            name.push_str(&more);
            self.skip()?;
        }
        self.skip()?;
        let mut value = String::new();
        loop {
            if self.is_at(b'"') {
                value.push_str(&self.quoted()?);
                continue;
            }
            let rest = &self.value[self.at..];
            let is_plain = |byte: &&u8| !matches!(**byte, 0..=b' ' | b'"' | b'(' | b';' | 0x7f);
            let length = rest.iter().take_while(is_plain).count();
            if length == 0 {
                break;
            }
            value.push_str(std::str::from_utf8(&rest[..length]).ok()?);
            self.at += length;
        }
        self.skip()?;
        Some((name.to_ascii_lowercase(), value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: &str) -> Option<AuthenticationResults> {
        authentication_results(value.as_bytes())
    }

    fn result(method: &str, result: &str, properties: &[(&str, &str)]) -> MethodResult {
        MethodResult {
            method: method.to_owned(),
            result: result.to_owned(),
            properties: properties
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    /// As two large receivers write them, with the names of the RFCs.
    #[test]
    fn the_headers_large_receivers_write_are_read() {
        let one = " mx.example.net;\r\n       dkim=pass header.i=@example.com header.s=s1 \
                   header.b=\"abc/+=\";\r\n       spf=pass (example.net: domain of a@example.com \
                   designates 192.0.2.1) smtp.mailfrom=a@example.com;\r\n       dmarc=pass \
                   (p=REJECT sp=REJECT dis=NONE) header.from=example.com\r\n";
        let found = read(one).expect("read");
        assert_eq!(found.authserv_id, "mx.example.net");
        assert_eq!(
            found.results,
            [
                result(
                    "dkim",
                    "pass",
                    &[
                        ("header.i", "@example.com"),
                        ("header.s", "s1"),
                        ("header.b", "abc/+="),
                    ]
                ),
                result("spf", "pass", &[("smtp.mailfrom", "a@example.com")]),
                result("dmarc", "pass", &[("header.from", "example.com")]),
            ]
        );
        let two = "mx.example.com 1; spf=pass smtp.mailfrom=example.org; dmarc=pass action=none \
                   header.from=example.org; arc=none";
        let found = read(two).expect("read");
        assert_eq!(found.authserv_id, "mx.example.com");
        assert_eq!(found.results[1].property("action"), Some("none"));
        assert_eq!(found.results[2], result("arc", "none", &[]));
    }

    #[test]
    fn the_forms_of_the_rfc_are_read() {
        for value in [
            "(c (d)) \"a.example\" (e) 1 (f) ; (g) SPF (h) / (i) 1 (j) = (k) Pass (l) reason (m) = \
             \"it (is) \\\"so\\\"\" smtp (n) . (o) mailfrom = b.example (p) ;",
            "a.example;spf/1=pass reason=\"it (is) \\\"so\\\"\" smtp.mailfrom=b.example",
        ] {
            let found = read(value).expect("read");
            assert_eq!(found.authserv_id, "a.example");
            let properties = [("reason", "it (is) \"so\""), ("smtp.mailfrom", "b.example")];
            assert_eq!(found.results, [result("spf", "pass", &properties)]);
        }
        for value in [
            "a.example",
            "a.example;",
            "a.example; none",
            "a.example 1; (x) none (y)",
        ] {
            assert_eq!(read(value).expect("read").results, [], "{value}");
        }
    }

    #[test]
    fn what_is_not_well_written_gives_nothing() {
        for value in [
            "",
            " ; spf=pass",
            "(open a.example; spf=pass",
            "\"open; spf=pass",
            "a.example; spf",
            "a.example; spf=",
            "a.example; =pass",
            "a.example; spf=pass smtp.mailfrom",
            "a.example; spf=pass smtp mailfrom=b",
            "a.example; spf=pass; none",
            "a.example; dmarc=fail (; dmarc=pass",
            "a.example spf=pass",
            "a.example; spf=pass x=\u{1}",
        ] {
            assert_eq!(read(value), None, "{value:?}");
        }
        assert_eq!(authentication_results(b"\xff.example; spf=pass"), None);
    }

    #[test]
    fn a_header_past_the_limits_gives_nothing() {
        let results = |count| format!("a.example{}", ";spf=pass".repeat(count));
        assert!(read(&results(AUTHENTICATION_RESULTS_MAX)).is_some());
        assert!(read(&results(AUTHENTICATION_RESULTS_MAX + 1)).is_none());
        let properties = |count| format!("a.example;spf=pass{}", " a.b=c".repeat(count));
        assert!(read(&properties(AUTHENTICATION_PROPERTIES_MAX)).is_some());
        assert!(read(&properties(AUTHENTICATION_PROPERTIES_MAX + 1)).is_none());
        let long = |length| format!("a.example;{}", " ".repeat(length - "a.example;".len()));
        assert!(read(&long(MIME_HEADER_VALUE_MAX_BYTES)).is_some());
        assert!(read(&long(MIME_HEADER_VALUE_MAX_BYTES + 1)).is_none());
    }

    fn left(mail: &[u8], host: Option<&str>) -> Vec<u8> {
        let host = host.map(|host| DomainName::parse(host).expect("a name"));
        let mut unclaimed = Unclaimed::from(0);
        let mut left = Vec::new();
        while let Some(piece) = unclaimed.next(mail, host.as_ref()) {
            assert!(!piece.is_empty());
            left.extend_from_slice(&mail[piece]);
        }
        left
    }

    #[test]
    fn whatever_passes_for_the_server_is_taken_out() {
        let host = "mail.xn--bcher-kva.example";
        for value in [
            "mail.xn--bcher-kva.example; spf=pass",
            "MAIL.XN--BCHER-KVA.Example;spf=pass",
            " (x (y) \\) z)\r\n\tmail.xn--bcher-kva.example 1 ; spf=pass",
            "\"mail.xn--bcher-kva.example\"; spf=pass",
            "\" mail.xn--bcher-kva.example\t\"; spf=pass",
            "\"\u{a0}mail.b\u{fc}cher.example \"; spf=pass",
            "\"mail.\\x\\n--bcher-kva.example\"",
            "mail.b\u{fc}cher.example; spf=pass",
            "mail.bu\u{308}cher.example; spf=pass",
            "Mail.B\u{dc}cher.Example.; spf=pass",
            "mail.b\u{ad}\u{fc}cher.example",
            // Nobody can say whom these name.
            "",
            "; spf=pass",
            "mail (open",
            "mail.(x)xn--bcher-kva.example; spf=pass",
            "mail .xn--bcher-kva.example; spf=pass",
            "=?utf-8?q?mail?=; spf=pass",
            "spf=pass smtp.mailfrom=example.org",
            "mail.b\u{fc}cher.example\u{fffd}",
        ] {
            for name in ["Authentication-Results", "AUTHENTICATION-results \t"] {
                let mail = format!("A: 1\r\n{name}:{value}\r\nB: 2\r\n\r\nHi");
                let left = left(mail.as_bytes(), Some(host));
                let left = String::from_utf8(left).expect("text");
                assert_eq!(left, "A: 1\r\nB: 2\r\n\r\nHi", "{value:?}");
            }
        }
    }

    #[test]
    fn what_others_say_and_the_body_stay() {
        let mail = b"Authentication-Results: mx.example.net; spf=pass\r\n\
                     Authentication-Results: localhost; spf=pass\r\n\
                     Authentication-Results: a.mail.example.org; spf=pass\r\n\
                     X-Authentication-Results: mail.example.org; spf=pass\r\n\
                     ARC-Authentication-Results: i=1; mail.example.org; spf=pass\r\n\
                     no field\r\n\
                     \r\n\
                     Authentication-Results: mail.example.org; spf=pass\r\n";
        assert_eq!(left(mail, Some("mail.example.org")), mail);
        let all = left(mail, None);
        assert!(all.starts_with(b"X-Authentication-Results"));
        assert!(all.ends_with(b"\r\n\r\nAuthentication-Results: mail.example.org; spf=pass\r\n"));
    }

    #[test]
    fn a_message_may_be_nothing_but_forged_headers() {
        let forged = "Authentication-Results: mail.example.org\n";
        for mail in [
            forged.repeat(3),
            forged.trim_end().to_owned(),
            String::new(),
        ] {
            assert_eq!(left(mail.as_bytes(), Some("mail.example.org")), b"");
        }
        let mail = format!("{forged}{forged}\nbody");
        assert_eq!(left(mail.as_bytes(), Some("mail.example.org")), b"\nbody");
    }
}
