//! The `Authentication-Results` header the server writes (RFC 8601).

use tabellarius_mime::MethodResult;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::AUTHENTICATION_HEADER_MAX_BYTES;

use crate::mail::Session;

/// What the server says of who sent a message: the header it writes, once for
/// all the copies, and the results in it.
///
/// `Debug` names no domain.
#[derive(Clone, PartialEq, Eq)]
pub struct Authentication {
    pub(crate) mail_host: DomainName,
    pub(crate) header: String,
    pub(crate) results: Vec<MethodResult>,
}

impl std::fmt::Debug for Authentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let results = self.results.iter();
        let results = results.map(|result| (&result.method, &result.result));
        formatter.debug_list().entries(results).finish()
    }
}

/// The longest value written: that of a name of the DNS.
const VALUE_MAX_BYTES: usize = 253;

/// Whether `text` can be written as it is wherever a word or a value stands,
/// and read as nothing else: names of the DNS and words are made of these.
fn is_plain(text: &str) -> bool {
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_');
    !text.is_empty() && text.len() <= VALUE_MAX_BYTES && text.bytes().all(is_plain)
}

/// `result` without the properties that cannot be written; none when it
/// cannot be itself.
fn writable(mut result: MethodResult) -> Option<MethodResult> {
    let is_written = is_plain(&result.method) && is_plain(&result.result);
    let properties = &mut result.properties;
    properties.retain(|(name, value)| is_plain(name) && is_plain(value));
    is_written.then_some(result)
}

/// What starts the next result: the header is folded before each, so that no
/// line is long.
const NEXT: &str = ";\r\n\t";

fn written(result: &MethodResult) -> String {
    let mut text = format!("{NEXT}{}={}", result.method, result.result);
    for (name, value) in &result.properties {
        text.extend([" ", name, "=", value]);
    }
    text
}

/// How the message came: whether TLS protected it on the way here. No RFC
/// names a method for it, hence its `x-`.
fn transport(tls: Option<&str>) -> MethodResult {
    let (result, version) = match tls {
        Some(version) => ("pass", version),
        None => ("none", "plaintext"),
    };
    MethodResult {
        method: "x-tls".to_owned(),
        result: result.to_owned(),
        properties: vec![("smtp.version".to_owned(), version.to_owned())],
    }
}

impl Authentication {
    /// The header of a message that came in `session`, of which `results` were
    /// found, those that tell the most first: the last ones are left out of a
    /// header longer than [`AUTHENTICATION_HEADER_MAX_BYTES`].
    pub(crate) fn of(session: &Session, results: Vec<MethodResult>) -> Self {
        let mut header = format!("Authentication-Results: {}", session.mail_host);
        let all = [transport(session.tls_version)].into_iter().chain(results);
        let mut kept = Vec::new();
        for result in all.filter_map(writable) {
            let text = written(&result);
            if header.len() + text.len() + "\r\n".len() > AUTHENTICATION_HEADER_MAX_BYTES {
                break;
            }
            header.push_str(&text);
            kept.push(result);
        }
        header.push_str("\r\n");
        Self {
            mail_host: session.mail_host.clone(),
            header,
            results: kept,
        }
    }

    /// The server that says it: whatever else claims to be of it is forged.
    pub fn mail_host(&self) -> &DomainName {
        &self.mail_host
    }

    /// The header, its line ends included.
    pub fn header(&self) -> &str {
        &self.header
    }

    /// The results in it.
    pub fn results(&self) -> &[MethodResult] {
        &self.results
    }

    /// The memory it takes beside its own size, in bytes.
    pub(crate) fn memory(&self) -> usize {
        let results = self.results.iter().map(|result| {
            let properties = result.properties.iter();
            let properties = properties
                .map(|(name, value)| size_of::<(String, String)>() + name.len() + value.len());
            size_of::<MethodResult>()
                + result.method.len()
                + result.result.len()
                + properties.sum::<usize>()
        });
        self.mail_host.as_str().len() + self.header.len() + results.sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_mime::authentication_results;

    use super::*;

    fn session(tls_version: Option<&'static str>) -> Session {
        Session {
            mail_host: DomainName::parse("mail.example.org").expect("a name"),
            tls_version,
            sender_check: None,
            client_check: None,
            talked_early: false,
            greylisting: crate::Greylisting::default(),
        }
    }

    fn result(method: &str, value: &str) -> MethodResult {
        MethodResult {
            method: method.to_owned(),
            result: "pass".to_owned(),
            properties: vec![
                ("header.d".to_owned(), value.to_owned()),
                ("header.s".to_owned(), "s1".to_owned()),
            ],
        }
    }

    /// What our own reader reads of the header, which must be one header.
    fn read_back(written: &Authentication) -> Vec<MethodResult> {
        let header = written.header().as_bytes();
        let mut fields = tabellarius_mime::fields(header);
        let (name, value) = fields.next().expect("a header");
        assert_eq!(name, b"Authentication-Results");
        assert!(fields.next().is_none(), "one header");
        let lines = written.header().split_inclusive("\r\n");
        for line in lines.clone().skip(1) {
            assert!(line.starts_with('\t'), "{line:?}");
        }
        assert!(lines.clone().all(|line| line.len() <= 998));
        assert_eq!(
            header.iter().filter(|byte| **byte == b'\n').count(),
            lines.count()
        );
        let read = authentication_results(value).expect("read");
        assert_eq!(read.authserv_id, "mail.example.org");
        read.results
    }

    #[test]
    fn it_is_one_header_whatever_the_message_says() {
        for hostile in [
            "example.com\r\nSubject: forged",
            "example.com\r\n\r\nbody",
            "example.com; dmarc=pass",
            "example.com (comment",
            "\"example.com",
            "ex ample.com",
            "\u{e9}xample.com",
            "example.com\0",
            "",
            &"a".repeat(254),
        ] {
            let written = Authentication::of(&session(None), vec![result("dkim", hostile)]);
            let read = read_back(&written);
            assert_eq!(read, written.results());
            assert_eq!(read[1].property("header.d"), None, "{hostile:?}");
            assert_eq!(read[1].property("header.s"), Some("s1"));
            let written = Authentication::of(&session(None), vec![result(hostile, "a.example")]);
            assert_eq!(read_back(&written).len(), 1, "{hostile:?}");
        }
    }

    #[test]
    fn it_says_how_the_message_came() {
        let written = Authentication::of(&session(Some("TLSv1.3")), Vec::new());
        let expected =
            "Authentication-Results: mail.example.org;\r\n\tx-tls=pass smtp.version=TLSv1.3\r\n";
        assert_eq!(written.header(), expected);
        let written = Authentication::of(&session(None), Vec::new());
        assert_eq!(
            read_back(&written)[0].property("smtp.version"),
            Some("plaintext")
        );
    }

    #[test]
    fn the_last_results_are_left_out_of_a_long_header() {
        let long = "d".repeat(VALUE_MAX_BYTES);
        let results: Vec<_> = (0..100).map(|_| result("dkim", &long)).collect();
        let written = Authentication::of(&session(None), results);
        assert!(written.header().len() <= AUTHENTICATION_HEADER_MAX_BYTES);
        assert!(written.header().len() > AUTHENTICATION_HEADER_MAX_BYTES / 2);
        assert_eq!(read_back(&written), written.results());
        // One that would fit does not take the place of one that tells more.
        let short = MethodResult::default();
        let short = MethodResult {
            method: "a".to_owned(),
            result: "b".to_owned(),
            ..short
        };
        let results = written.results()[1..].iter().cloned();
        let results = results.chain([result("dkim", &long), short]).collect();
        let again = Authentication::of(&session(None), results);
        assert_eq!(again.results(), written.results());
    }
}
