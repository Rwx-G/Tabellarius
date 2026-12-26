//! The origins of the pages of the server (RFC 6454): what a browser tells apart.

use std::fmt;

use crate::host::DomainName;

/// The one address a page is served on without TLS. A browser takes it for a
/// secure place, and a content security policy can name it, which holds for no
/// other address: `::1` has no form in one.
const LOOPBACK: &str = "127.0.0.1";

/// The origin of a page, as a browser writes it in the header `Origin`.
///
/// ```
/// use tabellarius_types::origin::WebOrigin;
///
/// let origin = WebOrigin::parse("https://admin.example.org").expect("an origin");
/// assert_eq!(origin.as_str(), "https://admin.example.org");
/// assert_eq!(origin.authority(), "admin.example.org");
/// assert!(WebOrigin::parse("http://admin.example.org").is_err());
/// assert!(WebOrigin::parse("https://admin.example.org/admin").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebOrigin(String);

/// Why a text is not a [`WebOrigin`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "an origin is `https://`, a host name in the lowercase form of the DNS, and a port when \
     it is not 443, with nothing after"
)]
pub struct InvalidWebOrigin;

impl WebOrigin {
    /// Reads `text`, the origin of a page behind TLS.
    pub fn parse(text: &str) -> Result<Self, InvalidWebOrigin> {
        let authority = text.strip_prefix("https://").ok_or(InvalidWebOrigin)?;
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        // As a browser writes it, or no request would be from there.
        let is_written_so = DomainName::parse(host).is_ok_and(|name| name.as_str() == host);
        let is_port = port.is_none_or(|port| {
            let number = port.parse::<u16>();
            number.is_ok_and(|number| number.to_string() == port && !matches!(number, 0 | 443))
        });
        if is_written_so && is_port {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidWebOrigin)
        }
    }

    /// The origin of a page that is served on `port` of the loopback address.
    pub fn loopback(port: u16) -> Self {
        // A browser leaves out the port of the scheme.
        Self(match port {
            80 => format!("http://{LOOPBACK}"),
            port => format!("http://{LOOPBACK}:{port}"),
        })
    }

    /// The port of an origin made by [`WebOrigin::loopback`].
    pub fn loopback_port(&self) -> Option<u16> {
        let port = self.0.strip_prefix("http://")?.strip_prefix(LOOPBACK)?;
        match port.strip_prefix(':') {
            Some(port) => port.parse().ok(),
            None => Some(80),
        }
    }

    /// The origin, without a final slash.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The host and the port, as the header `Host` has them.
    pub fn authority(&self) -> &str {
        self.0
            .split_once("://")
            .map_or("", |(_, authority)| authority)
    }
}

impl fmt::Display for WebOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_origin_is_what_a_browser_writes() {
        for good in ["https://a.example", "https://a.example:8443"] {
            assert_eq!(WebOrigin::parse(good).expect(good).to_string(), good);
        }
        for wrong in [
            "",
            "a.example",
            "https://",
            "https://A.example",
            "https://a.example.",
            "https://a.example/",
            "https://a.example:443",
            "https://a.example:0",
            "https://a.example:08443",
            "https://a.example:+8443",
            "https://a.example:",
            "https://user@a.example",
            "https://192.0.2.1",
            "https://a.example 'unsafe-inline'",
            "https://a.example;script-src *",
            "http://127.0.0.1:8725",
        ] {
            assert_eq!(WebOrigin::parse(wrong), Err(InvalidWebOrigin), "{wrong}");
        }
        let own = WebOrigin::loopback(8725);
        assert_eq!(own.as_str(), "http://127.0.0.1:8725");
        assert_eq!(own.authority(), "127.0.0.1:8725");
        assert_eq!(WebOrigin::loopback(80).authority(), "127.0.0.1");
        for port in [80, 8725] {
            assert_eq!(WebOrigin::loopback(port).loopback_port(), Some(port));
        }
        let behind = WebOrigin::parse("https://a.example:8725").expect("an origin");
        assert_eq!(behind.loopback_port(), None);
    }
}
