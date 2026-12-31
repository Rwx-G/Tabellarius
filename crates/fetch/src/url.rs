//! The URLs a request may go to.

use hyper::Uri;
use hyper::http::uri::{PathAndQuery, Scheme};
use tabellarius_types::host::DomainName;

/// The one port that is asked.
pub(crate) const PORT: u16 = 443;

/// Why nothing is asked of a URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RefusedUrl {
    /// It cannot be read, or a redirect is neither a whole URL nor a path.
    #[error("it is neither a URL nor a path that starts with one slash")]
    Unreadable,
    /// It is not of HTTPS.
    #[error("it does not start with https://")]
    Scheme,
    /// It names a user.
    #[error("it has a user in it")]
    User,
    /// It is for another port.
    #[error("it is for another port than {PORT}")]
    Port,
    /// Its host is an address, or no name of the DNS.
    #[error("its host is not a name")]
    Host,
}

/// A URL a request may go to, once its host is resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Url {
    pub(crate) host: DomainName,
    pub(crate) path: PathAndQuery,
}

impl Url {
    pub(crate) fn parse(text: &str) -> Result<Self, RefusedUrl> {
        let uri: Uri = text.parse().map_err(|_| RefusedUrl::Unreadable)?;
        let (Some(scheme), Some(authority)) = (uri.scheme(), uri.authority()) else {
            return Err(RefusedUrl::Unreadable);
        };
        if *scheme != Scheme::HTTPS {
            return Err(RefusedUrl::Scheme);
        }
        let authority_text = authority.as_str();
        if authority_text.contains('@') {
            return Err(RefusedUrl::User);
        }
        // `host:` and a number out of range have no port, but the colon.
        if authority_text != authority.host() && authority.port_u16() != Some(PORT) {
            return Err(RefusedUrl::Port);
        }
        Ok(Self {
            host: DomainName::parse(authority.host()).map_err(|_| RefusedUrl::Host)?,
            path: uri
                .path_and_query()
                .cloned()
                .unwrap_or_else(|| PathAndQuery::from_static("/")),
        })
    }

    /// Where the header `Location` of an answer of this URL leads. A relative
    /// path is refused: nobody has to send one, and reading it is where
    /// clients differ.
    pub(crate) fn redirected(&self, location: &[u8]) -> Result<Self, RefusedUrl> {
        let location = std::str::from_utf8(location).map_err(|_| RefusedUrl::Unreadable)?;
        if !location.starts_with('/') {
            return Self::parse(location);
        }
        if location.starts_with("//") {
            return Err(RefusedUrl::Unreadable);
        }
        Ok(Self {
            host: self.host.clone(),
            path: location.parse().map_err(|_| RefusedUrl::Unreadable)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(host: &str, path: &'static str) -> Url {
        Url {
            host: DomainName::parse(host).expect("a name"),
            path: PathAndQuery::from_static(path),
        }
    }

    #[test]
    fn a_url_is_one_of_https_on_a_name() {
        for (text, host, path) in [
            ("https://example.org/a?b=c", "example.org", "/a?b=c"),
            ("HTTPS://Example.ORG:443/", "example.org", "/"),
            ("https://example.org", "example.org", "/"),
            ("https://example.org/a#b", "example.org", "/a"),
        ] {
            assert_eq!(Url::parse(text), Ok(url(host, path)), "{text}");
        }
        for (text, reason) in [
            ("", RefusedUrl::Unreadable),
            ("example.org", RefusedUrl::Unreadable),
            ("/path", RefusedUrl::Unreadable),
            ("https://exa mple.org/", RefusedUrl::Unreadable),
            ("http://example.org/", RefusedUrl::Scheme),
            ("ftp://example.org/", RefusedUrl::Scheme),
            ("https://user@example.org/", RefusedUrl::User),
            ("https://example.org:443@example.net/", RefusedUrl::User),
            ("https://example.org:8443/", RefusedUrl::Port),
            ("https://example.org:/", RefusedUrl::Port),
            ("https://169.254.169.254/", RefusedUrl::Host),
            ("https://[::1]/", RefusedUrl::Host),
            ("https://2130706433/", RefusedUrl::Host),
            ("https://localhost/", RefusedUrl::Host),
        ] {
            assert_eq!(Url::parse(text), Err(reason), "{text}");
        }
    }

    #[test]
    fn a_redirect_is_a_whole_url_or_a_path_of_the_same_host() {
        let from = url("example.org", "/here");
        for (location, expected) in [
            ("/there?a", Ok(url("example.org", "/there?a"))),
            ("https://example.net/", Ok(url("example.net", "/"))),
            ("//example.net/", Err(RefusedUrl::Unreadable)),
            ("there", Err(RefusedUrl::Unreadable)),
            ("?a", Err(RefusedUrl::Unreadable)),
            ("", Err(RefusedUrl::Unreadable)),
            ("http://example.org/", Err(RefusedUrl::Scheme)),
        ] {
            assert_eq!(from.redirected(location.as_bytes()), expected, "{location}");
        }
        assert_eq!(from.redirected(b"/\xff"), Err(RefusedUrl::Unreadable));
    }
}
