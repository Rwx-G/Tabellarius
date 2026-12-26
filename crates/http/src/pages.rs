//! The pages the binary has in it: a shell, and the files it loads.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tabellarius_types::host::DomainName;

use crate::problem;

/// What stands in a shell for the nonce of its scripts.
pub const NONCE_PLACE: &str = "TABELLARIUS-CSP-NONCE";

/// How long a browser keeps a file: its name changes with what is in it.
const KEPT: HeaderValue = HeaderValue::from_static("public, max-age=31536000, immutable");

const OPENER_POLICY: HeaderName = HeaderName::from_static("cross-origin-opener-policy");

/// A file of the pages, as it was built.
#[derive(Clone, Copy, Debug)]
pub struct PageFile {
    /// Its name, which has the hash of its bytes.
    pub name: &'static str,
    /// Its `Content-Type`.
    pub media_type: &'static str,
    /// Its bytes.
    pub plain: &'static [u8],
    /// The same in gzip.
    pub gzip: &'static [u8],
    /// The same in brotli.
    pub brotli: &'static [u8],
}

/// The pages of one web application.
#[derive(Clone, Copy, Debug)]
pub struct Pages {
    /// The one document, which has [`NONCE_PLACE`] where its scripts need the
    /// nonce.
    pub shell: &'static str,
    /// What it loads.
    pub files: &'static [PageFile],
}

/// Whether a client that sent `headers` takes the coding `name`, which it has to
/// name.
fn takes(headers: &HeaderMap, name: &str) -> bool {
    let accepted = headers.get_all(header::ACCEPT_ENCODING).iter();
    let mut codings = accepted
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','));
    codings.any(|coding| {
        let mut parts = coding.split(';').map(str::trim);
        let is_named = parts
            .next()
            .is_some_and(|coding| coding.eq_ignore_ascii_case(name));
        // A weight of zero says that it does not (RFC 9110, section 12.4.2).
        is_named
            && parts.all(|part| {
                let weight = part.strip_prefix("q=").or_else(|| part.strip_prefix("Q="));
                weight.is_none_or(|weight| weight.parse::<f32>().is_ok_and(|weight| weight > 0.0))
            })
    })
}

impl Pages {
    /// The shell, whose scripts run by `nonce` alone. It frames pages of
    /// `content_host` and of nothing else, and nothing frames it.
    pub fn shell(&self, nonce: &str, content_host: &DomainName) -> Response {
        let policy = format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; frame-src https://{content_host}; frame-ancestors 'none'; \
             base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; \
             trusted-types svelte-trusted-html"
        );
        let Ok(policy) = HeaderValue::try_from(policy) else {
            return problem(StatusCode::INTERNAL_SERVER_ERROR, None);
        };
        let headers = [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CONTENT_SECURITY_POLICY, policy),
            (OPENER_POLICY, HeaderValue::from_static("same-origin")),
        ];
        (headers, self.shell.replace(NONCE_PLACE, nonce)).into_response()
    }

    /// The file `name`, in the shortest form that a client which sent `headers`
    /// takes.
    pub fn file(&self, name: &str, headers: &HeaderMap) -> Response {
        let Some(file) = self.files.iter().find(|file| file.name == name) else {
            return problem(StatusCode::NOT_FOUND, None);
        };
        let (bytes, coding) = if takes(headers, "br") {
            (file.brotli, Some("br"))
        } else if takes(headers, "gzip") {
            (file.gzip, Some("gzip"))
        } else {
            (file.plain, None)
        };
        let mut response = Response::new(Body::from(bytes));
        let answered = response.headers_mut();
        answered.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(file.media_type),
        );
        answered.insert(header::CACHE_CONTROL, KEPT);
        answered.insert(
            header::VARY,
            HeaderValue::from_name(header::ACCEPT_ENCODING),
        );
        if let Some(coding) = coding {
            answered.insert(header::CONTENT_ENCODING, HeaderValue::from_static(coding));
        }
        response
    }
}
