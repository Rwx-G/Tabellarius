//! Lists sent one page at a time.

use axum::http::StatusCode;

use crate::AFTER_PARAMETER;
use crate::failure::Refused;

/// Where a page starts, `what`, as `query` holds it: in the form of the
/// `next` of the page before it, in which nothing needs an escape.
pub(crate) fn page_start<'a>(
    query: Option<&'a str>,
    what: &str,
) -> Result<Option<&'a str>, Refused> {
    let Some(query) = query else {
        return Ok(None);
    };
    match query.split_once('=') {
        Some((AFTER_PARAMETER, start)) => Ok(Some(start)),
        _ => Err(Refused::because(
            StatusCode::BAD_REQUEST,
            format!("the one parameter is `{AFTER_PARAMETER}`, {what}"),
        )),
    }
}
