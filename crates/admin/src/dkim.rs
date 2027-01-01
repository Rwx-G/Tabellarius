//! The DKIM keys of the Hosted domains: make, rotate, confirm, discard, show.

use std::fmt::Write;
use std::ops::Bound;
use std::sync::Arc;

use axum::Json;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_dnscheck::{DkimRecordLacking, dkim_records_lacking};
use tabellarius_http::problem;
use tabellarius_identity::{ChangeError, DkimKeyShown, DkimKeyState, DkimRefusal};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, DKIM_DOMAINS_PER_PAGE_MAX, DKIM_KEYS_PER_DOMAIN_MAX,
    DKIM_RECORD_TEXT_MAX_BYTES, DNS_STRING_MAX_BYTES,
};

use crate::domains::{Body, NAME_VIEW_MAX_BYTES, NameView, PathDomain, acting, typed};
use crate::failure::Refused;
use crate::page::page_start;
use crate::sending_identities::failed;
use crate::{Admin, LocalPeer};

/// A DKIM key. Nothing shows its private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkimKeyView {
    /// Its selector.
    pub selector: String,
    /// The name of its type.
    #[serde(rename = "type")]
    pub key_type: String,
    /// Its size in bits.
    pub bits: u32,
    /// The name of its state: `waiting` for its record, `signing` or
    /// `retired`.
    pub state: String,
    /// Whether it can sign. One that cannot and is not retired has a private
    /// key that does not open: a rotation replaces one that signs, and one that
    /// waits is discarded and made again.
    pub usable: bool,
    /// When it was made or imported (UTC Unix milliseconds).
    pub created_at_unix_ms: i64,
    /// From when the record of a retired one need not be published any more
    /// (UTC Unix milliseconds).
    pub record_until_unix_ms: Option<i64>,
    /// Its DNS record.
    pub record: DkimRecordView,
}

/// The TXT record of a DKIM key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkimRecordView {
    /// The name it is at, without a final dot.
    pub name: String,
    /// Its text in the strings the DNS has it in.
    pub strings: Vec<String>,
    /// Its text as one value, which the strings join into.
    pub value: String,
    /// It as the line of a zone file.
    pub line: String,
}

/// DKIM keys of a Hosted domain, in the order they were made in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkimKeyList {
    /// The domain.
    pub domain: NameView,
    /// The keys.
    pub keys: Vec<DkimKeyView>,
}

/// A page of the Hosted domains with their DKIM keys, in the order of their
/// names: those after the name the query gives as
/// [`AFTER_PARAMETER`](crate::AFTER_PARAMETER), or the first ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkimKeyPage {
    /// The domains.
    pub domains: Vec<DkimKeyList>,
    /// The name to ask the next page after; none in the last page.
    pub next: Option<String>,
}

/// The body that makes, rotates or discards the DKIM keys of a domain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DkimKeyChange {
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The body that has the DKIM keys of a domain that wait sign.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DkimConfirmation {
    /// Whether nobody looks for their records first, which the audit log then
    /// says.
    #[serde(default)]
    pub unchecked: bool,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The most bytes of a [`DkimKeyView`] in JSON, a comma included. Each string
/// has its quotes, which the line escapes, and what parts it from the next.
const KEY_VIEW_MAX_BYTES: usize = {
    const STRINGS: usize = DKIM_RECORD_TEXT_MAX_BYTES.div_ceil(DNS_STRING_MAX_BYTES);
    const NUMBER: usize = 20;
    const WORD: usize = 16;
    r#"{"selector":"","type":"","bits":,"state":"","usable":false,"created_at_unix_ms":,"record_until_unix_ms":,"record":{"name":"","strings":[],"value":"","line":". 3600 IN TXT "}},"#
        .len()
        + 3 * DomainName::MAX_LEN
        + 3 * NUMBER
        + 2 * WORD
        + 3 * DKIM_RECORD_TEXT_MAX_BYTES
        + STRINGS * (3 + 5)
};

const _: () = assert!(
    r#"{"domains":[],"next":""}"#.len()
        + DomainName::MAX_LEN
        + DKIM_DOMAINS_PER_PAGE_MAX
            * (r#"{"domain":,"keys":[]},"#.len()
                + NAME_VIEW_MAX_BYTES
                + DKIM_KEYS_PER_DOMAIN_MAX * KEY_VIEW_MAX_BYTES)
        <= ADMIN_REPLY_MAX_BYTES,
    "a page of the DKIM keys may be larger than what a command reads"
);

impl From<&DkimKeyShown> for DkimKeyView {
    fn from(key: &DkimKeyShown) -> Self {
        let record = &key.record;
        let strings = record.strings().into_iter();
        Self {
            selector: key.selector.to_string(),
            key_type: key.key_type.to_string(),
            bits: key.bits,
            state: key.state.name().to_owned(),
            usable: key.is_usable,
            created_at_unix_ms: key.created_at_unix_ms,
            record_until_unix_ms: match key.state {
                DkimKeyState::Retired {
                    record_until_unix_ms,
                } => Some(record_until_unix_ms),
                DkimKeyState::Waiting | DkimKeyState::Signing => None,
            },
            record: DkimRecordView {
                name: record.name().to_owned(),
                strings: strings.map(str::to_owned).collect(),
                value: record.value().to_owned(),
                line: record.line(),
            },
        }
    }
}

fn listed(domain: &DomainName, keys: &[DkimKeyShown]) -> DkimKeyList {
    DkimKeyList {
        domain: domain.into(),
        keys: keys.iter().map(DkimKeyView::from).collect(),
    }
}

/// The status a refusal is answered with.
pub(crate) fn status_of(refusal: &DkimRefusal) -> StatusCode {
    match refusal {
        DkimRefusal::NotHosted { .. } => StatusCode::NOT_FOUND,
        DkimRefusal::Waits { .. }
        | DkimRefusal::NoneWaits { .. }
        | DkimRefusal::Changed { .. }
        | DkimRefusal::Unusable { .. }
        | DkimRefusal::Unreadable { .. }
        | DkimRefusal::TooManyRetired { .. }
        | DkimRefusal::SelectorTaken { .. }
        | DkimRefusal::Signs { .. } => StatusCode::CONFLICT,
        DkimRefusal::NameTooLong(_) => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

const NOT_CHANGED: &str = "the DKIM keys were not changed";

/// The answer to a change of keys of `domain`.
fn answer(changed: Result<Vec<DkimKeyShown>, ChangeError>, domain: &DomainName) -> Response {
    match changed {
        Ok(keys) => Json(listed(domain, &keys)).into_response(),
        Err(error) => failed(&error, NOT_CHANGED),
    }
}

/// Deletes the keys of the domains that were removed. The server tries again by
/// itself when that fails.
pub(crate) async fn forget_removed(admin: &Admin) {
    let at_unix_ms = admin.clock.now_unix_ms();
    if let Err(error) = admin.dkim.forget_removed(&admin.store, at_unix_ms).await {
        tracing::error!("the DKIM keys of a removed domain are still there: {error}");
    }
}

pub(crate) async fn create(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(DkimKeyChange { reason }): Body<DkimKeyChange>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let made = admin
        .dkim
        .create(&admin.store, actor, at_unix_ms, domain.clone())
        .await;
    Ok(answer(made, &domain))
}

pub(crate) async fn rotate(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(DkimKeyChange { reason }): Body<DkimKeyChange>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let made = admin
        .dkim
        .rotate(&admin.store, actor, at_unix_ms, domain.clone())
        .await;
    Ok(answer(made, &domain))
}

pub(crate) async fn discard(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(DkimKeyChange { reason }): Body<DkimKeyChange>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let discarded = admin
        .dkim
        .discard(&admin.store, actor, at_unix_ms, domain.clone())
        .await;
    Ok(answer(discarded, &domain))
}

pub(crate) async fn confirm(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(DkimConfirmation { unchecked, reason }): Body<DkimConfirmation>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let waiting = match admin.dkim.waiting(&admin.store, domain.clone()).await {
        Ok(waiting) => waiting,
        Err(error) => return Ok(failed(&error, NOT_CHANGED)),
    };
    if !unchecked {
        let lacking = dkim_records_lacking(&admin.published_dkim, waiting.probes()).await;
        if !lacking.is_empty() {
            let why = not_published(&domain, &lacking);
            return Ok(problem(StatusCode::CONFLICT, Some(&why)));
        }
    }
    let at_unix_ms = admin.clock.now_unix_ms();
    let confirmed = admin
        .dkim
        .confirm(&admin.store, actor, at_unix_ms, waiting, !unchecked)
        .await;
    Ok(answer(confirmed, &domain))
}

/// What each nameserver lacks, a line for each.
fn not_published(domain: &DomainName, lacking: &[DkimRecordLacking]) -> String {
    let mut why =
        format!("{NOT_CHANGED}: not every nameserver has the records of the new keys of {domain}");
    for DkimRecordLacking { name, servers } in lacking {
        for server in servers {
            // Writing to a String cannot fail.
            let _ = write!(why, "\n{name}: {server}");
        }
    }
    why
}

pub(crate) async fn show(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
) -> Response {
    let shown = admin.dkim.shown(&admin.store, vec![domain.clone()]).await;
    let keys = shown.and_then(|mut shown| {
        let keys = shown.remove(&domain);
        keys.ok_or_else(|| {
            let domain = domain.clone();
            DkimRefusal::NotHosted { domain }.into()
        })
    });
    match keys {
        Ok(keys) => Json(listed(&domain, &keys)).into_response(),
        Err(error) => failed(&error, NOT_READ),
    }
}

const NOT_READ: &str = "the DKIM keys cannot be read";

pub(crate) async fn list(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    RawQuery(query): RawQuery,
) -> Result<Response, Refused> {
    let start = page_start(query.as_deref(), "the name to list after")?;
    let start = start.map(|name| typed("name to list after", name));
    let start = start.transpose()?;
    let start = start.as_ref().map_or(Bound::Unbounded, Bound::Excluded);
    let snapshot = admin.directory.snapshot();
    let mut rest = snapshot
        .domains()
        .range::<DomainName, _>((start, Bound::Unbounded));
    let names: Vec<DomainName> = rest
        .by_ref()
        .take(DKIM_DOMAINS_PER_PAGE_MAX)
        .map(|(domain, _)| domain.clone())
        .collect();
    let next = rest.next().and_then(|_| names.last());
    let next = next.map(DomainName::to_string);
    Ok(match admin.dkim.shown(&admin.store, names).await {
        Ok(shown) => {
            let domains = shown.iter().map(|(domain, keys)| listed(domain, keys));
            let domains = domains.collect();
            Json(DkimKeyPage { domains, next }).into_response()
        }
        Err(error) => failed(&error, NOT_READ),
    })
}

#[cfg(test)]
mod tests {
    use tabellarius_types::dkim::{DkimKeyType, DkimRecord, Selector};

    use super::*;

    #[test]
    fn the_largest_key_is_within_its_bound() {
        let selector = Selector::parse(&["s".repeat(63), "t".repeat(63)].join(".")).expect("one");
        let mut domain = "example".to_owned();
        while let Ok(longer) = DomainName::parse(&format!("a.{domain}"))
            && selector.record_name(&longer).is_ok()
        {
            domain = longer.to_string();
        }
        let domain = DomainName::parse(&domain).expect("a name");
        let text = "x".repeat(DKIM_RECORD_TEXT_MAX_BYTES);
        let states = [
            DkimKeyState::Waiting,
            DkimKeyState::Signing,
            DkimKeyState::Retired {
                record_until_unix_ms: i64::MIN,
            },
        ];
        for (state, key_type) in states
            .into_iter()
            .flat_map(|state| DkimKeyType::ALL.map(|key_type| (state, key_type)))
        {
            let key = DkimKeyShown {
                selector: selector.clone(),
                key_type,
                bits: u32::MAX,
                state,
                is_usable: false,
                created_at_unix_ms: i64::MIN,
                record: DkimRecord::new(&selector, &domain, text.clone()).expect("short"),
            };
            let view = serde_json::to_string(&DkimKeyView::from(&key)).expect("JSON");
            assert!(view.len() < KEY_VIEW_MAX_BYTES, "{}", view.len());
        }
    }
}
