//! The Suppression list of a Sending identity: read it, search it, and take a
//! recipient off.
//!
//! It shows who an application wrote to, so the audit log has an entry before
//! anything is shown. An address is in a body, never in a path, which a log may
//! have.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, NotRecorded, Target};
use tabellarius_identity::{Refusal, Suppression, SuppressionPeriod, SuppressionQuery};
use tabellarius_store::StoreError;
use tabellarius_types::actor::Origin;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, DELIVERY_REPORT_ANSWER_MAX_BYTES, INBOUND_ADDRESS_MAX_BYTES,
    SENDING_IDENTITY_NAME_MAX_LEN, SUPPRESSIONS_PER_PAGE,
};

use crate::accounts::ID_MAX_BYTES;
use crate::domains::{Body, acting};
use crate::failure::{Refused, store_failure};
use crate::sending_identities::{PathIdentity, failed, list_unreadable};
use crate::{Admin, LocalPeer};

/// Reads for how long an entry counts, as [`Admin::suppression_retention`]
/// says.
pub type SuppressionRetention = Box<dyn Fn() -> Duration + Send + Sync>;

/// The body that searches a Suppression list. The answer is a
/// [`SuppressionList`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SuppressionSearch {
    /// What the addresses have in them, whatever its case; all without.
    pub part: Option<String>,
    /// The `next` of the page before this one.
    pub after: Option<String>,
}

/// Some recipients an identity writes to no more, in the order of their
/// addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionList {
    /// The name of the identity.
    pub identity: String,
    /// The recipients, perhaps none though others follow.
    pub suppressions: Vec<SuppressionView>,
    /// Where the next page starts; none at the end.
    pub next: Option<String>,
}

/// A recipient an identity writes to no more.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionView {
    /// Its address, as the application gave it.
    pub recipient: String,
    /// The name of the cause.
    pub cause: String,
    /// The id of the Delivery record that put it there, or of the message whose
    /// link an unsubscribe came by.
    pub delivery: String,
    /// The code of the answer; none for what this server found by itself.
    pub code: Option<u16>,
    /// The enhanced code.
    pub enhanced: Option<String>,
    /// The text of the answer.
    pub answer: Option<String>,
    /// Since when it is there (UTC Unix milliseconds).
    pub at_unix_ms: i64,
    /// When it is written to again (UTC Unix milliseconds); none for one who
    /// unsubscribed, which has no end.
    pub expires_at_unix_ms: Option<i64>,
}

/// The body that takes a recipient off a Suppression list. The answer is a
/// [`SuppressionRemoved`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionRemoval {
    /// The address of the recipient.
    pub recipient: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// What became of a [`SuppressionRemoval`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionRemoved {
    /// The name of the identity.
    pub identity: String,
    /// False when the recipient was not on the list: nothing changed.
    pub removed: bool,
}

/// A cause, a code or a time, each with its quotes.
const SHORT_MAX_BYTES: usize = 48;

/// An answer has no control character, and what else JSON escapes takes two
/// bytes for one. Nothing is supposed of an address: six.
const LIST_MAX_BYTES: usize = r#"{"identity":"","suppressions":[],"next":""}"#.len()
    + SENDING_IDENTITY_NAME_MAX_LEN
    + 6 * INBOUND_ADDRESS_MAX_BYTES
    + SUPPRESSIONS_PER_PAGE
        * (r#"{"recipient":"","cause":,"delivery":"","code":,"enhanced":,"answer":"","at_unix_ms":,"expires_at_unix_ms":},"#.len()
            + 6 * INBOUND_ADDRESS_MAX_BYTES
            + 2 * DELIVERY_REPORT_ANSWER_MAX_BYTES
            + ID_MAX_BYTES
            + 5 * SHORT_MAX_BYTES);

const _: () = assert!(
    LIST_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES,
    "a page of a Suppression list may be larger than what a command reads"
);

impl From<Suppression> for SuppressionView {
    fn from(entry: Suppression) -> Self {
        Self {
            recipient: entry.recipient,
            cause: entry.cause.to_string(),
            delivery: entry.delivery.to_string(),
            code: entry.code,
            enhanced: entry.enhanced,
            answer: entry.answer,
            at_unix_ms: entry.at_unix_ms,
            expires_at_unix_ms: entry.expires_at_unix_ms,
        }
    }
}

/// The time of the clock, and the moment for the lists.
fn now(admin: &Admin) -> Result<(i64, SuppressionPeriod), StoreError> {
    let now = admin.clock.now_unix_ms();
    let lasts = (admin.suppression_retention)();
    let period = SuppressionPeriod::now(&admin.store, now, lasts)?;
    Ok((now, period))
}

pub(crate) async fn search(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathIdentity(name): PathIdentity,
    headers: HeaderMap,
    Body(search): Body<SuppressionSearch>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, None)?;
    let snapshot = admin.identities.snapshot();
    let Some((id, _)) = snapshot.named(&name) else {
        let refusal = Refusal::NoneSuch { name };
        return Ok(failed(&refusal.into(), "the list was not read"));
    };
    let query = SuppressionQuery {
        part: search.part,
        after: search.after,
    };
    let (now, period) = match now(&admin) {
        Ok(now) => now,
        Err(error) => return Ok(list_unreadable(&error.into())),
    };
    let found = admin
        .identities
        .suppressions(&admin.store, id, query, period);
    let page = match found.await {
        Ok(page) => page,
        Err(error) => return Ok(list_unreadable(&error)),
    };
    // Each page, an empty one too: where it goes on after is an address.
    let target = Target::SendingIdentity {
        id,
        name: name.clone(),
    };
    let (origin, action) = (Origin::Administrator, Action::SendingSuppressionListRead);
    let recorded = tabellarius_audit::record(&admin.store, actor, origin, now, action, target);
    if let Err(NotRecorded(error)) = recorded.await {
        let hidden = "the audit log did not record the reading, so nothing is shown";
        return Ok(store_failure(&error, hidden));
    }
    let rows = page.entries.into_iter().map(SuppressionView::from);
    Ok(Json(SuppressionList {
        identity: name.to_string(),
        suppressions: rows.collect(),
        next: page.next,
    })
    .into_response())
}

pub(crate) async fn remove(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathIdentity(name): PathIdentity,
    headers: HeaderMap,
    Body(SuppressionRemoval { recipient, reason }): Body<SuppressionRemoval>,
) -> Result<Response, Refused> {
    let address = AddressKey::of(&recipient).ok_or_else(|| {
        let refused = "the recipient is no address that can be on the list";
        Refused::because(StatusCode::UNPROCESSABLE_ENTITY, refused.to_owned())
    })?;
    let actor = acting(peer, &headers, reason)?;
    let (now, period) = match now(&admin) {
        Ok(now) => now,
        Err(error) => return Ok(list_unreadable(&error.into())),
    };
    let (identities, store) = (&admin.identities, &admin.store);
    let removed = identities
        .remove_suppression(store, actor, now, name.clone(), address, period)
        .await;
    Ok(match removed {
        Ok(removed) => Json(SuppressionRemoved {
            identity: name.to_string(),
            removed,
        })
        .into_response(),
        Err(error) => failed(&error, "the Suppression list was not changed"),
    })
}
