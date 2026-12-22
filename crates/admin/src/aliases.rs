use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_directory as directory;
use tabellarius_directory::{Changed, Refusal};
use tabellarius_types::address::Address;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AliasId};
use tabellarius_types::limits::{
    ADMIN_BODY_MAX_BYTES, ADMIN_REPLY_MAX_BYTES, ALIAS_TARGETS_MAX, ALIASES_PER_PAGE_MAX,
    LEADING_LISTED_MAX,
};

use crate::accounts::{
    ACCOUNT_SUMMARY_MAX_BYTES, ADDRESS_VIEW_MAX_BYTES, AccountSummary, AddressView, ID_MAX_BYTES,
    typed, without_store,
};
use crate::domains::{
    Body, NAME_VIEW_MAX_BYTES, NameView, PathDomain, Removal, acting, failed, refusal,
};
use crate::failure::Refused;
use crate::page::page_start;
use crate::{Admin, LocalPeer};

/// An Alias in a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasSummary {
    /// Its id, which never changes.
    pub id: String,
    /// Its address.
    pub address: AddressView,
    /// How many accounts it leads to, closed ones included.
    pub targets: usize,
    /// How many of them are closed. When all are, mail to it is refused.
    pub closed_targets: usize,
}

/// A page of the Aliases, in the order of their ids, which is the one they
/// were created in: at most [`ALIASES_PER_PAGE_MAX`] of them, those after the
/// id the query gives as [`AFTER_PARAMETER`](crate::AFTER_PARAMETER), or the
/// first ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasPage {
    /// The Aliases.
    pub aliases: Vec<AliasSummary>,
    /// The id to ask the next page after; none in the last page.
    pub next: Option<String>,
}

/// All there is to know of an Alias.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasView {
    /// Its address.
    pub address: AddressView,
    /// The accounts it leads to, in the order they were created in. While one
    /// is not closed, those that are get no mail.
    pub targets: Vec<AccountSummary>,
}

/// The body that creates an Alias. The answer is an [`AliasChanged`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasAddition {
    /// Its address, as a person types it.
    pub address: String,
    /// The primary addresses of the accounts it leads to, in any Hosted
    /// domain, at least one. A request with as many as an Alias can have
    /// fits when each is in its stored form
    /// ([`Address::parse_typed`](tabellarius_types::address::Address::parse_typed)).
    pub targets: Vec<String>,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The body that gives an Alias one more target. The answer is an
/// [`AliasChanged`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasTargetAddition {
    /// The primary address of the account, in any Hosted domain.
    pub account: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// An Alias that was created, changed or deleted. What an older server leaves
/// out of its answer has its default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasChanged {
    /// Its address.
    pub address: AddressView,
    /// Whether every account it leads to after the change is closed: mail to
    /// it is then refused.
    #[serde(default)]
    pub mail_refused: bool,
    /// After a deletion, the accounts that may still send as its address,
    /// which nobody gets until those grants are revoked. Empty after another
    /// change.
    #[serde(default)]
    pub granted_to: Listed<AddressView>,
}

/// Some of what there is of one kind, up to [`LEADING_LISTED_MAX`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed<T> {
    /// The first ones.
    pub listed: Vec<T>,
    /// How many more there are.
    pub more: usize,
}

impl<T> Default for Listed<T> {
    fn default() -> Self {
        Self {
            listed: Vec::new(),
            more: 0,
        }
    }
}

impl<T> FromIterator<T> for Listed<T> {
    fn from_iter<I: IntoIterator<Item = T>>(all: I) -> Self {
        let mut all = all.into_iter();
        Self {
            listed: all.by_ref().take(LEADING_LISTED_MAX).collect(),
            more: all.count(),
        }
    }
}

/// The body that sets the Catch-all of a Hosted domain. The answer is a
/// [`CatchAllChosen`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatchAllChoice {
    /// The primary address of the account, in any Hosted domain.
    pub account: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The Catch-all of a Hosted domain after a choice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchAllChosen {
    /// The domain.
    pub domain: NameView,
    /// The primary address of the account; none once the domain has no
    /// Catch-all.
    pub account: Option<AddressView>,
    /// False when it was so already.
    pub changed: bool,
}

/// What leads to an account beside its own address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Leading {
    /// The domains it is the postmaster account of, whose reserved addresses
    /// lead to it.
    pub postmaster_of: Listed<NameView>,
    /// The Aliases it is a target of, those that refuse mail first.
    pub aliases: Listed<LeadingAlias>,
    /// How many of the Aliases refuse mail, listed or not.
    pub aliases_refusing: usize,
    /// The domains it is the Catch-all of.
    pub catch_all_of: Listed<NameView>,
}

/// An Alias that leads to an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeadingAlias {
    /// Its address.
    pub address: AddressView,
    /// Whether every account it leads to is closed: mail to it is then
    /// refused.
    pub mail_refused: bool,
}

impl Leading {
    pub(crate) fn to(snapshot: &directory::Snapshot, account: AccountId) -> Self {
        let (refusing, open): (Vec<_>, Vec<_>) = snapshot
            .aliases_to(account)
            .partition(|alias| snapshot.refuses_mail(alias));
        let view = |mail_refused| {
            move |alias: &directory::Alias| LeadingAlias {
                address: (&alias.address).into(),
                mail_refused,
            }
        };
        Self {
            postmaster_of: snapshot
                .postmaster_of(account)
                .map(NameView::from)
                .collect(),
            aliases_refusing: refusing.len(),
            aliases: refusing
                .into_iter()
                .map(view(true))
                .chain(open.into_iter().map(view(false)))
                .collect(),
            catch_all_of: snapshot.catch_all_of(account).map(NameView::from).collect(),
        }
    }
}

/// More than the digits of a count take.
const COUNT_MAX_BYTES: usize = 20;

/// The most bytes of an [`AliasPage`] in JSON.
const ALIAS_PAGE_MAX_BYTES: usize = r#"{"aliases":[],"next":""}"#.len()
    + ID_MAX_BYTES
    + ALIASES_PER_PAGE_MAX
        * (r#"{"id":"","address":,"targets":,"closed_targets":},"#.len()
            + ID_MAX_BYTES
            + ADDRESS_VIEW_MAX_BYTES
            + 2 * COUNT_MAX_BYTES);

/// The most bytes of an [`AliasView`] in JSON.
const ALIAS_VIEW_MAX_BYTES: usize = r#"{"address":,"targets":[]}"#.len()
    + ADDRESS_VIEW_MAX_BYTES
    + ALIAS_TARGETS_MAX * (ACCOUNT_SUMMARY_MAX_BYTES + 1);

/// The most bytes of a full [`Listed`] in JSON, each one of `each` bytes.
const fn listed_max_bytes(each: usize) -> usize {
    r#"{"listed":[],"more":}"#.len() + COUNT_MAX_BYTES + LEADING_LISTED_MAX * (each + 1)
}

/// The most bytes of a [`Leading`] in JSON.
const LEADING_MAX_BYTES: usize =
    r#"{"postmaster_of":,"aliases":,"aliases_refusing":,"catch_all_of":}"#.len()
        + COUNT_MAX_BYTES
        + 2 * listed_max_bytes(NAME_VIEW_MAX_BYTES)
        + listed_max_bytes(r#"{"address":,"mail_refused":false}"#.len() + ADDRESS_VIEW_MAX_BYTES);

const _: () = assert!(
    ALIAS_PAGE_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES
        && ALIAS_VIEW_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES
        // The answer to a change holds the address of what is changed beside
        // its lists.
        && LEADING_MAX_BYTES + 2 * ADDRESS_VIEW_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES
        && listed_max_bytes(ADDRESS_VIEW_MAX_BYTES) + 2 * ADDRESS_VIEW_MAX_BYTES
            <= ADMIN_REPLY_MAX_BYTES,
    "the Aliases of an answer may be larger than what a command reads"
);

/// The most bytes in JSON of the targets of an [`AliasAddition`], each in its
/// stored form: ASCII, none of which JSON escapes.
const STORED_TARGETS_MAX_BYTES: usize = ALIAS_TARGETS_MAX * (r#""","#.len() + Address::MAX_LEN);

const _: () = assert!(
    // A quarter of the body is left for the address of the Alias and the
    // reason.
    STORED_TARGETS_MAX_BYTES <= ADMIN_BODY_MAX_BYTES / 4 * 3,
    "an Alias with every target it can have does not fit in a request"
);

/// The Alias a path names by its address.
pub(crate) struct PathAlias(Address);

impl<S: Send + Sync> FromRequestParts<S> for PathAlias {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path(address) = Path::<String>::from_request_parts(parts, state).await?;
        Ok(Self(typed("address of the Alias", &address)?))
    }
}

/// The Alias and the target a path names by their addresses.
pub(crate) struct PathTarget(Address, Address);

impl<S: Send + Sync> FromRequestParts<S> for PathTarget {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path((address, target)) =
            Path::<(String, String)>::from_request_parts(parts, state).await?;
        Ok(Self(
            typed("address of the Alias", &address)?,
            typed("target", &target)?,
        ))
    }
}

pub(crate) async fn list(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    RawQuery(query): RawQuery,
) -> Result<Response, Refused> {
    let start = page_start(query.as_deref(), "the Alias id to list after")?;
    let start = start.map(str::parse::<AliasId>).transpose();
    let start = start.map_err(|error| {
        Refused::because(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("the Alias id to list after is refused: {error}"),
        )
    })?;
    let start = start.map_or(Bound::Unbounded, Bound::Excluded);
    let snapshot = admin.directory.snapshot();
    let is_closed = |id: &&AccountId| {
        let account = snapshot.account(**id);
        account.is_some_and(|account| account.state() == directory::AccountState::Closed)
    };
    let mut rest = snapshot.aliases().range((start, Bound::Unbounded));
    let aliases: Vec<AliasSummary> = rest
        .by_ref()
        .take(ALIASES_PER_PAGE_MAX)
        .map(|(id, alias)| AliasSummary {
            id: id.to_string(),
            address: (&alias.address).into(),
            targets: alias.targets.len(),
            closed_targets: alias.targets.iter().filter(is_closed).count(),
        })
        .collect();
    let next = rest
        .next()
        .and_then(|_| aliases.last())
        .map(|last| last.id.clone());
    Ok(Json(AliasPage { aliases, next }).into_response())
}

pub(crate) async fn show(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAlias(address): PathAlias,
) -> Response {
    let snapshot = admin.directory.snapshot();
    let without_store = match without_store(&admin).await {
        Ok(without_store) => without_store,
        Err(failure) => return failure,
    };
    let Some((_, alias)) = snapshot.alias_at(&address) else {
        return refusal(&Refusal::NoSuchAlias { address });
    };
    let summary = |&id: &AccountId| {
        let account = snapshot.account(id)?;
        Some(AccountSummary::new(id, account, &without_store))
    };
    Json(AliasView {
        address: (&address).into(),
        targets: alias.targets.iter().filter_map(summary).collect(),
    })
    .into_response()
}

/// The answer to a change of the Alias at `address`, which left the directory
/// of `changed`.
fn answer(
    changed: Result<Arc<directory::Snapshot>, directory::ChangeError>,
    address: &Address,
) -> Response {
    let after = match changed {
        Ok(after) => after,
        Err(error) => return failed(&error, "the Aliases were not changed"),
    };
    let (mail_refused, granted_to) = match after.alias_at(address) {
        Some((_, alias)) => (after.refuses_mail(alias), Listed::default()),
        None => {
            let accounts = after.granted(address);
            let accounts = accounts.map(|account| AddressView::from(&account.address));
            (false, accounts.collect())
        }
    };
    Json(AliasChanged {
        address: address.into(),
        mail_refused,
        granted_to,
    })
    .into_response()
}

pub(crate) async fn create(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(addition): Body<AliasAddition>,
) -> Result<Response, Refused> {
    let AliasAddition {
        address,
        targets,
        reason,
    } = addition;
    let address = typed("address of the Alias", &address)?;
    let targets = targets.iter().map(|target| typed("target", target));
    let targets = targets.collect::<Result<Vec<_>, _>>()?;
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let created = admin
        .directory
        .create_alias(&admin.store, actor, at_unix_ms, address.clone(), targets)
        .await;
    Ok(answer(created, &address))
}

async fn change(
    admin: &Admin,
    peer: LocalPeer,
    headers: &HeaderMap,
    reason: Option<String>,
    address: Address,
    change: directory::AliasChange,
) -> Result<Response, Refused> {
    let actor = acting(peer, headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let changed = admin
        .directory
        .change_alias(&admin.store, actor, at_unix_ms, address.clone(), change)
        .await;
    Ok(answer(changed, &address))
}

pub(crate) async fn delete(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAlias(address): PathAlias,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let deletion = directory::AliasChange::Delete;
    change(&admin, peer, &headers, reason, address, deletion).await
}

pub(crate) async fn add_target(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAlias(address): PathAlias,
    headers: HeaderMap,
    Body(AliasTargetAddition { account, reason }): Body<AliasTargetAddition>,
) -> Result<Response, Refused> {
    let addition = directory::AliasChange::AddTarget(typed("target", &account)?);
    change(&admin, peer, &headers, reason, address, addition).await
}

pub(crate) async fn remove_target(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathTarget(address, target): PathTarget,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let removal = directory::AliasChange::RemoveTarget(target);
    change(&admin, peer, &headers, reason, address, removal).await
}

/// The answer to a choice of the Catch-all of `domain`.
fn chosen(
    changed: Result<Changed, directory::ChangeError>,
    domain: &DomainName,
    account: Option<&Address>,
) -> Response {
    match changed {
        Ok(changed) => Json(CatchAllChosen {
            domain: domain.into(),
            account: account.map(AddressView::from),
            changed: changed == Changed::Made,
        })
        .into_response(),
        Err(error) => failed(&error, "the Catch-all was not changed"),
    }
}

pub(crate) async fn set_catch_all(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(CatchAllChoice { account, reason }): Body<CatchAllChoice>,
) -> Result<Response, Refused> {
    let account = typed("Catch-all", &account)?;
    let actor = acting(peer, &headers, reason)?;
    let changed = admin
        .directory
        .set_catch_all(
            &admin.store,
            actor,
            admin.clock.now_unix_ms(),
            domain.clone(),
            account.clone(),
        )
        .await;
    Ok(chosen(changed, &domain, Some(&account)))
}

pub(crate) async fn clear_catch_all(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(Removal { reason }): Body<Removal>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let changed = admin
        .directory
        .clear_catch_all(&admin.store, actor, at_unix_ms, domain.clone())
        .await;
    Ok(chosen(changed, &domain, None))
}

/// The Catch-all of `domain`, closed or not.
pub(crate) fn catch_all(
    snapshot: &directory::Snapshot,
    domain: &DomainName,
    without_store: &BTreeSet<AccountId>,
) -> Option<AccountSummary> {
    snapshot
        .catch_all(domain)
        .map(|(id, account)| AccountSummary::new(id, account, without_store))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tabellarius_types::limits::ACTOR_TEXT_MAX_BYTES;

    use super::*;
    use crate::accounts::AccountState;

    /// As long as each part can be, or longer.
    #[test]
    fn the_largest_views_are_within_their_bounds() {
        let unicode = |length| Some("\u{20000}".repeat(length));
        let address = AddressView {
            address: "a".repeat(Address::MAX_LEN),
            unicode: unicode(Address::MAX_LEN),
        };
        let name = NameView {
            name: "a".repeat(DomainName::MAX_LEN),
            unicode: unicode(DomainName::MAX_LEN),
        };
        let id = "a".repeat(ID_MAX_BYTES);
        let page = AliasPage {
            aliases: vec![
                AliasSummary {
                    id: id.clone(),
                    address: address.clone(),
                    targets: usize::MAX,
                    closed_targets: usize::MAX,
                };
                ALIASES_PER_PAGE_MAX
            ],
            next: Some(id.clone()),
        };
        assert!(json!(page).to_string().len() <= ALIAS_PAGE_MAX_BYTES);
        let account = AccountSummary {
            id,
            address: address.clone(),
            state: AccountState::Suspended,
            store_ready: false,
        };
        let view = AliasView {
            address: address.clone(),
            targets: vec![account; ALIAS_TARGETS_MAX],
        };
        assert!(json!(view).to_string().len() <= ALIAS_VIEW_MAX_BYTES);
        let names = Listed {
            listed: vec![name; LEADING_LISTED_MAX],
            more: usize::MAX,
        };
        let alias = LeadingAlias {
            address: address.clone(),
            mail_refused: false,
        };
        let leading = Leading {
            postmaster_of: names.clone(),
            aliases: Listed {
                listed: vec![alias; LEADING_LISTED_MAX],
                more: usize::MAX,
            },
            aliases_refusing: usize::MAX,
            catch_all_of: names,
        };
        assert!(json!(leading).to_string().len() <= LEADING_MAX_BYTES);
        let granted_to = Listed {
            listed: vec![address; LEADING_LISTED_MAX],
            more: usize::MAX,
        };
        let bytes = json!(granted_to).to_string().len();
        assert!(bytes <= listed_max_bytes(ADDRESS_VIEW_MAX_BYTES));
    }

    /// The longest addresses, in their stored form.
    #[test]
    fn the_largest_request_for_an_alias_is_within_its_bound() {
        let address = "a".repeat(Address::MAX_LEN);
        let addition = AliasAddition {
            targets: vec![address.clone(); ALIAS_TARGETS_MAX],
            address,
            reason: Some("a".repeat(ACTOR_TEXT_MAX_BYTES)),
        };
        let targets = json!(addition.targets).to_string().len();
        assert!(targets <= STORED_TARGETS_MAX_BYTES + "[]".len());
        assert!(json!(addition).to_string().len() <= ADMIN_BODY_MAX_BYTES);
    }

    /// A server of the version before says no more than the address.
    #[test]
    fn the_answer_of_an_older_server_is_read() {
        let address = json!({"address": "a@example.org", "unicode": null});
        let read: AliasChanged =
            serde_json::from_value(json!({ "address": address })).expect("read");
        assert_eq!(
            (read.mail_refused, read.granted_to),
            (false, Listed::default())
        );
    }
}
