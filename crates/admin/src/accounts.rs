use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Deserializer, Serialize};
use tabellarius_auth::PrincipalType;
use tabellarius_directory as directory;
use tabellarius_directory::{Changed, Refusal};
use tabellarius_types::address::Address;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{ACCOUNTS_PER_PAGE_MAX, ADMIN_REPLY_MAX_BYTES, SEND_AS_GRANTS_MAX};

use crate::activation::{IssuedLink, not_stored, unavailable};
use crate::aliases::Leading;
use crate::domains::{Body, NameView, PathDomain, acting, failed, refusal};
use crate::failure::{Refused, store_failure};
use crate::page::page_start;
use crate::{Admin, LocalPeer};

/// An address as a command shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressView {
    /// The address, its domain in the form the DNS holds.
    pub address: String,
    /// The address with its domain in the Unicode form, when it is another.
    pub unicode: Option<String>,
}

impl From<&Address> for AddressView {
    fn from(address: &Address) -> Self {
        Self {
            address: address.to_string(),
            unicode: address.to_unicode(),
        }
    }
}

/// What an account is, as far as mail for it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountState {
    /// It is used.
    Active,
    /// Nobody signs in to it; mail still arrives.
    Suspended,
    /// It is about to be destroyed: no mail arrives, and its address stays
    /// taken.
    Closed,
}

impl From<directory::AccountState> for AccountState {
    fn from(state: directory::AccountState) -> Self {
        match state {
            directory::AccountState::Active => AccountState::Active,
            directory::AccountState::Suspended => AccountState::Suspended,
            directory::AccountState::Closed => AccountState::Closed,
        }
    }
}

/// An account in a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Its id, which never changes.
    pub id: String,
    /// Its primary address.
    pub address: AddressView,
    /// Its state.
    pub state: AccountState,
    /// Whether its store holds its Mailboxes. If not, the server completes it
    /// later by itself.
    pub store_ready: bool,
}

impl AccountSummary {
    pub(crate) fn new(
        id: AccountId,
        account: &directory::Account,
        without_store: &BTreeSet<AccountId>,
    ) -> Self {
        Self {
            id: id.to_string(),
            address: (&account.address).into(),
            state: account.state().into(),
            store_ready: !without_store.contains(&id),
        }
    }
}

/// A page of the accounts, in the order of their ids, which is the one they
/// were created in: at most [`ACCOUNTS_PER_PAGE_MAX`] of them, those after
/// the id the query gives as [`AFTER_PARAMETER`](crate::AFTER_PARAMETER), or
/// the first ones. An account keeps its place when it is renamed, so between
/// two pages none is missed and none is shown twice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPage {
    /// The accounts.
    pub accounts: Vec<AccountSummary>,
    /// The id to ask the next page after; none in the last page.
    pub next: Option<String>,
}

/// All there is to know of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountView {
    /// What a list shows of it.
    pub account: AccountSummary,
    /// When it was closed (UTC Unix milliseconds), if it is.
    pub closed_at_unix_ms: Option<i64>,
    /// Its quota in bytes, if it has one.
    pub quota_bytes: Option<u64>,
    /// The addresses it may send as beside its own, in order.
    pub send_as: Vec<AddressView>,
    /// When its pending Activation link stops working (UTC Unix
    /// milliseconds), if it has one. The link itself is shown nowhere.
    #[serde(default)]
    pub activation_link_expires_at_unix_ms: Option<i64>,
}

/// The most bytes of an [`AddressView`] in JSON: no character of an address
/// is escaped, and one of a Unicode domain takes four bytes at most.
pub(crate) const ADDRESS_VIEW_MAX_BYTES: usize =
    r#"{"address":"","unicode":""}"#.len() + (1 + 4) * Address::MAX_LEN;

/// The most bytes of an [`AccountSummary`] in JSON.
pub(crate) const ACCOUNT_SUMMARY_MAX_BYTES: usize =
    r#"{"id":"","address":,"state":"suspended","store_ready":false}"#.len()
        + ID_MAX_BYTES
        + ADDRESS_VIEW_MAX_BYTES;

/// More than the text of an id takes.
pub(crate) const ID_MAX_BYTES: usize = 32;

/// The most bytes of an [`AccountPage`] in JSON.
const ACCOUNT_PAGE_MAX_BYTES: usize = r#"{"accounts":[],"next":""}"#.len()
    + ID_MAX_BYTES
    + ACCOUNTS_PER_PAGE_MAX * (ACCOUNT_SUMMARY_MAX_BYTES + 1);

/// The most bytes of an [`AccountView`] in JSON, its numbers written with as
/// many digits as they can have.
const ACCOUNT_VIEW_MAX_BYTES: usize =
    r#"{"account":,"closed_at_unix_ms":,"quota_bytes":,"send_as":[],"activation_link_expires_at_unix_ms":}"#
        .len()
        + 3 * 20
        + ACCOUNT_SUMMARY_MAX_BYTES
        + SEND_AS_GRANTS_MAX * (ADDRESS_VIEW_MAX_BYTES + 1);

const _: () = assert!(
    ACCOUNT_PAGE_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES
        && ACCOUNT_VIEW_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES,
    "a page of the accounts or an account may be larger than what a command reads"
);

/// The body that creates an account. The answer is an [`AccountCreated`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountAddition {
    /// Its primary address, as a person types it.
    pub address: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// An account that was created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCreated {
    /// Its id, which never changes.
    pub id: String,
    /// Its primary address.
    pub address: AddressView,
    /// Whether its store holds its Mailboxes. If not, the server completes it
    /// later by itself.
    pub store_ready: bool,
    /// The link its holder sets the first password with.
    pub activation_link: IssuedLink,
}

/// A change of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountChange {
    /// Suspends an active account.
    Suspend,
    /// Makes a suspended account active.
    Resume,
    /// Closes an account that is not closed.
    Delete,
    /// Gives a closed account the state it had when it was closed.
    Undelete,
    /// Gives it another primary address.
    Rename {
        /// The new address.
        address: String,
    },
    /// Gives it a quota, or none.
    SetQuota {
        /// The quota in bytes, `null` for none. It cannot be left out: a
        /// misspelt request must not take a quota away.
        #[serde(deserialize_with = "present")]
        bytes: Option<u64>,
    },
    /// Lets it send as another address.
    GrantSendAs {
        /// That address.
        address: String,
    },
    /// Takes that back.
    RevokeSendAs {
        /// That address.
        address: String,
    },
}

/// The value of a field that has to be there, be it `null`: without a
/// function of its own, an [`Option`] left out is read as none.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    Option::deserialize(deserializer)
}

impl AccountChange {
    fn typed(self) -> Result<directory::AccountChange, Refused> {
        Ok(match self {
            AccountChange::Suspend => directory::AccountChange::Suspend,
            AccountChange::Resume => directory::AccountChange::Resume,
            AccountChange::Delete => directory::AccountChange::Delete,
            AccountChange::Undelete => directory::AccountChange::Undelete,
            AccountChange::Rename { address } => {
                directory::AccountChange::Rename(typed("new address", &address)?)
            }
            AccountChange::SetQuota { bytes } => directory::AccountChange::SetQuota(bytes),
            AccountChange::GrantSendAs { address } => {
                directory::AccountChange::GrantSendAs(typed("address to send as", &address)?)
            }
            AccountChange::RevokeSendAs { address } => {
                directory::AccountChange::RevokeSendAs(typed("address to send as", &address)?)
            }
        })
    }
}

/// The body that changes an account. The answer is an [`AccountChanged`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountChangeRequest {
    /// The change.
    pub change: AccountChange,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// What came of a change of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountChanged {
    /// Its primary address after the change.
    pub address: AddressView,
    /// False when everything was as asked already.
    pub changed: bool,
    /// After a deletion, what no longer leads to it; after an undeletion,
    /// what does now. Empty after another change, and from an older server.
    #[serde(default)]
    pub leading: Leading,
}

/// The body that names the postmaster account of a Hosted domain. The answer
/// is a [`PostmasterChosen`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostmasterChoice {
    /// The primary address of the account, in any Hosted domain.
    pub account: String,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The postmaster account of a Hosted domain after a choice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostmasterChosen {
    /// The domain.
    pub domain: NameView,
    /// The primary address of the account.
    pub account: AddressView,
    /// False when it was that account already.
    pub changed: bool,
}

/// The address `text` spells, or the answer that says why it is none; `what`
/// tells it from the other addresses of the request.
pub(crate) fn typed(what: &str, text: &str) -> Result<Address, Refused> {
    Address::parse_typed(text).map_err(|rule| {
        Refused::because(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("the {what} is refused: {rule}"),
        )
    })
}

/// The account a path names by its primary address.
pub(crate) struct PathAccount(pub(crate) Address);

impl<S: Send + Sync> FromRequestParts<S> for PathAccount {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Refused> {
        let Path(address) = Path::<String>::from_request_parts(parts, state).await?;
        Ok(Self(typed("address", &address)?))
    }
}

pub(crate) async fn list(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    RawQuery(query): RawQuery,
) -> Result<Response, Refused> {
    let start = page_start(query.as_deref(), "the account id to list after")?;
    let start = start.map(str::parse::<AccountId>).transpose();
    let start = start.map_err(|error| {
        Refused::because(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("the account id to list after is refused: {error}"),
        )
    })?;
    let start = start.map_or(Bound::Unbounded, Bound::Excluded);
    let snapshot = admin.directory.snapshot();
    let without_store = match without_store(&admin).await {
        Ok(without_store) => without_store,
        Err(failure) => return Ok(failure),
    };
    let mut rest = snapshot.accounts().range((start, Bound::Unbounded));
    let accounts: Vec<AccountSummary> = rest
        .by_ref()
        .take(ACCOUNTS_PER_PAGE_MAX)
        .map(|(id, account)| AccountSummary::new(*id, account, &without_store))
        .collect();
    let next = rest
        .next()
        .and_then(|_| accounts.last())
        .map(|last| last.id.clone());
    Ok(Json(AccountPage { accounts, next }).into_response())
}

/// The accounts whose store is not there yet, or the answer that says that
/// they cannot be told. Asked after a snapshot is taken: each account of the
/// snapshot is then among them or has its store.
pub(crate) async fn without_store(admin: &Admin) -> Result<BTreeSet<AccountId>, Response> {
    let without_store = admin.directory.accounts_without_store(&admin.store).await;
    without_store.map_err(|error| store_failure(&error, "the accounts cannot be read"))
}

pub(crate) async fn show(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
) -> Response {
    let snapshot = admin.directory.snapshot();
    let without_store = match without_store(&admin).await {
        Ok(without_store) => without_store,
        Err(failure) => return failure,
    };
    let Some((id, account)) = snapshot.account_at(&address) else {
        return refusal(&Refusal::NoSuchAccount { address });
    };
    let pending = match admin.auth.pending_link(&admin.store, id).await {
        Ok(pending) => pending,
        Err(error) => return store_failure(&error, "the account cannot be read"),
    };
    Json(AccountView {
        account: AccountSummary::new(id, account, &without_store),
        closed_at_unix_ms: account.closed_at_unix_ms,
        quota_bytes: account.quota_bytes,
        send_as: account.send_as.iter().map(AddressView::from).collect(),
        activation_link_expires_at_unix_ms: pending,
    })
    .into_response()
}

const NOT_CHANGED: &str = "the accounts were not changed";

pub(crate) async fn create(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(AccountAddition { address, reason }): Body<AccountAddition>,
) -> Result<Response, Refused> {
    let address = typed("address", &address)?;
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let (link, record) = match admin.auth.new_link(&admin.store, PrincipalType::User) {
        Ok(drawn) => drawn,
        Err(error) => return Ok(unavailable(&error, NOT_CHANGED)),
    };
    let created = admin
        .directory
        .create_account(
            &admin.store,
            actor,
            at_unix_ms,
            address.clone(),
            move |account, batch| {
                record.add_to(account, batch);
                Ok(())
            },
        )
        .await;
    Ok(match created {
        Ok(account) => not_stored(AccountCreated {
            id: account.id.to_string(),
            address: (&address).into(),
            store_ready: account.store_ready,
            activation_link: IssuedLink::new(&admin, &link),
        }),
        Err(error) => failed(&error, NOT_CHANGED),
    })
}

pub(crate) async fn change(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
    headers: HeaderMap,
    Body(AccountChangeRequest { change, reason }): Body<AccountChangeRequest>,
) -> Result<Response, Refused> {
    let change = change.typed()?;
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let after = match &change {
        directory::AccountChange::Rename(to) => to.clone(),
        _ => address.clone(),
    };
    let moves_mail = matches!(
        change,
        directory::AccountChange::Delete | directory::AccountChange::Undelete
    );
    let changed = admin
        .directory
        .change_account(&admin.store, actor, at_unix_ms, address, change)
        .await;
    Ok(match changed {
        Ok(account) => Json(AccountChanged {
            address: (&after).into(),
            changed: account.changed == Changed::Made,
            leading: if moves_mail {
                Leading::to(&account.snapshot, account.id)
            } else {
                Leading::default()
            },
        })
        .into_response(),
        Err(error) => failed(&error, NOT_CHANGED),
    })
}

pub(crate) async fn set_postmaster(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathDomain(domain): PathDomain,
    headers: HeaderMap,
    Body(PostmasterChoice { account, reason }): Body<PostmasterChoice>,
) -> Result<Response, Refused> {
    let account = typed("postmaster account", &account)?;
    let actor = acting(peer, &headers, reason)?;
    let at_unix_ms = admin.clock.now_unix_ms();
    let changed = admin
        .directory
        .set_postmaster(
            &admin.store,
            actor,
            at_unix_ms,
            domain.clone(),
            account.clone(),
        )
        .await;
    Ok(match changed {
        Ok(changed) => Json(PostmasterChosen {
            domain: (&domain).into(),
            account: (&account).into(),
            changed: changed == Changed::Made,
        })
        .into_response(),
        Err(error) => failed(&error, "the postmaster account was not changed"),
    })
}

/// The postmaster account of `domain`, closed or not.
pub(crate) fn postmaster(
    snapshot: &directory::Snapshot,
    domain: &DomainName,
    without_store: &BTreeSet<AccountId>,
) -> Option<AccountSummary> {
    snapshot
        .postmaster(domain)
        .map(|(id, account)| AccountSummary::new(id, account, without_store))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use serde_json::json;
    use tabellarius_types::id::AllocatedId;

    use super::*;

    #[test]
    fn a_change_has_one_form() {
        for (change, form) in [
            (AccountChange::Suspend, json!("suspend")),
            (AccountChange::Undelete, json!("undelete")),
            (
                AccountChange::Rename {
                    address: "a".to_owned(),
                },
                json!({"rename": {"address": "a"}}),
            ),
            (
                AccountChange::SetQuota { bytes: None },
                json!({"set_quota": {"bytes": null}}),
            ),
            (
                AccountChange::RevokeSendAs {
                    address: "a".to_owned(),
                },
                json!({"revoke_send_as": {"address": "a"}}),
            ),
        ] {
            assert_eq!(serde_json::to_value(&change).expect("JSON"), form);
            let read: AccountChange = serde_json::from_value(form).expect("read");
            assert_eq!(read, change);
        }
        serde_json::from_value::<AccountChange>(json!({"set_quota": {}}))
            .expect_err("it says no quota");
    }

    /// A server of the version before says nothing of what leads to an
    /// account.
    #[test]
    fn the_answer_of_an_older_server_is_read() {
        let answer = json!({
            "address": {"address": "a@example.org", "unicode": null},
            "changed": true,
        });
        let read: AccountChanged = serde_json::from_value(answer).expect("read");
        assert_eq!(read.leading, Leading::default());
    }

    /// As long as each part can be, or longer.
    #[test]
    fn the_largest_views_are_within_their_bounds() {
        let last = AccountId::from_allocated(NonZeroU64::MAX).to_string();
        assert!(last.len() <= ID_MAX_BYTES, "{last}");
        let address = AddressView {
            address: "a".repeat(Address::MAX_LEN),
            unicode: Some("\u{20000}".repeat(Address::MAX_LEN)),
        };
        assert_eq!(json!(address).to_string().len(), ADDRESS_VIEW_MAX_BYTES);
        for state in [
            AccountState::Active,
            AccountState::Suspended,
            AccountState::Closed,
        ] {
            let account = AccountSummary {
                id: last.clone(),
                address: address.clone(),
                state,
                store_ready: false,
            };
            let summary = json!(account).to_string().len();
            assert!(summary <= ACCOUNT_SUMMARY_MAX_BYTES, "{state:?}");
            let view = AccountView {
                account,
                closed_at_unix_ms: Some(i64::MIN),
                quota_bytes: Some(u64::MAX),
                send_as: vec![address.clone(); SEND_AS_GRANTS_MAX],
                activation_link_expires_at_unix_ms: Some(i64::MIN),
            };
            assert!(json!(view).to_string().len() <= ACCOUNT_VIEW_MAX_BYTES);
        }
    }
}
