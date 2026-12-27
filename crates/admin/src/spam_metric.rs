//! How often the spam filter is wrong, by account and week (FR-34).
//!
//! The figures name an account and count its mail. Which messages they count tells who
//! read what, so that is an entry of the audit log first, as for a verdict.

use std::ops::{Bound, RangeInclusive};
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, Target};
use tabellarius_spam::learning::LearningError;
use tabellarius_spam::metric::{Figures, MistakenMessage, figures, mistakes};
use tabellarius_store::StoreError;
use tabellarius_types::address::Address;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, SPAM_METRIC_ACCOUNTS_PER_PAGE, SPAM_METRIC_WEEKS, SPAM_METRIC_WEEKS_MAX,
};
use tabellarius_types::week::Week;

use crate::accounts::{ADDRESS_VIEW_MAX_BYTES, AddressView, ID_MAX_BYTES, PathAccount, typed};
use crate::app_passwords::account_at;
use crate::domains::{Body, acting};
use crate::failure::{Refused, store_failure};
use crate::spam::{MessagePlace, record};
use crate::{Admin, LocalPeer};

/// The body that asks how often the filter was wrong. The answer is a [`MetricPage`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricQuery {
    /// The primary address of the one account to tell of, or every one.
    pub account: Option<String>,
    /// A moment of the first week (UTC Unix milliseconds): when there is none, that
    /// week is so many before the last that there are [`SPAM_METRIC_WEEKS`].
    pub from_unix_ms: Option<i64>,
    /// A moment of the last week, or that of now.
    pub to_unix_ms: Option<i64>,
    /// The `next` of the page before this one.
    pub after: Option<String>,
}

/// Some accounts, in the order they were created in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricPage {
    /// The weeks the answer is for.
    pub weeks: WeekSpan,
    /// The accounts: [`SPAM_METRIC_ACCOUNTS_PER_PAGE`] at most.
    pub accounts: Vec<AccountMetric>,
    /// Where the next page starts; none at the end.
    pub next: Option<String>,
}

/// Weeks of ISO 8601 in UTC, each by when it begins (UTC Unix milliseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeekSpan {
    /// The first one.
    pub first_unix_ms: i64,
    /// The last one.
    pub last_unix_ms: i64,
    /// The one under way, which may be neither.
    pub current_unix_ms: i64,
}

/// How often the filter was wrong for one account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountMetric {
    /// Its primary address.
    pub address: AddressView,
    /// Its figures; none when they cannot be read, and the log of the server says why.
    pub figures: Option<MetricFigures>,
}

/// The figures of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricFigures {
    /// The weeks in which it received something the filter judged.
    pub weeks: Vec<MetricWeek>,
    /// Since when its mail is counted (UTC Unix milliseconds); none before the first
    /// time.
    pub since_unix_ms: Option<i64>,
    /// When its User last moved a message into or out of Junk; none when they never
    /// did, and then no mistake is known.
    pub last_move_at_unix_ms: Option<i64>,
    /// From when on something was received or moved that is not counted yet, if there
    /// is anything.
    pub not_counted_from_unix_ms: Option<i64>,
    /// How many of the missed messages went to Junk so soon that the filter of a mail
    /// client may have moved them
    /// ([`SPAM_MOVED_SOON`](tabellarius_types::limits::SPAM_MOVED_SOON)).
    pub missed_moved_soon: u64,
}

/// What was received in one week, whenever the User moved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricWeek {
    /// When the week began (UTC Unix milliseconds).
    pub week_unix_ms: i64,
    /// The messages the filter put in the Inbox.
    pub inbox: u64,
    /// Those it put in Junk.
    pub junk: u64,
    /// Those it put in the Inbox and the User in Junk.
    pub missed_spam: u64,
    /// Those it put in Junk and the User elsewhere.
    pub false_positives: u64,
    /// Those of them that named a Known correspondent.
    pub known_false_positives: u64,
}

/// The body that asks on which messages of an account the filter was wrong. The answer
/// is a [`MistakeList`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MistakeQuery {
    /// As in a [`MetricQuery`].
    pub from_unix_ms: Option<i64>,
    /// As in a [`MetricQuery`].
    pub to_unix_ms: Option<i64>,
    /// Why it is asked, for the audit log.
    pub reason: Option<String>,
}

/// The messages the filter was wrong about, the latest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MistakeList {
    /// The primary address of the account.
    pub address: AddressView,
    /// The weeks the messages were received in.
    pub weeks: WeekSpan,
    /// The messages:
    /// [`SPAM_MISTAKES_SHOWN_MAX`](tabellarius_types::limits::SPAM_MISTAKES_SHOWN_MAX)
    /// at most.
    pub messages: Vec<MistakeView>,
    /// How many were received before those.
    pub others: u64,
}

/// A message the filter was wrong about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MistakeView {
    /// The name of the [`Mistake`](tabellarius_spam::metric::Mistake).
    pub mistake: String,
    /// When the server received it (UTC Unix milliseconds).
    pub received_at_unix_ms: i64,
    /// When the User moved it.
    pub moved_at_unix_ms: i64,
    /// Where it is, by which its verdict is found; none when it was deleted.
    pub place: Option<MessagePlace>,
}

/// The digits of a number, and its sign.
const NUMBER_MAX_BYTES: usize = 20;

/// The most bytes of a [`MetricWeek`] in JSON.
const WEEK_MAX_BYTES: usize =
    r#"{"week_unix_ms":,"inbox":,"junk":,"missed_spam":,"false_positives":,"known_false_positives":},"#
        .len()
        + 6 * NUMBER_MAX_BYTES;

/// The most bytes of an [`AccountMetric`] in JSON.
const ACCOUNT_MAX_BYTES: usize =
    r#"{"address":,"figures":{"weeks":[],"since_unix_ms":,"last_move_at_unix_ms":,"not_counted_from_unix_ms":,"missed_moved_soon":}},"#
        .len()
        + ADDRESS_VIEW_MAX_BYTES
        + 4 * NUMBER_MAX_BYTES
        + SPAM_METRIC_WEEKS_MAX as usize * WEEK_MAX_BYTES;

/// The most bytes of a [`MetricPage`] in JSON.
const PAGE_MAX_BYTES: usize =
    r#"{"weeks":{"first_unix_ms":,"last_unix_ms":,"current_unix_ms":},"accounts":[],"next":""}"#
        .len()
        + 3 * NUMBER_MAX_BYTES
        + ID_MAX_BYTES
        + SPAM_METRIC_ACCOUNTS_PER_PAGE * ACCOUNT_MAX_BYTES;

const _: () = assert!(
    PAGE_MAX_BYTES <= ADMIN_REPLY_MAX_BYTES,
    "a page of the figures may be larger than what a command reads"
);

impl WeekSpan {
    fn new(weeks: &RangeInclusive<Week>, now_unix_ms: i64) -> Self {
        Self {
            first_unix_ms: weeks.start().begins_at_unix_ms(),
            last_unix_ms: weeks.end().begins_at_unix_ms(),
            current_unix_ms: Week::of(now_unix_ms).begins_at_unix_ms(),
        }
    }
}

impl From<Figures> for MetricFigures {
    fn from(figures: Figures) -> Self {
        let weeks = figures.weeks.into_iter().map(|(week, of)| MetricWeek {
            week_unix_ms: week.begins_at_unix_ms(),
            inbox: of.inbox,
            junk: of.junk,
            missed_spam: of.mistakes.missed_spam,
            false_positives: of.mistakes.false_positives,
            known_false_positives: of.mistakes.known_false_positives,
        });
        Self {
            weeks: weeks.collect(),
            since_unix_ms: figures.since_unix_ms,
            last_move_at_unix_ms: figures.last_word_at_unix_ms,
            not_counted_from_unix_ms: figures.not_counted_from_unix_ms,
            missed_moved_soon: figures.missed_moved_soon,
        }
    }
}

impl From<MistakenMessage> for MistakeView {
    fn from(message: MistakenMessage) -> Self {
        let place = message.places.into_iter().next();
        Self {
            mistake: message.mistake.name().to_owned(),
            received_at_unix_ms: message.received_at_unix_ms,
            moved_at_unix_ms: message.said_at_unix_ms,
            place: place.map(|(mailbox, uid)| MessagePlace {
                mailbox: mailbox.as_str().to_owned(),
                uid,
            }),
        }
    }
}

/// The weeks from the one of `from` to the one of `to`, at `now`.
fn weeks(from: Option<i64>, to: Option<i64>, now: i64) -> Result<RangeInclusive<Week>, Refused> {
    let refused = |why: String| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why);
    let last = Week::of(to.unwrap_or(now));
    let first = from.map_or(last.earlier(SPAM_METRIC_WEEKS - 1), Week::of);
    if first > last {
        return Err(refused("the first week is after the last one".to_owned()));
    }
    if first < last.earlier(SPAM_METRIC_WEEKS_MAX - 1) {
        return Err(refused(format!(
            "the weeks are more than {SPAM_METRIC_WEEKS_MAX}: no more are kept"
        )));
    }
    Ok(first..=last)
}

pub(crate) async fn metric(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    Body(query): Body<MetricQuery>,
) -> Result<Response, Refused> {
    let now = admin.clock.now_unix_ms();
    let weeks = weeks(query.from_unix_ms, query.to_unix_ms, now)?;
    let after = query.after.as_deref().map(str::parse::<AccountId>);
    let after = after.transpose().map_err(|error| {
        let why = format!("`after` is refused: {error}");
        Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why)
    })?;
    let snapshot = admin.directory.snapshot();
    let (asked, next): (Vec<(AccountId, Address)>, _) = match &query.account {
        Some(address) => {
            let address = typed("address", address)?;
            match account_at(&admin, &address) {
                Ok(account) => (vec![(account, address)], None),
                Err(none) => return Ok(*none),
            }
        }
        None => {
            let after = after.map_or(Bound::Unbounded, Bound::Excluded);
            let mut rest = snapshot.accounts().range((after, Bound::Unbounded));
            let page = rest.by_ref().take(SPAM_METRIC_ACCOUNTS_PER_PAGE);
            let page: Vec<_> = page
                .map(|(id, account)| (*id, account.address.clone()))
                .collect();
            let next = rest.next().and_then(|_| page.last());
            let next = next.map(|(id, _)| id.to_string());
            (page, next)
        }
    };
    let mut accounts = Vec::new();
    for (account, address) in asked {
        let was_open = match admin.store.open_accounts() {
            Ok(open) => open.contains(&account),
            Err(error) => return Ok(store_failure(&error, "the figures cannot be read")),
        };
        let found = figures(&admin.store, account, weeks.clone()).await;
        // The databases of all the accounts would take their memory together.
        if !was_open && let Err(error) = admin.store.close_account(account).await {
            tracing::error!(%account, "the database of an account did not close cleanly: {error}");
        }
        let figures = match found {
            Ok(figures) => Some(figures.into()),
            Err(LearningError::Store(error @ StoreError::Closed)) => {
                return Ok(store_failure(&error, "the figures cannot be read"));
            }
            Err(error) => {
                tracing::error!(%account, "the figures of an account cannot be read: {error}");
                None
            }
        };
        accounts.push(AccountMetric {
            address: (&address).into(),
            figures,
        });
    }
    Ok(Json(MetricPage {
        weeks: WeekSpan::new(&weeks, now),
        accounts,
        next,
    })
    .into_response())
}

pub(crate) async fn list(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    PathAccount(address): PathAccount,
    headers: HeaderMap,
    Body(query): Body<MistakeQuery>,
) -> Result<Response, Refused> {
    let now = admin.clock.now_unix_ms();
    let weeks = weeks(query.from_unix_ms, query.to_unix_ms, now)?;
    let actor = acting(peer, &headers, query.reason)?;
    let account = match account_at(&admin, &address) {
        Ok(account) => account,
        Err(none) => return Ok(*none),
    };
    let target = Target::Account(account);
    if let Err(hidden) = record(&admin, actor, Action::SpamVerdictRead, target).await {
        return Ok(*hidden);
    }
    let not_read = "the messages cannot be read";
    Ok(match mistakes(&admin.store, account, weeks.clone()).await {
        Ok(found) => Json(MistakeList {
            address: (&address).into(),
            weeks: WeekSpan::new(&weeks, now),
            messages: found.messages.into_iter().map(MistakeView::from).collect(),
            others: found.others,
        })
        .into_response(),
        Err(LearningError::Store(error)) => store_failure(&error, not_read),
        Err(error) => {
            tracing::error!("{not_read}: {error}");
            tabellarius_http::problem(StatusCode::INTERNAL_SERVER_ERROR, Some(not_read))
        }
    })
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::{MAILBOX_NAME_MAX_BYTES, SPAM_MISTAKES_SHOWN_MAX};

    use super::*;

    const NOW: i64 = 1_796_515_200_000;

    #[test]
    fn the_weeks_are_the_last_ones_unless_somebody_says_which() {
        let now = Week::of(NOW);
        let of = |from, to| weeks(from, to, NOW).ok();
        assert_eq!(
            of(None, None),
            Some(now.earlier(SPAM_METRIC_WEEKS - 1)..=now)
        );
        assert_eq!(of(Some(NOW), None), Some(now..=now));
        let before = now.earlier(3);
        let to = Some(before.ends_at_unix_ms() - 1);
        let first = before.earlier(SPAM_METRIC_WEEKS - 1);
        assert_eq!(of(None, to), Some(first..=before));
        assert_eq!(of(Some(NOW), to), None);
        let most = now.earlier(SPAM_METRIC_WEEKS_MAX - 1).begins_at_unix_ms();
        assert!(of(Some(most), None).is_some());
        assert!(of(Some(most - 1), None).is_none());
        assert!(of(Some(i64::MIN), Some(i64::MAX)).is_none());
    }

    /// The longest answers are read whole by a command.
    #[test]
    fn the_longest_answers_fit_in_a_reply() {
        let address = AddressView {
            address: "a".repeat(Address::MAX_LEN),
            unicode: Some("\u{1f4e7}".repeat(Address::MAX_LEN)),
        };
        let week = MetricWeek {
            week_unix_ms: i64::MIN,
            inbox: u64::MAX,
            junk: u64::MAX,
            missed_spam: u64::MAX,
            false_positives: u64::MAX,
            known_false_positives: u64::MAX,
        };
        let span = WeekSpan {
            first_unix_ms: i64::MIN,
            last_unix_ms: i64::MIN,
            current_unix_ms: i64::MIN,
        };
        let account = AccountMetric {
            address: address.clone(),
            figures: Some(MetricFigures {
                weeks: vec![week; SPAM_METRIC_WEEKS_MAX as usize],
                since_unix_ms: Some(i64::MIN),
                last_move_at_unix_ms: Some(i64::MIN),
                not_counted_from_unix_ms: Some(i64::MIN),
                missed_moved_soon: u64::MAX,
            }),
        };
        let page = MetricPage {
            weeks: span,
            accounts: vec![account; SPAM_METRIC_ACCOUNTS_PER_PAGE],
            next: Some("9".repeat(ID_MAX_BYTES)),
        };
        let page = serde_json::to_vec(&page).expect("JSON").len();
        assert!(page <= PAGE_MAX_BYTES, "{page}");
        let message = MistakeView {
            mistake: "known-false-positive".to_owned(),
            received_at_unix_ms: i64::MIN,
            moved_at_unix_ms: i64::MIN,
            place: Some(MessagePlace {
                mailbox: "\u{1}".repeat(MAILBOX_NAME_MAX_BYTES),
                uid: u32::MAX,
            }),
        };
        let list = MistakeList {
            address,
            weeks: span,
            messages: vec![message; SPAM_MISTAKES_SHOWN_MAX],
            others: u64::MAX,
        };
        let list = serde_json::to_vec(&list).expect("JSON").len();
        assert!(list <= ADMIN_REPLY_MAX_BYTES, "{list}");
    }
}
