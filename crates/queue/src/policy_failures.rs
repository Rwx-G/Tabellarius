//! What the policies of receivers refused lately, read from the Delivery history:
//! what the alert about it says holds after a restart too.

use std::collections::BTreeMap;

use tabellarius_store::{Store, StoreError};
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::POLICY_FAILURE_DOMAINS_TOLD;

use crate::failure_classes::{FailureClass, Judgment};
use crate::inbound::QUEUE;
use crate::outbound_message::{DeliveryStatus, EventDetail, Source};
use crate::sql;

/// The failures of an identity for a policy of the receiver. It has no address,
/// and nothing a receiver wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyFailures {
    /// How many recipients.
    pub recipients: u64,
    /// The code of the last one, the enhanced one if there is.
    pub last_code: String,
    /// The domains of the last ones, the last first:
    /// [`POLICY_FAILURE_DOMAINS_TOLD`] at most.
    pub domains: Vec<String>,
}

/// The same while rows are read, in any order.
#[derive(Default)]
struct Found {
    recipients: u64,
    last: Option<(i64, String)>,
    domains: Vec<(i64, String)>,
}

impl Found {
    fn add(&mut self, at: i64, domain: &str, code: String) {
        self.recipients += 1;
        if self.last.as_ref().is_none_or(|(last, _)| *last < at) {
            self.last = Some((at, code));
        }
        match self.domains.iter_mut().find(|(_, known)| known == domain) {
            Some((last, _)) => *last = at.max(*last),
            None => self.domains.push((at, domain.to_owned())),
        }
        self.domains.sort_by(|a, b| b.cmp(a));
        self.domains.truncate(POLICY_FAILURE_DOMAINS_TOLD);
    }
}

impl DeliveryStatus {
    /// What a record with this status, whose event has `detail`, says of its
    /// failure; none when it is no failure a receiver had a part in.
    fn judged(self, detail: &EventDetail) -> Option<Judgment> {
        let answer = detail.answer.as_ref();
        match self {
            // Whether the recipient was alone has no part in a policy.
            Self::BouncedSync => answer.map(|answer| Judgment::of_refusal(answer, true)),
            Self::BouncedAsync => detail.report.as_deref().map(Judgment::of_report),
            Self::Expired => Some(Judgment::of_expiry(answer)),
            Self::Submitted
            | Self::Queued
            | Self::Deferred
            | Self::Delivered
            | Self::Dropped
            | Self::Suppressed
            | Self::Unsubscribed => None,
        }
    }

    /// Whether [`DeliveryStatus::judged`] may find something.
    fn is_judged(self) -> bool {
        matches!(self, Self::BouncedSync | Self::BouncedAsync | Self::Expired)
    }
}

/// The identities that have failures for a policy of a receiver from
/// `since_unix_ms` to `now_unix_ms`, with them.
///
/// It reads each failure of that time, by an index, and holds a few words of
/// each identity. A row that cannot be read is left out.
pub async fn policy_failures(
    store: &Store,
    since_unix_ms: i64,
    now_unix_ms: i64,
) -> Result<BTreeMap<SendingIdentityId, PolicyFailures>, StoreError> {
    let read = store.read(QUEUE, move |connection| {
        let mut all: BTreeMap<SendingIdentityId, Found> = BTreeMap::new();
        let mut ended = connection.prepare(sql::ENDED_BETWEEN)?;
        for &status in DeliveryStatus::ALL.iter().filter(|it| it.is_judged()) {
            let mut rows = ended.query((u8::from(status), since_unix_ms, now_unix_ms))?;
            while let Some(row) = rows.next()? {
                let detail: Option<Vec<u8>> = row.get(4)?;
                let detail = detail.and_then(|row| EventDetail::from_row(&row).ok());
                let source = Source::from_columns(row.get(0)?, row.get(1)?);
                let (Ok(Source::Identity(identity)), Some(detail)) = (source, detail) else {
                    continue;
                };
                let judged = status.judged(&detail);
                let Some(judged) = judged.filter(|it| it.class == FailureClass::Policy) else {
                    continue;
                };
                let code = match (judged.enhanced, judged.code) {
                    (Some(enhanced), _) => enhanced.to_string(),
                    (None, code) => code.map_or_else(String::new, |code| code.to_string()),
                };
                let key: String = row.get(2)?;
                let domain = key.rsplit_once('@').map_or("", |(_, domain)| domain);
                all.entry(identity)
                    .or_default()
                    .add(row.get(3)?, domain, code);
            }
        }
        Ok(all)
    });
    let found = read.await?.into_iter().map(|(identity, found)| {
        let failures = PolicyFailures {
            recipients: found.recipients,
            last_code: found.last.map(|(_, code)| code).unwrap_or_default(),
            domains: found.domains.into_iter().map(|(_, it)| it).collect(),
        };
        (identity, failures)
    });
    Ok(found.collect())
}
