//! Keeps the policies `fetch` finds in `queue`, which knows neither of them nor
//! of it.

use std::sync::Arc;

use tabellarius_fetch::{KeepError, Keeping, KeptPolicies, KeptPolicy, Policy, PolicyId};
use tabellarius_queue::{MtaStsPolicies, StoredPolicy};
use tabellarius_store::Store;
use tabellarius_types::host::DomainName;

/// The MTA-STS policies of other domains, in the queue.
pub struct KeptInQueue {
    store: Arc<Store>,
    policies: Arc<MtaStsPolicies>,
}

impl KeptInQueue {
    /// Those `policies` keeps in `store`.
    pub fn new(store: Arc<Store>, policies: Arc<MtaStsPolicies>) -> Self {
        Self { store, policies }
    }
}

fn of_row(stored: &StoredPolicy) -> Result<KeptPolicy, String> {
    let policy = Policy::parse(stored.text.as_bytes());
    Ok(KeptPolicy {
        id: PolicyId::parse(&stored.id).ok_or("its id is none")?,
        policy: policy.map_err(|error| error.to_string())?,
        fetched_at_unix_ms: stored.fetched_at_unix_ms,
    })
}

/// An error names the row, and says nothing of the domain.
impl KeptPolicies for KeptInQueue {
    fn read<'a>(&'a self, domain: &'a DomainName) -> Keeping<'a, Option<KeptPolicy>> {
        Box::pin(async move {
            let stored = self.policies.read(&self.store, domain).await;
            let kept = match stored {
                Ok(None) => return Ok(None),
                Ok(Some(stored)) => of_row(&stored),
                Err(error) => Err(error.to_string()),
            };
            match kept {
                Ok(kept) => Ok(Some(kept)),
                Err(reason) => {
                    // One that is not in the database yet has none.
                    let row = self.policies.row_of(&self.store, domain).await;
                    let row = row.ok().flatten().map(|row| format!(" in row {row}"));
                    let row = row.unwrap_or_default();
                    Err(KeepError::new(format!("the policy{row}: {reason}")))
                }
            }
        })
    }

    fn write<'a>(&'a self, domain: &'a DomainName, policy: &'a KeptPolicy) -> Keeping<'a, ()> {
        let stored = StoredPolicy {
            id: policy.id.as_str().to_owned(),
            text: policy.policy.to_string().into(),
            fetched_at_unix_ms: policy.fetched_at_unix_ms,
            expires_at_unix_ms: policy.expires_at_unix_ms(),
        };
        Box::pin(async move {
            let written = self.policies.write(&self.store, domain, stored).await;
            written.map_err(KeepError::new)
        })
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_queue::QueueFamily;
    use tabellarius_store::{
        IntentRegistry, JOURNAL_COMMIT_INTERVAL, KeyringFamily, Registry, SequenceFamily,
    };
    use tabellarius_types::{Clock, SystemClock};

    use super::*;
    use crate::scratch::Scratch;

    const TEXT: &str = "version: STSv1\nmode: enforce\nmx: *.example.net\nmax_age: 86400\n";

    async fn scratch(test: &str) -> Scratch {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<QueueFamily>();
        let registry = registry.build().expect("a registry");
        let intents = IntentRegistry::builder().build().expect("no handler");
        Scratch::open_with(std::env::temp_dir(), test, registry, intents).await
    }

    #[tokio::test]
    async fn a_policy_is_read_back_as_it_was_written() {
        let scratch = scratch("kept-same").await;
        let kept = KeptInQueue::new(Arc::clone(&scratch.store), Arc::default());
        let domain = DomainName::parse("example.net").expect("a name");
        assert!(kept.read(&domain).await.expect("read").is_none());
        let policy = KeptPolicy {
            id: PolicyId::parse("2027a").expect("an id"),
            policy: Policy::parse(TEXT.as_bytes()).expect("a policy"),
            fetched_at_unix_ms: SystemClock.now_unix_ms(),
        };
        kept.write(&domain, &policy).await.expect("kept");
        let read = kept.read(&domain).await.expect("read").expect("there");
        assert_eq!(read.id.as_str(), policy.id.as_str());
        assert_eq!(read.policy.to_string(), policy.policy.to_string());
        assert_eq!(read.fetched_at_unix_ms, policy.fetched_at_unix_ms);
    }

    #[tokio::test]
    async fn a_policy_that_makes_no_sense_any_more_is_an_error_and_not_none() {
        let scratch = scratch("kept-damaged").await;
        let policies = Arc::new(MtaStsPolicies::default());
        let kept = KeptInQueue::new(Arc::clone(&scratch.store), Arc::clone(&policies));
        let domain = DomainName::parse("example.net").expect("a name");
        let now = SystemClock.now_unix_ms();
        for (id, text, is_sound) in [
            ("1", TEXT, true),
            ("not an id", TEXT, false),
            ("1", "mode: enforce", false),
        ] {
            let stored = StoredPolicy {
                id: id.to_owned(),
                text: text.into(),
                fetched_at_unix_ms: now,
                expires_at_unix_ms: now + 60_000,
            };
            let written = policies.write(&scratch.store, &domain, stored).await;
            written.expect("kept");
            tokio::time::sleep(JOURNAL_COMMIT_INTERVAL).await;
            let due = scratch.store.commit_due_journals().await;
            due.expect("committed");
            let row = policies.row_of(&scratch.store, &domain).await;
            let row = row.expect("read").expect("there");
            match kept.read(&domain).await {
                Ok(_) => assert!(is_sound, "{id}: {text}"),
                Err(error) => {
                    let error = error.to_string();
                    assert!(!is_sound, "{error}");
                    assert!(error.contains(&format!("in row {row}:")), "{error}");
                    assert!(!error.contains("example"), "{error}");
                }
            }
        }
    }
}
