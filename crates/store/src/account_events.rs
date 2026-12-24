//! What wakes the sessions of an account: the position of its last commit
//! (AD-11). A subscriber learns that something changed, never what: it reads
//! the store, so one that was slow lost nothing.
//!
//! The channels are apart from the open databases, whose life does not
//! concern them. A subscriber holds no database, so an idle account closes
//! under it, and the first commit after it opened again is told all the same.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};

use tabellarius_types::id::AccountId;
use tokio::sync::watch;

use crate::Store;
use crate::database::lock;
use crate::error::StoreError;

/// The channel of each account that has a subscriber.
#[derive(Default)]
pub(crate) struct AccountEvents {
    channels: Mutex<BTreeMap<AccountId, watch::Sender<u64>>>,
}

impl AccountEvents {
    /// Tells the subscribers of `account` that its op log reached `head`,
    /// once that is durable. A subscriber who came before this call is told;
    /// one who comes after it reads what was committed.
    pub(crate) fn publish(&self, account: AccountId, head: u64) {
        if let Some(channel) = lock(&self.channels).get(&account) {
            channel.send_if_modified(|latest| {
                let is_new = head > *latest;
                *latest = head.max(*latest);
                is_new
            });
        }
    }

    fn subscribe(self: &Arc<Self>, account: AccountId) -> AccountSubscription {
        let latest = lock(&self.channels).entry(account).or_default().subscribe();
        AccountSubscription {
            account,
            events: Arc::downgrade(self),
            latest: Some(latest),
        }
    }

    /// The accounts that have a channel.
    #[cfg(test)]
    pub(crate) fn accounts(&self) -> Vec<AccountId> {
        lock(&self.channels).keys().copied().collect()
    }
}

/// Tells its holder that something was committed for an account
/// ([`Store::subscribe`]).
pub struct AccountSubscription {
    account: AccountId,
    /// Weak: whoever forgets a subscription must not keep the store open.
    events: Weak<AccountEvents>,
    /// Taken by the drop only.
    latest: Option<watch::Receiver<u64>>,
}

impl AccountSubscription {
    /// Waits for a commit that came after the subscription, or after the last
    /// answer. Several at once are one answer. A caller that stops waiting
    /// loses nothing. Once the store closed it is [`StoreError::Closed`].
    pub async fn changed(&mut self) -> Result<(), StoreError> {
        let latest = self.latest.as_mut().ok_or(StoreError::Closed)?;
        latest.changed().await.map_err(|_| StoreError::Closed)
    }
}

impl std::fmt::Debug for AccountSubscription {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AccountSubscription")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl Drop for AccountSubscription {
    /// The last one takes the channel with it. Under one lock, or a
    /// subscriber that comes meanwhile would join a channel that goes.
    fn drop(&mut self) {
        let Some(events) = self.events.upgrade() else {
            return;
        };
        let mut channels = lock(&events.channels);
        drop(self.latest.take());
        if channels
            .get(&self.account)
            .is_some_and(|channel| channel.receiver_count() == 0)
        {
            channels.remove(&self.account);
        }
    }
}

impl Store {
    /// Tells the caller of each commit for `account` from now on. It keeps
    /// neither the writer of the account nor a connection open.
    ///
    /// Subscribe first, then read, then wait: a commit that comes between is
    /// either read or told.
    pub fn subscribe(&self, account: AccountId) -> Result<AccountSubscription, StoreError> {
        Ok(self.state()?.events.subscribe(account))
    }
}
