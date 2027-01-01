//! The sink the binary injects: which conditions are open, what waits to be
//! stored, and the task that stores it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tabellarius_store::{DatabaseName, Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::alert::{Alert, AlertKey, AlertKind, AlertSink};
use tabellarius_types::limits::{ALERT_TEXT_MAX_BYTES, ALERTS_OPEN_MAX};
use tokio::sync::Notify;

use crate::stored::{Open, batch, open};
use crate::{AlertOp, ClearAlert, RaiseAlert, RewordAlert};

/// The conditions known to hold and the changes waiting to be stored.
#[derive(Default)]
struct State {
    /// The conditions with an open alert, and its text, once every change of
    /// `waiting` is stored.
    open: BTreeMap<AlertKey, String>,
    /// The changes to store, oldest first.
    waiting: VecDeque<Change>,
    /// The conditions whose last change was not stored, already logged:
    /// trying one again at each check must not log it again each time.
    refused: BTreeSet<AlertKey>,
}

/// A change to the alert of `key`.
#[derive(Clone)]
struct Change {
    key: AlertKey,
    /// What the open alert says before it; `None` when there is none.
    before: Option<String>,
    /// What it says after it; `None` clears it.
    after: Option<String>,
    at_unix_ms: i64,
}

impl Change {
    fn op(self) -> AlertOp {
        let kind = self.key.kind().as_str().to_owned();
        let subject = self.key.subject().to_owned();
        match self.after {
            Some(text) if self.before.is_some() => AlertOp::RewordAlert(RewordAlert {
                kind,
                subject,
                text,
            }),
            Some(text) => AlertOp::RaiseAlert(RaiseAlert {
                id: None,
                kind,
                subject,
                text,
                at_unix_ms: self.at_unix_ms,
            }),
            None => AlertOp::ClearAlert(ClearAlert {
                kind,
                subject,
                at_unix_ms: self.at_unix_ms,
            }),
        }
    }
}

impl State {
    /// Remembers that the last change of `key` was not stored; returns
    /// whether that is news.
    fn refuse(&mut self, key: &AlertKey) -> bool {
        // Past the bound the condition is logged at each check instead.
        self.refused.len() >= ALERTS_OPEN_MAX || self.refused.insert(key.clone())
    }
}

/// The one [`AlertSink`] of the server.
pub struct Alerts {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    changed: Notify,
}

impl Alerts {
    /// The sink over the alerts `store` holds, dating what it receives with
    /// `clock`. Those nothing in this build checks are cleared, for they
    /// would stay open for ever; nothing else is stored until
    /// [`Alerts::record`] runs.
    pub async fn load(store: &Store, clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        let Open { known, forgotten } = open(store).await?;
        if !forgotten.is_empty() {
            clear_forgotten(store, forgotten, clock.now_unix_ms()).await;
        }
        Ok(Self {
            clock,
            state: Mutex::new(State {
                open: known.into_iter().collect(),
                ..State::default()
            }),
            changed: Notify::new(),
        })
    }

    /// Stores each change in `store` as it comes, for as long as it is
    /// polled.
    pub async fn record(&self, store: Arc<Store>) {
        loop {
            if !self.store_next(&store).await {
                self.changed.notified().await;
            }
        }
    }

    /// Stores the oldest change waiting; returns whether there was one.
    async fn store_next(&self, store: &Store) -> bool {
        let Some(change) = self.next() else {
            return false;
        };
        let batch = batch([change.clone().op()], change.at_unix_ms);
        match store.submit(DatabaseName::Global, batch).await {
            Ok(_) => {
                self.state().refused.remove(&change.key);
            }
            Err(error) => self.forget(&change, &error),
        }
        true
    }

    /// The open conditions of `kind`.
    pub fn open(&self, kind: AlertKind) -> Vec<AlertKey> {
        self.state()
            .open
            .keys()
            .filter(|key| key.kind() == kind)
            .cloned()
            .collect()
    }

    /// Whether a change of the condition of `key` waits for its turn to be
    /// stored: what `global.db` holds of it is then not the last of it.
    pub fn has_waiting(&self, key: &AlertKey) -> bool {
        let state = self.state();
        state.waiting.iter().any(|change| change.key == *key)
    }

    fn next(&self) -> Option<Change> {
        self.state().waiting.pop_front()
    }

    /// Goes back to what `global.db` still holds for the condition of
    /// `change`, which `error` kept from being stored: the later changes of
    /// that condition rest on it and go with it.
    fn forget(&self, change: &Change, error: &StoreError) {
        let mut state = self.state();
        state.waiting.retain(|waiting| waiting.key != change.key);
        match &change.before {
            Some(text) => state.open.insert(change.key.clone(), text.clone()),
            None => state.open.remove(&change.key),
        };
        let news = state.refuse(&change.key);
        drop(state);
        if news {
            let error: &(dyn std::error::Error + 'static) = error;
            tracing::error!(error, "alert not recorded: {}", change.key);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has the alert of `key` say `after`, or clears it, in `state` and in the
    /// queue, unless that is full.
    fn queue(&self, state: &mut State, key: &AlertKey, after: Option<String>) -> bool {
        if state.waiting.len() >= ALERTS_OPEN_MAX {
            return false;
        }
        let before = match &after {
            Some(text) => state.open.insert(key.clone(), text.clone()),
            None => state.open.remove(key),
        };
        state.waiting.push_back(Change {
            key: key.clone(),
            before,
            after,
            at_unix_ms: self.clock.now_unix_ms(),
        });
        self.changed.notify_one();
        true
    }
}

/// Clears the alerts of `forgotten`, each a kind and a subject; when `store`
/// refuses, the next start tries again.
async fn clear_forgotten(store: &Store, forgotten: Vec<(String, String)>, at_unix_ms: i64) {
    let clears = forgotten.iter().map(|(kind, subject)| {
        AlertOp::ClearAlert(ClearAlert {
            kind: kind.clone(),
            subject: subject.clone(),
            at_unix_ms,
        })
    });
    let cleared = store
        .submit(DatabaseName::Global, batch(clears, at_unix_ms))
        .await;
    match cleared {
        Ok(_) => {
            for (kind, subject) in forgotten {
                tracing::info!("alert cleared, this server does not check it: {kind} {subject}");
            }
        }
        Err(error) => {
            let error: &(dyn std::error::Error + 'static) = &error;
            tracing::error!(error, "the alerts this server does not check stay open");
        }
    }
}

impl AlertSink for Alerts {
    fn raise(&self, alert: Alert) {
        let key = alert.key();
        let mut text = alert.to_string();
        text.truncate(text.floor_char_boundary(ALERT_TEXT_MAX_BYTES));
        let mut state = self.state();
        let open = state.open.get(&key);
        if open.is_some_and(|open| *open == text || !alert.text_follows()) {
            return;
        }
        let room = open.is_some() || state.open.len() < ALERTS_OPEN_MAX;
        let known = state.refused.contains(&key);
        let taken = room && self.queue(&mut state, &key, Some(text.clone()));
        let dropped = !taken && state.refuse(&key);
        // The log may wait for its reader; other callers must not.
        drop(state);
        if dropped {
            tracing::error!("alert not recorded, too many at once: {text}");
        } else if taken && !known {
            tracing::warn!("alert: {text}");
        }
    }

    fn clear(&self, key: &AlertKey) {
        let mut state = self.state();
        let refused = state.refused.contains(key);
        if state.open.contains_key(key) {
            if !self.queue(&mut state, key, None) {
                return;
            }
            if refused {
                // Its clear was logged when it was first tried.
                return;
            }
        } else if !state.refused.remove(key) {
            return;
        }
        drop(state);
        tracing::info!("alert cleared: {key}");
    }
}

#[cfg(test)]
mod tests;
