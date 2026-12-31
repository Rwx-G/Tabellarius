//! The settings of a running server: loaded, listed, changed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tabellarius_audit::{Action, AuditFamily, AuditOp, Target};
use tabellarius_store::{Batch, DatabaseName, SealedSecret, Secret, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::limits::SETTING_TEXT_MAX_BYTES;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

use crate::family::{
    RemoveSecret, SettingsFamily, SettingsOp, StoreSecret, StoreSetting, secret_context,
};
use crate::registry::{SecretSlot, SettingsRegistry, Slot};
use crate::value::{Kind, Refusal, Value};

/// The settings of a running server.
pub struct Settings {
    state: Arc<State>,
    /// The changes under way, each in a task of its own.
    changes: Mutex<JoinSet<()>>,
}

struct State {
    registry: SettingsRegistry,
    /// What the table holds for each registered setting it has a row of.
    /// A handle is updated under this lock, so nobody who reads both sees
    /// one without the other.
    stored: Mutex<BTreeMap<&'static str, Stored>>,
    /// The registered secrets the table of secrets holds a row of, those
    /// that do not open among them.
    stored_secrets: Mutex<BTreeSet<&'static str>>,
    /// Held from the reading of the old value to the publication of the new
    /// one, so values are published in the order they were committed.
    turn: tokio::sync::Mutex<()>,
    /// Counts the values published since the start.
    published: watch::Sender<u64>,
}

/// The row of a setting.
struct Stored {
    /// The value as the row holds it.
    text: String,
    /// The value it writes, unless this build refuses it.
    value: Option<Value>,
    /// Where the value in use comes from.
    source: Source,
}

/// A stored row that is not in use. It stays as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// This build has no such setting: another build stored it.
    UnknownKey {
        /// The key.
        key: String,
    },
    /// This build refuses the value: the default is in use.
    Refused {
        /// The key.
        key: &'static str,
        /// Why.
        refusal: Refusal,
    },
    /// The stored secret does not open: there is none in use.
    SecretNotOpened {
        /// The key.
        key: &'static str,
        /// Why, without anything of the secret.
        reason: String,
    },
}

impl fmt::Display for Ignored {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ignored::UnknownKey { key } => write!(
                formatter,
                "the stored setting {} is not one of this build and is ignored",
                key.escape_debug()
            ),
            Ignored::Refused { key, refusal } => write!(
                formatter,
                "the stored value of {key} is refused and its default is in use: {refusal}"
            ),
            Ignored::SecretNotOpened { key, reason } => write!(
                formatter,
                "the stored secret {key} does not open and is not in use, so set it again: {reason}"
            ),
        }
    }
}

/// One setting as an Operator sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingState {
    /// Its key.
    pub key: &'static str,
    /// Why it exists.
    pub reason: &'static str,
    /// Its type.
    pub kind: Kind,
    /// The value in use.
    pub value: Value,
    /// The value when none is set.
    pub default: Value,
    /// The values allowed, in words.
    pub bounds: String,
    /// Where the value in use comes from.
    pub source: Source,
    /// The value stored to be in use from the next start on, when it is not
    /// the one in use.
    pub at_next_start: Option<Value>,
    /// Whether a new value waits for the next start.
    pub needs_restart: bool,
    /// Whether a change can weaken the security of the server.
    pub weakens_security: bool,
    /// Whether signed-out pages may show the value.
    pub public: bool,
    /// Whether the value is about a person.
    pub personal: bool,
}

/// Where the value of a setting in use comes from, as it was when the value
/// came in use: at the start or at a change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Nobody had set one: it is the default.
    Default,
    /// Somebody set it, be it to the default.
    Stored,
    /// Somebody had set one this build refuses: it is the default.
    DefaultForRefused(Refusal),
}

/// What [`Settings::set`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The value was stored already: nothing was committed.
    Unchanged {
        /// It.
        value: Value,
        /// Whether it is in use from the next start on, not yet.
        at_next_start: bool,
    },
    /// The value is stored and the change is in the audit log.
    Changed {
        /// The value stored before, or the default when there was none or
        /// this build refused it.
        old: Value,
        /// The new value.
        new: Value,
        /// Whether it is in use from the next start on, not yet.
        at_next_start: bool,
    },
}

/// Why a setting was not changed.
#[derive(Debug, thiserror::Error)]
pub enum SetError {
    /// No setting has this key.
    #[error("there is no setting `{}`", key.escape_debug())]
    UnknownKey {
        /// The key.
        key: String,
    },
    /// The setting refuses the value.
    #[error("{key}: {refusal}")]
    Refused {
        /// The key.
        key: &'static str,
        /// Why.
        refusal: Refusal,
    },
    /// Something else the server holds is against the value.
    #[error("the setting {key} cannot be {value}: {reason}")]
    Against {
        /// The key.
        key: &'static str,
        /// The value.
        value: Value,
        /// What.
        reason: String,
    },
    /// The secret cannot be this text, which is not repeated.
    #[error("{key}: {allowed}")]
    SecretRefused {
        /// The key.
        key: &'static str,
        /// What it can be.
        allowed: String,
    },
    /// The change was not committed.
    #[error("the change was not stored: {0}")]
    Store(#[source] StoreError),
    /// The task making the change died; whether it was committed is not
    /// known here.
    #[error("the change did not come to its end")]
    Died,
}

impl Settings {
    /// Puts the values `store` holds in use and returns them with what was
    /// ignored, for the log. Called once, before any service starts.
    pub async fn load(
        registry: SettingsRegistry,
        store: &Store,
    ) -> Result<(Settings, Vec<Ignored>), StoreError> {
        let rows = store
            .read(DatabaseName::Global, |connection| {
                connection
                    .prepare(
                        // As bytes: one text that is not UTF-8 is a row to
                        // ignore, not a table that cannot be read.
                        "SELECT CAST(key AS BLOB), kind, CAST(value AS BLOB)
                         FROM settings ORDER BY key",
                    )?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<Result<Vec<(Vec<u8>, i64, Vec<u8>)>, _>>()
            })
            .await?;
        let mut stored = BTreeMap::new();
        let mut ignored = Vec::new();
        for (key, kind, value) in rows {
            let key = String::from_utf8_lossy(&key);
            let Some((&key, slot)) = registry.slots.get_key_value(&*key) else {
                let key = key.into_owned();
                ignored.push(Ignored::UnknownKey { key });
                continue;
            };
            let text = String::from_utf8_lossy(&value).into_owned();
            let (value, source) = match read(slot.as_ref(), kind, &value) {
                Ok(value) => {
                    slot.publish(&value);
                    (Some(value), Source::Stored)
                }
                Err(refusal) => {
                    ignored.push(Ignored::Refused {
                        key,
                        refusal: refusal.clone(),
                    });
                    (None, Source::DefaultForRefused(refusal))
                }
            };
            stored.insert(
                key,
                Stored {
                    text,
                    value,
                    source,
                },
            );
        }
        let mut stored_secrets = BTreeSet::new();
        for (key, sealed) in sealed_secrets(store).await? {
            let Some((&key, slot)) = registry.secrets.get_key_value(&*key) else {
                ignored.push(Ignored::UnknownKey { key });
                continue;
            };
            stored_secrets.insert(key);
            match open(store, key, &sealed)? {
                Ok(secret) => slot.handle.publish(Some(secret)),
                Err(reason) => ignored.push(Ignored::SecretNotOpened { key, reason }),
            }
        }
        let settings = Settings {
            state: Arc::new(State {
                registry,
                stored: Mutex::new(stored),
                stored_secrets: Mutex::new(stored_secrets),
                turn: tokio::sync::Mutex::new(()),
                published: watch::Sender::default(),
            }),
            changes: Mutex::new(JoinSet::new()),
        };
        Ok((settings, ignored))
    }

    /// Tells of each value that comes in use from now on, for a task that
    /// waits for one; the handles give the values.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.state.published.subscribe()
    }

    /// Every setting, by key.
    pub fn list(&self) -> Vec<SettingState> {
        let stored = lock(&self.state.stored);
        self.state
            .registry
            .slots
            .values()
            .map(|slot| state_of(slot.as_ref(), stored.get(slot.key())))
            .collect()
    }

    /// Why the value stored for the setting `key` is not in use, when this
    /// build refused it at the start and nobody has set another since.
    pub fn refused(&self, key: &str) -> Option<Refusal> {
        match &lock(&self.state.stored).get(key)?.source {
            Source::DefaultForRefused(refusal) => Some(refusal.clone()),
            Source::Default | Source::Stored => None,
        }
    }

    /// Stores the value `text` writes for the setting `key`, on behalf of
    /// `actor`, an Administrator or a local command, at `at_unix_ms` (UTC
    /// Unix milliseconds). The value and its audit entry commit together;
    /// the handles of a setting that needs no restart then give it, before
    /// this returns.
    ///
    /// Once the value is accepted the change goes to its end whether or not
    /// this future is still polled, so no committed value stays without its
    /// handle. [`Settings::finish`] waits for the changes left that way.
    pub async fn set(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        key: &str,
        text: &str,
    ) -> Result<Outcome, SetError> {
        self.set_unless(store, actor, at_unix_ms, key, text, || None)
            .await
    }

    /// As [`Settings::set`], unless `refusal` says why the value cannot be
    /// taken. It is asked while no other setting changes, so what it reads of
    /// them is true until the value is in use.
    pub async fn set_unless(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        key: &str,
        text: &str,
        refusal: impl FnOnce() -> Option<String> + Send + 'static,
    ) -> Result<Outcome, SetError> {
        let Some((&key, slot)) = self.state.registry.slots.get_key_value(key) else {
            return Err(SetError::UnknownKey {
                key: key.to_owned(),
            });
        };
        let value = Value::parse(slot.kind(), text)
            .and_then(|value| slot.check(&value).map(|()| value))
            .map_err(|refusal| SetError::Refused {
                key,
                refusal: told(slot.as_ref(), refusal),
            })?;

        let state = Arc::clone(&self.state);
        let store = Arc::clone(store);
        self.to_its_end(async move {
            let _turn = state.turn.lock().await;
            if let Some(reason) = refusal() {
                return Err(SetError::Against { key, value, reason });
            }
            state.change(&store, actor, at_unix_ms, key, value).await
        })
        .await
    }

    /// Runs `work`, whose settings nobody changes meanwhile: what it reads of
    /// them is true until it ends. A change waits for it, so it is to be short.
    pub async fn while_none_changes<T>(&self, work: impl Future<Output = T>) -> T {
        let _turn = self.state.turn.lock().await;
        work.await
    }

    /// Stores the default of the setting `key` with what somebody else commits:
    /// `commit` is given the batch that has the change and its audit entry, or
    /// neither when the default is stored already, adds what it has to, and
    /// commits it to `global.db`. The value is in use once it succeeded, and
    /// before what it gave is dropped or returned.
    ///
    /// It goes to its end as [`Settings::set`] does.
    pub async fn reset_within<T, C>(
        &self,
        actor: Actor,
        origin: Origin,
        at_unix_ms: i64,
        key: &str,
        commit: impl FnOnce(Batch) -> C + Send + 'static,
    ) -> Result<T, SetError>
    where
        T: Send + 'static,
        C: Future<Output = Result<T, StoreError>> + Send,
    {
        let Some((&key, slot)) = self.state.registry.slots.get_key_value(key) else {
            return Err(SetError::UnknownKey {
                key: key.to_owned(),
            });
        };
        let (state, new) = (Arc::clone(&self.state), slot.default());
        self.to_its_end(async move {
            let _turn = state.turn.lock().await;
            let mut batch = Batch::new(actor, origin, at_unix_ms);
            let change = state.planned(key, &new)?;
            if let Planned::Change { ops, .. } = change {
                ops.push_to(&mut batch);
                let committed = commit(batch).await.map_err(SetError::Store)?;
                state.publish(key, new);
                return Ok(committed);
            }
            commit(batch).await.map_err(SetError::Store)
        })
        .await
    }

    /// Stores `secret` for the secret `key`, in the place of the one before,
    /// as [`Settings::set`] does for a value; returns whether there was one.
    /// Its audit entry and every error leave the secret out.
    pub async fn set_secret(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        key: &str,
        secret: Secret,
    ) -> Result<bool, SetError> {
        let (key, slot) = self.secret_slot(key)?;
        if !(slot.secret.allows)(secret.expose()) {
            return Err(SetError::SecretRefused {
                key,
                allowed: (slot.secret.allowed)(),
            });
        }
        self.change_secret(store, actor, at_unix_ms, key, Some(secret))
            .await
    }

    /// Removes the secret `key`, one that does not open included; returns
    /// whether there was one. Without one nothing is committed.
    pub async fn remove_secret(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        key: &str,
    ) -> Result<bool, SetError> {
        let (key, _) = self.secret_slot(key)?;
        self.change_secret(store, actor, at_unix_ms, key, None)
            .await
    }

    fn secret_slot(&self, key: &str) -> Result<(&'static str, &SecretSlot), SetError> {
        let slot = self.state.registry.secrets.get_key_value(key);
        slot.map(|(&key, slot)| (key, slot))
            .ok_or_else(|| SetError::UnknownKey {
                key: key.to_owned(),
            })
    }

    async fn change_secret(
        &self,
        store: &Arc<Store>,
        actor: Actor,
        at_unix_ms: i64,
        key: &'static str,
        secret: Option<Secret>,
    ) -> Result<bool, SetError> {
        let state = Arc::clone(&self.state);
        let store = Arc::clone(store);
        self.to_its_end(async move {
            let _turn = state.turn.lock().await;
            let changed = state.change_secret(&store, actor, at_unix_ms, key, secret);
            changed.await.map_err(SetError::Store)
        })
        .await
    }

    /// Seals under the newest server DEK each stored secret that is under
    /// another, those of another build included, so that the other can
    /// retire. One that does not open is removed, with its audit entry: no
    /// DEK opens it, and it would hold back the retirement for ever. Returns
    /// the keys of those.
    pub async fn reseal_secrets(
        &self,
        store: &Store,
        at_unix_ms: i64,
    ) -> Result<Vec<String>, StoreError> {
        let _turn = self.state.turn.lock().await;
        let newest = store.newest_server_dek_generation()?.get();
        let mut removed = Vec::new();
        for (key, sealed) in sealed_secrets(store).await? {
            if sealed.key_generation == newest {
                continue;
            }
            let actor = Actor::new(Principal::System);
            match open(store, &key, &sealed)? {
                Ok(secret) => {
                    let batch = Batch::new(actor, Origin::System, at_unix_ms);
                    store_secret(store, batch, &key, &secret, None).await?;
                }
                Err(_) => {
                    let mut batch = Batch::new(actor, Origin::System, at_unix_ms);
                    batch.push::<SettingsFamily>(SettingsOp::RemoveSecret(RemoveSecret {
                        key: key.clone(),
                    }));
                    batch.push::<AuditFamily>(audited(Action::SecretRemove, &key));
                    store.submit(DatabaseName::Global, batch).await?;
                    lock(&self.state.stored_secrets).remove(&*key);
                    if let Some(slot) = self.state.registry.secrets.get(&*key) {
                        slot.handle.publish(None);
                        self.state.published.send_modify(|count| *count += 1);
                    }
                    removed.push(key);
                }
            }
        }
        Ok(removed)
    }

    /// Lets go of the secrets that were replaced or removed long enough before
    /// `now`, the monotonic clock: until then [`SecretHandle::to_hide`] gives
    /// them.
    ///
    /// [`SecretHandle::to_hide`]: crate::SecretHandle::to_hide
    pub fn forget_replaced_secrets(&self, now: Duration) {
        for slot in self.state.registry.secrets.values() {
            slot.handle.forget_replaced(now);
        }
    }

    /// The turn of a change, for a test that has one wait.
    #[cfg(test)]
    pub(crate) async fn turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.state.turn.lock().await
    }

    /// Runs `change` in a task of its own, to its end whether or not this
    /// future is still polled.
    async fn to_its_end<T: Send + 'static>(
        &self,
        change: impl Future<Output = Result<T, SetError>> + Send + 'static,
    ) -> Result<T, SetError> {
        let (answer, outcome) = oneshot::channel();
        {
            let mut changes = lock(&self.changes);
            while changes.try_join_next().is_some() {}
            changes.spawn(async move {
                // The caller may be gone.
                let _ = answer.send(change.await);
            });
        }
        outcome.await.unwrap_or(Err(SetError::Died))
    }

    /// Waits for the changes whose caller went away. Afterwards nothing
    /// here holds the store, provided no caller is left to start another.
    pub async fn finish(&self) {
        let mut changes = std::mem::take(&mut *lock(&self.changes));
        while changes.join_next().await.is_some() {}
    }
}

impl State {
    /// Stores `secret` for `key`, or removes the one there is; returns
    /// whether there was one. The caller holds the turn.
    async fn change_secret(
        &self,
        store: &Store,
        actor: Actor,
        at_unix_ms: i64,
        key: &'static str,
        secret: Option<Secret>,
    ) -> Result<bool, StoreError> {
        let was_stored = lock(&self.stored_secrets).contains(key);
        let mut batch = Batch::new(actor, Origin::Administrator, at_unix_ms);
        match &secret {
            Some(secret) => {
                let entry = audited(Action::SecretSet, key);
                store_secret(store, batch, key, secret, Some(entry)).await?;
                lock(&self.stored_secrets).insert(key);
            }
            None if !was_stored => return Ok(false),
            None => {
                batch.push::<AuditFamily>(audited(Action::SecretRemove, key));
                batch.push::<SettingsFamily>(SettingsOp::RemoveSecret(RemoveSecret {
                    key: key.to_owned(),
                }));
                store.submit(DatabaseName::Global, batch).await?;
                lock(&self.stored_secrets).remove(key);
            }
        }
        if let Some(slot) = self.registry.secrets.get(key) {
            slot.handle.publish(secret);
        }
        self.published.send_modify(|count| *count += 1);
        Ok(was_stored)
    }

    /// Stores the value `new` of the setting `key`. The caller holds the turn.
    async fn change(
        &self,
        store: &Store,
        actor: Actor,
        at_unix_ms: i64,
        key: &'static str,
        new: Value,
    ) -> Result<Outcome, SetError> {
        let (old, ops) = match self.planned(key, &new)? {
            Planned::Nothing { at_next_start } => {
                return Ok(Outcome::Unchanged {
                    value: new,
                    at_next_start,
                });
            }
            Planned::Change { old, ops } => (old, ops),
        };
        let mut batch = Batch::new(actor, Origin::Administrator, at_unix_ms);
        ops.push_to(&mut batch);
        store
            .submit(DatabaseName::Global, batch)
            .await
            .map_err(SetError::Store)?;
        let at_next_start = self.publish(key, new.clone());
        Ok(Outcome::Changed {
            old,
            new,
            at_next_start,
        })
    }

    /// What a change of the setting `key` to `new` takes. The caller holds the
    /// turn.
    fn planned(&self, key: &'static str, new: &Value) -> Result<Planned, SetError> {
        let Some(slot) = self.registry.slots.get(key) else {
            return Err(SetError::UnknownKey {
                key: key.to_owned(),
            });
        };
        let (old, overwritten) = {
            let stored = lock(&self.stored);
            let row = stored.get(key);
            let old = row.and_then(|row| row.value.clone());
            if old.as_ref() == Some(new) {
                return Ok(Planned::Nothing {
                    at_next_start: slot.current() != *new,
                });
            }
            let overwritten = row.map(|row| {
                let end = row.text.floor_char_boundary(SETTING_TEXT_MAX_BYTES);
                row.text[..end].to_owned()
            });
            (old.unwrap_or_else(|| slot.default()), overwritten)
        };
        let entry = tabellarius_audit::entry(
            Action::SettingChange {
                old: overwritten,
                new: (!slot.personal()).then(|| new.to_string()),
                weakens_security: slot.weakens_security(),
            },
            Target::Setting(key.to_owned()),
        );
        let ops = Box::new(ChangeOps {
            setting: SettingsOp::StoreSetting(StoreSetting::new(key, new)),
            entry,
        });
        Ok(Planned::Change { old, ops })
    }

    /// Has the value `new` of the setting `key`, which was committed, in use, or
    /// says that it waits for the next start. The caller holds the turn.
    fn publish(&self, key: &'static str, new: Value) -> bool {
        let Some(slot) = self.registry.slots.get(key) else {
            return false;
        };
        let mut stored = lock(&self.stored);
        if !slot.needs_restart() {
            slot.publish(&new);
            self.published.send_modify(|count| *count += 1);
        }
        let at_next_start = slot.current() != new;
        let source = match stored.remove(key) {
            _ if !at_next_start => Source::Stored,
            Some(before) => before.source,
            None => Source::Default,
        };
        stored.insert(
            key,
            Stored {
                text: new.to_string(),
                value: Some(new),
                source,
            },
        );
        at_next_start
    }
}

/// What a change takes.
enum Planned {
    /// The value is stored already.
    Nothing {
        /// Whether it waits for the next start.
        at_next_start: bool,
    },
    Change {
        /// The value stored before, or the default.
        old: Value,
        ops: Box<ChangeOps>,
    },
}

/// The ops of a change, which commit together.
struct ChangeOps {
    setting: SettingsOp,
    entry: AuditOp,
}

impl ChangeOps {
    fn push_to(self, batch: &mut Batch) {
        batch.push::<SettingsFamily>(self.setting);
        batch.push::<AuditFamily>(self.entry);
    }
}

/// The sealed secrets `store` holds, by key.
async fn sealed_secrets(store: &Store) -> Result<Vec<(String, SealedSecret)>, StoreError> {
    store
        .read(DatabaseName::Global, |connection| {
            connection
                .prepare(
                    "SELECT CAST(key AS BLOB), key_generation, sealed FROM secrets ORDER BY key",
                )?
                .query_map([], |row| {
                    let sealed = SealedSecret {
                        key_generation: row.get(1)?,
                        sealed: row.get(2)?,
                    };
                    let key: Vec<u8> = row.get(0)?;
                    Ok((String::from_utf8_lossy(&key).into_owned(), sealed))
                })?
                .collect()
        })
        .await
}

/// The secret `sealed` for `key`, or why it does not open.
fn open(
    store: &Store,
    key: &str,
    sealed: &SealedSecret,
) -> Result<Result<Secret, String>, StoreError> {
    match store.open_secret(&sealed.sealed, &secret_context(key)) {
        Ok(secret) => Ok(Ok(secret)),
        Err(error @ (StoreError::Secret(_) | StoreError::SecretNotText)) => {
            Ok(Err(error.to_string()))
        }
        Err(error) => Err(error),
    }
}

/// Seals `secret` for `key` and commits it with `batch`, and with `entry`
/// when somebody set it.
async fn store_secret(
    store: &Store,
    mut batch: Batch,
    key: &str,
    secret: &Secret,
    entry: Option<AuditOp>,
) -> Result<(), StoreError> {
    let sealed = store.seal_secret(secret, &secret_context(key))?;
    batch.push::<SettingsFamily>(SettingsOp::StoreSecret(StoreSecret {
        key: key.to_owned(),
        secret: sealed,
    }));
    if let Some(entry) = entry {
        batch.push::<AuditFamily>(entry);
    }
    store.submit(DatabaseName::Global, batch).await.map(drop)
}

/// The audit entry of `action` on the secret `key`.
fn audited(action: Action, key: &str) -> AuditOp {
    tabellarius_audit::entry(action, Target::Setting(key.to_owned()))
}

/// `refusal` as it is told about the setting of `slot`.
fn told(slot: &dyn Slot, refusal: Refusal) -> Refusal {
    if slot.personal() {
        refusal.without_the_value()
    } else {
        refusal
    }
}

/// The value of a stored row of the setting of `slot`.
fn read(slot: &dyn Slot, code: i64, value: &[u8]) -> Result<Value, Refusal> {
    let stored = u8::try_from(code).ok().and_then(Kind::from_code);
    if stored != Some(slot.kind()) {
        return Err(Refusal::StoredKind {
            stored,
            kind: slot.kind(),
        });
    }
    let text = std::str::from_utf8(value).map_err(|_| Refusal::NotUtf8)?;
    Value::parse(slot.kind(), text)
        .and_then(|value| slot.check(&value).map(|()| value))
        .map_err(|refusal| told(slot, refusal))
}

fn state_of(slot: &dyn Slot, stored: Option<&Stored>) -> SettingState {
    let value = slot.current();
    let source = stored.map_or(Source::Default, |row| row.source.clone());
    let at_next_start = stored
        .and_then(|row| row.value.clone())
        .filter(|stored| *stored != value);
    SettingState {
        key: slot.key(),
        reason: slot.reason(),
        kind: slot.kind(),
        value,
        default: slot.default(),
        bounds: slot.bounds(),
        source,
        at_next_start,
        needs_restart: slot.needs_restart(),
        weakens_security: slot.weakens_security(),
        public: slot.public(),
        personal: slot.personal(),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
