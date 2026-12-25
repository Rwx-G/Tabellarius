//! The secrets the server gives back in clear, such as its key to a service:
//! what one declares, and the handle that reads it.

use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use tabellarius_store::Secret;
use tabellarius_types::limits::REPLACED_SECRET_HIDDEN_FOR;

/// The registration of a secret: everything about it that is not its value.
/// Its value is sealed in the store, listed nowhere, and the audit log says
/// only that it was set or removed.
#[derive(Clone, Copy, Debug)]
pub struct SecretSetting {
    /// Its name, of the form of the key of a setting and different from all
    /// of them.
    pub key: &'static str,
    /// Why it exists.
    pub reason: &'static str,
    /// Whether it can be this text.
    pub allows: fn(&str) -> bool,
    /// The texts it can be, in words that hold none.
    pub allowed: fn() -> String,
}

/// A secret, live: each reading gives the one in use at that moment. It is
/// read again at each use, never kept: one that was replaced is hidden for a
/// time alone ([`SecretHandle::to_hide`]).
#[derive(Clone)]
pub struct SecretHandle(Arc<RwLock<Held>>);

#[derive(Default)]
struct Held {
    current: Option<Arc<Secret>>,
    hidden: Vec<Hidden>,
}

/// A secret a text must not show.
struct Hidden {
    /// The secret in lowercase, wiped as the secret is: a text is searched
    /// for it at each line of the log.
    lowered: Arc<Secret>,
    is_current: bool,
    /// When it was first seen to be replaced, by the monotonic clock.
    replaced_at: Option<Duration>,
}

impl SecretHandle {
    pub(crate) fn new() -> Self {
        Self(Arc::default())
    }

    /// The secret in use, if one is set and opens.
    pub fn get(&self) -> Option<Arc<Secret>> {
        self.read().current.clone()
    }

    /// What to remove from a text that is shown, each in ASCII lowercase, for
    /// a text may write it in any case: the secret in use, and those replaced
    /// a short time ago, for the work that began with one may not have ended.
    pub fn to_hide(&self) -> Vec<Arc<Secret>> {
        let held = self.read();
        let lowered = held.hidden.iter().map(|one| Arc::clone(&one.lowered));
        lowered.collect()
    }

    pub(crate) fn publish(&self, secret: Option<Secret>) {
        let mut held = self.write();
        for hidden in &mut held.hidden {
            hidden.is_current = false;
        }
        if let Some(secret) = &secret {
            let lowered = Secret::new(secret.expose().to_ascii_lowercase());
            let mut known = held.hidden.iter_mut();
            match known.find(|one| one.lowered.expose() == lowered.expose()) {
                Some(again) => (again.is_current, again.replaced_at) = (true, None),
                None => held.hidden.push(Hidden {
                    lowered: Arc::new(lowered),
                    is_current: true,
                    replaced_at: None,
                }),
            }
        }
        held.current = secret.map(Arc::new);
    }

    /// Lets go of those that were replaced long enough before `now`, the
    /// monotonic clock ([`REPLACED_SECRET_HIDDEN_FOR`]). The time of one
    /// counts from the first call after it was replaced.
    pub(crate) fn forget_replaced(&self, now: Duration) {
        self.write().hidden.retain_mut(|one| {
            if one.is_current {
                return true;
            }
            let since = *one.replaced_at.get_or_insert(now);
            now.saturating_sub(since) < REPLACED_SECRET_HIDDEN_FOR
        });
    }

    fn read(&self) -> RwLockReadGuard<'_, Held> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Held> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}
