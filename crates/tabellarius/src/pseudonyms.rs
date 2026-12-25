//! The names the logs give to people (NFR-24): a peer, an account or an
//! address appears as a pseudonym, an HMAC under a key of the day derived
//! from the server DEK. The lines of one day can be linked with each other,
//! not with a person nor with another day.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tabellarius_crypto::MacKey;
use tabellarius_store::Store;
use tabellarius_types::Clock;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// The bytes of the HMAC a pseudonym shows: enough to tell the peers of a
/// day apart.
const SHOWN_BYTES: usize = 6;

/// What a pseudonym stands for. Two kinds never share a pseudonym.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Peer,
    Account,
    Alias,
    Address,
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Kind::Peer => "peer",
            Kind::Account => "account",
            Kind::Alias => "alias",
            Kind::Address => "address",
        }
    }
}

/// Where the key of the day comes from.
struct Source {
    /// Weak: the log outlives the store.
    store: Weak<Store>,
    current: Option<(i64, MacKey)>,
}

/// Makes pseudonyms once a store gives it a key; until then it only tells
/// that a name was withheld.
pub(crate) struct Pseudonyms {
    clock: Arc<dyn Clock>,
    source: Mutex<Source>,
}

impl Pseudonyms {
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            source: Mutex::new(Source {
                store: Weak::new(),
                current: None,
            }),
        }
    }

    /// Takes the keys from `store` from now on.
    pub(crate) fn use_store(&self, store: &Arc<Store>) {
        *self.source() = Source {
            store: Arc::downgrade(store),
            current: None,
        };
    }

    /// Lets go of the store: once this returns, nothing here holds it any
    /// more, even for a moment. The key of today stays.
    pub(crate) fn forget_store(&self) {
        self.source().store = Weak::new();
    }

    fn source(&self) -> MutexGuard<'_, Source> {
        self.source.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The name of `value` in the logs of today.
    pub(crate) fn of(&self, kind: Kind, value: &str) -> String {
        self.at(kind, value, self.clock.now_unix_ms())
    }

    /// The name of `value` in the logs of the day of `at_unix_ms`.
    pub(crate) fn at(&self, kind: Kind, value: &str, at_unix_ms: i64) -> String {
        let day = at_unix_ms.div_euclid(DAY_MS);
        let mut source = self.source();
        let known = source.current.take_if(|(of, _)| *of == day);
        let key = known.map(|(_, key)| key).or_else(|| {
            let store = source.store.upgrade()?;
            store.log_pseudonym_key(day).ok()
        });
        let Some(key) = key else {
            return format!("{}-withheld", kind.name());
        };
        let tag = key.sign(format!("{}\0{value}", kind.name()).as_bytes());
        // The next name is most often of the same day.
        source.current = Some((day, key));
        let shown: String = tag[..SHOWN_BYTES]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("{}-{shown}", kind.name())
    }
}
