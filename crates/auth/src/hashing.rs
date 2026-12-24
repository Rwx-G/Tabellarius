//! argon2id on the blocking pool of the store, a few hashes at a time
//! (AD-1, FR-17).
//!
//! Whoever hashes takes a [`Turn`] first, and gives it to the closure that
//! hashes: a caller that goes away does not free the place of a hash that
//! still runs.

use std::sync::Arc;

use argon2::password_hash::phc::{Output, ParamsString, PasswordHash, Salt};
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version, password_hash};
use tabellarius_crypto::{CryptoError, PASSWORD_SALT_LEN, password_salt};
use tabellarius_store::{Store, StoreError};
use tabellarius_types::limits::{
    CONCURRENT_PASSWORD_HASHES, PASSWORD_HASH_MEMORY_BYTES, PASSWORD_HASHES_WAITING_MAX,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::password::{Chosen, Normalized};

/// The memory of a hash as argon2 counts it, in KiB.
const MEMORY_KIB: u32 = {
    let kib = PASSWORD_HASH_MEMORY_BYTES / 1024;
    assert!(kib <= u32::MAX as u64);
    kib as u32
};
/// The passes over it, and the lanes: the OWASP baseline for 19 MiB.
const PASSES: u32 = 2;
const LANES: u32 = 1;
/// The bytes of a hash.
const OUTPUT_LEN: usize = 32;

/// Nothing can be told of a password now: neither that it is right nor that
/// it is wrong.
#[derive(Debug, thiserror::Error)]
pub enum Unavailable {
    /// The store did not answer.
    #[error("the credentials cannot be read or written: {0}")]
    Store(#[from] StoreError),
    /// A key or random bytes were not given.
    #[error("a key or random bytes cannot be had: {0}")]
    Key(#[from] CryptoError),
    /// A password was not hashed.
    #[error("the password cannot be hashed: {0}")]
    Hash(String),
    /// The task making a change died; whether it was committed is not known
    /// here.
    #[error("the change did not come to its end")]
    Died,
}

impl From<password_hash::Error> for Unavailable {
    fn from(error: password_hash::Error) -> Self {
        Self::Hash(error.to_string())
    }
}

/// One of the places to hash in, free again when it is dropped.
pub(crate) struct Turn {
    _running: OwnedSemaphorePermit,
    _admitted: OwnedSemaphorePermit,
}

/// What a verification found.
pub(crate) struct Verified {
    /// Whether the password is the one of the stored hash.
    pub(crate) matches: bool,
    /// Its hash with the parameters of today, when it matches one with
    /// weaker ones.
    pub(crate) upgraded: Option<String>,
}

/// Hashes passwords, no more at a time than there are places.
pub(crate) struct Hashing {
    /// Those that hash and those that wait.
    admitted: Arc<Semaphore>,
    running: Arc<Semaphore>,
    #[cfg(test)]
    pub(crate) probe: Arc<probe::Probe>,
}

impl Hashing {
    pub(crate) fn new() -> Self {
        let admitted = CONCURRENT_PASSWORD_HASHES + PASSWORD_HASHES_WAITING_MAX;
        Self {
            admitted: Arc::new(Semaphore::new(admitted)),
            running: Arc::new(Semaphore::new(CONCURRENT_PASSWORD_HASHES)),
            #[cfg(test)]
            probe: Arc::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn free_places(&self) -> usize {
        self.admitted.available_permits()
    }

    /// Waits for a place; none at once when as many wait as may.
    pub(crate) async fn turn(&self) -> Option<Turn> {
        let admitted = Arc::clone(&self.admitted).try_acquire_owned().ok()?;
        let running = Arc::clone(&self.running).acquire_owned().await.ok()?;
        Some(Turn {
            _running: running,
            _admitted: admitted,
        })
    }

    /// The hash of `password` with the parameters of today, as a PHC string.
    pub(crate) async fn hash(
        &self,
        store: &Store,
        turn: Turn,
        password: Chosen,
    ) -> Result<String, Unavailable> {
        #[cfg(test)]
        let probe = Arc::clone(&self.probe);
        store
            .run_blocking(move || {
                #[cfg(test)]
                let _hashing = probe.enter();
                let hashed = hash(&password.into_normalized());
                drop(turn);
                hashed
            })
            .await?
    }

    /// Whether `password` is the one of `stored`. It hashes in any case, with
    /// the parameters of today when there is nothing to compare with, so that
    /// the time it takes does not tell. `upgrade` allows to hash it again
    /// when `stored` is weaker than a hash of today.
    pub(crate) async fn verify(
        &self,
        store: &Store,
        turn: Turn,
        password: Option<Normalized>,
        stored: Option<String>,
        upgrade: bool,
    ) -> Result<Verified, Unavailable> {
        #[cfg(test)]
        let probe = Arc::clone(&self.probe);
        store
            .run_blocking(move || {
                let stored = stored.and_then(|stored| {
                    let read = StoredHash::read(&stored);
                    if read.is_none() {
                        tracing::error!(
                            "a stored password hash cannot be read: only a password reset helps"
                        );
                    }
                    read
                });
                let (against, comparable) = match stored {
                    Some(stored) => (stored, true),
                    None => (StoredHash::of_nobody()?, false),
                };
                let typed = password.as_ref().map_or(&b""[..], Normalized::as_bytes);
                let matches = {
                    #[cfg(test)]
                    let _hashing = probe.enter();
                    Argon2::default()
                        .verify_password(typed, &against.hash)
                        .is_ok()
                };
                let matches = matches && comparable && password.is_some();
                let upgraded = password
                    .filter(|_| matches && upgrade && against.is_weak())
                    .and_then(|password| {
                        #[cfg(test)]
                        let _hashing = probe.enter();
                        hash(&password)
                            .inspect_err(|error| {
                                tracing::error!("a weak password hash stays as it is: {error}");
                            })
                            .ok()
                    });
                drop(turn);
                Ok(Verified { matches, upgraded })
            })
            .await?
    }
}

/// The parameters of a hash made today.
fn parameters() -> Result<Params, Unavailable> {
    Params::new(MEMORY_KIB, PASSES, LANES, Some(OUTPUT_LEN))
        .map_err(|error| Unavailable::Hash(error.to_string()))
}

fn hash(password: &Normalized) -> Result<String, Unavailable> {
    let salt = password_salt()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters()?);
    let hash = argon2.hash_password_with_salt(password.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

/// A PHC string this build verifies passwords against.
struct StoredHash {
    hash: PasswordHash,
    parameters: Params,
}

impl StoredHash {
    fn read(stored: &str) -> Option<Self> {
        let hash = PasswordHash::new(stored).ok()?;
        let known = hash.algorithm == Algorithm::Argon2id.ident()
            && hash.version == Some(Version::V0x13.into())
            && hash.salt.is_some()
            && hash.hash.is_some();
        let parameters = Params::try_from(&hash).ok()?;
        // More memory than the budget counts for a hash.
        let known = known && parameters.m_cost() <= MEMORY_KIB;
        known.then_some(Self { hash, parameters })
    }

    /// What costs as much to compare with as a hash of today, and matches
    /// nothing.
    fn of_nobody() -> Result<Self, Unavailable> {
        let parameters = parameters()?;
        let unreadable = |error: password_hash::phc::Error| Unavailable::Hash(error.to_string());
        let hash = PasswordHash {
            algorithm: Algorithm::Argon2id.ident(),
            version: Some(Version::V0x13.into()),
            params: ParamsString::try_from(&parameters)?,
            salt: Some(Salt::new(&[0; PASSWORD_SALT_LEN]).map_err(unreadable)?),
            hash: Some(Output::new(&[0; OUTPUT_LEN]).map_err(unreadable)?),
        };
        Ok(Self { hash, parameters })
    }

    /// Whether one of its parameters is below the one of a hash made today.
    fn is_weak(&self) -> bool {
        self.parameters.m_cost() < MEMORY_KIB
            || self.parameters.t_cost() < PASSES
            || self.parameters.p_cost() < LANES
            || self
                .parameters
                .output_len()
                .is_none_or(|len| len < OUTPUT_LEN)
    }
}

/// The hash of `password` with parameters of another day.
#[cfg(test)]
pub(crate) fn hash_with(password: &str, memory_kib: u32, passes: u32) -> String {
    let parameters = Params::new(memory_kib, passes, LANES, Some(OUTPUT_LEN)).expect("allowed");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters)
        .hash_password_with_salt(password.as_bytes(), &[7; PASSWORD_SALT_LEN])
        .expect("hashed")
        .to_string()
}

/// Counts the hashes, and holds them.
#[cfg(test)]
pub(crate) mod probe {
    use std::sync::{Arc, Condvar, Mutex};

    #[derive(Default)]
    struct Seen {
        run: usize,
        running: usize,
        most_at_once: usize,
        held: bool,
    }

    #[derive(Default)]
    pub(crate) struct Probe {
        seen: Mutex<Seen>,
        released: Condvar,
    }

    pub(crate) struct Hashing(Arc<Probe>);

    impl Drop for Hashing {
        fn drop(&mut self) {
            self.0.seen.lock().expect("sound").running -= 1;
        }
    }

    impl Probe {
        pub(super) fn enter(self: &Arc<Self>) -> Hashing {
            let mut seen = self.seen.lock().expect("sound");
            seen.run += 1;
            seen.running += 1;
            seen.most_at_once = seen.most_at_once.max(seen.running);
            let seen = self
                .released
                .wait_while(seen, |seen| seen.held)
                .expect("sound");
            drop(seen);
            Hashing(Arc::clone(self))
        }

        /// How many ran up to now, those that run included.
        pub(crate) fn run(&self) -> usize {
            self.seen.lock().expect("sound").run
        }

        pub(crate) fn running(&self) -> usize {
            self.seen.lock().expect("sound").running
        }

        pub(crate) fn most_at_once(&self) -> usize {
            self.seen.lock().expect("sound").most_at_once
        }

        /// Stops each hash before it starts.
        pub(crate) fn hold(&self) {
            self.seen.lock().expect("sound").held = true;
        }

        pub(crate) fn release(&self) {
            self.seen.lock().expect("sound").held = false;
            self.released.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_of_today_has_the_parameters_of_the_budget_and_is_not_weak() {
        let nobody = StoredHash::of_nobody().expect("made");
        assert!(!nobody.is_weak());
        let text = nobody.hash.to_string();
        assert!(
            text.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{text}"
        );
        assert!(StoredHash::read(&text).is_some());
    }

    #[test]
    fn a_hash_is_weak_when_any_parameter_is_below() {
        for (memory_kib, passes, weak) in [
            (MEMORY_KIB, PASSES, false),
            (MEMORY_KIB, PASSES + 1, false),
            (MEMORY_KIB - 8, PASSES, true),
            (MEMORY_KIB, PASSES - 1, true),
            // More of one does not make up for less of the other.
            (MEMORY_KIB - 8, PASSES + 1, true),
        ] {
            let hash = hash_with("a password", memory_kib, passes);
            let read = StoredHash::read(&hash).expect("read");
            assert_eq!(read.is_weak(), weak, "{hash}");
        }
    }

    #[test]
    fn what_is_no_hash_of_ours_is_not_read() {
        let good = hash_with("a password", MEMORY_KIB, PASSES);
        assert!(StoredHash::read(&good).is_some());
        for bad in [
            String::new(),
            "a password".to_owned(),
            good.replace("argon2id", "argon2i"),
            good.replace("v=19", "v=16"),
            good.replace("m=19456", "m=0"),
            good.rsplit_once('$').expect("parts").0.to_owned(),
            // More memory than the budget has for it.
            hash_with("a password", MEMORY_KIB + 1, PASSES),
        ] {
            assert!(StoredHash::read(&bad).is_none(), "{bad}");
        }
    }
}
