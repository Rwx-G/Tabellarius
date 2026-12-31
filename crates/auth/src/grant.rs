//! The grants of the open sessions: what tells a session that the credential
//! it was opened with, or its account, was taken back (AD-12).
//!
//! A sign-in opens its grant before the last read that decides it. What is
//! taken back is told after its commit: a sign-in that read before the commit
//! thus has its grant told, and one that read after it is refused.

use std::collections::BTreeMap;
use std::fmt;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tabellarius_types::id::{AccountId, AppPasswordId, SendingCredentialId, SendingIdentityId};
use tabellarius_types::limits::SIGN_IN_GRANT_BYTES;
use tokio::sync::Notify;

/// Whom a session is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum HolderId {
    Account(AccountId),
    SendingIdentity(SendingIdentityId),
}

/// What a session rests on, beside its holder.
pub(crate) enum Basis {
    /// The password of the account, by the hash it was verified against.
    Password(Box<str>),
    /// An App password.
    AppPassword(AppPasswordId),
    /// A credential of a Sending identity.
    SendingCredential(SendingCredentialId),
}

/// Whether a grant ended, and who waits for that.
#[derive(Default)]
struct End {
    ended: AtomicBool,
    told: Notify,
}

impl End {
    fn tell(&self) {
        self.ended.store(true, Ordering::SeqCst);
        self.told.notify_waiters();
    }
}

struct Open {
    basis: Basis,
    end: Arc<End>,
}

/// A holder and the number of a grant, which puts the grants of a holder side
/// by side.
type Key = (HolderId, u64);

#[derive(Default)]
struct Opened {
    /// The number of the next grant.
    next: u64,
    grants: BTreeMap<Key, Open>,
}

/// What the text of a password hash takes at most: a PHC string of the
/// parameters of today has 97 bytes.
const HASH_BYTES: usize = 128;

// A map has room for up to twice its entries, and an `Arc` counts its holders
// beside what it holds.
const _: () = assert!(
    (2 * size_of::<(Key, Open)>()
        + 2 * size_of::<usize>()
        + size_of::<End>()
        + size_of::<Grant>()
        + HASH_BYTES) as u64
        <= SIGN_IN_GRANT_BYTES,
    "the grant of a session takes more memory than its bound"
);

/// The moment up to which grants were opened.
#[derive(Clone, Copy)]
pub(crate) struct Mark(u64);

/// The grants of the open sessions.
#[derive(Clone, Default)]
pub(crate) struct Grants(Arc<Mutex<Opened>>);

impl Grants {
    fn lock(&self) -> MutexGuard<'_, Opened> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a grant of `holder` that rests on `basis`.
    pub(crate) fn open(&self, holder: HolderId, basis: Basis) -> Grant {
        let end = Arc::<End>::default();
        let mut opened = self.lock();
        let key = (holder, opened.next);
        opened.next += 1;
        let open = Open {
            basis,
            end: Arc::clone(&end),
        };
        opened.grants.insert(key, open);
        Grant {
            grants: self.clone(),
            key,
            end,
        }
    }

    /// Ends each grant of `holder` that `ends` picks by its number and what it
    /// rests on.
    fn end(&self, holder: HolderId, ends: impl Fn(u64, &Basis) -> bool) {
        let opened = self.lock();
        let of_holder = (holder, 0)..=(holder, u64::MAX);
        for ((_, number), open) in opened.grants.range(of_holder) {
            if ends(*number, &open.basis) {
                open.end.tell();
            }
        }
    }

    /// Ends every grant of `account`.
    pub(crate) fn end_account(&self, account: AccountId) {
        self.end(HolderId::Account(account), |_, _| true);
    }

    /// Ends every grant of `identity`.
    pub(crate) fn end_sending_identity(&self, identity: SendingIdentityId) {
        self.end(HolderId::SendingIdentity(identity), |_, _| true);
    }

    /// Ends the grants that rest on the credential `id` of `identity`.
    pub(crate) fn end_sending_credential(
        &self,
        identity: SendingIdentityId,
        id: SendingCredentialId,
    ) {
        self.end(
            HolderId::SendingIdentity(identity),
            |_, basis| matches!(basis, Basis::SendingCredential(of) if *of == id),
        );
    }

    /// Ends the grants that rest on the App password `id` of `account`.
    pub(crate) fn end_app_password(&self, account: AccountId, id: AppPasswordId) {
        self.end(
            HolderId::Account(account),
            |_, basis| matches!(basis, Basis::AppPassword(of) if *of == id),
        );
    }

    /// The moment now.
    pub(crate) fn mark(&self) -> Mark {
        Mark(self.lock().next)
    }

    /// Ends the grants of `account` from before `mark` that rest on a password
    /// other than the one whose hash is `current`. `current` is to be read
    /// after `mark`: a grant from after it may rest on a password that is
    /// newer still.
    pub(crate) fn end_passwords(&self, account: AccountId, mark: Mark, current: Option<&str>) {
        self.end(HolderId::Account(account), |number, basis| {
            number < mark.0 && matches!(basis, Basis::Password(hash) if Some(&**hash) != current)
        });
    }

    /// How many are open.
    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.lock().grants.len()
    }
}

/// The right to go on that a sign-in gives: whoever serves the session holds
/// it, and closes the session once it ends. It ends when the credential it was
/// opened with is taken back, when the account or the Sending identity is no
/// longer active, or when the sources of the identity change, and never begins
/// again. Another hash of the same password ends nothing.
///
/// Dropping it is how the end of the session is told.
pub struct Grant {
    grants: Grants,
    key: Key,
    end: Arc<End>,
}

impl Grant {
    /// Whether it ended.
    pub fn is_ended(&self) -> bool {
        self.end.ended.load(Ordering::SeqCst)
    }

    /// Waits until it ends, and returns at once when it has. A loop can wait
    /// for it beside what else it waits for, and ask again after each turn:
    /// no end is missed between two calls.
    ///
    /// ```
    /// use tabellarius_auth::Grant;
    ///
    /// async fn serve(grant: &Grant, mut commands: tokio::sync::mpsc::Receiver<String>) {
    ///     loop {
    ///         tokio::select! {
    ///             () = grant.ended() => return,
    ///             command = commands.recv() => match command {
    ///                 Some(command) => println!("{command}"),
    ///                 None => return,
    ///             },
    ///         }
    ///     }
    /// }
    /// ```
    pub async fn ended(&self) {
        let mut told = pin!(self.end.told.notified());
        // Listening before it looks, so that an end in between is heard.
        told.as_mut().enable();
        if !self.is_ended() {
            told.await;
        }
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.grants.lock().grants.remove(&self.key);
    }
}

/// Shows whether it ended, and nothing of what it rests on.
impl fmt::Debug for Grant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Grant")
            .field("ended", &self.is_ended())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use tabellarius_types::id::AllocatedId;

    use super::*;

    fn account(number: u64) -> AccountId {
        AccountId::from_allocated(number.try_into().expect("not 0"))
    }

    fn of(number: u64) -> HolderId {
        HolderId::Account(account(number))
    }

    fn app_password(number: u64) -> Basis {
        Basis::AppPassword(app_password_id(number))
    }

    fn app_password_id(number: u64) -> AppPasswordId {
        AppPasswordId::from_allocated(number.try_into().expect("not 0"))
    }

    fn password(hash: &str) -> Basis {
        Basis::Password(hash.into())
    }

    fn ended<const COUNT: usize>(grants: &[Grant; COUNT]) -> [bool; COUNT] {
        grants.each_ref().map(Grant::is_ended)
    }

    #[test]
    fn an_end_reaches_what_it_is_about_and_nothing_else() {
        let grants = Grants::default();
        let open = [
            grants.open(of(1), app_password(1)),
            grants.open(of(1), app_password(2)),
            grants.open(of(1), password("first")),
            grants.open(of(1), password("second")),
            grants.open(of(2), app_password(3)),
            grants.open(of(2), password("first")),
        ];
        // The id is another account's: it is none of this one's.
        grants.end_app_password(account(1), app_password_id(3));
        assert_eq!(ended(&open), [false; 6]);
        grants.end_app_password(account(1), app_password_id(1));
        assert_eq!(ended(&open), [true, false, false, false, false, false]);
        grants.end_passwords(account(1), grants.mark(), Some("second"));
        assert_eq!(ended(&open), [true, false, true, false, false, false]);
        grants.end_account(account(1));
        assert_eq!(ended(&open), [true, true, true, true, false, false]);
        assert_eq!(grants.count(), open.len());
        drop(open);
        assert_eq!(grants.count(), 0, "a session that ends leaves nothing");
    }

    /// An account and a Sending identity with one number are two holders.
    #[test]
    fn an_end_stays_among_the_holders_of_its_kind() {
        let one = std::num::NonZeroU64::MIN;
        let identity = SendingIdentityId::from_allocated(one);
        let credential = SendingCredentialId::from_allocated(one);
        let grants = Grants::default();
        let open = |basis| grants.open(HolderId::SendingIdentity(identity), basis);
        let of_identity = [
            open(Basis::SendingCredential(credential)),
            open(Basis::SendingCredential(
                SendingCredentialId::from_allocated(one.saturating_add(1)),
            )),
        ];
        let of_account = [grants.open(of(1), app_password(1))];
        grants.end_account(account(1));
        assert_eq!(
            (ended(&of_account), ended(&of_identity)),
            ([true], [false; 2])
        );
        let of_account = [grants.open(of(1), app_password(1))];
        grants.end_sending_credential(identity, credential);
        assert_eq!(ended(&of_identity), [true, false]);
        grants.end_sending_identity(identity);
        assert_eq!(
            (ended(&of_account), ended(&of_identity)),
            ([false], [true; 2])
        );
    }

    /// The password changed twice: the end of the first change is told late,
    /// when a session of the second password is open.
    #[test]
    fn a_change_of_password_told_late_ends_no_newer_session() {
        let grants = Grants::default();
        let old = grants.open(of(1), password("first"));
        let mark = grants.mark();
        let current = "second";
        let newer = grants.open(of(1), password("third"));
        grants.end_passwords(account(1), mark, Some(current));
        assert!(old.is_ended());
        assert!(!newer.is_ended());
    }

    #[test]
    fn who_waits_is_told_and_who_asks_later_is_answered_at_once() {
        let grants = Grants::default();
        let grant = grants.open(of(1), app_password(1));
        let mut context = Context::from_waker(Waker::noop());
        {
            // A session loop that was woken by something else.
            let mut left = pin!(grant.ended());
            assert_eq!(left.as_mut().poll(&mut context), Poll::Pending);
        }
        let mut waiting = [pin!(grant.ended()), pin!(grant.ended())];
        for wait in &mut waiting {
            assert_eq!(wait.as_mut().poll(&mut context), Poll::Pending);
        }
        grants.end_account(account(1));
        for wait in &mut waiting {
            assert_eq!(wait.as_mut().poll(&mut context), Poll::Ready(()));
        }
        for _ in 0..2 {
            let again = pin!(grant.ended());
            assert_eq!(again.poll(&mut context), Poll::Ready(()));
        }
    }
}
