//! What the answers may use: the memory the server gives them, and the places
//! of each principal.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    CONTENT_ANSWERS_PER_PRINCIPAL_MAX, CONTENT_SENT_MAX, CONTENT_SENT_MORE_MAX,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::token::Principal;

/// Whose memory an answer takes some of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    /// What making a page takes, for as long as that lasts: seconds, whoever
    /// reads it. The site gives it to few pages at once.
    Making,
    /// The pieces of what is sent, for as long as its reader takes.
    Sent,
}

/// Memory that is counted, given back when it is dropped.
pub trait Memory: Send + Sync {
    /// Gives back what is counted beyond `bytes`.
    fn shrink_to(&mut self, bytes: u64);
}

/// Memory to come, once there is enough.
pub type Awaited<'x> = Pin<Box<dyn Future<Output = Option<Box<dyn Memory>>> + Send + 'x>>;

/// What the server says and gives.
pub trait Site: Send + Sync {
    /// Whether the messages of `account` may be read now. A URL that was given
    /// out before the account was suspended or closed opens nothing after.
    fn may_read(&self, account: AccountId) -> bool;

    /// Waits for `bytes` of memory. `None` never comes while the server runs.
    fn memory(&self, share: Share, bytes: u64) -> Awaited<'_>;
}

/// The places of one principal.
struct Places {
    answers: Arc<Semaphore>,
    /// One: the pages of a thread are made one after the other.
    page: Arc<Semaphore>,
    /// One: the place among those that are kept for whoever has none.
    first: Arc<Semaphore>,
}

/// A place, which keeps the count of its principal.
pub(crate) struct Place {
    _permit: OwnedSemaphorePermit,
    _places: Arc<Places>,
}

/// A place among the answers that are read at once.
pub(crate) struct Sent {
    _of_all: OwnedSemaphorePermit,
    _first: Option<Place>,
}

/// The places of every principal that has an answer under way, and those they
/// share.
pub(crate) struct Shares {
    known: Mutex<HashMap<Principal, Weak<Places>>>,
    /// For the first answer of each principal.
    firsts: Arc<Semaphore>,
    /// For any answer.
    others: Arc<Semaphore>,
}

impl Default for Shares {
    fn default() -> Self {
        Self {
            known: Mutex::default(),
            firsts: Arc::new(Semaphore::new(CONTENT_SENT_MAX - CONTENT_SENT_MORE_MAX)),
            others: Arc::new(Semaphore::new(CONTENT_SENT_MORE_MAX)),
        }
    }
}

impl Shares {
    fn of(&self, principal: Principal) -> Arc<Places> {
        let mut shares = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(places) = shares.get(&principal).and_then(Weak::upgrade) {
            return places;
        }
        shares.retain(|_, places| places.strong_count() > 0);
        let places = Arc::new(Places {
            answers: Arc::new(Semaphore::new(CONTENT_ANSWERS_PER_PRINCIPAL_MAX)),
            page: Arc::new(Semaphore::new(1)),
            first: Arc::new(Semaphore::new(1)),
        });
        shares.insert(principal, Arc::downgrade(&places));
        places
    }

    async fn place(
        &self,
        principal: Principal,
        kind: impl Fn(&Places) -> &Arc<Semaphore>,
    ) -> Option<Place> {
        let places = self.of(principal);
        let permit = Arc::clone(kind(&places)).acquire_owned().await.ok()?;
        Some(Place {
            _permit: permit,
            _places: places,
        })
    }

    /// Waits for a place among the answers of `principal`.
    pub(crate) async fn answer(&self, principal: Principal) -> Option<Place> {
        self.place(principal, |places| &places.answers).await
    }

    /// Waits until no other page of `principal` is made.
    pub(crate) async fn page(&self, principal: Principal) -> Option<Place> {
        self.place(principal, |places| &places.page).await
    }

    /// Waits for a place among the answers of all: one of those kept for whoever
    /// has none, or one that anybody may take.
    pub(crate) async fn sent(&self, principal: Principal) -> Option<Sent> {
        let first = async {
            let first = self.place(principal, |places| &places.first).await?;
            let of_all = Arc::clone(&self.firsts).acquire_owned().await.ok()?;
            Some(Sent {
                _of_all: of_all,
                _first: Some(first),
            })
        };
        let other = async {
            let of_all = Arc::clone(&self.others).acquire_owned().await.ok()?;
            Some(Sent {
                _of_all: of_all,
                _first: None,
            })
        };
        tokio::select! {
            biased;
            sent = first => sent,
            sent = other => sent,
        }
    }

    #[cfg(test)]
    fn known(&self) -> usize {
        self.known.lock().expect("unpoisoned").len()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use tabellarius_types::id::AllocatedId;

    use super::*;

    fn account(number: u64) -> Principal {
        let number = NonZeroU64::new(number).expect("not zero");
        Principal::Account(AccountId::from_allocated(number))
    }

    fn now<T>(future: impl Future<Output = Option<T>>) -> Option<T> {
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(done) => done,
            Poll::Pending => None,
        }
    }

    #[test]
    fn a_principal_has_its_places_and_takes_none_of_another() {
        let shares = Shares::default();
        let mut held: Vec<_> = (0..CONTENT_ANSWERS_PER_PRINCIPAL_MAX)
            .map(|_| now(shares.answer(account(1))).expect("a place"))
            .collect();
        assert!(now(shares.answer(account(1))).is_none());
        assert!(now(shares.answer(account(2))).is_some());
        assert!(now(shares.answer(Principal::ShadowSample)).is_some());
        held.pop();
        assert!(now(shares.answer(account(1))).is_some());

        let page = now(shares.page(account(1))).expect("the first");
        assert!(now(shares.page(account(1))).is_none());
        assert!(now(shares.page(account(2))).is_some());
        drop(page);
        assert!(now(shares.page(account(1))).is_some());

        // Those who take all they can leave one to each who has none.
        let mut taken = Vec::new();
        for number in 1..=3 {
            while let Some(sent) = now(shares.sent(account(number))) {
                taken.push(sent);
            }
        }
        assert_eq!(taken.len(), CONTENT_SENT_MORE_MAX + 3);
        for number in 4..=(CONTENT_SENT_MAX - CONTENT_SENT_MORE_MAX) as u64 {
            taken.push(now(shares.sent(account(number))).expect("kept"));
        }
        assert_eq!(taken.len(), CONTENT_SENT_MAX);
        assert!(now(shares.sent(account(99))).is_none(), "all are taken");
        taken.pop();
        assert!(now(shares.sent(account(1))).is_none(), "it has one");
        assert!(now(shares.sent(account(99))).is_some());
        drop(taken);

        // Nobody is remembered once it is gone.
        drop(held);
        let _last = now(shares.answer(account(3))).expect("a place");
        assert_eq!(shares.known(), 1);
    }
}
