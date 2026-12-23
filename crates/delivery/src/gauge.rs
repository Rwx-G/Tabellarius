//! How many inbound records are open, in memory: counted in `queue.db` from
//! time to time, and followed in between.

use std::sync::atomic::{AtomicI64, Ordering};

use tokio::sync::{RwLock, RwLockReadGuard};

/// The gauge. No count is made between the commit that opens or closes a
/// record and the change that says so, so a record is never in both.
#[derive(Default)]
pub(crate) struct Gauge {
    /// Below zero for a moment, when a record is closed before whoever opened
    /// it says so.
    open: AtomicI64,
    /// Shared by the changes, held alone by a count.
    changing: RwLock<()>,
}

/// The right to open or close a record: held from before the commit until the
/// gauge has it.
pub(crate) struct Change<'gauge> {
    open: &'gauge AtomicI64,
    _changing: RwLockReadGuard<'gauge, ()>,
}

impl Gauge {
    pub(crate) fn read(&self) -> u64 {
        u64::try_from(self.open.load(Ordering::Relaxed)).unwrap_or(0)
    }

    pub(crate) async fn change(&self) -> Change<'_> {
        Change {
            _changing: self.changing.read().await,
            open: &self.open,
        }
    }

    /// Takes what `count` gives, once no change is under way.
    pub(crate) async fn recount<E>(
        &self,
        count: impl Future<Output = Result<u64, E>>,
    ) -> Result<(), E> {
        let _alone = self.changing.write().await;
        let open = i64::try_from(count.await?).unwrap_or(i64::MAX);
        self.open.store(open, Ordering::Relaxed);
        Ok(())
    }
}

impl Change<'_> {
    pub(crate) fn opened(self) {
        self.open.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn closed(self) {
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::convert::Infallible;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn at_once<T>(future: impl Future<Output = T>) -> Option<T> {
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => Some(value),
            Poll::Pending => None,
        }
    }

    /// The count waits for the change, and the next change for the count.
    #[test]
    fn a_record_that_opens_during_a_count_is_counted_once() {
        let gauge = Gauge::default();
        let committed = Cell::new(0);
        let count = async { Ok::<_, Infallible>(committed.get()) };
        let mut context = Context::from_waker(Waker::noop());

        let change = at_once(gauge.change()).expect("no count");
        committed.set(1);
        let mut recount = pin!(gauge.recount(count));
        assert!(recount.as_mut().poll(&mut context).is_pending());
        assert!(at_once(gauge.change()).is_none(), "the count is next");
        change.opened();
        assert!(recount.as_mut().poll(&mut context).is_ready());
        assert_eq!(gauge.read(), 1);

        let change = at_once(gauge.change()).expect("no count");
        committed.set(0);
        change.closed();
        assert_eq!(gauge.read(), 0);
    }

    #[test]
    fn a_record_may_close_before_it_is_said_to_be_open() {
        let gauge = Gauge::default();
        let opening = at_once(gauge.change()).expect("no count");
        at_once(gauge.change()).expect("several at once").closed();
        assert_eq!(gauge.read(), 0);
        opening.opened();
        assert_eq!(gauge.read(), 0);
    }

    #[test]
    fn a_count_that_fails_changes_nothing() {
        let gauge = Gauge::default();
        at_once(gauge.change()).expect("no count").opened();
        assert_eq!(
            at_once(gauge.recount(async { Err("failed") })),
            Some(Err("failed"))
        );
        assert_eq!(gauge.read(), 1);
    }
}
