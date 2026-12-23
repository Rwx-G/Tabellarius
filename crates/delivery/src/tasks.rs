//! Work that goes on when whoever waits for it goes away, until the server
//! stops.

use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;
use tokio::task::JoinSet;

/// Tasks of one sort, none of which outlives [`Tasks::finish`] or
/// [`Tasks::stop`].
#[derive(Default)]
pub(crate) struct Tasks(Mutex<JoinSet<()>>);

impl Tasks {
    /// Starts `work`, whether what is returned is waited for or not. It
    /// receives what `work` gives, or an error when that was cut short.
    pub(crate) fn start<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> oneshot::Receiver<T> {
        let (answer, answered) = oneshot::channel();
        let mut tasks = self.tasks();
        // Those that ended take memory until then.
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            // Nobody may wait for it any more.
            let _ = answer.send(work.await);
        });
        answered
    }

    /// Waits until every task started so far has ended.
    pub(crate) async fn finish(&self) {
        let mut tasks = std::mem::take(&mut *self.tasks());
        while tasks.join_next().await.is_some() {}
    }

    /// Cuts every task started so far short, and returns once each has let go
    /// of what it held. What one was doing on another thread goes on there.
    pub(crate) async fn stop(&self) {
        let mut tasks = std::mem::take(&mut *self.tasks());
        tasks.shutdown().await;
    }

    fn tasks(&self) -> MutexGuard<'_, JoinSet<()>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn those_that_ended_are_not_kept() {
        let tasks = Tasks::default();
        for number in 0..100 {
            assert_eq!(tasks.start(async move { number }).await, Ok(number));
        }
        // They run on this thread, so one that answered has ended.
        assert_eq!(tasks.tasks().len(), 1);
    }

    #[tokio::test]
    async fn one_nobody_waits_for_ends_before_the_end_and_not_after_a_stop() {
        let tasks = Tasks::default();
        let held = Arc::new(());
        let (end, ended) = oneshot::channel::<()>();
        let holds = Arc::clone(&held);
        drop(tasks.start(async move {
            let _ = ended.await;
            drop(holds);
        }));
        end.send(()).expect("it goes on");
        tasks.finish().await;
        assert_eq!(Arc::strong_count(&held), 1);

        let holds = Arc::clone(&held);
        let answered = tasks.start(async move {
            std::future::pending::<()>().await;
            drop(holds);
        });
        tasks.stop().await;
        assert_eq!(Arc::strong_count(&held), 1);
        assert!(answered.await.is_err());
    }
}
