//! Changes that go to their end whether or not somebody waits for them.

use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;
use tokio::task::JoinSet;

/// The changes under way, each in a task of its own.
#[derive(Default)]
pub(crate) struct Changes(Mutex<JoinSet<()>>);

impl Changes {
    /// Runs `change` in a task, so that it goes on without its caller; none
    /// when that task died.
    pub(crate) async fn to_its_end<T: Send + 'static>(
        &self,
        change: impl Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        let (answer, outcome) = oneshot::channel();
        {
            let mut changes = self.under_way();
            while changes.try_join_next().is_some() {}
            changes.spawn(async move {
                // The caller may be gone.
                let _ = answer.send(change.await);
            });
        }
        outcome.await.ok()
    }

    fn under_way(&self) -> MutexGuard<'_, JoinSet<()>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for those whose caller went away.
    pub(crate) async fn finish(&self) {
        let mut changes = std::mem::take(&mut *self.under_way());
        while changes.join_next().await.is_some() {}
    }
}
