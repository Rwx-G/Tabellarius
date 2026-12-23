//! The changes that end sessions, each in a task of its own.
//!
//! A batch handed to the writer commits even when whoever asked for it is
//! gone. What comes after the commit, telling the sessions, must then come all
//! the same.

use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::Unavailable;

#[derive(Default)]
pub(crate) struct Changes(Mutex<JoinSet<()>>);

impl Changes {
    fn lock(&self) -> MutexGuard<'_, JoinSet<()>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `change` to its end, whether or not this future is still polled.
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        change: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, Unavailable> {
        let (answer, outcome) = oneshot::channel();
        {
            let mut changes = self.lock();
            while changes.try_join_next().is_some() {}
            changes.spawn(async move {
                // The caller may be gone.
                let _ = answer.send(change.await);
            });
        }
        outcome.await.map_err(|_| Unavailable::Died)
    }

    /// Waits for the changes whose caller went away.
    pub(crate) async fn finish(&self) {
        let mut changes = std::mem::take(&mut *self.lock());
        while changes.join_next().await.is_some() {}
    }
}
