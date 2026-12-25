//! The store's bounded blocking pool: every SQLite call and file operation
//! of the crate runs on one of its threads, never on a Tokio runtime thread
//! (AD-1, spine convention "Async and blocking").
//!
//! Threads start on demand, up to the pool's bound, and stay until the
//! pool is dropped; the queue of waiting jobs is unbounded, so a burst
//! waits instead of failing.

use std::collections::VecDeque;
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use tokio::sync::oneshot;

use crate::error::StoreError;

/// Proof that the code holding it runs on a thread of the blocking pool.
/// Only a pool thread creates one, and it is neither `Send` nor `Sync`, so
/// it cannot leave that thread. Every function of the crate that touches a
/// file or SQLite takes one, which keeps blocking work off the runtime by
/// construction.
pub(crate) struct OnPool {
    _bound_to_its_thread: PhantomData<*const ()>,
}

type Job = Box<dyn FnOnce(&OnPool) + Send>;

struct PoolState {
    queue: VecDeque<Job>,
    idle: usize,
    threads: usize,
    closed: bool,
}

struct Shared {
    state: Mutex<PoolState>,
    work_ready: Condvar,
    max_threads: usize,
    start_thread: StartThread,
}

/// Runs work that blocks or takes long on the blocking pool of a store,
/// without holding the store: whoever has one keeps no store from closing.
#[derive(Clone)]
pub struct Blocking(PoolHandle);

impl Blocking {
    pub(crate) fn of(pool: &BlockingPool) -> Self {
        Self(pool.handle().clone())
    }

    /// Runs `work` on the pool. When the caller stops waiting, it runs to its
    /// end all the same, and what it gives is dropped there.
    pub async fn run<T, F>(&self, work: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.0.run(move |_| Ok(work())).await
    }
}

type StartThread = fn(Arc<Shared>) -> io::Result<()>;

fn start_thread(shared: Arc<Shared>) -> io::Result<()> {
    thread::Builder::new()
        .name("store-blocking".to_owned())
        .spawn(move || run_jobs(&shared))
        .map(drop)
}

/// A bounded pool of threads for blocking work.
pub(crate) struct BlockingPool {
    handle: PoolHandle,
}

/// Submits jobs to a pool without owning it: dropping a handle does not
/// close the pool. A writer's queued step holds one.
#[derive(Clone)]
pub(crate) struct PoolHandle {
    shared: Arc<Shared>,
}

fn lock(state: &Mutex<PoolState>) -> MutexGuard<'_, PoolState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl BlockingPool {
    /// A pool of at most `max_threads` threads, none started yet.
    pub(crate) fn new(max_threads: NonZeroUsize) -> Self {
        Self::with_threads(max_threads, start_thread)
    }

    fn with_threads(max_threads: NonZeroUsize, start_thread: StartThread) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(PoolState {
                queue: VecDeque::new(),
                idle: 0,
                threads: 0,
                closed: false,
            }),
            work_ready: Condvar::new(),
            max_threads: max_threads.get(),
            start_thread,
        });
        Self {
            handle: PoolHandle { shared },
        }
    }

    /// A handle that submits jobs to this pool.
    pub(crate) fn handle(&self) -> &PoolHandle {
        &self.handle
    }

    /// Queues `job` (see [`PoolHandle::submit`]).
    pub(crate) fn submit(&self, job: Job) -> Result<(), StoreError> {
        self.handle.submit(job)
    }

    /// Runs `work` on the pool (see [`PoolHandle::run`]).
    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&OnPool) -> Result<T, StoreError> + Send + 'static,
    {
        self.handle.run(work).await
    }
}

impl PoolHandle {
    /// Runs `work` on the pool and waits for its result without blocking
    /// the calling task's thread. When the caller stops waiting, the result
    /// is dropped on the pool thread, so a result that owns files or
    /// connections never closes them on the runtime.
    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&OnPool) -> Result<T, StoreError> + Send + 'static,
    {
        let (reply, outcome) = oneshot::channel();
        self.submit(Box::new(move |on_pool| {
            // A send fails only when the caller stopped waiting; the result
            // comes back and is dropped here, on the pool thread.
            let _ = reply.send(work(on_pool));
        }))?;
        outcome.await.map_err(|_| StoreError::BlockingJobPanicked)?
    }

    /// Queues `job`, starting a thread when every running one is busy and
    /// the bound allows it.
    pub(crate) fn submit(&self, job: Job) -> Result<(), StoreError> {
        let mut state = lock(&self.shared.state);
        state.queue.push_back(job);
        if state.queue.len() > state.idle && state.threads < self.shared.max_threads {
            match (self.shared.start_thread)(Arc::clone(&self.shared)) {
                Ok(()) => state.threads += 1,
                Err(source) if state.threads == 0 => {
                    let job = state.queue.pop_back();
                    // Before the job, which may own what submits another one
                    // when it is dropped.
                    drop(state);
                    drop(job);
                    return Err(StoreError::BlockingPoolSpawn(source));
                }
                // The threads already running drain the queue.
                Err(_) => {}
            }
        }
        self.shared.work_ready.notify_one();
        Ok(())
    }
}

impl Drop for BlockingPool {
    /// Lets the threads finish the jobs already queued, then exit; nothing
    /// waits for them.
    fn drop(&mut self) {
        let shared = &self.handle.shared;
        lock(&shared.state).closed = true;
        shared.work_ready.notify_all();
    }
}

fn run_jobs(shared: &Shared) {
    let on_pool = OnPool {
        _bound_to_its_thread: PhantomData,
    };
    loop {
        let job = {
            let mut state = lock(&shared.state);
            loop {
                if let Some(job) = state.queue.pop_front() {
                    break Some(job);
                }
                if state.closed {
                    state.threads -= 1;
                    break None;
                }
                state.idle += 1;
                state = shared
                    .work_ready
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                state.idle -= 1;
            }
        };
        let Some(job) = job else { return };
        // A job that panics drops its reply channel while unwinding, which
        // is how its caller learns of it; the thread keeps serving.
        let _ = catch_unwind(AssertUnwindSafe(|| job(&on_pool)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
    }

    #[test]
    fn jobs_run_off_the_calling_thread_and_return_their_result() {
        let pool = BlockingPool::new(NonZeroUsize::new(2).expect("two"));
        let caller = thread::current().id();
        let (value, worker) = runtime()
            .block_on(pool.run(|_| Ok((7, thread::current().id()))))
            .expect("job result");
        assert_eq!(value, 7);
        assert_ne!(worker, caller);
    }

    #[test]
    fn a_panicking_job_is_reported_and_the_pool_keeps_serving() {
        let pool = BlockingPool::new(NonZeroUsize::MIN);
        let runtime = runtime();
        let panicked = runtime
            .block_on(pool.run(|_| -> Result<(), StoreError> { panic!("a job that panics") }));
        assert!(matches!(panicked, Err(StoreError::BlockingJobPanicked)));
        assert_eq!(runtime.block_on(pool.run(|_| Ok(1))).expect("served"), 1);
    }

    /// Submits a job when it is dropped, as a file of the spool does.
    struct SubmitsAtDrop {
        pool: PoolHandle,
        submitted: std::sync::mpsc::Sender<bool>,
    }

    impl Drop for SubmitsAtDrop {
        fn drop(&mut self) {
            let submitted = self.pool.submit(Box::new(|_| {}));
            let _ = self.submitted.send(submitted.is_ok());
        }
    }

    #[test]
    fn a_job_that_no_thread_can_run_may_submit_another_when_it_is_dropped() {
        // For a test that fails: it would wait for itself for ever.
        const LONG: std::time::Duration = std::time::Duration::from_secs(60);
        let pool = BlockingPool::with_threads(NonZeroUsize::MIN, |_| {
            Err(io::ErrorKind::OutOfMemory.into())
        });
        let (submitted, at_drop) = std::sync::mpsc::channel();
        let owned = SubmitsAtDrop {
            pool: pool.handle().clone(),
            submitted,
        };
        let (report, reports) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let refused = pool.submit(Box::new(move |_| drop(owned)));
            let _ = report.send(matches!(refused, Err(StoreError::BlockingPoolSpawn(_))));
        });
        assert_eq!(reports.recv_timeout(LONG), Ok(true));
        assert_eq!(at_drop.recv_timeout(LONG), Ok(false));
    }

    #[test]
    fn the_pool_never_starts_more_threads_than_its_bound() {
        let bound = 3;
        let jobs = bound * 4;
        let pool = BlockingPool::new(NonZeroUsize::new(bound).expect("a bound"));
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(Mutex::new(released));
        let (report, reports) = std::sync::mpsc::channel();
        for _ in 0..jobs {
            let released = Arc::clone(&released);
            let report = report.clone();
            pool.submit(Box::new(move |_| {
                let _ = released
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .recv();
                let _ = report.send(thread::current().id());
            }))
            .expect("submitted");
        }
        assert_eq!(lock(&pool.handle.shared.state).threads, bound);
        for _ in 0..jobs {
            release.send(()).expect("release a job");
        }
        let workers: std::collections::BTreeSet<String> = (0..jobs)
            .map(|_| format!("{:?}", reports.recv().expect("a job finished")))
            .collect();
        assert!(workers.len() <= bound, "{workers:?}");
    }
}
