//! The work of the layers on the bytes of a message, the time they have for it
//! and the memory they borrow.
//!
//! Work that goes on for long must not keep that of the next message waiting,
//! and nobody can tell beforehand which will. So all work starts in a short
//! lane, where it has [`SPAM_SHORT_WORK_TIME`]. What needs more starts again in
//! the long one, with the other long work.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tabellarius_store::{Blocking, StoreError};
use tabellarius_types::limits::{
    SPAM_COMPUTE_AT_ONCE, SPAM_LONG_COMPUTE_AT_ONCE, SPAM_SHORT_WORK_TIME,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::time::{Instant, sleep};

use crate::findings::Cause;

/// The work has to stop: its time is over, or nobody waits for it any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the time of this work is over")]
pub struct Stopped;

/// Tells work on a blocking thread when to stop. A thread cannot be stopped
/// from outside.
pub struct Budget {
    is_over: Arc<AtomicBool>,
}

impl Budget {
    /// One that is over, or not.
    #[cfg(test)]
    pub(crate) fn that_is(is_over: bool) -> Self {
        Self {
            is_over: Arc::new(AtomicBool::new(is_over)),
        }
    }

    /// Fails once the work has to stop. Every loop over a message calls it, once
    /// every few kilobytes at least: it costs one read of the memory.
    pub fn step(&self) -> Result<(), Stopped> {
        if self.is_over.load(Ordering::Relaxed) {
            return Err(Stopped);
        }
        Ok(())
    }
}

/// The memory a layer borrows, beside that of the message. It is given back when
/// this is dropped, so it goes with the work it is for: into the closure of
/// [`Compute::run`], or to whoever ends the work after its caller has gone.
pub struct Borrowed {
    _held: Box<dyn Send + Sync>,
}

impl Borrowed {
    /// Memory that is given back when `held` is dropped.
    pub fn new(held: impl Send + Sync + 'static) -> Self {
        Self {
            _held: Box::new(held),
        }
    }
}

impl std::fmt::Debug for Borrowed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Borrowed")
    }
}

/// Where the layers borrow memory: the caller of the filter counts it.
pub trait Lender: Send + Sync + 'static {
    /// `bytes` of memory, or none when there are not as many now. It never
    /// waits.
    fn lend(&self, bytes: usize) -> Option<Borrowed>;
}

/// Lends nothing.
pub(crate) struct NoMemory;

impl Lender for NoMemory {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        None
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn now() -> Instant {
    sleep(Duration::ZERO).deadline()
}

/// The jobs of a lane: those of one layer, or those of all of them.
struct Jobs {
    turns: Arc<Semaphore>,
    /// How many may run at once.
    at_once: usize,
    /// How many go on though nobody waits for them.
    left_alone: watch::Sender<usize>,
}

impl Jobs {
    fn new(at_once: usize) -> Arc<Self> {
        Arc::new(Self {
            turns: Arc::new(Semaphore::new(at_once)),
            at_once,
            left_alone: watch::Sender::new(0),
        })
    }

    /// Whether work nobody waits for has every turn.
    fn are_held(&self) -> bool {
        *self.left_alone.borrow() >= self.at_once
    }

    /// A turn, or none once work nobody waits for has every one.
    async fn turn(&self) -> Result<OwnedSemaphorePermit, Cause> {
        let mut left_alone = self.left_alone.subscribe();
        tokio::select! {
            biased;
            _ = left_alone.wait_for(|count| *count >= self.at_once) => Err(Cause::Held),
            turn = Arc::clone(&self.turns).acquire_owned() => turn.map_err(|_| Cause::Unavailable),
        }
    }
}

/// The jobs of one layer in a lane, among all those of the lane.
#[derive(Clone)]
struct Lane {
    own: Arc<Jobs>,
    all: Arc<Jobs>,
}

impl Lane {
    /// One job at a time, so that a layer whose work does not stop takes one
    /// thread of the lane, and leaves the others theirs.
    fn of_one_layer(all: &Arc<Jobs>) -> Self {
        Self {
            own: Jobs::new(1),
            all: Arc::clone(all),
        }
    }
}

/// The jobs of every layer of a filter.
pub(crate) struct AllJobs {
    short: Arc<Jobs>,
    long: Arc<Jobs>,
}

impl AllJobs {
    pub(crate) fn new() -> Self {
        Self {
            short: Jobs::new(SPAM_COMPUTE_AT_ONCE),
            long: Jobs::new(SPAM_LONG_COMPUTE_AT_ONCE),
        }
    }

    pub(crate) fn of_one_layer(&self) -> LayerJobs {
        LayerJobs {
            short: Lane::of_one_layer(&self.short),
            long: Lane::of_one_layer(&self.long),
        }
    }
}

/// The jobs of one layer.
#[derive(Clone)]
pub(crate) struct LayerJobs {
    short: Lane,
    long: Lane,
}

impl LayerJobs {
    /// Whether work of the layer that did not even look at its budget goes on,
    /// and nobody waits for it.
    pub(crate) fn is_held(&self) -> bool {
        self.short.own.are_held()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    UnderWay,
    LeftAlone,
    Ended,
}

/// One job, for the thread that runs it and the task that waits for it.
struct Job {
    phase: Mutex<Phase>,
    is_over: Arc<AtomicBool>,
    lane: Lane,
}

impl Job {
    /// Goes on to `next`, and counts the jobs nobody waits for.
    fn pass(&self, next: Phase) {
        let mut phase = lock(&self.phase);
        let counts = [&self.lane.own.left_alone, &self.lane.all.left_alone];
        match (*phase, next) {
            (Phase::UnderWay, Phase::LeftAlone) => {
                self.is_over.store(true, Ordering::Relaxed);
                for count in counts {
                    count.send_modify(|count| *count += 1);
                }
            }
            (Phase::LeftAlone, Phase::Ended) => {
                for count in counts {
                    count.send_modify(|count| *count -= 1);
                }
            }
            (Phase::Ended, _) => return,
            _ => {}
        }
        *phase = next;
    }
}

/// Held by the thread: the job ends with it, a panic included.
struct Running(Arc<Job>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.pass(Phase::Ended);
    }
}

/// Held by the task.
struct Waiting(Arc<Job>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.pass(Phase::LeftAlone);
    }
}

/// What is left of the time of a layer. It does not go by while its work waits
/// for a turn or a thread, and none of it runs.
struct Clocked {
    left: Duration,
    /// Until when its work may wait.
    may_wait_until: Instant,
    /// When nobody waits for its answer any more, whatever is left.
    end: Instant,
    /// Since when `left` goes by; none while it does not.
    since: Option<Instant>,
    waiting: usize,
    working: usize,
    is_given_up: bool,
    jobs: Vec<Weak<Job>>,
}

impl Clocked {
    fn count(&mut self, change: impl FnOnce(&mut Self)) {
        change(self);
        let runs = self.waiting == 0 || self.working > 0;
        match (self.since, runs) {
            (Some(since), false) => {
                self.left = self.left.saturating_sub(now() - since);
                self.since = None;
            }
            (None, true) => self.since = Some(now()),
            _ => {}
        }
    }
}

/// One question to a layer.
struct Question {
    clocked: Mutex<Clocked>,
    /// Told when the time stops or goes on.
    changed: Arc<Notify>,
}

impl Question {
    fn count(&self, change: impl FnOnce(&mut Clocked)) {
        lock(&self.clocked).count(change);
        self.changed.notify_one();
    }
}

/// Counted as waiting, until this is dropped.
pub(crate) struct ForATurn<'a>(&'a Question);

impl<'a> ForATurn<'a> {
    fn new(question: &'a Question) -> Self {
        question.count(|clocked| clocked.waiting += 1);
        Self(question)
    }
}

impl Drop for ForATurn<'_> {
    fn drop(&mut self) {
        self.0.count(|clocked| clocked.waiting -= 1);
    }
}

/// Counted as working, until this is dropped.
struct AtWork<'a>(&'a Question);

impl<'a> AtWork<'a> {
    fn new(question: &'a Question) -> Self {
        question.count(|clocked| clocked.working += 1);
        Self(question)
    }
}

impl Drop for AtWork<'_> {
    fn drop(&mut self) {
        self.0.count(|clocked| clocked.working -= 1);
    }
}

/// Runs the work of one layer on the blocking pool, for one message.
#[derive(Clone)]
pub struct Compute {
    pool: Blocking,
    lender: Arc<dyn Lender>,
    jobs: LayerJobs,
    question: Arc<Question>,
}

impl Compute {
    /// For a layer that has `time`, may wait for a thread until
    /// `may_wait_until` and ends at `end` at the latest. `changed` is told when
    /// that time stops or goes on.
    pub(crate) fn new(
        pool: Blocking,
        lender: Arc<dyn Lender>,
        jobs: LayerJobs,
        time: Duration,
        (may_wait_until, end): (Instant, Instant),
        changed: Arc<Notify>,
    ) -> Self {
        let clocked = Clocked {
            left: time,
            may_wait_until,
            end,
            since: Some(now()),
            waiting: 0,
            working: 0,
            is_given_up: false,
            jobs: Vec::new(),
        };
        Self {
            pool,
            lender,
            jobs,
            question: Arc::new(Question {
                clocked: Mutex::new(clocked),
                changed,
            }),
        }
    }

    /// When the layer is given up, as things stand.
    pub(crate) fn until(&self) -> Instant {
        let clocked = lock(&self.question.clocked);
        let of_work = clocked.since.map(|since| since + clocked.left);
        of_work.unwrap_or(clocked.may_wait_until).min(clocked.end)
    }

    /// Nobody waits for the layer any more. Once this returns, what goes on of
    /// its work is counted.
    pub(crate) fn give_up(&self) {
        let jobs = {
            let mut clocked = lock(&self.question.clocked);
            clocked.is_given_up = true;
            std::mem::take(&mut clocked.jobs)
        };
        for job in jobs.iter().filter_map(Weak::upgrade) {
            job.pass(Phase::LeftAlone);
        }
    }

    /// Counts the layer as waiting until the answer is dropped, for work of
    /// another layer: its time goes by only while work of its own runs.
    pub(crate) fn waits(&self) -> ForATurn<'_> {
        ForATurn::new(&self.question)
    }

    /// `bytes` of memory beside that of the message, or none when there are not
    /// as many now: a layer never waits for memory while it holds some. It is
    /// counted among the memory of the messages until [`Borrowed`] is dropped,
    /// whatever becomes of the layer.
    pub fn borrow(&self, bytes: usize) -> Option<Borrowed> {
        self.lender.lend(bytes)
    }

    /// What `work` gives, which runs on a thread where it may take the time of
    /// its layer. It has what it needs with it, and calls [`Budget::step`] as
    /// it goes: work that does not costs its layer every message until it
    /// ends.
    ///
    /// Few run at once, and the time of the layer goes by only once its work
    /// has started. Work that takes long is stopped once and called again, where
    /// it keeps no short work waiting, so it changes nothing outside of itself
    /// before its end.
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use tabellarius_spam::{Cause, Compute, Mail};
    ///
    /// async fn capitals(mail: Arc<Mail>, compute: &Compute) -> Result<usize, Cause> {
    ///     compute
    ///         .run(move |budget| {
    ///             let mut capitals = 0;
    ///             for bytes in mail.bytes().chunks(4096) {
    ///                 budget.step()?;
    ///                 capitals += bytes.iter().filter(|byte| byte.is_ascii_uppercase()).count();
    ///             }
    ///             Ok(capitals)
    ///         })
    ///         .await
    /// }
    /// ```
    pub async fn run<T, F>(&self, work: F) -> Result<T, Cause>
    where
        T: Send + 'static,
        F: Fn(&Budget) -> Result<T, Stopped> + Send + Sync + 'static,
    {
        let work = Arc::new(work);
        let short = Some(SPAM_SHORT_WORK_TIME);
        if let Some(done) = self
            .start(&self.jobs.short, Arc::clone(&work), short)
            .await?
        {
            return Ok(done);
        }
        let done = self.start(&self.jobs.long, work, None).await?;
        done.ok_or(Cause::Late)
    }

    /// What `work` gives in `lane`, or none when it had to stop, after `most`
    /// at the latest.
    async fn start<T, F>(
        &self,
        lane: &Lane,
        work: Arc<F>,
        most: Option<Duration>,
    ) -> Result<Option<T>, Cause>
    where
        T: Send + 'static,
        F: Fn(&Budget) -> Result<T, Stopped> + Send + Sync + 'static,
    {
        let waits = ForATurn::new(&self.question);
        // Its own turn first: one that waits here takes no turn of the others.
        let turns = (lane.own.turn().await?, lane.all.turn().await?);
        let is_over = Arc::new(AtomicBool::new(false));
        let job = Arc::new(Job {
            phase: Mutex::new(Phase::UnderWay),
            is_over: Arc::clone(&is_over),
            lane: lane.clone(),
        });
        let running = Running(Arc::clone(&job));
        {
            let mut clocked = lock(&self.question.clocked);
            if clocked.is_given_up {
                return Err(Cause::Late);
            }
            clocked.jobs.retain(|job| job.strong_count() > 0);
            clocked.jobs.push(Arc::downgrade(&job));
        }
        let waiting = Waiting(job);
        let (begins, begun) = oneshot::channel();
        let budget = Budget {
            is_over: Arc::clone(&is_over),
        };
        let done = self.pool.run(move || {
            // Nobody hears it when the layer was given up.
            let _ = begins.send(());
            // It may have waited for a thread longer than its time.
            let done = budget.step().and_then(|()| work(&budget));
            drop(work);
            // The turns go once the job is counted as ended.
            drop(running);
            drop(turns);
            done
        });
        let timing = async {
            // It fails when the pool takes no job: `done` says so.
            let begun = begun.await;
            let _at_work = begun.is_ok().then(|| AtWork::new(&self.question));
            drop(waits);
            if let Some(most) = most {
                sleep(most).await;
                is_over.store(true, Ordering::Relaxed);
            }
            std::future::pending::<()>().await;
        };
        let done = tokio::select! {
            biased;
            done = done => done,
            () = timing => return Err(Cause::Late),
        };
        drop(waiting);
        match done {
            Ok(done) => Ok(done.ok()),
            Err(StoreError::BlockingJobPanicked) => Err(Cause::Panicked),
            Err(_) => Err(Cause::Unavailable),
        }
    }
}
