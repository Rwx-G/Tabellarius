//! The work of the layers on the bytes of a message, the time they have for it
//! and the memory they borrow.
//!
//! Work that goes on for long must not keep that of the next message waiting,
//! and nobody can tell beforehand which will. So all work starts in a short
//! lane, where it has [`SPAM_SHORT_WORK_TIME`]. What needs more starts again in
//! the long one, with the other long work. In both, the clients whose messages
//! are judged have their turns one after the other ([`crate::turns`]).
//!
//! Work that does not stop when it is told keeps its thread for ever. Once nobody
//! waited for it for long enough it counts as lost, and another job has its place:
//! that is so for [`SPAM_THREADS_LOST_MAX`] of them, and the next ones keep theirs.

use std::future::poll_fn;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tabellarius_store::Blocking;
use tabellarius_types::limits::{
    SPAM_COMPUTE_AT_ONCE, SPAM_LONG_COMPUTE_AT_ONCE, SPAM_SHORT_WORK_TIME, SPAM_THREADS_LOST_MAX,
};
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::{Instant, sleep, sleep_until};

use crate::findings::Cause;
use crate::turns::{Client, Turn, Turns};

/// The work has to stop: its time is over, or nobody waits for it any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the time of this work is over")]
pub struct Stopped;

/// Tells work on a blocking thread when to stop. A thread cannot be stopped
/// from outside.
pub struct Budget {
    is_over: Arc<AtomicBool>,
    /// Whether work that stops is not started again for its layer.
    is_last: bool,
    /// How often it was asked.
    #[cfg(test)]
    pub(crate) asked: Arc<AtomicUsize>,
}

impl Budget {
    /// One that is over, or not.
    #[cfg(test)]
    pub(crate) fn that_is(is_over: bool) -> Self {
        Self {
            is_over: Arc::new(AtomicBool::new(is_over)),
            is_last: true,
            asked: Arc::default(),
        }
    }

    /// Whether the work has all the time there is for it, and is not started again
    /// when it stops.
    pub(crate) fn is_last(&self) -> bool {
        self.is_last
    }

    /// Fails once the work has to stop. Every loop over a message calls it, once
    /// every few kilobytes at least: it costs one read of the memory.
    pub fn step(&self) -> Result<(), Stopped> {
        #[cfg(test)]
        self.asked.fetch_add(1, Ordering::Relaxed);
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

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn now() -> Instant {
    sleep(Duration::ZERO).deadline()
}

/// The threads that work which never ends keeps, among all those of a filter.
struct LostThreads {
    count: AtomicUsize,
    most: usize,
}

impl LostThreads {
    /// Counts one more, unless there are as many as may be.
    fn lose(&self) -> bool {
        let more = |count| (count < self.most).then_some(count + 1);
        let counted = self
            .count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, more);
        counted.is_ok()
    }

    fn is_found(&self) {
        self.count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A job that goes on and that nobody waits for.
struct LeftAlone {
    since: Instant,
    job: Weak<Job>,
}

/// The jobs of a lane: those of one layer, or those of all of them.
struct Jobs {
    turns: Arc<Turns>,
    /// How many may run at once.
    at_once: usize,
    /// How long one goes on that nobody waits for before it counts as one that never
    /// ends.
    held_after: Duration,
    /// Those that nobody waits for, but for the ones that are lost.
    left_alone: watch::Sender<Vec<LeftAlone>>,
    /// Those that are lost.
    lost: AtomicUsize,
}

impl Jobs {
    fn new(at_once: usize, held_after: Duration) -> Arc<Self> {
        Arc::new(Self {
            turns: Turns::new(at_once),
            at_once,
            held_after,
            left_alone: watch::Sender::new(Vec::new()),
            lost: AtomicUsize::new(0),
        })
    }

    /// Counts work that never ends as lost, as far as it may be: its place is free for
    /// other work then.
    fn take_places_back(&self) {
        let now = now();
        let overdue: Vec<_> = {
            let left_alone = self.left_alone.borrow();
            let overdue = left_alone.iter();
            let overdue = overdue.filter(|alone| alone.since + self.held_after <= now);
            overdue.filter_map(|alone| alone.job.upgrade()).collect()
        };
        for job in overdue {
            job.is_lost();
        }
    }

    /// Whether work that never ends has every turn. Work that was left alone a moment
    /// ago only is late: whoever sent it could have the others judged without a layer.
    fn are_held(&self) -> bool {
        self.take_places_back();
        let now = now();
        let left_alone = self.left_alone.borrow();
        let overdue = left_alone.iter();
        let overdue = overdue.filter(|alone| alone.since + self.held_after <= now);
        overdue.count() >= self.at_once
    }

    /// Whether work never ends in this lane, wherever its place went.
    fn never_end(&self) -> bool {
        self.are_held() || self.lost.load(Ordering::SeqCst) > 0
    }

    /// A turn for `client`, or none once work that never ends has every one.
    async fn turn(&self, client: Client) -> Result<Turn, Cause> {
        let mut left_alone = self.left_alone.subscribe();
        let mut turn = pin!(self.turns.turn(client));
        loop {
            left_alone.mark_unchanged();
            if self.are_held() {
                return Err(Cause::Held);
            }
            // When the next one counts as one that never ends.
            let next = {
                let now = now();
                let left_alone = self.left_alone.borrow();
                let ends = left_alone.iter().map(|alone| alone.since + self.held_after);
                ends.filter(|end| *end > now).min()
            };
            let overdue = async {
                match next {
                    Some(next) => sleep_until(next).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = overdue => {}
                turn = &mut turn => return Ok(turn),
                // The jobs outlive this.
                _ = left_alone.changed() => {}
            }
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
            own: Jobs::new(1, all.held_after),
            all: Arc::clone(all),
        }
    }
}

/// The jobs of every layer of a filter.
pub(crate) struct AllJobs {
    short: Arc<Jobs>,
    long: Arc<Jobs>,
    lost: Arc<LostThreads>,
}

impl AllJobs {
    /// Work nobody waits for counts as work that never ends once that is so for
    /// `held_after`.
    pub(crate) fn new(held_after: Duration) -> Self {
        Self::losing(SPAM_THREADS_LOST_MAX, held_after)
    }

    /// The same, of which `most` threads may be lost.
    pub(crate) fn losing(most: usize, held_after: Duration) -> Self {
        Self {
            short: Jobs::new(SPAM_COMPUTE_AT_ONCE, held_after),
            long: Jobs::new(SPAM_LONG_COMPUTE_AT_ONCE, held_after),
            lost: Arc::new(LostThreads {
                count: AtomicUsize::new(0),
                most,
            }),
        }
    }

    pub(crate) fn of_one_layer(&self) -> LayerJobs {
        LayerJobs {
            short: Lane::of_one_layer(&self.short),
            long: Lane::of_one_layer(&self.long),
            lost: Arc::clone(&self.lost),
            is_missed: Arc::default(),
            panics: Arc::default(),
        }
    }
}

/// The jobs of one layer.
#[derive(Clone)]
pub(crate) struct LayerJobs {
    short: Lane,
    long: Lane,
    lost: Arc<LostThreads>,
    /// Whether a message was judged without the layer since a lane is held.
    is_missed: Arc<AtomicBool>,
    /// How often the code of the layer failed.
    panics: Arc<AtomicU64>,
}

impl LayerJobs {
    /// Whether work of the layer never ends, in either lane.
    pub(crate) fn never_end(&self) -> bool {
        let own = [&self.short.own, &self.long.own];
        own.into_iter().any(|jobs| jobs.never_end())
    }

    /// Notes that there was no thread for the layer, and never will be.
    pub(crate) fn are_missed(&self) {
        self.is_missed.store(true, Ordering::SeqCst);
    }

    /// Notes that the code of the layer failed, on a thread or off it.
    pub(crate) fn panicked(&self) {
        self.panics.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn panics(&self) -> u64 {
        self.panics.load(Ordering::Relaxed)
    }

    /// Whether messages are judged without the layer, for work that never ends has every
    /// thread it could have: that of any layer. One that needs the long lane for a few
    /// messages is missed for those.
    pub(crate) fn are_held(&self) -> bool {
        if self.short.own.are_held() || self.long.own.are_held() {
            return true;
        }
        let is_held = self.short.all.are_held() || self.long.all.are_held();
        if !is_held {
            self.is_missed.store(false, Ordering::SeqCst);
        }
        is_held && self.is_missed.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    UnderWay,
    /// Nobody waits for it.
    LeftAlone,
    /// Its place is that of another one.
    Lost,
    Ended,
}

/// One job, for the thread that runs it and the task that waits for it.
struct Job {
    phase: Mutex<Phase>,
    is_over: Arc<AtomicBool>,
    lane: Lane,
    lost: Arc<LostThreads>,
    /// Its place in each lane, until it has none any more.
    turns: Mutex<Option<(Turn, Turn)>>,
}

impl Job {
    /// Nobody waits for it any more.
    fn is_left_alone(self: &Arc<Self>) {
        let mut phase = lock(&self.phase);
        if *phase == Phase::UnderWay {
            self.is_over.store(true, Ordering::Relaxed);
            let since = now();
            for jobs in self.lanes() {
                let job = Arc::downgrade(self);
                jobs.left_alone
                    .send_modify(|left_alone| left_alone.push(LeftAlone { since, job }));
            }
            *phase = Phase::LeftAlone;
        }
    }

    /// It never ends. Its place goes to other work, if one more thread may be lost.
    fn is_lost(&self) {
        let mut phase = lock(&self.phase);
        if *phase != Phase::LeftAlone || !self.lost.lose() {
            return;
        }
        *phase = Phase::Lost;
        for jobs in self.lanes() {
            jobs.lost.fetch_add(1, Ordering::SeqCst);
        }
        self.counts_no_more();
        drop(phase);
        self.gives_its_place();
    }

    fn ends(&self) {
        let mut phase = lock(&self.phase);
        match *phase {
            Phase::LeftAlone => self.counts_no_more(),
            Phase::Lost => {
                for jobs in self.lanes() {
                    jobs.lost.fetch_sub(1, Ordering::SeqCst);
                }
                self.lost.is_found();
            }
            Phase::UnderWay | Phase::Ended => {}
        }
        *phase = Phase::Ended;
        drop(phase);
        // Once it is counted as ended.
        self.gives_its_place();
    }

    fn lanes(&self) -> [&Jobs; 2] {
        [&self.lane.own, &self.lane.all]
    }

    /// It is none of those that go on alone.
    fn counts_no_more(&self) {
        for jobs in self.lanes() {
            jobs.left_alone.send_modify(|left_alone| {
                left_alone.retain(|alone| !std::ptr::eq(alone.job.as_ptr(), self));
            });
        }
    }

    fn gives_its_place(&self) {
        let turns = lock(&self.turns).take();
        drop(turns);
    }
}

/// Held by the thread: the job ends with it, a panic included.
struct Running(Arc<Job>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.ends();
    }
}

/// Held by the task.
struct Waiting(Arc<Job>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.is_left_alone();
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

/// Whether a task that asks something for a layer panicked. The layer is judged by what it
/// found all the same: whoever counts its failures takes this one from here.
#[derive(Clone, Default)]
pub(crate) struct SidePanic(Arc<AtomicBool>);

impl SidePanic {
    pub(crate) fn note(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether there was one since it was last asked.
    pub(crate) fn take(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }

    /// Does `work`, whose panic is noted before anybody sees its task end.
    pub(crate) async fn watch<T>(self, work: impl Future<Output = T>) -> T {
        let mut work = pin!(work);
        let watched = poll_fn(|context| {
            let polled = catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(context)));
            polled.unwrap_or_else(|panic| {
                self.note();
                resume_unwind(panic)
            })
        });
        watched.await
    }
}

/// Runs the work of one layer on the blocking pool, for one message.
#[derive(Clone)]
pub struct Compute {
    pool: Blocking,
    lender: Arc<dyn Lender>,
    jobs: LayerJobs,
    client: Client,
    question: Arc<Question>,
    side_panic: SidePanic,
}

impl Compute {
    /// For a layer that judges a message of `client`, has `time`, may wait for a thread until
    /// `may_wait_until` and ends at `end` at the latest. `changed` is told when
    /// that time stops or goes on.
    pub(crate) fn new(
        pool: Blocking,
        lender: Arc<dyn Lender>,
        (jobs, client): (LayerJobs, Client),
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
            client,
            question: Arc::new(Question {
                clocked: Mutex::new(clocked),
                changed,
            }),
            side_panic: SidePanic::default(),
        }
    }

    /// Where a panic of what the layer has done in other tasks is noted.
    pub(crate) fn side_panic(&self) -> &SidePanic {
        &self.side_panic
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
            job.is_left_alone();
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
        let turns = (
            lane.own.turn(self.client).await?,
            lane.all.turn(self.client).await?,
        );
        let is_over = Arc::new(AtomicBool::new(false));
        let job = Arc::new(Job {
            phase: Mutex::new(Phase::UnderWay),
            is_over: Arc::clone(&is_over),
            lane: lane.clone(),
            lost: Arc::clone(&self.jobs.lost),
            turns: Mutex::new(Some(turns)),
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
            is_last: most.is_none(),
            #[cfg(test)]
            asked: Arc::default(),
        };
        let done = self.pool.run(move || {
            // Nobody hears it when the layer was given up.
            let _ = begins.send(());
            // It may have waited for a thread longer than its time.
            let done = budget.step().and_then(|()| work(&budget));
            drop(work);
            drop(running);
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
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::time::timeout;

    const HELD_AFTER: Duration = Duration::from_secs(30);

    /// A job under way in the short lane, for a layer of its own.
    async fn job(all: &AllJobs) -> Arc<Job> {
        let of_layer = all.of_one_layer();
        job_in(&of_layer, of_layer.short.clone()).await
    }

    /// One in this `lane` of a layer.
    async fn job_in(of_layer: &LayerJobs, lane: Lane) -> Arc<Job> {
        let client = Client::default();
        let own = lane.own.turn(client).await.expect("a turn");
        let shared = lane.all.turn(client).await.expect("a turn");
        Arc::new(Job {
            phase: Mutex::new(Phase::UnderWay),
            is_over: Arc::default(),
            lane,
            lost: Arc::clone(&of_layer.lost),
            turns: Mutex::new(Some((own, shared))),
        })
    }

    /// Has every place of the short lane go to work that never ends, one of each layer
    /// and ten seconds apart. Gives them, and what the next one gets, with the time.
    async fn after_all_were_left(most: usize) -> (AllJobs, Vec<Arc<Job>>, Option<Cause>, Duration) {
        let all = AllJobs::losing(most, HELD_AFTER);
        let mut jobs = Vec::new();
        for _ in 0..SPAM_COMPUTE_AT_ONCE {
            jobs.push(job(&all).await);
        }
        let began = now();
        for job in &jobs {
            job.is_left_alone();
            tokio::time::advance(Duration::from_secs(10)).await;
        }
        let turn = timeout(10 * HELD_AFTER, all.short.turn(Client::default()));
        let turn = turn.await.expect("it waits for ever");
        (all, jobs, turn.err(), now() - began)
    }

    /// A lane is held once the last of its places is, not the first.
    #[tokio::test(start_paused = true)]
    async fn a_lane_is_held_once_the_last_work_counts_as_endless() {
        let (all, jobs, cause, after) = after_all_were_left(0).await;
        assert_eq!(cause, Some(Cause::Held));
        let last = Duration::from_secs(10 * (SPAM_COMPUTE_AT_ONCE as u64 - 1));
        assert_eq!(after, last + HELD_AFTER);
        jobs[0].ends();
        assert!(!all.short.are_held());
        assert!(all.short.turn(Client::default()).await.is_ok());
    }

    /// A layer whose own places are gone is held, whoever has the others. One that shares
    /// a lane that is held is so only when a message was judged without it.
    #[tokio::test(start_paused = true)]
    async fn a_layer_is_held_by_its_own_work_or_when_it_is_missed() {
        for in_the_long_lane in [false, true] {
            let all = AllJobs::losing(0, HELD_AFTER);
            let (layer, other) = (all.of_one_layer(), all.of_one_layer());
            let lane = |of: &LayerJobs| match in_the_long_lane {
                true => of.long.clone(),
                false => of.short.clone(),
            };
            let own = job_in(&layer, lane(&layer)).await;
            own.is_left_alone();
            assert!(!layer.are_held());
            tokio::time::advance(HELD_AFTER).await;
            assert!(layer.are_held() && layer.never_end());
            assert!(!other.are_held() && !other.never_end());
            own.ends();
            assert!(!layer.are_held() && !layer.never_end());
        }
        let (all, jobs, ..) = after_all_were_left(0).await;
        let layer = all.of_one_layer();
        assert!(all.short.are_held() && !layer.are_held());
        layer.are_missed();
        assert!(layer.are_held() && !layer.never_end());
        for job in jobs {
            job.ends();
        }
        // It is forgotten with that.
        assert!(!layer.are_held() && !layer.is_missed.load(Ordering::SeqCst));
    }

    /// Work somebody waits for is never lost, nor more of it than may be.
    #[tokio::test(start_paused = true)]
    async fn only_work_left_alone_is_lost() {
        for (most, is_left_alone, is_lost) in [(1, false, false), (0, true, false), (1, true, true)]
        {
            let all = AllJobs::losing(most, HELD_AFTER);
            let job = job(&all).await;
            if is_left_alone {
                job.is_left_alone();
            }
            job.is_lost();
            assert_eq!(*lock(&job.phase) == Phase::Lost, is_lost);
            let count = usize::from(is_lost);
            assert_eq!(all.lost.count.load(Ordering::SeqCst), count);
            assert_eq!(lock(&job.turns).is_none(), is_lost);
        }
    }

    /// The first one that counts as lost gives its place to who waits, at once, and only
    /// as many as may be.
    #[tokio::test(start_paused = true)]
    async fn the_first_lost_job_gives_its_place() {
        let (all, jobs, cause, after) = after_all_were_left(1).await;
        assert_eq!((cause, after), (None, HELD_AFTER));
        assert!(all.short.never_end() && !all.short.are_held());
        tokio::time::advance(HELD_AFTER).await;
        assert!(!all.short.are_held());
        assert_eq!(all.lost.count.load(Ordering::SeqCst), 1);
        assert_eq!(
            all.short.left_alone.borrow().len(),
            SPAM_COMPUTE_AT_ONCE - 1
        );
        for job in jobs {
            job.ends();
            // Once is enough.
            job.ends();
        }
        assert!(!all.short.never_end());
        assert_eq!(all.lost.count.load(Ordering::SeqCst), 0);
    }
}
