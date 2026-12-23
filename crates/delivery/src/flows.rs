//! The records that wait for their turn to be fanned out: two bounded lines
//! in front of `queue.db`, which has them all.

use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tabellarius_queue::InboundId;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::FAN_OUTS_QUEUED_MAX;
use tokio::sync::{Notify, Semaphore};

use crate::causes::Cause;

/// Where a record waits. Each line has workers that prefer it, so neither
/// holds the other back for longer than a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Line {
    /// Those just accepted, until an account does not take its copy.
    New,
    /// The others: those tried before, and those found in `queue.db`.
    Again,
}

/// A record being fanned out, between two of its turns.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Flow {
    pub(crate) record: InboundId,
    pub(crate) line: Line,
    /// The last account tried.
    pub(crate) after: Option<AccountId>,
    /// When the flow started, UTC Unix milliseconds, once it was read.
    pub(crate) since_unix_ms: Option<i64>,
    /// Why an account did not get its copy, the last time that happened.
    pub(crate) cause: Option<Cause>,
    /// Why no copy can be made any more.
    pub(crate) loss: Option<Cause>,
}

impl Flow {
    /// Notes that an account did not get its copy, for `cause`: the flow waits
    /// among those tried again from now on, so that an account that holds its
    /// copies up holds no record that was just accepted.
    pub(crate) fn left_out(&mut self, cause: Cause) {
        self.line = Line::Again;
        self.cause = Some(cause);
        if cause.is_loss() {
            self.loss = Some(cause);
        }
    }

    /// Why it stays open once every account was tried: what it lost, for that
    /// is for good, or the last cause met.
    pub(crate) fn left_for(&self) -> Option<Cause> {
        self.loss.or(self.cause)
    }
}

/// What became of a record given to a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Added {
    /// It waits.
    Queued,
    /// It waits already, or has its turn.
    Known,
    /// There is no room for it.
    Full,
}

#[derive(Default)]
struct State {
    new: VecDeque<Flow>,
    again: VecDeque<Flow>,
    /// The records of both lines, and those that have their turn.
    known: HashSet<InboundId>,
    /// Whether a record that was accepted found no room.
    is_behind: bool,
}

impl State {
    fn line(&mut self, line: Line) -> &mut VecDeque<Flow> {
        match line {
            Line::New => &mut self.new,
            Line::Again => &mut self.again,
        }
    }
}

pub(crate) struct Flows {
    state: Mutex<State>,
    /// A permit for each record in the two lines: whoever has one finds a
    /// record there, and none waits while somebody looks for one.
    queued: Semaphore,
    /// There is room for another one in [`Line::Again`].
    freed: Notify,
    /// [`Line::New`] is empty again after a record found no room in it.
    caught_up: Notify,
}

impl Default for Flows {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            queued: Semaphore::new(0),
            freed: Notify::new(),
            caught_up: Notify::new(),
        }
    }
}

impl Flows {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets every record: whoever had a turn is gone.
    pub(crate) fn clear(&self) {
        let mut state = self.state();
        self.queued.forget_permits(usize::MAX);
        *state = State::default();
    }

    /// Puts `record` last in `line`, unless it is there or there is no room.
    fn add(&self, record: InboundId, line: Line) -> Added {
        let mut state = self.state();
        if state.known.contains(&record) {
            return Added::Known;
        }
        if state.line(line).len() >= FAN_OUTS_QUEUED_MAX {
            state.is_behind |= line == Line::New;
            return Added::Full;
        }
        state.known.insert(record);
        state.line(line).push_back(Flow {
            record,
            line,
            after: None,
            since_unix_ms: None,
            cause: None,
            loss: None,
        });
        self.queued.add_permits(1);
        Added::Queued
    }

    /// Adds a record that was just accepted. Without room for it, it is found
    /// by the next pass, which then comes as soon as the line is empty.
    pub(crate) fn add_new(&self, record: InboundId) {
        self.add(record, Line::New);
    }

    /// Adds a record a pass found, once there is room; returns whether it was
    /// not known.
    pub(crate) async fn add_found(&self, record: InboundId) -> bool {
        loop {
            match self.add(record, Line::Again) {
                Added::Queued => return true,
                Added::Known => return false,
                Added::Full => self.freed.notified().await,
            }
        }
    }

    /// The record whose turn it is, once there is one: of the line `prefers`
    /// if one waits there, of the other one if not.
    pub(crate) async fn next(&self, prefers: Line) -> Flow {
        loop {
            // Nothing closes the semaphore.
            if let Ok(permit) = self.queued.acquire().await {
                permit.forget();
            }
            if let Some(flow) = self.take(prefers) {
                return flow;
            }
        }
    }

    fn take(&self, prefers: Line) -> Option<Flow> {
        let other = match prefers {
            Line::New => Line::Again,
            Line::Again => Line::New,
        };
        let mut state = self.state();
        let flow = match state.line(prefers).pop_front() {
            None => state.line(other).pop_front(),
            flow => flow,
        }?;
        match flow.line {
            Line::Again => self.freed.notify_one(),
            Line::New if state.new.is_empty() && std::mem::take(&mut state.is_behind) => {
                self.caught_up.notify_one();
            }
            Line::New => {}
        }
        Some(flow)
    }

    /// Puts `flow` last in its line again: the others have their turn before
    /// it goes on.
    pub(crate) fn put_back(&self, flow: Flow) {
        let line = flow.line;
        self.state().line(line).push_back(flow);
        self.queued.add_permits(1);
    }

    /// Lets go of a record that had its last turn, for now or for good.
    pub(crate) fn forget(&self, record: InboundId) {
        self.state().known.remove(&record);
    }

    /// How many records wait in a line or have their turn.
    pub(crate) fn known(&self) -> usize {
        self.state().known.len()
    }

    /// Waits until [`Line::New`] is empty again, once a record that was
    /// accepted found no room in it. The records of the other line never end
    /// this wait: however many are left open, they are looked for from time
    /// to time.
    pub(crate) async fn caught_up(&self) {
        self.caught_up.notified().await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::num::NonZeroU64;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use tabellarius_types::id::{AllocatedId, QUEUE_BLOB_ID_BYTES, write_id256};

    use super::*;

    /// The id of a record, another one for each number.
    pub(crate) fn record(number: usize) -> InboundId {
        let mut bytes = [0; QUEUE_BLOB_ID_BYTES];
        bytes[..8].copy_from_slice(&(number as u64).to_be_bytes());
        let mut text = String::new();
        write_id256(&bytes, &mut text).expect("written");
        text.parse().expect("an id")
    }

    /// What `future` gives without waiting.
    pub(crate) fn at_once<T>(future: impl Future<Output = T>) -> Option<T> {
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => Some(value),
            Poll::Pending => None,
        }
    }

    #[test]
    fn a_record_that_goes_on_has_its_turn_after_the_others() {
        let flows = Flows::default();
        for number in [1, 2, 1] {
            flows.add_new(record(number));
        }
        let mut first = at_once(flows.next(Line::New)).expect("one waits");
        assert_eq!(first.record, record(1));
        assert_eq!(at_once(flows.add_found(record(1))), Some(false), "its turn");
        let account = AccountId::from_allocated(NonZeroU64::MIN);
        first.after = Some(account);
        flows.put_back(first);
        let second = at_once(flows.next(Line::New)).expect("one");
        assert_eq!(second.record, record(2));
        let again = at_once(flows.next(Line::New)).expect("it goes on");
        assert_eq!((again.record, again.after), (record(1), Some(account)));
        assert_eq!(at_once(flows.next(Line::New)), None);

        flows.forget(record(1));
        assert_eq!(at_once(flows.add_found(record(1))), Some(true));
    }

    #[test]
    fn a_record_with_an_account_left_out_goes_on_in_the_other_line() {
        let flows = Flows::default();
        flows.add_new(record(1));
        let mut flow = at_once(flows.next(Line::New)).expect("one waits");
        assert_eq!(flow.left_for(), None);
        flow.left_out(Cause::BodyMissing);
        flow.left_out(Cause::TooLong);
        assert_eq!(flow.left_for(), Some(Cause::BodyMissing));
        flows.put_back(flow);
        flows.add_new(record(2));
        let next = at_once(flows.next(Line::New)).expect("one waits");
        assert_eq!(next.record, record(2));
        let next = at_once(flows.next(Line::Again)).expect("one waits");
        assert_eq!(next.record, record(1));
    }

    /// However many wait in the other one.
    #[test]
    fn each_line_is_served_by_those_that_prefer_it() {
        let flows = Flows::default();
        for number in 0..3 {
            flows.add_new(record(number));
            assert_eq!(at_once(flows.add_found(record(10 + number))), Some(true));
        }
        let next = |prefers| at_once(flows.next(prefers)).expect("one waits").record;
        for number in 0..2 {
            assert_eq!(next(Line::New), record(number));
            assert_eq!(next(Line::Again), record(10 + number));
        }
        assert_eq!(next(Line::New), record(2));
        assert_eq!(next(Line::New), record(12), "none is left in its own");
        flows.add_new(record(3));
        assert_eq!(next(Line::Again), record(3), "none is left in its own");
    }

    #[test]
    fn a_record_without_room_is_looked_for_once_the_line_is_empty() {
        let flows = Flows::default();
        for number in 0..=FAN_OUTS_QUEUED_MAX {
            flows.add_new(record(number));
        }
        for number in 0..FAN_OUTS_QUEUED_MAX {
            assert_eq!(at_once(flows.caught_up()), None);
            let flow = at_once(flows.next(Line::New)).expect("one waits");
            assert_eq!(flow.record, record(number));
        }
        assert_eq!(at_once(flows.next(Line::New)), None, "it did not go in");
        assert_eq!(at_once(flows.caught_up()), Some(()));
        assert_eq!(at_once(flows.caught_up()), None, "once");
    }

    /// A pass that finds more records than there is room for waits for its
    /// place, and does not call for another pass.
    #[test]
    fn the_records_found_again_take_no_room_from_the_new_ones() {
        let flows = Flows::default();
        for number in 0..FAN_OUTS_QUEUED_MAX {
            assert_eq!(at_once(flows.add_found(record(number))), Some(true));
        }
        let next = record(FAN_OUTS_QUEUED_MAX);
        let mut context = Context::from_waker(Waker::noop());
        let mut added = pin!(flows.add_found(next));
        assert!(added.as_mut().poll(&mut context).is_pending());
        flows.add_new(record(FAN_OUTS_QUEUED_MAX + 1));
        let new = at_once(flows.next(Line::New)).expect("it had room");
        assert_eq!(new.record, record(FAN_OUTS_QUEUED_MAX + 1));
        assert!(added.as_mut().poll(&mut context).is_pending());
        at_once(flows.next(Line::Again)).expect("one waits");
        assert_eq!(added.as_mut().poll(&mut context), Poll::Ready(true));
        while at_once(flows.next(Line::Again)).is_some() {}
        assert_eq!(at_once(flows.caught_up()), None);
    }

    #[test]
    fn nothing_is_left_once_all_is_forgotten() {
        let flows = Flows::default();
        flows.add_new(record(1));
        flows.add_new(record(2));
        let flow = at_once(flows.next(Line::New)).expect("one waits");
        flows.clear();
        assert_eq!(flows.queued.available_permits(), 0);
        assert_eq!(at_once(flows.next(Line::New)), None);
        flows.add_new(flow.record);
        assert_eq!(at_once(flows.next(Line::New)), Some(flow), "not known");
    }

    /// Two that wait for a turn both get one, whichever line it comes from.
    #[test]
    fn nobody_sleeps_while_a_record_waits() {
        let flows = Flows::default();
        let mut context = Context::from_waker(Waker::noop());
        let mut one = pin!(flows.next(Line::New));
        let mut other = pin!(flows.next(Line::Again));
        assert!(one.as_mut().poll(&mut context).is_pending());
        assert!(other.as_mut().poll(&mut context).is_pending());
        flows.add_new(record(1));
        flows.add_new(record(2));
        assert!(one.as_mut().poll(&mut context).is_ready());
        assert!(other.as_mut().poll(&mut context).is_ready());
    }
}
