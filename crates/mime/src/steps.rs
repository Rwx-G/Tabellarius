//! What is done for a page beyond its size, counted.

/// How many steps are taken between two questions: well under a millisecond of work.
const BETWEEN_LOOKS: usize = 16 * 1024;

/// The steps taken so far, each some nanoseconds of work, up to the most there may be.
/// It asks whether to go on as they are taken, so that whoever counts them is stopped
/// in time, wherever it is.
pub(crate) struct Steps<'g> {
    taken: usize,
    most: usize,
    /// When it is asked next.
    next_look: usize,
    is_stopped: bool,
    go_on: &'g mut dyn FnMut() -> bool,
}

impl<'g> Steps<'g> {
    pub(crate) fn new(most: usize, go_on: &'g mut dyn FnMut() -> bool) -> Self {
        Self {
            taken: 0,
            most,
            next_look: BETWEEN_LOOKS,
            is_stopped: false,
            go_on,
        }
    }

    pub(crate) fn take(&mut self, count: usize) {
        self.taken = self.taken.saturating_add(count);
        if self.taken >= self.next_look {
            self.goes_on();
        }
    }

    /// Asks whether to go on, whatever was taken.
    pub(crate) fn goes_on(&mut self) -> bool {
        self.next_look = self.taken.saturating_add(BETWEEN_LOOKS);
        self.is_stopped = self.is_stopped || !(self.go_on)();
        !self.is_stopped
    }

    /// Whether nobody waits for the work any more.
    pub(crate) fn is_stopped(&self) -> bool {
        self.is_stopped
    }

    /// Whether no more is to be done: all there may be was taken, or it was stopped.
    pub(crate) fn is_over(&self) -> bool {
        self.is_stopped || self.taken >= self.most
    }

    #[cfg(test)]
    pub(crate) fn taken(&self) -> usize {
        self.taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_asked_as_steps_are_taken() {
        let mut asked = 0;
        let mut go_on = || {
            asked += 1;
            asked < 3
        };
        let mut steps = Steps::new(usize::MAX, &mut go_on);
        for _ in 0..2 * BETWEEN_LOOKS {
            steps.take(1);
        }
        assert!(!steps.is_over());
        steps.take(BETWEEN_LOOKS);
        assert!(steps.is_stopped() && steps.is_over());
        // It is not asked again.
        assert!(!steps.goes_on());
        assert_eq!(asked, 3);
        let mut go_on = || true;
        let mut steps = Steps::new(2, &mut go_on);
        steps.take(2);
        assert!(steps.is_over() && !steps.is_stopped());
    }
}
