//! Loops that clear rows in rounds: each looks at what is left and commits for
//! some of it, until nothing is.

use crate::StoreError;

/// Ends a loop whose rounds do nothing. Whoever waits for such a loop, as the
/// maintenance does, would otherwise wait for ever, and the op log would grow.
///
/// Each round tells what it is to clear, such as the key of a row that goes. To
/// find the same again says that the round before did not clear it.
///
/// ```
/// use tabellarius_store::{Rounds, StoreError};
///
/// let mut rounds = Rounds::default();
/// assert!(rounds.begin(1).is_ok() && rounds.begin(2).is_ok());
/// assert!(matches!(rounds.begin(2), Err(StoreError::NothingCleared)));
/// ```
#[derive(Debug)]
pub struct Rounds<T>(Option<T>);

impl<T> Default for Rounds<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T: PartialEq> Rounds<T> {
    /// Begins a round that is to clear `found`.
    pub fn begin(&mut self, found: T) -> Result<(), StoreError> {
        let found = Some(found);
        if self.0 == found {
            return Err(StoreError::NothingCleared);
        }
        self.0 = found;
        Ok(())
    }
}
