//! The torn-tail rule: which WAL frame that fails to open while the
//! wal-index is rebuilt may end the WAL instead of failing the read. It
//! refines the rule of spike S2 (see the story 1.9 Spec Change Log). Pure,
//! so Miri runs its tests.

use std::fmt;

/// Why a sealed page did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenFailure {
    /// The page did not authenticate: wrong key, wrong slot, damaged bytes,
    /// or, for a WAL page, a frame header changed on disk.
    Authentication,
    /// The reserved bytes are all zero: the page area was never written.
    Unwritten,
    /// The format byte is not one this build reads.
    UnknownFormat(u8),
    /// The page names a DEK generation the database was not opened with.
    UnknownGeneration(u32),
    /// The page names a DEK generation retired from this database.
    RetiredGeneration(u32),
}

impl OpenFailure {
    /// Whether this failure is what a torn or never finished write leaves:
    /// a page that does not authenticate, or one never written. A format or
    /// generation this database does not know is always an error, so a
    /// missing generation never discards a frame.
    pub fn may_be_torn(self) -> bool {
        matches!(self, OpenFailure::Authentication | OpenFailure::Unwritten)
    }
}

impl fmt::Display for OpenFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenFailure::Authentication => formatter.write_str("the page does not authenticate"),
            OpenFailure::Unwritten => formatter.write_str("the page was never sealed"),
            OpenFailure::UnknownFormat(format) => write!(formatter, "unknown page format {format}"),
            OpenFailure::UnknownGeneration(generation) => {
                write!(formatter, "unknown DEK generation {generation}")
            }
            OpenFailure::RetiredGeneration(generation) => {
                write!(formatter, "retired DEK generation {generation}")
            }
        }
    }
}

/// What a frame of the WAL being recovered turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// The frame belongs to this WAL (its salts are the WAL header's) and
    /// its page opens; `commit` when it ends a transaction.
    Opens {
        /// Whether the frame is a commit frame.
        commit: bool,
    },
    /// The frame does not open, or belongs to an earlier WAL.
    Fails,
}

/// Whether frame `frame` of a WAL holding `frames_in_file` complete
/// frames, whose page failed with `failure` during recovery, is a torn
/// tail that recovery may drop. `probe(index)` says what frame `index` is.
///
/// Databases run with `synchronous = FULL`: SQLite syncs the WAL after
/// each commit frame and writes nothing after it before the sync returns.
/// So a frame that opens after a commit frame that opens proves that
/// commit, and every frame before it, reached the disk: a failing frame
/// before them is damage. Short of that proof the failure is what a power
/// cut leaves (the frames of the last transaction reach the disk in any
/// order, its commit frame included), and SQLite ends the WAL at the last
/// commit before the failing frame. A torn tail needs both:
///
/// - a failure that a torn write can leave ([`OpenFailure::may_be_torn`]);
/// - no frame that opens after a later commit frame that opens.
///
/// Frames of an earlier WAL left beyond the end (SQLite reuses the file)
/// carry other salts, so they probe as [`Probe::Fails`].
pub fn is_torn_tail<E>(
    failure: OpenFailure,
    frame: u64,
    frames_in_file: u64,
    mut probe: impl FnMut(u64) -> Result<Probe, E>,
) -> Result<bool, E> {
    if !failure.may_be_torn() {
        return Ok(false);
    }
    let mut synced_commit = false;
    for later in frame + 1..frames_in_file {
        if let Probe::Opens { commit } = probe(later)? {
            if synced_commit {
                return Ok(false);
            }
            synced_commit = commit;
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    const OPENS: Probe = Probe::Opens { commit: false };
    const COMMIT: Probe = Probe::Opens { commit: true };
    const FAILS: Probe = Probe::Fails;

    fn decide(failure: OpenFailure, frame: u64, frames: &[Probe]) -> bool {
        let result: Result<bool, Infallible> =
            is_torn_tail(failure, frame, frames.len() as u64, |index| {
                Ok(frames[index as usize])
            });
        match result {
            Ok(torn) => torn,
            Err(never) => match never {},
        }
    }

    #[test]
    fn a_final_frame_that_fails_is_torn() {
        assert!(decide(
            OpenFailure::Authentication,
            2,
            &[COMMIT, COMMIT, FAILS]
        ));
        assert!(decide(OpenFailure::Unwritten, 2, &[COMMIT, COMMIT, FAILS]));
    }

    #[test]
    fn a_failing_first_frame_is_torn_like_any_other() {
        assert!(decide(OpenFailure::Authentication, 0, &[FAILS]));
        assert!(decide(OpenFailure::Unwritten, 0, &[FAILS, OPENS, COMMIT]));
    }

    #[test]
    fn later_frames_of_an_unfinished_transaction_prove_nothing() {
        assert!(decide(
            OpenFailure::Authentication,
            1,
            &[COMMIT, FAILS, OPENS, OPENS]
        ));
    }

    #[test]
    fn the_commit_frame_of_the_same_transaction_proves_nothing_alone() {
        assert!(decide(
            OpenFailure::Authentication,
            1,
            &[COMMIT, FAILS, OPENS, COMMIT]
        ));
        assert!(decide(
            OpenFailure::Authentication,
            1,
            &[COMMIT, FAILS, COMMIT, FAILS]
        ));
    }

    #[test]
    fn a_frame_that_opens_after_a_later_commit_proves_damage() {
        assert!(!decide(
            OpenFailure::Authentication,
            1,
            &[COMMIT, FAILS, COMMIT, OPENS]
        ));
        assert!(!decide(
            OpenFailure::Unwritten,
            0,
            &[FAILS, OPENS, COMMIT, FAILS, COMMIT]
        ));
    }

    #[test]
    fn an_unknown_format_or_generation_is_never_torn() {
        for failure in [
            OpenFailure::UnknownFormat(7),
            OpenFailure::UnknownGeneration(3),
            OpenFailure::RetiredGeneration(1),
        ] {
            assert!(!failure.may_be_torn());
            assert!(!decide(failure, 2, &[COMMIT, COMMIT, FAILS]), "{failure:?}");
        }
    }

    #[test]
    fn an_error_while_probing_frames_is_returned() {
        let result = is_torn_tail(OpenFailure::Authentication, 1, 3, |index| {
            if index == 2 {
                Err("read failed")
            } else {
                Ok(COMMIT)
            }
        });
        assert_eq!(result, Err("read failed"));
    }
}
