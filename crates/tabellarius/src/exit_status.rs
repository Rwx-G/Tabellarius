//! The exit statuses of the program, and which one a store failure gives.

use tabellarius_store::StoreError;

/// The status for a store whose `oplog` holds an op this build does not
/// know (AD-5 Evolution), BSD `EX_DATAERR`: only a build that knows the op
/// can open the store, so the systemd unit lists this status in
/// `RestartPreventExitStatus=` (story 2.14) instead of restarting into the
/// same refusal.
pub(crate) const UNKNOWN_OP: u8 = 65;

/// The status of a command that did what it was asked, and of a server that
/// was told to stop.
pub(crate) const SUCCESS: u8 = 0;

/// The status for every failure a restart may cure.
pub(crate) const FAILURE: u8 = 1;

/// The status of `tabellarius admin audit verify` when it did its work and
/// found the audit log altered, so a script tells it from a server that
/// could not be asked ([`FAILURE`]).
pub(crate) const AUDIT_LOG_ALTERED: u8 = 3;

/// The status of `tabellarius admin domain verify` when it did its work and
/// a check failed or could not be made, so a script tells it from a server
/// that could not be asked ([`FAILURE`]).
pub(crate) const DOMAIN_NOT_VERIFIED: u8 = 4;

/// The status of `tabellarius preflight` when it did its work and the host is
/// not fit for mail: a check failed, or one that is needed could not be made.
pub(crate) const PREFLIGHT_NOT_PASSED: u8 = 5;

/// The exit status for a store that failed to open or stopped with
/// `error`.
pub(crate) fn for_store_error(error: &StoreError) -> u8 {
    match error {
        StoreError::UnknownOp { .. } | StoreError::UnknownActor { .. } => UNKNOWN_OP,
        _ => FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn an_unknown_op_exits_with_the_status_that_prevents_a_restart() {
        let error = StoreError::UnknownOp {
            database: PathBuf::from("/var/lib/tabellarius/global.db"),
            family: 0xfffe,
            variant: 1,
            version: 1,
        };
        assert_eq!(for_store_error(&error), UNKNOWN_OP);
        assert_ne!(UNKNOWN_OP, FAILURE);
        let unknown_origin = StoreError::UnknownActor {
            database: PathBuf::from("/var/lib/tabellarius/global.db"),
            what: "origin",
            code: 0xff,
        };
        assert_eq!(for_store_error(&unknown_origin), UNKNOWN_OP);
    }

    /// 2 is the status of the parser of the command line.
    #[test]
    fn what_a_command_found_has_a_status_of_its_own() {
        let mut statuses = vec![
            SUCCESS,
            FAILURE,
            2,
            UNKNOWN_OP,
            AUDIT_LOG_ALTERED,
            DOMAIN_NOT_VERIFIED,
            PREFLIGHT_NOT_PASSED,
        ];
        statuses.sort_unstable();
        assert!(
            statuses.windows(2).all(|pair| pair[0] != pair[1]),
            "{statuses:?}"
        );
    }

    #[test]
    fn other_store_failures_exit_with_the_restartable_status() {
        assert_eq!(for_store_error(&StoreError::Closed), FAILURE);
        assert_eq!(
            for_store_error(&StoreError::WriterStopped {
                database: PathBuf::from("/var/lib/tabellarius/queue.db"),
                reason: "a rollback failed".to_owned(),
            }),
            FAILURE
        );
    }
}
