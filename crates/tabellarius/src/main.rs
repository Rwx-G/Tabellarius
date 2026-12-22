//! The Tabellarius binary (layer L5).
//!
//! # Exit status
//!
//! Success is 0. A store whose `oplog` holds an op this build does not
//! know exits with its own status, which the systemd unit must not
//! restart on (`exit_status::UNKNOWN_OP`); every other failure exits with
//! `exit_status::FAILURE`, as does a build that carries a test-only
//! feature of the store (fault injection, pause seams), which never runs.

#![forbid(unsafe_code)]

mod exit_status;
mod registry;

use std::process::ExitCode;

/// Refuses a build that carries a test-only feature, `enabled`.
fn refuse_test_only_build(enabled: bool) -> Result<(), &'static str> {
    if enabled {
        Err("this build carries a test-only feature of the store and must not run")
    } else {
        Ok(())
    }
}

fn main() -> ExitCode {
    if let Err(reason) = refuse_test_only_build(tabellarius_store::TEST_ONLY_FEATURES_ENABLED) {
        eprintln!("tabellarius: {reason}");
        return ExitCode::FAILURE;
    }
    // The registries are checked at every start, before anything opens a
    // store with them.
    let registry = match registry::assemble() {
        Ok(registry) => registry,
        Err(error) => {
            eprintln!("tabellarius: the op registry is invalid: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = registry::lifecycle(&registry) {
        eprintln!("tabellarius: the lifecycle registry is invalid: {error}");
        return ExitCode::FAILURE;
    }
    if let Err(error) = registry::intents() {
        eprintln!("tabellarius: the intent registry is invalid: {error}");
        return ExitCode::FAILURE;
    }
    println!("tabellarius {}", env!("CARGO_PKG_VERSION"));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::refuse_test_only_build;

    #[test]
    fn a_build_with_a_test_only_feature_is_refused() {
        assert!(refuse_test_only_build(true).is_err());
        assert_eq!(refuse_test_only_build(false), Ok(()));
    }
}
