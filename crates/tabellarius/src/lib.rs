//! The Tabellarius program (layer L5), as a library so its tests and the
//! fuzz target of the [`bootstrap`] parser reach it; `main.rs` calls
//! [`main`].
//!
//! `tabellarius serve` runs the server: one process under one cancellation
//! tree, holding the data directory, with the admin API on a local Unix
//! socket. `tabellarius admin` calls that socket and never opens a store.
//!
//! # Exit status
//!
//! Success is 0. A store whose `oplog` holds an op this build does not
//! know exits with its own status, which the systemd unit must not
//! restart on (`exit_status::UNKNOWN_OP`); a command line that does not
//! parse exits with the parser's; every other failure exits with
//! `exit_status::FAILURE`, as does a build that carries a test-only
//! feature of the store (fault injection, pause seams), which never runs.

#![forbid(unsafe_code)]

pub mod bootstrap;

mod admin_client;
mod admin_socket;
mod command_line;
mod exit_status;
mod listeners;
mod logging;
mod maintenance;
mod metrics;
mod pseudonyms;
mod registry;
mod supervisor;
mod watchdog;

#[cfg(test)]
mod process_tests;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::Parser;

use crate::command_line::{AdminCommand, Command, CommandLine};
use crate::registry::{InvalidRegistry, Registries};

/// Refuses a build that carries a test-only feature, `enabled`.
fn refuse_test_only_build(enabled: bool) -> Result<(), &'static str> {
    if enabled {
        Err("this build carries a test-only feature of the store and must not run")
    } else {
        Ok(())
    }
}

/// Runs the program with the arguments of the process.
pub fn main() -> ExitCode {
    if let Err(reason) = refuse_test_only_build(tabellarius_store::TEST_ONLY_FEATURES_ENABLED) {
        complain(reason);
        return ExitCode::from(exit_status::FAILURE);
    }
    ExitCode::from(run(std::env::args_os(), Registries::assemble()))
}

/// Runs the program with `arguments`. The registries are checked at every
/// start, before anything opens a store with them.
fn run(
    arguments: impl IntoIterator<Item = OsString>,
    registries: Result<Registries, InvalidRegistry>,
) -> u8 {
    let registries = match registries {
        Ok(registries) => registries,
        Err(error) => {
            complain(&error);
            return exit_status::FAILURE;
        }
    };
    let command = match CommandLine::try_parse_from(arguments) {
        Ok(command_line) => command_line.command,
        Err(refusal) => {
            // A closed standard stream leaves nobody to tell.
            let _ = refusal.print();
            return u8::try_from(refusal.exit_code()).unwrap_or(exit_status::FAILURE);
        }
    };
    match command {
        Command::Serve(options) => supervisor::serve(&options.config, registries, |api, _, _| api),
        Command::Admin(options) => match options.command {
            AdminCommand::Status => match admin_client::status(&options.socket_path()) {
                Ok(status) => {
                    let mut output = std::io::stdout();
                    let written = write!(output, "{}", admin_client::Report(&status))
                        .and_then(|()| output.flush());
                    match written {
                        Ok(()) => exit_status::SUCCESS,
                        Err(error) => {
                            complain(format_args!("cannot write the status: {error}"));
                            exit_status::FAILURE
                        }
                    }
                }
                Err(error) => {
                    complain(&error);
                    exit_status::FAILURE
                }
            },
        },
    }
}

/// Tells the person at the terminal, or the journal before the log is set
/// up.
fn complain(problem: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "tabellarius: {problem}");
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
