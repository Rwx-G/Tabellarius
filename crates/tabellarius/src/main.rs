//! The Tabellarius binary (layer L5): everything is in the library of the
//! same package.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    tabellarius::main()
}
