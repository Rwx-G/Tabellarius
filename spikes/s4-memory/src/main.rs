//! Spike S4 (story 1.6): a skeleton of `tabellarius serve` measured for
//! idle anonymous memory (NFR-1) and idle CPU (NFR-3). Throwaway code: see
//! `VERDICT.md`.
//!
//! Usage: `s4-memory <command> key=value...`; `run.sh` drives every command
//! in Docker.
//!
//! - `load`: the S1 reference accounts (SQLite + FTS5 through the S2 VFS).
//! - `serve`: the skeleton (AD-1 runtime, every listener, the accounts).
//! - `client`: the load client holding the idle TLS sessions.
//! - `latency`: warm p99 of the S1 canonical reads per page cache size.
//!
//! The allocator is chosen at build time (Cargo features, see Cargo.toml).
//! Memory is sampled from outside the process by `rssanon.sh`.

mod accounts;
mod client;
mod conn;
mod latency;
mod populate;
mod server;
mod tls;

// Copied from S1 (story 1.5), which copied `json`, `page`, `shim` and
// `vfs` from S2 (story 1.4): items S4 does not call stay, unchanged.
#[allow(dead_code)]
mod json;
#[allow(dead_code)]
mod keys;
#[allow(dead_code)]
mod model;
#[allow(dead_code)]
mod page;
#[allow(dead_code)]
mod shim;
// Copied from S1 with the changes its header lists.
#[allow(dead_code)]
mod sqlite;
#[allow(dead_code)]
mod vfs;
#[allow(dead_code)]
mod workload;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use json::Json;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The allocator this binary was built with.
pub const ALLOCATOR: &str = if cfg!(feature = "mimalloc") {
    "mimalloc"
} else if cfg!(feature = "jemalloc") {
    "jemalloc"
} else {
    "system"
};

/// `key=value` command-line arguments.
pub struct Args(HashMap<String, String>);

impl Args {
    fn parse(items: &[String]) -> Self {
        Args(
            items
                .iter()
                .filter_map(|item| item.split_once('='))
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect(),
        )
    }

    pub fn text(&self, key: &str) -> Result<&str, String> {
        self.0
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| format!("missing argument {key}="))
    }

    pub fn text_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.0.get(key).map_or(default, String::as_str)
    }

    pub fn path(&self, key: &str) -> Result<PathBuf, String> {
        self.text(key).map(PathBuf::from)
    }

    pub fn number<T: std::str::FromStr>(&self, key: &str) -> Result<T, String> {
        self.text(key)?
            .parse()
            .map_err(|_| format!("{key}= is not a number"))
    }

    pub fn list<T: std::str::FromStr>(&self, key: &str) -> Result<Vec<T>, String> {
        self.text(key)?
            .split(',')
            .map(|item| {
                item.parse()
                    .map_err(|_| format!("{key}= holds a value that is not a number: {item}"))
            })
            .collect()
    }
}

fn write_json(out: &Path, json: &Json) -> Result<(), String> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    std::fs::write(out, json.render()).map_err(|error| format!("{}: {error}", out.display()))
}

/// Runs a command that produces a results file; a result with
/// `"pass": false` still writes the file and then fails the command.
fn produce(args: &Args, result: Result<Json, String>) -> Result<(), String> {
    let json = result?;
    write_json(&args.path("out")?, &json)?;
    if json.get_bool("pass") == Some(false) {
        return Err("the result says pass = false".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = argv.first() else {
        eprintln!("usage: s4-memory <load|serve|client|latency> key=value...");
        return ExitCode::FAILURE;
    };
    let args = Args::parse(&argv[1..]);
    let outcome = match command.as_str() {
        "load" => produce(&args, populate::run(&args)),
        "serve" => server::run(&args),
        "client" => produce(&args, client::run(&args)),
        "latency" => produce(&args, latency::run(&args)),
        other => Err(format!("unknown command {other}")),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("s4-memory {command}: {error}");
            ExitCode::FAILURE
        }
    }
}
