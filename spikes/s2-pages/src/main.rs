//! Spike S2: page encryption. Two prototypes behind one suite: a Rust VFS
//! sealing pages through aws-lc-rs (`--features bundled`) and SQLite3MC
//! 2.7.1 (`--features mc`), plus the `server.keys` prototype. Every mode
//! writes its evidence as JSON.

mod bench;
mod data;
mod json;
mod keys;
mod observe;
#[cfg_attr(
    feature = "mc",
    allow(
        dead_code,
        reason = "the SQLite3MC build uses the page cipher only in the micro benchmark"
    )
)]
mod page;
mod proto;
mod shim;
mod suite;
#[cfg(feature = "bundled")]
mod vfs;

#[cfg(all(feature = "bundled", feature = "mc"))]
compile_error!("build with exactly one of the features `bundled` and `mc`");
#[cfg(not(any(feature = "bundled", feature = "mc")))]
compile_error!("build with exactly one of the features `bundled` and `mc`");

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::json::Json;
use crate::proto::{BUILD, Journal, Proto};

const USAGE: &str = "usage:
  s2-pages info  --out DIR
  s2-pages keys  --out DIR
  s2-pages suite --out DIR --work DIR [--crashes N]
  s2-pages bench --out DIR --work DIR [--messages N]
  s2-pages crash-child PROTO DB wal|delete     (internal)
  s2-pages journal-hold PROTO DB               (internal)";

fn option(arguments: &[String], name: &str) -> Option<String> {
    arguments
        .windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

fn write(directory: &Path, name: &str, value: &Json) {
    std::fs::create_dir_all(directory).expect("results directory");
    let path = directory.join(name);
    std::fs::write(&path, value.render()).expect("writing results");
    eprintln!("wrote {}", path.display());
}

fn info() -> Json {
    proto::setup();
    let connection = rusqlite::Connection::open_in_memory().expect("in-memory database");
    let version: String = connection
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .expect("version");
    let options: Vec<String> = connection
        .prepare("SELECT compile_options FROM pragma_compile_options")
        .expect("compile options")
        .query_map([], |row| row.get(0))
        .expect("compile options")
        .collect::<Result<_, _>>()
        .expect("compile options");
    Json::obj()
        .with("build", BUILD)
        .with("sqlite_version", version)
        .with(
            "prototypes",
            Proto::all()
                .iter()
                .map(|proto| proto.name())
                .collect::<Vec<_>>(),
        )
        .with("compile_options", options)
}

fn summary(suite: &Json) -> Vec<String> {
    let mut lines = Vec::new();
    if let Json::Obj(prototypes) = suite {
        for (proto, cases) in prototypes {
            if let Json::Obj(cases) = cases {
                for (case, result) in cases {
                    let pass = result.get_bool("pass").unwrap_or(false);
                    lines.push(format!(
                        "{proto:12} {case:18} {}",
                        if pass { "pass" } else { "FAIL" }
                    ));
                }
            }
        }
    }
    lines
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    let Some(mode) = arguments.get(1) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let out = option(&arguments, "--out").map(PathBuf::from);
    let work = option(&arguments, "--work").map(PathBuf::from);
    match (mode.as_str(), out, work) {
        ("info", Some(out), _) => write(&out, &format!("{BUILD}-build.json"), &info()),
        ("keys", Some(out), _) => {
            let sweep = keys::sweep();
            let errors = Json::Obj(
                sweep
                    .errors
                    .into_iter()
                    .map(|(name, count)| (name, Json::from(count)))
                    .collect(),
            );
            let versions = sweep
                .versions
                .iter()
                .map(|(version, outcome)| {
                    Json::obj()
                        .with("version", u64::from(*version))
                        .with("outcome", format!("{outcome:?}"))
                })
                .collect::<Vec<_>>();
            let directory = std::env::temp_dir().join("s2-server-keys");
            std::fs::create_dir_all(&directory).expect("temporary directory");
            let path = directory.join("server.keys");
            let (bytes, keks) = keys::sample();
            keys::write_atomic(&path, &bytes).expect("atomic write");
            let decoded = keys::decode(&std::fs::read(&path).expect("read back"), &keks)
                .expect("sample decodes");
            let round_trip = decoded.server_deks.keys().copied().collect::<Vec<_>>() == [1, 2]
                && decoded.lookup_key.expose().len() == 32
                && decoded.audit_signing_keys.len() == 1;
            std::fs::remove_dir_all(&directory).expect("cleaning up");
            let pass = round_trip
                && sweep.truncations_accepted == 0
                && sweep.bit_flips_accepted == 0
                && sweep.versions.iter().all(|(_, outcome)| outcome.is_err());
            let result = Json::obj()
                .with("pass", pass)
                .with("sample", "2 KEK generations x (2 server DEK generations, lookup key, 1 audit signing key)")
                .with("atomic_write_round_trip", round_trip)
                .with("file_bytes", sweep.file_bytes)
                .with("truncations", sweep.truncations)
                .with("truncations_accepted", sweep.truncations_accepted)
                .with("bit_flips", sweep.bit_flips)
                .with("bit_flips_accepted", sweep.bit_flips_accepted)
                .with("versions", Json::Arr(versions))
                .with("errors", errors);
            write(&out, "keys.json", &result);
        }
        ("suite", Some(out), Some(work)) => {
            let crashes =
                option(&arguments, "--crashes").map_or(30, |n| n.parse().expect("--crashes N"));
            let only = option(&arguments, "--only");
            let suite = suite::run_suite(&work, crashes, only.as_deref());
            for line in summary(&suite) {
                eprintln!("{line}");
            }
            write(&out, &format!("{BUILD}-suite.json"), &suite);
        }
        ("bench", Some(out), Some(work)) => {
            let messages = option(&arguments, "--messages")
                .map_or(20_000, |n| n.parse().expect("--messages N"));
            write(
                &out,
                &format!("{BUILD}-bench.json"),
                &bench::run_bench(&work, messages),
            );
        }
        ("crash-child", _, _) if arguments.len() == 5 => {
            let proto = Proto::parse(&arguments[2]).expect("prototype");
            let journal = Journal::parse(&arguments[4]).expect("journal mode");
            if let Err(error) = suite::crash_child(proto, Path::new(&arguments[3]), journal) {
                eprintln!("crash-child: {}", proto::error_code(&error));
                return ExitCode::FAILURE;
            }
        }
        ("journal-hold", _, _) if arguments.len() == 4 => {
            let proto = Proto::parse(&arguments[2]).expect("prototype");
            if let Err(error) = suite::journal_hold(proto, Path::new(&arguments[3])) {
                eprintln!("journal-hold: {}", proto::error_code(&error));
                return ExitCode::FAILURE;
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
