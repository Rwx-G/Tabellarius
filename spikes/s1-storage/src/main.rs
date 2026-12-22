//! Spike S1 (story 1.5): the store slice on SQLite + FTS5 (pages sealed by
//! the S2 VFS) and on redb + tantivy (blocks and files sealed with the same
//! key scheme), driven by the same generated load and measured against
//! NFR-1, NFR-2, NFR-6, NFR-11, NFR-12 and NFR-15. Throwaway code: see
//! `VERDICT.md`.
//!
//! Usage: `s1-storage <stage> key=value...`, one stage and one engine per
//! process; `run.sh` drives every stage in Docker.

mod blobs;
mod checks;
mod crash;
mod enc_redb;
mod enc_tantivy;
mod engine;
mod json;
mod jsonread;
mod keys;
mod measure;
mod model;
mod workload;
// Copied unchanged from S2: items the S1 harness does not call stay.
#[allow(dead_code)]
mod page;
mod redbtan;
mod shim;
mod sqlite;
mod stages;
// Copied from S2: items the S1 harness does not call stay.
#[allow(dead_code)]
mod vfs;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use engine::{Engine, Options};
use json::Json;

struct Args(HashMap<String, String>);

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

    fn text(&self, key: &str) -> &str {
        self.0
            .get(key)
            .unwrap_or_else(|| panic!("missing argument {key}="))
    }

    fn path(&self, key: &str) -> PathBuf {
        PathBuf::from(self.text(key))
    }

    fn number(&self, key: &str) -> usize {
        self.text(key)
            .parse()
            .unwrap_or_else(|_| panic!("{key}= is not a number"))
    }

    fn engine(&self) -> Engine {
        Engine::parse(self.text("engine")).expect("engine=sqlite or engine=redb-tantivy")
    }
}

/// Whether `json` or any object nested in it (arrays aside: they hold
/// per-run evidence, where an error is a measured failure) carries an
/// `error`: a step of the stage that could not run.
fn has_error(json: &Json) -> bool {
    match json {
        Json::Obj(members) => members.iter().any(|(key, value)| {
            (key == "error" && !matches!(value, Json::Null)) || has_error(value)
        }),
        _ => false,
    }
}

/// Writes the stage result. A measurement that misses its target, or a
/// check that fails, is evidence and still exits 0; only a stage that
/// could not run (a top-level `error`) exits non-zero.
fn write(out: &Path, json: &Json) -> ExitCode {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).expect("creating the results directory");
    }
    std::fs::write(out, json.render()).expect("writing the results file");
    let harness_error = has_error(json);
    if json.get_bool("pass") == Some(false) {
        eprintln!("{}: pass = false", out.display());
    }
    if harness_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Runs of a power-loss result that lost an acknowledged write.
fn negative_losses(json: &Json) -> u64 {
    jsonread::member_u64(json, "runs_losing_an_acknowledged_write").unwrap_or(0)
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(stage) = argv.first() else {
        eprintln!("usage: s1-storage <stage> key=value...");
        return ExitCode::FAILURE;
    };
    if stage == "child" {
        let engine = Engine::parse(&argv[1]).expect("engine");
        let account = argv[3].parse().expect("account");
        let synchronous = match argv[4].as_str() {
            "OFF" => "OFF",
            _ => "FULL",
        };
        let options = Options {
            plain: false,
            synchronous,
            quick_repair: argv.get(5).map(String::as_str) == Some("quick-repair"),
        };
        crash::child(engine, Path::new(&argv[2]), account, options);
    }
    let args = Args::parse(&argv[1..]);
    let out = args.path("out");
    let json = match stage.as_str() {
        "sentinels" => checks::sentinels(&args.path("work")),
        "replay" => checks::replay(&args.path("work")),
        "codesize" => checks::codesize(&args.path("src")),
        "load" => stages::load(
            args.engine(),
            &args.path("data"),
            args.number("accounts") as u32,
            args.number("threads"),
        ),
        "idle" => stages::idle(
            args.engine(),
            &args.path("data"),
            args.number("accounts") as u32,
            args.number("busy") as u64,
            args.number("idle") as u64,
        ),
        "latency" => stages::latency(
            args.engine(),
            &args.path("data"),
            &args.path("work"),
            args.number("warm"),
            args.number("cold"),
        ),
        "import" => stages::import(
            args.engine(),
            &args.path("work"),
            args.number("messages") as u32,
            args.number("batch") as u32,
        ),
        "kills" => crash::kills(
            args.engine(),
            &args.path("work"),
            &args.path("full"),
            args.number("kills"),
            args.number("full_kills"),
            &args.path("log"),
        ),
        "recovery" => {
            let engine = args.engine();
            let runs = args.number("runs");
            let mut json = Json::obj().with("engine", engine.name());
            let default =
                crash::recovery(engine, &args.path("data"), &args.path("work"), runs, false);
            let mut pass = default.get_bool("pass") == Some(true);
            json.set("default", default);
            if engine == Engine::RedbTantivy {
                let quick =
                    crash::recovery(engine, &args.path("data"), &args.path("work"), runs, true);
                pass &= quick.get_bool("pass") == Some(true);
                json.set("quick_repair", quick);
            }
            json.with("pass", pass)
        }
        "powerloss" => {
            let engine = args.engine();
            let runs = args.number("runs");
            match crash::LazyFs::start(
                &args.path("lazyfs"),
                &args.path("root"),
                &args.path("mount"),
                &args.path("scratch"),
            ) {
                Err(error) => Json::obj()
                    .with("pass", false)
                    .with("error", format!("starting LazyFS: {error}")),
                Ok(mut lazy) => {
                    let control = crash::lazyfs_control(&mut lazy);
                    let tested =
                        crash::powerloss(engine, &mut lazy, runs, Options::DEFAULT, "default");
                    // The negative control: acknowledged before any fsync
                    // (SQLite synchronous = OFF, redb Durability::None).
                    let options = Options {
                        synchronous: "OFF",
                        ..Options::DEFAULT
                    };
                    let negative = crash::powerloss(
                        engine,
                        &mut lazy,
                        runs.min(20),
                        options,
                        "not-durable-control",
                    );
                    let detected = !has_error(&negative) && negative_losses(&negative) > 0;
                    lazy.stop();
                    let pass = control.get_bool("pass") == Some(true)
                        && tested.get_bool("pass") == Some(true)
                        && detected;
                    Json::obj()
                        .with("engine", engine.name())
                        .with("method", "LazyFS 0.3.1 (FUSE): the writer is SIGKILLed once ready, then lazyfs::clear-cache drops every write not fsynced, then the store is checked through the mount")
                        .with("lazyfs_control", control)
                        .with("tested", tested)
                        .with("negative_control_not_durable", negative)
                        .with("negative_control_detected_a_loss", detected)
                        .with("pass", pass)
                }
            }
        }
        other => {
            eprintln!("unknown stage {other}");
            return ExitCode::FAILURE;
        }
    };
    write(&out, &json)
}
