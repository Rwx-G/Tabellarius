//! Spike S6 (story 1.18): mail-auth and mail-parser checks. See
//! `VERDICT.md`; `run.sh` drives every subcommand in Docker.
//!
//!   s6-mailauth zone                       the authoritative `test.` zone
//!   s6-mailauth knot-zones                 the Knot `zone:` section for it
//!   s6-mailauth vectors <direct|bridge> <up|down> <file>
//!                                          RFC 9989 vectors, JSON lines appended
//!   s6-mailauth probe-system <file>        one lookup through the system resolver
//!   s6-mailauth shared-cache <file>        mail-auth and a clone of its resolver
//!   s6-mailauth check <taps-dir> <results-dir>
//!                                          query logs against the vector runs
//!   s6-mailauth mime <file>                hostile MIME suite, JSON lines
//!   s6-mailauth mime-case <case> <config>  one MIME case (child process)
//!   s6-mailauth mime-table <jsonl> <md>    mime.jsonl as a Markdown table
#![forbid(unsafe_code)]

mod bridge;
mod check;
mod dmarc;
mod json;
mod mime;
mod vectors;

use std::{io::Write as _, net::ToSocketAddrs, process::ExitCode};

fn append(path: &str, lines: &[String]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| format!("{path}: {err}"))?;
    for line in lines {
        writeln!(file, "{line}").map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Resolves the probe name through the C library, that is through
/// `/etc/resolv.conf`, which compose.yaml points at the canary server.
#[expect(
    clippy::disallowed_methods,
    reason = "the probe is a lookup through the system resolver on purpose"
)]
fn probe_system() -> String {
    let outcome = match (check::PROBE_NAME, 25).to_socket_addrs() {
        Ok(addrs) => {
            let addrs: Vec<String> = addrs.map(|addr| addr.ip().to_string()).collect();
            format!("resolved {}", addrs.join(" "))
        }
        Err(err) => format!("error: {err}"),
    };
    format!(
        "{{\"kind\":\"probe\",\"name\":{},\"outcome\":{}}}",
        json::string(check::PROBE_NAME),
        json::string(&outcome)
    )
}

fn vectors(mode: &str, phase: &str, out: &str) -> Result<(), String> {
    let mode = match mode {
        "direct" => dmarc::Mode::Direct,
        "bridge" => dmarc::Mode::Bridge,
        _ => return Err(format!("unknown mode {mode}")),
    };
    if !matches!(phase, "up" | "down") {
        return Err(format!("unknown phase {phase}"));
    }
    bridge::check_key_recovery()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())?;
    let lines = runtime.block_on(dmarc::run(mode, phase))?;
    append(out, &lines)
}

fn shared_cache(out: &str) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())?;
    let line = runtime.block_on(dmarc::shared_cache())?;
    append(out, &[line])
}

fn run(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["zone"] => {
            print!("{}", dmarc::zone()?);
            Ok(())
        }
        ["knot-zones"] => {
            print!("{}", dmarc::knot_zones());
            Ok(())
        }
        ["vectors", mode, phase, out] => vectors(mode, phase, out),
        ["probe-system", out] => append(out, &[probe_system()]),
        ["shared-cache", out] => shared_cache(out),
        ["check", taps, results] => {
            let summary = check::run(taps, results)?;
            std::fs::write(format!("{results}/summary.json"), format!("{summary}\n"))
                .map_err(|err| err.to_string())?;
            println!("{summary}");
            Ok(())
        }
        ["mime", out] => {
            let lines = mime::run_suite()?;
            append(out, &lines)
        }
        ["mime-case", case, config] => mime::print(&[mime::run_case(case, config)?]),
        ["mime-table", jsonl, out] => {
            let jsonl = std::fs::read_to_string(jsonl).map_err(|err| format!("{jsonl}: {err}"))?;
            std::fs::write(out, mime::table(&jsonl)).map_err(|err| format!("{out}: {err}"))
        }
        _ => Err("usage: see the header of src/main.rs".to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("s6-mailauth: {err}");
            ExitCode::FAILURE
        }
    }
}
