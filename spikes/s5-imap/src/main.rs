//! Spike S5 (story 1.17): a throwaway IMAP server with the AD-7 shared
//! flags model, on the pinned imap-codec and imap-types.
//!
//!   s5-imap serve --plain ADDR --tls ADDR --data DIR --users "u:p ..."
//!                 --cert PEM --key PEM [--log FILE]
//!   s5-imap matrix rows --host H --port P [--ca PEM] --name SNI --user U --password P
//!   s5-imap matrix restart-before|restart-after ... --state FILE
//!   s5-imap report LOGFILE

#[cfg(test)]
mod gaps;
mod log;
mod matrix;
mod mime;
mod report;
mod server;
mod session;
mod store;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

/// Where serve.sh keeps the throwaway certificate in the containers.
const DEFAULT_CA: &str = "/certs/cert.pem";

const USAGE: &str = "usage:
  s5-imap serve --plain ADDR --tls ADDR --data DIR --users \"u:p ...\" --cert PEM --key PEM [--log FILE]
  s5-imap matrix rows|restart-before|restart-after --host H --port P [--ca PEM] --name SNI --user U --password P [--state FILE]
  s5-imap report LOGFILE";

fn options(arguments: &[String]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let mut iter = arguments.iter();
    while let Some(key) = iter.next() {
        let key = key
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected `{key}`"))?;
        let value = iter
            .next()
            .ok_or_else(|| format!("--{key} needs a value"))?;
        map.insert(key.to_owned(), value.clone());
    }
    Ok(map)
}

fn require(map: &HashMap<String, String>, key: &str) -> Result<String, String> {
    map.get(key)
        .cloned()
        .ok_or_else(|| format!("--{key} is required"))
}

fn target(map: &HashMap<String, String>) -> Result<matrix::Target, String> {
    Ok(matrix::Target {
        host: require(map, "host")?,
        port: require(map, "port")?
            .parse()
            .map_err(|_| "--port is a number".to_owned())?,
        ca: map
            .get("ca")
            .cloned()
            .unwrap_or_else(|| DEFAULT_CA.to_owned()),
        name: require(map, "name")?,
        user: require(map, "user")?,
        password: require(map, "password")?,
    })
}

async fn run(arguments: Vec<String>) -> Result<bool, String> {
    match arguments.first().map(String::as_str) {
        Some("serve") => {
            let map = options(&arguments[1..])?;
            server::serve(server::Options {
                plain: map.get("plain").cloned(),
                tls: map.get("tls").cloned(),
                data: PathBuf::from(require(&map, "data")?),
                users: require(&map, "users")?,
                cert: PathBuf::from(require(&map, "cert")?),
                key: PathBuf::from(require(&map, "key")?),
                log: map.get("log").map(PathBuf::from),
            })
            .await?;
            Ok(true)
        }
        Some("matrix") => {
            let phase = arguments.get(1).cloned().unwrap_or_default();
            let map = options(&arguments[2..])?;
            let target = target(&map)?;
            match phase.as_str() {
                "rows" => Ok(matrix::rows(&target).await),
                "restart-before" => {
                    Ok(
                        matrix::restart(&target, "before", &PathBuf::from(require(&map, "state")?))
                            .await,
                    )
                }
                "restart-after" => {
                    Ok(
                        matrix::restart(&target, "after", &PathBuf::from(require(&map, "state")?))
                            .await,
                    )
                }
                _ => Err(USAGE.to_owned()),
            }
        }
        Some("report") => {
            let path = arguments.get(1).ok_or(USAGE)?;
            let log = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
            print!("{}", report::summarize(&log));
            Ok(true)
        }
        _ => Err(USAGE.to_owned()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(arguments).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
