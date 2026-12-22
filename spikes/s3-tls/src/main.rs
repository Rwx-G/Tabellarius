//! Spike S3: rustls on aws-lc-rs with the AD-10 policy, as an SMTP client,
//! an SMTP server and a hybrid-dropping middlebox. Every mode prints its
//! evidence as JSON lines on standard output.

#![forbid(unsafe_code)]
#![allow(
    clippy::disallowed_methods,
    reason = "the spike stands in for the tls and dns crates: it builds rustls configs and resolves names itself"
)]

mod client;
mod middlebox;
mod policy;
mod record;
mod server;
mod smtp;

use std::process::ExitCode;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::record::Record;

const USAGE: &str = "usage:
  s3-tls groups
  s3-tls client --host HOST --peer LABEL --ehlo NAME [--port 25] [--required]
  s3-tls server --listen ADDR --hostname NAME --domains \"D1 D2\" --cert PEM --key PEM
  s3-tls middlebox --listen ADDR --upstream ADDR [--max-first-record 1000]";

struct Arguments {
    values: Vec<(String, String)>,
    required: bool,
}

impl Arguments {
    fn parse(words: &[String]) -> Result<Self, String> {
        let mut arguments = Self {
            values: Vec::new(),
            required: false,
        };
        let mut words = words.iter();
        while let Some(word) = words.next() {
            if word == "--required" {
                arguments.required = true;
            } else if let Some(key) = word.strip_prefix("--") {
                let value = words
                    .next()
                    .ok_or_else(|| format!("--{key} needs a value"))?;
                arguments.values.push((key.to_owned(), value.clone()));
            } else {
                return Err(format!("unexpected argument `{word}`"));
            }
        }
        Ok(arguments)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    fn require(&self, key: &str) -> Result<&str, String> {
        self.get(key).ok_or_else(|| format!("--{key} is required"))
    }

    fn number<T: std::str::FromStr>(&self, key: &str, default: T) -> Result<T, String> {
        self.get(key).map_or(Ok(default), |value| {
            value
                .parse()
                .map_err(|_| format!("--{key} is not a number"))
        })
    }
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let Some((mode, rest)) = words.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = Arguments::parse(rest).and_then(|arguments| match mode.as_str() {
        "groups" => {
            groups();
            Ok(())
        }
        "client" => client(&arguments),
        "server" => server(&arguments),
        "middlebox" => middlebox(&arguments),
        _ => Err(format!("unknown mode `{mode}`")),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("s3-tls: {message}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn groups() {
    for (side, groups) in [
        ("client-hybrid", policy::hybrid_first()),
        ("client-classical", policy::classical()),
        ("server", policy::server_provider().kx_groups.clone()),
    ] {
        Record::default()
            .str("direction", "policy")
            .str("side", side)
            .list("groups", policy::group_names(&groups))
            .bool("pure_pq", policy::offers_pure_post_quantum(&groups))
            .emit();
    }
    let provider = policy::provider_groups();
    Record::default()
        .str("direction", "policy")
        .str("side", "provider")
        .list("groups", policy::group_names(provider))
        .bool("pure_pq", policy::offers_pure_post_quantum(provider))
        .list(
            "versions",
            policy::VERSIONS
                .iter()
                .map(|version| format!("{:?}", version.version))
                .collect(),
        )
        .emit();
}

fn client(arguments: &Arguments) -> Result<(), String> {
    client::run(&client::Target {
        host: arguments.require("host")?.to_owned(),
        port: arguments.number("port", 25)?,
        peer: arguments.require("peer")?.to_owned(),
        ehlo: arguments.require("ehlo")?.to_owned(),
        required: arguments.required,
    });
    Ok(())
}

fn server(arguments: &Arguments) -> Result<(), String> {
    let cert = arguments.require("cert")?;
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| format!("{cert}: {error}"))?;
    let key_path = arguments.require("key")?;
    let key =
        PrivateKeyDer::from_pem_file(key_path).map_err(|error| format!("{key_path}: {error}"))?;
    let config = policy::server_config(chain, key).map_err(|error| error.to_string())?;
    let options = server::Options {
        hostname: arguments.require("hostname")?.to_owned(),
        domains: arguments
            .require("domains")?
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    };
    let listen = arguments.require("listen")?;
    server::run(listen, Arc::new(config), Arc::new(options))
        .map_err(|error| format!("{listen}: {error}"))
}

fn middlebox(arguments: &Arguments) -> Result<(), String> {
    let listen = arguments.require("listen")?;
    middlebox::run(
        listen,
        arguments.require("upstream")?,
        arguments.number("max-first-record", 1000)?,
    )
    .map_err(|error| format!("{listen}: {error}"))
}
