//! The bootstrap file (AD-23): the few facts the server needs before it can
//! open its store, where every setting lives. TOML, at [`DEFAULT_PATH`]
//! unless `--config` names another file.
//!
//! ```toml
//! data_directory = "/var/lib/tabellarius"
//! host_name = "mail.example.com"
//! # Optional: error, warn, info (the default), debug or trace.
//! log_level = "info"
//! # Optional: the systemd credential holding the Master key.
//! master_key_credential = "tabellarius-master-key"
//!
//! # Optional, one table per listener.
//! [[listeners]]
//! protocol = "smtp"
//! address = "[::]:25"
//! ```
//!
//! A file with an unknown key, without a required one or with a value that
//! does not parse stops the start ([`BootstrapError`], naming the file and
//! the key, never the value). A listener that parses is not refused here: a
//! build that does not serve its protocol refuses that listener alone.

use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use tabellarius_crypto::CredentialName;
use tabellarius_types::limits::BOOTSTRAP_FILE_MAX_BYTES;
use toml::{Table, Value};

/// Where the bootstrap file is unless `--config` says otherwise.
pub const DEFAULT_PATH: &str = "/etc/tabellarius/tabellarius.toml";

/// The longest host name of the DNS, in characters.
const HOST_NAME_MAX_LEN: usize = 253;
const HOST_LABEL_MAX_LEN: usize = 63;

/// How much the server logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogLevel {
    /// Failures only.
    Error,
    /// And what an operator should look at.
    Warn,
    /// And the life of the server.
    #[default]
    Info,
    /// And each connection.
    Debug,
    /// Everything.
    Trace,
}

impl LogLevel {
    /// Every level with its name in the file, the quietest first.
    pub const ALL: [(&'static str, LogLevel); 5] = [
        ("error", LogLevel::Error),
        ("warn", LogLevel::Warn),
        ("info", LogLevel::Info),
        ("debug", LogLevel::Debug),
        ("trace", LogLevel::Trace),
    ];
}

/// One `[[listeners]]` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    /// The protocol, a lowercase name this build may or may not serve.
    pub protocol: String,
    /// The address to listen on.
    pub address: SocketAddr,
}

/// A bootstrap file that parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bootstrap {
    /// The data directory, an absolute path.
    pub data_directory: PathBuf,
    /// The name of the server in the DNS.
    pub host_name: String,
    /// How much the server logs.
    pub log_level: LogLevel,
    /// The systemd credential holding the Master key.
    pub master_key_credential: CredentialName,
    /// The listeners, in the order of the file.
    pub listeners: Vec<Listener>,
}

/// A bootstrap file that stops the start.
#[derive(Debug, thiserror::Error)]
#[error("the bootstrap file {}: {problem}", path.display())]
pub struct BootstrapError {
    /// The file.
    pub path: PathBuf,
    /// What is wrong with it.
    #[source]
    pub problem: BootstrapProblem,
}

/// What is wrong with a bootstrap file. A key inside a listener is named
/// with the listener's position, from 0: `listeners[0].address`.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapProblem {
    /// It cannot be read.
    #[error("cannot be read: {0}")]
    Unreadable(#[source] std::io::Error),
    /// It is a directory, a FIFO or a device.
    #[error("is not a regular file")]
    NotAFile,
    /// It is larger than [`BOOTSTRAP_FILE_MAX_BYTES`].
    #[error("is larger than {BOOTSTRAP_FILE_MAX_BYTES} bytes")]
    TooLarge,
    /// It is not UTF-8 text.
    #[error("is not UTF-8 text")]
    NotText,
    /// It is not TOML.
    #[error("line {line} is not TOML: {reason}")]
    Syntax {
        /// The line, from 1.
        line: usize,
        /// The parser's reason.
        reason: String,
    },
    /// It holds a key the server does not know.
    #[error("unknown key `{key}`")]
    UnknownKey {
        /// The key.
        key: String,
    },
    /// It lacks a key the server needs.
    #[error("missing key `{key}`")]
    MissingKey {
        /// The key.
        key: String,
    },
    /// The value of a key is not one the key takes.
    #[error("key `{key}` must be {expected}")]
    InvalidValue {
        /// The key.
        key: String,
        /// What it takes.
        expected: String,
    },
}

impl Bootstrap {
    /// Reads the bootstrap file at `path`.
    pub fn load(path: &Path) -> Result<Self, BootstrapError> {
        read(path)
            .and_then(|text| Self::parse(&text))
            .map_err(|problem| BootstrapError {
                path: path.to_path_buf(),
                problem,
            })
    }

    /// The bootstrap file whose content is `text`.
    ///
    /// ```
    /// use tabellarius::bootstrap::{Bootstrap, BootstrapProblem};
    ///
    /// let file = "data_directory = \"/var/lib/tabellarius\"\nhost_name = \"mail.example.com\"\n";
    /// assert!(Bootstrap::parse(file).expect("complete").listeners.is_empty());
    ///
    /// let mistyped = format!("{file}hostname = \"mail.example.com\"\n");
    /// assert!(matches!(
    ///     Bootstrap::parse(&mistyped),
    ///     Err(BootstrapProblem::UnknownKey { key }) if key == "hostname"
    /// ));
    /// ```
    pub fn parse(text: &str) -> Result<Self, BootstrapProblem> {
        let table: Table = text.parse().map_err(|error| syntax(text, &error))?;
        let mut keys = Keys {
            table,
            prefix: String::new(),
        };
        let bootstrap = Self {
            data_directory: keys.required("data_directory", "an absolute path", |value| {
                let path = PathBuf::from(value.as_str()?);
                path.is_absolute().then_some(path)
            })?,
            host_name: keys.required("host_name", "a fully qualified host name", |value| {
                value
                    .as_str()
                    .filter(|name| is_host_name(name))
                    .map(str::to_owned)
            })?,
            log_level: keys
                .optional("log_level", &level_names(), |value| {
                    let name = value.as_str()?;
                    LogLevel::ALL
                        .into_iter()
                        .find_map(|(known, level)| (known == name).then_some(level))
                })?
                .unwrap_or_default(),
            master_key_credential: keys
                .optional(
                    "master_key_credential",
                    "the name of a systemd credential, a single file name",
                    |value| CredentialName::new(value.as_str()?).ok(),
                )?
                .unwrap_or_default(),
            listeners: listeners(&mut keys)?,
        };
        keys.nothing_left()?;
        Ok(bootstrap)
    }
}

fn read(path: &Path) -> Result<String, BootstrapProblem> {
    // Before it is opened: opening a FIFO waits for a writer.
    let metadata = std::fs::metadata(path).map_err(BootstrapProblem::Unreadable)?;
    if !metadata.is_file() {
        return Err(BootstrapProblem::NotAFile);
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(BOOTSTRAP_FILE_MAX_BYTES + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(BootstrapProblem::Unreadable)?;
    if bytes.len() as u64 > BOOTSTRAP_FILE_MAX_BYTES {
        return Err(BootstrapProblem::TooLarge);
    }
    String::from_utf8(bytes).map_err(|_| BootstrapProblem::NotText)
}

fn syntax(text: &str, error: &toml::de::Error) -> BootstrapProblem {
    let before = error
        .span()
        .and_then(|span| text.get(..span.start))
        .unwrap_or_default();
    BootstrapProblem::Syntax {
        line: before.matches('\n').count() + 1,
        reason: error.message().to_owned(),
    }
}

fn level_names() -> String {
    let names: Vec<&str> = LogLevel::ALL.iter().map(|(name, _)| *name).collect();
    format!("one of {}", names.join(", "))
}

fn listeners(keys: &mut Keys) -> Result<Vec<Listener>, BootstrapProblem> {
    let tables = keys.optional("listeners", "an array of tables", |value| {
        value
            .as_array()?
            .iter()
            .map(|entry| entry.as_table().cloned())
            .collect::<Option<Vec<Table>>>()
    })?;
    tables
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(index, table)| {
            let mut keys = Keys {
                table,
                prefix: format!("listeners[{index}]."),
            };
            let listener = Listener {
                protocol: keys.required("protocol", "a lowercase protocol name", |value| {
                    value
                        .as_str()
                        .filter(|name| is_protocol_name(name))
                        .map(str::to_owned)
                })?,
                address: keys.required(
                    "address",
                    "an IP address and a port other than 0, such as `[::]:25`",
                    |value| {
                        let address: SocketAddr = value.as_str()?.parse().ok()?;
                        (address.port() != 0).then_some(address)
                    },
                )?,
            };
            keys.nothing_left()?;
            Ok(listener)
        })
        .collect()
}

fn is_protocol_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `name` is a host name of at least two labels, without a final
/// dot. A last label of digits makes it an IPv4 address.
fn is_host_name(name: &str) -> bool {
    let is_label = |label: &str| {
        (1..=HOST_LABEL_MAX_LEN).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    name.len() <= HOST_NAME_MAX_LEN
        && name.split('.').all(is_label)
        && name
            .rsplit_once('.')
            .is_some_and(|(_, last)| !last.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The keys of one table not read yet.
struct Keys {
    table: Table,
    prefix: String,
}

impl Keys {
    fn named(&self, key: &str) -> String {
        format!("{}{key}", self.prefix)
    }

    fn optional<T>(
        &mut self,
        key: &str,
        expected: &str,
        read: impl FnOnce(&Value) -> Option<T>,
    ) -> Result<Option<T>, BootstrapProblem> {
        let Some(value) = self.table.remove(key) else {
            return Ok(None);
        };
        match read(&value) {
            Some(value) => Ok(Some(value)),
            None => Err(BootstrapProblem::InvalidValue {
                key: self.named(key),
                expected: expected.to_owned(),
            }),
        }
    }

    fn required<T>(
        &mut self,
        key: &str,
        expected: &str,
        read: impl FnOnce(&Value) -> Option<T>,
    ) -> Result<T, BootstrapProblem> {
        self.optional(key, expected, read)?
            .ok_or_else(|| BootstrapProblem::MissingKey {
                key: self.named(key),
            })
    }

    fn nothing_left(&self) -> Result<(), BootstrapProblem> {
        match self.table.keys().next() {
            Some(key) => Err(BootstrapProblem::UnknownKey {
                key: self.named(key),
            }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_crypto::CREDENTIAL_NAME;

    use super::*;

    const MINIMAL: &str =
        "data_directory = \"/var/lib/tabellarius\"\nhost_name = \"mail.example.com\"\n";
    const LISTENER: &str = "[[listeners]]\nprotocol = \"smtp\"\naddress = \"[::]:25\"\n";

    fn problem(text: &str) -> BootstrapProblem {
        match Bootstrap::parse(text) {
            Ok(_) => panic!("accepted:\n{text}"),
            Err(problem) => problem,
        }
    }

    #[test]
    fn the_required_keys_alone_make_a_file() {
        assert_eq!(
            Bootstrap::parse(MINIMAL).expect("complete"),
            Bootstrap {
                data_directory: PathBuf::from("/var/lib/tabellarius"),
                host_name: "mail.example.com".to_owned(),
                log_level: LogLevel::Info,
                master_key_credential: CredentialName::new(CREDENTIAL_NAME).expect("a name"),
                listeners: Vec::new(),
            }
        );
    }

    #[test]
    fn every_key_is_read() {
        for (name, level) in LogLevel::ALL {
            let text = format!(
                "{MINIMAL}log_level = \"{name}\"\nmaster_key_credential = \"other\"\n{LISTENER}{LISTENER}"
            );
            let bootstrap = Bootstrap::parse(&text).expect("complete");
            assert_eq!(bootstrap.log_level, level);
            assert_eq!(bootstrap.master_key_credential.as_str(), "other");
            let listener = Listener {
                protocol: "smtp".to_owned(),
                address: "[::]:25".parse().expect("an address"),
            };
            assert_eq!(bootstrap.listeners, [listener.clone(), listener]);
        }
    }

    #[test]
    fn an_unknown_key_is_named_wherever_it_is() {
        for (text, unknown) in [
            (format!("{MINIMAL}hostname = \"a\"\n"), "hostname"),
            (format!("{MINIMAL}[admin]\norigin = \"a\"\n"), "admin"),
            (
                format!("{MINIMAL}{LISTENER}port = 25\n"),
                "listeners[0].port",
            ),
        ] {
            match problem(&text) {
                BootstrapProblem::UnknownKey { key } => assert_eq!(key, unknown),
                other => panic!("{other}"),
            }
        }
    }

    #[test]
    fn a_missing_key_is_named() {
        let without = |text: &str, key: &str| -> String {
            text.lines()
                .filter(|line| !line.starts_with(key))
                .map(|line| format!("{line}\n"))
                .collect()
        };
        for key in ["data_directory", "host_name"] {
            match problem(&without(MINIMAL, key)) {
                BootstrapProblem::MissingKey { key: named } => assert_eq!(named, key),
                other => panic!("{other}"),
            }
        }
        for key in ["protocol", "address"] {
            let text = format!("{MINIMAL}{LISTENER}{}", without(LISTENER, key));
            match problem(&text) {
                BootstrapProblem::MissingKey { key: named } => {
                    assert_eq!(named, format!("listeners[1].{key}"));
                }
                other => panic!("{other}"),
            }
        }
    }

    #[test]
    fn a_value_that_does_not_parse_names_its_key_and_not_itself() {
        let secret = "do-not-print-me!";
        for key in ["data_directory", "host_name", "log_level", "listeners"] {
            let mut lines: Vec<String> = MINIMAL.lines().map(str::to_owned).collect();
            lines.retain(|line| !line.starts_with(key));
            lines.push(format!("{key} = \"{secret}\""));
            let refused = problem(&lines.join("\n"));
            assert!(
                matches!(&refused, BootstrapProblem::InvalidValue { key: named, .. } if named == key),
                "{refused}"
            );
            assert!(!refused.to_string().contains(secret), "{refused}");
        }
        for (key, value) in [
            ("master_key_credential", "\"../key\""),
            ("log_level", "3"),
            ("listeners", "[1]"),
        ] {
            let refused = problem(&format!("{MINIMAL}{key} = {value}\n"));
            assert!(
                matches!(&refused, BootstrapProblem::InvalidValue { key: named, .. } if named == key),
                "{refused}"
            );
        }
        for address in [
            "mail.example.com:25",
            "192.0.2.10",
            "192.0.2.10:70000",
            "192.0.2.10:0",
            "",
        ] {
            let text =
                format!("{MINIMAL}[[listeners]]\nprotocol = \"smtp\"\naddress = \"{address}\"\n");
            let refused = problem(&text);
            assert!(
                matches!(&refused, BootstrapProblem::InvalidValue { key, .. } if key == "listeners[0].address"),
                "{refused}"
            );
        }
    }

    #[test]
    fn host_names_are_checked() {
        let label = "a".repeat(HOST_LABEL_MAX_LEN);
        assert!(is_host_name(&format!("{label}.example")));
        for refused in [
            "localhost",
            "mail.example.com.",
            "-a.example",
            "a-.example",
            "a..example",
            "a_b.example",
            "192.0.2.10:25",
            "192.0.2.10",
            "mail.10",
            &format!("{label}a.example"),
            &format!("{}example", "a.".repeat(HOST_NAME_MAX_LEN / 2)),
        ] {
            assert!(!is_host_name(refused), "{refused}");
        }
    }

    #[test]
    fn a_syntax_error_names_its_line() {
        assert!(matches!(
            problem(&format!("{MINIMAL}log_level = \n")),
            BootstrapProblem::Syntax { line: 3, .. }
        ));
    }

    #[test]
    fn a_file_that_cannot_be_read_whole_is_refused_with_its_path() {
        let path =
            std::env::temp_dir().join(format!("tabellarius-bootstrap-{}", std::process::id()));
        let load = || {
            let error = Bootstrap::load(&path).expect_err("refused");
            assert!(error.to_string().contains(&path.display().to_string()));
            error.problem
        };
        assert!(matches!(load(), BootstrapProblem::Unreadable(_)));
        rustix::fs::mkfifoat(rustix::fs::CWD, &path, rustix::fs::Mode::RUSR).expect("a FIFO");
        assert!(matches!(load(), BootstrapProblem::NotAFile));
        std::fs::remove_file(&path).expect("removed");
        let comment = "#".repeat(usize::try_from(BOOTSTRAP_FILE_MAX_BYTES).expect("small"));
        std::fs::write(&path, format!("{comment}\n")).expect("written");
        assert!(matches!(load(), BootstrapProblem::TooLarge));
        std::fs::write(&path, b"# \xff\n").expect("written");
        assert!(matches!(load(), BootstrapProblem::NotText));
        std::fs::remove_file(&path).expect("removed");
    }
}
