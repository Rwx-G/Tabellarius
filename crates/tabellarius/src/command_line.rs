//! The command line.

use std::path::PathBuf;

use clap::builder::NonEmptyStringValueParser;
use clap::{Args, Parser, Subcommand};

use crate::admin_socket;
use crate::bootstrap::DEFAULT_PATH;
use crate::exit_status;

/// Mail server and webmail in one binary.
#[derive(Debug, Parser)]
#[command(name = "tabellarius", version)]
pub(crate) struct CommandLine {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run the server, as the service user.
    Serve(ServeOptions),
    /// Administer the running server, as root or the service user.
    Admin(AdminOptions),
}

#[derive(Debug, Args)]
pub(crate) struct ServeOptions {
    /// The bootstrap file.
    #[arg(long, value_name = "FILE", default_value = DEFAULT_PATH)]
    pub(crate) config: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct AdminOptions {
    /// The admin socket of the server [default: admin.sock in
    /// $RUNTIME_DIRECTORY, or in /run/tabellarius].
    #[arg(long, value_name = "SOCKET", global = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: AdminCommand,
}

impl AdminOptions {
    pub(crate) fn socket_path(&self) -> PathBuf {
        self.socket.clone().unwrap_or_else(admin_socket::path)
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum AdminCommand {
    /// Show the version, uptime, databases, open intents and internal
    /// failures of the server.
    Status,
    /// Read and change the settings of the server.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Check the audit log of the server.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Show the conditions that need attention.
    Alerts {
        #[command(subcommand)]
        command: AlertsCommand,
    },
    /// Show how the server resolves names.
    Dns {
        #[command(subcommand)]
        command: DnsCommand,
    },
    /// Read, change and verify the domains the server receives mail for.
    Domain {
        #[command(subcommand)]
        command: DomainCommand,
    },
    /// The certificates of the server.
    Certificates {
        #[command(subcommand)]
        command: CertificatesCommand,
    },
}

/// Why a change is made.
#[derive(Debug, Args)]
pub(crate) struct Reason {
    /// Why, for the audit log.
    #[arg(long = "reason", value_name = "TEXT", value_parser = NonEmptyStringValueParser::new())]
    pub(crate) text: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DomainCommand {
    /// Receive mail for a domain. The change goes to the audit log.
    Add {
        /// The domain, in its Unicode form or in the one the DNS holds.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        #[command(flatten)]
        reason: Reason,
    },
    /// List the domains with their client host names.
    List,
    /// Receive no more mail for a domain, which nothing may use any more.
    /// Its client host names and its certificate go with it. The change goes
    /// to the audit log.
    Remove {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        #[command(flatten)]
        reason: Reason,
    },
    /// Check that the MX record of a domain names the mail host, and that its
    /// host names lead to the addresses of the mail host. The output shows
    /// those addresses: confirm that they are the ones of this server.
    #[command(after_help = domain_verify_statuses())]
    Verify {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
    },
    /// Change the names mail clients of a domain connect to.
    HostName {
        #[command(subcommand)]
        command: HostNameCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum HostNameCommand {
    /// Add a host name inside a domain. The change goes to the audit log.
    Add {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        /// The complete host name, such as `imap.example.org`.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        host_name: String,
        #[command(flatten)]
        reason: Reason,
    },
    /// Remove a host name. The change goes to the audit log.
    Remove {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        /// The host name, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        host_name: String,
        #[command(flatten)]
        reason: Reason,
    },
}

fn domain_verify_statuses() -> String {
    format!(
        "Exit status: {} when every check passed, {} when one failed or the DNS did not answer, another one when the server could not be asked or does not host the domain.",
        exit_status::SUCCESS,
        exit_status::DOMAIN_NOT_VERIFIED
    )
}

#[derive(Debug, Subcommand)]
pub(crate) enum CertificatesCommand {
    /// List the names of the server by certificate: the one in use, the
    /// names left out of it and why, and the last attempt at one.
    List,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AlertsCommand {
    /// List the alerts, the open ones first.
    List,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DnsCommand {
    /// Show whether DNS answers can be authenticated, and why not.
    Status,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Show every setting: its value, default, bounds and what a change of
    /// it entails.
    List,
    /// Show the value of a setting in use.
    Get {
        /// The key of the setting, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        key: String,
    },
    /// Change a setting. The change goes to the audit log.
    Set {
        /// The key of the setting, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        key: String,
        /// The new value: `true`, `42`, a duration such as `1500ms`, `30s`
        /// or `24h`, or a text.
        #[arg(allow_hyphen_values = true)]
        value: String,
        /// Why, for the audit log.
        #[arg(long, value_name = "TEXT", value_parser = NonEmptyStringValueParser::new())]
        reason: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuditCommand {
    /// Check that no entry of the audit log was altered or removed, and
    /// name the first that was.
    #[command(after_help = verify_statuses())]
    Verify,
}

fn verify_statuses() -> String {
    format!(
        "Exit status: {} when the log is intact, {} when it was altered, another one when it could not be checked.",
        exit_status::SUCCESS,
        exit_status::AUDIT_LOG_ALTERED
    )
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn parse(arguments: &[&str]) -> Result<Command, clap::Error> {
        CommandLine::try_parse_from(std::iter::once(&"tabellarius").chain(arguments))
            .map(|line| line.command)
    }

    #[test]
    fn the_definition_holds_together() {
        CommandLine::command().debug_assert();
    }

    #[test]
    fn serve_reads_the_default_file_unless_told_otherwise() {
        for (arguments, expected) in [
            (&["serve"][..], DEFAULT_PATH),
            (&["serve", "--config", "/tmp/other.toml"], "/tmp/other.toml"),
        ] {
            let Ok(Command::Serve(options)) = parse(arguments) else {
                panic!("{arguments:?} is not serve");
            };
            assert_eq!(options.config, PathBuf::from(expected));
        }
    }

    #[test]
    fn the_socket_is_an_option_of_every_admin_command() {
        for arguments in [
            &["admin", "--socket", "/tmp/a.sock", "status"][..],
            &["admin", "status", "--socket", "/tmp/a.sock"],
            &["admin", "alerts", "list", "--socket", "/tmp/a.sock"],
            &["admin", "dns", "status", "--socket", "/tmp/a.sock"],
            &["admin", "domain", "list", "--socket", "/tmp/a.sock"],
            &["admin", "certificates", "list", "--socket", "/tmp/a.sock"],
        ] {
            let Ok(Command::Admin(options)) = parse(arguments) else {
                panic!("{arguments:?} is not admin");
            };
            assert_eq!(options.socket_path(), PathBuf::from("/tmp/a.sock"));
        }
    }

    #[test]
    fn a_setting_is_changed_with_its_key_its_value_and_a_reason() {
        for (arguments, expected) in [
            (&["a.key", "3s"][..], ("a.key", "3s", None)),
            (&["a.key", "-3"], ("a.key", "-3", None)),
            (&["a.key", ""], ("a.key", "", None)),
            (
                &["--reason", "a test", "a.key", "x"],
                ("a.key", "x", Some("a test")),
            ),
            (
                &["a.key", "x", "--reason", "a test"],
                ("a.key", "x", Some("a test")),
            ),
        ] {
            let line = [&["admin", "config", "set"], arguments].concat();
            let Ok(Command::Admin(AdminOptions {
                command:
                    AdminCommand::Config {
                        command: ConfigCommand::Set { key, value, reason },
                    },
                ..
            })) = parse(&line)
            else {
                panic!("{line:?} is not a change");
            };
            assert_eq!((&*key, &*value, reason.as_deref()), expected);
        }
    }

    #[test]
    fn the_help_of_the_verification_tells_its_statuses() {
        let help = parse(&["admin", "audit", "verify", "--help"])
            .expect_err("the help")
            .to_string();
        let altered = exit_status::AUDIT_LOG_ALTERED;
        assert!(
            help.contains(&format!("{altered} when it was altered")),
            "{help}"
        );
    }

    #[test]
    fn a_domain_and_its_host_names_are_changed_with_a_reason() {
        let changed = |line: &[&str]| -> (Vec<String>, Option<String>) {
            let Ok(Command::Admin(AdminOptions {
                command: AdminCommand::Domain { command },
                ..
            })) = parse(&[&["admin", "domain"], line].concat())
            else {
                panic!("{line:?} is not about a domain");
            };
            match command {
                DomainCommand::Add { domain, reason }
                | DomainCommand::Remove { domain, reason } => (vec![domain], reason.text),
                DomainCommand::HostName {
                    command:
                        HostNameCommand::Add {
                            domain,
                            host_name,
                            reason,
                        }
                        | HostNameCommand::Remove {
                            domain,
                            host_name,
                            reason,
                        },
                } => (vec![domain, host_name], reason.text),
                other => panic!("{other:?} changes nothing"),
            }
        };
        for (line, names) in [
            (&["add", "a.example"][..], &["a.example"][..]),
            (&["remove", "a.example"], &["a.example"]),
            (
                &["host-name", "add", "a.example", "imap.a.example"],
                &["a.example", "imap.a.example"],
            ),
            (
                &["host-name", "remove", "a.example", "imap.a.example"],
                &["a.example", "imap.a.example"],
            ),
        ] {
            let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
            assert_eq!(changed(line), (names.clone(), None));
            let line = [line, &["--reason", "a test"]].concat();
            assert_eq!(changed(&line), (names, Some("a test".to_owned())));
        }
    }

    #[test]
    fn the_help_of_the_verification_of_a_domain_tells_its_statuses() {
        let help = parse(&["admin", "domain", "verify", "--help"])
            .expect_err("the help")
            .to_string();
        let not_verified = exit_status::DOMAIN_NOT_VERIFIED;
        assert!(
            help.contains(&format!("{not_verified} when one failed")),
            "{help}"
        );
        assert!(help.contains("does not host the domain"), "{help}");
    }

    #[test]
    fn a_command_is_required_and_a_mistyped_one_is_refused() {
        for arguments in [
            &[][..],
            &["admin"],
            &["serv"],
            &["serve", "--port", "1"],
            &["admin", "config"],
            &["admin", "config", "get"],
            &["admin", "config", "get", ""],
            &["admin", "config", "set", "a.key"],
            &["admin", "config", "set", "a.key", "x", "--reason", ""],
            &["admin", "audit"],
            &["admin", "alerts"],
            &["admin", "dns"],
            &["admin", "domain"],
            &["admin", "domain", "add"],
            &["admin", "domain", "add", ""],
            &["admin", "domain", "verify"],
            &[
                "admin",
                "domain",
                "verify",
                "a.example",
                "--reason",
                "a test",
            ],
            &["admin", "domain", "host-name"],
            &["admin", "domain", "host-name", "add", "a.example"],
        ] {
            assert_ne!(parse(arguments).expect_err("refused").exit_code(), 0);
        }
    }
}
