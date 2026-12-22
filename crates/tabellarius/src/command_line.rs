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
        ] {
            assert_ne!(parse(arguments).expect_err("refused").exit_code(), 0);
        }
    }
}
