//! The command line.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::admin_socket;
use crate::bootstrap::DEFAULT_PATH;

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
            &["admin", "--socket", "/tmp/a.sock", "status"],
            &["admin", "status", "--socket", "/tmp/a.sock"],
        ] {
            let Ok(Command::Admin(options)) = parse(arguments) else {
                panic!("{arguments:?} is not admin");
            };
            assert_eq!(options.socket_path(), PathBuf::from("/tmp/a.sock"));
        }
    }

    #[test]
    fn a_command_is_required_and_a_mistyped_one_is_refused() {
        for arguments in [&[][..], &["admin"], &["serv"], &["serve", "--port", "1"]] {
            assert_ne!(parse(arguments).expect_err("refused").exit_code(), 0);
        }
    }
}
