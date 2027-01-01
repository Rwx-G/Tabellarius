//! The command line.

use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use clap::builder::{NonEmptyStringValueParser, PossibleValuesParser};
use clap::{ArgGroup, Args, Parser, Subcommand};
use tabellarius_dnscheck::outbound::CheckName;
use tabellarius_dnscheck::preflight::NamedBlocklist;
use tabellarius_queue::DeliveryStatus;
use tabellarius_sandbox::Role;
use tabellarius_spam::{RefusalReason, TextHash};
use tabellarius_types::egress::reputation::{Provider, Service};
use tabellarius_types::id::{DeliveryId, SendingIdentityId};
use tabellarius_types::mta_sts::MtaStsMode;
use tabellarius_types::sending::SendingIdentityType;
use tabellarius_types::utc::Utc;
use tabellarius_types::week::Week;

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
    /// Use an account of the running server as its holder.
    Account(HolderOptions),
    /// Check what this host needs to send mail: outgoing port 25, reverse
    /// DNS, its clock, DNSSEC and blocklists. Whether mail from outside
    /// reaches it is not checked. It changes nothing, and runs before the
    /// first start or beside the server.
    #[command(after_help = preflight_statuses())]
    Preflight(PreflightOptions),
    /// Create the Master key of this host, as root.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Be a confined child of the server, which alone starts one.
    #[command(hide = true)]
    Sandbox(SandboxOptions),
}

#[derive(Debug, Args)]
pub(crate) struct SandboxOptions {
    /// What the child does.
    #[arg(long, value_name = "ROLE", value_parser = role)]
    pub(crate) role: Role,
}

fn role(name: &str) -> Result<Role, String> {
    let mut roles = Role::ALL.into_iter();
    roles
        .find(|role| role.name() == name)
        .ok_or_else(|| "there is no such role".to_owned())
}

#[derive(Debug, Args)]
pub(crate) struct PreflightOptions {
    /// The bootstrap file.
    #[arg(long, value_name = "FILE", default_value = DEFAULT_PATH)]
    pub(crate) config: PathBuf,
    /// A public address the host sends mail from, when it is behind address
    /// translation and cannot see it. Give it once per address. One that the
    /// host does see is checked as well.
    #[arg(long = "address", value_name = "ADDRESS")]
    pub(crate) addresses: Vec<IpAddr>,
    /// Ask this blocklist about each address, by its zone; `ZONE=CODE,CODE`
    /// with every code it documents, when it has others than 127.0.0.2. Give
    /// it once per list.
    #[arg(long = "blocklist", value_name = "ZONE")]
    pub(crate) blocklists: Vec<NamedBlocklist>,
}

fn preflight_statuses() -> String {
    format!(
        "Exit status: {} when no check failed and each one that is needed was made, {} otherwise, another one when the command could not do its work.",
        exit_status::SUCCESS,
        exit_status::PREFLIGHT_NOT_PASSED
    )
}

#[derive(Debug, Subcommand)]
pub(crate) enum KeysCommand {
    /// Create the Master key everything stored is encrypted under, as an
    /// encrypted systemd credential. An existing one is never replaced.
    Init(KeysInitOptions),
}

#[derive(Debug, Args)]
pub(crate) struct KeysInitOptions {
    /// The bootstrap file.
    #[arg(long, value_name = "FILE", default_value = DEFAULT_PATH)]
    pub(crate) config: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct ServeOptions {
    /// The bootstrap file.
    #[arg(long, value_name = "FILE", default_value = DEFAULT_PATH)]
    pub(crate) config: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct SocketOption {
    /// The admin socket of the server [default: admin.sock in
    /// $RUNTIME_DIRECTORY, or in /run/tabellarius].
    #[arg(long, value_name = "SOCKET", global = true)]
    socket: Option<PathBuf>,
}

impl SocketOption {
    pub(crate) fn path(&self) -> PathBuf {
        self.socket.clone().unwrap_or_else(admin_socket::path)
    }
}

#[derive(Debug, Args)]
pub(crate) struct AdminOptions {
    #[command(flatten)]
    pub(crate) socket: SocketOption,
    #[command(subcommand)]
    pub(crate) command: AdminCommand,
}

#[derive(Debug, Args)]
pub(crate) struct HolderOptions {
    #[command(flatten)]
    pub(crate) socket: SocketOption,
    #[command(subcommand)]
    pub(crate) command: HolderCommand,
}

/// The portal takes the place of these commands once it has a page for each.
#[derive(Debug, Subcommand)]
pub(crate) enum HolderCommand {
    /// Set the password of an account with its Activation link, as root or
    /// the service user. The link then the password are read from the
    /// standard input, one to a line, or asked for on a terminal, which shows
    /// neither: they are never given as arguments, where every user of the
    /// host could read them.
    Activate,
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
    /// Make, publish and rotate the DKIM keys that sign the mail of a domain.
    ///
    /// Every change goes to the audit log with the selectors of the keys. No
    /// command shows a private key.
    Dkim {
        #[command(subcommand)]
        command: DkimCommand,
    },
    /// Read and rotate the key that signs the address bounces come back to.
    BounceKey {
        #[command(subcommand)]
        command: BounceKeyCommand,
    },
    /// Read and change the accounts that receive mail.
    ///
    /// Every change goes to the audit log, which names the account by a
    /// pseudonym.
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Read and change the Aliases: addresses that lead to accounts.
    ///
    /// Every change goes to the audit log, which names the Alias and the
    /// accounts by pseudonyms.
    Alias {
        #[command(subcommand)]
        command: AliasCommand,
    },
    /// Read and change the Sending identities: applications that send without
    /// an account.
    ///
    /// Every change goes to the audit log with the name of the identity.
    SendingIdentity {
        #[command(subcommand)]
        command: SendingIdentityCommand,
    },
    /// Find what became of the messages applications sent, and read a Delivery
    /// record.
    ///
    /// It shows who was written to, so each search and each record goes to the audit
    /// log first, which never has an address.
    Delivery {
        #[command(subcommand)]
        command: DeliveryCommand,
    },
    /// Show why the spam filter did what it did, change the texts it knows again, or
    /// have it forget.
    Spam {
        #[command(subcommand)]
        command: SpamCommand,
    },
    /// Judge the mail of another server without delivering it. The setting
    /// `spam.shadow.source` turns this on.
    Shadow {
        #[command(subcommand)]
        command: ShadowCommand,
    },
    /// The time the store has recorded, beside the clock of the host.
    Clock {
        #[command(subcommand)]
        command: ClockCommand,
    },
    /// Whether mail may leave the server. It may not until the checks of
    /// `tabellarius preflight` let it.
    Outbound {
        #[command(subcommand)]
        command: OutboundCommand,
    },
    /// The certificates of the server.
    Certificates {
        #[command(subcommand)]
        command: CertificatesCommand,
    },
    /// The services that say what is known of an address, a domain or a file.
    /// The settings `reputation.*` switch each of them.
    Reputation {
        #[command(subcommand)]
        command: ReputationCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum OutboundCommand {
    /// Show whether mail may leave, which checks were overridden, the addresses
    /// it leaves from, and whether IPv6 is used.
    Status,
    /// Let mail leave, once the checks of `tabellarius preflight` pass. They are
    /// made now, by this command, and shown. The change goes to the audit log.
    Enable(EnableOptions),
    /// Let no mail leave any more. The change goes to the audit log.
    Disable {
        #[command(flatten)]
        reason: Reason,
    },
}

#[derive(Debug, Args)]
pub(crate) struct EnableOptions {
    #[command(flatten)]
    pub(crate) checks: PreflightOptions,
    /// Let mail leave although this check failed or could not be made. The
    /// setting and the audit log keep its name. Give it once per check.
    #[arg(
        long = "override",
        value_name = "CHECK",
        value_parser = PossibleValuesParser::new(CheckName::ALL.map(CheckName::as_str))
    )]
    pub(crate) overrides: Vec<String>,
    #[command(flatten)]
    pub(crate) reason: Reason,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReputationCommand {
    /// Show each service that is on, with whether it answers this host, what
    /// it learns and its terms, then the services that are off.
    List,
    /// Test now whether a service answers this host, or every service that is
    /// on. One that is off is not asked.
    Test {
        /// The service.
        #[arg(value_parser = PossibleValuesParser::new(Service::CATALOG.iter().map(Service::name)))]
        name: Option<String>,
    },
    /// Set or remove the key a provider gave you for its services.
    Key {
        #[command(subcommand)]
        command: ReputationKeyCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReputationKeyCommand {
    /// Set the key of a provider, in the place of an earlier one. It is read
    /// from the standard input, or asked for on a terminal, which does not
    /// show it: it is never given as an argument, where every user of the
    /// host could read it. Nothing shows it afterwards. The change goes to
    /// the audit log, without the key.
    Set {
        /// Who gave the key.
        #[arg(value_parser = PossibleValuesParser::new(Provider::ALL.map(Provider::as_str)))]
        provider: String,
        #[command(flatten)]
        reason: Reason,
    },
    /// Remove the key of a provider. The change goes to the audit log.
    Remove {
        /// Who gave the key.
        #[arg(value_parser = PossibleValuesParser::new(Provider::ALL.map(Provider::as_str)))]
        provider: String,
        #[command(flatten)]
        reason: Reason,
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
        /// The account, of any domain, that gets the mail of the postmaster
        /// and abuse addresses of this one [default: the first account
        /// created in the domain].
        #[arg(long, value_name = "ADDRESS", value_parser = NonEmptyStringValueParser::new())]
        postmaster_account: Option<String>,
        #[command(flatten)]
        reason: Reason,
    },
    /// Choose the account that gets the mail of the postmaster and abuse
    /// addresses of a domain. The change goes to the audit log.
    SetPostmaster {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        /// The address of the account, in any domain of the server.
        #[arg(value_name = "ADDRESS", value_parser = NonEmptyStringValueParser::new())]
        account: String,
        #[command(flatten)]
        reason: Reason,
    },
    /// Choose the account that gets the mail for the addresses of a domain
    /// that lead nowhere else, in place of the one chosen before. The change
    /// goes to the audit log.
    SetCatchAll {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        /// The address of the account, in any domain of the server.
        #[arg(value_name = "ADDRESS", value_parser = NonEmptyStringValueParser::new())]
        account: String,
        #[command(flatten)]
        reason: Reason,
    },
    /// Refuse the mail for the addresses of a domain that lead nowhere. The
    /// change goes to the audit log.
    ClearCatchAll {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        #[command(flatten)]
        reason: Reason,
    },
    /// List the domains with the mode of their MTA-STS policy, their client
    /// host names, their postmaster account and their Catch-all.
    List,
    /// Receive no more mail for a domain, which nothing may use any more.
    /// Its client host names, the mode of its MTA-STS policy, its Catch-all,
    /// its certificate and its DKIM keys go with it: added again, it needs new
    /// DKIM keys and their new records. On the same day these have the names of
    /// the old ones: replace the old records, and wait until their TTL is over
    /// before `dkim confirm`, or signatures fail until then. The change goes to
    /// the audit log.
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
    /// Set the mode of the MTA-STS policy of a domain, which tells the mail
    /// servers that send to it whether to insist on a verified TLS
    /// connection. It is served at once, and a server that holds an earlier
    /// policy looks at it only once the `id` in the TXT record `_mta-sts` of
    /// the domain changes, or once the `max_age` of the one it holds ends. The
    /// change goes to the audit log.
    SetMtaSts {
        /// The domain, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: String,
        /// `enforce` refuses delivery without one, `testing` only reports it,
        /// `none` withdraws the policy.
        #[arg(value_parser = PossibleValuesParser::new(MtaStsMode::ALL.map(MtaStsMode::name)))]
        mode: String,
        #[command(flatten)]
        reason: Reason,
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

/// The Hosted domain whose DKIM keys a change is about, and why it is made.
#[derive(Debug, Args)]
pub(crate) struct OfDkimKeys {
    /// The domain, as `domain list` shows it.
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    pub(crate) domain: String,
    #[command(flatten)]
    pub(crate) reason: Reason,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DkimCommand {
    /// Make a key of each type the domain has none of, and show the records to
    /// publish. The keys sign nothing until `confirm`.
    Create(OfDkimKeys),
    /// Make a new key of each type, and show the records to publish. Those that
    /// sign go on until `confirm` has the new ones take their place.
    Rotate(OfDkimKeys),
    /// Have the keys that wait sign, once each nameserver of the domain has
    /// their records. Those they replace are retired: their private keys are
    /// deleted, and their records stay published until the date `show` gives.
    Confirm {
        #[command(flatten)]
        keys: OfDkimKeys,
        /// Do not look for the records, which the audit log then says. A
        /// signature counts as none for a receiver that does not find its
        /// record.
        #[arg(long)]
        unchecked: bool,
    },
    /// Delete the keys that wait. Those that sign go on.
    Discard(OfDkimKeys),
    /// Show the keys of a domain with their states and their records, or those
    /// of every domain.
    Show {
        /// The domain, as `domain list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        domain: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum BounceKeyCommand {
    /// Show the key that signs and those bounces are still taken for.
    Show,
    /// Make another key, which signs from now on: who learned the one before can
    /// forge no bounce once it is no longer taken, at the time `show` gives. The
    /// change goes to the audit log.
    Rotate {
        #[command(flatten)]
        reason: Reason,
    },
}

/// The Sending identity a change is about, and why it is made.
#[derive(Debug, Args)]
pub(crate) struct OfSendingIdentity {
    /// The name of the identity.
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    pub(crate) name: String,
    #[command(flatten)]
    pub(crate) reason: Reason,
}

/// How much a Sending identity sends.
#[derive(Debug, Args)]
pub(crate) struct SendingLimitOptions {
    /// The most recipients in a minute.
    #[arg(long, value_name = "RECIPIENTS")]
    pub(crate) per_minute: Option<u32>,
    /// The most recipients in an hour.
    #[arg(long, value_name = "RECIPIENTS")]
    pub(crate) per_hour: Option<u32>,
    /// The most recipients in a day.
    #[arg(long, value_name = "RECIPIENTS")]
    pub(crate) per_day: Option<u32>,
    /// The most recipients of one message.
    #[arg(long, value_name = "RECIPIENTS")]
    pub(crate) per_message: Option<u32>,
    /// How long mail that is not delivered is tried again before it is given
    /// up, in seconds.
    #[arg(long, value_name = "SECONDS")]
    pub(crate) queue_expiry: Option<u32>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SendingIdentityCommand {
    /// Create a Sending identity. It signs in once it has a credential, to
    /// send and for nothing else.
    ///
    /// Its name is what it signs in with, and never changes: ASCII letters,
    /// digits, `-`, `_` and `.`, with a letter or a digit at both ends. The
    /// name stays in the audit log once the identity is deleted: name no person
    /// in it.
    Create {
        #[command(flatten)]
        identity: OfSendingIdentity,
        /// What it sends, which never changes.
        #[arg(long = "type", value_name = "TYPE", value_parser = PossibleValuesParser::new(SendingIdentityType::ALL.map(SendingIdentityType::name)))]
        kind: String,
        /// An address it may send as, in a domain of the server, given once
        /// for each. One `*` before the `@` stands for any characters.
        #[arg(
            long = "sender",
            value_name = "ADDRESS",
            required = true,
            value_parser = NonEmptyStringValueParser::new()
        )]
        senders: Vec<String>,
        /// An address or a network it signs in from, such as 192.0.2.0/24,
        /// given once for each [default: every address].
        #[arg(
            long = "source",
            value_name = "NETWORK",
            value_parser = NonEmptyStringValueParser::new()
        )]
        sources: Vec<String>,
        #[command(flatten)]
        limits: SendingLimitOptions,
    },
    /// List the Sending identities: their id, their state, their type and
    /// their name.
    List,
    /// Show a Sending identity.
    Show {
        /// The name of the identity.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        name: String,
    },
    /// Replace what is given of a Sending identity. When its sources change,
    /// its sessions end.
    Change {
        #[command(flatten)]
        identity: OfSendingIdentity,
        /// An address it may send as from now on, given once for each: they
        /// take the place of all it had.
        #[arg(
            long = "sender",
            value_name = "ADDRESS",
            value_parser = NonEmptyStringValueParser::new()
        )]
        senders: Vec<String>,
        /// An address or a network it signs in from from now on, given once
        /// for each: they take the place of all it had.
        #[arg(
            long = "source",
            value_name = "NETWORK",
            value_parser = NonEmptyStringValueParser::new()
        )]
        sources: Vec<String>,
        /// Have it sign in from every address.
        #[arg(long, conflicts_with = "sources")]
        any_source: bool,
        #[command(flatten)]
        limits: SendingLimitOptions,
    },
    /// Suspend a Sending identity: it signs in nowhere, its sessions end, and
    /// it keeps its credentials.
    Suspend(OfSendingIdentity),
    /// Have a suspended Sending identity sign in again.
    Resume(OfSendingIdentity),
    /// Delete a Sending identity with its credentials. Its sessions end, and
    /// its name is free.
    Delete(OfSendingIdentity),
    /// Create, list and revoke the credentials of a Sending identity.
    ///
    /// Every change goes to the audit log, which names the credential by its id
    /// and never has its label.
    Credential {
        #[command(subcommand)]
        command: SendingCredentialCommand,
    },
    /// List the recipients a Sending identity writes to no more, since their
    /// server said that the address is none, and take one off.
    ///
    /// Each reading and each removal goes to the audit log first, which never
    /// has an address.
    Suppression {
        #[command(subcommand)]
        command: SuppressionCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum SuppressionCommand {
    /// List the recipients in the order of their addresses, each with the
    /// answer that put it there, since when and until when.
    List {
        /// The name of the identity.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        name: String,
        /// Only those with this in their address.
        #[arg(long, value_name = "PART", value_parser = NonEmptyStringValueParser::new())]
        search: Option<String>,
        /// The page after the one that ended with this address.
        #[arg(long, value_name = "ADDRESS", value_parser = NonEmptyStringValueParser::new())]
        after: Option<String>,
    },
    /// Take a recipient off the list: the identity writes to it again. A new
    /// failure puts it back.
    Remove {
        #[command(flatten)]
        identity: OfSendingIdentity,
        /// The address of the recipient.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        recipient: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum SendingCredentialCommand {
    /// Create a credential. The answer has its secret, which is shown this
    /// once. To replace one, create another, then revoke the first.
    Create {
        #[command(flatten)]
        identity: OfSendingIdentity,
        /// What tells it from the others, such as the host that has it.
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        label: String,
    },
    /// List the credentials of a Sending identity with their last use. No
    /// secret is shown.
    List {
        /// The name of the identity.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        name: String,
    },
    /// Revoke a credential: nothing signs in with it any more, and the
    /// sessions it opened end.
    Revoke {
        #[command(flatten)]
        identity: OfSendingIdentity,
        /// Its id, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        id: String,
    },
}

/// The account a change is about, and why it is made.
#[derive(Debug, Args)]
pub(crate) struct OfAccount {
    /// The address of the account.
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    pub(crate) address: String,
    #[command(flatten)]
    pub(crate) reason: Reason,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AccountCommand {
    /// Create an account and its Mailboxes. The answer has the Activation
    /// link its holder sets a password with, which is shown this once.
    Create(OfAccount),
    /// Issue a new Activation link for an account, in the place of any
    /// earlier one. It is shown this once. The password of the account works
    /// until its holder sets another with the link, unless it is revoked.
    ResetPassword {
        #[command(flatten)]
        account: OfAccount,
        /// Revoke the password of the account at once, for one somebody else
        /// has: nobody signs in with a password until the link is used.
        #[arg(long)]
        revoke_password: bool,
    },
    /// List the accounts: their id, their state and their address.
    List,
    /// Show an account with its quota and the addresses it may send as.
    Show {
        /// The address of the account.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        address: String,
    },
    /// Suspend an account: nobody signs in to it, and it still receives mail.
    Suspend(OfAccount),
    /// Make a suspended account active again.
    Resume(OfAccount),
    /// Give an account another address. The one it had goes to a new holder
    /// once no account may send as it.
    Rename {
        #[command(flatten)]
        account: OfAccount,
        /// The new address.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        new_address: String,
    },
    /// Close an account: it receives no more mail, and its address stays
    /// taken. What led to it beside its address is shown. `undelete` opens it
    /// again.
    Delete(OfAccount),
    /// Give a closed account the state it had when it was closed.
    Undelete(OfAccount),
    /// Set how much an account may store, which this version does not
    /// enforce.
    SetQuota {
        #[command(flatten)]
        account: OfAccount,
        /// The quota in bytes, or `none`.
        #[arg(value_name = "BYTES")]
        quota: Quota,
    },
    /// Let an account send as an address beside its own.
    GrantSendAs {
        #[command(flatten)]
        account: OfAccount,
        /// The address to send as, in a domain of the server.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        send_as: String,
    },
    /// Create, list and revoke the App passwords of an account: a secret for
    /// one device, which opens what it was made for and nothing else.
    ///
    /// Every change goes to the audit log, which names the App password by its
    /// id and never has its label.
    AppPassword {
        #[command(subcommand)]
        command: AppPasswordCommand,
    },
    /// Take back what `grant-send-as` gave.
    RevokeSendAs {
        #[command(flatten)]
        account: OfAccount,
        /// The address to send as.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        send_as: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AppPasswordCommand {
    /// Create an App password. The answer has its secret, which is shown this
    /// once.
    Create {
        #[command(flatten)]
        account: OfAccount,
        /// What tells it from the others for its holder, such as the name of
        /// the device.
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        label: String,
        /// The protocol it opens, given once for each.
        #[arg(
            long = "scope",
            value_name = "SCOPE",
            required = true,
            value_parser = NonEmptyStringValueParser::new()
        )]
        scopes: Vec<String>,
    },
    /// List the App passwords of an account with what each opens and its last
    /// use. No secret is shown.
    List {
        /// The address of the account.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        address: String,
    },
    /// Revoke an App password: nothing signs in with it any more, and the
    /// sessions it opened end.
    Revoke {
        #[command(flatten)]
        account: OfAccount,
        /// Its id, as `list` shows it.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        id: String,
    },
}

/// The Alias a change is about.
#[derive(Debug, Args)]
pub(crate) struct OfAlias {
    /// The address of the Alias.
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    pub(crate) address: String,
    #[command(flatten)]
    pub(crate) reason: Reason,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AliasCommand {
    /// Create an Alias.
    Create {
        #[command(flatten)]
        alias: OfAlias,
        /// The addresses of the accounts it leads to, in any domain of the
        /// server.
        #[arg(
            value_name = "ACCOUNT",
            required = true,
            value_parser = NonEmptyStringValueParser::new()
        )]
        targets: Vec<String>,
    },
    /// List the Aliases and how many accounts each leads to.
    List,
    /// Show the accounts an Alias leads to.
    Show {
        /// The address of the Alias.
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        address: String,
    },
    /// Make an Alias lead to one more account.
    AddTarget {
        #[command(flatten)]
        alias: OfAlias,
        /// The address of the account.
        #[arg(value_name = "ACCOUNT", value_parser = NonEmptyStringValueParser::new())]
        target: String,
    },
    /// Make an Alias lead to an account no longer. The last one stays: delete
    /// the Alias instead. While all the others are closed, mail to the Alias
    /// is refused, which is said.
    RemoveTarget {
        #[command(flatten)]
        alias: OfAlias,
        /// The address of the account.
        #[arg(value_name = "ACCOUNT", value_parser = NonEmptyStringValueParser::new())]
        target: String,
    },
    /// Delete an Alias. Its address goes to a new holder once no account may
    /// send as it: those that may are shown. From then on the entries of the
    /// audit log about the Alias do not tell which address it had; the
    /// operation log keeps it until it is truncated, and nothing truncates it
    /// yet.
    Delete(OfAlias),
}

#[derive(Debug, Subcommand)]
pub(crate) enum SpamCommand {
    /// Show why a message of an account is in the Inbox or in Junk: its score,
    /// the thresholds there were and what each layer of the filter found. It
    /// shows who wrote to whom, so it goes to the audit log first.
    #[command(group = ArgGroup::new("message").required(true).args(["message_id", "mailbox"]))]
    Explain {
        #[command(flatten)]
        account: OfAccount,
        /// The Message-ID of the message. If several have it, the latest are
        /// shown, and whether there are others.
        #[arg(long, value_name = "ID", value_parser = NonEmptyStringValueParser::new())]
        message_id: Option<String>,
        /// The Mailbox the message is in, with `--uid`.
        #[arg(
            long,
            value_name = "NAME",
            requires = "uid",
            value_parser = NonEmptyStringValueParser::new()
        )]
        mailbox: Option<String>,
        /// The UID of the message in this Mailbox.
        #[arg(long, value_name = "UID", requires = "mailbox")]
        uid: Option<u32>,
    },
    /// List the messages the filter refused, the latest first and one page at a
    /// time: those that agree to every option. Past some refusals in an hour,
    /// for a network of clients or for all of them, the others are counted and
    /// not detailed. It shows who wrote to whom, so it goes to the audit log
    /// first.
    Rejections(RejectionOptions),
    /// Show how often the filter was wrong, by account and week: the messages it put
    /// in the Inbox that a User moved to Junk, and those it put in Junk that a User
    /// took out. A message counts in the week it was received in, whenever it was
    /// moved. The figures alone are not in the audit log.
    Metric(MetricOptions),
    /// Read and change the list of texts that count as spam when a message says
    /// nearly the same.
    Texts {
        #[command(subcommand)]
        command: SpamTextCommand,
    },
    /// Have an account forget what the filter learned from its mail, and what its User
    /// said of senders. What came or was moved until now is not learned again. Its
    /// address books stay. This goes to the audit log first.
    Forget {
        #[command(flatten)]
        account: OfAccount,
        /// Forget only the spam that was so obvious that nobody had to move it.
        #[arg(long)]
        obvious: bool,
        /// Do not ask first.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum SpamTextCommand {
    /// Put the text of a message on the list, or begin its 90 days again. The
    /// change goes to the audit log.
    Add(OfText),
    /// Take a text off the list. The change goes to the audit log.
    Remove(OfText),
    /// List the texts, the latest first.
    List,
}

/// The text a change is about, and why it is made.
#[derive(Debug, Args)]
pub(crate) struct OfText {
    /// The hash of the text, as `tabellarius admin spam explain` shows it.
    #[arg(value_name = "HASH")]
    pub(crate) hash: TextHash,
    #[command(flatten)]
    pub(crate) reason: Reason,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ShadowCommand {
    /// Show whether copies are taken, what was counted of them, what is wrong, and
    /// the reports of the Shadow modes that ended.
    Status,
    /// Print a link that opens the sample in a browser, where its messages are
    /// labeled. It works once, for a few minutes, and ends the link and the
    /// session before it.
    Label,
    /// Show what the labels say of the filter, week by week, and what they do not
    /// say yet.
    Report,
    /// Turn the mode off and destroy its sample with its labels: the setting
    /// `spam.shadow.source` is emptied and the report is kept. To stop the copies
    /// alone, empty the setting.
    End {
        /// Do not ask.
        #[arg(long)]
        yes: bool,
        /// Destroy a sample that cannot be read, whose report then says nothing.
        #[arg(long)]
        lost: bool,
        #[command(flatten)]
        reason: Reason,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ClockCommand {
    /// Show whether the store follows the clock of the host.
    Status,
    /// Set the time of the store back to the clock of the host, after the clock
    /// ran ahead and was set right. It is refused while the clock itself is too
    /// far ahead. The change goes to the audit log.
    Reset {
        /// Do not ask.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        reason: Reason,
    },
}

/// Which figures are shown.
#[derive(Debug, Args)]
pub(crate) struct MetricOptions {
    /// The address of an account; every account without it.
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    pub(crate) address: Option<String>,
    /// From this week on (ISO 8601, in UTC), such as `2026-W49`. Without it, eight
    /// weeks are shown.
    #[arg(long, value_name = "WEEK")]
    pub(crate) from: Option<Week>,
    /// Up to this week, which is the one under way when nothing is said.
    #[arg(long, value_name = "WEEK")]
    pub(crate) to: Option<Week>,
    /// Also list the messages of the account the filter was wrong about, with where
    /// they are now for `explain`. This goes to the audit log first.
    #[arg(long, requires = "address")]
    pub(crate) messages: bool,
    /// Why the messages are listed, for the audit log.
    #[arg(long, value_name = "TEXT", requires = "messages")]
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct RejectionOptions {
    /// From this day or time on, in UTC, such as `2026-12-06` or
    /// `2026-12-06 14:30:00`.
    #[arg(long, value_name = "TIME", value_parser = moment)]
    pub(crate) since: Option<Utc>,
    /// Before this day or time, in UTC.
    #[arg(long, value_name = "TIME", value_parser = moment)]
    pub(crate) until: Option<Utc>,
    /// The domain of the sender.
    #[arg(long, value_name = "DOMAIN", value_parser = NonEmptyStringValueParser::new())]
    pub(crate) sender_domain: Option<String>,
    /// The address of a recipient.
    #[arg(long, value_name = "ADDRESS", value_parser = NonEmptyStringValueParser::new())]
    pub(crate) recipient: Option<String>,
    /// Why they were refused.
    #[arg(long, value_parser = PossibleValuesParser::new(RefusalReason::all().map(RefusalReason::code)))]
    pub(crate) reason: Option<String>,
    /// The page after the one that ended with this.
    #[arg(long, value_name = "PLACE", value_parser = NonEmptyStringValueParser::new())]
    pub(crate) after: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DeliveryCommand {
    /// List the Delivery records, the latest submission first and one page at a
    /// time: those that agree to every option.
    Search(DeliveryOptions),
    /// Show a Delivery record: each attempt, what the other server answered and, when
    /// it is known, what that means.
    Show {
        /// The id of the record, as the list has it.
        id: DeliveryId,
    },
}

#[derive(Debug, Args)]
pub(crate) struct DeliveryOptions {
    /// The name of the Sending identity that sent them.
    #[arg(long, value_name = "NAME", value_parser = NonEmptyStringValueParser::new())]
    pub(crate) identity: Option<String>,
    /// The id of the Sending identity that sent them, which may be deleted.
    #[arg(long, value_name = "ID", conflicts_with = "identity")]
    pub(crate) identity_id: Option<SendingIdentityId>,
    /// The whole address of the recipient, whatever its case.
    #[arg(long, value_name = "ADDRESS", value_parser = NonEmptyStringValueParser::new())]
    pub(crate) recipient: Option<String>,
    /// Submitted from this day or time on, in UTC, such as `2026-12-06` or
    /// `2026-12-06 14:30:00`.
    #[arg(long, value_name = "TIME", value_parser = moment)]
    pub(crate) since: Option<Utc>,
    /// Submitted before this day or time, in UTC.
    #[arg(long, value_name = "TIME", value_parser = moment)]
    pub(crate) until: Option<Utc>,
    /// Where they stand now.
    #[arg(long, value_parser = PossibleValuesParser::new(DeliveryStatus::of_records().map(DeliveryStatus::name)))]
    pub(crate) status: Option<String>,
    /// The page after the one that ended with this.
    #[arg(long, value_name = "PLACE", value_parser = NonEmptyStringValueParser::new())]
    pub(crate) after: Option<String>,
}

fn moment(text: &str) -> Result<Utc, &'static str> {
    Utc::parse(text).ok_or("a time is a day such as 2026-12-06, or one with a time of the day such as 2026-12-06 14:30:00")
}

/// A quota as it is typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Quota(pub(crate) Option<u64>);

impl FromStr for Quota {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "none" {
            return Ok(Self(None));
        }
        text.parse()
            .map(|bytes| Self(Some(bytes)))
            .map_err(|_| "a quota is a number of bytes, or `none`")
    }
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
    /// List the names of the server by certificate: the one in use and when it
    /// expires, the names left out of it and why, the DNS records to publish
    /// for it, and the last attempt at one.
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
        /// or `90d`, or a text.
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
    use tabellarius_types::id::AllocatedId;
    use tabellarius_types::limits::{SPAM_METRIC_WEEKS, SPAM_TEXT_RETENTION};

    use super::*;

    fn parse(arguments: &[&str]) -> Result<Command, clap::Error> {
        CommandLine::try_parse_from(std::iter::once(&"tabellarius").chain(arguments))
            .map(|line| line.command)
    }

    /// The help of `command`, on one line.
    fn help(command: &[&str]) -> String {
        let shown = parse(&[command, &["--help"]].concat());
        let shown = shown.expect_err("the help").to_string();
        shown.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// `clap` shows the documentation of a variant in the place of that of the
    /// type it holds, which is then nowhere.
    #[test]
    fn the_help_says_what_goes_to_the_audit_log() {
        for (command, says) in [
            (&["account"][..], "names the account by a pseudonym"),
            (&["dkim"], "with the selectors of the keys"),
            (&["dkim", "confirm"], "which the audit log then says"),
            (&["bounce-key", "rotate"], "goes to the audit log"),
            (&["account", "app-password"], "never has its label"),
            (&["alias"], "the Alias and the accounts by pseudonyms"),
            (&["delivery"], "goes to the audit log first"),
            (&["spam", "explain"], "goes to the audit log first"),
            (&["spam", "rejections"], "goes to the audit log first"),
            (&["spam", "rejections"], "agree to every option"),
            (&["spam", "forget"], "goes to the audit log first"),
        ] {
            let help = help(&[&["admin"], command].concat());
            assert!(help.contains(says), "{help}");
        }
    }

    #[test]
    fn a_search_of_the_history_takes_every_filter_and_one_identity() {
        let search =
            |options: &[&str]| parse(&[&["admin", "delivery", "search"], options].concat());
        let id = SendingIdentityId::from_allocated(std::num::NonZeroU64::MIN).to_string();
        let options = [
            "--identity-id",
            &id,
            "--recipient",
            "user01@example.net",
            "--since",
            "2026-12-06",
            "--until",
            "2026-12-06 14:30:00",
            "--status",
            "bounced-async",
            "--after=-1.2",
        ];
        let Ok(Command::Admin(AdminOptions {
            command:
                AdminCommand::Delivery {
                    command: DeliveryCommand::Search(options),
                },
            ..
        })) = search(&options)
        else {
            panic!("not a search");
        };
        let identity = options.identity_id.map(|id| id.to_string());
        assert_eq!(identity.as_ref(), Some(&id));
        assert_eq!(options.recipient.as_deref(), Some("user01@example.net"));
        assert_eq!(options.since.map(|since| since.0), Some(1_796_515_200_000));
        assert_eq!(options.until.map(|until| until.0), Some(1_796_567_400_000));
        assert_eq!(options.status.as_deref(), Some("bounced-async"));
        assert_eq!(options.after.as_deref(), Some("-1.2"));
        assert!(search(&[]).is_ok());
        for status in DeliveryStatus::ALL {
            use DeliveryStatus::{Submitted, Unsubscribed};
            let is_one = !matches!(status, Submitted | Unsubscribed);
            assert_eq!(search(&["--status", status.name()]).is_ok(), is_one);
        }
        for refused in [
            &["--identity", "shop", "--identity-id", &id][..],
            &["--identity-id", "0"],
            &["--since", "yesterday"],
            &["--recipient", ""],
        ] {
            assert!(search(refused).is_err(), "{refused:?}");
        }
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

    /// As the server starts it, and as nobody has to know.
    #[test]
    fn the_sandbox_is_a_command_the_help_does_not_show() {
        for expected in Role::ALL {
            let Ok(Command::Sandbox(options)) = parse(&["sandbox", "--role", expected.name()])
            else {
                panic!("not the sandbox");
            };
            assert_eq!(options.role, expected);
        }
        for refused in [&["sandbox"][..], &["sandbox", "--role", "other"]] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
        let help = parse(&["--help"]).expect_err("the help").to_string();
        assert!(
            help.contains("preflight") && !help.contains("sandbox"),
            "{help}"
        );
    }

    #[test]
    fn the_checks_of_a_host_take_its_addresses_and_blocklists() {
        let Ok(Command::Preflight(options)) = parse(&["preflight"]) else {
            panic!("not the checks");
        };
        assert_eq!(options.config, PathBuf::from(DEFAULT_PATH));
        assert!(options.addresses.is_empty() && options.blocklists.is_empty());
        let line = [
            "preflight",
            "--address",
            "192.0.2.25",
            "--address",
            "2001:db8::25",
            "--blocklist",
            "bl.example.org",
            "--blocklist",
            "zen.example.org=127.0.0.2,127.0.0.3",
        ];
        let Ok(Command::Preflight(options)) = parse(&line) else {
            panic!("not the checks");
        };
        assert_eq!((options.addresses.len(), options.blocklists.len()), (2, 2));
        let help = parse(&["preflight", "--help"])
            .expect_err("the help")
            .to_string();
        let not_passed = exit_status::PREFLIGHT_NOT_PASSED;
        assert!(help.contains(&format!("{not_passed} otherwise")), "{help}");
    }

    #[test]
    fn mail_is_let_out_with_the_options_of_the_checks_and_what_is_overridden() {
        let line = [
            "admin",
            "outbound",
            "enable",
            "--address",
            "192.0.2.25",
            "--reason",
            "a test",
        ];
        let named = CheckName::ALL.map(|check| ["--override", check.as_str()]);
        let line = [&line[..], &named.concat()].concat();
        let Ok(Command::Admin(AdminOptions {
            command:
                AdminCommand::Outbound {
                    command: OutboundCommand::Enable(options),
                },
            ..
        })) = parse(&line)
        else {
            panic!("not the command");
        };
        assert_eq!(options.checks.config, PathBuf::from(DEFAULT_PATH));
        assert_eq!(options.checks.addresses.len(), 1);
        assert_eq!(options.overrides, CheckName::ALL.map(CheckName::as_str));
        assert_eq!(options.reason.text.as_deref(), Some("a test"));
    }

    #[test]
    fn a_master_key_is_created_from_the_default_file_unless_told_otherwise() {
        for (arguments, expected) in [
            (&["keys", "init"][..], DEFAULT_PATH),
            (
                &["keys", "init", "--config", "/tmp/other.toml"],
                "/tmp/other.toml",
            ),
        ] {
            let Ok(Command::Keys {
                command: KeysCommand::Init(options),
            }) = parse(arguments)
            else {
                panic!("{arguments:?} creates no key");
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
            &["admin", "alias", "list", "--socket", "/tmp/a.sock"],
        ] {
            let Ok(Command::Admin(options)) = parse(arguments) else {
                panic!("{arguments:?} is not admin");
            };
            assert_eq!(options.socket.path(), PathBuf::from("/tmp/a.sock"));
        }
    }

    #[test]
    fn a_message_to_explain_is_named_by_its_id_or_by_its_place() {
        let explain = |message: &[&str]| {
            parse(&[&["admin", "spam", "explain", "user01@example.org"], message].concat())
        };
        let place = ["--mailbox", "Junk", "--uid", "4"];
        assert!(explain(&place).is_ok());
        assert!(explain(&["--message-id", "<1@example.net>"]).is_ok());
        for message in [
            &[][..],
            &place[..2],
            &place[2..],
            &[&place[..], &["--message-id", "<1@example.net>"]].concat(),
            &["--message-id", ""],
        ] {
            assert!(explain(message).is_err(), "{message:?}");
        }
    }

    #[test]
    fn a_text_is_named_by_its_hash_and_nothing_else() {
        let hash = format!("T1{}", "2D".repeat(35));
        for command in ["add", "remove"] {
            let line = ["admin", "spam", "texts", command];
            assert!(parse(&[&line[..], &[&hash, "--reason", "a test"]].concat()).is_ok());
            assert!(parse(&[&line[..], &["Buy one more lamp"]].concat()).is_err());
            assert!(parse(&line).is_err());
        }
        assert!(parse(&["admin", "spam", "texts", "list"]).is_ok());
        let help = parse(&["admin", "spam", "texts", "add", "--help"]);
        let days = SPAM_TEXT_RETENTION.as_secs() / (24 * 60 * 60);
        let help = help.expect_err("the help").to_string();
        assert!(help.contains(&format!("its {days} days")), "{help}");
    }

    #[test]
    fn an_account_forgets_all_or_only_the_obvious() {
        let forget = |chosen: &[&str]| {
            let start = ["admin", "spam", "forget", "user01@example.org"];
            let Ok(Command::Admin(options)) = parse(&[&start, chosen].concat()) else {
                panic!("not admin");
            };
            match options.command {
                AdminCommand::Spam {
                    command: SpamCommand::Forget { obvious, yes, .. },
                } => (obvious, yes),
                _ => panic!("nothing is forgotten"),
            }
        };
        assert_eq!(forget(&[]), (false, false));
        assert_eq!(forget(&["--obvious", "--yes"]), (true, true));
        assert!(parse(&["admin", "spam", "forget"]).is_err());
    }

    #[test]
    fn the_metric_is_of_all_accounts_or_of_one_with_its_messages() {
        let metric = |chosen: &[&str]| {
            let line = [&["admin", "spam", "metric"], chosen].concat();
            let Command::Admin(options) = parse(&line)? else {
                panic!("not admin");
            };
            match options.command {
                AdminCommand::Spam {
                    command: SpamCommand::Metric(options),
                } => Ok::<_, clap::Error>(options),
                _ => panic!("not the metric"),
            }
        };
        let all = metric(&["--from", "2026-W48", "--to", "2026-W53"]).expect("valid");
        assert_eq!((all.address, all.messages), (None, false));
        assert_eq!(all.from, "2026-W48".parse().ok());
        assert_eq!(all.to, "2026-W53".parse().ok());
        let one = metric(&["user01@example.org", "--messages", "--reason", "a ticket"]);
        assert!(one.expect("valid").messages);
        for wrong in [
            &["--messages"][..],
            &["user01@example.org", "--reason", "a ticket"],
            &["--from", "2026-49"],
            &["--to", "2025-W53"],
        ] {
            assert!(metric(wrong).is_err(), "{wrong:?}");
        }
        let help = parse(&["admin", "spam", "metric", "--help"]);
        let help = help.expect_err("the help").to_string();
        assert_eq!(SPAM_METRIC_WEEKS, 8, "the help says how many");
        assert!(help.contains("eight weeks"), "{help}");
    }

    #[test]
    fn the_refusals_are_chosen_by_time_and_by_reason() {
        let rejections = |chosen: &[&str]| {
            let Command::Admin(options) =
                parse(&[&["admin", "spam", "rejections"], chosen].concat())?
            else {
                panic!("not admin");
            };
            let AdminCommand::Spam {
                command: SpamCommand::Rejections(options),
            } = options.command
            else {
                panic!("not the refusals");
            };
            Ok::<_, clap::Error>(options)
        };
        let options = rejections(&["--since", "1970-01-02", "--until", "1970-01-02 00:00:01"]);
        let options = options.expect("valid");
        let day = 24 * 60 * 60 * 1_000;
        assert_eq!(options.since, Some(Utc(day)));
        assert_eq!(options.until, Some(Utc(day + 1_000)));
        for reason in RefusalReason::all() {
            let options = rejections(&["--reason", reason.code()]).expect("a reason");
            assert_eq!(options.reason.as_deref(), Some(reason.code()));
        }
        for wrong in [["--reason", "because"], ["--since", "yesterday"]] {
            assert!(rejections(&wrong).is_err(), "{wrong:?}");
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
                DomainCommand::Add {
                    domain,
                    postmaster_account,
                    reason,
                } => {
                    let names = std::iter::once(domain).chain(postmaster_account);
                    (names.collect(), reason.text)
                }
                DomainCommand::Remove { domain, reason }
                | DomainCommand::ClearCatchAll { domain, reason } => (vec![domain], reason.text),
                DomainCommand::SetPostmaster {
                    domain,
                    account,
                    reason,
                }
                | DomainCommand::SetCatchAll {
                    domain,
                    account,
                    reason,
                } => (vec![domain, account], reason.text),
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
                DomainCommand::SetMtaSts {
                    domain,
                    mode,
                    reason,
                } => (vec![domain, mode], reason.text),
                other => panic!("{other:?} changes nothing"),
            }
        };
        for (line, names) in [
            (&["add", "a.example"][..], &["a.example"][..]),
            (
                &["add", "a.example", "--postmaster-account", "u@b.example"],
                &["a.example", "u@b.example"],
            ),
            (&["remove", "a.example"], &["a.example"]),
            (
                &["set-postmaster", "a.example", "u@b.example"],
                &["a.example", "u@b.example"],
            ),
            (
                &["set-mta-sts", "a.example", "enforce"],
                &["a.example", "enforce"],
            ),
            (
                &["set-catch-all", "a.example", "u@b.example"],
                &["a.example", "u@b.example"],
            ),
            (&["clear-catch-all", "a.example"], &["a.example"]),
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
    fn an_account_is_changed_with_a_reason() {
        let changed = |line: &[&str]| -> (Vec<String>, Option<String>) {
            let Ok(Command::Admin(AdminOptions {
                command: AdminCommand::Account { command },
                ..
            })) = parse(&[&["admin", "account"], line].concat())
            else {
                panic!("{line:?} is not about an account");
            };
            let (account, more) = match command {
                AccountCommand::Create(account)
                | AccountCommand::Suspend(account)
                | AccountCommand::Resume(account)
                | AccountCommand::Delete(account)
                | AccountCommand::Undelete(account) => (account, None),
                AccountCommand::ResetPassword {
                    account,
                    revoke_password,
                } => (
                    account,
                    revoke_password.then(|| "its password too".to_owned()),
                ),
                AccountCommand::Rename {
                    account,
                    new_address: address,
                }
                | AccountCommand::GrantSendAs {
                    account,
                    send_as: address,
                }
                | AccountCommand::RevokeSendAs {
                    account,
                    send_as: address,
                } => (account, Some(address)),
                AccountCommand::SetQuota { account, quota } => {
                    (account, Some(format!("{:?}", quota.0)))
                }
                AccountCommand::AppPassword {
                    command:
                        AppPasswordCommand::Create {
                            account,
                            label,
                            scopes,
                        },
                } => (account, Some(format!("{label}: {}", scopes.join(", ")))),
                AccountCommand::AppPassword {
                    command: AppPasswordCommand::Revoke { account, id },
                } => (account, Some(id)),
                other => panic!("{other:?} changes nothing"),
            };
            let given = std::iter::once(account.address).chain(more);
            (given.collect(), account.reason.text)
        };
        let user = "u@a.example";
        for (line, more) in [
            (&["create", user][..], None),
            (&["suspend", user], None),
            (&["resume", user], None),
            (&["delete", user], None),
            (&["undelete", user], None),
            (&["reset-password", user], None),
            (
                &["reset-password", user, "--revoke-password"],
                Some("its password too"),
            ),
            (&["rename", user, "v@a.example"], Some("v@a.example")),
            (&["grant-send-as", user, "v@a.example"], Some("v@a.example")),
            (
                &["revoke-send-as", user, "v@a.example"],
                Some("v@a.example"),
            ),
            (
                &[
                    "app-password",
                    "create",
                    user,
                    "--label",
                    "a phone",
                    "--scope",
                    "imap",
                    "--scope",
                    "dav",
                ],
                Some("a phone: imap, dav"),
            ),
            (&["app-password", "revoke", user, "an-id"], Some("an-id")),
            (&["set-quota", user, "42"], Some("Some(42)")),
            (&["set-quota", user, "none"], Some("None")),
        ] {
            let given: Vec<String> = std::iter::once(user)
                .chain(more)
                .map(str::to_owned)
                .collect();
            assert_eq!(changed(line), (given.clone(), None), "{line:?}");
            let line = [line, &["--reason", "a test"]].concat();
            assert_eq!(changed(&line), (given, Some("a test".to_owned())));
        }
    }

    #[test]
    fn the_dkim_keys_of_a_domain_are_changed_with_a_reason() {
        let command = |arguments: &[&str]| {
            let Ok(Command::Admin(AdminOptions {
                command: AdminCommand::Dkim { command },
                ..
            })) = parse(&[&["admin", "dkim"], arguments].concat())
            else {
                panic!("{arguments:?}");
            };
            command
        };
        for name in ["create", "rotate", "confirm", "discard"] {
            let keys = match command(&[name, "example.org", "--reason", "why"]) {
                DkimCommand::Create(keys) if name == "create" => keys,
                DkimCommand::Rotate(keys) if name == "rotate" => keys,
                DkimCommand::Discard(keys) if name == "discard" => keys,
                DkimCommand::Confirm { keys, unchecked } if name == "confirm" => {
                    assert!(!unchecked, "the records are looked for");
                    keys
                }
                other => panic!("{other:?}"),
            };
            let reason = keys.reason.text.as_deref();
            assert_eq!((&*keys.domain, reason), ("example.org", Some("why")));
            assert!(parse(&["admin", "dkim", name]).is_err(), "no domain");
        }
        let unchecked = command(&["confirm", "example.org", "--unchecked"]);
        assert!(matches!(
            unchecked,
            DkimCommand::Confirm {
                unchecked: true,
                ..
            }
        ));
        let all = command(&["show"]);
        assert!(matches!(all, DkimCommand::Show { domain: None }));
        let help = help(&["admin", "domain", "remove"]);
        assert!(
            help.contains("new DKIM keys and their new records"),
            "{help}"
        );
    }

    #[test]
    fn a_sending_identity_is_changed_with_a_reason() {
        let changed = |line: &[&str]| -> (Vec<String>, Option<String>) {
            let Ok(Command::Admin(AdminOptions {
                command: AdminCommand::SendingIdentity { command },
                ..
            })) = parse(&[&["admin", "sending-identity"], line].concat())
            else {
                panic!("{line:?} is not about a Sending identity");
            };
            let (identity, more) = match command {
                SendingIdentityCommand::Create {
                    identity,
                    kind,
                    senders,
                    sources,
                    limits,
                } => {
                    let limits = limits.per_minute.map(|limit| limit.to_string());
                    let more = [vec![kind], senders, sources].concat();
                    (identity, more.into_iter().chain(limits).collect())
                }
                SendingIdentityCommand::Change {
                    identity,
                    senders,
                    sources,
                    any_source,
                    limits,
                } => {
                    let limits = limits.queue_expiry.map(|limit| limit.to_string());
                    let any = any_source.then(|| "any".to_owned());
                    let more = [senders, sources].concat().into_iter();
                    (identity, more.chain(any).chain(limits).collect())
                }
                SendingIdentityCommand::Suspend(identity)
                | SendingIdentityCommand::Resume(identity)
                | SendingIdentityCommand::Delete(identity) => (identity, Vec::new()),
                SendingIdentityCommand::Credential {
                    command:
                        SendingCredentialCommand::Create {
                            identity,
                            label: more,
                        }
                        | SendingCredentialCommand::Revoke { identity, id: more },
                }
                | SendingIdentityCommand::Suppression {
                    command:
                        SuppressionCommand::Remove {
                            identity,
                            recipient: more,
                        },
                } => (identity, vec![more]),
                other => panic!("{other:?} changes nothing"),
            };
            let given = std::iter::once(identity.name).chain(more);
            (given.collect(), identity.reason.text)
        };
        let (sender, source) = ("a@a.example", "192.0.2.1");
        for (line, more) in [
            (
                &["create", "shop", "--type", "list", "--sender", sender][..],
                &["list", sender][..],
            ),
            (
                &[
                    "create",
                    "shop",
                    "--type",
                    "transactional",
                    "--sender",
                    sender,
                    "--sender",
                    "*@a.example",
                    "--source",
                    source,
                    "--per-minute",
                    "7",
                ],
                &["transactional", sender, "*@a.example", source, "7"],
            ),
            (
                &["change", "shop", "--sender", sender, "--any-source"],
                &[sender, "any"],
            ),
            (
                &[
                    "change",
                    "shop",
                    "--source",
                    source,
                    "--queue-expiry",
                    "3600",
                ],
                &[source, "3600"],
            ),
            (&["suspend", "shop"], &[]),
            (&["resume", "shop"], &[]),
            (&["delete", "shop"], &[]),
            (
                &["credential", "create", "shop", "--label", "web01"],
                &["web01"],
            ),
            (&["credential", "revoke", "shop", "an-id"], &["an-id"]),
            (&["suppression", "remove", "shop", sender], &[sender]),
        ] {
            let given: Vec<String> = std::iter::once(&"shop")
                .chain(more)
                .map(|&text| text.to_owned())
                .collect();
            assert_eq!(changed(line), (given.clone(), None), "{line:?}");
            let line = [line, &["--reason", "a test"]].concat();
            assert_eq!(changed(&line), (given, Some("a test".to_owned())));
        }
        let start = ["admin", "sending-identity"];
        for line in [
            &["create", "shop", "--type", "list"][..],
            &["create", "shop", "--sender", sender],
            &["create", "shop", "--type", "bulk", "--sender", sender],
            &["change", "shop", "--source", source, "--any-source"],
        ] {
            assert!(parse(&[&start, line].concat()).is_err(), "{line:?}");
        }
    }

    #[test]
    fn the_help_says_what_the_name_of_a_sending_identity_is_and_where_it_stays() {
        for (command, says) in [
            (&["create"][..], "signs in with, and never changes"),
            (&["create"], "`-`, `_` and `.`"),
            (&["create"], "stays in the audit log"),
            (&["credential"], "never has its label"),
            (&["suppression"], "goes to the audit log first"),
            (&["suppression"], "never has an address"),
            (&[], "with the name of the identity"),
        ] {
            let help = help(&[&["admin", "sending-identity"], command].concat());
            assert!(help.contains(says), "{help}");
        }
    }

    #[test]
    fn an_alias_is_changed_with_a_reason() {
        let changed = |line: &[&str]| -> (Vec<String>, Option<String>) {
            let Ok(Command::Admin(AdminOptions {
                command: AdminCommand::Alias { command },
                ..
            })) = parse(&[&["admin", "alias"], line].concat())
            else {
                panic!("{line:?} is not about an Alias");
            };
            let (alias, more) = match command {
                AliasCommand::Create { alias, targets } => (alias, targets),
                AliasCommand::AddTarget { alias, target }
                | AliasCommand::RemoveTarget { alias, target } => (alias, vec![target]),
                AliasCommand::Delete(alias) => (alias, Vec::new()),
                other => panic!("{other:?} changes nothing"),
            };
            let given = std::iter::once(alias.address).chain(more);
            (given.collect(), alias.reason.text)
        };
        let (alias, one, two) = ("a@a.example", "u@a.example", "v@b.example");
        for (command, given) in [
            ("create", &[alias, one][..]),
            ("create", &[alias, one, two]),
            ("add-target", &[alias, two]),
            ("remove-target", &[alias, two]),
            ("delete", &[alias]),
        ] {
            let line = [&[command], given].concat();
            let given: Vec<String> = given.iter().map(|&text| text.to_owned()).collect();
            assert_eq!(changed(&line), (given.clone(), None), "{line:?}");
            let line = [&line[..], &["--reason", "a test"]].concat();
            assert_eq!(changed(&line), (given, Some("a test".to_owned())));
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
            &["keys"],
            &["keys", "rotate"],
            &["preflight", "--address", "mail.example.com"],
            &["preflight", "--blocklist", "list"],
            &["admin", "config"],
            &["admin", "config", "get"],
            &["admin", "config", "get", ""],
            &["admin", "config", "set", "a.key"],
            &["admin", "config", "set", "a.key", "x", "--reason", ""],
            &["admin", "audit"],
            &["admin", "alerts"],
            &["admin", "outbound"],
            &["admin", "outbound", "enable", "--override", "port-25"],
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
            &["admin", "domain", "add", "a.example", "u@b.example"],
            &["admin", "domain", "set-postmaster", "a.example"],
            &["admin", "domain", "set-catch-all", "a.example"],
            &["admin", "domain", "clear-catch-all"],
            &["admin", "alias"],
            &["admin", "alias", "create", "a@a.example"],
            &["admin", "alias", "create", "a@a.example", ""],
            &["admin", "alias", "add-target", "a@a.example"],
            &["admin", "alias", "remove-target", "a@a.example"],
            &["admin", "alias", "delete"],
            &["admin", "alias", "delete", "a@a.example", "u@a.example"],
            &["admin", "account"],
            &["admin", "account", "create"],
            &["admin", "account", "create", ""],
            &["admin", "account", "app-password", "create", "u@a.example"],
            &[
                "admin",
                "account",
                "app-password",
                "create",
                "u@a.example",
                "--label",
                "a phone",
            ],
            &[
                "admin",
                "account",
                "app-password",
                "create",
                "u@a.example",
                "--scope",
                "imap",
            ],
            &["admin", "account", "app-password", "list"],
            &["admin", "account", "app-password", "revoke", "u@a.example"],
            &["admin", "account", "rename", "u@a.example"],
            &["admin", "account", "set-quota", "u@a.example"],
            &["admin", "account", "set-quota", "u@a.example", ""],
            &["admin", "account", "set-quota", "u@a.example", "1G"],
            &["admin", "account", "set-quota", "u@a.example", "-1"],
            &["admin", "account", "list", "--reason", "a test"],
            &["admin", "domain", "set-mta-sts", "a.example"],
            &["admin", "domain", "set-mta-sts", "a.example", "report"],
            &["admin", "domain", "host-name"],
            &["admin", "domain", "host-name", "add", "a.example"],
        ] {
            assert_ne!(parse(arguments).expect_err("refused").exit_code(), 0);
        }
    }
}
