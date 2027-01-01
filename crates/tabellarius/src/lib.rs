//! The Tabellarius program (layer L5), as a library so its tests and the
//! fuzz target of the [`bootstrap`] parser reach it; `main.rs` calls
//! [`main`].
//!
//! `tabellarius serve` runs the server: one process under one cancellation
//! tree, holding the data directory, with the admin API on a local Unix
//! socket. `tabellarius admin` and `tabellarius account` call that socket and
//! never open a store.
//! `tabellarius preflight` and `tabellarius keys init` prepare the host, and
//! open none either. `tabellarius sandbox` is for the server alone, which
//! starts itself again as a confined child.
//!
//! # Exit status
//!
//! Success is 0. A store whose `oplog` holds an op this build does not
//! know exits with its own status, which the systemd unit must not
//! restart on (`exit_status::UNKNOWN_OP`); a command line that does not
//! parse exits with the parser's; `tabellarius admin audit verify` has a
//! status for an altered log (`exit_status::AUDIT_LOG_ALTERED`) and
//! `tabellarius admin domain verify` one for a domain whose checks did not
//! all pass (`exit_status::DOMAIN_NOT_VERIFIED`), as has `tabellarius
//! preflight` for a host that is not fit for mail
//! (`exit_status::PREFLIGHT_NOT_PASSED`); every other failure exits with
//! `exit_status::FAILURE`, as does a build that carries a test-only
//! feature (the fault injection and the pause seams of the store, the client
//! of `tls` that accepts any certificate), which never runs.

#![forbid(unsafe_code)]

pub mod bootstrap;

mod admin_client;
mod admin_socket;
mod command_line;
mod content;
mod delivery_reports;
mod dns_status;
mod exit_status;
mod imap;
mod inbound;
mod keys;
mod listeners;
mod logging;
mod maintenance;
mod metrics;
mod outbound;
mod policy_refusals;
mod preflight;
mod prompt;
mod pseudonyms;
mod registry;
mod secrets;
mod settings;
mod shadow;
mod shadow_reports;
mod spam;
mod spam_metric;
mod spam_reports;
mod submission;
mod supervisor;
mod suppression_reports;
mod unsubscribes;
mod watchdog;
mod web_pages;

#[cfg(test)]
mod content_tests;
#[cfg(test)]
mod dist_tests;
#[cfg(test)]
mod issuance_tests;
#[cfg(test)]
#[path = "../../mime/tests/support/files.rs"]
mod made;
#[cfg(test)]
mod process_tests;
#[cfg(test)]
mod replay_tests;
#[cfg(test)]
mod sending_tests;
#[cfg(test)]
mod test_nameserver;

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use tabellarius_admin::{
    AccountChange, AuditVerification, ClockStatus, DeliverySearch, IssuedLink, MessageName,
    MessagePlace, MetricQuery, MistakeQuery, OutboundCheck, OutboundEnabling, RejectionSearch,
    SendingIdentityAddition, SendingIdentityChange, ShadowSample, SuppressionSearch,
};
use tabellarius_identity::LimitsAsked;
use tabellarius_types::sending::SendingLimits;
use tabellarius_types::week::Week;

use crate::admin_client::{AdminClient, ClientError, OneLine};
use crate::command_line::{
    AccountCommand, AdminCommand, AdminOptions, AlertsCommand, AliasCommand, AppPasswordCommand,
    AuditCommand, BounceKeyCommand, CertificatesCommand, ClockCommand, Command, CommandLine,
    ConfigCommand, DeliveryCommand, DeliveryOptions, DkimCommand, DnsCommand, DomainCommand,
    HolderCommand, HolderOptions, HostNameCommand, KeysCommand, OfText, OutboundCommand,
    ReputationCommand, ReputationKeyCommand, SendingCredentialCommand, SendingIdentityCommand,
    SendingLimitOptions, ShadowCommand, SpamCommand, SpamTextCommand, SuppressionCommand,
};
use crate::prompt::{Interruptions, PromptError};
use crate::registry::{InvalidRegistry, Registries};

/// Where the host names its nameservers (`resolv.conf(5)`). A server asks the
/// reputation services as soon as it starts, and no test may ask a real one: the
/// tests build the binary with a file that is not there.
const RESOLV_CONF: &str = match option_env!("TABELLARIUS_RESOLV_CONF") {
    Some(path) => path,
    None => "/etc/resolv.conf",
};

/// Refuses a build that carries a test-only feature, `enabled`.
fn refuse_test_only_build(enabled: bool) -> Result<(), &'static str> {
    if enabled {
        Err("this build carries a test-only feature and must not run")
    } else {
        Ok(())
    }
}

/// Runs the program with the arguments of the process.
pub fn main() -> ExitCode {
    let enabled = tabellarius_store::TEST_ONLY_FEATURES_ENABLED
        || tabellarius_spam::TEST_ONLY_FEATURES_ENABLED
        || tabellarius_tls::TEST_ONLY_FEATURES_ENABLED;
    if let Err(reason) = refuse_test_only_build(enabled) {
        complain(reason);
        return ExitCode::from(exit_status::FAILURE);
    }
    ExitCode::from(run(std::env::args_os(), Registries::assemble))
}

/// Runs the program with `arguments`. The registries are checked at every
/// start of the server, before it opens a store with them; no other command
/// opens one, and a child of the sandbox does nothing before it is confined.
fn run(
    arguments: impl IntoIterator<Item = OsString>,
    registries: impl FnOnce() -> Result<Registries, InvalidRegistry>,
) -> u8 {
    let command = match CommandLine::try_parse_from(arguments) {
        Ok(command_line) => command_line.command,
        Err(refusal) => {
            // A closed standard stream leaves nobody to tell.
            let _ = refusal.print();
            return u8::try_from(refusal.exit_code()).unwrap_or(exit_status::FAILURE);
        }
    };
    match command {
        Command::Sandbox(options) => tabellarius_sandbox::run(options.role),
        Command::Serve(options) => match registries() {
            Ok(registries) => supervisor::serve(
                &options.config,
                Path::new(RESOLV_CONF),
                registries,
                |api, _, _, _, _| api,
            ),
            Err(error) => {
                complain(&error);
                exit_status::FAILURE
            }
        },
        Command::Admin(options) => status_of(administer(&options)),
        Command::Account(options) => status_of(act_as_holder(&options)),
        Command::Preflight(options) => {
            status_of(preflight::check_host(&options, Path::new(RESOLV_CONF)))
        }
        Command::Keys {
            command: KeysCommand::Init(options),
        } => status_of(create_master_key(&options.config)),
    }
}

/// The status of a command that ended with `result`, once its failure is
/// told.
fn status_of(result: Result<(), Failed>) -> u8 {
    match result {
        Ok(()) => exit_status::SUCCESS,
        Err(Failed { status, problem }) => {
            complain(problem);
            status
        }
    }
}

/// Runs `tabellarius keys init`.
fn create_master_key(config: &Path) -> Result<(), Failed> {
    let created = keys::init(config, &keys::Places::of_the_host()).map_err(|error| Failed {
        status: exit_status::FAILURE,
        problem: format!("no Master key was created: {error}"),
    })?;
    tell_created(&mut std::io::stdout(), &created)
}

/// Writes what the Operator has to know of `created` to `output`, or else
/// leaves it to the complaint: the key is there all the same.
fn tell_created(output: &mut impl Write, created: &keys::Created) -> Result<(), Failed> {
    write_answer(output, created).map_err(|Failed { status, problem }| Failed {
        status,
        problem: format!("{problem}, and the Master key exists all the same.\n\n{created}"),
    })
}

/// Why a command failed: what to say and the status to exit with.
struct Failed {
    status: u8,
    problem: String,
}

impl From<ClientError> for Failed {
    fn from(error: ClientError) -> Self {
        Self {
            status: exit_status::FAILURE,
            problem: error.to_string(),
        }
    }
}

/// Runs one `tabellarius admin` command against the running server.
fn administer(options: &AdminOptions) -> Result<(), Failed> {
    let server = AdminClient::new(options.socket.path());
    match &options.command {
        AdminCommand::Status => print(admin_client::Report(&server.status()?)),
        AdminCommand::Config { command } => match command {
            ConfigCommand::List => print(admin_client::Settings(&server.settings()?)),
            ConfigCommand::Get { key } => {
                let setting = server.setting(key)?;
                for note in admin_client::notes(&setting) {
                    complain(note);
                }
                print(format_args!("{}\n", setting.value))
            }
            ConfigCommand::Set { key, value, reason } => {
                let changed = server.change_setting(key, value, reason.as_deref())?;
                print(admin_client::Changed { key, changed })
            }
        },
        AdminCommand::Audit {
            command: AuditCommand::Verify,
        } => match server.verify_audit_log()? {
            AuditVerification::Intact { entries } => {
                print(format_args!("the audit log is intact: {entries} entries\n"))
            }
            AuditVerification::Broken { failure } => Err(Failed {
                status: exit_status::AUDIT_LOG_ALTERED,
                problem: format!("the audit log does not verify: {failure}"),
            }),
        },
        AdminCommand::Alerts {
            command: AlertsCommand::List,
        } => print(admin_client::AlertReport(&server.alerts()?)),
        AdminCommand::Dns {
            command: DnsCommand::Status,
        } => print(admin_client::DnsReport(&server.dns_status()?)),
        AdminCommand::Domain { command } => administer_domains(&server, command),
        AdminCommand::Dkim { command } => administer_dkim_keys(&server, command),
        AdminCommand::BounceKey { command } => {
            let keys = match command {
                BounceKeyCommand::Show => server.bounce_keys()?,
                BounceKeyCommand::Rotate { reason } => {
                    server.rotate_bounce_key(reason.text.as_deref())?
                }
            };
            print(admin_client::BounceKeyReport(&keys))
        }
        AdminCommand::Account { command } => administer_accounts(&server, command),
        AdminCommand::Alias { command } => administer_aliases(&server, command),
        AdminCommand::SendingIdentity { command } => {
            administer_sending_identities(&server, command)
        }
        AdminCommand::Delivery { command } => show_deliveries(&server, command),
        AdminCommand::Spam { command } => administer_spam(&server, command),
        AdminCommand::Shadow { command } => administer_shadow(&server, command),
        AdminCommand::Clock { command } => administer_clock(&server, command),
        AdminCommand::Outbound { command } => administer_outbound(&server, command),
        AdminCommand::Certificates {
            command: CertificatesCommand::List,
        } => print(admin_client::CertificateReport(&server.certificates()?)),
        AdminCommand::Reputation { command } => match command {
            ReputationCommand::List => print(admin_client::ReputationReport(
                &server.reputation_services()?,
            )),
            ReputationCommand::Test { name } => {
                let tested = server.test_reputation(name.as_deref())?;
                print(admin_client::ReputationReport(&tested))
            }
            ReputationCommand::Key { command } => administer_reputation_keys(server, command),
        },
    }
}

fn show_deliveries(server: &AdminClient, command: &DeliveryCommand) -> Result<(), Failed> {
    match command {
        DeliveryCommand::Search(options) => {
            let DeliveryOptions {
                identity,
                identity_id,
                recipient,
                since,
                until,
                status,
                after,
            } = options;
            let identity = match identity {
                None => identity_id.map(|id| id.to_string()),
                Some(name) => {
                    let found = server.sending_identity_id(name)?;
                    Some(found.ok_or_else(|| Failed {
                        status: exit_status::FAILURE,
                        problem: format!(
                            "there is no Sending identity `{}`: --identity-id finds the records of a deleted one",
                            OneLine(name)
                        ),
                    })?)
                }
            };
            let found = server.deliveries(DeliverySearch {
                identity,
                recipient: recipient.clone(),
                since_unix_ms: since.map(|since| since.0),
                until_unix_ms: until.map(|until| until.0),
                status: status.clone(),
                after: after.clone(),
            })?;
            print(delivery_reports::Deliveries(&found))
        }
        DeliveryCommand::Show { id } => {
            print(delivery_reports::DeliveryRecord(&server.delivery(*id)?))
        }
    }
}

fn administer_outbound(server: &AdminClient, command: &OutboundCommand) -> Result<(), Failed> {
    match command {
        OutboundCommand::Status => print(outbound::Status(&server.outbound()?)),
        OutboundCommand::Enable(options) => {
            let sources = server.outbound()?.sources;
            let resolv_conf = Path::new(RESOLV_CONF);
            let report = preflight::examine(&options.checks, sources.into(), resolv_conf)?;
            let checks = report
                .findings()
                .into_iter()
                .map(|(name, finding)| OutboundCheck {
                    name: name.to_string(),
                    result: finding.into(),
                });
            let enabled = server.enable_outbound(&OutboundEnabling {
                checks: checks.collect(),
                mail_host: report.mail_host.to_string(),
                sources,
                overrides: options.overrides.clone(),
                reason: options.reason.text.clone(),
            })?;
            print(outbound::Enabled(&enabled))
        }
        OutboundCommand::Disable { reason } => {
            let disabled = server.disable_outbound(reason.text.as_deref())?;
            let before = if disabled.was_on { "" } else { ", as before" };
            print(format_args!("no mail may leave the server{before}\n"))
        }
    }
}

fn administer_reputation_keys(
    server: AdminClient,
    command: &ReputationKeyCommand,
) -> Result<(), Failed> {
    match command {
        ReputationKeyCommand::Set { provider, reason } => {
            let not_set = |error: PromptError| Failed {
                status: exit_status::FAILURE,
                problem: format!("no key was set: {error}"),
            };
            let mut interruptions = Interruptions::watch().map_err(not_set)?;
            let key = prompt::secret(&mut interruptions, "Key", "key").map_err(not_set)?;
            let (provider, reason) = (provider.clone(), reason.text.clone());
            let changed = interruptions
                .unless(move || server.set_reputation_key(&provider, &key, reason.as_deref()))
                .map_err(|error| Failed {
                    status: exit_status::FAILURE,
                    problem: format!("it is not known whether the key was set: {error}"),
                })??;
            print(admin_client::ReputationKeyReport(&changed))
        }
        ReputationKeyCommand::Remove { provider, reason } => {
            let changed = server.remove_reputation_key(provider, reason.text.as_deref())?;
            print(admin_client::ReputationKeyReport(&changed))
        }
    }
}

fn administer_spam(server: &AdminClient, command: &SpamCommand) -> Result<(), Failed> {
    match command {
        SpamCommand::Explain {
            account,
            message_id,
            mailbox,
            uid,
        } => {
            let message = match (message_id, mailbox, uid) {
                (Some(id), _, _) => MessageName::MessageId(id.clone()),
                (None, Some(mailbox), Some(uid)) => MessageName::Place(MessagePlace {
                    mailbox: mailbox.clone(),
                    uid: *uid,
                }),
                // The command line asks for one or the other.
                (None, _, _) => {
                    return Err(Failed {
                        status: exit_status::FAILURE,
                        problem: "no message is named".to_owned(),
                    });
                }
            };
            let reason = account.reason.text.as_deref();
            let found = server.spam_verdicts(&account.address, message, reason)?;
            print(spam_reports::Verdicts(&found))
        }
        SpamCommand::Rejections(options) => {
            let found = server.spam_rejections(RejectionSearch {
                since_unix_ms: options.since.map(|since| since.0),
                until_unix_ms: options.until.map(|until| until.0),
                sender_domain: options.sender_domain.clone(),
                recipient: options.recipient.clone(),
                reason: options.reason.clone(),
                after: options.after.clone(),
            })?;
            print(spam_reports::Rejections(&found))
        }
        SpamCommand::Metric(options) => {
            let (from, to) = (options.from, options.to);
            let from_unix_ms = from.map(Week::begins_at_unix_ms);
            let to_unix_ms = to.map(Week::begins_at_unix_ms);
            let found = server.spam_metric(MetricQuery {
                account: options.address.clone(),
                from_unix_ms,
                to_unix_ms,
                after: None,
            })?;
            print(spam_metric::Metric(&found))?;
            if let Some(address) = options.address.as_ref().filter(|_| options.messages) {
                let query = MistakeQuery {
                    from_unix_ms: Some(found.weeks.first_unix_ms),
                    to_unix_ms: Some(found.weeks.last_unix_ms),
                    reason: options.reason.clone(),
                };
                let found = server.spam_mistakes(address, &query)?;
                print(spam_metric::Mistakes(&found))?;
            }
            Ok(())
        }
        SpamCommand::Texts { command } => match command {
            SpamTextCommand::Add(OfText { hash, reason }) => {
                let text = server.add_spam_text(*hash, reason.text.as_deref())?;
                print(format_args!("{} is on the list\n", OneLine(&text.hash)))
            }
            SpamTextCommand::Remove(OfText { hash, reason }) => {
                let text = server.remove_spam_text(*hash, reason.text.as_deref())?;
                print(format_args!("{} is off the list\n", OneLine(&text.hash)))
            }
            SpamTextCommand::List => print(spam_reports::Texts(&server.spam_texts()?)),
        },
        SpamCommand::Forget {
            account,
            obvious,
            yes,
        } => {
            let address = &account.address;
            if !yes {
                let what = match obvious {
                    true => "the obvious spam it learned from",
                    false => "all the spam filter learned from its mail",
                };
                let not_done = |problem: &dyn std::fmt::Display| Failed {
                    status: exit_status::FAILURE,
                    problem: format!("nothing is forgotten: {problem}"),
                };
                let question = format!(
                    "This has {} forget {what}, and nothing brings it back. Type `yes` to go on",
                    OneLine(address)
                );
                let mut interruptions = Interruptions::watch().map_err(|error| not_done(&error))?;
                let answer = prompt::confirmed(&mut interruptions, question);
                if !answer.map_err(|error| not_done(&error))? {
                    return Err(not_done(&"nobody said yes"));
                }
            }
            let reason = account.reason.text.as_deref();
            let done = server.forget_spam_learning(address, *obvious, reason)?;
            print(spam_reports::Forgotten(&done))
        }
    }
}

fn administer_shadow(server: &AdminClient, command: &ShadowCommand) -> Result<(), Failed> {
    match command {
        ShadowCommand::Status => print(shadow_reports::Status(&server.shadow()?)),
        ShadowCommand::Label => print(shadow_reports::Link(&server.labeling_link()?)),
        ShadowCommand::Report => print(shadow_reports::Findings(&server.shadow_report()?)),
        ShadowCommand::End { yes, lost, reason } => {
            let not_ended = |problem: &dyn std::fmt::Display| Failed {
                status: exit_status::FAILURE,
                problem: format!("Shadow mode was not ended: {problem}"),
            };
            let status = server.shadow()?;
            // Without a sample the server says so.
            if !yes && status.sample != ShadowSample::None {
                let mut interruptions =
                    Interruptions::watch().map_err(|error| not_ended(&error))?;
                let question = shadow_reports::question(&status);
                let answer = prompt::confirmed(&mut interruptions, question);
                if !answer.map_err(|error| not_ended(&error))? {
                    return Err(not_ended(&"nobody said yes"));
                }
            }
            let ended = server.end_shadow(*lost, reason.text.as_deref())?;
            print(shadow_reports::Ended(&ended))
        }
    }
}

fn administer_clock(server: &AdminClient, command: &ClockCommand) -> Result<(), Failed> {
    match command {
        ClockCommand::Status => print(admin_client::ClockReport(server.clock()?)),
        ClockCommand::Reset { yes, reason } => {
            let not_reset = |problem: &dyn std::fmt::Display| Failed {
                status: exit_status::FAILURE,
                problem: format!("the time of the store was not set back: {problem}"),
            };
            let status = server.clock()?;
            // Without anything to set back the server says so.
            if !yes && matches!(status, ClockStatus::Behind { .. }) {
                let mut interruptions =
                    Interruptions::watch().map_err(|error| not_reset(&error))?;
                let question = format!(
                    "{}If the clock of the host is right, type `yes` to set the time of the store back to it",
                    admin_client::ClockReport(status)
                );
                let answer = prompt::confirmed(&mut interruptions, question);
                if !answer.map_err(|error| not_reset(&error))? {
                    return Err(not_reset(&"nobody said yes"));
                }
            }
            server.reset_clock(reason.text.as_deref())?;
            print("the store follows the clock of the host again\n")
        }
    }
}

/// Runs one `tabellarius account` command against the running server.
fn act_as_holder(options: &HolderOptions) -> Result<(), Failed> {
    match options.command {
        HolderCommand::Activate => {
            let not_set = |error: PromptError| Failed {
                status: exit_status::FAILURE,
                problem: format!("no password was set: {error}"),
            };
            let mut interruptions = Interruptions::watch().map_err(not_set)?;
            let given = prompt::link_and_password(&mut interruptions).map_err(not_set)?;
            let server = AdminClient::new(options.socket.path());
            let activated = interruptions
                .unless(move || server.activate(&given.link, &given.password))
                .map_err(|error| Failed {
                    status: exit_status::FAILURE,
                    problem: format!("it is not known whether the password was set: {error}"),
                })??;
            match &activated.address {
                Some(address) => print(format_args!(
                    "the password of {} is set\n",
                    admin_client::Mailbox(address)
                )),
                None => print("the password is set\n"),
            }
        }
    }
}

/// Writes the answer that holds `link`, which nobody can ask for again.
fn print_link(answer: impl std::fmt::Display, link: &IssuedLink) -> Result<(), Failed> {
    let link = admin_client::LinkReport(link);
    print(format_args!("{answer}{link}")).map_err(|Failed { status, problem }| Failed {
        status,
        problem: format!(
            "{problem}; the Activation link is lost: `admin account reset-password` issues another"
        ),
    })
}

fn administer_domains(server: &AdminClient, command: &DomainCommand) -> Result<(), Failed> {
    match command {
        DomainCommand::Add {
            domain,
            postmaster_account,
            reason,
        } => {
            let reason = reason.text.as_deref();
            let added = server.add_domain(domain, postmaster_account.as_deref(), reason)?;
            print(admin_client::DomainAdded(&added))
        }
        DomainCommand::SetPostmaster {
            domain,
            account,
            reason,
        } => {
            let chosen = server.set_postmaster(domain, account, reason.text.as_deref())?;
            let already = if chosen.changed { "" } else { " already" };
            print(format_args!(
                "{} is the postmaster account of {}{already}\n",
                admin_client::Mailbox(&chosen.account),
                admin_client::Name(&chosen.domain),
            ))
        }
        DomainCommand::SetCatchAll {
            domain,
            account,
            reason,
        } => {
            let chosen = server.set_catch_all(domain, account, reason.text.as_deref())?;
            print(admin_client::CatchAll(&chosen))
        }
        DomainCommand::ClearCatchAll { domain, reason } => {
            let chosen = server.clear_catch_all(domain, reason.text.as_deref())?;
            print(admin_client::CatchAll(&chosen))
        }
        DomainCommand::List => print(admin_client::Domains(&server.domains()?)),
        DomainCommand::Remove { domain, reason } => {
            let removed = server.remove_domain(domain, reason.text.as_deref())?;
            let removed = admin_client::Name(&removed);
            print(format_args!("Hosted domain {removed} removed\n"))
        }
        DomainCommand::Verify { domain } => {
            let verification = server.verify_domain(domain)?;
            print(admin_client::VerificationReport(&verification))?;
            if verification.passed {
                return Ok(());
            }
            Err(Failed {
                status: exit_status::DOMAIN_NOT_VERIFIED,
                problem: format!(
                    "the DNS records of {} did not all pass",
                    admin_client::Name(&verification.domain)
                ),
            })
        }
        DomainCommand::SetMtaSts {
            domain,
            mode,
            reason,
        } => {
            let set = server.set_mta_sts_mode(domain, mode, reason.text.as_deref())?;
            let shown = admin_client::Name(&set.domain);
            if !set.changed {
                return print(format_args!(
                    "the MTA-STS policy of {shown} has the mode {} already\n",
                    set.mode
                ));
            }
            print(format_args!(
                "the MTA-STS policy of {shown} has the mode {}\n\
                 a mail server that holds an earlier one looks at this one only once the `id` in \
                 the TXT record _mta-sts.{} changes, or once the `max_age` of the one it holds \
                 ends\n",
                set.mode, set.domain.name
            ))
        }
        DomainCommand::HostName { command } => match command {
            HostNameCommand::Add {
                domain,
                host_name,
                reason,
            } => {
                let added = server.add_host_name(domain, host_name, reason.text.as_deref())?;
                let added = admin_client::Name(&added);
                print(format_args!("client host name {added} added\n"))
            }
            HostNameCommand::Remove {
                domain,
                host_name,
                reason,
            } => {
                let removed = server.remove_host_name(domain, host_name, reason.text.as_deref())?;
                let removed = admin_client::Name(&removed);
                print(format_args!("client host name {removed} removed\n"))
            }
        },
    }
}

fn administer_dkim_keys(server: &AdminClient, command: &DkimCommand) -> Result<(), Failed> {
    let made = match command {
        DkimCommand::Create(keys) => {
            let made = server.create_dkim_keys(&keys.domain, keys.reason.text.as_deref())?;
            if made.keys.is_empty() {
                return print(format_args!(
                    "{} has a DKIM key of each type already, and nothing was made: `tabellarius admin dkim rotate {}` makes new ones, and `show` shows those it has\n",
                    admin_client::Name(&made.domain),
                    made.domain.name
                ));
            }
            made
        }
        DkimCommand::Rotate(keys) => {
            server.rotate_dkim_keys(&keys.domain, keys.reason.text.as_deref())?
        }
        DkimCommand::Confirm { keys, unchecked } => {
            let reason = keys.reason.text.as_deref();
            let confirmed = server.confirm_dkim_keys(&keys.domain, *unchecked, reason)?;
            let looked = if *unchecked {
                ", and nobody looked for their records"
            } else {
                ""
            };
            return print(format_args!(
                "the new DKIM keys of {} sign from now on{looked}\n{}",
                admin_client::Name(&confirmed.domain),
                admin_client::DkimKeyReport(&confirmed.keys)
            ));
        }
        DkimCommand::Discard(keys) => {
            let reason = keys.reason.text.as_deref();
            let discarded = server.discard_dkim_keys(&keys.domain, reason)?;
            let selectors = discarded.keys.iter().map(|key| key.selector.as_str());
            return print(format_args!(
                "the DKIM keys of {} that waited are deleted: {}\n",
                admin_client::Name(&discarded.domain),
                selectors.collect::<Vec<_>>().join(", ")
            ));
        }
        DkimCommand::Show {
            domain: Some(domain),
        } => return print(admin_client::DkimReport(&[server.dkim_keys(domain)?])),
        DkimCommand::Show { domain: None } => {
            return print(admin_client::DkimReport(&server.all_dkim_keys()?));
        }
    };
    print(format_args!(
        "new DKIM keys of {} wait for their records: publish these, then run `tabellarius admin dkim confirm {}`\n{}",
        admin_client::Name(&made.domain),
        made.domain.name,
        admin_client::DkimKeyReport(&made.keys)
    ))
}

fn administer_accounts(server: &AdminClient, command: &AccountCommand) -> Result<(), Failed> {
    let (account, change, done) = match command {
        AccountCommand::Create(account) => {
            let reason = account.reason.text.as_deref();
            let created = server.create_account(&account.address, reason)?;
            let address = admin_client::Mailbox(&created.address);
            print_link(
                format_args!("account {} created: {address}\n", created.id),
                &created.activation_link,
            )?;
            if !created.store_ready {
                complain(
                    "the store of the account could not be created yet: the server goes on trying, and its log says why",
                );
            }
            return Ok(());
        }
        AccountCommand::ResetPassword {
            account,
            revoke_password,
        } => {
            let reason = account.reason.text.as_deref();
            let issued = server.reset_password(&account.address, *revoke_password, reason)?;
            let address = admin_client::Mailbox(&issued.address);
            let password = if issued.password_revoked {
                "has no password any more, until the link is used"
            } else {
                "keeps its password until the link is used"
            };
            let left = admin_client::AppPasswordsLeft(issued.app_passwords);
            return print_link(
                format_args!("{address} {password}\n{left}"),
                &issued.activation_link,
            );
        }
        AccountCommand::AppPassword { command } => {
            return administer_app_passwords(server, command);
        }
        AccountCommand::List => return print(admin_client::Accounts(&server.accounts()?)),
        AccountCommand::Show { address } => {
            return print(admin_client::AccountReport(&server.account(address)?));
        }
        AccountCommand::Suspend(account) => {
            (account, AccountChange::Suspend, "is suspended".to_owned())
        }
        AccountCommand::Resume(account) => (account, AccountChange::Resume, "is active".to_owned()),
        AccountCommand::Delete(account) => (account, AccountChange::Delete, "is closed".to_owned()),
        AccountCommand::Undelete(account) => {
            let done = "has the state it had when it was closed".to_owned();
            (account, AccountChange::Undelete, done)
        }
        AccountCommand::Rename {
            account,
            new_address,
        } => {
            let address = new_address.clone();
            let done = "is the new address of the account".to_owned();
            (account, AccountChange::Rename { address }, done)
        }
        AccountCommand::SetQuota { account, quota } => {
            let done = match quota.0 {
                Some(bytes) => format!("has a quota of {bytes} bytes"),
                None => "has no quota".to_owned(),
            };
            (account, AccountChange::SetQuota { bytes: quota.0 }, done)
        }
        AccountCommand::GrantSendAs { account, send_as } => {
            let address = send_as.clone();
            let done = format!("may send as {address}");
            (account, AccountChange::GrantSendAs { address }, done)
        }
        AccountCommand::RevokeSendAs { account, send_as } => {
            let address = send_as.clone();
            let done = format!("may no longer send as {address}");
            (account, AccountChange::RevokeSendAs { address }, done)
        }
    };
    let changed =
        server.change_account(&account.address, change, account.reason.text.as_deref())?;
    let already = if changed.changed { "" } else { " already" };
    let address = admin_client::Mailbox(&changed.address);
    print(format_args!("{address} {done}{already}\n"))?;
    let closed = matches!(command, AccountCommand::Delete(_));
    let leading = &changed.leading;
    print(admin_client::LeadingReport { closed, leading })
}

fn administer_app_passwords(
    server: &AdminClient,
    command: &AppPasswordCommand,
) -> Result<(), Failed> {
    match command {
        AppPasswordCommand::Create {
            account,
            label,
            scopes,
        } => {
            let reason = account.reason.text.as_deref();
            let created = server.create_app_password(&account.address, label, scopes, reason)?;
            let report = admin_client::NewAppPassword(&created);
            print(report).map_err(|Failed { status, problem }| Failed {
                status,
                problem: format!(
                    "{problem}; the secret of App password {} is lost: revoke it and create another",
                    created.id
                ),
            })
        }
        AppPasswordCommand::List { address } => {
            print(admin_client::AppPasswords(&server.app_passwords(address)?))
        }
        AppPasswordCommand::Revoke { account, id } => {
            let reason = account.reason.text.as_deref();
            let revoked = server.revoke_app_password(&account.address, id, reason)?;
            let address = admin_client::Mailbox(&revoked.address);
            print(format_args!(
                "App password {} of {address} revoked\n",
                revoked.id
            ))
        }
    }
}

impl From<&SendingLimitOptions> for LimitsAsked {
    fn from(options: &SendingLimitOptions) -> Self {
        Self {
            per_minute: options.per_minute,
            per_hour: options.per_hour,
            per_day: options.per_day,
            per_message: options.per_message,
            queue_expiry_seconds: options.queue_expiry,
        }
    }
}

fn administer_sending_identities(
    server: &AdminClient,
    command: &SendingIdentityCommand,
) -> Result<(), Failed> {
    let given = |texts: &[String]| (!texts.is_empty()).then(|| texts.to_vec());
    let (identity, change, done) = match command {
        SendingIdentityCommand::Create {
            identity,
            kind,
            senders,
            sources,
            limits,
        } => {
            let created = server.create_sending_identity(&SendingIdentityAddition {
                name: identity.name.clone(),
                kind: kind.clone(),
                senders: senders.clone(),
                sources: sources.clone(),
                limits: limits.into(),
                reason: identity.reason.text.clone(),
            })?;
            print(format_args!("Sending identity {} created\n", created.name))?;
            warn_of_limits(&created.limits);
            return Ok(());
        }
        SendingIdentityCommand::List => {
            let identities = server.sending_identities()?;
            return print(admin_client::SendingIdentities(&identities));
        }
        SendingIdentityCommand::Show { name } => {
            let identity = server.sending_identity(name)?;
            print(admin_client::SendingIdentityReport(&identity))?;
            warn_of_limits(&identity.limits);
            return Ok(());
        }
        SendingIdentityCommand::Delete(identity) => {
            let reason = identity.reason.text.as_deref();
            let deleted = server.delete_sending_identity(&identity.name, reason)?;
            return print(format_args!("Sending identity {} deleted\n", deleted.name));
        }
        SendingIdentityCommand::Credential { command } => {
            return administer_sending_secrets(server, command);
        }
        SendingIdentityCommand::Suppression { command } => {
            return administer_suppressions(server, command);
        }
        SendingIdentityCommand::Change {
            identity,
            senders,
            sources,
            any_source,
            limits,
        } => {
            let change = SendingIdentityChange::Replace {
                senders: given(senders),
                sources: any_source.then(Vec::new).or_else(|| given(sources)),
                limits: limits.into(),
            };
            (identity, change, "is as asked")
        }
        SendingIdentityCommand::Suspend(identity) => {
            (identity, SendingIdentityChange::Suspend, "is suspended")
        }
        SendingIdentityCommand::Resume(identity) => {
            (identity, SendingIdentityChange::Resume, "is active")
        }
    };
    let reason = identity.reason.text.as_deref();
    let changed = server.change_sending_identity(&identity.name, change, reason)?;
    let already = if changed.changed { "" } else { " already" };
    print(format_args!(
        "Sending identity {} {done}{already}\n",
        changed.name
    ))?;
    if let Some(limits) = &changed.limits {
        warn_of_limits(limits);
    }
    Ok(())
}

fn warn_of_limits(limits: &SendingLimits) {
    if limits.message_exceeds_a_rate() {
        complain(
            "a message may have more recipients than the identity may send to in some time: one that has is always refused",
        );
    }
}

fn administer_sending_secrets(
    server: &AdminClient,
    command: &SendingCredentialCommand,
) -> Result<(), Failed> {
    match command {
        SendingCredentialCommand::Create { identity, label } => {
            let reason = identity.reason.text.as_deref();
            let created = server.create_sending_credential(&identity.name, label, reason)?;
            let report = admin_client::NewSendingCredential(&created);
            print(report).map_err(|Failed { status, problem }| Failed {
                status,
                problem: format!(
                    "{problem}; the secret of credential {} is lost: revoke it and create another",
                    created.id
                ),
            })
        }
        SendingCredentialCommand::List { name } => print(admin_client::SendingCredentials(
            &server.sending_credentials(name)?,
        )),
        SendingCredentialCommand::Revoke { identity, id } => {
            let reason = identity.reason.text.as_deref();
            let revoked = server.revoke_sending_credential(&identity.name, id, reason)?;
            print(format_args!(
                "credential {} of Sending identity {} revoked\n",
                revoked.id, revoked.identity
            ))
        }
    }
}

fn administer_suppressions(
    server: &AdminClient,
    command: &SuppressionCommand,
) -> Result<(), Failed> {
    match command {
        SuppressionCommand::List {
            name,
            search,
            after,
        } => {
            let search = SuppressionSearch {
                part: search.clone(),
                after: after.clone(),
            };
            let found = server.suppressions(name, search)?;
            print(suppression_reports::Suppressions(&found))
        }
        SuppressionCommand::Remove {
            identity,
            recipient,
        } => {
            let reason = identity.reason.text.as_deref();
            let answer = server.remove_suppression(&identity.name, recipient, reason)?;
            let done = match answer.removed {
                true => "is off",
                false => "was not on",
            };
            print(format_args!(
                "{} {done} the Suppression list of Sending identity {}\n",
                OneLine(recipient),
                answer.identity
            ))
        }
    }
}

fn administer_aliases(server: &AdminClient, command: &AliasCommand) -> Result<(), Failed> {
    match command {
        AliasCommand::Create { alias, targets } => {
            let reason = alias.reason.text.as_deref();
            let created = server.create_alias(&alias.address, targets, reason)?;
            let address = admin_client::Mailbox(&created.address);
            print(format_args!("Alias {address} created\n"))
        }
        AliasCommand::List => print(admin_client::Aliases(&server.aliases()?)),
        AliasCommand::Show { address } => print(admin_client::AliasReport(&server.alias(address)?)),
        AliasCommand::AddTarget { alias, target } => {
            let reason = alias.reason.text.as_deref();
            let changed = server.add_alias_target(&alias.address, target, reason)?;
            let address = admin_client::Mailbox(&changed.address);
            print(format_args!("Alias {address} leads to {target}\n"))
        }
        AliasCommand::RemoveTarget { alias, target } => {
            let reason = alias.reason.text.as_deref();
            let changed = server.remove_alias_target(&alias.address, target, reason)?;
            let address = admin_client::Mailbox(&changed.address);
            let left = admin_client::AliasLeft(&changed);
            print(format_args!(
                "Alias {address} no longer leads to {target}\n{left}"
            ))
        }
        AliasCommand::Delete(alias) => {
            let deleted = server.delete_alias(&alias.address, alias.reason.text.as_deref())?;
            let address = admin_client::Mailbox(&deleted.address);
            let held = admin_client::AddressHeld(&deleted);
            print(format_args!("Alias {address} deleted\n{held}"))
        }
    }
}

/// Writes `answer` for the person or the script that asked: a failure to do
/// so is one of the command.
fn print(answer: impl std::fmt::Display) -> Result<(), Failed> {
    write_answer(&mut std::io::stdout(), answer)
}

fn write_answer(output: &mut impl Write, answer: impl std::fmt::Display) -> Result<(), Failed> {
    write!(output, "{answer}")
        .and_then(|()| output.flush())
        .map_err(|error| Failed {
            status: exit_status::FAILURE,
            problem: format!("cannot write the answer: {error}"),
        })
}

/// Tells the person at the terminal, or the journal before the log is set
/// up.
fn complain(problem: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "tabellarius: {problem}");
}

#[cfg(test)]
mod tests {
    use super::refuse_test_only_build;

    #[test]
    fn a_build_with_a_test_only_feature_is_refused() {
        assert!(refuse_test_only_build(true).is_err());
        assert_eq!(refuse_test_only_build(false), Ok(()));
    }
}
