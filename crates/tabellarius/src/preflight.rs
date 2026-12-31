//! `tabellarius preflight`: whether this host is fit to send mail (FR-2). It
//! reads the bootstrap file alone, opens no store and changes
//! nothing, so it runs before the first start as well as beside the server.
//! `tabellarius admin outbound enable` makes the same checks.
//! The checks are those of [`tabellarius_dnscheck::preflight`].

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use tabellarius_dns::{Dns, Settings, TrustAnchor};
use tabellarius_dnscheck::preflight::{
    Check, Host, Report, Sender, Sources, Subject, Verdict, run,
};
use tabellarius_types::SystemClock;
use tabellarius_types::alert::NoAlerts;
use tabellarius_types::limits::{PREFLIGHT_DEADLINE, PREFLIGHT_OPTIONS_MAX};

use crate::bootstrap::Bootstrap;
use crate::command_line::PreflightOptions;
use crate::{Failed, complain, exit_status, print};

/// The state of the clock of this host, as the kernel tells it.
fn clock_is_synchronized() -> Result<bool, String> {
    tabellarius_vfs::system_clock_is_synchronized().map_err(|error| error.to_string())
}

/// Runs `tabellarius preflight`.
pub(crate) fn check_host(options: &PreflightOptions, resolv_conf: &Path) -> Result<(), Failed> {
    conclude(&examine(options, Sources::default(), resolv_conf)?)
}

/// Runs the checks `options` describe with the nameservers of `resolv_conf`,
/// for mail that leaves from `sources`, and prints what they found.
pub(crate) fn examine(
    options: &PreflightOptions,
    sources: Sources,
    resolv_conf: &Path,
) -> Result<Report, Failed> {
    let failure = |problem: String| Failed {
        status: exit_status::FAILURE,
        problem,
    };
    for (option, count) in [
        ("--address", options.addresses.len()),
        ("--blocklist", options.blocklists.len()),
    ] {
        if count > PREFLIGHT_OPTIONS_MAX {
            return Err(failure(format!(
                "{option} is given {count} times, and {PREFLIGHT_OPTIONS_MAX} is the most"
            )));
        }
    }
    let bootstrap = Bootstrap::load(&options.config).map_err(|error| failure(error.to_string()))?;
    let host = Host {
        mail_host: bootstrap.hosts.mail_host().clone(),
        addresses: options.addresses.clone(),
        sources,
        blocklists: options.blocklists.clone(),
        clock_is_synchronized: clock_is_synchronized(),
    };
    let dns = Dns::new(Settings {
        resolv_conf: resolv_conf.to_path_buf(),
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| {}),
    });
    complain(format_args!(
        "checking this host, which takes up to {} s",
        PREFLIGHT_DEADLINE.as_secs()
    ));
    let report = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| failure(format!("cannot start: {error}")))?
        .block_on(run(Arc::new(dns), host));
    print(Shown(&report))?;
    Ok(report)
}

/// What the command ends with, once `report` is shown.
fn conclude(report: &Report) -> Result<(), Failed> {
    if report.passed() {
        return Ok(());
    }
    Err(Failed {
        status: exit_status::PREFLIGHT_NOT_PASSED,
        problem: "this host is not fit for mail yet: follow what stands beside `fix` above, then run the checks again"
            .to_owned(),
    })
}

/// A report for the terminal.
struct Shown<'a>(&'a Report);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for check in &self.0.checks {
            let (result, found, more) = match &check.verdict {
                Verdict::Passed { found } => ("pass", found, None),
                Verdict::Warning { found, advice } => ("warning", found, Some(("better", advice))),
                Verdict::Failed { found, fix } => ("fail", found, Some(("fix", fix))),
                Verdict::NotRun { reason, fix } => {
                    ("not run", reason, fix.as_ref().map(|fix| ("fix", fix)))
                }
            };
            writeln!(
                formatter,
                "{result:<8} {}: {}",
                check.subject,
                Printable(found)
            )?;
            if let Some((label, text)) = more {
                writeln!(formatter, "{:<8} {label}: {}", "", Printable(text))?;
            }
            if let Some(option) = option_for(check) {
                writeln!(formatter, "{:<8} option: {option}", "")?;
            }
        }
        Ok(())
    }
}

/// The option that lets `check` be made, when one does.
fn option_for(check: &Check) -> Option<&'static str> {
    match (&check.subject, &check.verdict) {
        (Subject::ReverseDns(Sender::Unknown(_)), Verdict::NotRun { fix: Some(_), .. }) => {
            Some("--address ADDRESS")
        }
        (Subject::Blocklist(None), _) => Some("--blocklist ZONE"),
        (Subject::Blocklist(Some((_, Sender::Address(_)))), Verdict::NotRun { .. }) => {
            Some("--blocklist ZONE=CODE,CODE")
        }
        _ => None,
    }
}

/// A text without the control characters somebody else may have put in it.
struct Printable<'a>(&'a str);

impl fmt::Display for Printable<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .chars()
            .filter(|character| !character.is_control())
            .try_for_each(|character| fmt::Write::write_char(formatter, character))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tabellarius_dnscheck::preflight::{Family, NamedBlocklist};
    use tabellarius_types::host::DomainName;

    use super::*;
    use crate::status_of;

    fn mail_host() -> DomainName {
        DomainName::parse("mail.example.org").expect("a name")
    }

    /// A report of one check of each of `verdicts`.
    fn report(verdicts: &[Verdict]) -> Report {
        let checks = verdicts.iter().map(|verdict| Check {
            subject: Subject::Clock,
            verdict: verdict.clone(),
        });
        Report {
            mail_host: mail_host(),
            checks: checks.collect(),
        }
    }

    #[test]
    fn the_status_is_that_of_the_report() {
        let text = String::new;
        let passed = Verdict::Passed { found: text() };
        let warning = Verdict::Warning {
            found: text(),
            advice: text(),
        };
        let left_out = |fix| Verdict::NotRun {
            reason: text(),
            fix,
        };
        let failed = Verdict::Failed {
            found: text(),
            fix: text(),
        };
        let status = |more: &[Verdict]| {
            let all = [&[passed.clone(), warning.clone(), left_out(None)], more].concat();
            status_of(conclude(&report(&all)))
        };
        assert_eq!(status(&[]), exit_status::SUCCESS);
        assert_eq!(status(&[failed]), exit_status::PREFLIGHT_NOT_PASSED);
        assert_eq!(
            status(&[left_out(Some(text()))]),
            exit_status::PREFLIGHT_NOT_PASSED
        );
    }

    #[test]
    fn each_result_is_named_with_its_cause_and_its_fix() {
        let check = |subject, verdict| Check { subject, verdict };
        let list: NamedBlocklist = "bl.example.org".parse().expect("a list");
        let report = Report {
            mail_host: mail_host(),
            checks: vec![
                check(
                    Subject::Clock,
                    Verdict::Passed {
                        found: "in time".to_owned(),
                    },
                ),
                check(
                    Subject::Dnssec,
                    Verdict::Warning {
                        found: "half".to_owned(),
                        advice: "all".to_owned(),
                    },
                ),
                check(
                    Subject::OutboundPort25(Family::Ipv4),
                    Verdict::Failed {
                        found: "a \u{1b}[31mbad\nname".to_owned(),
                        fix: "ask".to_owned(),
                    },
                ),
                check(
                    Subject::ReverseDns(Sender::Unknown(Family::Ipv4)),
                    Verdict::NotRun {
                        reason: "hidden".to_owned(),
                        fix: Some("name it".to_owned()),
                    },
                ),
                check(
                    Subject::ReverseDns(Sender::Unknown(Family::Ipv6)),
                    Verdict::NotRun {
                        reason: "no route".to_owned(),
                        fix: None,
                    },
                ),
                check(
                    Subject::Blocklist(Some((
                        list.zone,
                        Sender::Address(Ipv4Addr::new(192, 0, 2, 25).into()),
                    ))),
                    Verdict::NotRun {
                        reason: "unavailable".to_owned(),
                        fix: None,
                    },
                ),
                check(
                    Subject::Blocklist(None),
                    Verdict::NotRun {
                        reason: "none".to_owned(),
                        fix: None,
                    },
                ),
            ],
        };
        assert_eq!(
            Shown(&report).to_string(),
            "\
pass     clock: in time
warning  DNSSEC validation: half
         better: all
fail     outgoing port 25 over IPv4: a [31mbadname
         fix: ask
not run  reverse DNS of the IPv4 address: hidden
         fix: name it
         option: --address ADDRESS
not run  reverse DNS of the IPv6 address: no route
not run  blocklist bl.example.org about 192.0.2.25: unavailable
         option: --blocklist ZONE=CODE,CODE
not run  blocklists: none
         option: --blocklist ZONE
"
        );
    }
}
