//! Whether mail may leave the server (AD-13): the names of the checks of the
//! [`preflight`](crate::preflight), what a report of them allows, and the
//! address mail may leave from over IPv6 (FR-41).
//!
//! The server makes none of these checks but one, the reverse DNS of its IPv6
//! address, which [`Ipv6Watch`] looks up again and again. The others are those
//! of the command that turns sending on.

mod ipv6;

use std::fmt;
use std::str::FromStr;

use crate::preflight::{Family, Report, Subject, Verdict};

pub use ipv6::{Ipv6Site, Ipv6Use, Ipv6Watch};

/// The name of a kind of check in one family, which settings and audit entries
/// keep: it never changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckName {
    /// That of [`Subject::Dnssec`].
    Dnssec,
    /// That of [`Subject::Clock`].
    Clock,
    /// That of [`Subject::OutboundPort25`].
    Port25(Family),
    /// That of [`Subject::ReverseDns`], for all the addresses of the family.
    ReverseDns(Family),
    /// That of [`Subject::Blocklist`], for all the lists and addresses.
    Blocklists(Family),
}

impl CheckName {
    /// Each of them, in the order of a report.
    pub const ALL: [CheckName; 8] = [
        CheckName::Dnssec,
        CheckName::Clock,
        CheckName::Port25(Family::Ipv4),
        CheckName::Port25(Family::Ipv6),
        CheckName::ReverseDns(Family::Ipv4),
        CheckName::ReverseDns(Family::Ipv6),
        CheckName::Blocklists(Family::Ipv4),
        CheckName::Blocklists(Family::Ipv6),
    ];

    /// The name.
    pub const fn as_str(self) -> &'static str {
        match self {
            CheckName::Dnssec => "dnssec",
            CheckName::Clock => "clock",
            CheckName::Port25(Family::Ipv4) => "port-25-ipv4",
            CheckName::Port25(Family::Ipv6) => "port-25-ipv6",
            CheckName::ReverseDns(Family::Ipv4) => "reverse-dns-ipv4",
            CheckName::ReverseDns(Family::Ipv6) => "reverse-dns-ipv6",
            CheckName::Blocklists(Family::Ipv4) => "blocklists-ipv4",
            CheckName::Blocklists(Family::Ipv6) => "blocklists-ipv6",
        }
    }

    /// Whether it decides over IPv6 alone: [`Ipv6Watch`] then answers for it,
    /// and no override does.
    pub fn is_watched(self) -> bool {
        self == CheckName::ReverseDns(Family::Ipv6)
    }

    /// Those of the checks about `subject`: a report without blocklists has one
    /// check for both families.
    fn of(subject: &Subject) -> Vec<Self> {
        match subject {
            Subject::Dnssec => vec![CheckName::Dnssec],
            Subject::Clock => vec![CheckName::Clock],
            Subject::OutboundPort25(family) => vec![CheckName::Port25(*family)],
            Subject::ReverseDns(sender) => vec![CheckName::ReverseDns(sender.family())],
            Subject::Blocklist(Some((_, sender))) => {
                vec![CheckName::Blocklists(sender.family())]
            }
            Subject::Blocklist(None) => Family::ALL.map(CheckName::Blocklists).to_vec(),
        }
    }
}

impl fmt::Display for CheckName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.pad(self.as_str())
    }
}

/// No check has this name.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("there is no check `{}`", .0.escape_debug())]
pub struct UnknownCheck(String);

impl FromStr for CheckName {
    type Err = UnknownCheck;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut all = Self::ALL.into_iter();
        all.find(|check| check.as_str() == text)
            .ok_or_else(|| UnknownCheck(text.to_owned()))
    }
}

/// What a check found, as far as sending depends on it, from the best to the
/// worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Finding {
    /// Nothing against it, or a warning.
    Passed,
    /// It was not made, and the host is fit without it.
    NotNeeded,
    /// It could not be made, and nobody knows whether the host is fit.
    NotMade,
    /// The host is not fit.
    Failed,
}

impl From<&Verdict> for Finding {
    fn from(verdict: &Verdict) -> Self {
        match verdict {
            Verdict::Passed { .. } | Verdict::Warning { .. } => Finding::Passed,
            Verdict::NotRun { fix: None, .. } => Finding::NotNeeded,
            Verdict::NotRun { fix: Some(_), .. } => Finding::NotMade,
            Verdict::Failed { .. } => Finding::Failed,
        }
    }
}

/// The worst that `findings` say of `check`.
fn worst(findings: &[(CheckName, Finding)], check: CheckName) -> Option<Finding> {
    let of_check = findings.iter().filter(|(name, _)| *name == check);
    of_check.map(|(_, finding)| *finding).max()
}

impl Report {
    /// What it found under each name.
    pub fn findings(&self) -> Vec<(CheckName, Finding)> {
        let each: Vec<_> = self
            .checks
            .iter()
            .flat_map(|check| {
                let finding = Finding::from(&check.verdict);
                let names = CheckName::of(&check.subject).into_iter();
                names.map(move |name| (name, finding))
            })
            .collect();
        let all = CheckName::ALL.into_iter();
        all.filter_map(|name| Some((name, worst(&each, name)?)))
            .collect()
    }
}

/// Whether mail may leave. Its text form is the value of the setting
/// `outbound.sending`; nothing but that form is read, so a damaged one is
/// [`Sending::Off`] to whoever has to have a value.
///
/// ```
/// use tabellarius_dnscheck::outbound::Sending;
///
/// let on: Sending = "on overriding port-25-ipv4".parse().expect("a state");
/// assert!(on.is_on());
/// assert_eq!(on.to_string(), "on overriding port-25-ipv4");
/// assert!("on overriding".parse::<Sending>().is_err());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Sending {
    /// It may not.
    #[default]
    Off,
    /// It may, since a Preflight allowed it.
    On {
        /// The checks that did not pass then and were overridden, in the order
        /// of [`CheckName::ALL`].
        overridden: Vec<CheckName>,
    },
}

const OVERRIDING: &str = "on overriding ";

impl Sending {
    /// Whether mail may leave.
    pub fn is_on(&self) -> bool {
        matches!(self, Sending::On { .. })
    }
}

impl fmt::Display for Sending {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Sending::Off => formatter.write_str("off"),
            Sending::On { overridden } if overridden.is_empty() => formatter.write_str("on"),
            Sending::On { overridden } => {
                write!(formatter, "{OVERRIDING}{}", joined(overridden, ","))
            }
        }
    }
}

/// The text is no value of [`Sending`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a state of sending")]
pub struct NotAState;

impl FromStr for Sending {
    type Err = NotAState;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let named = |names: &str| {
            let names = names.split(',').map(str::parse);
            names.collect::<Result<Vec<CheckName>, _>>().ok()
        };
        let state = match text {
            "off" => Sending::Off,
            "on" => Sending::On {
                overridden: Vec::new(),
            },
            _ => {
                let names = text.strip_prefix(OVERRIDING).and_then(named);
                let names = names.ok_or(NotAState)?;
                Sending::On {
                    overridden: those(|check| !check.is_watched() && names.contains(&check)),
                }
            }
        };
        // One written otherwise was not written here.
        (state.to_string() == text)
            .then_some(state)
            .ok_or(NotAState)
    }
}

/// The checks `is_one` holds for, in their order.
fn those(is_one: impl Fn(CheckName) -> bool) -> Vec<CheckName> {
    let all = CheckName::ALL.into_iter();
    all.filter(|check| is_one(*check)).collect()
}

fn joined(checks: &[CheckName], separator: &str) -> String {
    let names: Vec<&str> = checks.iter().map(|check| check.as_str()).collect();
    names.join(separator)
}

/// What a report allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The state to keep, which is on.
    pub sending: Sending,
    /// Whether the reverse DNS of IPv6 did not pass, so that mail leaves over
    /// IPv4 alone until [`Ipv6Watch`] finds it repaired.
    pub leaves_ipv6_out: bool,
}

/// Why a report does not let mail leave.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotAllowed {
    /// It has nothing about these checks.
    #[error("the report has nothing about {}", joined(.0, ", "))]
    Lacking(Vec<CheckName>),
    /// This check keeps IPv6 out and nothing else.
    #[error(
        "{0} cannot be overridden and need not be: it keeps no mail back, and IPv6 is left out until the reverse DNS is right"
    )]
    NeverOverridden(CheckName),
    /// These checks are overridden, and nothing is wrong with them.
    #[error("{} did not fail, so there is nothing to override", joined(.0, ", "))]
    Needless(Vec<CheckName>),
    /// Mail would have no family to leave over, whatever is overridden.
    #[error(
        "no family is left for mail to leave over: the host has no route over IPv4, and IPv6 is left out until its reverse DNS is right. Do what stands beside `fix` for it in the report, or give the host a route over IPv4; no override changes that"
    )]
    NoFamilyLeft,
    /// These checks failed or could not be made.
    #[error(
        "{} did not pass: do what stands beside `fix` in the report, or let mail leave all the same with `{}`",
        joined(.0, ", "),
        overriding(.0)
    )]
    NotPassed(Vec<CheckName>),
}

fn overriding(checks: &[CheckName]) -> String {
    let options: Vec<String> = checks
        .iter()
        .map(|check| format!("--override {check}"))
        .collect();
    options.join(" ")
}

/// Whether mail may leave after `findings`, when the checks `overridden` need
/// not pass. A check found twice counts as the worst of both.
pub fn decide(
    findings: &[(CheckName, Finding)],
    overridden: &[CheckName],
) -> Result<Decision, NotAllowed> {
    let lacking = those(|check| worst(findings, check).is_none());
    if !lacking.is_empty() {
        return Err(NotAllowed::Lacking(lacking));
    }
    if let Some(&watched) = overridden.iter().find(|check| check.is_watched()) {
        return Err(NotAllowed::NeverOverridden(watched));
    }
    let is_open = |check| worst(findings, check) >= Some(Finding::NotMade);
    let needless = those(|check| overridden.contains(&check) && !is_open(check));
    if !needless.is_empty() {
        return Err(NotAllowed::Needless(needless));
    }
    let (watched, open): (Vec<_>, Vec<_>) = those(is_open)
        .into_iter()
        .partition(|check| check.is_watched());
    // The probes of a family are left out for want of a route alone.
    let without_ipv4 = worst(findings, CheckName::Port25(Family::Ipv4)) == Some(Finding::NotNeeded);
    if without_ipv4 && !watched.is_empty() {
        return Err(NotAllowed::NoFamilyLeft);
    }
    let (overridden, not_passed): (Vec<_>, Vec<_>) = open
        .into_iter()
        .partition(|check| overridden.contains(check));
    if !not_passed.is_empty() {
        return Err(NotAllowed::NotPassed(not_passed));
    }
    Ok(Decision {
        sending: Sending::On { overridden },
        leaves_ipv6_out: !watched.is_empty(),
    })
}
