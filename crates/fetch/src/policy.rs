//! The record and the policy of MTA-STS (RFC 8461, sections 3.1 and 3.2), and
//! what a policy says of a host.

use std::fmt;
use std::time::Duration;

use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{MTA_STS_MAX_AGE_MAX, MTA_STS_MX_MAX};
use tabellarius_types::mta_sts::{MtaStsMode, VERSION};

/// What may stand around a value.
const BLANKS: &[char] = &[' ', '\t'];

/// The id of a policy, which its record has: another id is another policy.
///
/// ```
/// use tabellarius_fetch::PolicyId;
///
/// let records: [&[u8]; 2] = [b"v=STSv1; id=20261231T000000;", b"another text"];
/// let id = PolicyId::of_records(records).expect("one record");
/// assert_eq!(id.as_str(), "20261231T000000");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyId(String);

impl PolicyId {
    /// The most characters it has.
    pub const MAX_LEN: usize = 32;

    /// `text`, when it is an id.
    pub fn parse(text: &str) -> Option<Self> {
        let is_id = (1..=Self::MAX_LEN).contains(&text.len())
            && text.bytes().all(|byte| byte.is_ascii_alphanumeric());
        is_id.then(|| Self(text.to_owned()))
    }

    /// The id in the one MTA-STS record among the TXT `records` of a domain.
    /// Two of them are none, valid or not.
    pub fn of_records<'a>(records: impl IntoIterator<Item = &'a [u8]>) -> Option<Self> {
        let start = format!("v={VERSION};");
        let mut fields = records
            .into_iter()
            .filter_map(|record| record.strip_prefix(start.as_bytes()));
        let (Some(fields), None) = (fields.next(), fields.next()) else {
            return None;
        };
        let id = std::str::from_utf8(fields)
            .ok()?
            .split(';')
            .find_map(|field| field.trim_matches(BLANKS).strip_prefix("id="))?;
        Self::parse(id)
    }

    /// The id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a document is no policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPolicy {
    /// It is not in UTF-8.
    #[error("the policy is not text")]
    NotText,
    /// A line has no colon.
    #[error("a line of the policy is no field")]
    NotAField,
    /// It has no version, or one that is not known.
    #[error("the policy is not of the version {VERSION}")]
    Version,
    /// It has no mode, or one that is not known.
    #[error("the policy has no known mode")]
    Mode,
    /// It does not say how long it is valid, in seconds.
    #[error("the policy has no max_age in seconds")]
    MaxAge,
    /// It names a host that is none.
    #[error("an mx of the policy is not a host name")]
    Mx,
    /// It names no host, and is not of the mode `none`.
    #[error("the policy names no mx")]
    NoMx,
    /// It names more hosts than are read.
    #[error("the policy has more than {MTA_STS_MX_MAX} mx")]
    TooManyMx,
}

/// The hosts one `mx` of a policy stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MxPattern {
    name: DomainName,
    /// Whether it is those one label below the name.
    is_wildcard: bool,
}

impl MxPattern {
    fn parse(text: &str) -> Option<Self> {
        let below = text.strip_prefix("*.");
        Some(Self {
            name: DomainName::parse(below.unwrap_or(text)).ok()?,
            is_wildcard: below.is_some(),
        })
    }

    /// Whether `host` is one of them.
    pub fn matches(&self, host: &DomainName) -> bool {
        if self.is_wildcard {
            host.parent(1).as_ref() == Some(&self.name)
        } else {
            *host == self.name
        }
    }
}

impl fmt::Display for MxPattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let start = if self.is_wildcard { "*." } else { "" };
        write!(formatter, "{start}{}", self.name)
    }
}

/// What a policy says of a host mail would go to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No policy is in force, or one of the mode `none`.
    NoPolicy,
    /// No policy is in force, and a fault of this server kept it from looking
    /// for the one there is. Never said by a policy.
    Unknown,
    /// The policy names the host.
    Matches,
    /// It does not, and nothing may be sent there.
    Refused,
    /// It does not, which is reported, and mail goes there all the same.
    Reported,
}

/// A valid policy. Its text form is the document, which reads back to it.
///
/// ```
/// use tabellarius_fetch::{Decision, Policy};
/// use tabellarius_types::host::DomainName;
///
/// let document = b"version: STSv1\nmode: enforce\nmx: *.example.org\nmax_age: 86400\n";
/// let policy = Policy::parse(document).expect("a policy");
/// let decision = |host| policy.decision(&DomainName::parse(host).expect("a name"));
/// assert_eq!(decision("mx.example.org"), Decision::Matches);
/// assert_eq!(decision("mx.example.net"), Decision::Refused);
/// assert_eq!(Policy::parse(policy.to_string().as_bytes()), Ok(policy));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    mode: MtaStsMode,
    mx: Vec<MxPattern>,
    max_age: Duration,
}

impl Policy {
    /// Reads a document. A field that is not known is passed over, and the
    /// first of a repeated one counts, but for `mx`. An empty line is let
    /// pass, though the grammar has none.
    pub fn parse(document: &[u8]) -> Result<Self, InvalidPolicy> {
        let text = std::str::from_utf8(document).map_err(|_| InvalidPolicy::NotText)?;
        let (mut version, mut mode, mut max_age) = (None, None, None);
        let mut mx = Vec::new();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.trim_matches(BLANKS).is_empty() {
                continue;
            }
            let (name, value) = line.split_once(':').ok_or(InvalidPolicy::NotAField)?;
            let value = value.trim_matches(BLANKS);
            match name {
                "version" => _ = version.get_or_insert(value),
                "mode" => _ = mode.get_or_insert(value),
                "max_age" => _ = max_age.get_or_insert(value),
                "mx" if mx.len() == MTA_STS_MX_MAX => return Err(InvalidPolicy::TooManyMx),
                "mx" => mx.push(MxPattern::parse(value).ok_or(InvalidPolicy::Mx)?),
                _ => {}
            }
        }
        if version != Some(VERSION) {
            return Err(InvalidPolicy::Version);
        }
        let mode = mode.and_then(MtaStsMode::from_name);
        let mode = mode.ok_or(InvalidPolicy::Mode)?;
        let max_age = max_age.and_then(seconds).ok_or(InvalidPolicy::MaxAge)?;
        if mx.is_empty() && mode != MtaStsMode::None {
            return Err(InvalidPolicy::NoMx);
        }
        Ok(Self {
            mode,
            mx,
            max_age: max_age.min(MTA_STS_MAX_AGE_MAX),
        })
    }

    /// Its mode.
    pub fn mode(&self) -> MtaStsMode {
        self.mode
    }

    /// The hosts it names; none only for the mode `none`.
    pub fn mx(&self) -> &[MxPattern] {
        &self.mx
    }

    /// How long it says it is valid, [`MTA_STS_MAX_AGE_MAX`] at most.
    pub fn max_age(&self) -> Duration {
        self.max_age
    }

    /// What it says of `host`, while it is in force.
    pub fn decision(&self, host: &DomainName) -> Decision {
        match self.mode {
            MtaStsMode::None => Decision::NoPolicy,
            _ if self.mx.iter().any(|mx| mx.matches(host)) => Decision::Matches,
            MtaStsMode::Enforce => Decision::Refused,
            MtaStsMode::Testing => Decision::Reported,
        }
    }
}

/// `text` as a number of seconds, the longest there is when it is larger.
fn seconds(text: &str) -> Option<Duration> {
    let is_number = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    is_number.then(|| Duration::from_secs(text.parse().unwrap_or(u64::MAX)))
}

impl fmt::Display for Policy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "version: {VERSION}\r\nmode: {}\r\n", self.mode)?;
        for mx in &self.mx {
            write!(formatter, "mx: {mx}\r\n")?;
        }
        write!(formatter, "max_age: {}\r\n", self.max_age.as_secs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(text: &str) -> DomainName {
        DomainName::parse(text).expect("a name")
    }

    fn id_of(records: &[&str]) -> Option<String> {
        let records = records.iter().map(|record| record.as_bytes());
        PolicyId::of_records(records).map(|id| id.as_str().to_owned())
    }

    #[test]
    fn exactly_one_valid_record_names_a_policy() {
        let longest = "a".repeat(PolicyId::MAX_LEN);
        for (record, id) in [
            ("v=STSv1; id=1;", "1"),
            ("v=STSv1;id=20261231T00", "20261231T00"),
            ("v=STSv1;\tother=x ; id=1 ; id=2", "1"),
            (&format!("v=STSv1; id={longest}"), &longest),
        ] {
            assert_eq!(id_of(&[record]).as_deref(), Some(id), "{record}");
            let beside = ["v=spf1 -all", record, "v=STSv2; id=3;", "V=STSv1; id=3;"];
            assert_eq!(id_of(&beside).as_deref(), Some(id), "{record}");
            assert_eq!(id_of(&[record, record]), None, "{record}");
            assert_eq!(id_of(&[record, "v=STSv1;"]), None, "{record}");
        }
        for record in [
            "",
            "v=STSv1",
            "v=STSv1;",
            "v=STSv1 ; id=1",
            " v=STSv1; id=1",
            "id=1; v=STSv1;",
            "v=STSv1; id=",
            "v=STSv1; id=a-b",
            "v=STSv1; id=1 2",
            "v=STSv1; ID=1",
            "v=STSv1; id=\u{e9}",
            &format!("v=STSv1; id={longest}a"),
        ] {
            assert_eq!(id_of(&[record]), None, "{record}");
        }
        assert_eq!(
            PolicyId::of_records([b"v=STSv1; id=1; \xff".as_slice()]),
            None
        );
        assert_eq!(id_of(&[]), None);
    }

    #[test]
    fn a_policy_is_read_with_either_end_of_line() {
        let lines = [
            "version: STSv1",
            "mode:enforce ",
            "mx: MX.example.org",
            "a_new.field: of: later",
            "mx:\t*.example.net",
            "max_age: 86400",
            "mode: none",
            "max_age: x",
            "version: STSv2",
        ];
        for end in ["\n", "\r\n"] {
            for last in ["", end] {
                let document = lines.join(end) + last;
                let policy = Policy::parse(document.as_bytes()).expect("a policy");
                assert_eq!(policy.mode(), MtaStsMode::Enforce);
                assert_eq!(policy.max_age(), Duration::from_secs(86_400));
                let mx: Vec<_> = policy.mx().iter().map(ToString::to_string).collect();
                assert_eq!(mx, ["mx.example.org", "*.example.net"]);
                assert_eq!(Policy::parse(policy.to_string().as_bytes()), Ok(policy));
            }
        }
    }

    #[test]
    fn a_policy_without_what_it_needs_is_refused_with_the_reason() {
        const WHOLE: &str = "version: STSv1\nmode: testing\nmx: mx.example.org\nmax_age: 60\n";
        assert!(Policy::parse(WHOLE.as_bytes()).is_ok());
        for (from, to, reason) in [
            ("version: STSv1\n", "", InvalidPolicy::Version),
            ("STSv1", "STSv2", InvalidPolicy::Version),
            ("version", "Version", InvalidPolicy::Version),
            ("mode: testing\n", "", InvalidPolicy::Mode),
            ("testing", "Testing", InvalidPolicy::Mode),
            ("max_age: 60\n", "", InvalidPolicy::MaxAge),
            ("60", "", InvalidPolicy::MaxAge),
            ("60", "-1", InvalidPolicy::MaxAge),
            ("60", "+60", InvalidPolicy::MaxAge),
            ("60", "1.5", InvalidPolicy::MaxAge),
            ("mx: mx.example.org\n", "", InvalidPolicy::NoMx),
            ("mx.example.org", "192.0.2.1", InvalidPolicy::Mx),
            ("mx.example.org", "mx.*.example.org", InvalidPolicy::Mx),
            ("mx.example.org", "*", InvalidPolicy::Mx),
            ("mx.example.org", "*.org", InvalidPolicy::Mx),
            ("max_age", "mx:\nmax_age", InvalidPolicy::Mx),
            ("max_age", "<html>\nmax_age", InvalidPolicy::NotAField),
        ] {
            let document = WHOLE.replacen(from, to, 1);
            assert_eq!(
                Policy::parse(document.as_bytes()),
                Err(reason),
                "{document}"
            );
        }
        assert_eq!(Policy::parse(b"a: \xff"), Err(InvalidPolicy::NotText));
    }

    #[test]
    fn a_policy_of_the_mode_none_needs_no_host() {
        let policy = Policy::parse(b"version: STSv1\nmode: none\nmax_age: 60").expect("a policy");
        assert!(policy.mx().is_empty());
        assert_eq!(policy.decision(&host("mx.example.org")), Decision::NoPolicy);
    }

    #[test]
    fn a_policy_names_a_bounded_number_of_hosts() {
        let of = |count| {
            let mx = "mx: a.example.org\n".repeat(count);
            let document = format!("version: STSv1\nmode: enforce\nmax_age: 60\n{mx}");
            Policy::parse(document.as_bytes())
        };
        let most = of(MTA_STS_MX_MAX).expect("a policy");
        assert_eq!(most.mx().len(), MTA_STS_MX_MAX);
        assert_eq!(of(MTA_STS_MX_MAX + 1), Err(InvalidPolicy::TooManyMx));
    }

    #[test]
    fn a_max_age_above_the_maximum_is_the_maximum() {
        let most = MTA_STS_MAX_AGE_MAX.as_secs();
        let beyond = "9".repeat(40);
        for (text, seconds) in [
            ("0", 0),
            (&most.to_string(), most),
            (&(most + 1).to_string(), most),
            (&beyond, most),
        ] {
            let document = format!("version: STSv1\nmode: none\nmax_age: {text}");
            let policy = Policy::parse(document.as_bytes()).expect("a policy");
            assert_eq!(policy.max_age(), Duration::from_secs(seconds), "{text}");
        }
    }

    #[test]
    fn a_star_stands_for_one_leftmost_label() {
        for (mx, named, others) in [
            (
                "*.example.org",
                vec!["a.example.org", "xn--bcher-kva.example.org"],
                vec![
                    "example.org",
                    "a.b.example.org",
                    "a.example.net",
                    "aexample.org",
                ],
            ),
            (
                "mx.example.org",
                vec!["mx.example.org", "MX.Example.ORG."],
                vec!["a.mx.example.org", "example.org", "mx2.example.org"],
            ),
        ] {
            for (mode, otherwise) in [
                (MtaStsMode::Enforce, Decision::Refused),
                (MtaStsMode::Testing, Decision::Reported),
            ] {
                let document = format!("version: STSv1\nmode: {mode}\nmx: {mx}\nmax_age: 60");
                let policy = Policy::parse(document.as_bytes()).expect("a policy");
                for name in &named {
                    assert_eq!(policy.decision(&host(name)), Decision::Matches, "{name}");
                }
                for name in &others {
                    assert_eq!(policy.decision(&host(name)), otherwise, "{name}");
                }
            }
        }
    }
}
