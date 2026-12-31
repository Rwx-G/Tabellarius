//! What the server that publishes an MTA-STS policy and the one that reads it
//! agree on (RFC 8461).

use std::fmt;

use crate::host::{DomainName, InvalidDomainName};

/// The version of the record and of the policy.
pub const VERSION: &str = "STSv1";

/// The path of the policy document (section 3.3).
pub const POLICY_PATH: &str = "/.well-known/mta-sts.txt";

/// The media type of the policy document (section 3.2).
pub const POLICY_TYPE: &str = "text/plain";

/// The name of the TXT record of `domain` (section 3.1), which can be longer
/// than a name may be.
///
/// ```
/// use tabellarius_types::host::DomainName;
/// use tabellarius_types::mta_sts::{policy_host, record_name};
///
/// let domain = DomainName::parse("example.org").expect("a name");
/// assert_eq!(record_name(&domain), "_mta-sts.example.org");
/// let host = policy_host(&domain).expect("short enough");
/// assert_eq!(host.as_str(), "mta-sts.example.org");
/// ```
pub fn record_name(domain: &DomainName) -> String {
    format!("_mta-sts.{domain}")
}

/// The host that serves the policy of `domain` (section 3.3).
pub fn policy_host(domain: &DomainName) -> Result<DomainName, InvalidDomainName> {
    domain.child("mta-sts")
}

/// The mode of the MTA-STS policy of a domain (section 5).
///
/// ```
/// use tabellarius_types::mta_sts::MtaStsMode;
///
/// assert_eq!(MtaStsMode::from_name("enforce"), Some(MtaStsMode::Enforce));
/// assert_eq!(MtaStsMode::default().name(), "testing");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MtaStsMode {
    /// The domain has no policy any more: senders do as without one.
    None,
    /// Senders report what they would refuse, and deliver it. That of a
    /// Hosted domain nobody chose one for.
    #[default]
    Testing,
    /// Senders deliver to the hosts of the policy alone, over a TLS
    /// connection whose certificate they verified.
    Enforce,
}

impl MtaStsMode {
    /// Every mode.
    pub const ALL: [MtaStsMode; 3] = [MtaStsMode::None, MtaStsMode::Testing, MtaStsMode::Enforce];

    /// Its name in a policy.
    pub const fn name(self) -> &'static str {
        match self {
            MtaStsMode::None => "none",
            MtaStsMode::Testing => "testing",
            MtaStsMode::Enforce => "enforce",
        }
    }

    /// The mode named `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.name() == name)
    }

    /// Whether the mail to a domain is less protected once `new` takes the
    /// place of this mode: `enforce` alone has senders refuse a connection.
    pub const fn is_stricter_than(self, new: Self) -> bool {
        matches!(self, MtaStsMode::Enforce) && !matches!(new, MtaStsMode::Enforce)
    }
}

impl fmt::Display for MtaStsMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mode_is_found_by_its_name() {
        for mode in MtaStsMode::ALL {
            assert_eq!(MtaStsMode::from_name(mode.name()), Some(mode));
        }
        for other in ["", "Testing", "report"] {
            assert_eq!(MtaStsMode::from_name(other), None);
        }
    }
}
