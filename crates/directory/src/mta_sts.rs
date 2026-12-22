//! What sending servers are asked to do with the MTA-STS policy of a Hosted
//! domain.

use std::fmt;

/// The mode of the MTA-STS policy of a Hosted domain (RFC 8461, section 5).
///
/// ```
/// use tabellarius_directory::MtaStsMode;
///
/// assert_eq!(MtaStsMode::from_name("enforce"), Some(MtaStsMode::Enforce));
/// assert_eq!(MtaStsMode::default().name(), "testing");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MtaStsMode {
    /// The domain has no policy any more: senders do as without one.
    None,
    /// Senders report what they would refuse, and deliver it. That of a
    /// domain nobody chose one for.
    #[default]
    Testing,
    /// Senders deliver to the mail host alone, over a TLS connection whose
    /// certificate they verified.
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
    pub(crate) const fn is_stricter_than(self, new: Self) -> bool {
        matches!(self, MtaStsMode::Enforce) && !matches!(new, MtaStsMode::Enforce)
    }
}

impl fmt::Display for MtaStsMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}
