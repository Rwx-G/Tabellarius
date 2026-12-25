//! Why a message is refused.

/// Declares [`HardSignal`] with the list of its values, which cannot miss one.
macro_rules! hard_signals {
    ($($(#[$about:meta])* $signal:ident = $code:literal,)*) => {
        /// What a server layer finds that refuses a message whatever its score.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum HardSignal {
            $($(#[$about])* $signal,)*
        }

        impl HardSignal {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$signal,)*];

            /// Its name in the records, the logs and the commands, which
            /// never changes.
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$signal => $code,)*
                }
            }
        }
    };
}

hard_signals! {
    /// The DMARC policy of the domain in `From` asks for a refusal.
    DmarcReject = "dmarc-reject",
    /// A blocklist that makes very few mistakes has the sending client.
    HighConfidenceListing = "high-confidence-listing",
    /// An attachment is a known malicious file.
    MaliciousHash = "malicious-hash",
    /// An attachment is of a kind that is never taken.
    ForbiddenAttachment = "forbidden-attachment",
}

/// Why a message is refused (FR-27): there is no other reason.
///
/// ```
/// use tabellarius_spam::RefusalReason;
///
/// for reason in RefusalReason::all() {
///     assert_eq!(RefusalReason::from_code(reason.code()), Some(reason));
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    /// Its score is at the refusal threshold or above.
    ScoreTooHigh,
    /// A layer found something that refuses it alone.
    Hard(HardSignal),
}

impl RefusalReason {
    /// Every reason.
    pub fn all() -> impl Iterator<Item = Self> {
        std::iter::once(Self::ScoreTooHigh).chain(HardSignal::ALL.iter().copied().map(Self::Hard))
    }

    /// Its name in the records, the logs and the commands, which never
    /// changes.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ScoreTooHigh => "score-too-high",
            Self::Hard(signal) => signal.code(),
        }
    }

    /// The reason with this code, if this build knows one.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::all().find(|reason| reason.code() == code)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn no_two_reasons_share_a_code() {
        let codes: Vec<_> = RefusalReason::all().map(RefusalReason::code).collect();
        let distinct: BTreeSet<_> = codes.iter().collect();
        assert_eq!(distinct.len(), codes.len());
        assert_eq!(RefusalReason::from_code("because"), None);
    }
}
