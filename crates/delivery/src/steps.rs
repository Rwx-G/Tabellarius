//! Where a message comes from, and the steps this decides on.

use tabellarius_types::actor;

/// Where a message comes from, which the constructors of
/// [`IncomingMessage`](crate::IncomingMessage) tell. It decides which
/// [`Step`]s apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Somebody sent it, from here or from elsewhere.
    Mail,
    /// The server wrote it to tell the User something (FR-90).
    Notification,
    /// It was in the User's mail elsewhere already, and is stored as it was
    /// there.
    Import,
}

impl Origin {
    /// Every origin.
    pub const ALL: [Origin; 3] = [Origin::Mail, Origin::Notification, Origin::Import];

    /// The origin the ops record.
    pub(crate) const fn recorded(self) -> actor::Origin {
        match self {
            Origin::Mail => actor::Origin::Delivery,
            Origin::Notification => actor::Origin::Notification,
            Origin::Import => actor::Origin::Import,
        }
    }
}

/// The steps of the pipeline that are still to come (AD-28), in the order
/// they run between the reading of a message and its storage. None does
/// anything yet. Each is added in [`Delivery::deliver`](crate::Delivery::deliver),
/// for the origins that do not skip it, so that no other builder of the op is
/// needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The Sieve script of the User and the vacation reply (epic 9).
    Filters,
    /// The spam verdict of the recipient (epic 4).
    SpamVerdict,
    /// Whether the message fits in the quota (epic 12).
    QuotaAdmission,
    /// The rows of the full-text index (story 3.9).
    IndexRows,
}

impl Step {
    /// Every step, in order.
    pub const ALL: [Step; 4] = [
        Step::Filters,
        Step::SpamVerdict,
        Step::QuotaAdmission,
        Step::IndexRows,
    ];

    /// Whether a message of `origin` goes past the step: an imported one was
    /// filtered and judged where it comes from, and a notification may be
    /// about the quota itself.
    pub const fn is_skipped_by(self, origin: Origin) -> bool {
        matches!(
            (self, origin),
            (Step::Filters | Step::SpamVerdict, Origin::Import)
                | (Step::QuotaAdmission, Origin::Notification)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_goes_through_every_step() {
        assert!(
            Step::ALL
                .iter()
                .all(|step| !step.is_skipped_by(Origin::Mail))
        );
        assert!(Step::Filters.is_skipped_by(Origin::Import));
        assert!(Step::SpamVerdict.is_skipped_by(Origin::Import));
        assert!(Step::QuotaAdmission.is_skipped_by(Origin::Notification));
    }

    #[test]
    fn the_ops_tell_the_origins_apart() {
        let recorded = Origin::ALL.map(|origin| origin.recorded().code());
        let distinct: std::collections::BTreeSet<u8> = recorded.into_iter().collect();
        assert_eq!(distinct.len(), Origin::ALL.len());
    }
}
