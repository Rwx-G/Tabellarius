//! What honest mail has as well, whichever layers find it, and the one bound of its
//! points.
//!
//! A small server without a name, a locked file and a newsletter that hides a line are
//! each a doubt, and each layer bounds its own. Honest mail has several at once, and
//! nobody can list which: so all of them together have [`MOST`], and reach Junk in no
//! number, nor with a missing proof of the author.
//!
//! The layers of the first round do not see each other. [`OrdinarySigns`] takes away
//! what they have together beyond the bound. In the same round
//! [`MessageContent`](crate::MessageContent) takes what they left of it, and does not
//! count in it what honest mail does not do by accident.

use std::sync::Arc;

use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

use crate::authentication::SenderAuthentication;
use crate::compute::Compute;
use crate::connection::Connection;
use crate::content::MessageContent;
use crate::files::Files;
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;
use crate::score::Score;

/// The most points of all the signs honest mail has as well.
pub(crate) const MOST: Score = Score::points(4);

const _: () = assert!(
    MOST.in_hundredths() + SenderAuthentication::IN_DOUBT.in_hundredths()
        < Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths(),
    "ordinary signs and a missing proof of the author reach Junk"
);

const _: () = assert!(
    Connection::MOST_OF_HONEST_CLIENTS.in_hundredths() <= MOST.in_hundredths(),
    "the client of an honest message passes the bound alone"
);

const _: () = assert!(
    Files::MOST_OF_ONE_HONEST_FILE.in_hundredths() <= MOST.in_hundredths(),
    "a file of an honest message passes the bound alone"
);

/// The signal that takes away what is beyond [`MOST`].
const CAPPED: &str = "ordinary-capped";

/// The points `findings` of the first round have for what honest mail has as well,
/// before the bound.
fn of_first_round(findings: &ServerFindings) -> Score {
    Connection::of_honest_clients(findings) + Files::of_honest_files(findings)
}

/// What the first round takes of [`MOST`].
pub(crate) fn taken(findings: &ServerFindings) -> Score {
    of_first_round(findings).min(MOST)
}

/// The layer that bounds what the client and the files of a message have together for
/// signs of honest mail. It goes in the round after theirs.
pub struct OrdinarySigns;

impl OrdinarySigns {
    /// The most points of them all.
    pub const MOST: Score = MOST;

    /// The points they have in the `findings` of all the server layers. Beside a deceit
    /// what the content has is no matter of honest mail.
    pub fn points(findings: &ServerFindings) -> Score {
        let all = taken(findings) + MessageContent::of_honest_mail(findings);
        all.min(MOST)
    }
}

impl ServerLayer for OrdinarySigns {
    const NAME: &'static str = "ordinary";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        earlier: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let beyond = MOST.in_hundredths() - of_first_round(earlier).in_hundredths();
        let report = ServerReport::new();
        Ok(match beyond {
            ..0 => report.signal(CAPPED, Score::hundredths(beyond), None),
            _ => report,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The files and the client share the bound, and what is no doubt is left as it is.
    #[test]
    fn only_what_honest_mail_has_is_bounded() {
        let of = |layer: &'static str, signals: &[(&'static str, i32)]| {
            let report = signals.iter().fold(ServerReport::new(), |report, signal| {
                report.signal(signal.0, Score::points(signal.1), None)
            });
            ServerFindings::of_one_layer(layer, report)
        };
        for (layer, signals, points) in [
            ("files", &[("active-page", 4)][..], 4),
            ("files", &[("message-not-whole", 4), ("locked-file", 4)], 8),
            ("files", &[("locked-file", 4), ("password-given", 2)], 4),
            ("files", &[("script", 6), ("active-page", 0)], 0),
            ("files", &[("macros", 6)], 0),
            ("files", &[("program", 8), ("listed-file", 5)], 0),
            (
                "connection",
                &[("no-reverse-name", 2), ("address-listed", 3)],
                2,
            ),
            ("content", &[("active-page", 4)], 0),
        ] {
            let findings = of(layer, signals);
            assert_eq!(
                of_first_round(&findings),
                Score::points(points),
                "{signals:?}"
            );
            assert_eq!(
                taken(&findings),
                Score::points(points).min(MOST),
                "{signals:?}"
            );
        }
    }
}
