//! The client a message comes from, and its envelope (FR-30).
//!
//! [`ClientChecks`] asks about a client before its message is there, for who may
//! refuse it already then. The layer [`Connection`] gives points for what was
//! found.

mod client;
mod dynamic;

use std::sync::Arc;

use tabellarius_types::egress::reputation::Service;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::CONNECTION_TIME_MAX;

pub(crate) use client::ReverseName;
pub use client::{ClientCheck, ClientChecks};

use crate::author::author;
use crate::compute::{Compute, now};
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;
use crate::refusal::HardSignal;
use crate::reputation::{Answer, Confidence, Reputation, Subjects};
use crate::score::Score;

/// Large receivers refuse a client without a reverse name; some small hosts
/// forget it.
const NO_REVERSE_NAME: Score = Score::hundredths(200);
/// Often a mistake of the provider.
const REVERSE_NAME_UNCONFIRMED: Score = Score::hundredths(150);
/// A guess, and the name many rented hosts are given. It adds to the one above.
const DYNAMIC_NAME: Score = Score::hundredths(100);
/// No server does it, and some old devices do.
const TALKS_EARLY: Score = Score::hundredths(200);
/// The senders that share an address are listed often.
const ADDRESS_LISTED: Listing = Listing {
    name: "address-listed",
    first: Score::hundredths(150),
    most: Score::hundredths(300),
};
/// These lists make few mistakes, but the domain of a site that was broken into
/// is on them too.
const DOMAIN_LISTED: Listing = Listing {
    name: "domain-listed",
    first: Score::hundredths(300),
    most: Score::hundredths(450),
};
/// What each other list adds: they copy one another.
const EACH_OTHER_LIST: Score = Score::hundredths(75);
/// So many recipients, those that say the most first. A club writes to fifteen
/// people, and seldom to thirty.
const MANY_RECIPIENTS: [(usize, Score); 2] =
    [(30, Score::hundredths(100)), (10, Score::hundredths(50))];

const ABSENT: &str = "no-reverse-name";
const UNCONFIRMED: &str = "reverse-name-unconfirmed";
const DYNAMIC: &str = "dynamic-name";
const MANY: &str = "many-recipients";

/// What the client of an honest message has when nobody set it up well, or when a
/// club writes to its members.
const OF_HONEST_CLIENTS: [&str; 4] = [ABSENT, UNCONFIRMED, DYNAMIC, MANY];

/// The most points of these together. A client without a name has no dynamic one.
const MOST_OF_HONEST_CLIENTS: Score = {
    let unconfirmed = REVERSE_NAME_UNCONFIRMED.in_hundredths() + DYNAMIC_NAME.in_hundredths();
    let absent = NO_REVERSE_NAME.in_hundredths();
    let of_name = if absent > unconfirmed {
        absent
    } else {
        unconfirmed
    };
    Score::hundredths(of_name + MANY_RECIPIENTS[0].1.in_hundredths())
};

/// The points for being on lists that do not refuse alone.
struct Listing {
    name: &'static str,
    first: Score,
    most: Score,
}

impl Listing {
    fn report(&self, report: ServerReport, services: &[&'static Service]) -> ServerReport {
        if services.is_empty() {
            return report;
        }
        let others = services[1..].iter().map(|_| EACH_OTHER_LIST);
        let score = self.first + others.sum();
        let names: Vec<_> = services.iter().map(|service| service.name()).collect();
        report.signal(self.name, score.min(self.most), Some(&names.join(", ")))
    }
}

/// The services among `answers` that hold something against what they were asked
/// about, each once.
fn against<'a>(answers: impl IntoIterator<Item = &'a Answer>) -> Vec<&'static Service> {
    let mut services = Vec::new();
    for answer in answers {
        if answer.opinion.against().is_some() && !services.contains(&answer.service) {
            services.push(answer.service);
        }
    }
    services
}

/// What is known of a client and an envelope.
struct Evidence {
    /// None when there is nothing to ask about the client.
    name: Option<ReverseName>,
    talked_early: bool,
    of_address: Vec<Answer>,
    of_domains: Vec<Answer>,
    recipients: usize,
}

impl Evidence {
    fn weigh(&self) -> ServerReport {
        let mut report = ServerReport::new();
        let (name, is_dynamic) = match &self.name {
            Some(ReverseName::Absent) => (Some((ABSENT, NO_REVERSE_NAME)), false),
            Some(ReverseName::Unconfirmed { is_dynamic }) => {
                (Some((UNCONFIRMED, REVERSE_NAME_UNCONFIRMED)), *is_dynamic)
            }
            Some(ReverseName::Confirmed { is_dynamic, .. }) => (None, *is_dynamic),
            Some(ReverseName::Unavailable) | None => (None, false),
        };
        if let Some((signal, score)) = name {
            report = report.signal(signal, score, None);
        }
        if is_dynamic {
            report = report.signal(DYNAMIC, DYNAMIC_NAME, None);
        }
        if self.talked_early {
            report = report.signal("talks-early", TALKS_EARLY, None);
        }
        let mut refusing = self.of_address.iter();
        let refusing = refusing.find(|answer| answer.opinion.against() == Some(Confidence::High));
        if let Some(answer) = refusing {
            let list = answer.service.name();
            report = report.refuse(HardSignal::HighConfidenceListing, Some(list));
        }
        let others = self.of_address.iter();
        let others = others.filter(|answer| answer.opinion.against() == Some(Confidence::Low));
        report = ADDRESS_LISTED.report(report, &against(others));
        report = DOMAIN_LISTED.report(report, &against(&self.of_domains));
        let many = MANY_RECIPIENTS
            .iter()
            .find(|(least, _)| self.recipients >= *least);
        if let Some((_, score)) = many {
            let count = self.recipients.to_string();
            report = report.signal(MANY, *score, Some(&count));
        }
        report
    }
}

/// The layer that gives points for the client of a message and its envelope, and
/// refuses it for a list that makes very few mistakes.
pub struct Connection {
    reputation: Arc<Reputation>,
}

impl Connection {
    /// The most points of what honest clients have, whatever their messages say.
    pub(crate) const MOST_OF_HONEST_CLIENTS: Score = MOST_OF_HONEST_CLIENTS;

    /// The points `findings` have for what honest clients have as well: not those of
    /// the lists, nor of a client that talks before it is greeted.
    pub(crate) fn of_honest_clients(findings: &ServerFindings) -> Score {
        let signals = findings.signals().iter();
        let ordinary = signals.filter(|signal| {
            signal.layer == Self::NAME && OF_HONEST_CLIENTS.contains(&&*signal.name)
        });
        ordinary.map(|signal| signal.score).sum()
    }

    /// The points `findings` have for the lists the domains of the message are on.
    pub(crate) fn of_listed_domains(findings: &ServerFindings) -> Score {
        let mut signals = findings.signals().iter();
        let listed =
            signals.find(|signal| signal.layer == Self::NAME && signal.name == DOMAIN_LISTED.name);
        listed.map_or(Score::ZERO, |signal| signal.score)
    }

    /// The one that asks `reputation` about the domains of a message.
    pub fn new(reputation: Arc<Reputation>) -> Self {
        Self { reputation }
    }
}

/// The domains to ask about for `mail`: that of its author, then that of its
/// sender.
pub(crate) fn domains(mail: &Mail) -> Vec<DomainName> {
    let author = author(mail.message()).map(|author| author.domain);
    let sender = mail.envelope().sender.as_deref();
    let of_sender = sender
        .and_then(|sender| sender.rsplit_once('@'))
        .and_then(|(_, domain)| DomainName::parse_envelope(domain).ok());
    author.into_iter().chain(of_sender).collect()
}

impl ServerLayer for Connection {
    const NAME: &'static str = "connection";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _earlier: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let envelope = mail.envelope();
        let Some(session) = &envelope.session else {
            return Ok(ServerReport::new());
        };
        let until = now() + CONNECTION_TIME_MAX;
        let domains = domains(mail);
        let subjects = Subjects {
            domains: &domains,
            ..Subjects::default()
        };
        let of_client = async {
            let check = session.client_check.as_ref()?;
            let found = tokio::join!(check.name(until), check.answers(until));
            if check.side_panic().take() {
                compute.side_panic().note();
            }
            Some(found)
        };
        let side_panic = compute.side_panic();
        let of_domains = self.reputation.ask_until(subjects, Some(until), side_panic);
        let (said, of_client) = tokio::join!(of_domains, of_client);
        let (name, of_address) = of_client.unzip();
        let of_domains = said.domains.each.into_iter();
        let evidence = Evidence {
            name,
            talked_early: session.talked_early,
            of_address: of_address.unwrap_or_default(),
            of_domains: of_domains.flat_map(|(_, answers)| answers).collect(),
            recipients: envelope.recipients.len(),
        };
        Ok(evidence.weigh())
    }
}

#[cfg(test)]
pub(crate) mod tests;
