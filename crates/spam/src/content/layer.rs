//! The layer that scores what a message says and where it leads.

use std::sync::Arc;
use std::time::Duration;

use tabellarius_mime::Message;
use tabellarius_types::host::DomainName;

use super::Content;
use super::names::are_related;
use super::signs;
use super::weigh::{Said, Weighed, weigh};
use crate::author::AuthorProof;
use crate::compute::{Compute, Stopped};
use crate::connection::{Connection, domains};
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;
use crate::ordinary;
use crate::reputation::{About, NotAsked, Opinion, Reputation, Subjects};
use crate::score::Score;

/// What of its time the layer keeps to tell what it has, whatever the services
/// do.
const TIME_TO_ANSWER: Duration = Duration::from_millis(250);

/// Scores the links of a message, the text it hides, its shape and how it was
/// sent, and asks the services about the domains it leads to.
///
/// It reads whether the author is proved, so it goes in a round after
/// [`SenderAuthentication`](crate::SenderAuthentication), and what [`Connection`] says
/// of the client and [`Files`](crate::Files) of the files, which its points are bounded
/// with. What it finds alone refuses no
/// message. A service that does not answer costs the message nothing
/// but the points of that one.
pub struct MessageContent {
    reputation: Arc<Reputation>,
}

impl MessageContent {
    /// The layer that asks `reputation` about the domains of the links.
    pub fn new(reputation: Arc<Reputation>) -> Self {
        Self { reputation }
    }

    /// What the layer finds in `message`, whose bytes are `bytes` and whose author
    /// has this `proof`, when it asks no service. For who measures it; the server
    /// has it judge.
    ///
    /// ```
    /// use tabellarius_spam::{AuthorProof, MessageContent};
    ///
    /// let mail = b"From: a@bank.example\nContent-Type: text/html\n\n\
    ///     <a href=https://other.example>https://bank.example</a>";
    /// let message = tabellarius_mime::read(mail);
    /// let found = MessageContent::found_offline(&message, mail, AuthorProof::NotAligned);
    /// assert_eq!(found.signals()[0].name, "link-shows-the-author");
    /// ```
    pub fn found_offline(message: &Message, bytes: &[u8], proof: AuthorProof) -> ServerFindings {
        let content = Content::of(message, bytes);
        let said = Said::of(message, bytes, proof);
        let weighed = weigh(&content, message, &said, &mut || true);
        let report = weighed.map(|weighed| weighed.found.report().tell(weighed.facts));
        // Nothing stopped it.
        ServerFindings::of_one_layer(Self::NAME, report.unwrap_or_default())
    }
}

impl MessageContent {
    /// The points `findings` have for what the content of honest mail has as well.
    pub(crate) fn of_honest_mail(findings: &ServerFindings) -> Score {
        let signals = findings.signals().iter();
        signs::of_honest_mail(signals.filter(|signal| signal.layer == Self::NAME))
    }
}

impl ServerLayer for MessageContent {
    const NAME: &'static str = "content";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        earlier: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let content = mail.content(compute).await?;
        let (work, proof) = (Arc::clone(mail), earlier.author_proof());
        let weighed = compute.run(move |budget| {
            let message = work.message();
            let said = Said::of(message, work.bytes(), proof);
            let mut go_on = || budget.step().is_ok();
            weigh(&content, message, &said, &mut go_on).ok_or(Stopped)
        });
        let Weighed {
            mut found,
            names,
            facts,
            ..
        } = weighed.await?;
        found.has_left(ordinary::left_by_the_first_round(earlier));
        if !names.is_empty() {
            let subjects = Subjects {
                domains: &names,
                ..Subjects::default()
            };
            let until = Some(compute.until() - TIME_TO_ANSWER);
            let side_panic = compute.side_panic();
            let asked = self.reputation.ask_until(subjects, until, side_panic);
            let about = asked.await.domains;
            let own = domains(mail);
            let is_own = |domain: &DomainName| {
                let mut own = own.iter();
                own.any(|own| are_related(own.as_str(), domain.as_str()))
            };
            if let Some((domain, services)) = most_listed(&about, is_own) {
                let sign = match services.len() {
                    1 => signs::LISTED,
                    _ => signs::LISTED_BY_SEVERAL,
                };
                found.add(sign, Some(format!("{domain}: {}", services.join(", "))));
                // One entry of one list is one listing, whoever finds it.
                if is_own(domain) {
                    found.has_counted(Connection::of_listed_domains(earlier));
                }
            }
            let silent = silent(&about);
            if !silent.is_empty() {
                found.add(signs::LISTS_SILENT, Some(silent.join(", ")));
            }
        }
        // Those of the services come after the facts were told.
        let listed = [signs::LISTED, signs::LISTED_BY_SEVERAL];
        let listed = listed.into_iter().filter(|sign| found.has(sign));
        let facts = listed.fold(facts, |facts, sign| facts.token(sign.name));
        Ok(found.report().tell(facts))
    }
}

/// The domain most services list, and which they are. Of two that are listed alike the
/// one that is not `is_own`, one of the author or the sender, comes first.
fn most_listed(
    about: &About<DomainName>,
    is_own: impl Fn(&DomainName) -> bool,
) -> Option<(&DomainName, Vec<&'static str>)> {
    let listed = about.each.iter().map(|(domain, answers)| {
        let against = answers.iter().filter(|it| it.opinion.against().is_some());
        let services = against.map(|answer| answer.service.name());
        (domain, services.collect::<Vec<_>>())
    });
    // The first of those that are equal is the one that shows most.
    let most = listed.reduce(|most, next| {
        let weight = |(domain, services): &(&DomainName, Vec<_>)| (services.len(), !is_own(domain));
        if weight(&next) > weight(&most) {
            next
        } else {
            most
        }
    });
    most.filter(|(_, services)| !services.is_empty())
}

/// The services that are to be asked and did not say of one domain or more.
fn silent(about: &About<DomainName>) -> Vec<&'static str> {
    let answers = about.each.iter().flat_map(|(_, answers)| answers);
    let silent = answers.filter(|answer| match answer.opinion {
        Opinion::Unavailable => true,
        Opinion::NotAsked(why) => match why {
            NotAsked::NotTested | NotAsked::TestFailed | NotAsked::NoTurn => true,
            NotAsked::Off
            | NotAsked::WithoutKey
            | NotAsked::NotPublic
            | NotAsked::Hosted
            | NotAsked::NotAName => false,
        },
        Opinion::Listed(_) | Opinion::Noted | Opinion::NotListed => false,
    });
    let mut names: Vec<_> = silent.map(|answer| answer.service.name()).collect();
    names.sort_unstable();
    names.dedup();
    names
}

#[cfg(test)]
#[path = "layer_tests.rs"]
mod tests;
