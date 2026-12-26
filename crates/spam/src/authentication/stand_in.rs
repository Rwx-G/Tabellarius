//! Who sent a message by what another server found when it came there.
//!
//! The keys and the policies of that day are gone, and an export of old mail has no
//! client to ask about. The server that took it wrote what it found in
//! `Authentication-Results`.

use std::sync::Arc;

use mail_auth_tab::dmarc::Policy;
use tabellarius_mime::{AuthenticationResults, MethodResult, authentication_results, header_texts};
use tabellarius_types::host::DomainName;

use super::sender::SenderResult;
use super::signed::{Authors, Chain, Doubt, Signature, authors_of, header_of, list_of};
use super::weigh::Evidence;
use super::{Dmarc, Outcome, SenderAuthentication, TrustedForwarders};
use crate::author::author;
use crate::compute::Compute;
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;

/// The layer that stands for [`SenderAuthentication`] on mail another server took, for
/// who measures the filter on it. No server has it.
///
/// It weighs what that server wrote as the layer weighs what it finds itself. A policy
/// that asks for a refusal is only known where the server wrote it down. A message
/// without a word of that server is one nobody checked.
pub struct SaidByAnother {
    server: Option<String>,
}

impl SaidByAnother {
    /// The layer that believes `server`, by the name it writes.
    pub fn new(server: Option<String>) -> Self {
        Self { server }
    }

    /// The name of the server that wrote the results at the top of the message of
    /// `bytes`: the last one it came through, if that writes any.
    pub fn who_says(bytes: &[u8]) -> Option<String> {
        let first = header_texts(bytes, "Authentication-Results")
            .into_iter()
            .next()?;
        let read = authentication_results(first.as_bytes())?;
        Some(read.authserv_id.to_ascii_lowercase())
    }

    /// The results `server` wrote on the message of `bytes`: those above the first of
    /// anybody else, which a stranger may have written.
    fn results(&self, bytes: &[u8]) -> Vec<MethodResult> {
        let Some(server) = &self.server else {
            return Vec::new();
        };
        let texts = header_texts(bytes, "Authentication-Results").into_iter();
        let read = texts.map_while(|text| authentication_results(text.as_bytes()));
        let of_server = read.take_while(|read: &AuthenticationResults| {
            read.authserv_id.eq_ignore_ascii_case(server)
        });
        of_server.flat_map(|read| read.results).collect()
    }
}

/// The domain of `value`, an address or a domain.
fn domain(value: &str) -> Option<DomainName> {
    let domain = value.rsplit_once('@').map_or(value, |(_, domain)| domain);
    DomainName::parse_envelope(domain).ok()
}

/// The first of the properties `names` that `result` has as a domain.
fn first_domain(result: &MethodResult, names: &[&str]) -> Option<DomainName> {
    let mut found = names.iter().filter_map(|name| result.property(name));
    found.find_map(domain)
}

fn policy(result: &MethodResult) -> Option<Policy> {
    let asked = result
        .property("policy.dmarc")
        .or_else(|| result.property("policy"))?;
    match asked.to_ascii_lowercase().as_str() {
        "reject" => Some(Policy::Reject),
        "quarantine" => Some(Policy::Quarantine),
        "none" => Some(Policy::None),
        _ => None,
    }
}

/// What there is to weigh in `results`, on a message of these `authors`.
fn evidence(
    results: &[MethodResult],
    authors: Authors,
    author: Option<DomainName>,
    list: Option<String>,
) -> Evidence {
    let of = |method: &'static str| results.iter().filter(move |result| result.method == method);
    let outcome = |result: &MethodResult| Outcome::from_word(&result.result);
    let sender = of("spf").next().map(|spf| {
        let mail_from = first_domain(spf, &["smtp.mailfrom", "smtp.mail"]);
        SenderResult {
            outcome: outcome(spf),
            is_helo: mail_from.is_none(),
            domain: mail_from.or_else(|| first_domain(spf, &["smtp.helo"])),
        }
    });
    let signatures: Vec<_> = of("dkim")
        .map(|dkim| Signature {
            outcome: outcome(dkim),
            domain: first_domain(dkim, &["header.d", "header.i"]).map(|domain| domain.to_string()),
            selector: None,
            covers_from: true,
            covers_list_id: true,
        })
        .collect();
    let has_signed = signatures.iter().any(|it| it.outcome == Outcome::Pass);
    let policies = authors.domains.iter().map(|domain| {
        let is_about = |result: &&MethodResult| {
            let of = first_domain(result, &["header.from"]);
            of.is_none_or(|of| of == *domain)
        };
        let found = of("dmarc").find(is_about);
        let found_outcome = found.map_or(Outcome::None, outcome);
        // It does not say which of the two passed for the domain of the author.
        let (spf, dkim) = match (found_outcome, has_signed) {
            (Outcome::Pass, true) => (Outcome::None, Outcome::Pass),
            (Outcome::Pass, false) => (Outcome::Pass, Outcome::None),
            _ => (Outcome::None, Outcome::None),
        };
        Dmarc {
            domain: domain.clone(),
            outcome: found_outcome,
            policy: found.and_then(policy),
            is_policy_of_others: false,
            spf,
            dkim,
        }
    });
    let policies = policies.collect();
    Evidence {
        is_client_known: sender.is_some(),
        sender: sender.unwrap_or_else(SenderResult::none),
        signatures,
        chain: Chain {
            outcome: Outcome::None,
            covers_from: false,
            without_key: Vec::new(),
            sets: Vec::new(),
        },
        authors,
        policies,
        author,
        list,
    }
}

impl ServerLayer for SaidByAnother {
    const NAME: &'static str = SenderAuthentication::NAME;

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let results = self.results(mail.bytes());
        if results.is_empty() {
            return Ok(ServerReport::new());
        }
        let work = Arc::clone(mail);
        let read = compute.run(move |budget| {
            let header = header_of(work.bytes());
            let mut authors = authors_of(header.unwrap_or_default(), budget)?;
            if header.is_none() {
                authors.doubt = Some(Doubt::Unreadable);
            }
            Ok((authors, list_of(header.unwrap_or_default())))
        });
        let (authors, list) = read.await?;
        let author = author(mail.message()).map(|author| author.domain);
        let evidence = evidence(&results, authors, author, list);
        Ok(evidence.weigh(&TrustedForwarders::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::author::{AlignedBy, AuthorProof};
    use crate::test_support::Site;
    use crate::{
        Envelope, Filter, Layers, RefusalReason, Refusals, Score, ServerRound, Thresholds,
    };

    /// What the layer that believes `mx.example.org` finds in a message with `header`.
    async fn judged(site: &Site, header: &str) -> (AuthorProof, Score, Option<RefusalReason>) {
        let text = format!("{header}From: a@shop.example\r\nSubject: Sale\r\n\r\nHello\r\n");
        let layer = SaidByAnother::new(Some("mx.example.org".to_owned()));
        let layers = Layers::none().then_server(ServerRound::new().with(layer));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let message = Arc::new(tabellarius_mime::read(text.as_bytes()));
        let mail = Mail::new(text.into_bytes(), message, Arc::new(Envelope::default()));
        let mail = Arc::new(mail);
        let pool = site.store().blocking();
        let verdict = filter.judge_message(&pool, &mail, &[], Refusals::Made);
        let verdict = verdict.await;
        assert_eq!(verdict.failures, []);
        let found = verdict.findings;
        (found.author_proof(), found.score(), verdict.refusal)
    }

    #[tokio::test]
    async fn what_the_old_server_wrote_is_weighed_as_what_this_one_finds() {
        let site = Site::open("stand-in").await;
        let own = |results: &str| format!("Authentication-Results: mx.example.org;{results}\r\n");
        let of_another =
            "Authentication-Results: mx.example.net; dmarc=pass header.from=shop.example\r\n";
        let dkim = AuthorProof::Aligned(AlignedBy::Dkim);
        for (header, proof, points) in [
            (
                own(" dkim=pass header.d=shop.example; dmarc=pass header.from=shop.example"),
                dkim,
                0,
            ),
            // In two headers, as when two programs of one server write.
            (
                own(" dkim=pass header.i=@mail.example")
                    + &own(" dmarc=pass header.from=shop.example"),
                dkim,
                0,
            ),
            (
                own(" spf=pass smtp.mailfrom=a@shop.example; dkim=none"),
                AuthorProof::Aligned(AlignedBy::Spf),
                0,
            ),
            (
                own(" spf=softfail smtp.mailfrom=a@shop.example; dkim=none; dmarc=none"),
                AuthorProof::NotAligned,
                150,
            ),
            (
                own(
                    " spf=pass smtp.mailfrom=b@other.example; dmarc=fail (p=none) header.from=shop.example",
                ),
                AuthorProof::NotAligned,
                150,
            ),
            // What a stranger wrote below, or alone, is worth nothing.
            (
                own(" spf=none smtp.mailfrom=a@shop.example") + of_another,
                AuthorProof::NotAligned,
                100,
            ),
            (of_another.to_owned(), AuthorProof::Undetermined, 0),
            (
                of_another.to_owned() + &own(" dmarc=pass header.from=shop.example"),
                AuthorProof::Undetermined,
                0,
            ),
            (String::new(), AuthorProof::Undetermined, 0),
        ] {
            let found = judged(&site, &header).await;
            assert_eq!(found, (proof, Score::hundredths(points), None), "{header}");
        }
        let denied = own(
            " spf=fail smtp.mailfrom=a@shop.example; dmarc=fail header.from=shop.example policy.dmarc=reject",
        );
        let (proof, _, refusal) = judged(&site, &denied).await;
        assert_eq!(proof, AuthorProof::NotAligned);
        assert!(matches!(refusal, Some(RefusalReason::Hard(_))));
    }

    #[test]
    fn the_server_at_the_top_is_the_one_that_says() {
        let text = b"Received: by a\r\nAuthentication-Results: MX.example.org 1; spf=pass\r\n\
                     Authentication-Results: mx.example.net; spf=pass\r\n\r\nHello";
        assert_eq!(
            SaidByAnother::who_says(text).as_deref(),
            Some("mx.example.org")
        );
        assert_eq!(SaidByAnother::who_says(b"Subject: a\r\n\r\nHello"), None);
    }
}
