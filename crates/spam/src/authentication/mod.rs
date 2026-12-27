//! Who sent a message (FR-26): SPF (RFC 7208), DKIM (RFC 6376), DMARC
//! (RFC 9989) and ARC (RFC 8617), evaluated by the fork of `mail-auth`.
//!
//! The layer never blocks and never waits for one nameserver after another:
//!
//! 1. SPF needs the client and the sender alone. It is under way since the
//!    first recipient was taken ([`SenderChecks`]).
//! 2. The message is read once, on the blocking pool: its body is hashed and
//!    the names of the keys are found.
//! 3. The keys, and the DMARC policies of the author domains, are asked for
//!    at once. A key that comes late is a `temperror`. Those that may prove an
//!    author wait for no other: a stranger may sign for as many domains whose
//!    nameservers are silent as there are turns.
//!    Each takes memory while it is under way, of which the message has some for
//!    [`KEY_LOOKUPS_COUNTED`]. The layer borrows it for the others, and does
//!    without them when there is none.
//! 4. The signatures are checked with the keys that came, then DMARC.

mod forwarders;
mod header;
mod lookups;
mod sender;
mod signed;
mod stand_in;
#[cfg(test)]
mod tests;
mod weigh;

use std::sync::Arc;
use std::time::Duration;

use mail_auth_tab::dmarc::Policy;
use mail_auth_tab::dmarc::verify::{DmarcParameters, record_names};
use mail_auth_tab::{
    AuthenticatedMessage, DkimOutput, DkimResult, DmarcResult, DnsError, Error, Limits,
    MessageAuthenticator, dkim,
};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    ARC_SETS_MAX, AUTHENTICATION_KEYS_AT_ONCE, AUTHENTICATION_KEYS_TIME_MAX,
    AUTHENTICATION_TIME_MAX, AUTHOR_KEYS_AT_ONCE, KEY_ANSWER_MAX_BYTES, KEY_LOOKUP_BYTES,
    KEY_LOOKUPS_COUNTED, SIGNED_HEADER_BYTES_MAX, SPAM_LAYER_TIME_MAX, SPF_LOOKUPS_MAX,
    SPF_MX_NAMES_MAX, SPF_PTR_NAMES_MAX, SPF_VOID_LOOKUPS_MAX,
};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

pub use forwarders::TrustedForwarders;
pub use header::Authentication;
pub use sender::{SenderCheck, SenderChecks};
pub use stand_in::SaidByAnother;

use crate::author::author;
use crate::compute::{Compute, now};
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;
use crate::score::Score;
use lookups::{Known, Lookups};
use sender::SenderResult;
use signed::Signature;
#[cfg(test)]
pub(crate) use weigh::UNAUTHENTICATED;
use weigh::{Evidence, shared_labels};

/// The result of a method, in the words of RFC 8601 (section 2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    None,
    Pass,
    Fail,
    SoftFail,
    Neutral,
    TempError,
    PermError,
}

impl Outcome {
    const ALL: [Self; 7] = [
        Self::None,
        Self::Pass,
        Self::Fail,
        Self::SoftFail,
        Self::Neutral,
        Self::TempError,
        Self::PermError,
    ];

    /// The one a server wrote as `word`. One that is not known says nothing.
    fn from_word(word: &str) -> Self {
        let mut all = Self::ALL.into_iter();
        all.find(|outcome| outcome.word() == word)
            .unwrap_or(Self::None)
    }

    const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::Neutral => "neutral",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

const fn limits() -> Limits {
    Limits {
        spf_lookups: SPF_LOOKUPS_MAX,
        spf_void_lookups: SPF_VOID_LOOKUPS_MAX,
        spf_mx_names: SPF_MX_NAMES_MAX,
        spf_ptr_names: SPF_PTR_NAMES_MAX,
        arc_sets: ARC_SETS_MAX,
        signed_header_bytes: SIGNED_HEADER_BYTES_MAX,
    }
}

/// What DMARC says of one author domain.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Dmarc {
    domain: DomainName,
    outcome: Outcome,
    /// What the domain asks for when it fails; none when it has no record, or
    /// it is not known.
    policy: Option<Policy>,
    /// Whether that is of a record found while another had no answer, which
    /// may ask for something else.
    is_policy_of_others: bool,
    /// Whether SPF, then DKIM, passed for a domain that aligns.
    spf: Outcome,
    dkim: Outcome,
}

/// The layer that says who sent a message.
///
/// A message that came without a session, such as a notification of the
/// server itself, is not evaluated.
pub struct SenderAuthentication {
    checks: SenderChecks,
    forwarders: Box<dyn Fn() -> TrustedForwarders + Send + Sync>,
}

impl SenderAuthentication {
    /// The points of a message nothing vouches for: neither SPF nor a signature.
    pub const WITHOUT_PROOF: Score = weigh::UNAUTHENTICATED;

    /// The same when its domain says besides that it probably sends from elsewhere.
    pub const IN_DOUBT: Score = weigh::MOST_IN_DOUBT;

    /// The most points of a message whose proofs failed and that no policy decides about:
    /// SPF and DMARC deny it.
    pub const MOST_POINTS: Score = weigh::MOST_POINTS;

    /// The points `findings` have for a proof of the author that is missing or failed:
    /// all that this layer gives, since what a policy decides has no points. Honest mail
    /// that is forwarded has them as well.
    pub fn points(findings: &ServerFindings) -> Score {
        let signals = findings.signals().iter();
        let own = signals.filter(|signal| signal.layer == Self::NAME);
        let points: Score = own.map(|signal| signal.score).sum();
        points.max(Score::ZERO)
    }

    /// The layer that looks up with `checks`, and believes the forwarders
    /// `forwarders` gives, asked again for each message.
    pub fn new(
        checks: SenderChecks,
        forwarders: impl Fn() -> TrustedForwarders + Send + Sync + 'static,
    ) -> Self {
        Self {
            checks,
            forwarders: Box::new(forwarders),
        }
    }
}

/// The end of `most` of the time of the layer, as things stand: that time stops
/// while its work waits for a turn, which costs nobody an answer.
fn end_of(most: Duration, compute: &Compute) -> Instant {
    let now = now();
    let left = compute.until().saturating_duration_since(now);
    now + left.saturating_sub(SPAM_LAYER_TIME_MAX.saturating_sub(most))
}

impl ServerLayer for SenderAuthentication {
    const NAME: &'static str = "authentication";

    /// A flood of costly messages would otherwise have a forged one accepted.
    const MUST_JUDGE: bool = true;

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
        let sender_check = session.sender_check.clone().unwrap_or_else(|| {
            let sender = envelope.sender.as_deref();
            let host = &session.mail_host;
            self.checks.begin(&envelope.client, sender, host)
        });
        let lookups = Lookups::new(
            self.checks.resolver(),
            end_of(AUTHENTICATION_TIME_MAX, compute),
        );
        let known = Known::of(Arc::clone(&lookups));
        let offline = Arc::new(self.checks.authenticator(Arc::clone(&known) as _));
        let read = {
            let (mail, offline) = (Arc::clone(mail), Arc::clone(&offline));
            let known = Arc::clone(&known);
            let read = compute
                .run(move |budget| signed::read(mail.as_received(), &offline, &known, budget));
            Arc::new(read.await?)
        };
        // The nameservers have their time from here.
        let keys_until = end_of(AUTHENTICATION_KEYS_TIME_MAX, compute);
        lookups.wait_until(end_of(AUTHENTICATION_TIME_MAX, compute));
        let domains = &read.authors.domains;
        let online = Arc::new(self.checks.authenticator(Arc::clone(&lookups) as _));
        // Dropped, it stops what is under way.
        let mut asked = JoinSet::new();
        let (of_authors, others) = by_author(&read.keys, domains);
        let policies = domains.iter().map(|domain| record_names(domain.as_str()));
        let policies: Vec<_> = policies.collect();
        let policies = policies.iter().map(|names| (names, names.len()));
        let of_authors = of_authors.iter().map(|keys| (keys, AUTHOR_KEYS_AT_ONCE));
        let others = [&others, &read.chain_keys].map(|keys| (keys, AUTHENTICATION_KEYS_AT_ONCE));
        // The first ones matter most. One policy without an answer keeps no other
        // waiting.
        let names: Vec<_> = policies.chain(of_authors).chain(others).collect();
        let count = names.iter().map(|(names, _)| names.len()).sum::<usize>();
        let at_once = names.iter().map(|(names, most)| names.len().min(*most));
        let at_once = at_once.sum::<usize>().saturating_sub(KEY_LOOKUPS_COUNTED);
        let uncounted = count.saturating_sub(KEY_LOOKUPS_COUNTED);
        let borrowed =
            compute.borrow(at_once * KEY_LOOKUP_BYTES + uncounted * KEY_ANSWER_MAX_BYTES);
        let mut left = KEY_LOOKUPS_COUNTED;
        if borrowed.is_some() {
            lookups.make_room(uncounted);
            left += uncounted;
        }
        for (names, at_once) in names {
            let asked_for = &names[..names.len().min(left)];
            left -= asked_for.len();
            lookups.ask_ahead(&mut asked, asked_for, at_once);
        }
        for domain in domains {
            let (online, domain) = (Arc::clone(&online), domain.clone());
            asked.spawn(async move {
                // Its lookups are kept, not its result.
                dmarc(&online, domain, &SenderResult::none(), &[]).await;
            });
        }
        let sender = sender_check.result(keys_until).await?;
        let all = async {
            while let Some(ended) = asked.join_next().await {
                ended.map_err(|_| Cause::Panicked)?;
            }
            Ok::<_, Cause>(())
        };
        // What is still asked for then is a temporary error.
        timeout_at(keys_until, all).await.unwrap_or(Ok(()))?;
        let signed = {
            let read = Arc::clone(&read);
            let signed = compute.run(move |budget| read.verify(&offline, &known, budget));
            signed.await?
        };
        lookups.wait_until(end_of(AUTHENTICATION_TIME_MAX, compute));
        // At once: the nameservers of one author take no time of another.
        let mut judged = JoinSet::new();
        let signatures = Arc::new(signed.signatures);
        for (place, domain) in domains.iter().cloned().enumerate() {
            let (online, sender) = (Arc::clone(&online), sender.clone());
            let signatures = Arc::clone(&signatures);
            judged.spawn(async move {
                let policy = dmarc(&online, domain, &sender, &signatures).await;
                (place, policy)
            });
        }
        let mut policies = Vec::with_capacity(domains.len());
        while let Some(policy) = judged.join_next().await {
            policies.push(policy.map_err(|_| Cause::Panicked)?);
        }
        policies.sort_by_key(|(place, _)| *place);
        let evidence = Evidence {
            is_client_known: envelope.client.address.is_some(),
            sender,
            signatures: signatures.to_vec(),
            chain: signed.chain,
            authors: read.authors.clone(),
            policies: policies.into_iter().map(|(_, policy)| policy).collect(),
            author: author(mail.message())
                .map(|author| author.domain)
                .filter(|domain| is_read_alike(domain, &read.author_read)),
            list: read.list.clone(),
        };
        Ok(evidence.weigh(&(self.forwarders)()))
    }
}

/// Whether `domain`, which our reader finds in `From`, is the one `mail-auth`
/// `read` there: a signature is about the bytes the latter reads.
fn is_read_alike(domain: &DomainName, read: &str) -> bool {
    DomainName::parse_envelope(read).is_ok_and(|read| read == *domain)
}

/// The names in `keys` that may prove each of `authors`, then the others.
///
/// Two domains of one organization share two labels at least, and so do those
/// of strangers below `co.uk`: the closest ones come first.
fn by_author(keys: &[String], authors: &[DomainName]) -> (Vec<Vec<String>>, Vec<String>) {
    let shared = |key: &str, author: &DomainName| {
        shared_labels(key.strip_suffix('.').unwrap_or(key), author.as_str())
    };
    let of_authors = authors.iter().map(|author| {
        let of_author = keys.iter().filter(|key| shared(key, author) >= 2);
        let mut of_author: Vec<_> = of_author.cloned().collect();
        of_author.sort_by_key(|key| std::cmp::Reverse(shared(key, author)));
        of_author
    });
    let is_other = |key: &&String| authors.iter().all(|author| shared(key, author) < 2);
    let others = keys.iter().filter(is_other).cloned().collect();
    (of_authors.collect(), others)
}

/// The DMARC of `domain` for a message whose SPF is `sender` and that has
/// `signatures`, of which those that cover every author count.
async fn dmarc(
    authenticator: &MessageAuthenticator,
    domain: DomainName,
    sender: &SenderResult,
    signatures: &[Signature],
) -> Dmarc {
    let from = format!("From: <a@{domain}>\r\n\r\n");
    let message = AuthenticatedMessage::parse(from.as_bytes()).unwrap_or_default();
    let named: Vec<_> = signatures
        .iter()
        .filter(|signature| signature.covers_from)
        .filter_map(|signature| {
            let result = match signature.outcome {
                Outcome::Pass => DkimResult::Pass,
                Outcome::TempError => {
                    DkimResult::TempError(Error::Dns(DnsError::Resolver(String::new())))
                }
                _ => return None,
            };
            let named = dkim::Signature {
                d: signature.domain.clone()?,
                ..dkim::Signature::default()
            };
            Some((result, named))
        })
        .collect();
    let outputs: Vec<_> = named
        .iter()
        .map(|(result, named)| DkimOutput::from(result.clone()).with_signature(named))
        .collect();
    let spf = sender.output();
    let parameters = DmarcParameters::new(&message, &outputs, sender.domain_text(), &spf);
    let output = authenticator.verify_dmarc(parameters).await;
    let record = output.record().map(|_| output.policy());
    Dmarc {
        domain,
        outcome: Outcome::from(&output.result()),
        policy: record.or(output.policy_of_others()),
        is_policy_of_others: output.policy_of_others().is_some(),
        spf: Outcome::from(output.spf_result()),
        dkim: Outcome::from(output.dkim_result()),
    }
}

impl From<&DmarcResult> for Outcome {
    fn from(result: &DmarcResult) -> Self {
        match result {
            DmarcResult::Pass => Self::Pass,
            DmarcResult::Fail(_) => Self::Fail,
            DmarcResult::TempError(_) => Self::TempError,
            DmarcResult::PermError(_) => Self::PermError,
            DmarcResult::None => Self::None,
        }
    }
}
