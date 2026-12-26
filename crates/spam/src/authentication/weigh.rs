//! What becomes of a message, by who sent it.

use mail_auth_tab::dmarc::Policy;
use tabellarius_mime::MethodResult;
use tabellarius_types::host::DomainName;

use super::forwarders::TrustedForwarders;
use super::sender::SenderResult;
use super::signed::{Authors, Chain, Doubt, Signature};
use super::{Dmarc, Outcome};
use crate::author::AuthorProof;
use crate::findings::ServerReport;
use crate::refusal::HardSignal;
use crate::score::Score;

/// The points of what does not decide alone. First values: they are tuned with
/// the other layers.
const SPF_FAIL: Score = Score::hundredths(150);
const SPF_SOFT_FAIL: Score = Score::hundredths(50);
pub(crate) const UNAUTHENTICATED: Score = Score::hundredths(100);

/// The most points of a message that nothing vouches for and that no policy denies:
/// its domain only doubts the host it came from.
pub(super) const MOST_IN_DOUBT: Score =
    Score::hundredths(UNAUTHENTICATED.in_hundredths() + SPF_SOFT_FAIL.in_hundredths());

const DMARC_FAIL: Score = Score::hundredths(150);

/// The most points there are: a message whose author domain has a policy that failed is
/// not one that nothing says anything of.
pub(super) const MOST_POINTS: Score =
    Score::hundredths(SPF_FAIL.in_hundredths() + DMARC_FAIL.in_hundredths());
const _: () = assert!(
    SPF_FAIL.in_hundredths() + UNAUTHENTICATED.in_hundredths() <= MOST_POINTS.in_hundredths()
);

/// Everything that was found out about who sent a message.
#[derive(Clone, Debug)]
pub(super) struct Evidence {
    /// Whether the address of the client is known: a Trusted relay may not
    /// have said it, and SPF is about nothing else.
    pub(super) is_client_known: bool,
    pub(super) sender: SenderResult,
    pub(super) signatures: Vec<Signature>,
    pub(super) chain: Chain,
    pub(super) authors: Authors,
    /// One for each of the author domains.
    pub(super) policies: Vec<Dmarc>,
    /// The domain of [`author`](crate::author()), when `mail-auth` reads the
    /// same one.
    pub(super) author: Option<DomainName>,
    /// The name in the one `List-Id`.
    pub(super) list: Option<String>,
}

/// What a DMARC policy leads to, the least first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    Score,
    Junk,
    Defer,
    Refuse,
}

impl From<Option<Policy>> for Action {
    fn from(policy: Option<Policy>) -> Self {
        match policy {
            Some(Policy::Reject) => Self::Refuse,
            Some(Policy::Quarantine) => Self::Junk,
            Some(Policy::None | Policy::Unspecified) | None => Self::Score,
        }
    }
}

impl Action {
    /// What the policy of `dmarc` asks for; none when it asks for nothing.
    ///
    /// When what would have proven the author has no answer, the message is
    /// not taken for a proven one: a stranger can write a signature whose key
    /// is slow to come. The sender of an honest message tries again.
    fn asked_by(dmarc: &Dmarc) -> Option<Self> {
        let asked = Self::from(dmarc.policy);
        match dmarc.outcome {
            Outcome::Fail => Some(asked),
            Outcome::TempError => match asked {
                Self::Refuse => Some(Self::Defer),
                Self::Junk => Some(Self::Junk),
                // Nor is there a policy when the record could not be read.
                Self::Score | Self::Defer => None,
            },
            _ => None,
        }
    }
}

/// The labels both end with.
pub(super) fn shared_labels(one: &str, other: &str) -> usize {
    let both = one.rsplit('.').zip(other.rsplit('.'));
    let same = both.take_while(|(one, other)| one.eq_ignore_ascii_case(other));
    same.count()
}

/// Whether both end with the same two labels: the least two domains of one
/// organization share, whatever the DMARC records say.
fn share_two_labels(one: &str, other: &str) -> bool {
    shared_labels(one, other) >= 2
}

/// What a message shows of a forwarder that is believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trust {
    /// That it vouches for the message.
    Proven,
    /// That it says so, but its key, and no other, could not be had.
    WithoutKey,
}

impl Evidence {
    pub(super) fn weigh(&self, forwarders: &TrustedForwarders) -> ServerReport {
        let report = ServerReport::new()
            .author_proof(self.proof())
            .authentication(self.results());
        let report = match self.authors.doubt {
            Some(Doubt::Unreadable) => report.file_to_junk("from-unreadable", None),
            Some(Doubt::TooMany) => report.file_to_junk("from-many", None),
            Some(Doubt::Repeated) => report.file_to_junk("from-repeated", None),
            None => report,
        };
        let report = self.points(report);
        self.policy(report, forwarders)
    }

    /// The points of SPF, and of a message nothing vouches for.
    fn points(&self, report: ServerReport) -> ServerReport {
        let every = |outcome| {
            let mut policies = self.policies.iter();
            !self.policies.is_empty() && policies.all(|policy| policy.outcome == outcome)
        };
        if every(Outcome::Pass) {
            return report;
        }
        let domain = Some(self.sender.domain_text()).filter(|domain| !domain.is_empty());
        let report = match self.sender.outcome {
            Outcome::Fail => report.signal("spf-fail", SPF_FAIL, domain),
            Outcome::SoftFail => report.signal("spf-softfail", SPF_SOFT_FAIL, domain),
            _ => report,
        };
        let signatures = self.counted().map(|signature| signature.outcome);
        let vouches = |outcome| matches!(outcome, Outcome::Pass | Outcome::TempError);
        let is_vouched_for = signatures.chain([self.sender.outcome]).any(vouches);
        if self.is_client_known && every(Outcome::None) && !is_vouched_for {
            return report.signal("unauthenticated", UNAUTHENTICATED, None);
        }
        report
    }

    /// The signatures that say something of who the message is from.
    fn counted(&self) -> impl Iterator<Item = &Signature> {
        let signatures = self.signatures.iter();
        signatures.filter(|signature| signature.covers_from)
    }

    /// What the policies of the author domains ask for, but for what is known
    /// to break the proof of honest mail.
    fn policy(&self, report: ServerReport, forwarders: &TrustedForwarders) -> ServerReport {
        let policies = self.policies.iter();
        let asked = policies.filter_map(|policy| Some((Action::asked_by(policy)?, policy)));
        let Some((mut action, strictest)) = asked.max_by_key(|(action, _)| *action) else {
            return report;
        };
        let has_failed = strictest.outcome == Outcome::Fail;
        let detail = format!(
            "{} p={}",
            strictest.domain,
            strictest.policy.unwrap_or_default()
        );
        let detail = Some(detail.as_str());

        let sealer = self.chain.sets.last().map(|set| set.sealer.as_str());
        let chain = self.trusted_chain(forwarders);
        let report = match (sealer, chain) {
            (Some(_), Some(Trust::Proven)) => report.signal("arc-trusted", Score::ZERO, sealer),
            (Some(_), None) => report.signal("arc-ignored", Score::ZERO, sealer),
            _ => report,
        };
        let list = self.list_signer(Outcome::Pass, forwarders);
        let is_list_trusted = list.is_some_and(|(_, is_trusted)| is_trusted);
        let report = match list {
            Some((signer, true)) => report.signal("list-trusted", Score::ZERO, Some(signer)),
            _ => report,
        };
        let is_list_without_key = self
            .list_signer(Outcome::TempError, forwarders)
            .is_some_and(|(_, is_trusted)| is_trusted);
        if !self.is_client_known || chain == Some(Trust::Proven) || is_list_trusted {
            action = Action::Score;
        } else if matches!(action, Action::Refuse | Action::Defer)
            && (chain == Some(Trust::WithoutKey) || is_list_without_key)
        {
            let forwarder = if is_list_without_key { None } else { sealer };
            return report.defer("forwarder-undetermined", forwarder.or(detail));
        }
        match (action, list) {
            // A list changes what it forwards, so the policy of the author
            // says nothing of it. A spammer has lists as well.
            (Action::Refuse | Action::Defer, Some((signer, _))) => {
                report.file_to_junk("dmarc-reject-of-a-list", Some(signer))
            }
            (Action::Refuse, None) => report.refuse(HardSignal::DmarcReject, detail),
            (Action::Defer, None) => report.defer("dmarc-undetermined", detail),
            (Action::Junk, _) if has_failed => report.file_to_junk("dmarc-quarantine", detail),
            (Action::Junk, _) => report.file_to_junk("dmarc-undetermined", detail),
            (Action::Score, _) if has_failed => report.signal("dmarc-fail", DMARC_FAIL, detail),
            (Action::Score, _) => report,
        }
    }

    /// The one author domain of the message.
    fn one_author(&self) -> Option<&DomainName> {
        match (self.authors.domains.as_slice(), self.authors.doubt) {
            ([domain], None) => Some(domain),
            _ => None,
        }
    }

    /// What the ARC chain is worth when forwarders that are believed say that
    /// DMARC passed for the author domain, before they changed the message.
    ///
    /// The sets are read from the last: what one says is worth something as
    /// long as whoever sealed it and all after it are believed, since each
    /// could write what is before it.
    fn trusted_chain(&self, forwarders: &TrustedForwarders) -> Option<Trust> {
        let author = self.one_author()?;
        let says_pass = |says: &tabellarius_mime::AuthenticationResults| {
            let mut dmarc = says.results.iter().filter(|said| said.method == "dmarc");
            let mut is_said = false;
            let agree = dmarc.all(|said| {
                is_said = true;
                let of = said.property("header.from").map(DomainName::parse_envelope);
                said.result == "pass" && matches!(of, Some(Ok(of)) if of == *author)
            });
            is_said && agree
        };
        let last = self.chain.sets.iter().rev();
        let mut believed = last.take_while(|set| forwarders.trusts(&set.sealer));
        if !self.chain.covers_from || !believed.any(|set| set.says.as_ref().is_some_and(says_pass))
        {
            return None;
        }
        let mut without_key = self.chain.without_key.iter();
        match self.chain.outcome {
            Outcome::Pass => Some(Trust::Proven),
            Outcome::TempError if without_key.all(|domain| forwarders.trusts(domain)) => {
                Some(Trust::WithoutKey)
            }
            _ => None,
        }
    }

    /// The domain that signed the message as the list it says it is of, by a
    /// signature that has this `outcome`, and whether it is on the list of
    /// forwarders.
    fn list_signer(
        &self,
        outcome: Outcome,
        forwarders: &TrustedForwarders,
    ) -> Option<(&str, bool)> {
        self.one_author()?;
        let list = self.list.as_deref()?;
        let is_of_list = |signer: &str| {
            let below = list.strip_suffix(signer);
            signer.contains('.')
                && below.is_some_and(|below| below.is_empty() || below.ends_with('.'))
        };
        let signers = self
            .counted()
            .filter(|signature| signature.outcome == outcome && signature.covers_list_id);
        let signers = signers.filter_map(|signature| signature.domain.as_deref());
        let signers = signers.filter(|signer| is_of_list(signer));
        signers
            .map(|signer| (signer, forwarders.trusts(signer)))
            .max_by_key(|&(_, is_trusted)| is_trusted)
    }

    fn proof(&self) -> AuthorProof {
        let Some(author) = &self.author else {
            return AuthorProof::NotAligned;
        };
        let dmarc = self.policies.iter().find(|policy| policy.domain == *author);
        let aligned = |outcome| {
            let is_author = |domain: &str| domain == author.as_str();
            let spf = self.sender.outcome == outcome && is_author(self.sender.domain_text())
                || dmarc.is_some_and(|dmarc| dmarc.spf == outcome);
            let dkim = self.counted().any(|signature| {
                signature.outcome == outcome && signature.domain.as_deref().is_some_and(is_author)
            }) || dmarc.is_some_and(|dmarc| dmarc.dkim == outcome);
            (spf, dkim)
        };
        let (spf, dkim) = aligned(Outcome::Pass);
        if let Some(proof) = AuthorProof::aligned(spf, dkim) {
            return proof;
        }
        if !self.is_client_known {
            return AuthorProof::Undetermined;
        }
        // Without the record of the author domain nobody knows which others
        // align, and `mail-auth` then says nothing of any.
        let is_record_missing = dmarc.is_some_and(|dmarc| {
            let is_unknown = dmarc.policy.is_none() || dmarc.is_policy_of_others;
            dmarc.outcome == Outcome::TempError && is_unknown
        });
        let is_open = if is_record_missing {
            let sender = (self.sender.outcome, Some(self.sender.domain_text()));
            let mut identities = self
                .counted()
                .map(|signature| (signature.outcome, signature.domain.as_deref()))
                .chain([sender]);
            identities.any(|(outcome, domain)| {
                matches!(outcome, Outcome::Pass | Outcome::TempError)
                    && domain.is_some_and(|domain| share_two_labels(domain, author.as_str()))
            })
        } else {
            let (spf, dkim) = aligned(Outcome::TempError);
            spf || dkim
        };
        if is_open {
            AuthorProof::Undetermined
        } else {
            AuthorProof::NotAligned
        }
    }

    /// The results to write, those that tell the most first.
    fn results(&self) -> Vec<MethodResult> {
        let result = |method: &str, outcome: Outcome, properties: Vec<(&str, String)>| {
            let properties = properties.into_iter();
            MethodResult {
                method: method.to_owned(),
                result: outcome.word().to_owned(),
                properties: properties
                    .map(|(name, value)| (name.to_owned(), value))
                    .collect(),
            }
        };
        let identity = if self.sender.is_helo {
            "smtp.helo"
        } else {
            "smtp.mailfrom"
        };
        let domain = self.sender.domain.iter();
        let domain = domain.map(|domain| (identity, domain.to_string()));
        let mut results = vec![result("spf", self.sender.outcome, domain.collect())];
        for dmarc in &self.policies {
            let mut properties = vec![("header.from", dmarc.domain.to_string())];
            properties.extend(
                dmarc
                    .policy
                    .map(|asked| ("policy.dmarc", asked.to_string())),
            );
            results.push(result("dmarc", dmarc.outcome, properties));
        }
        if self.policies.is_empty() {
            results.push(result("dmarc", Outcome::PermError, Vec::new()));
        }
        results.push(result("arc", self.chain.outcome, Vec::new()));
        if self.signatures.is_empty() {
            results.push(result("dkim", Outcome::None, Vec::new()));
        }
        let mut signatures: Vec<_> = self.signatures.iter().collect();
        signatures.sort_by_key(|signature| {
            let is_of_an_author = signature.domain.as_deref().is_some_and(|domain| {
                let mut policies = self.policies.iter();
                policies.any(|policy| share_two_labels(domain, policy.domain.as_str()))
            });
            (signature.outcome != Outcome::Pass, !is_of_an_author)
        });
        for signature in signatures {
            let domain = signature.domain.iter();
            let domain = domain.map(|domain| ("header.d", domain.clone()));
            let selector = signature.selector.iter();
            let selector = selector.map(|selector| ("header.s", selector.clone()));
            let properties = domain.chain(selector).collect();
            results.push(result("dkim", signature.outcome, properties));
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_mime::authentication_results;
    use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;

    use super::super::signed::Set;
    use super::*;
    use crate::author::AlignedBy;
    use crate::findings::ServerFindings;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).expect("a name")
    }

    /// A message that says it is from `example.com`, which asks for a refusal,
    /// and that nothing proves.
    fn forged() -> Evidence {
        Evidence {
            is_client_known: true,
            sender: SenderResult {
                outcome: Outcome::None,
                is_helo: false,
                domain: Some(name("spammer.example")),
            },
            signatures: Vec::new(),
            chain: Chain {
                outcome: Outcome::None,
                covers_from: false,
                without_key: Vec::new(),
                sets: Vec::new(),
            },
            authors: Authors {
                domains: vec![name("example.com")],
                doubt: None,
            },
            policies: vec![Dmarc {
                domain: name("example.com"),
                outcome: Outcome::Fail,
                policy: Some(Policy::Reject),
                is_policy_of_others: false,
                spf: Outcome::None,
                dkim: Outcome::None,
            }],
            author: Some(name("example.com")),
            list: None,
        }
    }

    fn signature(outcome: Outcome, domain: &str) -> Signature {
        Signature {
            outcome,
            domain: Some(domain.to_owned()),
            selector: Some("s".to_owned()),
            covers_from: true,
            covers_list_id: false,
        }
    }

    fn set(sealer: &str, says: &str) -> Set {
        Set {
            sealer: sealer.to_owned(),
            says: authentication_results(says.as_bytes()),
        }
    }

    fn findings(evidence: &Evidence) -> ServerFindings {
        let trusted = TrustedForwarders::parse("t1.example,t2.example").expect("a list");
        let mut findings = ServerFindings::default();
        findings.add("a", Ok(evidence.weigh(&trusted)));
        findings
    }

    #[test]
    fn a_chain_is_believed_as_far_back_as_every_sealer_is() {
        const PASS: &str = "x; dmarc=pass header.from=Example.com";
        let believed = |sets: &[(&str, &str)]| {
            let mut evidence = forged();
            evidence.chain = Chain {
                outcome: Outcome::Pass,
                covers_from: true,
                without_key: Vec::new(),
                sets: sets
                    .iter()
                    .map(|(sealer, says)| set(sealer, says))
                    .collect(),
            };
            findings(&evidence).hard.is_none()
        };
        assert!(believed(&[("t1.example", PASS)]));
        assert!(believed(&[("other.example", "x"), ("T1.example", PASS)]));
        assert!(believed(&[
            ("t1.example", PASS),
            ("t2.example", "x; dmarc=fail")
        ]));
        for refused in [
            &[("t1.example", PASS), ("other.example", PASS)][..],
            &[("other.example", PASS), ("t1.example", "x; dmarc=fail")],
            &[("a.t1.example", PASS)],
            &[("t1.example", "x; dmarc=pass header.from=example.org")],
            &[("t1.example", "x; dmarc=pass")],
            &[("t1.example", "x; dmarc=fail header.from=example.com")],
            &[(
                "t1.example",
                "x; dmarc=pass header.from=example.com; dmarc=fail",
            )],
            &[("t1.example", "x; spf=pass; dkim=pass header.d=example.com")],
            &[("t1.example", "x; dmarc=pass header.from=example.com (")],
        ] {
            assert!(!believed(refused), "{refused:?}");
        }
        let mut evidence = forged();
        evidence.chain = Chain {
            outcome: Outcome::Pass,
            covers_from: true,
            without_key: Vec::new(),
            sets: vec![set("t1.example", PASS)],
        };
        for change in [
            (|evidence| evidence.chain.outcome = Outcome::Fail) as fn(&mut Evidence),
            |evidence| evidence.chain.covers_from = false,
            |evidence| evidence.authors.domains.push(name("example.org")),
            |evidence| evidence.authors.doubt = Some(Doubt::Repeated),
        ] {
            let mut changed = evidence.clone();
            change(&mut changed);
            assert!(findings(&changed).hard.is_some(), "{changed:?}");
        }
        assert!(findings(&evidence).hard.is_none());
    }

    #[test]
    fn the_proof_is_open_only_when_an_answer_could_change_it() {
        let open = |change: fn(&mut Evidence)| {
            let mut evidence = forged();
            change(&mut evidence);
            evidence.proof()
        };
        let no_record = |evidence: &mut Evidence| {
            let dmarc = &mut evidence.policies[0];
            dmarc.policy = None;
            dmarc.outcome = Outcome::TempError;
            dmarc.spf = Outcome::TempError;
            dmarc.dkim = Outcome::TempError;
        };
        for undetermined in [
            (|evidence| evidence.is_client_known = false) as fn(&mut Evidence),
            |evidence| evidence.signatures = vec![signature(Outcome::TempError, "example.com")],
            |evidence| evidence.policies[0].dkim = Outcome::TempError,
            |evidence| evidence.policies[0].spf = Outcome::TempError,
        ] {
            assert_eq!(open(undetermined), AuthorProof::Undetermined);
        }
        for not_aligned in [
            (|_| {}) as fn(&mut Evidence),
            |evidence| evidence.signatures = vec![signature(Outcome::TempError, "example.org")],
            |evidence| evidence.signatures = vec![signature(Outcome::Pass, "a.example.com")],
            |evidence| evidence.signatures = vec![signature(Outcome::Fail, "example.com")],
            |evidence| {
                evidence.signatures = vec![signature(Outcome::Pass, "example.com")];
                evidence.signatures[0].covers_from = false;
            },
            |evidence| {
                evidence.author = None;
                evidence.signatures = vec![signature(Outcome::Pass, "example.com")];
            },
        ] {
            assert_eq!(open(not_aligned), AuthorProof::NotAligned);
        }
        let mut evidence = forged();
        no_record(&mut evidence);
        assert_eq!(evidence.proof(), AuthorProof::NotAligned);
        evidence.signatures = vec![signature(Outcome::Pass, "other.com")];
        assert_eq!(evidence.proof(), AuthorProof::NotAligned);
        evidence.signatures = vec![signature(Outcome::Pass, "a.example.com")];
        assert_eq!(evidence.proof(), AuthorProof::Undetermined);
        // It is the domain itself, whatever the record says.
        evidence.signatures = vec![signature(Outcome::Pass, "example.com")];
        assert_eq!(evidence.proof(), AuthorProof::Aligned(AlignedBy::Dkim));
    }

    #[test]
    fn the_key_of_a_trusted_sealer_alone_may_be_missing() {
        const PASS: &str = "x; dmarc=pass header.from=example.com";
        let decided = |policy, without_key: &[&str], says: &str| {
            let mut evidence = forged();
            evidence.policies[0].policy = Some(policy);
            evidence.chain = Chain {
                outcome: Outcome::TempError,
                covers_from: true,
                without_key: without_key.iter().map(|key| (*key).to_owned()).collect(),
                sets: vec![set("other.example", "x"), set("t1.example", says)],
            };
            let findings = findings(&evidence);
            let (refuses, defers) = (findings.hard.is_some(), findings.defers);
            (refuses, defers, findings.found.files_to_junk)
        };
        let deferred = (false, true, false);
        let refused = (true, false, false);
        let reject = Policy::Reject;
        assert_eq!(decided(reject, &["t1.example"], PASS), deferred);
        let both = ["t1.example", "other.example"];
        assert_eq!(decided(reject, &both, PASS), refused);
        assert_eq!(decided(reject, &["t1.example"], "x; dmarc=fail"), refused);
        let quarantined = decided(Policy::Quarantine, &["t1.example"], PASS);
        assert_eq!(quarantined, (false, false, true));
    }

    /// Who sent a message never files it in Junk by its points alone.
    #[test]
    fn all_the_points_together_stay_under_the_threshold() {
        let all = [SPF_FAIL, SPF_SOFT_FAIL, UNAUTHENTICATED, DMARC_FAIL];
        let sum = all.into_iter().sum::<Score>();
        assert!(sum < Score::points(SPAM_JUNK_THRESHOLD_DEFAULT), "{sum}");
    }

    #[test]
    fn a_message_nothing_vouches_for_has_points() {
        let score = |change: fn(&mut Evidence)| {
            let mut evidence = forged();
            evidence.policies[0].outcome = Outcome::None;
            evidence.policies[0].policy = None;
            change(&mut evidence);
            findings(&evidence).score()
        };
        assert_eq!(score(|_| {}), UNAUTHENTICATED);
        for vouched in [
            (|evidence| evidence.sender.outcome = Outcome::Pass) as fn(&mut Evidence),
            |evidence| evidence.sender.outcome = Outcome::TempError,
            |evidence| evidence.signatures = vec![signature(Outcome::Pass, "example.org")],
            |evidence| evidence.signatures = vec![signature(Outcome::TempError, "example.org")],
            |evidence| evidence.is_client_known = false,
            |evidence| {
                evidence.sender.outcome = Outcome::Fail;
                evidence.policies[0].outcome = Outcome::Pass;
            },
        ] {
            assert_eq!(score(vouched), Score::ZERO);
        }
        let fails = score(|evidence| evidence.sender.outcome = Outcome::Fail);
        assert_eq!(fails, UNAUTHENTICATED + SPF_FAIL);
        let soft = score(|evidence| evidence.sender.outcome = Outcome::SoftFail);
        assert_eq!(soft, MOST_IN_DOUBT);
    }

    #[test]
    fn the_signatures_that_tell_the_most_are_written_first() {
        let mut evidence = forged();
        evidence.signatures = vec![
            signature(Outcome::Fail, "example.com"),
            signature(Outcome::Pass, "example.org"),
            signature(Outcome::Pass, "mail.example.com"),
        ];
        let results = evidence.results();
        let dkim = results.iter().filter(|result| result.method == "dkim");
        let domains: Vec<_> = dkim.filter_map(|dkim| dkim.property("header.d")).collect();
        assert_eq!(domains, ["mail.example.com", "example.org", "example.com"]);
    }
}
