//! Whom an account knows, and what that gives the mail of the author.

use std::sync::{Arc, Weak};

use serde::{Deserialize, Serialize};
use tabellarius_pim::AddressKey;
use tabellarius_store::Store;
use tabellarius_types::id::AccountId;

use crate::author::{AlignedBy, AuthorProof, author};
use crate::findings::{Cause, ServerFindings};
use crate::layer::Protection;
use crate::mail::Mail;

/// What the [author](crate::author()) of a message is to an account.
///
/// The order of the values is their encoding in the records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Standing {
    /// Nobody it knows.
    NotKnown,
    /// The address of a Known correspondent, with what proves that the message
    /// comes from there.
    Known(AuthorProof),
    /// The message names no author an account could know, so its books were
    /// not read.
    NoAuthor,
}

impl Standing {
    /// Whether the account has the message out of Junk whatever its score: it
    /// knows the author, and authentication proves it.
    ///
    /// ```
    /// use tabellarius_spam::{AlignedBy, AuthorProof, Standing};
    ///
    /// assert!(Standing::Known(AuthorProof::Aligned(AlignedBy::Dkim)).protects());
    /// assert!(!Standing::Known(AuthorProof::NotAligned).protects());
    /// assert!(!Standing::NotKnown.protects());
    /// ```
    pub const fn protects(self) -> bool {
        matches!(self, Self::Known(proof) if proof.is_aligned())
    }

    /// Whether the message may be that of somebody the account knows: it is
    /// not refused for its score then.
    pub(crate) const fn may_protect(self) -> bool {
        match self {
            Self::NotKnown | Self::NoAuthor | Self::Known(AuthorProof::NotAligned) => false,
            Self::Known(AuthorProof::Undetermined | AuthorProof::Aligned(_)) => true,
        }
    }

    /// Its name in the commands, which never changes.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotKnown => "not-known",
            Self::NoAuthor => "no-author",
            Self::Known(AuthorProof::Undetermined) => "known-undetermined",
            Self::Known(AuthorProof::NotAligned) => "known-not-aligned",
            Self::Known(AuthorProof::Aligned(AlignedBy::Spf)) => "known-aligned-spf",
            Self::Known(AuthorProof::Aligned(AlignedBy::Dkim)) => "known-aligned-dkim",
            Self::Known(AuthorProof::Aligned(AlignedBy::SpfAndDkim)) => "known-aligned-spf-dkim",
        }
    }
}

/// The protection of the mail of Known correspondents: it asks the address
/// books of each account ([`tabellarius_pim`]) about the author of a message.
///
/// It does not keep the store open: the filter it is in outlives the store at a
/// stop. Once the store is closed, it cannot tell.
pub struct KnownCorrespondents(Weak<Store>);

impl KnownCorrespondents {
    /// The one that reads the books in `store`.
    pub fn new(store: &Arc<Store>) -> Self {
        Self(Arc::downgrade(store))
    }
}

impl Protection for KnownCorrespondents {
    const NAME: &'static str = "known-correspondents";

    async fn standing(
        &self,
        mail: &Arc<Mail>,
        account: AccountId,
        of_the_server: &ServerFindings,
    ) -> Result<Standing, Cause> {
        let author = author(mail.message()).and_then(|author| AddressKey::of(author.address));
        let Some(author) = author else {
            return Ok(Standing::NoAuthor);
        };
        let store = self.0.upgrade().ok_or(Cause::Unavailable)?;
        let known = tabellarius_pim::is_known(&store, account, author).await;
        Ok(if known.map_err(|_| Cause::Unavailable)? {
            Standing::Known(of_the_server.author_proof())
        } else {
            Standing::NotKnown
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use tabellarius_pim::{PimFamily, PimOp, Recipient};
    use tabellarius_store::test_families::create_test_account;
    use tabellarius_store::{Batch, DatabaseName, encode_payload};
    use tabellarius_types::actor::{Actor, Origin, Principal};
    use tabellarius_types::id::AllocatedId;
    use tabellarius_types::limits::SMTP_RECIPIENTS_MAX;

    use super::*;
    use crate::decision::{Decision, Thresholds};
    use crate::filter::{Filter, Refusals};
    use crate::findings::ServerReport;
    use crate::layer::{Account, Layers, ServerLayer, ServerRound};
    use crate::refusal::RefusalReason;
    use crate::score::Score;
    use crate::test_support::{AT, Site};

    fn number(number: u64) -> AccountId {
        AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
    }

    fn mail(header: &str) -> Arc<Mail> {
        let bytes = format!("{header}\r\n\r\nHello").into_bytes();
        let message = Arc::new(tabellarius_mime::read(&bytes));
        Arc::new(Mail::new(bytes, message, Arc::default()))
    }

    async fn writes_to(site: &Site, account: AccountId, address: &str) {
        let actor = Actor::new(Principal::Account(account));
        let mut batch = Batch::new(actor, Origin::User, AT);
        for op in PimOp::record(Recipient::new(address, None)) {
            batch.push::<PimFamily>(op);
        }
        tabellarius_pim::carry(&mut batch);
        let database = DatabaseName::Account(account);
        let committed = site.store().submit(database, batch).await;
        committed.expect("committed");
    }

    async fn with_accounts(name: &str, count: u64) -> Site {
        let site = Site::open(name).await;
        for id in 1..=count {
            let created = create_test_account(site.store(), number(id)).await;
            created.expect("an account");
        }
        site
    }

    #[tokio::test]
    async fn the_books_are_asked_about_the_author_and_nobody_else() {
        let site = with_accounts("author", 1).await;
        writes_to(&site, number(1), "Alice@EXAMPLE.org").await;
        let protection = KnownCorrespondents::new(site.store());
        let mut findings = ServerFindings::default();
        let proof = AuthorProof::Aligned(AlignedBy::Spf);
        findings.add("a", Ok(ServerReport::new().author_proof(proof)));
        let known = Standing::Known(proof);
        let (not_known, no_author) = (Standing::NotKnown, Standing::NoAuthor);
        for (header, expected) in [
            ("From: alice@example.org", known),
            ("From: Bob <ALICE@example.org>", known),
            ("From: alice+tag@example.org", not_known),
            ("From: alice@example.org, bob@example.net", no_author),
            ("From: \"alice@example.org\" <bob@example.net>", not_known),
            (
                "From: bob@example.net\r\nReply-To: alice@example.org",
                not_known,
            ),
            (
                "From: bob@example.net\r\nSender: alice@example.org",
                not_known,
            ),
            ("From: alice@[192.0.2.1]", no_author),
            ("From: \"\"@example.org", no_author),
            ("Subject: Hello", no_author),
        ] {
            let mail = mail(header);
            let standing = protection.standing(&mail, number(1), &findings);
            assert_eq!(standing.await, Ok(expected), "{header}");
        }
    }

    #[tokio::test]
    async fn books_that_cannot_be_read_say_so() {
        let site = with_accounts("unreadable", 1).await;
        let database = DatabaseName::Account(number(1));
        let broken = site
            .store()
            .tamper(database, "DROP TABLE contact_addresses");
        broken.await.expect("altered");
        let protection = KnownCorrespondents::new(site.store());
        let (mail, findings) = (mail("From: alice@example.org"), ServerFindings::default());
        let standing = protection.standing(&mail, number(1), &findings).await;
        assert_eq!(standing, Err(Cause::Unavailable));
    }

    /// "Not known" would have the friends of every account refused at a stop.
    #[tokio::test]
    async fn a_store_that_is_closed_cannot_tell() {
        let mut site = with_accounts("closed", 1).await;
        writes_to(&site, number(1), "alice@example.org").await;
        let protection = KnownCorrespondents::new(site.store());
        site.start_again().await;
        let (mail, findings) = (mail("From: alice@example.org"), ServerFindings::default());
        let standing = protection.standing(&mail, number(1), &findings).await;
        assert_eq!(standing, Err(Cause::Unavailable));
    }

    /// Below the score that refuses, nothing but the proof stands between the
    /// Inbox and whoever writes in the name of a friend.
    #[tokio::test]
    async fn only_a_proof_has_the_mail_of_a_friend_out_of_junk() {
        let site = with_accounts("proofs", 1).await;
        writes_to(&site, number(1), "alice@example.org").await;
        let pool = site.store().blocking();
        let account = Account {
            id: number(1),
            tag: None,
        };
        let proofs = [AuthorProof::Undetermined, AuthorProof::NotAligned].into_iter();
        let aligned = [AlignedBy::Spf, AlignedBy::Dkim, AlignedBy::SpfAndDkim];
        for proof in proofs.chain(aligned.map(AuthorProof::Aligned)) {
            for (from, is_known) in [("alice@example.org", true), ("bob@example.org", false)] {
                let mut findings = ServerFindings::default();
                let report = ServerReport::new().signal("points", Score::points(7), None);
                findings.add("a", Ok(report.author_proof(proof)));
                let layers = Layers::none().protected_by(KnownCorrespondents::new(site.store()));
                let filter = Filter::new(layers, Thresholds::default).expect("a filter");
                let mail = mail(&format!("From: {from}"));
                let findings = Arc::new(findings);
                let copy = filter.judge_account(&pool, &mail, &findings, &account);
                let copy = copy.await;
                let is_protected = is_known && matches!(proof, AuthorProof::Aligned(_));
                let (decision, standing) = (
                    if is_protected {
                        Decision::Inbox
                    } else {
                        Decision::Junk
                    },
                    if is_known {
                        Standing::Known(proof)
                    } else {
                        Standing::NotKnown
                    },
                );
                assert_eq!(copy.decision, decision, "{from} {proof:?}");
                assert_eq!(copy.record.standing, Some(standing));
                assert_eq!(copy.record.is_protected, is_protected);
            }
        }
    }

    /// Finds a score that refuses, and this proof.
    struct Proves(AuthorProof);

    impl ServerLayer for Proves {
        const NAME: &'static str = "proves";

        async fn judge(
            &self,
            _: &Arc<Mail>,
            _: &ServerFindings,
            _: &crate::Compute,
        ) -> Result<ServerReport, Cause> {
            let report = ServerReport::new().signal("points", Score::points(15), None);
            Ok(report.author_proof(self.0))
        }
    }

    /// Opening the store of each recipient is what a flood would cost.
    #[tokio::test]
    async fn a_forged_message_to_many_opens_no_account_to_be_refused() {
        let mut site = with_accounts("forged", 2).await;
        writes_to(&site, number(2), "alice@example.org").await;
        site.start_again().await;
        let mail = mail("From: alice@example.org");
        let pool = site.store().blocking();
        let judged = |proof, recipients: Vec<_>| {
            let layers = Layers::none()
                .then_server(ServerRound::new().with(Proves(proof)))
                .protected_by(KnownCorrespondents::new(site.store()));
            let filter = Filter::new(layers, Thresholds::default).expect("a filter");
            let (pool, mail) = (&pool, &mail);
            async move {
                let verdict = filter.judge_message(pool, mail, &recipients, Refusals::Made);
                (verdict.await, filter)
            }
        };
        // Most have no store: one that is asked about cannot tell, which has
        // the message accepted.
        let everyone = (1..=SMTP_RECIPIENTS_MAX as u64).map(number).collect();
        let forged = AuthorProof::NotAligned;
        let (refused, _) = judged(forged, everyone).await;
        assert_eq!(refused.refusal, Some(RefusalReason::ScoreTooHigh));
        assert_eq!(site.store().open_accounts().expect("open"), []);

        // One that knows the author is found when it can count.
        let proof = AuthorProof::Aligned(AlignedBy::Dkim);
        let (accepted, filter) = judged(proof, vec![number(1), number(2)]).await;
        assert_eq!(accepted.refusal, None);
        assert_eq!(accepted.failures, []);
        for (id, decision) in [(number(2), Decision::Inbox), (number(1), Decision::Junk)] {
            let account = Account { id, tag: None };
            let copy = filter.judge_account(&pool, &mail, &accepted.findings, &account);
            assert_eq!(copy.await.decision, decision);
        }
    }

    /// The records keep these bytes, and the commands these names.
    #[test]
    fn each_standing_keeps_its_bytes_and_its_name() {
        let aligned = |by| Standing::Known(AuthorProof::Aligned(by));
        for (standing, bytes, code) in [
            (Standing::NotKnown, &[0][..], "not-known"),
            (
                Standing::Known(AuthorProof::Undetermined),
                &[1, 0],
                "known-undetermined",
            ),
            (
                Standing::Known(AuthorProof::NotAligned),
                &[1, 1],
                "known-not-aligned",
            ),
            (aligned(AlignedBy::Spf), &[1, 2, 0], "known-aligned-spf"),
            (aligned(AlignedBy::Dkim), &[1, 2, 1], "known-aligned-dkim"),
            (
                aligned(AlignedBy::SpfAndDkim),
                &[1, 2, 2],
                "known-aligned-spf-dkim",
            ),
            (Standing::NoAuthor, &[2], "no-author"),
        ] {
            assert_eq!(encode_payload(&standing).expect("encoded"), bytes);
            assert_eq!(standing.code(), code);
        }
    }
}
