use std::num::NonZeroU64;

use tabellarius_mime::header_texts;
use tabellarius_pim::{PimFamily, PimOp, Recipient};
use tabellarius_store::test_families::create_test_account;
use tabellarius_store::{Batch, DatabaseName, MailboxFamily, MailboxOp};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::id::AllocatedId;

use super::*;
use crate::author::{AlignedBy, AuthorProof};
use crate::decision::Thresholds;
use crate::facts::{Alike, Warning};
use crate::filter::Filter;
use crate::findings::ServerReport;
use crate::layer::{AccountRound, Layers};
use crate::record::VerdictRecord;
use crate::score::Score;
use crate::standing::KnownCorrespondents;
use crate::statistics::{AccountStatistics, Judgement};
use crate::test_support::{AT, Site};

#[path = "corpus_tests.rs"]
mod corpus;
#[path = "honest_tests.rs"]
pub(crate) mod honest;

const PROVED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);
const FORGED: AuthorProof = AuthorProof::NotAligned;

fn number(number: u64) -> AccountId {
    AccountId::from_allocated(NonZeroU64::new(number).expect("not zero"))
}

fn served() -> Arc<ServedNames> {
    let domains = ["example.org", "example.net"];
    let domains = domains.map(|name| DomainName::parse(name).expect("a name"));
    let users = [
        (1, "marie.martin@example.org"),
        (2, "paul.bernard@example.org"),
        (3, "lucie.moreau@example.net"),
    ];
    let users = users.map(|(id, user)| (number(id), AddressKey::of(user).expect("a key")));
    Arc::new(ServedNames::new(domains, users))
}

impl Relationship {
    /// The most points of its doubts.
    pub(crate) const MOST_DOUBTS: Score = Score::hundredths(240);

    /// What it reports of an author with that many, when so much of the bound is `left`.
    pub(crate) fn doubts(left: Score) -> AccountReport {
        let mut found = Found::default();
        for sign in [
            signs::FIRST_FROM_THE_ADDRESS,
            signs::FIRST_FROM_THE_DOMAIN,
            signs::DOMAIN_LOOKS_LIKE_ANOTHER,
        ] {
            found.add(sign, None);
        }
        found.report(left)
    }
}

/// Long after the User wrote to whom they know.
const LATER: i64 = AT + 2 * SPAM_CORRESPONDENT_ESTABLISHED_AFTER.as_millis() as i64;

/// The message of `bytes`, received `at_unix_ms`.
fn letter(bytes: Vec<u8>, at_unix_ms: i64) -> Mail {
    let message = Arc::new(tabellarius_mime::read(&bytes));
    let envelope = crate::mail::Envelope {
        received_at_unix_ms: at_unix_ms,
        ..Default::default()
    };
    Mail::new(bytes, message, Arc::new(envelope))
}

/// Has Marie write to these people, each with a name and an address.
pub(crate) async fn writes_to(site: &Site, people: &[(String, String)], at_unix_ms: i64) {
    for people in people.chunks(500) {
        let actor = Actor::new(Principal::Account(number(1)));
        let mut batch = Batch::new(actor, Origin::User, at_unix_ms);
        let people = people.iter();
        let people = people.filter_map(|(name, address)| Recipient::new(address, Some(name)));
        for op in PimOp::record(people) {
            batch.push::<PimFamily>(op);
        }
        tabellarius_pim::carry(&mut batch);
        let database = DatabaseName::Account(number(1));
        let committed = site.store().submit(database, batch).await;
        committed.expect("committed");
    }
}

/// The account of Marie, who wrote to Ann.
pub(crate) async fn site(name: &str) -> Site {
    let site = Site::open(name).await;
    let created = create_test_account(site.store(), number(1)).await;
    created.expect("an account");
    let ann = ("Ann Smith".to_owned(), "ann@supplier.example".to_owned());
    writes_to(&site, &[ann], AT).await;
    site
}

/// The verdict of the layer alone on a message with this `From`, whose links lead to
/// `links`.
async fn verdict(site: &Site, from: &str, proof: AuthorProof, links: &[&str]) -> VerdictRecord {
    verdict_at(site, from, proof, links, LATER).await
}

async fn verdict_at(
    site: &Site,
    from: &str,
    proof: AuthorProof,
    links: &[&str],
    at_unix_ms: i64,
) -> VerdictRecord {
    let mail = letter(
        format!("From: {from}\r\n\r\nHello").into_bytes(),
        at_unix_ms,
    );
    let facts = links
        .iter()
        .fold(Facts::new(), |facts, link| facts.link_domain(link));
    let mut findings = ServerFindings::default();
    findings.add("a", Ok(ServerReport::new().author_proof(proof).tell(facts)));
    judge(site, mail, findings).await
}

/// Says that the words of a message are like learned spam, or nothing by default.
struct Learned(Judgement);

impl AccountLayer for Learned {
    const NAME: &'static str = AccountStatistics::NAME;

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        of_the_server: &ServerFindings,
        earlier: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        if self.0 == Judgement::default() {
            return Ok(AccountReport::new());
        }
        let left = ordinary::left(of_the_server, earlier);
        Ok(AccountStatistics::report_of(&self.0, left))
    }
}

/// The verdict on `mail`, once the server found `findings`.
pub(crate) async fn judge(
    site: &Site,
    mail: impl Into<Arc<Mail>>,
    findings: ServerFindings,
) -> VerdictRecord {
    judge_beside(site, mail, findings, Judgement::default()).await
}

/// The same, when the account `learned` such words. It is asked again while the layer had
/// not the time, as [`judged_in_time`](crate::test_support::judged_in_time) does.
async fn judge_beside(
    site: &Site,
    mail: impl Into<Arc<Mail>>,
    findings: ServerFindings,
    learned: Judgement,
) -> VerdictRecord {
    let mail = mail.into();
    let relationship = Relationship::new(site.store(), served);
    let layers = Layers::none()
        .then_account(AccountRound::new().with(Learned(learned)))
        .then_account(AccountRound::new().with(relationship));
    let layers = layers.protected_by(KnownCorrespondents::new(site.store()));
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    let account = Account {
        id: number(1),
        tag: None,
    };
    let pool = site.store().blocking();
    let findings = Arc::new(findings);
    for _ in 1..10 {
        let copy = filter.judge_account(&pool, &mail, &findings, &account);
        let copy = copy.await;
        let mut failures = copy.failures.iter();
        if !failures.any(|failed| matches!(failed.cause, Cause::Late | Cause::Held)) {
            return copy.record;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("it is late each time");
}

#[tokio::test]
async fn each_author_has_the_signs_that_are_there() {
    use Warning::*;
    let site = site("signs").await;
    let new: &[_] = &[FirstFromTheAddress, FirstFromTheDomain];
    for (from, proof, links, warnings, points) in [
        ("Bob <bob@shop.example>", PROVED, &[][..], new.to_vec(), 40),
        // Anybody has an address there.
        (
            "Bob <bob@gmail.com>",
            PROVED,
            &[],
            vec![FirstFromTheAddress],
            20,
        ),
        // Whether somebody wrote before cannot be told.
        ("Bob <bob@shop.example>", FORGED, &[], vec![], 0),
        // They are known, or of the server: a proof is for the authentication.
        ("Bob Miller <ann@supplier.example>", PROVED, &[], vec![], 0),
        (
            "Marie Martin <ann@supplier.example>",
            FORGED,
            &["examp1e.org"],
            vec![],
            0,
        ),
        ("Paul Bernard <paul@example.net>", FORGED, &[], vec![], 0),
        (
            "Bob <bob@shop.example>, Ann <a@shop.example>",
            FORGED,
            &[],
            vec![],
            0,
        ),
        // Of several authors, the worst counts, and those who are known are left out.
        (
            "Bob <bob@shop.example>, Ann Smith <a@supp1ier.example>",
            PROVED,
            &[],
            vec![NameOfSomebodyKnown, DomainLooksLikeAnother],
            650,
        ),
        (
            "Ann Smith <ann@supplier.example>, Paul Bernard <paul@example.org>",
            FORGED,
            &["examp1e.org"],
            vec![],
            0,
        ),
        // What is not valid in an address does not hide the rest of it.
        (
            "Ann Smith <a@supp1ier.example.>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown, DomainLooksLikeAnother],
            650,
        ),
        (
            "Ann Smith <a@xn--a.supp1ier.example>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown, DomainLooksLikeAnother],
            650,
        ),
        // Below a Hosted domain, and not one of them: it looks like nothing, whatever
        // stands before it, and is new for its address alone.
        (
            "Bob <a@mail.example.org>",
            PROVED,
            &[],
            vec![FirstFromTheAddress],
            20,
        ),
        (
            "\"any@example.org\" <a@supplier.example.example.org>",
            FORGED,
            &[],
            vec![],
            0,
        ),
        (
            "Ann Smith <a@shop.example>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown],
            90,
        ),
        (
            "Paul Bernard <a@shop.example>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown],
            90,
        ),
        (
            "Marie Martin <a@shop.example>",
            FORGED,
            &[],
            vec![NameOfTheReader],
            90,
        ),
        // She has an account in another Hosted domain, which nobody here is told.
        ("Lucie Moreau <a@shop.example>", FORGED, &[], vec![], 0),
        (
            "\"ann@supplier.example\" <a@shop.example>",
            FORGED,
            &[],
            vec![AddressInTheName],
            90,
        ),
        (
            "\"any@example.org\" <a@shop.example>",
            FORGED,
            &[],
            vec![AddressInTheName],
            90,
        ),
        // The second one, and one that only looks like it.
        (
            "\"x@y.example ann@supplier.example\" <a@shop.example>",
            FORGED,
            &[],
            vec![AddressInTheName],
            90,
        ),
        (
            "\"ann@supp1ier.example\" <a@shop.example>",
            FORGED,
            &[],
            vec![AddressInTheName],
            90,
        ),
        (
            "\"bob@other.example\" <a@shop.example>",
            FORGED,
            &[],
            vec![],
            0,
        ),
        (
            "Bob <a@exarnple.org>",
            FORGED,
            &[],
            vec![DomainLooksLikeAnother],
            200,
        ),
        (
            "Bob <a@mail.supp1ier.example>",
            FORGED,
            &[],
            vec![DomainLooksLikeAnother],
            200,
        ),
        (
            "Bob <a@exmaple.org>",
            FORGED,
            &[],
            vec![DomainNearlyAnother],
            50,
        ),
        // The books are not compared so.
        ("Bob <a@supplire.example>", FORGED, &[], vec![], 0),
        (
            "Bob <a@example.org.shop.example>",
            FORGED,
            &[],
            vec![DomainBeginsWithAnother],
            200,
        ),
        (
            "Ann Smith <a@supplier.example.github.io>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown, DomainBeginsWithAnother],
            200,
        ),
        (
            "Bob <a@shop.example>",
            FORGED,
            &[
                "example.org",
                "www.shop.example",
                "examp1e.org",
                "supp1ier.example",
            ],
            vec![LinkLooksLikeAnother],
            90,
        ),
        (
            "Bob <a@shop.example>",
            FORGED,
            &[
                "a.example",
                "b.example",
                "c.example",
                "d.example",
                "e.example",
                "example.org.evil.example",
            ],
            vec![LinkLooksLikeAnother],
            90,
        ),
        // Its own domain is told once, and what is below a trusted one is its own.
        (
            "Bob <a@supp1ier.example>",
            FORGED,
            &["www.supp1ier.example", "supplier.example.example.org"],
            vec![DomainLooksLikeAnother],
            200,
        ),
        (
            "Bob <a@shop.example>",
            FORGED,
            &["xn--pay-7cd.example"],
            vec![MixedScripts],
            90,
        ),
        // The name of one and the domain of another.
        (
            "Ann Smith <a@examp1e.org>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown, DomainLooksLikeAnother],
            200,
        ),
        (
            "Paul Bernard <a@examp1e.org>",
            PROVED,
            &[],
            [&[NameOfSomebodyKnown, DomainLooksLikeAnother], new].concat(),
            690,
        ),
        (
            "Ann Smith <a@supp1ier.example>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown, DomainLooksLikeAnother],
            650,
        ),
        (
            "Marie Martin <a@examp1e.org>",
            FORGED,
            &[],
            vec![NameOfTheReader, DomainLooksLikeAnother],
            650,
        ),
        // Paul is of example.org.
        (
            "Paul Bernard <a@examp1e.net>",
            FORGED,
            &[],
            vec![NameOfSomebodyKnown, DomainLooksLikeAnother],
            200,
        ),
        // Lucie is of example.net, and the reader is not.
        (
            "Lucie Moreau <a@examp1e.net>",
            FORGED,
            &[],
            vec![DomainLooksLikeAnother],
            200,
        ),
    ] {
        let record = verdict(&site, from, proof, links).await;
        let layer = &record.layers[0];
        assert_eq!(layer.not_evaluated, None, "{from}");
        assert_eq!(record.facts.warnings(), warnings, "{from} {links:?}");
        assert_eq!(record.score, Score::hundredths(points), "{from} {links:?}");
    }
}

/// Puts a message of `author` in the Mailbox with this role, filed by the filter where
/// `filed` says, as the store has it.
async fn has_mail(site: &Site, author: &str, role: &str, at_unix_ms: i64, filed: Decision) {
    let database = DatabaseName::Account(number(1));
    let (_, domain) = author.split_once('@').expect("an address");
    let verdict = VerdictRecord {
        decision: filed,
        ..verdict_at(site, "Bob <bob@shop.example>", PROVED, &[], AT).await
    };
    let verdict = verdict.to_bytes().expect("encoded");
    let verdict: String = verdict.iter().map(|byte| format!("{byte:02x}")).collect();
    let sql = format!(
        "INSERT INTO threads DEFAULT VALUES;
         INSERT INTO messages (thread_id, blob_id, size, received_at, base_subject, details)
             SELECT max(id), 'b', 1, {at_unix_ms}, '', x'00' FROM threads;
         INSERT INTO memberships
             SELECT mailboxes.id, messages.id, messages.id, 1, {at_unix_ms}, 0
             FROM mailboxes, (SELECT max(id) AS id FROM messages) AS messages
             WHERE role = '{role}';
         INSERT INTO message_authors SELECT max(id), '{domain} {author}' FROM messages;
         INSERT INTO verdicts SELECT max(id), x'{verdict}' FROM messages;"
    );
    let written = site.store().tamper(database, &sql).await;
    written.expect("written");
}

/// The account of [`site`] with its Mailboxes.
async fn site_with_mail(name: &str) -> Site {
    let site = site(name).await;
    let actor = Actor::new(Principal::System);
    let mut batch = Batch::new(actor, Origin::User, AT);
    batch.push::<MailboxFamily>(MailboxOp::create_role_mailboxes(1));
    let database = DatabaseName::Account(number(1));
    let created = site.store().submit(database, batch).await;
    created.expect("created");
    site
}

const IMITATED: Score = Score::hundredths(650);

/// An imitation is one whatever the account has of its domain: only what the User did
/// with it changes that. Emptying Junk moves its messages to Trash.
#[tokio::test]
async fn an_imitation_is_silenced_by_the_user_alone() {
    let site = site_with_mail("silenced").await;
    let from = "Ann Smith <a@supp1ier.example>";
    let score = async |proof| verdict(&site, from, proof, &[]).await.score;
    let first = IMITATED + Score::hundredths(40);
    assert_eq!(score(PROVED).await, first);
    has_mail(&site, "a@supp1ier.example", "junk", LATER, Decision::Junk).await;
    assert_eq!(score(PROVED).await, first);
    has_mail(&site, "a@supp1ier.example", "trash", LATER, Decision::Junk).await;
    // Nobody is told that it is the first one, which it may not be.
    assert_eq!(score(PROVED).await, IMITATED);
    // A harmless one first, and many of them, from the same address.
    for _ in 0..5 {
        has_mail(&site, "a@supp1ier.example", "inbox", LATER, Decision::Inbox).await;
    }
    assert_eq!(score(PROVED).await, IMITATED);
    assert_eq!(score(FORGED).await, IMITATED);

    has_mail(
        &site,
        "a@supp1ier.example",
        "archive",
        LATER,
        Decision::Junk,
    )
    .await;
    assert_eq!(score(PROVED).await, Score::ZERO);
    let unproved = verdict(&site, from, FORGED, &[]).await;
    assert_eq!(unproved.decision, Decision::Inbox);
    assert_eq!(unproved.score, Score::hundredths(200));
}

/// The User may have answered the wrong one of two, and nobody can tell which one imitates
/// the other: both are told, and none is in Junk.
#[tokio::test]
async fn who_is_known_for_a_short_time_is_no_measure_of_anybody() {
    use tabellarius_types::clock::DAY_MS;
    let established = AT + SPAM_CORRESPONDENT_ESTABLISHED_AFTER.as_millis() as i64;
    let zoe = "Zoe Blanc <zoe@client.example>";
    let answered = ("Zoe Blanc".to_owned(), "zoe@c1ient.example".to_owned());
    let told = Alike {
        shown: "client.example".to_owned(),
        known: "c1ient.example".to_owned(),
    };
    for (name, has_written, at, expected) in [
        ("recent", None, AT + DAY_MS, false),
        ("the-day-before", None, established - 1, false),
        // She wrote before: she has a history of her own.
        (
            "wrote-before",
            Some(AT - DAY_MS),
            established + DAY_MS,
            false,
        ),
        (
            "wrote-soon-after",
            Some(AT + DAY_MS),
            established + DAY_MS,
            false,
        ),
        // Nothing says so any more.
        ("wrote-late", Some(established), established + DAY_MS, true),
        ("never-wrote", None, established, true),
    ] {
        let site = site_with_mail(name).await;
        writes_to(&site, std::slice::from_ref(&answered), AT).await;
        if let Some(at) = has_written {
            has_mail(&site, "bob@client.example", "inbox", at, Decision::Inbox).await;
        }
        for proof in [PROVED, FORGED] {
            let record = verdict_at(&site, zoe, proof, &[], at).await;
            let is_junk = record.decision == Decision::Junk;
            assert_eq!(is_junk, expected, "{name} {proof:?}");
            let warnings = record.facts.warnings();
            assert!(
                warnings.contains(&Warning::DomainLooksLikeAnother),
                "{name}"
            );
            assert_eq!(record.facts.looks_alike(), Some(&told), "{name}");
        }
        // The one the User answered is known.
        let imitator = verdict_at(&site, "Zoe Blanc <zoe@c1ient.example>", PROVED, &[], at).await;
        assert_eq!(imitator.score, Score::ZERO, "{name}");
    }
}

/// The two domains are for the reader: no signal and no `Debug` form has the one the
/// account knows.
#[tokio::test]
async fn the_two_domains_that_look_alike_are_told_to_the_reader() {
    let site = site_with_mail("both").await;
    for (from, links, shown, known) in [
        (
            "Bob <a@mail.supp1ier.example>",
            &[][..],
            "supp1ier.example",
            "supplier.example",
        ),
        ("Bob <a@examp1e.net>", &[], "examp1e.net", "example.net"),
        ("Bob <a@exmaple.org>", &[], "exmaple.org", "example.org"),
        (
            "Bob <a@www.supplier.example.shop.example>",
            &[],
            "www.supplier.example.shop.example",
            "supplier.example",
        ),
        (
            "Bob <a@shop.example>",
            &["www.supp1ier.example"],
            "supp1ier.example",
            "supplier.example",
        ),
    ] {
        let record = verdict(&site, from, FORGED, links).await;
        let alike = record.facts.looks_alike().expect("two domains");
        assert_eq!((&*alike.shown, &*alike.known), (shown, known), "{from}");
        let mut signals = record.signals.iter();
        let is_told = |detail: &Option<String>| detail.as_deref() == Some(known);
        assert!(!signals.any(|signal| is_told(&signal.detail)), "{from}");
        assert!(!format!("{:?}", record.facts).contains(known));
    }
    let nothing = verdict(&site, "Ann Smith <a@shop.example>", FORGED, &[]).await;
    assert_eq!(nothing.facts.looks_alike(), None);
}

/// Somebody else of a house that wrote before is a smaller doubt.
#[tokio::test]
async fn a_domain_that_wrote_before_is_a_smaller_doubt() {
    let site = site_with_mail("known-domain").await;
    for (domain, warning) in [
        ("supp1ier.example", Warning::DomainLooksLikeAnother),
        (
            "supplier.example.shop.example",
            Warning::DomainBeginsWithAnother,
        ),
    ] {
        let from = format!("Bob <bob@{domain}>");
        let registered = registered(domain);
        for (history, proof, points) in [
            (None, PROVED, 240),
            (Some("trash"), PROVED, 200),
            (Some("inbox"), PROVED, 110),
            (None, FORGED, 200),
        ] {
            if let Some(role) = history {
                let other = format!("eve@{registered}");
                has_mail(&site, &other, role, LATER, Decision::Inbox).await;
            }
            let record = verdict(&site, &from, proof, &[]).await;
            let first = if history == Some("trash") { 20 } else { 0 };
            let expected = Score::hundredths(points + first);
            assert_eq!(record.score, expected, "{domain} {history:?} {proof:?}");
            assert!(record.facts.warnings().contains(&warning));
        }
    }
}

/// The bound of the ordinary signs, whichever layers of the server fail, for a copy that
/// is made later and beside learned words. When signals were left out nobody knows what
/// they were, and there are no points: the reader is warned all the same.
#[tokio::test]
async fn a_doubt_has_what_the_others_left() {
    let site = site("shared-bound").await;
    let layers = [
        ("proof", "a", 0),
        ("connection", "no-reverse-name", 200),
        ("files", "locked-file", 400),
        ("content", "hidden-text", 350),
    ];
    let of_words = |points, may_decide| Judgement {
        points: Score::hundredths(points),
        may_decide,
        ..Judgement::default()
    };
    for failed in 0..1_u32 << layers.len() {
        let mut findings = ServerFindings::default();
        let mut taken = 0;
        for (at, (layer, name, points)) in layers.into_iter().enumerate() {
            if failed >> at & 1 == 1 {
                findings.add(layer, Err(Cause::Late));
            } else {
                let report = ServerReport::new().author_proof(FORGED);
                let report = report.signal(name, Score::hundredths(points), None);
                findings.add(layer, Ok(report));
                taken += points;
            }
        }
        let left = 449 - taken.min(400);
        for (learned, of_the_words) in [
            (Judgement::default(), 0),
            (of_words(49, true), 49),
            (of_words(300, false), left.min(300)),
            // They count beside the bound, and those of wanted mail make no room in it.
            (of_words(490, true), 0),
            (of_words(-300, false), 0),
        ] {
            let mut cut = findings.clone();
            cut.found.left_out = 1;
            let bytes = findings.to_bytes().expect("encoded");
            let later = ServerFindings::from_bytes(&bytes).expect("read");
            for (findings, left) in [
                (findings.clone(), left - of_the_words),
                (later, left - of_the_words),
                (cut, 0),
            ] {
                let mail = letter(
                    b"From: Ann Smith <a@shop.example>\r\n\r\nHello".to_vec(),
                    LATER,
                );
                let record = judge_beside(&site, mail, findings, learned.clone()).await;
                assert_eq!(record.facts.warnings(), [Warning::NameOfSomebodyKnown]);
                let own = record.signals.iter();
                let own = own.filter(|signal| signal.layer == Relationship::NAME);
                let doubt: Score = own.map(|signal| signal.score).sum();
                let expected = Score::hundredths(left.min(90));
                assert_eq!(doubt, expected, "{failed:b} {learned:?}");
            }
        }
    }
}

/// Then nobody can say who wrote before, so nobody is told that somebody is new or
/// bears a name that is known.
#[tokio::test]
async fn while_it_is_not_known_who_wrote_the_letters_alone_tell() {
    let site = site("not-built").await;
    let waiting = "INSERT INTO store_derived_builds (derived_table, builder, builder_version) VALUES ('message_authors', 'message-authors', 1)";
    let database = DatabaseName::Account(number(1));
    let waits = site.store().tamper(database, waiting).await;
    waits.expect("altered");
    let mixed = "Ann Smith <a@xn--pypal-4ve.example>";
    let record = verdict(&site, mixed, PROVED, &[]).await;
    assert_eq!(record.facts.warnings(), [Warning::MixedScripts]);
    let names: Vec<_> = record.signals.iter().map(|signal| &*signal.name).collect();
    assert_eq!(names, ["mixed-scripts", "authors-not-read"]);
}

#[tokio::test]
async fn books_that_cannot_be_read_are_not_evaluated() {
    let site = site("unreadable").await;
    let database = DatabaseName::Account(number(1));
    let broken = site
        .store()
        .tamper(database, "DROP TABLE contact_index")
        .await;
    broken.expect("altered");
    let record = verdict(&site, "Ann Smith <a@shop.example>", PROVED, &[]).await;
    let layer = record
        .layers
        .iter()
        .find(|layer| layer.name == "relationship");
    assert_eq!(
        layer.expect("in service").not_evaluated,
        Some(Cause::Unavailable.name().to_owned())
    );
}

#[test]
fn no_debug_form_shows_a_name() {
    let shown = format!("{:?}", served());
    assert!(
        !shown.contains("example") && !shown.contains("martin"),
        "{shown}"
    );
}
