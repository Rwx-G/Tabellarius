//! Who has to come back, over the DNS and the lists of the tests of the
//! connection.

use tabellarius_types::egress::reputation::InstallType;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::GREYLIST_WAIT;
use tabellarius_types::peer::{OriginalClient, Peer, TrustedRelays};

use super::*;
use crate::author::AlignedBy;
use crate::compute::Compute;
use crate::connection::Connection;
use crate::connection::tests::{CLIENT, SPAMCOP, Stage, Zone, address};
use crate::decision::Thresholds;
use crate::filter::{Filter, MessageVerdict, Refusals};
use crate::layer::{Layers, ServerRound};
use crate::mail::Envelope;
use crate::refusal::{HardSignal, RefusalReason};
use crate::score::Score;
use crate::test_support::{AT, Site};

const WAIT: i64 = GREYLIST_WAIT.as_millis() as i64;
const ALIGNED: AuthorProof = AuthorProof::Aligned(AlignedBy::Dkim);
const PROOFS: [AuthorProof; 3] = [ALIGNED, AuthorProof::Undetermined, AuthorProof::NotAligned];
const SERVER: &str = "mail.example.net";
const LINE: &str = "198-51-100-7.dsl.example.net";

/// Says this of the author, and this of the message.
struct Says(AuthorProof, ServerReport);

impl ServerLayer for Says {
    const NAME: &'static str = "says";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        Ok(self.1.clone().author_proof(self.0))
    }
}

/// What a client says of itself: a peer, and whether it waits to be greeted.
struct Session {
    peer: Peer,
    talked_early: bool,
}

fn direct() -> Session {
    Session {
        peer: Peer::direct(address(CLIENT)),
        talked_early: false,
    }
}

/// What the filter says of a message of `session` that comes `at`, whose author
/// has `proof`, and what the greylist does.
async fn judged(
    site: &Site,
    stage: &Stage,
    session: Session,
    says: Says,
    at: i64,
) -> (MessageVerdict, Greylisting) {
    judged_as(site, stage, session, says, at, Greylisting::default()).await
}

/// The same with the `greylisting` of the session.
async fn judged_as(
    site: &Site,
    stage: &Stage,
    session: Session,
    says: Says,
    at: i64,
    greylisting: Greylisting,
) -> (MessageVerdict, Greylisting) {
    let first = ServerRound::new()
        .with(says)
        .with(Connection::new(Arc::clone(&stage.reputation)));
    let layers = Layers::none()
        .then_server(first)
        .then_server(ServerRound::new().with(Greylist::new(site.store())));
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    let envelope = Envelope {
        sender: Some("sender@example.net".to_owned()),
        recipients: vec!["user01@example.org".to_owned()],
        received_at_unix_ms: at,
        session: Some(crate::mail::Session {
            mail_host: DomainName::parse("mail.example.org").expect("a name"),
            tls_version: None,
            sender_check: None,
            client_check: stage.checks.begin(&session.peer),
            talked_early: session.talked_early,
            greylisting: greylisting.clone(),
        }),
        ..Envelope::default()
    };
    let text = b"From: a@example.net\r\n\r\nThe body.\r\n";
    let message = Arc::new(tabellarius_mime::read(text));
    let mail = Arc::new(Mail::new(text, message, Arc::new(envelope)));
    let pool = site.store().blocking();
    let judging = filter.judge_message(&pool, &mail, &[], Refusals::Made);
    (judging.await, greylisting)
}

/// Whether the message of `session` has to wait.
async fn has_to_wait(site: &Site, stage: &Stage, session: Session, proof: AuthorProof) -> bool {
    let says = Says(proof, ServerReport::new());
    let (verdict, greylisting) = judged(site, stage, session, says, AT).await;
    assert_eq!(verdict.failures, []);
    let expected = verdict.is_deferred.then_some(Patience::HasToWait);
    assert_eq!(greylisting.patience(), expected);
    verdict.is_deferred
}

#[tokio::test]
async fn only_who_looks_like_no_server_has_to_come_back() {
    const NAMES: &[&str] = &[];
    let site = Site::open("suspicious").await;
    let leads_back = || Zone::Addresses(vec![CLIENT]);
    for (names, zone, [aligned, unknown, forged]) in [
        (NAMES, None, [true, true, true]),
        (&[SERVER], None, [true, true, true]),
        (&[SERVER], Some(leads_back()), [false, false, false]),
        (&[LINE], None, [true, true, true]),
        // A server at home whose author is proved is one all the same.
        (&[LINE], Some(leads_back()), [false, true, true]),
        // A fault of the DNS has the honest wait for nothing.
        (&[SERVER], Some(Zone::Failure), [false, false, true]),
    ] {
        for (proof, expected) in PROOFS.into_iter().zip([aligned, unknown, forged]) {
            let stage = Stage::new(InstallType::Personal).await;
            stage.world.client_is(names);
            if let (Some(name), Some(zone)) = (names.first(), &zone) {
                stage.world.at(name, zone.clone());
            }
            let found = has_to_wait(&site, &stage, direct(), proof).await;
            assert_eq!(found, expected, "{names:?} {proof:?}");
        }
    }
}

/// A name that leads back is not enough for them, and with a proof it is.
#[tokio::test]
async fn a_named_server_waits_for_a_list_or_for_talking_early_without_a_proof() {
    let site = Site::open("suspicious-named").await;
    let stage = Stage::new(InstallType::Personal).await;
    stage.world.client_is(&[SERVER]);
    stage.world.at(SERVER, Zone::Addresses(vec![CLIENT]));
    for talked_early in [true, false] {
        for proof in PROOFS {
            let session = Session {
                talked_early,
                ..direct()
            };
            let found = has_to_wait(&site, &stage, session, proof).await;
            assert_eq!(found, proof != ALIGNED, "{talked_early} {proof:?}");
        }
        stage.world.lists(SPAMCOP);
    }
}

#[tokio::test]
async fn nobody_waits_behind_a_relay_or_without_an_address() {
    let site = Site::open("suspicious-relay").await;
    let stage = Stage::new(InstallType::Personal).await;
    let relays = TrustedRelays::parse("192.0.2.25").expect("a list");
    let relay = || relays.peer(address("192.0.2.25"));
    let mut told = relay();
    told.speak_for(OriginalClient {
        address: Some(address(CLIENT)),
        helo: None,
    });
    for peer in [relay(), told] {
        let session = Session {
            peer,
            talked_early: true,
        };
        assert!(!has_to_wait(&site, &stage, session, AuthorProof::NotAligned).await);
    }
}

/// The layer writes nothing: what is remembered is what the sender was told.
#[tokio::test]
async fn what_is_remembered_is_what_the_sender_was_told() {
    let site = Site::open("suspicious-told").await;
    let stage = Stage::new(InstallType::Personal).await;
    let says = || Says(AuthorProof::Undetermined, ServerReport::new());
    let ask = async |at| {
        let (verdict, greylisting) = judged(&site, &stage, direct(), says(), at).await;
        (verdict.is_deferred, greylisting)
    };
    // It was taken all the same, by an account that knows the author.
    let (_, taken) = ask(AT).await;
    taken.note_stored(site.store()).await.expect("nothing");
    site.commit().await;
    let (is_deferred, told) = ask(AT + WAIT).await;
    assert!(is_deferred && told.patience() == Some(Patience::HasToWait));

    told.note_deferred(site.store()).await.expect("journaled");
    site.commit().await;
    let (is_deferred, again) = ask(AT + 2 * WAIT - 1).await;
    assert!(is_deferred);
    again.note_deferred(site.store()).await.expect("journaled");
    site.commit().await;
    let (is_deferred, waited) = ask(AT + 2 * WAIT).await;
    assert!(!is_deferred && waited.patience() == Some(Patience::Waited));
    // It was put off for something else, and does not wait here again.
    waited.note_deferred(site.store()).await.expect("nothing");
    site.commit().await;
    let (_, waited) = ask(AT + 3 * WAIT).await;
    assert_eq!(waited.patience(), Some(Patience::Waited));
    waited.note_stored(site.store()).await.expect("journaled");
    site.commit().await;
    let (is_deferred, known) = ask(AT + 4 * WAIT).await;
    assert!(!is_deferred && known.patience() == Some(Patience::Known));
}

#[tokio::test]
async fn a_refusal_counts_before_a_wait_and_a_wait_gives_no_points() {
    let site = Site::open("suspicious-refused").await;
    let stage = Stage::new(InstallType::Personal).await;
    let refused = ServerReport::new().refuse(HardSignal::MaliciousHash, None);
    let says = Says(AuthorProof::NotAligned, refused);
    let (verdict, _) = judged(&site, &stage, direct(), says, AT).await;
    let malicious = RefusalReason::Hard(HardSignal::MaliciousHash);
    assert_eq!(verdict.refusal, Some(malicious));
    assert!(!verdict.is_deferred);
    let signals = verdict.findings.signals().iter();
    let of_greylist: Vec<_> = signals
        .filter(|signal| signal.layer == Greylist::NAME)
        .map(|signal| signal.score)
        .collect();
    assert_eq!(of_greylist, [Score::ZERO]);
}

/// A sender is not asked to come back to a table that remembers nobody.
#[tokio::test]
async fn a_table_that_cannot_be_read_has_nobody_wait() {
    let site = Site::open("suspicious-unreadable").await;
    let stage = Stage::new(InstallType::Personal).await;
    let broken = site.store().tamper(
        tabellarius_store::DatabaseName::Global,
        "DROP TABLE spam_greylist",
    );
    broken.await.expect("altered");
    let says = Says(AuthorProof::NotAligned, ServerReport::new());
    let (verdict, greylisting) = judged(&site, &stage, direct(), says, AT).await;
    assert!(!verdict.is_deferred && greylisting.patience().is_none());
    let [failure] = verdict.failures[..] else {
        panic!("{:?}", verdict.failures);
    };
    assert_eq!(
        (failure.layer, failure.cause),
        (Greylist::NAME, Cause::Unavailable)
    );
}

/// A stop closes the store once its last holder let go. A reading that was given
/// up is none, and is waited for until its task ends.
#[tokio::test]
async fn a_reading_does_not_hold_the_store() {
    let mut site = Site::open("suspicious-reading").await;
    let client = crate::greylist::Client::new(address(CLIENT), &ReverseName::Absent);
    let attempt = Attempt::new(site.store(), &client, None, ["user01@example.org"]);
    let reading = attempt.expect("the keys").patience(site.store(), AT);
    let given_up = async {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        drop(reading);
    };
    tokio::join!(site.start_again(), given_up);
}

/// A second name whose zone is silent does not have a well-run sender wait.
#[tokio::test]
async fn a_well_run_sender_with_a_second_silent_name_is_taken() {
    let site = Site::open("greylisting-silent-name").await;
    let stage = Stage::new(InstallType::Personal).await;
    stage.world.client_is(&[SERVER, "old.example.com"]);
    stage.world.at(SERVER, Zone::Addresses(vec![CLIENT]));
    stage.world.at("old.example.com", Zone::Silence);
    stage.world.lists(SPAMCOP);
    assert!(!has_to_wait(&site, &stage, direct(), ALIGNED).await);
}

/// The live server brings a copy, and its client is judged as if it had come here.
/// Nobody is asked to come back, and the points are those of the mail.
#[tokio::test]
async fn a_copy_tells_who_would_have_waited_and_has_nobody_wait() {
    let site = Site::open("of-a-copy").await;
    let stage = Stage::new(InstallType::Personal).await;
    let relays = TrustedRelays::parse("192.0.2.25").expect("a list");
    let relayed = || {
        let mut peer = relays.peer(address("192.0.2.25"));
        peer.speak_for(OriginalClient {
            address: Some(address(CLIENT)),
            helo: None,
        });
        Session {
            peer,
            talked_early: false,
        }
    };
    let says = || Says(AuthorProof::Undetermined, ServerReport::new());
    let (copy, told) = judged_as(
        &site,
        &stage,
        relayed(),
        says(),
        AT,
        Greylisting::of_a_copy(),
    )
    .await;
    assert_eq!(told.patience(), Some(Patience::HasToWait));
    assert!(!copy.is_deferred && !copy.findings.withheld_deferral());
    // As mail it would neither wait, for its relay would, nor have other points.
    let (mail, told) = judged(&site, &stage, relayed(), says(), AT).await;
    assert_eq!(told.patience(), None);
    assert_eq!(copy.findings.score(), mail.findings.score());
    assert_eq!(copy.findings.signals(), mail.findings.signals());
}
