//! The honest mail of `tests/corpus` through all the layers that give points, from
//! the clients an honest small server is.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use tabellarius_mime::header_texts;
use tabellarius_types::egress::reputation::InstallType;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::SPAM_JUNK_THRESHOLD_DEFAULT;
use tabellarius_types::peer::Peer;

use crate::author::{AlignedBy, AuthorProof};
use crate::compute::{Borrowed, Lender};
use crate::connection::tests::{CLIENT, Stage, Zone, address};
use crate::reputation::Reputation;
use crate::test_support::Site;
use crate::{
    Cause, ClientCheck, Compute, Connection, Envelope, Filter, Greylisting, Layers, Mail,
    MessageContent, Refusals, Score, SenderAuthentication, ServerFindings, ServerLayer,
    ServerReport, ServerRound, Session, Thresholds,
};

const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

/// Says what authentication does of an author with this proof, and has the most points
/// of one that is only in doubt when nothing proves them.
struct Proves(AuthorProof);

impl ServerLayer for Proves {
    const NAME: &'static str = "authentication";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let report = ServerReport::new().author_proof(self.0);
        Ok(match self.0 {
            AuthorProof::NotAligned => {
                report.signal("in-doubt", SenderAuthentication::IN_DOUBT, None)
            }
            _ => report,
        })
    }
}

fn filter(reputation: &Arc<Reputation>, proof: AuthorProof) -> Filter {
    let first = ServerRound::new()
        .with(Proves(proof))
        .with(Connection::new(Arc::clone(reputation)));
    let second = ServerRound::new().with(MessageContent::new(Arc::clone(reputation)));
    let layers = Layers::none().then_server(first).then_server(second);
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    filter.borrowing_from(Arc::new(Lends))
}

/// Lends all it is asked for: without memory no text is read.
struct Lends;

impl Lender for Lends {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        Some(Borrowed::new(()))
    }
}

/// `text` from the client of `check`, for so many recipients.
fn mail(text: &[u8], check: &ClientCheck, recipients: usize) -> Arc<Mail> {
    let envelope = Envelope {
        recipients: vec!["user01@example.org".to_owned(); recipients],
        session: Some(Session {
            mail_host: DomainName::parse("mail.example.org").expect("a name"),
            tls_version: None,
            sender_check: None,
            client_check: Some(check.clone()),
            talked_early: false,
            greylisting: Greylisting::default(),
        }),
        ..Envelope::default()
    };
    let message = Arc::new(tabellarius_mime::read(text));
    Arc::new(Mail::new(text.to_vec(), message, Arc::new(envelope)))
}

fn honest_mail() -> BTreeMap<String, Vec<u8>> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/ham");
    let files = std::fs::read_dir(directory).expect("the corpus");
    let files = files.map(|file| file.expect("read").path());
    let named = files.map(|file| {
        let name = file.file_stem().expect("a name").display().to_string();
        (name, std::fs::read(file).expect("read"))
    });
    named.collect()
}

/// What is wrong with an honest server and what looks odd in an honest message do not
/// add up to Junk.
#[tokio::test]
async fn no_honest_message_is_in_junk_for_an_honest_client_that_is_badly_set_up() {
    const LINE: &str = "198-51-100-7.dsl.example.net";
    const SERVER: &str = "server.example.net";
    let there = |name| vec![(name, Zone::Addresses(vec![CLIENT]))];
    let mails = honest_mail();
    assert!(mails.len() >= 70);
    let site = Site::open("joined").await;
    let mut in_junk = Vec::new();
    for (client, names, zones) in [
        ("a name that leads back", vec![SERVER], there(SERVER)),
        ("no name", vec![], vec![]),
        ("a name that does not lead back", vec![SERVER], vec![]),
        ("the name of a line", vec![LINE], there(LINE)),
        ("one that does not lead back", vec![LINE], vec![]),
    ] {
        let stage = Stage::new(InstallType::Personal).await;
        stage.world.know_nothing_at_once();
        stage.world.client_is(&names);
        for (name, zone) in zones {
            stage.world.at(name, zone);
        }
        let check = stage.checks.begin(&Peer::direct(address(CLIENT)));
        let check = check.expect("a client");
        for recipients in [1, 30] {
            for is_proved in [true, false] {
                let (mut most, mut count) = (Score::ZERO, 0);
                for (name, text) in &mails {
                    let said = header_texts(text, "X-Corpus-Proof").pop();
                    let proof = match said.as_deref() {
                        Some("aligned") if is_proved => AuthorProof::Aligned(AlignedBy::Dkim),
                        _ => AuthorProof::NotAligned,
                    };
                    let filter = filter(&stage.reputation, proof);
                    let pool = site.store().blocking();
                    let mail = mail(text, &check, recipients);
                    let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
                    let verdict = judged.await;
                    assert!(
                        verdict.failures.is_empty(),
                        "{name}: {:?}",
                        verdict.failures
                    );
                    let mut signals = verdict.findings.signals().iter();
                    let is_unread = signals.any(|signal| signal.name == "content-without-memory");
                    assert!(!is_unread, "{name}");
                    let score = verdict.findings.score();
                    most = most.max(score);
                    if score >= JUNK {
                        count += 1;
                        in_junk.push(format!("{score} {name}, {client}"));
                    }
                }
                println!(
                    "{client}, {recipients} recipients, proved {is_proved}: {most} at most, \
                     {count} of {} in Junk",
                    mails.len()
                );
            }
        }
    }
    assert!(in_junk.is_empty(), "{in_junk:#?}");
}

/// An entry of one list does not decide alone, though the author, the sender and the
/// links are of the domain it is about.
#[tokio::test]
async fn a_domain_on_one_list_is_one_listing_for_both_layers() {
    let text = |to: &str| {
        format!(
            "From: a@shop.example\r\nContent-Type: text/plain\r\n\r\n\
             Our shoes are at https://{to}/shoes for whoever wants a pair this winter.\r\n"
        )
    };
    let stage = Stage::new(InstallType::Personal).await;
    stage.world.know_nothing_at_once();
    stage.world.client_is(&["server.example.net"]);
    let there = Zone::Addresses(vec![CLIENT]);
    stage.world.at("server.example.net", there);
    let check = stage.checks.begin(&Peer::direct(address(CLIENT)));
    let check = check.expect("a client");
    let site = Site::open("one-listing").await;
    let filter = filter(&stage.reputation, AuthorProof::NotAligned);
    let score = async |to: &str| {
        let mail = mail(text(to).as_bytes(), &check, 1);
        let pool = site.store().blocking();
        let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
        judged.await.findings.score()
    };
    // These lists have every domain they are asked about.
    stage.world.lists("spamhaus-dbl");
    let doubt = SenderAuthentication::IN_DOUBT;
    let once = score("www.shop.example").await;
    assert_eq!(once, doubt + Score::points(4));
    assert!(once < JUNK);
    // Another domain on the list is another listing.
    assert_eq!(score("other.example").await, doubt + Score::points(3 + 4));
    stage.world.lists("surbl");
    let twice = score("www.shop.example").await;
    assert_eq!(twice, doubt + Score::hundredths(650));
}
