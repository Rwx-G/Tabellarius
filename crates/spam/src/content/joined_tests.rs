//! The honest mail of `tests/corpus` through all the layers that give points, from
//! the clients an honest small server is.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_mime::header_texts;
use tabellarius_types::egress::reputation::InstallType;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    SPAM_CORRESPONDENT_ESTABLISHED_AFTER, SPAM_JUNK_THRESHOLD_DEFAULT,
};
use tabellarius_types::peer::Peer;

use crate::author::{AlignedBy, AuthorProof};
use crate::compute::{Borrowed, Lender};
use crate::connection::tests::{CLIENT, Stage, Zone, address};
use crate::reputation::Reputation;
use crate::test_support::{AT, Site, judged_in_time, made};
use crate::{
    AccountRound, Cause, ClientCheck, Compute, Connection, Envelope, FilePolicy, Files, Filter,
    Greylisting, HardSignal, Layers, Mail, MessageContent, OrdinarySigns, RefusalReason, Refusals,
    Score, SenderAuthentication, ServerFindings, ServerLayer, ServerReport, ServerRound, Session,
    Thresholds,
};

const JUNK: Score = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);

/// Says what authentication does of an author with this proof, and has so many points for
/// one that is missing or failed.
struct Proves(AuthorProof, Score);

impl ServerLayer for Proves {
    const NAME: &'static str = "authentication";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let report = ServerReport::new().author_proof(self.0);
        Ok(match self.1 {
            Score::ZERO => report,
            points => report.signal("in-doubt", points, None),
        })
    }
}

fn filter(reputation: &Arc<Reputation>, proof: AuthorProof) -> Filter {
    filter_of(reputation, proof, AccountRound::new())
}

/// All the layers for a message, and these for each account.
pub(crate) fn filter_of(
    reputation: &Arc<Reputation>,
    proof: AuthorProof,
    of_the_account: AccountRound,
) -> Filter {
    filter_with(ServerRound::new(), reputation, proof, of_the_account)
}

/// The same with these layers in the first round as well.
pub(crate) fn filter_with(
    others: ServerRound,
    reputation: &Arc<Reputation>,
    proof: AuthorProof,
    of_the_account: AccountRound,
) -> Filter {
    let points = match proof {
        AuthorProof::NotAligned => SenderAuthentication::IN_DOUBT,
        _ => Score::ZERO,
    };
    filter_beside(others, reputation, (proof, points), [of_the_account])
}

/// The same with so many points for the proof of the author, and these rounds for each
/// account.
pub(crate) fn filter_beside(
    others: ServerRound,
    reputation: &Arc<Reputation>,
    (proof, points): (AuthorProof, Score),
    of_the_account: impl IntoIterator<Item = AccountRound>,
) -> Filter {
    let first = others
        .with(Proves(proof, points))
        .with(Connection::new(Arc::clone(reputation)))
        .with(Files::new(FilePolicy::default, Arc::clone(reputation)));
    let second = ServerRound::new()
        .with(OrdinarySigns)
        .with(MessageContent::new(Arc::clone(reputation)));
    let layers = Layers::none().then_server(first).then_server(second);
    let layers = of_the_account
        .into_iter()
        .fold(layers, |layers, round| layers.then_account(round));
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

/// `text` from the client of `check`, for so many recipients, long after the accounts of
/// the tests wrote to whom they know.
pub(crate) fn mail(text: &[u8], check: &ClientCheck, recipients: usize) -> Arc<Mail> {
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
        received_at_unix_ms: AT + 2 * SPAM_CORRESPONDENT_ESTABLISHED_AFTER.as_millis() as i64,
        ..Envelope::default()
    };
    let message = Arc::new(tabellarius_mime::read(text));
    Arc::new(Mail::new(text.to_vec(), message, Arc::new(envelope)))
}

/// The messages of one side of the corpus, `ham` or `spam`.
pub(crate) fn corpus(side: &str) -> BTreeMap<String, Vec<u8>> {
    messages(&format!("corpus/{side}"))
}

/// The messages of a `directory` of `tests`.
pub(crate) fn messages(directory: &str) -> BTreeMap<String, Vec<u8>> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(directory);
    let files = std::fs::read_dir(directory).expect("the corpus");
    let files = files.map(|file| file.expect("read").path());
    let named = files.map(|file| {
        let name = file.file_stem().expect("a name").display().to_string();
        (name, std::fs::read(file).expect("read"))
    });
    named.collect()
}

/// The clients an honest small server is, each with what knows it.
pub(crate) async fn honest_clients() -> Vec<(&'static str, Stage, ClientCheck)> {
    const LINE: &str = "198-51-100-7.dsl.example.net";
    const SERVER: &str = "server.example.net";
    let there = |name| vec![(name, Zone::Addresses(vec![CLIENT]))];
    let mut clients = Vec::new();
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
        clients.push((client, stage, check.expect("a client")));
    }
    clients
}

/// One file of a message: the name it has there and its bytes.
pub(crate) type Attached = (&'static str, Vec<u8>);

/// What people attach, each alone and then all of it: what weighs something has a word
/// of the layer, and an invoice weighs nothing.
pub(crate) fn ordinary_files() -> Vec<(&'static str, Vec<Attached>)> {
    let project = ["app/package.json", "app/README.md", "app/src/index.js"];
    let locked = made::zip(&[made::Zipped {
        flags: 1,
        ..made::zipped("payslip.pdf")
    }]);
    let each: Vec<(&str, Attached)> = vec![
        ("an invoice", ("invoice.pdf", b"%PDF-1.7".to_vec())),
        ("a project", ("app.zip", made::zip_of(&project))),
        ("a locked archive", ("payslip.zip", locked)),
        ("a page", ("ticket.html", b"<html><p>Your ticket".to_vec())),
    ];
    let all = each.iter().map(|(_, file)| file.clone()).collect();
    let each = each.into_iter().map(|(what, file)| (what, vec![file]));
    each.chain([("all of them", all)]).collect()
}

/// `mail` as it is when its author attaches `files` to it.
pub(crate) fn with_files(mail: &[u8], files: &[Attached]) -> Vec<u8> {
    let mut headers = Vec::new();
    let mut of_content = Vec::new();
    let mut is_of_content = false;
    let mut read = 0;
    for line in mail.split_inclusive(|&byte| byte == b'\n') {
        read += line.len();
        if line.trim_ascii().is_empty() {
            break;
        }
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            is_of_content = line.to_ascii_lowercase().starts_with(b"content-");
        }
        let place = if is_of_content {
            &mut of_content
        } else {
            &mut headers
        };
        place.extend_from_slice(line);
    }
    let start = b"Content-Type: multipart/mixed; boundary=outside\r\n\r\n--outside\r\n";
    let mut whole = [&headers, &start[..], &of_content, b"\r\n", &mail[read..]].concat();
    for (name, bytes) in files {
        let text = STANDARD.encode(bytes);
        let part = format!(
            "\r\n--outside\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"{name}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{text}"
        );
        whole.extend_from_slice(part.as_bytes());
    }
    whole.extend_from_slice(b"\r\n--outside--\r\n");
    whole
}

/// What people attach to an honest message, what is wrong with their server, what looks
/// odd in what they write and a missing proof do not add up to Junk either. Of the spam
/// with the same files it prints what the bound costs.
#[tokio::test]
async fn no_honest_message_is_in_junk_for_an_ordinary_file_beside_all_that() {
    let site = Site::open("joined-files").await;
    let (honest, spam) = (corpus("ham"), corpus("spam"));
    let kinds = ordinary_files();
    let mut in_junk = Vec::new();
    for (client, stage, check) in honest_clients().await {
        let filter = filter(&stage.reputation, AuthorProof::NotAligned);
        let judge = async |text: &[u8], recipients| {
            let pool = site.store().blocking();
            let mail = mail(text, &check, recipients);
            let judge = async || {
                let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
                judged.await
            };
            let verdict = judged_in_time(judge).await;
            assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
            assert_eq!(verdict.refusal, None);
            verdict.findings
        };
        let of_files = |findings: &ServerFindings| -> Score {
            let signals = findings.signals().iter();
            let signals = signals.filter(|signal| signal.layer == Files::NAME);
            signals.map(|signal| signal.score).sum()
        };
        for (what, files) in &kinds {
            let (mut most, mut unbounded) = (Score::ZERO, 0);
            for (name, text) in &honest {
                // The most a client has.
                let alone = judge(text, 30).await.score();
                let findings = judge(&with_files(text, files), 30).await;
                let weighs = *what != "an invoice";
                assert_eq!(
                    of_files(&findings) >= Score::points(4),
                    weighs,
                    "{name}, {what}"
                );
                let score = findings.score();
                most = most.max(score);
                unbounded += usize::from(alone + of_files(&findings) >= JUNK);
                if score >= JUNK {
                    in_junk.push(format!("{score} {name}, {what}, {client}"));
                }
            }
            let (mut before, mut after) = (0, 0);
            for text in spam.values() {
                let alone = judge(text, 1).await.score();
                let findings = judge(&with_files(text, files), 1).await;
                before += usize::from(alone + of_files(&findings) >= JUNK);
                after += usize::from(findings.score() >= JUNK);
            }
            println!(
                "{client}, {what}: honest mail has {most} at most, and {unbounded} of {} would \
                 be in Junk without the bound; of {} messages of spam {after} are in Junk, and \
                 {before} without the bound",
                honest.len(),
                spam.len()
            );
        }
    }
    assert!(in_junk.is_empty(), "{in_junk:#?}");
}

/// The bound is for doubts alone. From the best of these clients, by an author who is
/// proved: an archive sent for its script is in Junk, and so is a locked one with its
/// password beside it. A program is refused.
#[tokio::test]
async fn what_a_file_is_sent_for_is_not_bounded() {
    let site = Site::open("joined-sent-for").await;
    let (_, stage, check) = honest_clients().await.swap_remove(0);
    let filter = filter(&stage.reputation, AuthorProof::Aligned(AlignedBy::Dkim));
    let locked = made::zip(&[made::Zipped {
        flags: 1,
        ..made::zipped("invoice.pdf")
    }]);
    let forbidden = Some(RefusalReason::Hard(HardSignal::ForbiddenAttachment));
    for (text, file, refusal, is_in_junk) in [
        ("Here it is.", made::zip_of(&["invoice.js"]), None, true),
        ("Password: 1234", locked.clone(), None, true),
        ("Here it is.", locked, None, false),
        (
            "Here it is.",
            made::zip_of(&["invoice.exe"]),
            forbidden,
            false,
        ),
    ] {
        let text = format!(
            "From: Ann <ann@example.net>\r\nSubject: Invoice\r\n\
             Content-Type: text/plain\r\n\r\n{text}\r\n"
        );
        let mail = mail(&with_files(text.as_bytes(), &[("a.zip", file)]), &check, 1);
        let pool = site.store().blocking();
        let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
        let verdict = judged.await;
        assert_eq!(verdict.refusal, refusal, "{text}");
        let score = verdict.findings.score();
        assert_eq!(score >= JUNK, is_in_junk, "{score} {text}");
    }
}

/// What is wrong with an honest server and what looks odd in an honest message do not
/// add up to Junk.
#[tokio::test]
async fn no_honest_message_is_in_junk_for_an_honest_client_that_is_badly_set_up() {
    let mails = corpus("ham");
    assert!(mails.len() >= 70);
    let site = Site::open("joined").await;
    let mut in_junk = Vec::new();
    for (client, stage, check) in honest_clients().await {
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
                    let judge = async || {
                        let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
                        judged.await
                    };
                    let verdict = judged_in_time(judge).await;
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
