//! What a copy of the Shadow mode comes to, beside the mail it is of.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tabellarius_delivery::{
    CopiedRecipient, Delivery, Destination, JudgedCopy, Judgements, Receipt, ReceivedMail,
    Reception, ShadowCopy,
};
use tabellarius_directory::Directory;
use tabellarius_spam::shadow::{Outcome, WithheldAnswer};
use tabellarius_spam::{
    Account, AccountFindings, AccountLayer, AccountReport, AccountRound, AlignedBy, AuthorProof,
    Cause, Compute, Decision, Filter, LayerFailure, Layers, Mail, Protection, RefusalReason,
    Refusals, Score, ServerFindings, ServerLayer, ServerReport, ServerRound, Session, Standing,
    Thresholds, VerdictRecord,
};
use tabellarius_store::{DatabaseName, MailboxName, Store, WhichMessage};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::{Clock, SystemClock};

mod support;

use support::{add_account, envelope, start};

const AT: i64 = 1_796_515_200_000;

/// Gives the points its last line says, and defers a message that says so.
struct Told;

impl ServerLayer for Told {
    const NAME: &'static str = "told";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let text = std::str::from_utf8(mail.bytes()).expect("text");
        let last = text.lines().next_back().expect("a line");
        let report = ServerReport::new();
        Ok(match last.parse() {
            Ok(points) => report.signal("points", Score::points(points), None),
            Err(_) => report.defer("later", None),
        })
    }
}

/// Gives mail to an account a point.
struct OfTheAccount;

impl AccountLayer for OfTheAccount {
    const NAME: &'static str = "of-the-account";

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &Account,
        _: &ServerFindings,
        _: &AccountFindings,
        _: &Compute,
    ) -> Result<AccountReport, Cause> {
        Ok(AccountReport::new().signal("one", Score::points(1), None))
    }
}

/// One account knows every author.
struct KnownTo(Option<AccountId>);

impl Protection for KnownTo {
    const NAME: &'static str = "known-to";

    async fn standing(
        &self,
        _: &Arc<Mail>,
        account: AccountId,
        _: &ServerFindings,
    ) -> Result<Standing, Cause> {
        Ok(match self.0 == Some(account) {
            true => Standing::Known(AuthorProof::Aligned(AlignedBy::SpfAndDkim)),
            false => Standing::NotKnown,
        })
    }
}

/// How many judgements the server was told.
#[derive(Default)]
struct Heard(Mutex<usize>);

impl Judgements for Heard {
    fn filed(&self, _: Decision) {
        *self.0.lock().expect("held") += 1;
    }

    fn layer_failed(&self, _: LayerFailure) {
        *self.0.lock().expect("held") += 1;
    }
}

struct Site {
    root: PathBuf,
    store: Arc<Store>,
    directory: Arc<Directory>,
    accounts: [AccountId; 2],
    heard: Arc<Heard>,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Site {
    async fn new(name: &str) -> Self {
        let name = format!("tabellarius-shadow-{}-{name}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let (store, directory) = start(&root, Arc::new(SystemClock)).await;
        let first = add_account(&store, &directory, AT, "user01").await;
        let second = add_account(&store, &directory, AT, "user02").await;
        Self {
            root,
            store,
            directory: Arc::new(directory),
            accounts: [first, second],
            heard: Arc::default(),
        }
    }

    fn delivery(&self, known_to: Option<AccountId>) -> Delivery {
        let layers = Layers::none()
            .then_server(ServerRound::new().with(Told))
            .then_account(AccountRound::new().with(OfTheAccount))
            .protected_by(KnownTo(known_to));
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let heard = Arc::clone(&self.heard);
        Delivery::with_filter(Arc::new(SystemClock), filter, heard)
    }

    async fn judged(
        &self,
        known_to: Option<AccountId>,
        text: &str,
        recipients: Vec<CopiedRecipient>,
    ) -> JudgedCopy {
        let bytes = text.as_bytes().to_vec();
        let copy = ShadowCopy {
            client: OriginalClient::default(),
            sender: None,
            smtputf8: false,
            recipients,
            received: vec!["from mx.example.net".to_owned()],
            received_at_unix_ms: AT,
            size: bytes.len() as u64,
            text: move || Cursor::new(bytes),
            session: Session {
                mail_host: DomainName::parse("mail.example.org").expect("a name"),
                tls_version: None,
                sender_check: None,
                client_check: None,
                talked_early: false,
                greylisting: Default::default(),
            },
        };
        let delivery = self.delivery(known_to);
        let judged = delivery.judge_copy(&self.store, copy).await;
        assert_eq!(delivery.memory_in_use(), 0);
        judged.expect("judged")
    }

    /// How long the log of every database is: whatever is written is in one.
    async fn written(&self) -> Vec<usize> {
        let databases = DatabaseName::SERVER.into_iter();
        let mut lengths = Vec::new();
        for name in databases.chain(self.accounts.map(DatabaseName::Account)) {
            let log = self.store.recorded_oplog(name).await;
            lengths.push(log.expect("read").len());
        }
        lengths
    }
}

fn text(last: &str) -> String {
    format!("Subject: judged\r\n\r\n{last}\r\n")
}

fn to(name: &str, accounts: &[AccountId]) -> CopiedRecipient {
    CopiedRecipient {
        address: format!("{name}@example.org"),
        tag: None,
        accounts: accounts.to_vec(),
        is_exempt: false,
    }
}

fn exempt(name: &str, accounts: &[AccountId]) -> CopiedRecipient {
    CopiedRecipient {
        is_exempt: true,
        ..to(name, accounts)
    }
}

/// Whom each verdict is for, and what it says.
fn outcomes(judged: &JudgedCopy) -> Vec<(Vec<&str>, Outcome)> {
    let verdicts = judged.verdicts.iter();
    let named = verdicts.map(|verdict| {
        let recipients = verdict.recipients.iter();
        let names = recipients.map(|address| address.split('@').next().expect("a name"));
        (names.collect(), verdict.outcome)
    });
    named.collect()
}

const INBOX: Outcome = Outcome::Filed(Decision::Inbox);
const JUNK: Outcome = Outcome::Filed(Decision::Junk);

#[tokio::test]
async fn each_account_has_its_verdict_and_nothing_is_written() {
    let site = Site::new("outcomes").await;
    let [one, two] = site.accounts;
    let before = site.written().await;
    let everybody = || {
        vec![
            to("user01", &[one]),
            to("team", &[one, two]),
            to("elsewhere", &[]),
            to("nobody", &[]),
            exempt("abuse", &[one]),
        ]
    };
    // A copy for an account is judged by what is known of the account too.
    for (last, account, no_account, exempted, refusal) in [
        ("0", INBOX, INBOX, INBOX, None),
        ("5", JUNK, INBOX, JUNK, None),
        ("7", JUNK, JUNK, JUNK, None),
        (
            "40",
            Outcome::Refused,
            Outcome::Refused,
            JUNK,
            Some(RefusalReason::ScoreTooHigh),
        ),
    ] {
        let judged = site.judged(None, &text(last), everybody()).await;
        let expected = vec![
            (vec!["user01", "team"], account),
            (vec!["team"], account),
            (vec!["elsewhere", "nobody"], no_account),
            (vec!["abuse"], exempted),
        ];
        assert_eq!(outcomes(&judged), expected, "{last}");
        assert_eq!(judged.refusal, refusal, "{last}");
        assert_eq!(judged.withheld, [], "{last}");
        let layers = judged.verdicts[2].record.layers.iter();
        let untold = layers.filter_map(|layer| layer.not_evaluated.as_deref());
        let no_account = Cause::NoAccount.name();
        assert_eq!(untold.collect::<Vec<_>>(), [no_account, no_account]);
    }
    assert_eq!(site.written().await, before);
    assert_eq!(*site.heard.0.lock().expect("held"), 0, "nobody was told");
}

/// Mail one of its accounts wants is not refused, and that to `abuse@` never is.
#[tokio::test]
async fn what_would_not_be_refused_is_not_said_to_be() {
    let site = Site::new("protected").await;
    let [one, two] = site.accounts;
    let both = vec![to("user01", &[one]), to("user02", &[two])];
    let judged = site.judged(Some(two), &text("40"), both).await;
    let expected = vec![(vec!["user01"], JUNK), (vec!["user02"], INBOX)];
    assert_eq!(outcomes(&judged), expected);
    assert_eq!(judged.refusal, None);

    let alone = vec![exempt("abuse", &[one])];
    let judged = site.judged(None, &text("40"), alone).await;
    assert_eq!(outcomes(&judged), [(vec!["abuse"], JUNK)]);
    assert_eq!(judged.refusal, None);
}

#[tokio::test]
async fn an_answer_to_come_back_is_told_and_not_given() {
    let site = Site::new("later").await;
    let [one, _] = site.accounts;
    let judged = site
        .judged(None, &text("later"), vec![to("user01", &[one])])
        .await;
    assert_eq!(judged.withheld, [WithheldAnswer::Deferral]);
    assert_eq!(outcomes(&judged), [(vec!["user01"], INBOX)]);
    let judged = site
        .judged(None, &text("later"), vec![exempt("abuse", &[one])])
        .await;
    assert_eq!(judged.withheld, []);
}

/// The score, the signals and the bytes are those of the message as it is stored.
#[tokio::test]
async fn a_copy_is_the_message_as_it_would_be_stored() {
    let site = Site::new("same").await;
    let [one, _] = site.accounts;
    // One without a header has a line put above it.
    for text in [text("3"), "3\r\n".to_owned()] {
        let judged = site.judged(None, &text, vec![to("user01", &[one])]).await;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let delivery = Arc::new(site.delivery(None));
        let reception = Reception::new(clock, delivery, Arc::clone(&site.directory));
        let bytes = text.clone().into_bytes();
        let mail = ReceivedMail {
            envelope: envelope(bytes.len()),
            destinations: vec![Destination {
                accounts: vec![one],
                tag: None,
            }],
            received_at_unix_ms: AT,
            text: move || Cursor::new(bytes.clone()),
            session: None,
            refusals: Refusals::Made,
            may_be_stored: Box::new(|| true),
        };
        let receipt = reception
            .receive(&site.store, mail)
            .await
            .expect("received");
        let Receipt::Delivered(delivered) = receipt else {
            panic!("it has one account");
        };
        let message = site.store.message(one, delivered.place.id).await;
        let message = message.expect("read").expect("it is there");
        let read = site.store.open_account_blob(one, message.blob, Vec::new());
        let (_, stored) = read.await.expect("read");
        assert_eq!(stored, [&judged.above[..], text.as_bytes()].concat());
        let details = site.store.read(DatabaseName::Account(one), |connection| {
            let last = "SELECT details FROM messages ORDER BY id DESC LIMIT 1";
            connection.query_row(last, [], |row| row.get::<_, Vec<u8>>(0))
        });
        let said = judged.said.fields().details.to_stored().expect("written");
        assert_eq!(said, details.await.expect("read"));
        let which = WhichMessage::Place {
            mailbox: MailboxName::parse("INBOX").expect("a name"),
            uid: delivered.place.uid,
        };
        let mail = site.store.judged_messages(one, which).await.expect("read");
        let mail = mail[0].verdict.as_ref().expect("judged");
        let mail = VerdictRecord::from_bytes(mail).expect("of this build");
        let copy = &judged.verdicts[0].record;
        assert_eq!(
            (copy.score, copy.signals.len()),
            (mail.score, mail.signals.len())
        );
        for (copy, mail) in copy.signals.iter().zip(&mail.signals) {
            assert_eq!((&copy.layer, &copy.name), (&mail.layer, &mail.name));
        }
    }
}
