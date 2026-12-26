//! Who a message comes from beside those the account hears from, over real sockets,
//! with the layers in service.

use tabellarius_admin::Verdict;
use tabellarius_pim::{PimOp, Recipient};
use tabellarius_spam::{Decision, VerdictRecord, Warning};
use tabellarius_store::{MailboxFamily, MailboxName, MailboxOp, MailboxRole, WhichMessage};
use tabellarius_types::actor::Origin;

use super::*;

/// The User the mail here is for. Another one is `user01@example.org`.
const MARIE: &str = "marie.martin@example.org";
/// Of the same Hosted domain.
const PAUL: &str = "paul.bernard@example.org";
const LETTER: &str = "Dear Marie,\r\n\r\nPlease find below what we spoke of on Tuesday. Call me \
    when you have read it.\r\n\r\nKind regards,\r\nAnn\r\n";

/// A server with two Users whose names their addresses say, of whom Marie wrote to some
/// people.
async fn stage() -> (Stage, AccountId) {
    let (stage, _) = Stage::that_asks().await;
    let mut accounts = Vec::new();
    for user in [MARIE, PAUL] {
        let (user, _) = user.split_once('@').expect("an address");
        let directory = &stage.directory;
        let created =
            directory.create_account(&stage.store, system(), 0, address(user), |_, _| Ok(()));
        accounts.push(created.await.expect("created").id);
    }
    let marie = accounts[0];
    for (name, address) in [
        ("Ann Smith", "ann@supplier.example"),
        ("\u{738b}\u{5c0f}\u{660e}", "wang@customer.example"),
        (
            "\u{418}\u{432}\u{430}\u{43d} \u{41f}\u{435}\u{442}\u{440}\u{43e}\u{432}",
            "ivan@maker.example",
        ),
        ("Jo", "jo@short.example"),
    ] {
        let mut batch = Batch::new(Actor::new(Principal::Account(marie)), Origin::User, 0);
        for op in PimOp::record(Recipient::new(address, Some(name))) {
            batch.push::<PimFamily>(op);
        }
        tabellarius_pim::carry(&mut batch);
        let committed = stage
            .store
            .submit(DatabaseName::Account(marie), batch)
            .await;
        committed.expect("committed");
    }
    (stage, marie)
}

impl Stage {
    /// The verdict on the last message of `account`.
    async fn last_verdict(&self, account: AccountId) -> VerdictRecord {
        let place = self
            .store
            .read(DatabaseName::Account(account), |connection| {
                let last = "SELECT mailboxes.name, uid FROM memberships
                JOIN mailboxes ON mailboxes.id = mailbox_id ORDER BY message_id DESC LIMIT 1";
                connection.query_row(last, [], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))
            });
        let (mailbox, uid) = place.await.expect("a message");
        let mailbox = MailboxName::parse(&mailbox).expect("a name");
        let which = WhichMessage::Place { mailbox, uid };
        let found = self.store.judged_messages(account, which).await;
        let [message] = &found.expect("read")[..] else {
            panic!("one message has a place");
        };
        let verdict = message.verdict.as_ref().expect("it was judged");
        VerdictRecord::from_bytes(verdict).expect("of this build")
    }

    async fn takes(&self, at: SocketAddr, to: AccountId, from: &str, more: &str) -> VerdictRecord {
        let mut peer = Peer::greeted(at).await;
        let (_, sender) = from.rsplit_once('<').expect("an address");
        let sender = sender.trim_end_matches('>');
        let mail = format!(
            "From: {from}\r\nTo: {MARIE}\r\nDate: Fri, 25 Dec 2026 10:00:00 +0100\r\n\
             Message-ID: <1@example.net>\r\nMIME-Version: 1.0\r\nSubject: Papers\r\n\
             Content-Type: text/plain; charset=utf-8\r\n{more}"
        );
        let reply = peer.sends(sender, &[MARIE], &mail).await;
        assert!(reply.starts_with("250 "), "{from}: {reply}");
        self.last_verdict(to).await
    }
}

/// A domain that says the client sends its mail, one that says nothing, and three that say
/// it does not, one of them without being sure. The last two deny the message, which is
/// more than a missing proof.
const SENDERS: [(&str, bool); 5] = [
    ("friend.example", false),
    ("unknown.example", false),
    ("doubts.example", false),
    ("denies.example", true),
    ("watches.example", true),
];

/// Honest mail that has a sign: what it is, the name it shows, what its header has more,
/// its text, and what its reader is told beside the first contact.
type Honest = (
    &'static str,
    &'static str,
    &'static str,
    String,
    &'static [Warning],
);

fn honest_mail() -> Vec<Honest> {
    const LIST: &str = "List-Id: <team.lists.example>\r\nPrecedence: list\r\n";
    const SHOP: &str = "List-Unsubscribe: <https://lists.example/leave>\r\n";
    const KNOWN: &[Warning] = &[Warning::NameOfSomebodyKnown];
    let letter = || LETTER.to_owned();
    let link = |to: &str| format!("{LETTER}\r\nhttps://{to}/\r\n");
    vec![
        ("a stranger", "Bob Miller", "", letter(), &[]),
        ("somebody without a name", "", "", letter(), &[]),
        (
            "a colleague at a private address",
            "Paul Bernard",
            "",
            letter(),
            KNOWN,
        ),
        (
            "the User at another address",
            "Marie Martin",
            "",
            letter(),
            &[Warning::NameOfTheReader],
        ),
        (
            "a contact at a new provider, or a namesake",
            "Ann Smith",
            "",
            letter(),
            KNOWN,
        ),
        (
            "the family name first",
            "SMITH, Ann (Sales)",
            "",
            letter(),
            KNOWN,
        ),
        (
            "a name in Han",
            "\u{738b}\u{5c0f}\u{660e}",
            "",
            letter(),
            KNOWN,
        ),
        (
            "a name in Cyrillic",
            "\u{418}\u{432}\u{430}\u{43d} \u{41f}\u{435}\u{442}\u{440}\u{43e}\u{432}",
            "",
            letter(),
            KNOWN,
        ),
        ("a name of one word", "Jo", "", letter(), &[]),
        ("a list", "Ann Smith via Team", LIST, letter(), &[]),
        (
            "a list that keeps the name",
            "Ann Smith",
            LIST,
            letter(),
            KNOWN,
        ),
        ("a shop of that name", "Ann Smith", SHOP, letter(), KNOWN),
        ("a helpdesk", "Paul Bernard (Helpdesk)", "", letter(), KNOWN),
        (
            "a platform that shows who shares",
            "Ann Smith (ann@supplier.example)",
            "",
            letter(),
            &[Warning::NameOfSomebodyKnown, Warning::AddressInTheName],
        ),
        (
            "a link in another script",
            "Bob Miller",
            "",
            link("b\u{fc}cher.example"),
            &[],
        ),
        (
            "a link in Latin and Japanese",
            "Bob Miller",
            "",
            link("\u{65e5}\u{672c}abc.example"),
            &[],
        ),
        (
            "everything that may be by chance",
            "Paul Bernard (paul.bernard@example.org)",
            "",
            link("p\u{430}y.example"),
            &[
                Warning::NameOfSomebodyKnown,
                Warning::AddressInTheName,
                Warning::MixedScripts,
            ],
        ),
    ]
}

/// The rule that decides a doubt: what an ordinary message has here and the want of a
/// proof of its author do not put it in Junk together. Its reader is told what it has.
#[tokio::test]
async fn no_ordinary_message_is_in_junk_for_who_it_is_from() {
    let (stage, marie) = stage().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    for (number, (what, name, header, text, warnings)) in honest_mail().into_iter().enumerate() {
        for (domain, is_denied) in SENDERS {
            let from = format!("\"{name}\" <a{number}@{domain}>");
            let more = format!("{header}\r\n{text}");
            let verdict = stage.takes(listening.at, marie, &from, &more).await;
            let is_junk = verdict.decision == Decision::Junk;
            assert!(
                is_denied || !is_junk,
                "{what} of {domain}: {:?}",
                verdict.signals
            );
            let told = verdict.facts.warnings().iter().copied();
            let first = [Warning::FirstFromTheAddress, Warning::FirstFromTheDomain];
            let (firsts, others): (Vec<Warning>, Vec<Warning>) =
                told.partition(|it| first.contains(it));
            assert_eq!(others, warnings, "{what} of {domain}");
            let expected = match (domain, number) {
                ("friend.example", 0) => 2,
                ("friend.example", _) => 1,
                _ => 0,
            };
            assert_eq!(firsts.len(), expected, "{what} of {domain}");
        }
    }
    listening.stop().await;
    stage.close().await;
}

/// Honest domains that have something of a trusted one, which nothing proves: two names
/// look the same by chance, and a provider puts that of its customer before its own.
#[tokio::test]
async fn no_domain_alone_puts_a_message_in_junk() {
    let (stage, marie) = stage().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    for (domain, expected) in [
        ("example.com", None),
        ("example-shop.org", None),
        ("supplier-shop.example", None),
        ("xn--bcher-kva.example", None),
        ("xn--e1afmkfd.example", None),
        ("exmaple.org", Some(Warning::DomainNearlyAnother)),
        (
            "supplier.example.shop.example",
            Some(Warning::DomainBeginsWithAnother),
        ),
        ("examp1e.org", Some(Warning::DomainLooksLikeAnother)),
        ("supp1ier.example", Some(Warning::DomainLooksLikeAnother)),
    ] {
        for name in ["Bob Miller", "Ann Smith"] {
            let from = format!("{name} <bob@{domain}>");
            let verdict = stage
                .takes(listening.at, marie, &from, &format!("\r\n{LETTER}"))
                .await;
            let told = verdict.facts.warnings();
            for warning in [
                Warning::DomainNearlyAnother,
                Warning::DomainBeginsWithAnother,
                Warning::DomainLooksLikeAnother,
            ] {
                let is_told = told.contains(&warning);
                assert_eq!(is_told, expected == Some(warning), "{from}: {told:?}");
            }
            // The name and the domain of one and the same person.
            let is_imitation = (name, domain) == ("Ann Smith", "supp1ier.example");
            let is_junk = verdict.decision == Decision::Junk;
            assert_eq!(is_junk, is_imitation, "{from}: {:?}", verdict.signals);
        }
    }
    listening.stop().await;
    stage.close().await;
}

/// Given the name of a User from elsewhere, then the reader is warned; from a domain that
/// looks like that of the server, the message is in Junk. What the record and the command
/// show says nothing of those the account knows.
#[tokio::test]
async fn who_imitates_a_user_is_in_junk_and_nothing_says_whom() {
    let (stage, marie) = stage().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let text = format!("\r\n{LETTER}");
    let elsewhere = "Paul Bernard <paul@friend.example>";
    let first = stage.takes(listening.at, marie, elsewhere, &text).await;
    assert_eq!(first.decision, Decision::Inbox);
    assert!(first.author_proof.is_aligned());
    assert_eq!(
        first.facts.warnings(),
        [
            Warning::NameOfSomebodyKnown,
            Warning::FirstFromTheAddress,
            Warning::FirstFromTheDomain
        ]
    );
    // It is in the Inbox: whoever reads the next one was warned.
    let second = stage.takes(listening.at, marie, elsewhere, &text).await;
    assert_eq!(second.facts.warnings(), []);
    assert_eq!(second.score_without(&["relationship"]), second.score);

    for (from, trusted) in [
        ("Paul Bernard <paul@examp1e.org>", "example.org"),
        ("\"Smith, Ann\" <ann@supp1ier.example>", "supplier"),
    ] {
        let verdict = stage.takes(listening.at, marie, from, &text).await;
        assert_eq!(verdict.decision, Decision::Junk, "{:?}", verdict.signals);
        let told = verdict.facts.warnings();
        assert!(told.contains(&Warning::DomainLooksLikeAnother), "{told:?}");
        let of_the_layer = verdict
            .signals
            .iter()
            .filter(|it| it.layer == "relationship");
        for signal in of_the_layer {
            let shown = format!("{signal:?} {:?}", signal.detail);
            for word in [trusted, "Paul", "Bernard", "Ann", "Smith"] {
                assert!(!shown.contains(word), "{word}: {shown}");
            }
        }
        let shown = Verdict::from(Ok(verdict));
        let Verdict::Judged { warnings, .. } = shown else {
            panic!("it was judged");
        };
        assert!(
            warnings.contains(&"domain-looks-like-another".to_owned()),
            "{warnings:?}"
        );
    }
    listening.stop().await;
    stage.close().await;
}

/// Whoever empties Junk teaches no trust, nor does a harmless message that comes first.
/// The User who takes a message out of Junk does.
#[tokio::test]
async fn an_imitation_is_in_junk_until_the_user_says_otherwise() {
    let (stage, marie) = stage().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let text = format!("\r\n{LETTER}");
    let mailboxes = stage.store.mailboxes(marie).await.expect("read");
    let id = |role| {
        let mut mailboxes = mailboxes.iter();
        let found = mailboxes.find(|mailbox| mailbox.role == Some(role));
        found.expect("every account has it").id
    };
    let (inbox, junk) = (id(MailboxRole::Inbox), id(MailboxRole::Junk));
    let submit = async |op: MailboxOp| {
        let mut batch = Batch::new(Actor::new(Principal::Account(marie)), Origin::User, 0);
        let carries = tabellarius_search::is_carrier(&op);
        batch.push::<MailboxFamily>(op);
        if carries {
            tabellarius_search::carry(&mut batch, 0, Vec::new());
        }
        let committed = stage.store.submit(DatabaseName::Account(marie), batch);
        committed.await.expect("committed");
    };
    let from = "Ann Smith <ann@supp1ier.example>";
    let decision = async |from| stage.takes(listening.at, marie, from, &text).await.decision;
    assert_eq!(decision(from).await, Decision::Junk);
    submit(MailboxOp::remove_messages(junk, vec![1])).await;
    assert_eq!(decision(from).await, Decision::Junk);
    let harmless = "Accounts <ann@supp1ier.example>";
    assert_eq!(decision(harmless).await, Decision::Inbox);
    assert_eq!(decision(from).await, Decision::Junk);
    submit(MailboxOp::move_messages(junk, inbox, vec![3])).await;
    let again = stage.takes(listening.at, marie, from, &text).await;
    assert_eq!(again.decision, Decision::Inbox, "{:?}", again.signals);
    let told = again.facts.warnings();
    assert!(told.contains(&Warning::DomainLooksLikeAnother), "{told:?}");

    // The same for a name alone: once its mail was in Junk, it is not somebody who wrote.
    let elsewhere = "Paul Bernard <boss@friend.example>";
    let is_told = async || {
        let verdict = stage.takes(listening.at, marie, elsewhere, &text).await;
        assert!(verdict.author_proof.is_aligned());
        let warnings = verdict.facts.warnings();
        warnings.contains(&Warning::NameOfSomebodyKnown)
    };
    assert!(is_told().await);
    assert!(!is_told().await);
    let of_paul = stage
        .store
        .read(DatabaseName::Account(marie), |connection| {
            let last =
                "SELECT max(uid) FROM memberships JOIN mailboxes ON mailboxes.id = mailbox_id
                    WHERE role = 'inbox'";
            connection.query_row(last, [], |row| row.get::<_, u32>(0))
        });
    let last = of_paul.await.expect("read");
    submit(MailboxOp::move_messages(inbox, junk, vec![last - 1, last])).await;
    assert!(is_told().await);
    submit(MailboxOp::move_messages(inbox, junk, vec![last + 1])).await;
    submit(MailboxOp::remove_messages(junk, vec![4, 5, 6])).await;
    assert!(is_told().await);
    listening.stop().await;
    stage.close().await;
}

/// A User that is added is one whose name is known from the next message on.
#[tokio::test]
async fn the_names_are_those_of_the_directory_as_it_is() {
    let (stage, marie) = stage().await;
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let is_told = async |number: u8| {
        let from = format!("Lucie Moreau <a{number}@friend.example>");
        let verdict = stage
            .takes(listening.at, marie, &from, &format!("\r\n{LETTER}"))
            .await;
        verdict
            .facts
            .warnings()
            .contains(&Warning::NameOfSomebodyKnown)
    };
    assert!(!is_told(1).await);
    let lucie = address("lucie.moreau");
    let created = stage
        .directory
        .create_account(&stage.store, system(), 0, lucie, |_, _| Ok(()));
    created.await.expect("created");
    assert!(is_told(2).await);
    listening.stop().await;
    stage.close().await;
}
