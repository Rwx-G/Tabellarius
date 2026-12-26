//! The copies of the Shadow mode: who may bring one, and that none is
//! delivered.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of the session use the rest")]
mod scratch;
#[expect(dead_code, reason = "the tests of the session use the rest")]
mod support;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use scratch::Scratch;
use support::{Heard, PEER, RELAY, Stage, account, timed};
use tabellarius_smtp::{CopiedRecipient, CopyOutcome, Event};
use tabellarius_spam::ClientCheck;
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::limits::{
    SMTP_GUESSES_MAX, SMTP_RECIPIENTS_MAX, SMTP_RECIPIENTS_REFUSED_MAX,
};
use tabellarius_types::peer::SendingClient;
use tabellarius_types::shadow::COPY_SUFFIX;

const HELLO: &str = "EHLO relay.example.net\r\nXFORWARD ADDR=198.51.100.7 HELO=client.example\r\n";

async fn relay_says(stage: &Stage, stream: &str) -> Heard {
    stage.hear_from(RELAY, &[stream.as_bytes()], false).await
}

/// The commands of a message for `recipients`.
fn message(recipients: &[&str]) -> String {
    let named = recipients.iter().map(|to| format!("RCPT TO:<{to}>\r\n"));
    let named: String = named.collect();
    format!("MAIL FROM:<sender@example.net>\r\n{named}DATA\r\nSubject: a\r\n\r\nb\r\n.\r\n")
}

fn marked(address: &str) -> String {
    format!("{address}{COPY_SUFFIX}")
}

fn copied(address: &str, accounts: &[u64]) -> CopiedRecipient {
    CopiedRecipient {
        address: address.to_owned(),
        tag: None,
        accounts: accounts.iter().copied().map(account).collect(),
        is_exempt: false,
    }
}

/// The live server has more domains than this one, and accounts it does not.
#[tokio::test]
async fn a_copy_is_taken_whatever_its_recipients_are_and_nothing_of_it_is_delivered() {
    let scratch = Scratch::open("copies").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let all = [
        (copied("user01@example.org", &[1]), false),
        (copied("team@example.org", &[1, 2]), false),
        (copied("nobody@example.org", &[]), false),
        (copied("closed@example.org", &[]), false),
        (copied("someone@elsewhere.example", &[]), false),
        (
            CopiedRecipient {
                tag: Some("Shop".to_owned()),
                ..copied("user01+Shop@example.org", &[1])
            },
            false,
        ),
        (copied("abuse@example.org", &[]), true),
    ];
    let all = all.map(|(recipient, is_exempt)| CopiedRecipient {
        is_exempt,
        ..recipient
    });
    let named: Vec<_> = all.iter().map(|one| marked(&one.address)).collect();
    let named: Vec<_> = named.iter().map(String::as_str).collect();
    let heard = relay_says(&stage, &format!("{HELLO}{}", message(&named))).await;
    assert_eq!(heard.delivered, []);
    assert_eq!(heard.events, [], "it counts as no mail does");
    let [copy] = &heard.judged[..] else {
        panic!("{heard:?}");
    };
    assert_eq!(copy.recipients, all);
    assert_eq!(copy.sender.as_deref(), Some("sender@example.net"));
    assert_eq!(copy.text, b"Subject: a\r\n\r\nb\r\n");
    assert_eq!(copy.peer.address(), RELAY);
    let client = SendingClient::Relayed {
        address: "198.51.100.7".parse().expect("an address"),
        helo: Some("client.example"),
    };
    assert_eq!(copy.peer.sending_client(), client);
    let last = heard.lines.last().expect("a reply");
    assert_eq!(last, "250 2.0.0 Copy <id> judged, and not delivered");
}

/// The mark makes a copy, and the relay does not: the same one brings mail.
#[tokio::test]
async fn mail_from_the_same_relay_is_delivered() {
    let scratch = Scratch::open("copies-mail").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let (copy, mail) = (marked("user01@example.org"), "user01@example.org");
    let stream = [&copy, mail, &copy, mail].map(|to| message(&[to])).concat();
    let heard = relay_says(&stage, &format!("{HELLO}{stream}")).await;
    assert_eq!((heard.judged.len(), heard.delivered.len()), (2, 2));
    assert_eq!(heard.events, [Event::MessageStored; 2]);
    for message in &heard.delivered {
        assert_eq!(message.envelope.recipients[0].address, mail);
    }
}

/// Neither is delivered nor judged for the recipients of the other.
#[tokio::test]
async fn a_transaction_is_of_copies_or_of_mail() {
    let scratch = Scratch::open("copies-mixed").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let (copy, mail) = (marked("user01@example.org"), "user02@example.org");
    for (first, second, judged) in [(&*copy, mail, 1), (mail, &*copy, 0)] {
        let stream = format!("{HELLO}{}", message(&[first, second]));
        let heard = relay_says(&stage, &stream).await;
        assert_eq!(heard.codes()[4..6], ["250 2.1.5", "452 4.5.3"], "{first}");
        let taken = (heard.judged.len(), heard.delivered.len());
        assert_eq!(taken, (judged, 1 - judged), "{first}");
        let recipients = heard.judged.iter().map(|copy| copy.recipients.len());
        let of_mail = heard.delivered.iter();
        let of_mail = of_mail.map(|message| message.envelope.recipients.len());
        assert_eq!(recipients.chain(of_mail).collect::<Vec<_>>(), [1]);
    }
}

#[tokio::test]
async fn nobody_but_the_source_brings_a_copy_and_only_while_the_mode_is_on() {
    let scratch = Scratch::open("copies-refused").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let stream = format!("EHLO a\r\n{}", message(&[&marked("user01@example.org")]));
    let other: IpAddr = "192.0.2.26".parse().expect("an address");
    for (source, peer) in [
        (Some(RELAY), PEER),
        (Some(RELAY), other),
        (None, RELAY),
        (Some(other), RELAY),
        // It is no Trusted relay.
        (Some(PEER), PEER),
    ] {
        *stage.site.copies_from.lock().unwrap() = source;
        let heard = stage.hear_from(peer, &[stream.as_bytes()], false).await;
        assert_eq!(heard.codes()[3], "550 5.7.1", "{source:?} {peer}");
        assert_eq!((heard.judged, heard.delivered), (vec![], vec![]));
        assert!(heard.events.contains(&Event::CopyRefused), "{peer}");
    }
}

/// The mode is turned off between two messages of one session.
#[tokio::test]
async fn a_session_that_is_open_brings_no_copy_once_the_mode_is_off() {
    let scratch = Scratch::open("copies-off").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let site = Arc::clone(&stage.site);
    stage.resolve_with(move |_, _| {
        // The first copy is taken by then.
        *site.copies_from.lock().unwrap() = None;
        support::found(&[1], tabellarius_directory::AccountState::Active, None)
    });
    let copy = message(&[&marked("user01@example.org")]);
    let heard = relay_says(&stage, &format!("{HELLO}{copy}{copy}")).await;
    assert_eq!(heard.judged.len(), 1);
    let refused = heard
        .codes()
        .iter()
        .filter(|code| *code == "550 5.7.1")
        .count();
    assert_eq!(refused, 1, "{heard:?}");
}

/// The other server has it already: it hears that nobody judged it, and nothing
/// of the counters of mail says so.
#[tokio::test]
async fn a_copy_nobody_judges_is_put_off() {
    let scratch = Scratch::open("copies-put-off").await;
    let stage = Stage::new(scratch.store.spool().clone());
    *stage.delivery.copy_outcome.lock().unwrap() = CopyOutcome::NotJudged;
    let copy = message(&[&marked("user01@example.org")]);
    let mail = message(&["user01@example.org"]);
    let heard = relay_says(&stage, &format!("{HELLO}{copy}{mail}")).await;
    let codes = heard.codes();
    assert_eq!(codes[6], "451 4.3.0", "{codes:?}");
    assert_eq!(heard.events, [Event::CopyNotJudged, Event::MessageStored]);
    // So it is for one whose text is refused.
    let malformed = copy.replace("Subject: a\r\n", "Subject: a\n");
    let heard = relay_says(&stage, &format!("{HELLO}{malformed}")).await;
    assert_eq!(heard.events, [Event::CopyNotJudged, Event::InvalidFraming]);
}

/// Everybody's mail comes through the relay, to addresses this server does not
/// have: none of it counts as a guess, waits or closes the session.
#[tokio::test(start_paused = true)]
async fn the_unknown_recipients_of_copies_cost_the_relay_nothing() {
    let scratch = Scratch::open("copies-guesses").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let copy = message(&[&marked("nobody@example.org")]);
    let many = 2 * SMTP_GUESSES_MAX.max(SMTP_RECIPIENTS_REFUSED_MAX);
    let stream = format!("{HELLO}{}QUIT\r\n", copy.repeat(many));
    let (heard, given) = timed(&stage, relay_says(&stage, &stream)).await;
    assert_eq!(heard.judged.len(), many);
    assert_eq!(given, Duration::ZERO);
    assert_eq!(stage.server.guesses.counted(), 0);
}

/// The client is looked up for the verdict, and nobody waits for the answer.
#[tokio::test(start_paused = true)]
async fn a_copy_does_not_wait_for_what_is_known_of_its_client() {
    let scratch = Scratch::open("copies-client").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let list = Service::named("spamhaus-zen").expect("in the catalog");
    let long = Duration::from_secs(60);
    stage.check_clients_with(move || ClientCheck::scripted(list, true, long, true));
    let copy = message(&[&marked("user01@example.org"), &marked("user02@example.org")]);
    let (heard, given) = timed(&stage, relay_says(&stage, &format!("{HELLO}{copy}"))).await;
    assert_eq!((heard.judged.len(), given), (1, Duration::ZERO));
    let asked = stage.site.looked_up.lock().unwrap();
    assert_eq!(asked.len(), 1, "once for the message");
}

#[tokio::test]
async fn a_copy_has_as_many_recipients_as_a_message() {
    let scratch = Scratch::open("copies-many").await;
    let stage = Stage::new(scratch.store.spool().clone());
    let to = marked("user01@example.org");
    let heard = relay_says(
        &stage,
        &format!("{HELLO}{}", message(&vec![&*to; SMTP_RECIPIENTS_MAX + 1])),
    )
    .await;
    assert_eq!(heard.judged[0].recipients.len(), SMTP_RECIPIENTS_MAX);
    let deferred = heard
        .codes()
        .iter()
        .filter(|code| *code == "452 4.5.3")
        .count();
    assert_eq!(deferred, 1);
}
