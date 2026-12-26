//! A made sample of the Shadow mode, large enough to label for a while.

use tabellarius_delivery::{CopiedRecipient, ShadowCopy};
use tabellarius_spam::shadow::{Judged, Outcome, Verdict};
use tabellarius_spam::{Cause, Greylisting, JudgedLayer, Session, Signal};

use super::*;

/// How many messages there are, and over how many days they came.
const MESSAGES: i64 = 360;
const DAYS: i64 = 20;
const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

/// A name, an address, a subject and the first words of a kind of message.
struct Kind {
    is_spam: bool,
    name: &'static str,
    address: &'static str,
    subject: &'static str,
    words: &'static str,
    file: Option<&'static str>,
}

const KINDS: &[Kind] = &[
    Kind {
        is_spam: true,
        name: "Prize Desk",
        address: "winner@prizes.example",
        subject: "You have been selected: claim your reward before midnight",
        words: "Congratulations! Your address was drawn in our monthly raffle. Confirm your \
                details within 24 hours to receive your voucher.",
        file: None,
    },
    Kind {
        is_spam: false,
        name: "Ada Example",
        address: "ada@family.example",
        subject: "Photos from Sunday",
        words: "Hello, here are the pictures of the walk by the lake. The one with the ducks is \
                my favourite. See you next week!",
        file: Some("lake.jpg"),
    },
    Kind {
        is_spam: false,
        name: "City Library",
        address: "notices@library.example.org",
        subject: "Two books are due on Friday",
        words: "The following items are due soon: \"A Field Guide to Mosses\" and \"The Long \
                Road\". You can renew them online or at the desk.",
        file: None,
    },
    Kind {
        is_spam: true,
        name: "Account Security Department of Your Bank International",
        address: "no-reply@secure-login-verification-department.example.net",
        subject: "Urgent: unusual sign-in detected, your account will be suspended",
        words: "We noticed a sign-in from a new device. Verify your identity now, or access to \
                your account will be limited.",
        file: Some("statement-2026-12.html"),
    },
    Kind {
        is_spam: false,
        name: "Build Server",
        address: "ci@build.example.com",
        subject: "[nightly] All 1,204 checks passed",
        words: "Run 5531 finished in 41 minutes. No regression was found. The full log is kept \
                for 30 days.",
        file: None,
    },
    Kind {
        is_spam: false,
        name: "",
        address: "billing@hosting.example",
        subject: "Invoice 2026-1187",
        words: "Please find your invoice for December attached. The amount is taken from your \
                account on the 5th. No action is needed.",
        file: Some("invoice-2026-1187.pdf"),
    },
    Kind {
        is_spam: true,
        name: "Marketing",
        address: "offers@bulk.example",
        subject: "",
        words: "Last chance: 80% off everything. Unsubscribe is not possible at the moment.",
        file: None,
    },
    Kind {
        is_spam: false,
        name: "Neighbourhood Newsletter",
        address: "news@neighbours.example.org",
        subject: "Winter market, road works and a lost cat",
        words: "In this issue: the winter market opens on Saturday, Mill Street is closed until \
                the 20th, and Whiskers is still missing.",
        file: None,
    },
];

/// The message number `number` of the sample: a page of HTML, with a picture from
/// a host that nobody may ask for it.
fn text_of(kind: &Kind, number: i64) -> String {
    let Kind {
        name,
        address,
        subject,
        words,
        file,
        ..
    } = kind;
    let more = "<p>The rest of the message is here to give it some length, as messages have. \
                It says nothing else.</p>"
        .repeat(usize::try_from(number % 7).expect("small"));
    let page = format!(
        "<html><body style=\"font-family: sans-serif\"><h2 style=\"color: #7a1b14\">{subject}</h2>\
         <p>{words}</p>{more}<p>Message number {number}.</p>\
         <p><a href=\"https://www.elsewhere.example/\">Open in a browser</a></p>\
         <img src=\"https://tracker.elsewhere.example/{number}.png\" alt=\"\">\
         </body></html>\r\n"
    );
    let from = if name.is_empty() {
        (*address).to_owned()
    } else {
        format!("\"{name}\" <{address}>")
    };
    let file = file.map_or_else(String::new, |file| {
        format!(
            "--part\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"{file}\"\r\n\r\nA file.\r\n"
        )
    });
    format!(
        "From: {from}\r\nTo: user01@example.org\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=part\r\n\r\n\
         --part\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{page}{file}--part--\r\n"
    )
}

/// What the filter decided: it is wrong now and then, both ways.
fn verdict_of(kind: &Kind, number: i64) -> Verdict {
    let is_wrong = number % 41 == 7;
    let is_caught = kind.is_spam != is_wrong;
    let outcome = match (is_caught, number % 5) {
        (true, 0) => Outcome::Refused,
        (true, _) => Outcome::Filed(Decision::Junk),
        (false, _) => Outcome::Filed(Decision::Inbox),
    };
    let signal = |layer: &str, name: &str, score, detail: Option<&str>| Signal {
        layer: layer.to_owned(),
        name: name.to_owned(),
        score: Score::hundredths(score),
        detail: detail.map(str::to_owned),
        is_decisive: false,
    };
    let signals = if is_caught {
        vec![
            signal(
                "reputation",
                "listed",
                450,
                Some("client address on a blocklist"),
            ),
            signal(
                "content",
                "urgent_words",
                275,
                Some("\"within 24 hours\", \"verify\""),
            ),
            signal("authentication", "spf_softfail", 80, None),
        ]
    } else {
        vec![signal(
            "authentication",
            "dkim_pass",
            -120,
            Some(kind.address),
        )]
    };
    let points_of = |layer: Option<&str>| {
        let of_it = signals.iter();
        let of_it = of_it.filter(|signal| layer.is_none_or(|layer| signal.layer == layer));
        Score::hundredths(of_it.map(|signal| signal.score.in_hundredths()).sum())
    };
    let layer = |name: &str, cause: Option<Cause>| JudgedLayer {
        name: name.to_owned(),
        not_evaluated: cause.map(|cause| cause.name().to_owned()),
        score: points_of(Some(name)),
    };
    Verdict {
        recipients: vec!["user01@example.org".to_owned()],
        outcome,
        record: VerdictRecord {
            score: points_of(None),
            decision: if is_caught {
                Decision::Junk
            } else {
                Decision::Inbox
            },
            layers: vec![
                layer("authentication", None),
                layer("content", None),
                layer("reputation", (number % 9 == 0).then_some(Cause::Late)),
            ],
            signals,
            ..plain_record()
        },
    }
}

/// What the server writes above `text` when a copy of it comes, and what is read of
/// both.
async fn received(
    delivery: &Delivery,
    store: &Store,
    text: &str,
    at: i64,
) -> (Vec<u8>, MessageMetadata) {
    let bytes = text.as_bytes().to_vec();
    let copy = ShadowCopy {
        client: OriginalClient::default(),
        sender: None,
        smtputf8: false,
        recipients: vec![CopiedRecipient {
            address: "user01@example.org".to_owned(),
            tag: None,
            accounts: Vec::new(),
            is_exempt: false,
        }],
        received: ["from a", "by b", "today"].map(str::to_owned).into(),
        received_at_unix_ms: at,
        size: bytes.len() as u64,
        text: move || Cursor::new(bytes),
        session: Session {
            mail_host: DomainName::parse(MAIL_HOST).expect("a name"),
            tls_version: None,
            sender_check: None,
            client_check: None,
            talked_early: false,
            greylisting: Greylisting::default(),
        },
    };
    let judged = delivery.judge_copy(store, copy).await.expect("judged");
    (judged.above, judged.said)
}

/// Keeps the messages in the sample of `store`, the last of them at `now`.
pub(super) async fn make(store: &Store, now: i64) {
    let first = now - DAYS * DAY_MS;
    let actor = Actor::new(Principal::System);
    let begun = shadow::begin(store, actor, Origin::System, first);
    begun.await.expect("begun");
    let delivery = Delivery::new(Arc::new(SystemClock));
    for number in 0..MESSAGES {
        // A step that shares no divisor with the kinds, so that they alternate as
        // mail does.
        let at = usize::try_from(number * 11 % 8).expect("small");
        let kind = &KINDS[at];
        let text = text_of(kind, number);
        let at_unix_ms = first + number * DAYS * DAY_MS / (MESSAGES - 1);
        let (above, said) = received(&delivery, store, &text, at_unix_ms).await;
        let bytes = [&above[..], text.as_bytes()].concat();
        let copy = Judged {
            at_unix_ms,
            size: bytes.len() as u64,
            server_version: "0.1.0",
            sender: Some(if kind.is_spam {
                "bounces@mailer.example.net"
            } else {
                kind.address
            }),
            client: None,
            findings: &ServerFindings::default(),
            refusal: None,
            withheld: Vec::new(),
            verdicts: vec![verdict_of(kind, number)],
            said: &said,
        };
        let kept = shadow::keep(store, copy, Cursor::new(bytes)).await;
        assert!(matches!(kept, Ok(Kept::InTheSample(_))), "{number}");
    }
}
