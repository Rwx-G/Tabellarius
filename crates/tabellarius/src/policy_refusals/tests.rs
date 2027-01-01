use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::time::Duration;

use tabellarius_queue::{
    Answer, AnsweredCommand, AttemptResult, EnhancedCode, Envelope, Findings, Outbound,
    OutboundMessage, OutboundRecipient, Recipient, Reply, Route, Source, TlsRequirement, submit,
};
use tabellarius_store::DatabaseName;
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::id::{AllocatedId, SendingIdentityId};
use tabellarius_types::limits::{ALERTS_OPEN_MAX, POLICY_FAILURE_DOMAINS_TOLD};
use tabellarius_types::peer::OriginalClient;
use tabellarius_types::sending::SendingIdentityType;

use super::*;
use crate::sending_tests::{SHOP, Site};

const AT: i64 = 1_796_515_200_000;

fn shop() -> SendingIdentityId {
    SendingIdentityId::from_allocated(NonZeroU64::MIN)
}

/// Has a receiver refuse a message of the shop for `address` at `at`, for its
/// policy.
pub(crate) async fn refused(store: &Store, address: &str, at: i64) {
    refused_with(store, address, 26, at).await;
}

/// [`refused`], with the code 5.7.`detail`.
async fn refused_with(store: &Store, address: &str, detail: u16, at: i64) {
    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let message = OutboundMessage {
        source: Source::Identity(shop()),
        kind: SendingIdentityType::Transactional,
        envelope: Envelope {
            peer: client,
            hello: String::new(),
            client: OriginalClient::default(),
            received_id: String::new(),
            received: vec!["by mail.example.com".to_owned()],
            size: 1,
            sender: Some("shop@example.org".to_owned()),
            smtputf8: false,
            returned: None,
            id: None,
            recipients: Vec::new(),
        },
        recipients: vec![OutboundRecipient {
            recipient: Recipient {
                address: address.to_owned(),
                notify: None,
                original: None,
            },
            route: Route::External,
        }],
        findings: Findings::default(),
        tls: TlsRequirement::Opportunistic,
        submitted_at_unix_ms: at,
        expires_at_unix_ms: i64::MAX,
        body: || Cursor::new(b"x"),
    };
    let queued = submit(store, Actor::new(Principal::System), message, |_, batch| {
        store.submit(DatabaseName::Queue, batch)
    });
    queued.await.expect("queued");
    let outbound = Outbound::new(Arc::new(ManualClock::new(at)));
    let claim = outbound.claim(store, at, &BTreeSet::new()).await;
    let claim = claim.expect("read").expect("it is due");
    let answer = Answer::from(Reply {
        host: "mx.example.net".into(),
        command: AnsweredCommand::EndOfData,
        code: 550,
        enhanced: Some(EnhancedCode {
            class: 5,
            subject: 7,
            detail,
        }),
        text: "a text of the receiver".to_owned(),
        remote_id: None,
    });
    let results = vec![(claim.recipients[0].delivery, AttemptResult::Refused(answer))];
    let finished = outbound.finish(store, &claim, at, results).await;
    finished.expect("committed");
}

/// An application that writes to many domains has others refuse at each look.
#[tokio::test]
async fn an_alert_is_worded_again_twice_an_hour_at_most_whatever_changes() {
    let site = Site::new("policy-rotating");
    let server = site.first_start().await;
    server.create_shop().await;
    let (store, identities) = (&server.store, &server.identities);
    let alerts = Alerts::load(store, Arc::new(ManualClock::new(AT))).await;
    let alerts = Arc::new(alerts.expect("loaded"));
    let (recorder, recorded_in) = (Arc::clone(&alerts), Arc::clone(store));
    let recording = tokio::spawn(async move { recorder.record(recorded_in).await });
    let key = AlertKey::sending_policy(shop());
    let pause = milliseconds(POLICY_FAILURE_CHECK_INTERVAL);
    let looks_an_hour = milliseconds(POLICY_FAILURE_TOLD_INTERVAL) / pause;
    let domains = POLICY_FAILURE_DOMAINS_TOLD + 2;
    let (mut all_told, mut at) = (AllTold::new(), AT);
    // With one code, then with three that take turns.
    for (details, wordings_an_hour) in [(&[26][..], 1), (&[26, 1, 27], 2)] {
        let mut worded = Vec::new();
        for look in 0..2 * looks_an_hour {
            let number = usize::try_from(look).expect("small");
            let address = format!("user01@d{}.example", number % domains);
            refused_with(store, &address, details[number % details.len()], at).await;
            let checked = check(store, at, identities, &alerts, &mut all_told).await;
            checked.expect("read");
            if alerts.has_waiting(&key) {
                worded.push(look);
            }
            while alerts.has_waiting(&key) {
                sleep(Duration::from_millis(1)).await;
            }
            at += pause;
        }
        // At once each time.
        let expected = (0..2)
            .flat_map(|hour| (0..wordings_an_hour).map(move |nth| hour * looks_an_hour + nth));
        assert_eq!(worded, expected.collect::<Vec<_>>(), "{details:?}");
    }
    recording.abort();
    let _ = recording.await;
    drop(alerts);
    server.stop().await;
}

/// It is not taken for told.
#[tokio::test]
async fn an_alert_there_was_no_room_for_is_raised_again() {
    let site = Site::new("policy-no-room");
    let server = site.first_start().await;
    server.create_shop().await;
    let (store, identities) = (&server.store, &server.identities);
    refused(store, "user01@a.example", AT).await;
    let alerts = Alerts::load(store, Arc::new(ManualClock::new(AT))).await;
    let alerts = Arc::new(alerts.expect("loaded"));
    let other = |number: usize| Alert::UnusableBlocklistCode {
        list: format!("list{number}.example"),
        code: Ipv4Addr::new(127, 255, 255, 254),
        refusal: None,
    };
    (0..ALERTS_OPEN_MAX).for_each(|number| alerts.raise(other(number)));
    let (recorder, recorded_in) = (Arc::clone(&alerts), Arc::clone(store));
    let recording = tokio::spawn(async move { recorder.record(recorded_in).await });
    while (0..ALERTS_OPEN_MAX).any(|number| alerts.has_waiting(&other(number).key())) {
        sleep(Duration::from_millis(1)).await;
    }
    let mut all_told = AllTold::new();
    for is_there in [false, true] {
        let checked = check(store, AT, identities, &alerts, &mut all_told).await;
        checked.expect("read");
        let open = alerts.open(AlertKind::SendingPolicy);
        assert_eq!(open.len(), usize::from(is_there));
        alerts.clear(&other(0).key());
    }
    recording.abort();
    let _ = recording.await;
    drop(alerts);
    server.stop().await;
}

#[tokio::test]
async fn an_identity_has_one_alert_while_a_policy_refused_its_mail_in_the_last_day() {
    let site = Site::new("policy-refusals");
    let server = site.first_start().await;
    server.create_shop().await;
    let (store, identities) = (&server.store, &server.identities);
    let clock = Arc::new(ManualClock::new(AT));
    let alerts = Alerts::load(store, clock).await.expect("loaded");
    let alerts = Arc::new(alerts);
    let (recorder, recorded_in) = (Arc::clone(&alerts), Arc::clone(store));
    let recording = tokio::spawn(async move { recorder.record(recorded_in).await });
    let all_told = tokio::sync::Mutex::new(AllTold::new());
    let look = async |now: i64| {
        let mut all_told = all_told.lock().await;
        let checked = check(store, now, identities, &alerts, &mut all_told).await;
        checked.expect("read");
        alerts.open(AlertKind::SendingPolicy)
    };
    // What the Administrator reads, once it is there.
    let text_with = async |words: &str| {
        let shown = async {
            loop {
                let listing = tabellarius_alert::list(store).await.expect("read");
                let texts = listing.alerts.into_iter().map(|alert| alert.text);
                if let Some(text) = { texts }.find(|text| text.contains(words)) {
                    return text;
                }
                sleep(Duration::from_millis(1)).await;
            }
        };
        let shown = tokio::time::timeout(Duration::from_secs(60), shown).await;
        shown.unwrap_or_else(|_| panic!("no alert with {words}"))
    };
    assert_eq!(look(AT).await, []);

    refused(store, "user01@a.example", AT).await;
    let open = [AlertKey::sending_policy(shop())];
    assert_eq!(look(AT).await, open);
    let text = text_with("recipients: 1,").await;
    for told in [SHOP, "5.7.26", "a.example", "24 hours"] {
        assert!(text.contains(told), "{told}: {text}");
    }
    for private in ["user01", "text of the receiver", "mx.example.net"] {
        assert!(!text.contains(private), "{private}: {text}");
    }
    refused(store, "user02@b.example", AT + 1).await;
    refused(store, "user03@b.example", AT + 2).await;
    let hour = milliseconds(POLICY_FAILURE_TOLD_INTERVAL);
    for (at, is_worded_again) in [(AT + 2, false), (AT + hour - 1, false), (AT + hour, true)] {
        assert_eq!(look(at).await, open);
        assert_eq!(alerts.has_waiting(&open[0]), is_worded_again, "{at}");
    }
    let text = text_with("recipients: 3,").await;
    assert!(text.ends_with("b.example, a.example"), "{text}");

    let day = milliseconds(POLICY_FAILURE_ALERT_SPAN);
    assert_eq!(look(AT + 2 + day).await, open);
    assert_eq!(look(AT + 3 + day).await, []);

    // Nobody can do anything for one that is gone.
    assert_eq!(look(AT + 1).await, open);
    server.delete().await;
    assert_eq!(look(AT + 1).await, []);

    recording.abort();
    let _ = recording.await;
    drop(alerts);
    server.stop().await;
}
