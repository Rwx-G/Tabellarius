use std::num::NonZeroU64;

use tabellarius_spam::{
    AuthorProof, Decision, Facts, NotLookedAt, PictureWithoutHash, Score, Thresholds, Warning,
};
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::limits::{
    ADMIN_REPLY_MAX_BYTES, AUTHENTICATION_PROPERTIES_MAX, AUTHENTICATION_RESULTS_MAX,
    INBOUND_ADDRESS_MAX_BYTES, MAILBOX_NAME_MAX_BYTES, REJECTION_DETAILS_MAX_BYTES,
    REJECTIONS_PER_PAGE, SPAM_LAYER_NAME_MAX_BYTES, SPAM_LAYERS_MAX, SPAM_RECORD_MAX_BYTES,
    SPAM_SIGNAL_DETAIL_MAX_BYTES, SPAM_SIGNALS_PER_LAYER_MAX, SPAM_TEXT_HASH_BYTES, SPAM_TEXTS_MAX,
    SPAM_TOKENS_MAX_BYTES, SPAM_VOTED_TEXTS_MAX, VERDICTS_SHOWN_MAX,
};

use super::*;

/// No text of a record has a control character: a quote is what grows most.
fn quotes(count: usize) -> String {
    "\"".repeat(count)
}

/// The signals that take the most bytes in JSON for so many bytes of a record:
/// many small ones, or some with long texts.
fn signals(room: usize) -> [Vec<SignalView>; 2] {
    let signal = |detail: usize| SignalView {
        layer: "a".to_owned(),
        name: quotes(1),
        score: i32::MIN,
        detail: Some(quotes(detail)),
        decisive: false,
    };
    // The lengths, the marks and the score, which has 5 bytes at that size.
    let taken = |detail: usize| 1 + 1 + 1 + 1 + 5 + 1 + 1 + detail + 1;
    let of = |detail| {
        let most = SPAM_LAYERS_MAX * SPAM_SIGNALS_PER_LAYER_MAX;
        vec![signal(detail); (room / taken(detail) + 1).min(most)]
    };
    [of(0), of(SPAM_SIGNAL_DETAIL_MAX_BYTES)]
}

/// As many results as there may be, of properties too short to count.
fn authentication() -> Vec<MethodView> {
    let result = MethodView {
        method: quotes(1),
        result: quotes(1),
        properties: vec![(quotes(1), quotes(1)); AUTHENTICATION_PROPERTIES_MAX],
    };
    vec![result; AUTHENTICATION_RESULTS_MAX]
}

fn assert_fits(reply: &impl Serialize) {
    let size = serde_json::to_vec(reply).expect("written").len();
    assert!(size <= ADMIN_REPLY_MAX_BYTES, "{size}");
}

#[test]
fn the_largest_answers_are_within_what_a_command_reads() {
    for signals in signals(SPAM_RECORD_MAX_BYTES) {
        let layer = JudgedLayerView {
            name: "a".repeat(SPAM_LAYER_NAME_MAX_BYTES),
            not_evaluated: Some("unavailable".to_owned()),
        };
        let place = MessagePlace {
            mailbox: quotes(MAILBOX_NAME_MAX_BYTES),
            uid: u32::MAX,
        };
        let message = VerdictView {
            received_at_unix_ms: i64::MIN,
            places: vec![place; VERDICT_PLACES_SHOWN_MAX],
            places_left_out: usize::MAX,
            verdict: Verdict::Judged {
                score: i32::MIN,
                junk_threshold: i32::MIN,
                refusal_threshold: i32::MIN,
                decision: "inbox".to_owned(),
                withheld: Some(WithheldRefusal {
                    reason: "a".repeat(SPAM_LAYER_NAME_MAX_BYTES),
                    for_the_score: false,
                    protected: false,
                }),
                withheld_deferral: false,
                protected: false,
                author: Some("a".repeat(SPAM_LAYER_NAME_MAX_BYTES)),
                warnings: Warning::ALL.iter().map(|it| it.code().to_owned()).collect(),
                pictures_without_hash: PictureWithoutHash::ALL
                    .iter()
                    .map(|kind| (kind.code().to_owned(), u32::MAX))
                    .collect(),
                not_looked_at: NotLookedAt::ALL
                    .iter()
                    .map(|cause| cause.code().to_owned())
                    .collect(),
                facts_left_out: u32::MAX,
                // The protection is named beside them when it could not tell.
                layers: vec![layer; SPAM_LAYERS_MAX + 1],
                signals,
                signals_left_out: u32::MAX,
                authentication: authentication(),
                text_hash: Some("A".repeat(2 + 2 * SPAM_TEXT_HASH_BYTES)),
            },
        };
        assert_fits(&VerdictList {
            address: AddressView {
                address: "a".repeat(INBOUND_ADDRESS_MAX_BYTES),
                unicode: None,
            },
            messages: vec![message; VERDICTS_SHOWN_MAX],
            are_others: false,
        });
    }
    let text = SpamTextView {
        hash: "A".repeat(2 + 2 * SPAM_TEXT_HASH_BYTES),
        added_at_unix_ms: i64::MIN,
        is_by_users: false,
    };
    assert_fits(&SpamTextList {
        texts: vec![text; SPAM_TEXTS_MAX as usize + SPAM_VOTED_TEXTS_MAX],
    });
    for signals in signals(REJECTION_DETAILS_MAX_BYTES) {
        let row = RejectionView {
            at_unix_ms: i64::MIN,
            reason: "a".repeat(SPAM_LAYER_NAME_MAX_BYTES),
            count: u64::MAX,
            what: RejectionWhat::One {
                client: Some("a".repeat(SPAM_LAYER_NAME_MAX_BYTES)),
                sender: Some(quotes(INBOUND_ADDRESS_MAX_BYTES)),
                recipients: vec![quotes(1); REJECTION_DETAILS_MAX_BYTES / 2 / 2],
                recipients_left_out: u32::MAX,
                score: i32::MIN,
                signals,
                signals_left_out: u32::MAX,
            },
        };
        assert_fits(&RejectionList {
            rejections: vec![row; REJECTIONS_PER_PAGE],
            next: Some(format!("{}.{}", i64::MIN, i64::MIN)),
        });
    }
}

/// Whoever sends a message can send others with its identifier after it.
#[test]
fn a_message_that_others_cover_is_told_of() {
    let shown = |count: usize| {
        let message = |at| JudgedMessage {
            id: MessageId::from_allocated(NonZeroU64::MIN),
            received_at_unix_ms: at as i64,
            places: Vec::new(),
            verdict: None,
        };
        let address = AddressView {
            address: "user01@example.org".to_owned(),
            unicode: None,
        };
        let list = listed(address, (0..count).rev().map(message).collect());
        let latest = list.messages.first().expect("one").received_at_unix_ms;
        assert_eq!(latest, count as i64 - 1);
        (list.messages.len(), list.are_others)
    };
    assert_eq!(shown(1), (1, false));
    assert_eq!(shown(VERDICTS_SHOWN_MAX), (VERDICTS_SHOWN_MAX, false));
    assert_eq!(shown(VERDICTS_SHOWN_MAX + 1), (VERDICTS_SHOWN_MAX, true));
}

#[test]
fn a_message_id_is_looked_for_without_its_brackets() {
    let id = |text: &str| which(MessageName::MessageId(text.to_owned())).ok();
    for text in ["<a@example.org>", "a@example.org", " <a@example.org> "] {
        assert!(id(text) == Some(WhichMessage::Identifier("a@example.org".to_owned())));
    }
    for text in ["", "<>", " "] {
        assert!(id(text).is_none(), "{text}");
    }
}

#[test]
fn a_record_of_a_later_version_says_so() {
    let verdict = Verdict::from(VerdictRecord::from_bytes(&[u8::MAX, 1]));
    let Verdict::Unreadable { why } = verdict else {
        panic!("{verdict:?}");
    };
    assert!(why.contains("a later version"), "{why}");
}

#[test]
fn what_was_not_looked_at_is_told() {
    let facts = Facts::new()
        .pictures_without_hash(PictureWithoutHash::TooMany, 2)
        .not_looked_at(NotLookedAt::LaterFrames)
        .token(&"t".repeat(SPAM_TOKENS_MAX_BYTES));
    let record = VerdictRecord {
        score: Score::ZERO,
        thresholds: Thresholds::default(),
        decision: Decision::Inbox,
        withheld: None,
        is_protected: false,
        layers: Vec::new(),
        signals: Vec::new(),
        signals_left_out: 0,
        withheld_deferral: false,
        authentication: Vec::new(),
        standing: None,
        facts,
        author_proof: AuthorProof::Undetermined,
    };
    let verdict = Verdict::from(Ok(record));
    let Verdict::Judged {
        pictures_without_hash,
        not_looked_at,
        facts_left_out,
        ..
    } = verdict
    else {
        panic!("{verdict:?}");
    };
    assert_eq!(pictures_without_hash, [("too_many".to_owned(), 2)]);
    assert_eq!(not_looked_at, ["later_frames"]);
    assert_eq!(facts_left_out, 1);
}

#[test]
fn a_signal_keeps_its_score() {
    let signal = Signal {
        layer: "links".to_owned(),
        name: "shortened".to_owned(),
        score: Score::hundredths(-150),
        detail: None,
        is_decisive: true,
    };
    let view = SignalView::from(signal);
    assert_eq!((view.score, view.decisive), (-150, true));
}
