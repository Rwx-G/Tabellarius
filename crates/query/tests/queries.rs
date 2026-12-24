//! Queries at their limits, and what holds of all of them.

#![forbid(unsafe_code)]

#[expect(dead_code, reason = "the tests of `mime` use the rest")]
#[path = "../../mime/tests/support/choice.rs"]
mod choice;
#[path = "support/model.rs"]
mod model;

use choice::Choice;
use model::{AND, FLAG, NOT, OR, TEXT, check};
use tabellarius_query::{
    AddressField, Day, Days, Flag, HeaderName, Key, Keyword, LimitPassed, Query,
};
use tabellarius_types::limits::{QUERY_DEPTH_MAX, QUERY_KEYS_MAX, QUERY_TEXT_KEYS_MAX};

fn sizes(count: usize) -> impl Iterator<Item = Query> {
    (0..count as u64).map(Query::larger)
}

/// `depth` conditions one inside the other, which nothing makes simpler.
fn nested(depth: usize) -> Result<Query, LimitPassed> {
    (1..depth).try_fold(Query::flag(Flag::Seen), |query, level| {
        let beside = Query::larger(level as u64);
        if level % 2 == 0 {
            Query::and([query, beside])
        } else {
            Query::or([query, beside])
        }
    })
}

#[test]
fn a_query_goes_up_to_each_limit_and_no_further() {
    type Join = fn(Vec<Query>) -> Result<Query, LimitPassed>;
    for join in [Query::and as Join, Query::or] {
        assert!(join(sizes(QUERY_KEYS_MAX).collect()).is_ok());
        let over = join(sizes(QUERY_KEYS_MAX + 1).collect());
        assert_eq!(over, Err(LimitPassed::Keys));

        let texts = |count: usize| vec![Query::body("a"); count];
        assert!(join(texts(QUERY_TEXT_KEYS_MAX)).is_ok());
        let over = join(texts(QUERY_TEXT_KEYS_MAX + 1));
        assert_eq!(over, Err(LimitPassed::TextKeys));
    }
    assert!(nested(QUERY_DEPTH_MAX).is_ok());
    assert_eq!(nested(QUERY_DEPTH_MAX + 1), Err(LimitPassed::Depth));
    let deepest = nested(QUERY_DEPTH_MAX).expect("within the limit");
    assert_eq!(deepest.denied(), Err(LimitPassed::Depth));

    // Two that are within the limits are not always so together.
    let half = Query::or(sizes(QUERY_KEYS_MAX / 2 + 1)).expect("within the limit");
    let both = [half.clone(), half.denied().expect("not deep")];
    assert_eq!(Query::and(both), Err(LimitPassed::Keys));
}

#[test]
fn a_list_without_end_is_read_up_to_the_limit() {
    let endless = std::iter::repeat_with(|| Query::larger(1));
    assert_eq!(Query::or(endless), Err(LimitPassed::Keys));
}

#[test]
fn alternatives_written_two_by_two_are_not_deep() {
    // `OR a OR b OR c ...`, as IMAP has it.
    let query = sizes(QUERY_KEYS_MAX)
        .reduce(|inner, next| Query::or([next, inner]).expect("within the limits"))
        .expect("a query");
    let Key::Or(queries) = query.key() else {
        panic!("{query:?}");
    };
    assert_eq!(queries.len(), QUERY_KEYS_MAX);
}

#[test]
fn a_text_without_a_word_is_kept_and_an_empty_one_finds_everything() {
    let fields: [fn(&str) -> Query; 8] = [
        |text| Query::address(AddressField::From, text),
        |text| Query::address(AddressField::To, text),
        |text| Query::address(AddressField::Cc, text),
        |text| Query::address(AddressField::Bcc, text),
        Query::subject,
        Query::body,
        Query::anywhere,
        Query::attachment_name,
    ];
    for field in fields {
        assert_eq!(field(""), Query::all());
        // Nor does one that shows nothing. The last one is a letter for
        // Unicode, and is drawn as a blank.
        let signs = " -\u{301}*\u{1f600}";
        for (typed, kept) in [(signs, signs), ("\u{200b}\u{ad}", ""), ("\u{3164}", " ")] {
            let query = field(typed);
            let Key::Text(_, text) = query.key() else {
                panic!("{query:?}");
            };
            assert_eq!(text.as_str(), kept);
            assert_ne!(query.clone().denied(), Ok(Query::all()));
        }
        assert_eq!(field("in\u{ad}voice\u{200b}"), field("invoice"));
        assert_eq!(field("two\u{2800}words"), field("two words"));
        let query = field("a\" OR *");
        let Key::Text(_, text) = query.key() else {
            panic!("{query:?}");
        };
        assert_eq!(text.as_str(), "a\" OR *");
    }
    // Any message may lack a header.
    let list = || HeaderName::new("List-Id").expect("a name");
    assert!(Query::header(list(), "").searches_text());
    assert_ne!(Query::header(list(), "-"), Query::header(list(), ""));
    let unseen = Query::header(list(), "\u{200b}");
    assert_eq!(
        unseen,
        Query::anywhere("\u{200b}"),
        "not whether it is there"
    );
}

#[test]
fn no_debug_form_shows_what_was_typed() {
    const TYPED: &str = "secret";
    let query = Query::and([
        Query::address(AddressField::Bcc, TYPED),
        Query::subject(TYPED),
        Query::body(TYPED),
        Query::anywhere(TYPED),
        Query::attachment_name(TYPED),
        Query::header(HeaderName::new(TYPED).expect("a name"), TYPED),
        Query::keyword(Keyword::new(TYPED).expect("a keyword")),
        Query::received(Days::On(Day::at(0, 0))),
    ])
    .expect("within the limits");
    for shown in [format!("{query:?}"), format!("{query:#?}")] {
        assert!(!shown.contains(TYPED), "{shown}");
        assert!(shown.contains("Subject"), "{shown}");
    }
}

/// The messages found are those of the search as it is written, whatever was
/// made simpler, and a search is refused for a limit it passes alone.
#[test]
fn a_query_finds_what_was_asked() {
    let mut choice = Choice(0x2545_f491_4f6c_dd1d);
    let mut outcomes = [0; 4];
    for _ in 0..50_000 {
        let length = 1 << (1 + choice.below(9));
        let steps = choice.below(length);
        let mut program = Vec::new();
        // Some have lists, some do not and reach the limits on conditions,
        // of any kind or on texts.
        let first = 4 * choice.below(2);
        let has_texts = choice.below(3) == 0;
        for _ in 0..steps {
            match first + choice.below(8 - first) {
                0 => program.extend([AND, choice.below(4) as u8]),
                1 => program.extend([OR, choice.below(4) as u8]),
                2 => program.push(NOT),
                3..6 => program.extend([FLAG, choice.below(5) as u8]),
                _ if has_texts => program.extend([TEXT, choice.below(3) as u8, 6]),
                _ => program.extend((0..4).map(|_| choice.below(256) as u8)),
            }
        }
        let outcome = match check(&program) {
            Ok(_) => 0,
            Err(LimitPassed::Keys) => 1,
            Err(LimitPassed::TextKeys) => 2,
            Err(LimitPassed::Depth) => 3,
        };
        outcomes[outcome] += 1;
    }
    assert!(outcomes.iter().all(|&count| count > 10), "{outcomes:?}");
}

#[test]
fn a_program_reaches_each_limit() {
    let texts = [TEXT, 0, 6].repeat(QUERY_TEXT_KEYS_MAX);
    assert!(check(&texts).is_ok_and(|query| query.searches_text()));
    let over = [&texts[..], &[TEXT, 1, 6]].concat();
    assert_eq!(check(&over), Err(LimitPassed::TextKeys));
}
