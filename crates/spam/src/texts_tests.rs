use std::collections::BTreeSet;
use std::num::NonZeroU64;

use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{SPAM_LAYER_TIME_MAX, SPAM_TEXTS_MAX};

use super::*;
use crate::decision::Thresholds;
use crate::family::{AddSpamText, RemoveSpamText};
use crate::filter::{Filter, MessageVerdict, Refusals};
use crate::layer::{Layers, ServerRound};
use crate::test_support::{AT, Site, once_within};

/// A small generator (SplitMix64): the texts are the same at each run.
struct Generator(u64);

impl Generator {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((mixed ^ (mixed >> 31)) % bound as u64).expect("small")
    }

    fn one_of<'a>(&mut self, words: &[&'a str]) -> &'a str {
        words[self.below(words.len())]
    }
}

const WORDS: &[&str] = &[
    "garden", "lamp", "winter", "offer", "today", "every", "small", "house", "bring", "light",
    "table", "colour", "order", "quick", "season", "wooden", "travel", "coffee", "morning",
    "paper", "choose", "bright", "friend", "market", "summer", "kitchen", "letter", "simple",
    "window", "green", "music", "discover", "price", "family", "secret", "energy", "health",
    "doctor", "account", "invoice", "project", "meeting", "report", "please", "answer", "week",
];

const SYLLABLES: &[&str] = &[
    "ba", "ter", "lin", "mo", "sta", "ri", "con", "ple", "du", "ver", "gan", "shi", "or", "per",
    "fa", "nel", "pro", "vi", "sum", "dle",
];

/// The text of a newsletter: `template` chooses all that its messages share.
/// Half its words are those that all have, and half are of its own subject.
struct Newsletter(Vec<String>);

impl Newsletter {
    fn of(template: u64, sentences: usize) -> Self {
        let mut random = Generator(template);
        let word = |random: &mut Generator| {
            let syllables = (0..2 + random.below(3)).map(|_| random.one_of(SYLLABLES));
            syllables.collect::<String>()
        };
        let subject: Vec<_> = (0..60).map(|_| word(&mut random)).collect();
        let mut sentence = || {
            let words = (0..8 + random.below(8)).map(|place| match place % 2 {
                0 => random.one_of(WORDS),
                _ => subject[random.below(subject.len())].as_str(),
            });
            format!("{}. ", words.collect::<Vec<_>>().join(" "))
        };
        Self((0..sentences).map(|_| sentence()).collect())
    }

    /// The one that goes to one person: the name, the amounts and the links are
    /// theirs.
    fn to(&self, person: u64) -> String {
        let mut random = Generator(person ^ 0xfeed);
        let name = random.one_of(&["Alice", "Bob", "Charlotte", "Dan", "Eve-Marie"]);
        let mut text = format!("Dear {name},\n");
        for (place, sentence) in self.0.iter().enumerate() {
            text.push_str(sentence);
            if place % 6 == 0 {
                let (amount, code) = (random.below(10_000), random.below(1_000_000));
                text.push_str(&format!(
                    "Only {amount}.99 at https://example.com/{code} now. "
                ));
            }
        }
        text
    }
}

fn hash(text: &str) -> TextHash {
    TextHash::of(text).expect("a hash")
}

/// Sets [`SPAM_TEXT_DISTANCE_MAX`]: most messages of one template are near each
/// other, and no two of different templates. Ten more would find 4 % more of
/// those of 20 sentences and 1 % of the short ones, and each text is compared
/// with thousands. A few templates would not do: with 40, one syllable moves
/// the share of the short ones by 12 points.
#[test]
fn the_distance_tells_the_messages_of_one_template_from_all_others() {
    let mut nearest_other = u32::MAX;
    for (sentences, least) in [(8, 60), (20, 90), (60, 99)] {
        let letters = (0..200).map(|template| {
            let newsletter = Newsletter::of(template, sentences);
            (0..10)
                .map(|person| hash(&newsletter.to(template * 10 + person)))
                .collect::<Vec<_>>()
        });
        let letters: Vec<_> = letters.collect();
        let mut of_one: Vec<_> = letters
            .iter()
            .flat_map(|of_one| of_one[1..].iter().map(|other| of_one[0].distance(*other)))
            .collect();
        of_one.sort_unstable();
        let near = of_one
            .iter()
            .filter(|distance| **distance <= SPAM_TEXT_DISTANCE_MAX);
        let near = near.count() * 100 / of_one.len();
        let others = letters.iter().enumerate().flat_map(|(place, first)| {
            let after = letters[place + 1..].iter().flatten();
            after.map(|other| first[0].distance(*other))
        });
        let others = others.min().expect("others");
        println!(
            "{sentences} sentences: {near}% within {SPAM_TEXT_DISTANCE_MAX}, half within {}, all \
             within {}; the nearest of another template at {others}",
            of_one[of_one.len() / 2],
            of_one[of_one.len() - 1],
        );
        assert!(near >= least, "{sentences} sentences: {near}%");
        nearest_other = nearest_other.min(others);
    }
    assert!(nearest_other > SPAM_TEXT_DISTANCE_MAX, "{nearest_other}");
}

/// The quick answer is never more than the distance, or a text would be missed.
#[test]
fn what_is_told_apart_quickly_is_apart() {
    let texts = (0..60).map(|text| hash(&Newsletter::of(text / 3, 12).to(text)));
    let hashes: Vec<_> = texts.collect();
    let (mut near, mut quick) = (0, 0);
    for one in &hashes {
        for other in &hashes {
            let distance = one.distance(*other);
            assert!(one.distance_at_least(*other) <= distance);
            assert_eq!(one.is_near(*other), distance <= SPAM_TEXT_DISTANCE_MAX);
            near += usize::from(one.is_near(*other));
            quick += usize::from(one.distance_at_least(*other) > SPAM_TEXT_DISTANCE_MAX);
        }
    }
    let all = hashes.len() * hashes.len();
    assert!(
        near > hashes.len() && quick > all * 9 / 10,
        "{near}, {quick} of {all}"
    );
}

#[test]
fn a_hash_is_read_as_it_is_written_and_nothing_else_is() {
    let hash = hash(&Newsletter::of(1, 20).to(1));
    let written = hash.to_string();
    assert_eq!(written.parse(), Ok(hash));
    let small = format!("T1{}", written[2..].to_lowercase());
    assert_eq!(small.parse(), Ok(hash));
    assert_eq!(Vec::from(hash).try_into(), Ok(hash));
    assert_eq!(hash.distance(hash), 0);
    let long = format!("{written}0");
    for text in [
        "",
        "T1",
        &written[2..],
        &written[..70],
        &long,
        &written.replace('T', "t"),
    ] {
        assert_eq!(text.parse::<TextHash>(), Err(InvalidTextHash), "{text}");
    }
    let odd = format!("T1{}\u{e9}", &written[4..]);
    assert_eq!(odd.parse::<TextHash>(), Err(InvalidTextHash));
    assert!(TextHash::try_from(vec![0; 34]).is_err());
}

#[test]
fn a_text_without_enough_to_say_has_no_hash() {
    let words = "Hello, world. ".repeat(3);
    let long = "a".repeat(2 * SPAM_TEXT_HASHED_MIN_BYTES);
    let links = "https://example.org/some/long/path ".repeat(100);
    for text in ["", &words, &long, &links] {
        assert_eq!(TextHash::of(text), None);
    }
}

#[test]
fn what_changes_from_one_message_to_the_next_is_left_out() {
    assert_eq!(
        plain("Pay  12.50\nto www.example.org or user@example.org NOW\u{e9}\u{c9}"),
        "pay 0.0 to or now\u{e9}\u{e9}"
    );
    let long = plain(&"\u{e9}a ".repeat(SPAM_SHOWN_TEXT_MAX_BYTES));
    assert!((SPAM_SHOWN_TEXT_MAX_BYTES - 1..=SPAM_SHOWN_TEXT_MAX_BYTES).contains(&long.len()));
}

async fn submit(site: &Site, ops: impl IntoIterator<Item = SpamOp>) {
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, AT);
    for op in ops {
        batch.push::<SpamFamily>(op);
    }
    let committed = site.store().submit(DatabaseName::Global, batch).await;
    committed.expect("committed");
}

fn add(hash: TextHash, at: i64) -> SpamOp {
    SpamOp::AddSpamText(AddSpamText::new(hash, at))
}

async fn listed(site: &Site) -> Vec<ListedText> {
    listed_texts(site.store()).await.expect("read")
}

/// A hash of no text, for each `number`.
fn numbered(number: u32) -> TextHash {
    let mut bytes = [0xa5; SPAM_TEXT_HASH_BYTES];
    bytes[31..].copy_from_slice(&number.to_be_bytes());
    TextHash(bytes)
}

#[tokio::test]
async fn a_text_is_listed_until_it_is_taken_off_or_old() {
    let mut site = Site::open("texts").await;
    let [first, second, third] = [1, 2, 3].map(numbered);
    submit(
        &site,
        [add(first, AT), add(second, AT + 1), add(third, AT + 2)],
    )
    .await;
    // Once more dates it anew.
    submit(&site, [add(first, AT + 3)]).await;
    let remove = SpamOp::RemoveSpamText(RemoveSpamText { hash: third });
    submit(&site, [remove.clone(), remove]).await;
    site.start_again().await;
    let hashes = |texts: Vec<ListedText>| texts.iter().map(|text| text.hash).collect::<Vec<_>>();
    assert_eq!(hashes(listed(&site).await), [first, second]);
    let retention = i64::try_from(SPAM_TEXT_RETENTION.as_millis()).expect("small");
    // One is due, and the next to go is not, by one millisecond.
    submit(&site, [add(numbered(4), AT)]).await;
    prune_texts(site.store(), AT + 1 + retention)
        .await
        .expect("pruned");
    assert_eq!(listed(&site).await.len(), 2, "a day too early");
    prune_texts(site.store(), AT + 2 + retention)
        .await
        .expect("pruned");
    assert_eq!(hashes(listed(&site).await), [first]);
}

/// The farthest text that is still the same is found, and not one farther.
#[tokio::test]
async fn a_text_is_known_as_far_as_the_distance_goes() {
    let site = Site::open("texts-distance").await;
    let listed = numbered(1);
    submit(&site, [add(listed, AT)]).await;
    let at = |distance: u32| {
        // One byte after the other is turned until it is that far.
        let mut bytes = listed.0;
        for place in 3..SPAM_TEXT_HASH_BYTES {
            for value in 0..=u8::MAX {
                let before = std::mem::replace(&mut bytes[place], value);
                match TextHash(bytes).distance(listed) {
                    found if found == distance => return TextHash(bytes),
                    found if found < distance => {}
                    _ => bytes[place] = before,
                }
            }
        }
        panic!("no hash is {distance} away");
    };
    let far = SPAM_TEXT_DISTANCE_MAX;
    let found = nearest(site.store(), at(far), ListedBy::Operator)
        .await
        .expect("read");
    assert_eq!(found, Some((listed, far)));
    let found = nearest(site.store(), at(far + 1), ListedBy::Operator)
        .await
        .expect("read");
    assert_eq!(found, None);
}

struct Stage {
    site: Site,
    filter: Filter,
}

impl Stage {
    async fn new() -> Self {
        let site = Site::open("texts-layer").await;
        let round = ServerRound::new().with(Texts::new(site.store()));
        let layers = Layers::none().then_server(round);
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let filter = filter.borrowing_from(Arc::new(Rich));
        Self { site, filter }
    }

    async fn judge(&self, text: &str) -> MessageVerdict {
        let bytes = format!("Subject: Hello\r\n\r\n{text}").into_bytes();
        let message = Arc::new(tabellarius_mime::read(&bytes));
        let mail = Arc::new(Mail::new(bytes, message, Arc::default()));
        let accounts = [AccountId::from_allocated(NonZeroU64::MIN)];
        let pool = self.site.store().blocking();
        let verdict = self
            .filter
            .judge_message(&pool, &mail, &accounts, Refusals::Made);
        let verdict = verdict.await;
        assert!(verdict.failures.is_empty(), "{:?}", verdict.failures);
        verdict
    }
}

struct Rich;

impl crate::Lender for Rich {
    fn lend(&self, _: usize) -> Option<crate::Borrowed> {
        Some(crate::Borrowed::new(()))
    }
}

#[tokio::test]
async fn a_text_of_the_list_is_known_again_and_never_refuses() {
    let stage = Stage::new().await;
    let unwanted = Newsletter::of(1, 20);
    let first = stage.judge(&unwanted.to(1)).await;
    assert!(first.findings.signals().is_empty());
    // The fact is there to put it on the list.
    let hash = first.findings.facts().text_hash().expect("a hash");
    submit(&stage.site, [add(hash, AT)]).await;
    let again = stage.judge(&unwanted.to(2)).await;
    let [signal] = again.findings.signals() else {
        panic!("one signal");
    };
    assert_eq!(
        (signal.name.as_str(), signal.score),
        ("listed-text", KNOWN_TEXT)
    );
    let detail = signal.detail.as_deref().expect("a detail");
    assert!(detail.ends_with(&hash.to_string()), "{detail}");
    assert_eq!(again.refusal, None);
    assert!(!again.findings.found.files_to_junk);
    let other = stage.judge(&Newsletter::of(2, 20).to(1)).await;
    assert!(other.findings.signals().is_empty());
    let short = stage.judge("Hello").await;
    assert_eq!(short.findings.facts().text_hash(), None);
}

/// The list keeps the latest, and a full one is read well within the time of
/// the layer.
#[tokio::test]
async fn a_full_list_is_read_in_time() {
    let stage = Stage::new().await;
    let at = |number: u32| AT + i64::from(number);
    for start in (0..=SPAM_TEXTS_MAX).step_by(512) {
        let numbers = start..(start + 512).min(SPAM_TEXTS_MAX + 1);
        submit(
            &stage.site,
            numbers.map(|number| add(numbered(number), at(number))),
        )
        .await;
    }
    let texts = listed(&stage.site).await;
    assert_eq!(texts.len(), SPAM_TEXTS_MAX as usize);
    let hashes: BTreeSet<_> = texts.iter().map(|text| text.hash).collect();
    assert!(!hashes.contains(&numbered(0)) && hashes.contains(&numbered(1)));
    // One that is dated before all the others is taken all the same.
    submit(&stage.site, [add(numbered(9_999), 0)]).await;
    let oldest = listed(&stage.site).await.last().copied().expect("full");
    assert_eq!(oldest.hash, numbered(9_999));

    let near = numbered(4_000);
    let taken = once_within(SPAM_LAYER_TIME_MAX / 10, async || {
        let found = nearest(stage.site.store(), near, ListedBy::Operator)
            .await
            .expect("read");
        assert_eq!(found, Some((near, 0)));
    });
    println!("a list of {} is read in {:?}", texts.len(), taken.await);
}
