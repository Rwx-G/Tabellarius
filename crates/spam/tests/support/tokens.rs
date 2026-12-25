//! What must hold of the tokens of any message.

use std::hash::{DefaultHasher, Hasher};

use tabellarius_mime::read;
use tabellarius_spam::content::Content;
use tabellarius_spam::statistics::{Counts, Judgement, Learned, Said, Supplement, Tokens, judge};
use tabellarius_spam::{AuthorProof, MessageContent, Score};
use tabellarius_types::limits::{SPAM_TOKENS_PER_MESSAGE_MAX, SPAM_WORDS_NAMED_MAX};

/// No keyed hash to use.
pub fn sign(data: &[u8]) -> [u8; 32] {
    let mut hasher = DefaultHasher::new();
    hasher.write(data);
    let mut signed = [0; 32];
    signed[..8].copy_from_slice(&hasher.finish().to_le_bytes());
    signed
}

/// The tokens of the message `bytes` are, of what a layer finds in it with nobody
/// asked.
pub fn tokens_of(bytes: &[u8], proof: AuthorProof) -> Tokens {
    let message = read(bytes);
    let content = Content::of(&message, bytes);
    let found = MessageContent::found_offline(&message, bytes, proof);
    let said = Said {
        message: &message,
        bytes,
        content: &content,
        facts: found.facts(),
        proof,
    };
    let tokens = Tokens::of(&said, &sign, &mut || true);
    tokens.expect("nothing stopped it")
}

/// Makes the tokens of the message `bytes` are.
///
/// # Panics
///
/// When something does not hold.
pub fn check(bytes: &[u8]) {
    let tokens = tokens_of(bytes, AuthorProof::Undetermined);
    let numbers: Vec<_> = tokens.numbers().collect();
    assert!(numbers.len() <= SPAM_TOKENS_PER_MESSAGE_MAX);
    assert!(numbers.is_sorted_by(|one, other| one < other));
    assert!(numbers.iter().all(|&number| number < 1 << 40));
    let again = tokens_of(bytes, AuthorProof::Undetermined);
    assert!(again.numbers().eq(numbers.iter().copied()));

    // Learned as spam a hundred times, it is like spam or too short to tell.
    let with = |counts| Learned {
        examples: Counts {
            spam: 200,
            wanted: 200,
        },
        tokens: vec![counts; numbers.len()],
        pictures: Counts::default(),
    };
    let spam = with(Counts {
        spam: 100,
        wanted: 0,
    });
    let judged = judge(&tokens, &spam, &Supplement::default());
    assert!(judged.probability.is_none_or(|it| it > 0.5));
    assert!((Score::ZERO..=Judgement::MOST_POINTS).contains(&judged.points));
    assert!(judged.words.len() <= SPAM_WORDS_NAMED_MAX);
    // Learned as wanted, a message nobody proves the author of gains nothing.
    let wanted = with(Counts {
        spam: 0,
        wanted: 100,
    });
    let judged = judge(&tokens, &wanted, &Supplement::default());
    assert_eq!(judged.points, Score::ZERO);
}
