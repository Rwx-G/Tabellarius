//! What the examples say of a message.

use std::fmt;

use tabellarius_types::limits::{
    SPAM_EXAMPLES_ENOUGH, SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_TOKENS_COUNTED_MAX,
    SPAM_TOKENS_COUNTED_MIN, SPAM_WORDS_NAMED_MAX,
};

use crate::score::Score;

use super::tokens::{Kind, Tokens};

/// How many examples of spam and of wanted mail there are, of all or of those
/// with one token.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Those of spam.
    pub spam: u32,
    /// Those of wanted mail.
    pub wanted: u32,
}

/// What an account learned that is about one message.
///
/// `Debug` shows how many examples there are.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Learned {
    /// The examples of the account.
    pub examples: Counts,
    /// Those with each token of the message, in the order of
    /// [`Tokens::numbers`].
    pub tokens: Vec<Counts>,
    /// Those with a copy of one of its pictures.
    pub pictures: Counts,
}

impl fmt::Debug for Learned {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Learned")
            .field("spam", &self.examples.spam)
            .field("wanted", &self.examples.wanted)
            .finish_non_exhaustive()
    }
}

/// What the other accounts learned that is about one message: for each label,
/// the share of its examples that have each token, in the order of
/// [`Tokens::numbers`]. None when too few accounts have examples of it.
#[derive(Clone, Default)]
pub struct Supplement {
    /// Of spam.
    pub spam: Option<Vec<f32>>,
    /// Of wanted mail.
    pub wanted: Option<Vec<f32>>,
}

/// What the statistics say of a message.
///
/// `Debug` shows no word of it.
#[derive(Clone, Default, PartialEq)]
pub struct Judgement {
    /// The points it has for this.
    pub points: Score,
    /// How much it is like spam, from 0 to 1; none when too little of it is
    /// known.
    pub probability: Option<f64>,
    /// The words the account has learned that weighed most in that direction.
    pub words: Vec<String>,
}

impl fmt::Debug for Judgement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Judgement")
            .field("points", &self.points)
            .field("probability", &self.probability)
            .finish_non_exhaustive()
    }
}

/// How much a token never seen is like spam.
const UNKNOWN: f64 = 0.5;

/// How many examples that is worth.
const UNKNOWN_WEIGHT: f64 = 1.0;

/// How far from [`UNKNOWN`] a token has to be to say something.
const STRENGTH_MIN: f64 = 0.2;

/// Each word is there alone and in pairs, so what they say is not independent:
/// they count for so much of their number.
const INDEPENDENCE: f64 = 0.5;

/// The points from each probability on, the highest first.
const POINTS: [(f64, Score); 3] = [
    (0.99, MOST),
    (0.95, Score::hundredths(350)),
    (0.80, Score::hundredths(150)),
];

/// The points for this layer alone, which never file a message in Junk.
const MOST: Score = Score::points(5);
const _: () =
    assert!(MOST.in_hundredths() < Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths());

/// The points up to each probability, the lowest first.
const POINTS_OF_WANTED: [(f64, Score); 2] = [(0.01, Score::points(-3)), (0.05, Score::points(-2))];

/// What the points for spam are multiplied by when all that is known is from the
/// other accounts.
const TRUST_IN_THE_OTHERS: f64 = 0.6;

/// A token that says something.
struct Telling<'t> {
    /// How much it is like spam.
    likeness: f64,
    token: u64,
    /// None for the pictures.
    kind: Option<Kind>,
    /// Those the account may be told, for it has learned them.
    words: Option<&'t str>,
    is_wanted_here: bool,
}

/// The examples of one label, those the account lacks taken from the others.
struct Label<'l> {
    own: f64,
    lent: f64,
    rates: Option<&'l [f32]>,
}

impl<'l> Label<'l> {
    fn new(own: u32, rates: Option<&'l Vec<f32>>) -> Self {
        let lent = rates.map_or(0, |_| SPAM_EXAMPLES_ENOUGH.saturating_sub(own));
        Self {
            own: own.into(),
            lent: lent.into(),
            rates: rates.map(Vec::as_slice),
        }
    }

    /// How many of them have the token at `place`.
    fn with(&self, place: usize, own: u32) -> f64 {
        let rate = self.rates.and_then(|rates| rates.get(place));
        f64::from(own) + self.lent * f64::from(rate.copied().unwrap_or(0.0))
    }

    fn all(&self) -> f64 {
        self.own + self.lent
    }
}

/// How much what is in `spam` of all `spams` examples, and in `wanted` of all
/// `wanteds`, is like spam, by the method of Robinson.
fn likeness(spam: f64, spams: f64, wanted: f64, wanteds: f64) -> f64 {
    let (spam_rate, wanted_rate) = (spam / spams, wanted / wanteds);
    let seen = spam + wanted;
    if seen <= 0.0 {
        return UNKNOWN;
    }
    let found = spam_rate / (spam_rate + wanted_rate);
    (UNKNOWN_WEIGHT * UNKNOWN + seen * found) / (UNKNOWN_WEIGHT + seen)
}

/// How likely a sum of `pairs` squares and as many again is to be more than
/// twice `half`, by chance (the distribution of chi-squared).
fn by_chance(half: f64, pairs: u32) -> f64 {
    let mut term = (-half).exp();
    let mut sum = term;
    for step in 1..pairs {
        term *= half / f64::from(step);
        sum += term;
    }
    sum.min(1.0)
}

/// How much a message is like spam, by the method of Fisher.
fn combined(telling: &[Telling<'_>]) -> f64 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a small number, not negative"
    )]
    let pairs = ((telling.len() as f64 * INDEPENDENCE).round() as u32).max(1);
    let side = |likeness: &dyn Fn(f64) -> f64| {
        let sum: f64 = telling.iter().map(|it| likeness(it.likeness).ln()).sum();
        1.0 - by_chance(-sum * INDEPENDENCE, pairs)
    };
    let spam = side(&|likeness| 1.0 - likeness);
    let wanted = side(&|likeness| likeness);
    f64::midpoint(1.0, spam - wanted)
}

/// Judges the message `tokens` are of by what its account `learned` and, as far as
/// that is too little, by what the others did.
///
/// It adds less points than Junk takes. It takes some away only when its author
/// is proved and the account has wanted mail of theirs: anybody can write words.
///
/// ```
/// use tabellarius_spam::statistics::{Learned, Supplement, Tokens, judge};
/// use tabellarius_spam::Score;
///
/// let judgement = judge(&Tokens::default(), &Learned::default(), &Supplement::default());
/// assert_eq!((judgement.points, judgement.probability), (Score::ZERO, None));
/// ```
pub fn judge(tokens: &Tokens, learned: &Learned, others: &Supplement) -> Judgement {
    let spam = Label::new(learned.examples.spam, others.spam.as_ref());
    let wanted = Label::new(learned.examples.wanted, others.wanted.as_ref());
    if spam.all() == 0.0 || wanted.all() == 0.0 {
        return Judgement::default();
    }
    let found = tokens.seen.iter().zip(&learned.tokens).enumerate();
    let mut telling: Vec<Telling<'_>> = found
        .map(|(place, (seen, own))| Telling {
            likeness: likeness(
                spam.with(place, own.spam),
                spam.all(),
                wanted.with(place, own.wanted),
                wanted.all(),
            ),
            token: seen.token,
            kind: Some(seen.kind),
            words: seen.words.as_deref().filter(|_| *own != Counts::default()),
            is_wanted_here: own.wanted > 0,
        })
        .collect();
    let pictures = learned.pictures;
    telling.push(Telling {
        likeness: likeness(
            pictures.spam.into(),
            spam.all(),
            pictures.wanted.into(),
            wanted.all(),
        ),
        token: 0,
        kind: None,
        words: None,
        is_wanted_here: pictures.wanted > 0,
    });
    let strength = |it: &Telling<'_>| (it.likeness - UNKNOWN).abs();
    telling.retain(|it| strength(it) >= STRENGTH_MIN);
    telling.sort_unstable_by(|one, other| {
        let by_strength = strength(other).total_cmp(&strength(one));
        by_strength.then(one.token.cmp(&other.token))
    });
    telling.truncate(SPAM_TOKENS_COUNTED_MAX);
    let is_structure_alone = telling.iter().all(|it| it.kind == Some(Kind::Structure));
    if telling.len() < SPAM_TOKENS_COUNTED_MIN || is_structure_alone {
        return Judgement::default();
    }

    let probability = combined(&telling);
    let is_author_wanted = tokens.is_author_proved
        && telling.iter().any(|it| {
            it.kind == Some(Kind::AuthorDomain) && it.likeness < UNKNOWN && it.is_wanted_here
        });
    let least = learned.examples.spam.min(learned.examples.wanted);
    let share = f64::from(least.min(SPAM_EXAMPLES_ENOUGH)) / f64::from(SPAM_EXAMPLES_ENOUGH);
    let has_others = others.spam.is_some() && others.wanted.is_some();
    let share_of_spam = match has_others {
        true => share + TRUST_IN_THE_OTHERS * (1.0 - share),
        false => share,
    };
    let above = POINTS.iter().find(|(from, _)| probability >= *from);
    let below = POINTS_OF_WANTED.iter().find(|(to, _)| probability <= *to);
    let points = match (above, below) {
        (Some((_, points)), _) => part_of(*points, share_of_spam),
        (_, Some((_, points))) if is_author_wanted => part_of(*points, share),
        _ => Score::ZERO,
    };
    let is_like_spam = probability >= UNKNOWN;
    let words = telling
        .iter()
        .filter(|it| (it.likeness > UNKNOWN) == is_like_spam)
        .filter_map(|it| it.words)
        .take(SPAM_WORDS_NAMED_MAX)
        .map(str::to_owned);
    Judgement {
        points,
        probability: Some(probability),
        words: words.collect(),
    }
}

fn part_of(points: Score, share: f64) -> Score {
    let part = f64::from(points.in_hundredths()) * share;
    #[expect(clippy::cast_possible_truncation, reason = "a part of a few points")]
    Score::hundredths(part.round() as i32)
}

#[cfg(test)]
#[path = "combine_tests.rs"]
mod tests;
