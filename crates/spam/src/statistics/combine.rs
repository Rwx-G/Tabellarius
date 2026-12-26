//! What the examples say of a message.

use std::fmt;

use tabellarius_types::limits::{
    SPAM_EXAMPLES_ENOUGH, SPAM_EXAMPLES_SEVERAL, SPAM_EXAMPLES_SURE, SPAM_JUNK_THRESHOLD_DEFAULT,
    SPAM_TOKENS_COUNTED_MAX, SPAM_TOKENS_COUNTED_MIN, SPAM_WORDS_NAMED_MAX,
};

use crate::authentication::SenderAuthentication;
use crate::ordinary;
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
    /// The words that weighed most in that direction, of those that are like that by
    /// what the account itself learned.
    pub words: Vec<String>,
    /// Whether the points may bring the message to Junk beside signs that honest mail
    /// has as well.
    pub may_decide: bool,
}

impl Judgement {
    /// The most points for spam there are.
    pub const MOST_POINTS: Score = MOST;

    /// Whether the points stand beside the bound of ordinary signs. What few examples
    /// say never does, though all their pairs are known.
    pub(crate) fn decides(&self) -> bool {
        self.may_decide && self.points > MOST_OF_FEW
    }

    /// The points of a message whose ordinary signs have so many already
    /// ([`OrdinarySigns::points`](crate::OrdinarySigns::points)), and a missing or failed
    /// proof of its author so many ([`SenderAuthentication::points`]).
    ///
    /// Those of words that may not decide take what these leave of one bound: all
    /// together do not reach Junk.
    pub fn beside(&self, ordinary: Score, of_the_proof: Score) -> Score {
        if self.decides() {
            return self.points;
        }
        self.points.min(ordinary::beside(ordinary, of_the_proof))
    }
}

impl fmt::Debug for Judgement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Judgement")
            .field("points", &self.points)
            .field("probability", &self.probability)
            .field("may_decide", &self.may_decide)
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

/// The most points for spam. With those of a message nothing vouches for, they do
/// not file it in Junk.
const MOST: Score = Score::hundredths(490);
const _: () = assert!(
    MOST.in_hundredths() + SenderAuthentication::WITHOUT_PROOF.in_hundredths()
        < Score::points(SPAM_JUNK_THRESHOLD_DEFAULT).in_hundredths()
);

/// The most while what is known may be an accident: the account has less than
/// [`SPAM_EXAMPLES_ENOUGH`] of a label, one example alone has the words, or it
/// wants no mail that has the common words of this one. These points decide
/// nothing: with all the ordinary signs honest mail may have and a proof of its author
/// that is missing or failed, they do not file a message in Junk.
const MOST_OF_FEW: Score = Score::hundredths(49);
const _: () = assert!(
    MOST_OF_FEW.in_hundredths() + ordinary::MOST.in_hundredths()
        <= ordinary::MOST_OF_ALL.in_hundredths(),
    "the ordinary signs of the server leave no place to what few examples say"
);

/// When what an account learned may bring a message to Junk beside signs that honest
/// mail has as well.
///
/// Many words that are in spam and not in the wanted mail of an account say little:
/// a first newsletter has them too, for the account never had one. Two words that stand
/// together are rarer, and few honest messages have many such pairs of its spam. A pair
/// is known when several examples of spam and one of a hundred have it, and wanted mail
/// has it twenty times less. That a sender adds a text to their spam makes the pairs of
/// that text known, and those of no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decides {
    /// Whatever they are.
    Always,
    /// When so many pairs of the message are known, and so many of each hundred.
    WithKnownPairs {
        /// How many at least.
        count: u32,
        /// How many of a hundred at least.
        of_a_hundred: u32,
    },
    /// Not at all.
    Never,
}

impl Decides {
    fn holds(self, pairs: Pairs) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::WithKnownPairs {
                count,
                of_a_hundred,
            } => pairs.known >= count && pairs.known * 100 >= pairs.all * of_a_hundred,
        }
    }
}

/// How much more common in spam than in wanted mail a known pair is.
const KNOWN_PAIR_RATIO: f64 = 20.0;

/// The share of the examples of spam that have a known pair.
const KNOWN_PAIR_RATE: f64 = 0.01;

/// The pairs of words of a message, and how many of them are known from spam.
#[derive(Clone, Copy, Default)]
struct Pairs {
    known: u32,
    all: u32,
}

impl Pairs {
    /// Adds one that this account has in `own` of its `examples`: what other accounts
    /// learned decides nothing here.
    fn add(&mut self, own: Counts, examples: Counts) {
        let spam = rate(own.spam, examples.spam);
        let is_known = own.spam >= SPAM_EXAMPLES_SEVERAL
            && spam >= KNOWN_PAIR_RATE
            && spam >= KNOWN_PAIR_RATIO * rate(own.wanted, examples.wanted);
        self.all += 1;
        self.known += u32::from(is_known);
    }
}

/// How much weight an account gives to what it learned, by how much that is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Weights {
    /// Up to so many examples of a label it has few.
    pub enough: u32,
    /// From so many of each on, what they say has all its weight.
    pub sure: u32,
    /// The most points for spam that few examples give.
    pub few: Score,
    /// When they may bring a message to Junk beside ordinary signs.
    pub decides: Decides,
}

impl Weights {
    /// Those of the server. The others are for who measures what they are worth.
    pub const IN_USE: Self = Self {
        enough: SPAM_EXAMPLES_ENOUGH,
        sure: SPAM_EXAMPLES_SURE,
        few: MOST_OF_FEW,
        decides: Decides::WithKnownPairs {
            count: 20,
            of_a_hundred: 6,
        },
    };

    /// What there is to choose from, with a few words that say when learned words bring a
    /// message to Junk beside signs honest mail has as well. One of them is in use. For
    /// who measures them on their own mail.
    pub const CHOICES: [(&'static str, Self); 5] = [
        ("any learned words", Self::that_decide(Decides::Always)),
        (
            "10 known pairs of words",
            Self::that_decide(Decides::WithKnownPairs {
                count: 10,
                of_a_hundred: 4,
            }),
        ),
        ("20 known pairs of words", Self::IN_USE),
        (
            "20 known pairs, from 50 examples on",
            Self {
                enough: 50,
                sure: 100,
                ..Self::IN_USE
            },
        ),
        ("learned words never", Self::that_decide(Decides::Never)),
    ];

    const fn that_decide(decides: Decides) -> Self {
        Self {
            decides,
            ..Self::IN_USE
        }
    }

    /// The most points for spam that is known this well, from 0 to 1.
    fn most_known(&self, share: f64) -> Score {
        let more = Score::hundredths(MOST.in_hundredths() - self.few.in_hundredths());
        self.few + part_of(more, share)
    }
}

/// How far `value` is on the way from `none` to `all`, from 0 to 1.
fn way(value: f64, (none, all): (f64, f64)) -> f64 {
    ((value - none) / (all - none)).clamp(0.0, 1.0)
}

/// How much of what its words are in spam they have to be in wanted mail for the
/// points to grow, and for all of them. The common words of a language are in
/// nearly all mail of it, so one the account wants mail in has them on both sides;
/// one that only its spam is in has them on one, and then they say which language
/// it is and nothing else.
const FAMILIAR: (f64, f64) = (0.3, 0.6);

/// The points up to each probability, the lowest first.
const POINTS_OF_WANTED: [(f64, Score); 2] = [(0.01, Score::points(-3)), (0.05, Score::points(-2))];

/// What the points for spam are multiplied by when all that is known is from the
/// other accounts.
const TRUST_IN_THE_OTHERS: f64 = 0.6;

/// A token that says something.
struct Telling<'t> {
    /// How much it is like spam.
    likeness: f64,
    /// How many examples of spam have it.
    spam: f64,
    token: u64,
    /// None for the pictures.
    kind: Option<Kind>,
    /// None when what the account itself learned is not like that.
    words: Option<&'t str>,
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
///
/// What was seen is counted as if there were as many examples of the label that has
/// more as of the other: as they are, words seen a few times would nearly all be of
/// the larger label.
fn likeness(spam: f64, spams: f64, wanted: f64, wanteds: f64) -> f64 {
    let (spam_rate, wanted_rate) = (spam / spams, wanted / wanteds);
    let seen = (spam_rate + wanted_rate) * spams.min(wanteds);
    if seen <= 0.0 {
        return UNKNOWN;
    }
    let found = spam_rate / (spam_rate + wanted_rate);
    (UNKNOWN_WEIGHT * UNKNOWN + seen * found) / (UNKNOWN_WEIGHT + seen)
}

fn says_something(likeness: f64) -> bool {
    (likeness - UNKNOWN).abs() >= STRENGTH_MIN
}

/// How much more a token of this likeness says for spam than against it.
fn weight(likeness: f64) -> f64 {
    likeness.ln() - (1.0 - likeness).ln()
}

/// What the sizes of the labels say alone. Of the words that are in a few examples,
/// more are in none of the smaller label, for it had fewer chances to have them. So
/// any message has some that seem to speak for the larger one, and what they come to
/// is taken away again.
struct Chance {
    /// For the tokens in so many examples: what one of them says on the mean when
    /// each example was dealt to a label at random.
    of_one: [f64; Self::EXAMPLES_MAX + 1],
}

impl Chance {
    /// In more examples than this, chance alone hardly ever says anything.
    const EXAMPLES_MAX: usize = 64;

    /// With `spams` and `wanteds` examples, when a token in fewer than `several` of
    /// spam does not speak for spam.
    fn new(spams: f64, wanteds: f64, several: u32) -> Self {
        let share = spams / (spams + wanteds);
        let mut of_one = [0.0; Self::EXAMPLES_MAX + 1];
        for (all, mean) in (0_u32..).zip(&mut of_one) {
            // How likely so many of them are spam.
            let mut chance = (1.0 - share).powf(all.into());
            for spam in 0..=all {
                let likeness = likeness(spam.into(), spams, (all - spam).into(), wanteds);
                if says_something(likeness) && (likeness < UNKNOWN || spam >= several) {
                    *mean += chance * weight(likeness);
                }
                chance *= f64::from(all - spam) / f64::from(spam + 1) * share / (1.0 - share);
            }
        }
        Self { of_one }
    }

    /// What tokens that are `in_examples` say by it, all together.
    fn of(&self, in_examples: &[f64]) -> f64 {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a few thousand at most, not negative"
        )]
        let means = in_examples
            .iter()
            .map(|count| self.of_one.get(count.round() as usize));
        means.map(|mean| mean.copied().unwrap_or(0.0)).sum()
    }
}

/// How likely a sum of `pairs` squares and as many again is to be more than
/// twice `half`, by chance (the distribution of chi-squared).
fn at_random(half: f64, pairs: u32) -> f64 {
    let mut term = (-half).exp();
    let mut sum = term;
    for step in 1..pairs {
        term *= half / f64::from(step);
        sum += term;
    }
    sum.min(1.0)
}

/// What is known of a message.
struct Known<'t> {
    /// The tokens that say something, the strongest first.
    telling: Vec<Telling<'t>>,
    /// In how many examples each of its tokens is, whatever it says.
    in_examples: Vec<f64>,
    /// How many examples of spam there are.
    spams: f64,
    /// And of wanted mail.
    wanteds: f64,
}

impl Known<'_> {
    /// How much the message is like spam, by the method of Fisher, when a token in
    /// fewer than `several` examples of spam does not speak for spam. None when too
    /// little is known of it: how it is made is not enough.
    fn probability(&self, several: u32) -> Option<f64> {
        // What the others lent of a word may come to a part of one example.
        let has_enough =
            |it: &&Telling<'_>| it.likeness < UNKNOWN || it.spam.round() >= several.into();
        let all = self.telling.iter().filter(has_enough);
        let telling: Vec<_> = all.clone().take(SPAM_TOKENS_COUNTED_MAX).collect();
        let is_structure_alone = telling.iter().all(|it| it.kind == Some(Kind::Structure));
        if telling.len() < SPAM_TOKENS_COUNTED_MIN || is_structure_alone {
            return None;
        }
        // Of those that say something, only so many are counted.
        let counted = telling.len() as f64 / all.count() as f64;
        let by_chance = Chance::new(self.spams, self.wanteds, several).of(&self.in_examples);
        let by_chance = by_chance * counted;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a small number, not negative"
        )]
        let pairs = ((telling.len() as f64 * INDEPENDENCE).round() as u32).max(1);
        let side = |likeness: &dyn Fn(f64) -> f64, by_chance: f64| {
            let sum: f64 = telling.iter().map(|it| -likeness(it.likeness).ln()).sum();
            let sum = (sum - by_chance.max(0.0)).max(0.0);
            1.0 - at_random(sum * INDEPENDENCE, pairs)
        };
        let spam = side(&|likeness| 1.0 - likeness, by_chance);
        let wanted = side(&|likeness| likeness, -by_chance);
        Some(f64::midpoint(1.0, spam - wanted))
    }

    /// The points for spam by the words that one example of spam has at least, two, and
    /// so on: the more have them, the more they are worth. One alone may have been a
    /// mistake, or the copy of a letter the account wants. None for a message that is not
    /// like spam by all of them, as `probability` says.
    fn against(&self, probability: f64) -> Vec<(u32, Score)> {
        let points = |probability: f64| POINTS.iter().find(|(from, _)| probability >= *from);
        if points(probability).is_none() {
            return Vec::new();
        }
        let of = |several: u32| {
            let (_, points) = points(self.probability(several)?)?;
            Some((several, *points))
        };
        (1..=SPAM_EXAMPLES_SEVERAL).filter_map(of).collect()
    }
}

/// What the examples say of a message, before it is weighed.
///
/// `Debug` shows no word of it.
#[derive(Clone, Default)]
pub struct Compared {
    /// None when too little of the message is known.
    probability: Option<f64>,
    says: Says,
    words: Vec<String>,
}

/// Which way the examples point.
#[derive(Clone)]
enum Says {
    /// The points a message has for being like wanted mail, once enough is known.
    Wanted {
        points: Score,
        least: u32,
    },
    Spam(Against),
}

impl Default for Says {
    fn default() -> Self {
        Self::Wanted {
            points: Score::ZERO,
            least: 0,
        }
    }
}

/// What speaks against a message, and how well it is known.
#[derive(Clone)]
struct Against {
    /// See [`Known::against`].
    points: Vec<(u32, Score)>,
    /// How many examples there are of the label that has fewer.
    least: u32,
    has_others: bool,
    /// How much of what its words are in spam they are in wanted mail.
    familiar: f64,
    /// How much of what the account knows of an author it wants is spam.
    of_the_author: f64,
    pairs: Pairs,
}

impl fmt::Debug for Compared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Compared")
            .field("probability", &self.probability)
            .finish_non_exhaustive()
    }
}

impl Against {
    fn weighed(&self, weights: &Weights) -> Score {
        let points = self.points.iter().map(|(several, points)| {
            let share = way(f64::from(*several), (1.0, f64::from(SPAM_EXAMPLES_SEVERAL)));
            (*points).min(weights.most_known(share))
        });
        let points = points.max().unwrap_or(Score::ZERO);
        let enough = (weights.enough.into(), weights.sure.into());
        let known = way(self.least.into(), enough).min(way(self.familiar, FAMILIAR));
        let trust = trust(share_of(self.least, weights), self.has_others);
        let points = part_of(points, trust).min(weights.most_known(known));
        part_of(points, self.of_the_author)
    }
}

/// How much of the examples an account needs there are, from 0 to 1.
fn share_of(least: u32, weights: &Weights) -> f64 {
    f64::from(least.min(weights.enough)) / f64::from(weights.enough)
}

impl Compared {
    /// What it comes to with these `weights`.
    pub fn weighed(&self, weights: &Weights) -> Judgement {
        let (points, may_decide) = match &self.says {
            Says::Wanted { points, least } => (part_of(*points, share_of(*least, weights)), false),
            Says::Spam(against) => (
                against.weighed(weights),
                weights.decides.holds(against.pairs),
            ),
        };
        Judgement {
            points,
            probability: self.probability,
            words: self.words.clone(),
            may_decide,
        }
    }
}

/// Judges the message `tokens` are of by what its account `learned` and, as far as
/// that is too little, by what the others did.
///
/// It adds less points than Junk takes; beside ordinary signs they reach it when the
/// message has enough of what is known from spam ([`Judgement::beside`]). It adds less
/// than half of one until the account has
/// [`SPAM_EXAMPLES_ENOUGH`] examples of each label, several of the spam have the words
/// that tell, and the account wants mail in the language of the message. It takes some
/// away only when its author is proved and the account has wanted mail of theirs:
/// anybody can write words. Of such an author it also adds less.
///
/// ```
/// use tabellarius_spam::statistics::{Learned, Supplement, Tokens, judge};
/// use tabellarius_spam::Score;
///
/// let judgement = judge(&Tokens::default(), &Learned::default(), &Supplement::default());
/// assert_eq!((judgement.points, judgement.probability), (Score::ZERO, None));
/// ```
pub fn judge(tokens: &Tokens, learned: &Learned, others: &Supplement) -> Judgement {
    compare(tokens, learned, others).weighed(&Weights::IN_USE)
}

/// What [`judge`] weighs: the same for any [`Weights`].
pub fn compare(tokens: &Tokens, learned: &Learned, others: &Supplement) -> Compared {
    let spam = Label::new(learned.examples.spam, others.spam.as_ref());
    let wanted = Label::new(learned.examples.wanted, others.wanted.as_ref());
    if spam.all() == 0.0 || wanted.all() == 0.0 {
        return Compared::default();
    }
    let own_spam_rate = |own: Counts| rate(own.spam, learned.examples.spam);
    let own_wanted_rate = |own: Counts| rate(own.wanted, learned.examples.wanted);
    // How common the words are in spam, and how much of that they are in wanted mail.
    let (mut in_spam, mut in_both) = (0.0, 0.0);
    let mut pairs = Pairs::default();
    // How the account knows the author.
    let mut author = Counts::default();
    let mut telling = Vec::with_capacity(tokens.seen.len() + 1);
    let mut in_examples = Vec::with_capacity(tokens.seen.len() + 1);
    for (place, (seen, own)) in tokens.seen.iter().zip(&learned.tokens).enumerate() {
        let in_these = (spam.with(place, own.spam), wanted.with(place, own.wanted));
        let likeness = likeness(in_these.0, spam.all(), in_these.1, wanted.all());
        if seen.kind == Kind::Word {
            let rates = (in_these.0 / spam.all(), in_these.1 / wanted.all());
            in_spam += rates.0;
            in_both += rates.0.min(rates.1);
        }
        if seen.kind == Kind::Pair {
            pairs.add(*own, learned.examples);
        }
        if seen.kind == tokens.author {
            author = *own;
        }
        let is_like_it = match likeness >= UNKNOWN {
            true => own_spam_rate(*own) > own_wanted_rate(*own),
            false => own_wanted_rate(*own) > own_spam_rate(*own),
        };
        in_examples.push(in_these.0 + in_these.1);
        telling.push(Telling {
            likeness,
            spam: in_these.0,
            token: seen.token,
            kind: Some(seen.kind),
            words: seen.words.as_deref().filter(|_| is_like_it),
        });
    }
    let pictures = learned.pictures;
    let in_these = (pictures.spam.into(), pictures.wanted.into());
    in_examples.push(in_these.0 + in_these.1);
    telling.push(Telling {
        likeness: likeness(in_these.0, spam.all(), in_these.1, wanted.all()),
        spam: in_these.0,
        token: 0,
        kind: None,
        words: None,
    });
    telling.retain(|it| says_something(it.likeness));
    let strength = |it: &Telling<'_>| (it.likeness - UNKNOWN).abs();
    telling.sort_unstable_by(|one, other| {
        let by_strength = strength(other).total_cmp(&strength(one));
        by_strength.then(one.token.cmp(&other.token))
    });
    let message = Known {
        telling,
        in_examples,
        spams: spam.all(),
        wanteds: wanted.all(),
    };
    let Some(probability) = message.probability(1) else {
        return Compared::default();
    };

    let least = learned.examples.spam.min(learned.examples.wanted);
    let is_author_wanted = tokens.is_author_proved && author.wanted > 0;
    let (spam_rate, wanted_rate) = (own_spam_rate(author), own_wanted_rate(author));
    let below = POINTS_OF_WANTED.iter().find(|(to, _)| probability <= *to);
    let says = match below {
        Some((_, points)) if is_author_wanted && spam_rate < wanted_rate => Says::Wanted {
            points: *points,
            least,
        },
        Some(_) => Says::default(),
        None => Says::Spam(Against {
            points: message.against(probability),
            least,
            has_others: others.spam.is_some() && others.wanted.is_some(),
            familiar: match in_spam > 0.0 {
                true => in_both / in_spam,
                false => 1.0,
            },
            of_the_author: match is_author_wanted {
                true => spam_rate / (spam_rate + wanted_rate),
                false => 1.0,
            },
            pairs,
        }),
    };
    let is_like_spam = probability >= UNKNOWN;
    let words = message.telling.iter();
    let words = words
        .filter(|it| (it.likeness > UNKNOWN) == is_like_spam)
        .filter_map(|it| it.words)
        .take(SPAM_WORDS_NAMED_MAX)
        .map(str::to_owned);
    Compared {
        probability: Some(probability),
        says,
        words: words.collect(),
    }
}

/// What the points for spam are worth with this `share` of the examples an account
/// needs, when it has the others beside it or not.
fn trust(share: f64, has_others: bool) -> f64 {
    match has_others {
        true => share + TRUST_IN_THE_OTHERS * (1.0 - share),
        false => share,
    }
}

/// How common what `count` of `examples` have is.
fn rate(count: u32, examples: u32) -> f64 {
    f64::from(count) / f64::from(examples.max(1))
}

fn part_of(points: Score, share: f64) -> Score {
    let part = f64::from(points.in_hundredths()) * share;
    #[expect(clippy::cast_possible_truncation, reason = "a part of a few points")]
    Score::hundredths(part.round() as i32)
}

#[cfg(test)]
#[path = "combine_tests.rs"]
mod tests;
