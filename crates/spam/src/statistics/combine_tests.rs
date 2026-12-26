use tabellarius_types::limits::SPAM_EXAMPLES_PER_LABEL_MAX;

use crate::statistics::tokens::Seen;

use super::*;

/// The tokens `kinds` are, of a message whose author is proved or not.
fn tokens(kinds: &[Kind], is_author_proved: bool) -> Tokens {
    let seen = kinds.iter().enumerate().map(|(place, &kind)| Seen {
        token: place as u64,
        kind,
        words: (kind == Kind::Word).then(|| format!("word{place}").into()),
    });
    Tokens {
        seen: seen.collect(),
        pictures: Vec::new(),
        is_author_proved,
        author: Kind::AuthorDomain,
    }
}

fn counts(spam: u32, wanted: u32) -> Counts {
    Counts { spam, wanted }
}

fn learned(spam: u32, wanted: u32, tokens: Vec<Counts>) -> Learned {
    Learned {
        examples: counts(spam, wanted),
        tokens,
        pictures: Counts::default(),
    }
}

const WORDS: [Kind; 20] = [Kind::Word; 20];

/// A message with as many words of its own as common ones, those of the language.
const TEXT: [Kind; 40] = [Kind::Word; 40];

/// What was learned of [`TEXT`], whose own words are in `own` examples and whose common
/// ones are in nearly all.
fn of_text(examples: Counts, own: Counts) -> Learned {
    let common = counts(examples.spam * 9 / 10, examples.wanted * 9 / 10);
    let tokens = [vec![own; 20], vec![common; 20]].concat();
    learned(examples.spam, examples.wanted, tokens)
}

fn alone(tokens: &Tokens, learned: &Learned) -> Judgement {
    judge(tokens, learned, &Supplement::default())
}

#[test]
fn what_nobody_trained_says_nothing() {
    let tokens = tokens(&WORDS, true);
    let none = alone(&tokens, &learned(0, 0, vec![Counts::default(); 20]));
    assert_eq!(none, Judgement::default());
    let spam_alone = learned(30, 0, vec![counts(30, 0); 20]);
    assert_eq!(alone(&tokens, &spam_alone), Judgement::default());
    let others = Supplement {
        spam: Some(vec![0.5; 20]),
        wanted: Some(vec![0.0; 20]),
    };
    let helped = judge(&tokens, &spam_alone, &others);
    assert_eq!(helped.points, MOST_OF_FEW);
    // Without examples of the other label, nothing can be compared.
    let half = Supplement {
        wanted: None,
        ..others
    };
    assert_eq!(judge(&tokens, &spam_alone, &half), Judgement::default());
}

#[test]
fn an_account_that_learned_enough_tells_its_spam() {
    let text = tokens(&TEXT, false);
    let tokens = tokens(&WORDS, false);
    let sure = SPAM_EXAMPLES_SURE;
    let spam = alone(&text, &of_text(counts(sure, sure), counts(120, 2)));
    assert_eq!(spam.points, MOST);
    assert!(spam.probability.expect("known") > 0.99);
    assert_eq!(spam.words.len(), SPAM_WORDS_NAMED_MAX);
    // A word as common in both says nothing, however few examples of one there
    // are.
    let common = alone(&tokens, &learned(1_000, 50, vec![counts(400, 20); 20]));
    assert_eq!(common, Judgement::default());
}

#[test]
fn the_other_accounts_fade_one_example_at_a_time() {
    let tokens = tokens(&TEXT, false);
    let others = Supplement {
        spam: Some([vec![0.3; 20], vec![0.9; 20]].concat()),
        wanted: Some([vec![0.01; 20], vec![0.9; 20]].concat()),
    };
    let mut before: Option<i32> = None;
    for examples in 0..=SPAM_EXAMPLES_SURE + 5 {
        let known = of_text(counts(examples, examples), counts(examples * 3 / 10, 0));
        let points = judge(&tokens, &known, &others).points.in_hundredths();
        if let Some(before) = before {
            assert!(
                (points - before).abs() <= 10,
                "{examples}: {before}, {points}"
            );
        }
        before = Some(points);
    }
    assert_eq!(before, Some(MOST.in_hundredths()));
}

#[test]
fn only_a_proved_author_the_account_wants_takes_points_away() {
    let mut kinds = WORDS.to_vec();
    kinds.push(Kind::AuthorDomain);
    let wanted = learned(200, 200, vec![counts(0, 60); 21]);
    let points = |is_proved, known: &Learned| alone(&tokens(&kinds, is_proved), known).points;
    assert_eq!(points(true, &wanted), Score::points(-3));
    assert_eq!(points(false, &wanted), Score::ZERO);
    // The words alone, however many, take nothing away.
    let mut stranger = wanted.clone();
    stranger.tokens[20] = Counts::default();
    assert_eq!(points(true, &stranger), Score::ZERO);
    // Nor do those who vouch for the author in other accounts.
    let mut rates = vec![0.0; 21];
    rates[20] = 0.9;
    let others = Supplement {
        spam: Some(vec![0.0; 21]),
        wanted: Some(rates),
    };
    stranger.examples = counts(199, 199);
    let judged = judge(&tokens(&kinds, true), &stranger, &others);
    assert_eq!(judged.points, Score::ZERO);
}

#[test]
fn a_picture_counts_as_one_token_whatever_the_words() {
    let kinds = [Kind::Word, Kind::Link, Kind::AuthorName, Kind::Charset];
    let mut known = learned(200, 200, vec![counts(40, 0); 4]);
    assert_eq!(alone(&tokens(&kinds, false), &known).probability, None);
    known.pictures = counts(40, 0);
    assert!(alone(&tokens(&kinds, false), &known).points > Score::ZERO);
}

#[test]
fn how_a_message_is_made_is_not_enough() {
    let kinds = [Kind::Structure; 20];
    let known = learned(200, 200, vec![counts(150, 0); 20]);
    assert_eq!(alone(&tokens(&kinds, false), &known), Judgement::default());
}

#[test]
fn a_word_only_the_others_know_is_not_named() {
    let tokens = tokens(&WORDS, false);
    let mut own = vec![Counts::default(); 20];
    own[3] = counts(5, 0);
    let others = Supplement {
        spam: Some(vec![0.5; 20]),
        wanted: Some(vec![0.0; 20]),
    };
    let judged = judge(&tokens, &learned(10, 10, own), &others);
    assert!(judged.points > Score::ZERO);
    assert_eq!(judged.words, ["word3"]);
    assert!(!format!("{judged:?}").contains("word"));
}

/// Whoever writes both spam and wanted mail is judged by what the account has more of.
#[test]
fn an_author_the_account_has_more_spam_of_takes_nothing_away() {
    let kinds = [&WORDS[..], &[Kind::AuthorDomain]].concat();
    let with = |author| {
        let known = learned(200, 200, [vec![counts(0, 60); 20], vec![author]].concat());
        alone(&tokens(&kinds, true), &known).points
    };
    assert_eq!(with(counts(80, 20)), Score::ZERO);
    assert_eq!(with(counts(20, 80)), Score::points(-3));
}

/// Where anybody has an address, the domain vouches for nobody.
#[test]
fn an_author_is_known_by_what_tells_them_from_others() {
    let kinds = [&WORDS[..], &[Kind::AuthorDomain, Kind::AuthorAddress]].concat();
    let points = |author, address| {
        let of_words = vec![counts(0, 60); 20];
        let known = [of_words, vec![counts(0, 60), address]].concat();
        let tokens = Tokens {
            author,
            ..tokens(&kinds, true)
        };
        alone(&tokens, &learned(200, 200, known)).points
    };
    let nobody = Counts::default();
    assert_eq!(points(Kind::AuthorDomain, nobody), Score::points(-3));
    assert_eq!(points(Kind::AuthorAddress, nobody), Score::ZERO);
    assert_eq!(points(Kind::AuthorAddress, counts(0, 1)), Score::points(-3));
}

/// The points against a proved author are the share of spam in what the account has of
/// them.
#[test]
fn wanted_mail_of_a_proved_author_weighs_against_the_points() {
    let kinds = [&TEXT[..], &[Kind::AuthorDomain]].concat();
    let sure = SPAM_EXAMPLES_SURE;
    let points = |is_proved, author| {
        let mut known = of_text(counts(sure, sure), counts(120, 2));
        known.tokens.push(author);
        alone(&tokens(&kinds, is_proved), &known).points
    };
    assert_eq!(points(true, counts(9, 0)), MOST);
    assert_eq!(points(true, counts(9, 3)), part_of(MOST, 0.75));
    assert_eq!(points(true, counts(0, 1)), Score::ZERO);
    assert_eq!(points(false, counts(0, 1)), MOST);
}

/// Each of these words is in as many examples of spam, and in none of wanted mail.
#[test]
fn points_grow_with_the_examples_the_words_are_in() {
    let (text, sure) = (tokens(&TEXT, false), SPAM_EXAMPLES_SURE);
    let points = (0..=SPAM_EXAMPLES_SEVERAL).map(|several| {
        let known = of_text(counts(sure, sure), counts(several, 0));
        alone(&text, &known).points
    });
    let points: Vec<_> = points.collect();
    println!("{points:?}");
    assert_eq!(points[0], Score::ZERO);
    assert!(points[1] <= MOST_OF_FEW);
    assert!(points.is_sorted() && points[3] < Score::points(3));
    assert_eq!(points[points.len() - 1], MOST);
}

/// What only spam has of a language is no evidence, until the account wants mail that
/// has it as well.
#[test]
fn the_common_words_have_to_be_in_wanted_mail_too() {
    let (text, sure) = (tokens(&TEXT, false), SPAM_EXAMPLES_SURE);
    let points = |common_in_wanted| {
        let common = counts(sure * 9 / 10, common_in_wanted);
        let known = [vec![counts(120, 2); 20], vec![common; 20]].concat();
        alone(&text, &learned(sure, sure, known)).points
    };
    for few in [0, 4, sure / 10] {
        assert_eq!(points(few), MOST_OF_FEW, "{few}");
    }
    assert_eq!(points(sure * 9 / 10), MOST);
}

/// The most that is counted is the most that says something, not the least.
#[test]
fn the_tokens_that_say_the_most_are_counted() {
    let most = SPAM_TOKENS_COUNTED_MAX;
    let kinds = vec![Kind::Word; 2 * most];
    let known = [vec![counts(100, 0); most], vec![counts(10, 30); most]].concat();
    let judged = alone(&tokens(&kinds, false), &learned(400, 400, known));
    assert!(judged.probability.expect("known") > 0.99, "{judged:?}");
}

/// What the others learned makes a message spam sooner, and never wanted.
#[test]
fn the_others_take_no_points_away() {
    let kinds = [&WORDS[..], &[Kind::AuthorDomain]].concat();
    let known = learned(100, 100, vec![counts(0, 60); 21]);
    let others = Supplement {
        spam: Some(vec![0.0; 21]),
        wanted: Some(vec![0.6; 21]),
    };
    let half = Score::hundredths(-150);
    assert_eq!(judge(&tokens(&kinds, true), &known, &others).points, half);
    assert_eq!(alone(&tokens(&kinds, true), &known).points, half);
    let close = |one: f64, other: f64| (one - other).abs() < 1e-9;
    assert!(close(trust(0.0, true), 0.6) && close(trust(0.5, true), 0.8));
    assert!(close(trust(0.5, false), 0.5) && close(trust(1.0, true), 1.0));
}

/// The numbers of the method, worked out by hand.
#[test]
fn the_method_is_that_of_robinson_and_fisher() {
    let close = |one: f64, other: f64| (one - other).abs() < 1e-6;
    // One of a hundred: half of what is known is that nothing is.
    assert!(close(likeness(1.0, 100.0, 0.0, 100.0), 0.75));
    assert!(close(likeness(0.0, 100.0, 4.0, 100.0), 0.1));
    // As in 100 of each: four of 1,000 are no more than one of 250.
    assert!(close(likeness(10.0, 1_000.0, 0.0, 100.0), 0.75));
    assert!(close(likeness(0.0, 1_000.0, 0.0, 50.0), UNKNOWN));
    let telling = (0..10).map(|token| Telling {
        likeness: 0.75,
        spam: 1.0,
        token,
        kind: Some(Kind::Word),
        words: None,
    });
    let message = Known {
        telling: telling.collect(),
        in_examples: Vec::new(),
        spams: 100.0,
        wanteds: 100.0,
    };
    let probability = message.probability(1).expect("enough");
    assert!(close(probability, 0.902_420), "{probability}");
    // Nobody speaks for spam that is in one example, when two are asked for.
    assert_eq!(message.probability(2), None);
}

/// Words a little more common in spam say nothing, however many there are.
#[test]
fn what_is_nearly_as_common_in_both_says_nothing() {
    let kinds = [Kind::Word; 200];
    let known = learned(400, 400, vec![counts(60, 40); 200]);
    assert_eq!(alone(&tokens(&kinds, false), &known), Judgement::default());
}

#[test]
fn only_words_that_speak_for_the_verdict_are_named() {
    let kinds = [Kind::Word; 21];
    let named = |telling, other| {
        let known = learned(200, 200, [vec![other], vec![telling; 20]].concat());
        alone(&tokens(&kinds, false), &known).words
    };
    // The first is the strongest of all, for the other side.
    for (telling, other) in [
        (counts(0, 60), counts(150, 0)),
        (counts(60, 0), counts(0, 150)),
    ] {
        let words = named(telling, other);
        assert_eq!(words.len(), SPAM_WORDS_NAMED_MAX, "{words:?}");
        assert!(!words.contains(&"word0".to_owned()), "{words:?}");
    }
}

/// A word the account has in wanted mail alone would say, were it named, that the
/// others have it in spam.
#[test]
fn a_word_only_the_others_have_in_spam_is_not_named() {
    let tokens = tokens(&WORDS, false);
    let mut own = vec![counts(0, 1); 20];
    own[3] = counts(5, 0);
    let others = Supplement {
        spam: Some(vec![0.9; 20]),
        wanted: Some(vec![0.0; 20]),
    };
    let judged = judge(&tokens, &learned(10, 10, own), &others);
    assert!(judged.probability.expect("known") > 0.9);
    assert_eq!(judged.words, ["word3"]);
}

/// The most and the least there can be, and anything between.
#[test]
fn points_stay_in_their_bounds_whatever_was_learned() {
    let most = u32::try_from(SPAM_EXAMPLES_PER_LABEL_MAX).expect("small");
    let mut state = 1_u64;
    let mut below = move |bound: u32| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        u32::try_from(state >> 33).expect("31 bits") % bound
    };
    let kinds = [Kind::Word, Kind::Pair, Kind::AuthorDomain, Kind::Structure];
    let mut has_the_most_of_few = false;
    for case in 0..3_000 {
        let examples = [0, 1, 20, 199, 200, most];
        let pick = |below: &mut dyn FnMut(u32) -> u32| examples[below(6) as usize];
        let (spam, wanted) = (pick(&mut below), pick(&mut below));
        let kinds: Vec<_> = (0..below(400)).map(|_| kinds[below(4) as usize]).collect();
        let leaning = below(4);
        let known = kinds.iter().map(|_| match leaning {
            0 => counts(spam, 0),
            1 => counts(0, wanted),
            _ => counts(below(spam + 1), below(wanted + 1)),
        });
        let known = learned(spam, wanted, known.collect());
        let others = Supplement {
            spam: (below(2) == 0).then(|| vec![1.0; kinds.len()]),
            wanted: (below(2) == 0).then(|| vec![0.0; kinds.len()]),
        };
        let is_proved = below(2) == 0;
        let judged = judge(&tokens(&kinds, is_proved), &known, &others);
        let least = if is_proved {
            Score::points(-3)
        } else {
            Score::ZERO
        };
        let is_small = spam.min(wanted) < SPAM_EXAMPLES_ENOUGH;
        let highest = if is_small { MOST_OF_FEW } else { MOST };
        has_the_most_of_few |= is_small && judged.points == MOST_OF_FEW;
        assert!(
            (least..=highest).contains(&judged.points),
            "{case}: {judged:?}"
        );
        if let Some(probability) = judged.probability {
            assert!((0.0..=1.0).contains(&probability), "{case}: {probability}");
        }
    }
    assert!(has_the_most_of_few);
    let sure = |counted| {
        let known = learned(most, most, vec![counted; 400]);
        alone(&tokens(&[Kind::Word; 400], false), &known)
            .probability
            .expect("known")
    };
    assert!(sure(counts(most, 0)) > 0.999_999);
    assert!(sure(counts(0, most)) < 0.000_001);
}

/// What the others lend of a rare word is less than one example, of either label.
#[test]
fn a_rare_word_of_the_others_says_as_much_for_spam_as_against_it() {
    let tokens = tokens(&WORDS, false);
    let judged = |spam: f32, wanted: f32| {
        let others = Supplement {
            spam: Some(vec![spam; 20]),
            wanted: Some(vec![wanted; 20]),
        };
        let own = learned(10, 10, vec![Counts::default(); 20]);
        judge(&tokens, &own, &others).probability
    };
    let spam = judged(0.0048, 0.0).expect("known");
    let wanted = judged(0.0, 0.0048).expect("known");
    assert!(spam > 0.8, "{spam}");
    assert!((spam + wanted - 1.0).abs() < 1e-9, "{spam} and {wanted}");
}

/// A message whose first `known` pairs of `all` are in so many examples, beside words
/// that say it is spam.
fn with_pairs(known: usize, all: usize, of_known: Counts) -> Judgement {
    let sure = SPAM_EXAMPLES_SURE;
    let kinds = [&TEXT[..], &vec![Kind::Pair; all]].concat();
    let mut learned = of_text(counts(sure, sure), counts(120, 2));
    learned.tokens.extend(vec![of_known; known]);
    learned.tokens.extend(vec![Counts::default(); all - known]);
    alone(&tokens(&kinds, false), &learned)
}

/// Each condition of a known pair by itself, on both sides of its bound.
#[test]
fn only_known_pairs_let_learned_words_decide() {
    let Decides::WithKnownPairs {
        count,
        of_a_hundred,
    } = Weights::IN_USE.decides
    else {
        panic!("the server decides otherwise");
    };
    let (count, part) = (count as usize, of_a_hundred as usize);
    let most = count * 100 / part;
    let known = counts(120, 0);
    assert!(with_pairs(count, most, known).may_decide);
    assert!(!with_pairs(count - 1, count, known).may_decide);
    assert!(!with_pairs(count, most + 1, known).may_decide);
    // In enough examples of spam, and hardly in wanted mail.
    let with = |spam, wanted| with_pairs(most, most, counts(spam, wanted)).may_decide;
    assert!(with(SPAM_EXAMPLES_SEVERAL, 0) && !with(SPAM_EXAMPLES_SEVERAL - 1, 0));
    assert!(with(120, 6) && !with(120, 7));
    // Words that stand alone are none, however many.
    let words = of_text(counts(400, 400), counts(120, 2));
    let judged = alone(&tokens(&TEXT, false), &words);
    assert_eq!((judged.points, judged.may_decide), (MOST, false));
}

/// A sender who writes honest texts into their spam makes the pairs of each known only
/// as far as they send that one often: of many examples it takes one in a hundred.
#[test]
fn a_text_in_few_of_many_spam_messages_makes_no_pair_known() {
    let examples = counts(1_000, 1_000);
    let is_known = |spam| {
        let mut pairs = Pairs::default();
        pairs.add(counts(spam, 0), examples);
        pairs.known == 1
    };
    assert!(!is_known(9) && is_known(10));
}

#[test]
fn what_the_others_learned_decides_nothing() {
    let kinds = [Kind::Pair; 100];
    let others = Supplement {
        spam: Some(vec![0.9; 100]),
        wanted: Some(vec![0.0; 100]),
    };
    let own = learned(0, 0, vec![Counts::default(); 100]);
    let judged = judge(&tokens(&kinds, false), &own, &others);
    assert!(judged.points > Score::ZERO && !judged.may_decide);
}

/// Whatever they are, words that may not decide leave a message with all the ordinary
/// signs there can be, and a missing proof of its author, out of Junk.
#[test]
fn words_that_may_not_decide_share_the_bound_of_the_ordinary_signs() {
    let judged = |points, may_decide| Judgement {
        points,
        may_decide,
        ..Judgement::default()
    };
    let junk = Score::points(SPAM_JUNK_THRESHOLD_DEFAULT);
    // Forwarded mail has more points for its proof, and leaves less to the others.
    for proof in (150..=300).map(Score::hundredths) {
        let ordinary = ordinary::most(proof);
        let beside = judged(MOST, false).beside(ordinary, proof);
        assert!(ordinary + proof + beside < junk);
        assert_eq!(judged(MOST, true).beside(ordinary, proof), MOST);
    }
    let doubt = SenderAuthentication::IN_DOUBT;
    for ordinary in (0..=ordinary::MOST.in_hundredths()).map(Score::hundredths) {
        let beside = judged(MOST, false).beside(ordinary, doubt);
        assert!(beside >= MOST_OF_FEW);
        assert!(ordinary + doubt + beside < junk);
        assert_eq!(judged(MOST, true).beside(ordinary, doubt), MOST);
        // What few examples say has its place whatever there is, and what speaks for a
        // message is never held back.
        assert_eq!(
            judged(MOST_OF_FEW, false).beside(ordinary, doubt),
            MOST_OF_FEW
        );
        let wanted = Score::points(-3);
        assert_eq!(judged(wanted, false).beside(ordinary, doubt), wanted);
    }
}
