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
    assert_eq!(helped.points, Score::points(3));
    // Without examples of the other label, nothing can be compared.
    let half = Supplement {
        wanted: None,
        ..others
    };
    assert_eq!(judge(&tokens, &spam_alone, &half), Judgement::default());
}

#[test]
fn an_account_that_learned_enough_tells_its_spam() {
    let tokens = tokens(&WORDS, false);
    let spam = alone(&tokens, &learned(200, 200, vec![counts(60, 1); 20]));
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
    let tokens = tokens(&WORDS, false);
    let others = Supplement {
        spam: Some(vec![0.3; 20]),
        wanted: Some(vec![0.01; 20]),
    };
    let mut before: Option<i32> = None;
    for examples in 0..=SPAM_EXAMPLES_ENOUGH + 5 {
        let known = learned(examples, examples, vec![counts(examples * 3 / 10, 0); 20]);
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
        assert!(
            (least..=MOST).contains(&judged.points),
            "{case}: {judged:?}"
        );
        if let Some(probability) = judged.probability {
            assert!((0.0..=1.0).contains(&probability), "{case}: {probability}");
        }
    }
    let sure = |counted| {
        let known = learned(most, most, vec![counted; 400]);
        alone(&tokens(&[Kind::Word; 400], false), &known)
            .probability
            .expect("known")
    };
    assert!(sure(counts(most, 0)) > 0.999_999);
    assert!(sure(counts(0, most)) < 0.000_001);
}
