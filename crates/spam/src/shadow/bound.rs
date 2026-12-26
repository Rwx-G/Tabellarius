//! The most spam there may be among messages of which an even draw is looked at.
//!
//! Whoever labels reads the bound on the way, and stops when it says what they
//! wait for. One that is made for a single look is then wrong much more often than
//! it says. This one holds at every look at once. It is a confidence sequence for
//! draws without replacement, from the ratio of a prior to its posterior
//! (Waudby-Smith and Ramdas, "Confidence sequences for sampling without
//! replacement", 2020).
//!
//! Suppose that some number of the messages are spam. The chance that a prior
//! gives to what was seen, over the chance that this number gives to it, begins at
//! one, and a further look leaves its mean as it is. So the probability that it
//! ever reaches [`ERROR_ONE_IN`] is one in that many at most (Ville's inequality).
//! A number for which it did is ruled out from then on.

/// How often what is said of a whole may be wrong, however often it is looked at:
/// one time in so many.
const ERROR_ONE_IN: u64 = 20;

/// The prior is beta-binomial. It has seen one spam, and so many wanted messages
/// for each message there is. It holds with any prior: this one costs little when
/// no spam is found or one, and stays close when there are more.
const WANTED_BEFORE: u64 = 2;

/// A number that is not negative, as a mantissa of 63 bits at most and a power of
/// two. Whoever multiplies it says to which side it is rounded, so that an error is
/// never on the side of a claim.
#[derive(Clone, Copy)]
struct Scaled {
    mantissa: u64,
    exponent: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rounded {
    Up,
    Down,
}

impl Scaled {
    const ONE: Self = Self {
        mantissa: 1,
        exponent: 0,
    };

    /// It, `by` times, `over` being what that is divided by.
    fn times(self, by: u64, over: u64, rounded: Rounded) -> Self {
        let up = |is_cut: bool| u128::from(is_cut && rounded == Rounded::Up);
        let product = u128::from(self.mantissa) * u128::from(by);
        if product == 0 {
            return Self {
                mantissa: 0,
                exponent: 0,
            };
        }
        // To the top, for the quotient to have 64 bits at least.
        let shift = product.leading_zeros();
        let (product, over) = (product << shift, u128::from(over));
        let quotient = product / over + up(!product.is_multiple_of(over));
        // 63 bits stay, and one more when the last is rounded up.
        let cut = 65 - quotient.leading_zeros();
        let kept = quotient >> cut;
        let mantissa = kept + up(kept << cut != quotient);
        Self {
            mantissa: mantissa as u64,
            exponent: self.exponent - i64::from(shift) + i64::from(cut),
        }
    }

    /// What orders it among others.
    fn order(self) -> (i64, u64) {
        let zeros = self.mantissa.leading_zeros();
        match self.mantissa.checked_shl(zeros) {
            Some(mantissa) => (self.exponent - i64::from(zeros), mantissa),
            None => (i64::MIN, 0),
        }
    }
}

/// The looks at an even draw out of `all` messages, on the supposition that `spam`
/// of them are.
pub(super) struct Looks {
    all: u64,
    spam: u64,
    drawn: u64,
    seen: u64,
    /// The chance that the prior gives to what was seen, or less.
    by_prior: Scaled,
    /// The chance that the supposition gives to it, or more.
    by_spam: Scaled,
}

impl Looks {
    /// None yet.
    pub(super) const fn new(all: u64, spam: u64) -> Self {
        Self {
            all,
            spam,
            drawn: 0,
            seen: 0,
            by_prior: Scaled::ONE,
            by_spam: Scaled::ONE,
        }
    }

    /// Looks at the next message of the draw, of which there is one.
    pub(super) fn look(&mut self, is_spam: bool) {
        let wanted = self.drawn - self.seen;
        let wanted_before = WANTED_BEFORE * self.all;
        let (by_prior, by_spam) = if is_spam {
            (1 + self.seen, self.spam.saturating_sub(self.seen))
        } else {
            let all_wanted = self.all.saturating_sub(self.spam);
            (wanted_before + wanted, all_wanted.saturating_sub(wanted))
        };
        let prior_all = 1 + wanted_before + self.drawn;
        let left = self.all - self.drawn;
        self.by_prior = self.by_prior.times(by_prior, prior_all, Rounded::Down);
        self.by_spam = self.by_spam.times(by_spam, left, Rounded::Up);
        self.drawn += 1;
        self.seen += u64::from(is_spam);
    }

    /// Whether so many are too many to be believed after these looks. Any larger
    /// number is too many then as well.
    pub(super) fn are_too_many(&self) -> bool {
        // The likeliest number, below which it would be too few that is ruled out.
        let likeliest = (self.seen * (self.all + 1)).checked_div(self.drawn);
        let claimed = self.by_prior.times(1, ERROR_ONE_IN, Rounded::Down);
        likeliest.is_some_and(|likeliest| likeliest <= self.spam)
            && claimed.order() >= self.by_spam.order()
    }
}

/// The most spam there may be among `all` messages, `looks` being what was seen of
/// an even draw, in its order, spam or not. What a look ruled out stays so.
pub(super) fn most_spam(all: u64, looks: &[bool]) -> u64 {
    let is_ruled_out = |spam: u64| {
        let mut so_far = Looks::new(all, spam);
        looks.iter().any(|is_spam| {
            so_far.look(*is_spam);
            so_far.are_too_many()
        })
    };
    let (mut possible, mut most) = (0, all);
    while possible < most {
        let middle = most - (most - possible) / 2;
        if is_ruled_out(middle) {
            most = middle - 1;
        } else {
            possible = middle;
        }
    }
    possible
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `drawn` looks, the last `seen` of which are spam.
    fn looks(drawn: usize, seen: usize) -> Vec<bool> {
        (0..drawn).map(|look| look >= drawn - seen).collect()
    }

    /// The numbers of spam that are ruled out by `looks`.
    fn ruled_out(all: u64, looks: &[bool]) -> Vec<bool> {
        let is_out = (0..=all).map(|spam| {
            let mut so_far = Looks::new(all, spam);
            looks.iter().for_each(|is_spam| so_far.look(*is_spam));
            so_far.are_too_many()
        });
        is_out.collect()
    }

    /// In whole numbers: of all the orders in which the messages can come, those
    /// where some look rules out the number of spam there is are one in twenty at
    /// most. That is whoever stops at the best moment.
    #[test]
    fn the_bound_holds_at_every_look_at_once() {
        for all in 1..=30_u64 {
            let orders: u128 = (1..=u128::from(all)).product();
            for spam in 0..=all {
                // The orders by the spam seen, each up to the look under way.
                let mut going = vec![(Looks::new(all, spam), 1_u128)];
                let mut wrong = 0;
                for drawn in 1..=all {
                    let mut next: Vec<(Looks, u128)> = Vec::new();
                    for (so_far, ways) in going {
                        let left = spam - so_far.seen;
                        for (is_spam, among) in [(false, all + 1 - drawn - left), (true, left)] {
                            if among == 0 {
                                continue;
                            }
                            let ways = ways * u128::from(among);
                            let mut after = Looks { ..so_far };
                            after.look(is_spam);
                            // What was seen is all that counts, not its order.
                            match next.iter_mut().find(|(one, _)| one.seen == after.seen) {
                                Some((_, more)) => *more += ways,
                                None => next.push((after, ways)),
                            }
                        }
                    }
                    let rest: u128 = (1..=u128::from(all - drawn)).product();
                    next.retain(|(so_far, ways)| {
                        let is_wrong = so_far.are_too_many();
                        wrong += u128::from(is_wrong) * ways * rest;
                        !is_wrong
                    });
                    going = next;
                }
                assert!(20 * wrong <= orders, "{spam} of {all}");
            }
        }
    }

    /// Two are spam, and whoever labels waits for "one at most". The chances are
    /// those of each look.
    #[test]
    fn who_waits_for_the_claim_is_wrong_one_time_in_twenty_at_most() {
        for all in [100, 200, 520, 2_000] {
            let mut going = vec![(Looks::new(all, 2), 1.0)];
            let mut wrong = 0.0;
            for drawn in 0..all {
                let mut next: Vec<(Looks, f64)> = Vec::new();
                for (so_far, chance) in going {
                    let spam = (2 - so_far.seen) as f64 / (all - drawn) as f64;
                    for (is_spam, chance) in [(false, chance * (1.0 - spam)), (true, chance * spam)]
                    {
                        if chance == 0.0 {
                            continue;
                        }
                        let mut after = Looks { ..so_far };
                        after.look(is_spam);
                        if after.are_too_many() {
                            wrong += chance;
                        } else if let Some((_, more)) =
                            next.iter_mut().find(|(one, _)| one.seen == after.seen)
                        {
                            *more += chance;
                        } else {
                            next.push((after, chance));
                        }
                    }
                }
                going = next;
            }
            assert!(wrong <= 0.05, "{all}: {wrong}");
            assert!(
                wrong > 0.03,
                "{all}: {wrong} is more careful than it has to be"
            );
        }
    }

    /// What it takes to show that one is spam at most, when none is found and when
    /// one is.
    #[test]
    fn what_one_at_most_takes() {
        for (all, none_found, one_found) in [
            (100, 81, 100),
            (200, 162, 199),
            (520, 422, 518),
            (2_000, 1_623, 1_989),
        ] {
            for (seen, expected) in [(0, none_found), (1, one_found)] {
                let shows = |drawn: &usize| {
                    let mut two = Looks::new(all, 2);
                    looks(*drawn, seen).iter().for_each(|one| two.look(*one));
                    two.are_too_many()
                };
                let takes = (seen..=all as usize).find(shows);
                assert_eq!(takes, Some(expected), "{all} {seen}");
            }
        }
    }

    /// The products are rounded, and against the claim: they stay by what the
    /// logarithms of the chances give.
    #[test]
    fn the_rounding_is_against_the_claim_and_small() {
        let (all, spam) = (3_000_u64, 40_u64);
        let mut so_far = Looks::new(all, spam);
        let (mut by_prior, mut by_spam) = (0.0_f64, 0.0_f64);
        for drawn in 0..2_500_u64 {
            let is_spam = drawn % 100 == 50;
            let seen = so_far.seen;
            let wanted = drawn - seen;
            let before = WANTED_BEFORE * all;
            let (prior, supposed) = if is_spam {
                (1 + seen, spam - seen)
            } else {
                (before + wanted, all - spam - wanted)
            };
            by_prior += (prior as f64 / (1 + before + drawn) as f64).ln();
            by_spam += (supposed as f64 / (all - drawn) as f64).ln();
            so_far.look(is_spam);
        }
        let logarithm = |number: Scaled| {
            (number.mantissa as f64).ln() + number.exponent as f64 * std::f64::consts::LN_2
        };
        assert!((logarithm(so_far.by_prior) - by_prior).abs() < 1e-8);
        assert!((logarithm(so_far.by_spam) - by_spam).abs() < 1e-8);

        let third = |rounded| Scaled::ONE.times(1, 3, rounded).times(3, 1, rounded);
        assert!(third(Rounded::Down).order() < Scaled::ONE.order());
        assert!(third(Rounded::Up).order() > Scaled::ONE.order());
        assert_eq!(
            third(Rounded::Up).times(0, 5, Rounded::Up).order(),
            (i64::MIN, 0)
        );
    }

    /// What the prior gives is never more than it is, and what the supposition
    /// gives never less.
    #[test]
    fn a_look_rounds_each_chance_against_the_claim() {
        let mut one = Looks::new(3, 1);
        one.look(false);
        // The number times `over`, and `by`, in the unit of its last bit.
        let products = |number: Scaled, by: u128, over: u128| {
            let unit = u32::try_from(-number.exponent).expect("below one");
            (u128::from(number.mantissa) * over, by << unit)
        };
        let (rounded, exact) = products(one.by_prior, 6, 7);
        assert!(rounded < exact);
        let (rounded, exact) = products(one.by_spam, 2, 3);
        assert!(rounded > exact);
    }

    /// The search takes it that a number above one that is ruled out is as well,
    /// and that a message counted as spam rules out nothing more.
    #[test]
    fn more_spam_is_never_easier_to_believe() {
        for all in 1..=40_u64 {
            for drawn in 0..=all as usize {
                let mut before = vec![true; all as usize + 1];
                for seen in 0..=drawn {
                    let out = ruled_out(all, &looks(drawn, seen));
                    assert!(out.is_sorted(), "{all} {drawn} {seen}: {out:?}");
                    let is_less = out.iter().zip(&before).all(|(now, then)| now <= then);
                    assert!(is_less, "{all} {drawn} {seen}");
                    before = out;
                }
            }
        }
    }

    #[test]
    fn what_was_seen_bounds_it() {
        assert_eq!(most_spam(0, &[]), 0);
        assert_eq!(most_spam(30, &[]), 30);
        for seen in 0..=30 {
            // The spam first: what comes late may have been ruled out before.
            let mut each = looks(30, seen);
            each.reverse();
            assert_eq!(most_spam(30, &each), seen as u64);
        }
        assert_eq!(most_spam(520, &looks(52, 0)), 28);
        // Once it was shown, a later spam does not take it back.
        let mut late = looks(422, 0);
        assert_eq!(most_spam(520, &late), 1);
        late.push(true);
        assert_eq!(most_spam(520, &late), 1);
        // The rule of three: some 3 in 3,000.
        let many = most_spam(1_000_000, &looks(3_000, 0));
        assert!((990..=1_100).contains(&many), "{many}");
    }
}
