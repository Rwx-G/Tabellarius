//! Lengths and numbers, those a function such as `calc()` works out included.

use super::tokens::Token;

/// No length and no number is past this: a page may ask for more than a float
/// holds, and a browser has a limit too.
const MOST: f32 = 1e9;

/// How deep the parentheses of a function are followed. What is deeper is not
/// worked out.
const DEPTH_MAX: usize = 16;

/// Lengths that do not depend on the page, in pixels.
const FIXED: &[(&str, f32)] = &[
    ("px", 1.0),
    ("pt", 4.0 / 3.0),
    ("pc", 16.0),
    ("in", 96.0),
    ("cm", 96.0 / 2.54),
    ("mm", 9.6 / 2.54),
    ("q", 2.4 / 2.54),
];

/// Units of the window, of a container or of the font, whose size is not
/// known here.
const UNKNOWN: &[&str] = &[
    "cap", "cqb", "cqh", "cqi", "cqmax", "cqmin", "cqw", "dvb", "dvh", "dvi", "dvmax", "dvmin",
    "dvw", "ic", "lh", "lvb", "lvh", "lvi", "lvmax", "lvmin", "lvw", "rcap", "rch", "rex", "ric",
    "rlh", "svb", "svh", "svi", "svmax", "svmin", "svw", "vb", "vh", "vi", "vmax", "vmin", "vw",
];

/// The functions worked out here.
const MATH: &[&str] = &["-moz-calc", "-webkit-calc", "calc", "clamp", "max", "min"];

/// Those a browser works out too. What they give is not looked for.
const OTHER_MATH: &[&str] = &[
    "abs", "acos", "asin", "atan", "atan2", "cos", "exp", "hypot", "log", "mod", "pow", "rem",
    "round", "sign", "sin", "sqrt", "tan",
];

fn is_in(list: &[&str], name: &str) -> bool {
    list.iter().any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether `name` is a function that gives a number or a length.
pub(crate) fn is_math(name: &str) -> bool {
    is_in(MATH, name) || is_in(OTHER_MATH, name)
}

/// The number a token was written with, never past [`MOST`].
pub(crate) fn number(text: &str) -> f32 {
    limited(text.parse().unwrap_or(0.0))
}

/// `value`, or the nearest one that is not past [`MOST`].
pub(crate) fn limited(value: f32) -> f32 {
    if value.is_nan() {
        return 0.0;
    }
    value.clamp(-MOST, MOST)
}

/// A length, as the sum of what it depends on.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct Length {
    pub(crate) pixels: f32,
    /// Times the size of the font.
    pub(crate) font: f32,
    /// Times the size of the font of the page.
    pub(crate) root: f32,
    /// Times what a percentage is of, for the property.
    pub(crate) share: f32,
    /// Whether something else is in it, such as the width of the window.
    pub(crate) is_open: bool,
}

impl Length {
    pub(crate) const ZERO: Self = Self {
        pixels: 0.0,
        font: 0.0,
        root: 0.0,
        share: 0.0,
        is_open: false,
    };

    pub(crate) const OPEN: Self = Self {
        is_open: true,
        ..Self::ZERO
    };

    pub(crate) const fn pixels(pixels: f32) -> Self {
        Self {
            pixels,
            ..Self::ZERO
        }
    }

    pub(crate) const fn times_font(font: f32) -> Self {
        Self { font, ..Self::ZERO }
    }

    fn parts(self) -> [f32; 4] {
        [self.pixels, self.font, self.root, self.share]
    }

    fn with(self, other: Self, both: impl Fn(f32, f32) -> f32) -> Self {
        Self {
            pixels: limited(both(self.pixels, other.pixels)),
            font: limited(both(self.font, other.font)),
            root: limited(both(self.root, other.root)),
            share: limited(both(self.share, other.share)),
            is_open: self.is_open || other.is_open,
        }
    }

    fn times(self, times: f32) -> Self {
        self.with(self, |part, _| part * times)
    }

    /// Whether this is surely less than nothing: a browser refuses it for a
    /// size.
    pub(crate) fn is_negative(self) -> bool {
        !self.is_open
            && self.parts().iter().all(|part| *part <= 0.0)
            && self.parts().iter().any(|part| *part < 0.0)
    }

    /// The lesser of the two, or the greater. One that is not known when it
    /// depends on the page which it is.
    fn either(self, other: Self, wants_less: bool) -> Self {
        let apart = self.with(other, |one, two| one - two);
        let (is_less, is_more) = (
            apart.parts().iter().all(|part| *part <= 0.0),
            apart.parts().iter().all(|part| *part >= 0.0),
        );
        if apart.is_open || !(is_less || is_more) {
            return Self::OPEN;
        }
        if is_less == wants_less { self } else { other }
    }

    /// This length where a percentage is one of `whole` pixels.
    pub(crate) fn of_a_whole(self, whole: f32) -> Self {
        Self {
            pixels: limited(self.pixels + limited(self.share * whole)),
            share: 0.0,
            ..self
        }
    }

    /// In pixels, for these sizes of the font and of that of the page, and for
    /// what a percentage is of when that is known.
    pub(crate) fn resolved(self, font: f32, root: f32, whole: Option<f32>) -> Option<f32> {
        if self.is_open {
            return None;
        }
        let share = match whole {
            Some(whole) => limited(self.share * whole),
            None if self.share == 0.0 => 0.0,
            None => return None,
        };
        Some(limited(
            self.pixels + limited(self.font * font) + limited(self.root * root) + share,
        ))
    }
}

/// What a number, a length or a function gives.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Amount {
    Number(f32),
    Length(Length),
    /// One of the two, not worked out.
    Unknown,
}

impl Amount {
    fn sum(self, other: Self, sign: f32) -> Option<Self> {
        Some(match (self, other) {
            (Self::Number(one), Self::Number(two)) => Self::Number(limited(one + sign * two)),
            (Self::Length(one), Self::Length(two)) => {
                Self::Length(one.with(two, |one, two| one + sign * two))
            }
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => return None,
        })
    }

    fn product(self, other: Self) -> Option<Self> {
        Some(match (self, other) {
            (Self::Number(one), Self::Number(two)) => Self::Number(limited(one * two)),
            (Self::Length(length), Self::Number(times))
            | (Self::Number(times), Self::Length(length)) => Self::Length(length.times(times)),
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => return None,
        })
    }

    fn quotient(self, other: Self) -> Option<Self> {
        match other {
            Self::Number(number) => self.product(Self::Number(limited(1.0 / number))),
            Self::Unknown => Some(Self::Unknown),
            Self::Length(_) => None,
        }
    }

    fn either(self, other: Self, wants_less: bool) -> Option<Self> {
        Some(match (self, other) {
            (Self::Number(one), Self::Number(two)) => Self::Number(if wants_less {
                one.min(two)
            } else {
                one.max(two)
            }),
            (Self::Length(one), Self::Length(two)) => Self::Length(one.either(two, wants_less)),
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => return None,
        })
    }
}

/// The amount at the start of `tokens`, and how many tokens it takes. `None`
/// when none is there, or one a browser does not take.
pub(crate) fn amount(tokens: &[Token<'_>]) -> Option<(Amount, usize)> {
    let mut reader = Reader { tokens, at: 0 };
    let amount = reader.value(0)?;
    Some((amount, reader.at))
}

struct Reader<'t, 'x> {
    tokens: &'t [Token<'x>],
    at: usize,
}

impl<'t, 'x> Reader<'t, 'x> {
    fn peek(&self) -> Option<&'t Token<'x>> {
        self.tokens.get(self.at)
    }

    fn skip_spaces(&mut self) -> bool {
        let start = self.at;
        while self.peek() == Some(&Token::Space) {
            self.at += 1;
        }
        self.at > start
    }

    /// Goes past what is open here, up to its parenthesis.
    fn skip_open(&mut self) {
        let mut open = 1_usize;
        while let Some(token) = self.peek() {
            self.at += 1;
            if token.closer().is_some() {
                open += 1;
            } else if matches!(token, Token::Close(_)) {
                open -= 1;
                if open == 0 {
                    return;
                }
            }
        }
    }

    /// One number, length or function. `depth` counts the calls: past
    /// [`DEPTH_MAX`] what is open is not looked at.
    fn value(&mut self, depth: usize) -> Option<Amount> {
        let token = self.peek()?;
        self.at += 1;
        match token {
            Token::Number(text) => Some(Amount::Number(number(text))),
            Token::Percentage(text) => Some(Amount::Length(Length {
                share: number(text) / 100.0,
                ..Length::ZERO
            })),
            Token::Dimension(text, unit) => length(number(text), unit).map(Amount::Length),
            Token::Function(name) if is_in(OTHER_MATH, name) => {
                self.skip_open();
                Some(Amount::Unknown)
            }
            Token::Function(name) if is_in(MATH, name) => self.function(name, depth),
            Token::Open('(') if depth > 0 => {
                if depth >= DEPTH_MAX {
                    self.skip_open();
                    return Some(Amount::Unknown);
                }
                let sum = self.sum(depth)?;
                self.ends()?;
                Some(sum)
            }
            Token::Ident(name) if depth > 0 => {
                let number = match name.to_ascii_lowercase().as_str() {
                    "e" => std::f32::consts::E,
                    "pi" => std::f32::consts::PI,
                    "infinity" => MOST,
                    "-infinity" => -MOST,
                    "nan" => 0.0,
                    _ => return None,
                };
                Some(Amount::Number(number))
            }
            _ => None,
        }
    }

    /// The parenthesis that ends, or the end of the sheet.
    fn ends(&mut self) -> Option<()> {
        self.skip_spaces();
        match self.peek() {
            None => Some(()),
            Some(Token::Close(')')) => {
                self.at += 1;
                Some(())
            }
            Some(_) => None,
        }
    }

    fn function(&mut self, name: &str, depth: usize) -> Option<Amount> {
        if depth >= DEPTH_MAX {
            self.skip_open();
            return Some(Amount::Unknown);
        }
        let mut amounts = vec![self.sum(depth)?];
        while self.peek() == Some(&Token::Comma) {
            self.at += 1;
            amounts.push(self.sum(depth)?);
        }
        self.ends()?;
        let is_clamp = name.eq_ignore_ascii_case("clamp");
        if is_clamp {
            let &[least, wanted, most] = amounts.as_slice() else {
                return None;
            };
            return wanted.either(most, true)?.either(least, false);
        }
        let wants_less = name.eq_ignore_ascii_case("min");
        if !wants_less && !name.eq_ignore_ascii_case("max") {
            return (amounts.len() == 1).then(|| amounts[0]);
        }
        let mut amounts = amounts.into_iter();
        let first = amounts.next()?;
        amounts.try_fold(first, |one, two| one.either(two, wants_less))
    }

    fn sum(&mut self, depth: usize) -> Option<Amount> {
        let mut sum = self.product(depth)?;
        loop {
            let is_apart = self.skip_spaces();
            let sign = match self.peek() {
                Some(Token::Delim('+')) => 1.0,
                Some(Token::Delim('-')) => -1.0,
                _ => return Some(sum),
            };
            self.at += 1;
            // `1px -2px` is no sum, nor is `1px+ 2px`.
            if !is_apart || self.peek() != Some(&Token::Space) {
                return None;
            }
            sum = sum.sum(self.product(depth)?, sign)?;
        }
    }

    fn product(&mut self, depth: usize) -> Option<Amount> {
        self.skip_spaces();
        let mut product = self.value(depth + 1)?;
        loop {
            let after = self.at;
            self.skip_spaces();
            let divides = match self.peek() {
                Some(Token::Delim('*')) => false,
                Some(Token::Delim('/')) => true,
                _ => {
                    self.at = after;
                    return Some(product);
                }
            };
            self.at += 1;
            self.skip_spaces();
            let other = self.value(depth + 1)?;
            product = if divides {
                product.quotient(other)?
            } else {
                product.product(other)?
            };
        }
    }
}

fn length(number: f32, unit: &str) -> Option<Length> {
    if let Some((_, pixels)) = FIXED
        .iter()
        .find(|(known, _)| unit.eq_ignore_ascii_case(known))
    {
        return Some(Length::pixels(limited(number * pixels)));
    }
    if is_in(UNKNOWN, unit) {
        return Some(if number == 0.0 {
            Length::ZERO
        } else {
            Length::OPEN
        });
    }
    match unit.to_ascii_lowercase().as_str() {
        "em" => Some(Length::times_font(number)),
        // Half of the size, for the fonts that say nothing else.
        "ex" | "ch" => Some(Length::times_font(number / 2.0)),
        "rem" => Some(Length {
            root: number,
            ..Length::ZERO
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::tokens::Tokens;

    fn read(text: &str) -> Option<Amount> {
        let tokens: Vec<_> = Tokens::new(text).collect();
        amount(&tokens).and_then(|(amount, taken)| (taken == tokens.len()).then_some(amount))
    }

    fn pixels(text: &str) -> Option<f32> {
        match read(text)? {
            Amount::Length(length) => length.resolved(10.0, 20.0, Some(50.0)),
            other => panic!("{text}: {other:?}"),
        }
    }

    #[test]
    fn an_amount_is_worked_out() {
        for (text, wanted) in [
            ("12pt", 16.0),
            ("1in", 96.0),
            ("-2em", -20.0),
            ("1ex", 5.0),
            ("2REM", 40.0),
            ("10%", 5.0),
            ("0vw", 0.0),
            ("calc(1px + 2 * 3px)", 7.0),
            ("calc((1px + 2px) * 3 - 1em / 2)", 4.0),
            ("-webkit-calc(100% - 2px)", 48.0),
            ("min(3px, 1px, 2px)", 1.0),
            ("max(3px,1px + 4px)", 5.0),
            ("clamp(1px,9px,3px)", 3.0),
            ("clamp(5px,1px,3px)", 5.0),
            ("calc(1px * infinity)", 1e9),
            ("calc(1px + (2px", 3.0),
        ] {
            assert_eq!(pixels(text), Some(wanted), "{text}");
        }
        assert_eq!(read("calc(2 * 3 - pi / pi)"), Some(Amount::Number(5.0)));
        assert_eq!(read("sqrt(4)"), Some(Amount::Unknown));
        for text in ["1vw", "min(1px,1em)", "calc(1px + 1dvh)"] {
            assert_eq!(pixels(text), None, "{text}");
        }
    }

    #[test]
    fn what_a_browser_does_not_take_is_none() {
        for text in [
            "1zz",
            "calc()",
            "calc(1px + 1)",
            "calc(1px * 1px)",
            "calc(1 / 1px)",
            "calc(1px+2px)",
            "calc(1px -2px)",
            "calc(1px 2px)",
            "calc(1px,2px)",
            "calc(foo)",
            "clamp(1px,2px)",
            "min(1px,)",
            "rgb(1)",
            "(1px)",
            "e",
            "1px 2px",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
    }

    #[test]
    fn no_amount_is_past_the_limit_or_not_a_number() {
        for text in [
            "1e99px",
            "calc(1e99px * 1e99 - 1e99px)",
            "calc(1px * nan)",
            "calc(1px / 0)",
            "calc(0px / 0)",
        ] {
            let pixels = pixels(text).expect("a length");
            assert!(pixels.abs() <= MOST, "{text}: {pixels}");
        }
        let deep = format!("calc({}1px", "(".repeat(100_000));
        assert_eq!(read(&deep), Some(Amount::Unknown));
    }
}
