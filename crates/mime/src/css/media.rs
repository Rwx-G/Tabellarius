//! The conditions a rule is under: media queries, and those nobody here
//! works out.

use std::sync::Arc;

use super::tokens::Token;
use super::written;

/// Whether something is so, for a page whose reader is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Holds {
    No,
    Maybe,
    Yes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Condition {
    /// The media queries to write around the rule, empty for none. `None`
    /// when the rule is not to be written. Shared: a block has those of the
    /// one around it, however many are in it.
    pub(crate) written: Option<Arc<str>>,
    /// Whether the rule applies on a screen.
    pub(crate) holds: Holds,
}

impl Condition {
    /// That of a rule without any.
    pub(crate) fn always() -> Self {
        Self {
            written: Some("".into()),
            holds: Holds::Yes,
        }
    }

    pub(crate) const UNKNOWN: Self = Self {
        written: None,
        holds: Holds::Maybe,
    };

    /// This condition, within `outer`. Only one of them can be written.
    pub(crate) fn within(self, outer: &Self) -> Self {
        let written = match (&outer.written, self.written) {
            (Some(outer), Some(own)) if outer.is_empty() => Some(own),
            (Some(outer), Some(own)) if own.is_empty() => Some(outer.clone()),
            _ => None,
        };
        Self {
            written,
            holds: self.holds.min(outer.holds),
        }
    }
}

/// The types of media a query may name.
const TYPES: &[&str] = &["all", "print", "screen"];

/// What a query may ask of the screen. None tells more of the reader than
/// what a page needs to be read there.
const FEATURES: &[&str] = &[
    "-webkit-device-pixel-ratio",
    "-webkit-max-device-pixel-ratio",
    "-webkit-min-device-pixel-ratio",
    "device-width",
    "height",
    "max-device-height",
    "max-device-width",
    "max-height",
    "max-resolution",
    "max-width",
    "min-device-height",
    "min-device-width",
    "min-height",
    "min-resolution",
    "min-width",
    "orientation",
    "prefers-color-scheme",
    "prefers-reduced-motion",
    "resolution",
    "width",
];

/// The condition of `@media`, or of the `media` attribute of a sheet.
pub(crate) fn media(prelude: &[Token<'_>]) -> Condition {
    let tokens: Vec<&Token<'_>> = prelude
        .iter()
        .filter(|token| **token != Token::Space)
        .collect();
    if tokens.is_empty() {
        return Condition::always();
    }
    let mut written = String::new();
    let mut holds = Holds::No;
    for tokens in tokens.split(|token| **token == Token::Comma) {
        // A query a browser does not know does not hold there. It may know one
        // that is not known here.
        let Some((query, applies)) = query(tokens) else {
            holds = holds.max(Holds::Maybe);
            continue;
        };
        if !written.is_empty() {
            written.push(',');
        }
        written.push_str(&query);
        holds = holds.max(applies);
    }
    match written.as_str() {
        "" => Condition::UNKNOWN,
        // Nothing to write around the rule.
        "all" | "screen" => Condition::always(),
        _ => Condition {
            written: Some(written.into()),
            holds,
        },
    }
}

fn name<'t>(token: Option<&&'t Token<'_>>) -> Option<&'t str> {
    match token {
        Some(Token::Ident(name)) => Some(name),
        _ => None,
    }
}

fn one_of(list: &[&'static str], name: &str) -> Option<&'static str> {
    list.iter()
        .copied()
        .find(|known| known.eq_ignore_ascii_case(name))
}

/// One query as it is written, and whether it holds on a screen.
fn query(mut tokens: &[&Token<'_>]) -> Option<(String, Holds)> {
    let mut written = String::new();
    let mut holds = Holds::Yes;
    let mut is_denied = false;
    if let Some(first) = name(tokens.first()) {
        let modifier = one_of(&["not", "only"], first);
        if let Some(modifier) = modifier {
            is_denied = modifier == "not";
            written.push_str(modifier);
            written.push(' ');
            tokens = &tokens[1..];
        }
        let media = one_of(TYPES, name(tokens.first())?)?;
        if media == "print" {
            holds = Holds::No;
        }
        written.push_str(media);
        tokens = &tokens[1..];
        if !tokens.is_empty() {
            if !tokens[0].is_ident("and") {
                return None;
            }
            tokens = &tokens[1..];
            written.push_str(" and ");
        }
    } else if tokens.is_empty() {
        return None;
    }
    while !tokens.is_empty() {
        let end = tokens
            .iter()
            .position(|token| **token == Token::Close(')'))?;
        if *tokens[0] != Token::Open('(') {
            return None;
        }
        feature(&tokens[1..end], &mut written)?;
        holds = holds.min(Holds::Maybe);
        tokens = &tokens[end + 1..];
        if let Some(next) = tokens.first() {
            if !next.is_ident("and") || tokens.len() == 1 {
                return None;
            }
            written.push_str(" and ");
            tokens = &tokens[1..];
        }
    }
    let holds = match holds {
        Holds::Yes if is_denied => Holds::No,
        Holds::No if is_denied => Holds::Yes,
        holds => holds,
    };
    (!written.ends_with(" and ")).then_some((written, holds))
}

/// The features of a query that may be compared with a value.
const COMPARED: &[&str] = &[
    "device-height",
    "device-width",
    "height",
    "resolution",
    "width",
];

/// The sign of a comparison at the start of `tokens`, turned round when it is
/// `<`: that sign is never written, since it could end the style. Then whether
/// it was, and what is after it.
fn comparison<'s, 't, 'x>(
    tokens: &'s [&'t Token<'x>],
) -> Option<(&'static str, bool, &'s [&'t Token<'x>])> {
    match tokens {
        [Token::Delim('<'), Token::Delim('='), rest @ ..] => Some((">=", true, rest)),
        [Token::Delim('<'), rest @ ..] => Some((">", true, rest)),
        [Token::Delim('>'), Token::Delim('='), rest @ ..] => Some((">=", false, rest)),
        [Token::Delim('>'), rest @ ..] => Some((">", false, rest)),
        [Token::Delim('='), rest @ ..] => Some(("=", false, rest)),
        _ => None,
    }
}

/// `width>=400px`, `400px<=width` or `400px<=width<=600px`.
fn range(tokens: &[&Token<'_>], out: &mut String) -> Option<()> {
    let (one, rest) = tokens.split_first()?;
    let (sign, is_turned, rest) = comparison(rest)?;
    let (two, rest) = rest.split_first()?;
    let mut parts = vec![*one, *two];
    let mut signs = vec![sign];
    if !rest.is_empty() {
        let (other_sign, is_other_turned, rest) = comparison(rest)?;
        let [three] = rest else {
            return None;
        };
        // Both go the same way.
        if is_other_turned != is_turned || sign == "=" || other_sign == "=" {
            return None;
        }
        parts.push(three);
        signs.push(other_sign);
    }
    let compared = |token: &Token<'_>| name(Some(&token)).and_then(|it| one_of(COMPARED, it));
    let place = parts.iter().position(|token| compared(token).is_some())?;
    // The feature is alone or in the middle, and the rest are values.
    let is_whole = (parts.len() == 2 || place == 1)
        && parts.iter().enumerate().all(|(at, token)| {
            at == place || matches!(token, Token::Number(_) | Token::Dimension(..))
        });
    if !is_whole {
        return None;
    }
    if is_turned {
        parts.reverse();
        signs.reverse();
    }
    out.push('(');
    for (at, token) in parts.into_iter().enumerate() {
        if at > 0 {
            out.push_str(signs[at - 1]);
        }
        match compared(token) {
            Some(feature) => out.push_str(feature),
            None => written::token(token, out),
        }
    }
    out.push(')');
    Some(())
}

fn feature(tokens: &[&Token<'_>], out: &mut String) -> Option<()> {
    if tokens
        .iter()
        .any(|token| matches!(token, Token::Delim('<' | '=' | '>')))
    {
        return range(tokens, out);
    }
    let feature = one_of(FEATURES, name(tokens.first())?)?;
    out.push('(');
    out.push_str(feature);
    match &tokens[1..] {
        [] => {}
        [
            Token::Colon,
            value @ (Token::Number(_) | Token::Dimension(..) | Token::Ident(_)),
        ] => {
            out.push(':');
            written::token(value, out);
        }
        [
            Token::Colon,
            over @ Token::Number(_),
            Token::Delim('/'),
            under @ Token::Number(_),
        ] => {
            out.push(':');
            written::token(over, out);
            out.push('/');
            written::token(under, out);
        }
        _ => return None,
    }
    out.push(')');
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::tokens::Tokens;

    fn read(text: &str) -> Condition {
        media(&Tokens::new(text).collect::<Vec<_>>())
    }

    #[test]
    fn the_queries_of_newsletters_are_kept() {
        for (text, wanted) in [
            (
                "only screen and (max-width: 600px)",
                "only screen and (max-width:600px)",
            ),
            (
                "screen and (max-device-width:480px) and (orientation : portrait)",
                "screen and (max-device-width:480px) and (orientation:portrait)",
            ),
            (
                "(prefers-color-scheme: dark )",
                "(prefers-color-scheme:dark)",
            ),
            (
                "screen and (-webkit-min-device-pixel-ratio:0)",
                "screen and (-webkit-min-device-pixel-ratio:0)",
            ),
            ("PRINT, (MAX-WIDTH:1px)", "print,(max-width:1px)"),
            ("(width < 1px)", "(1px>width)"),
            ("(1px <= WIDTH)", "(width>=1px)"),
            ("(width=1px)", "(width=1px)"),
            (
                "screen and (400px<=width<600px)",
                "screen and (600px>width>=400px)",
            ),
            ("(600px>width>=400px)", "(600px>width>=400px)"),
        ] {
            let read = read(text);
            assert_eq!(read.written.as_deref(), Some(wanted), "{text}");
            assert_eq!(read.holds, Holds::Maybe, "{text}");
        }
    }

    #[test]
    fn a_query_that_is_not_known_is_not_written() {
        for text in [
            "(scripting: none)",
            "screen and",
            "screen (max-width:1px)",
            "(max-width:calc(1px))",
            "(max-width:1px",
            "and",
            "not",
            "screen and (max-width:1px) and",
            "(width<height)",
            "(1px<2px)",
            "(1px<width>2px)",
            "(1px=width=1px)",
            "(width<1px<2px)",
            "(orientation>1px)",
            "(min-width>1px)",
            "(scripting=none)",
            "(width<)",
            "(width<print)",
        ] {
            assert_eq!(read(text), Condition::UNKNOWN, "{text}");
        }
    }

    #[test]
    fn a_condition_says_whether_it_holds_on_a_screen() {
        for (text, holds) in [
            ("", Holds::Yes),
            ("screen", Holds::Yes),
            ("all, print", Holds::Yes),
            ("print", Holds::No),
            ("not print", Holds::Yes),
            ("not screen", Holds::No),
            ("print and (max-width:1px)", Holds::No),
            ("print, (max-width:1px)", Holds::Maybe),
        ] {
            assert_eq!(read(text).holds, holds, "{text}");
        }
        let within = read("(max-width:1px)").within(&read("print"));
        assert_eq!((within.written, within.holds), (None, Holds::No));
        let within = read("screen").within(&read("(max-width:1px)"));
        assert_eq!(within, read("(max-width:1px)"));
    }
}
