//! The properties that are kept, and what their values may hold.

use std::fmt::Write;

use super::length::{limited, number};
use super::says;
use super::sheet::Declaration;
use super::tokens::Token;
use super::written;

/// The properties that are kept: those that lay out and colour what is in the
/// page. The others are out by not being here: those that move an element out
/// of its place or over others, that add text, that run code in an old
/// browser, and the custom ones, whose value may say anything elsewhere.
const PROPERTIES: &[&str] = &[
    "-ms-text-size-adjust",
    "-webkit-text-size-adjust",
    "align-content",
    "align-items",
    "align-self",
    "background",
    "background-clip",
    "background-color",
    "background-image",
    "background-origin",
    "background-position",
    "background-repeat",
    "background-size",
    "border",
    "border-bottom",
    "border-bottom-color",
    "border-bottom-left-radius",
    "border-bottom-right-radius",
    "border-bottom-style",
    "border-bottom-width",
    "border-collapse",
    "border-color",
    "border-left",
    "border-left-color",
    "border-left-style",
    "border-left-width",
    "border-radius",
    "border-right",
    "border-right-color",
    "border-right-style",
    "border-right-width",
    "border-spacing",
    "border-style",
    "border-top",
    "border-top-color",
    "border-top-left-radius",
    "border-top-right-radius",
    "border-top-style",
    "border-top-width",
    "border-width",
    "box-shadow",
    "box-sizing",
    "caption-side",
    "clear",
    "color",
    "color-scheme",
    "column-gap",
    "direction",
    "display",
    "empty-cells",
    "flex",
    "flex-basis",
    "flex-direction",
    "flex-flow",
    "flex-grow",
    "flex-shrink",
    "flex-wrap",
    "float",
    "font",
    "font-family",
    "font-feature-settings",
    "font-size",
    "font-stretch",
    "font-style",
    "font-variant",
    "font-weight",
    "gap",
    "height",
    "hyphens",
    "justify-content",
    "letter-spacing",
    "line-height",
    "list-style",
    "list-style-image",
    "list-style-position",
    "list-style-type",
    "margin",
    "margin-block",
    "margin-block-end",
    "margin-block-start",
    "margin-bottom",
    "margin-inline",
    "margin-inline-end",
    "margin-inline-start",
    "margin-left",
    "margin-right",
    "margin-top",
    "max-height",
    "max-width",
    "min-height",
    "min-width",
    "object-fit",
    "opacity",
    "order",
    "outline",
    "overflow",
    "overflow-wrap",
    "overflow-x",
    "overflow-y",
    "padding",
    "padding-block",
    "padding-block-end",
    "padding-block-start",
    "padding-bottom",
    "padding-inline",
    "padding-inline-end",
    "padding-inline-start",
    "padding-left",
    "padding-right",
    "padding-top",
    "row-gap",
    "table-layout",
    "text-align",
    "text-decoration",
    "text-decoration-color",
    "text-decoration-line",
    "text-decoration-style",
    "text-indent",
    "text-overflow",
    "text-shadow",
    "text-size-adjust",
    "text-transform",
    "unicode-bidi",
    "vertical-align",
    "visibility",
    "white-space",
    "width",
    "word-break",
    "word-spacing",
    "word-wrap",
];

/// The properties whose value may name an image.
const WITH_IMAGE: &[&str] = &[
    "background",
    "background-image",
    "list-style",
    "list-style-image",
];

/// The functions a value may call, beside `url()`. One that is not here takes
/// the declaration with it: it could name an address, or say something a
/// browser works out from elsewhere.
const FUNCTIONS: &[&str] = &[
    "-webkit-calc",
    "calc",
    "clamp",
    "hsl",
    "hsla",
    "linear-gradient",
    "max",
    "min",
    "radial-gradient",
    "rgb",
    "rgba",
];

/// The property of this name, when it is one that is kept or that says how a
/// text shows.
pub(crate) fn property(name: &str) -> Option<&'static str> {
    PROPERTIES
        .iter()
        .copied()
        .find(|known| known.eq_ignore_ascii_case(name))
        .or_else(|| says::property(name))
}

/// Writes `declaration` at the end of `out` when all of it is kept. Each
/// address in it goes to `rewrite`; an image that gets none becomes `none`.
///
/// `root` is the size of the text of the page of the message, in pixels, when
/// a style sets one. The unit `rem` would be that of the page around, so it
/// is written in pixels then.
pub(crate) fn write(
    declaration: &Declaration<'_>,
    root: Option<f32>,
    rewrite: &mut dyn FnMut(&str) -> Option<String>,
    out: &mut String,
) {
    if PROPERTIES.binary_search(&declaration.name).is_err() {
        return;
    }
    let start = out.len();
    out.push_str(declaration.name);
    out.push(':');
    let value = out.len();
    if write_value(declaration, root, rewrite, out).is_none() || out[value..].trim().is_empty() {
        out.truncate(start);
        return;
    }
    if declaration.is_important {
        out.push_str(" !important");
    }
    out.push(';');
}

fn write_value(
    declaration: &Declaration<'_>,
    root: Option<f32>,
    rewrite: &mut dyn FnMut(&str) -> Option<String>,
    out: &mut String,
) -> Option<()> {
    // The whole value is looked at before an address is asked for.
    let mut open = 0_usize;
    let mut tokens = declaration.value.iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            Token::Url(_) if WITH_IMAGE.contains(&declaration.name) => {}
            Token::Function(name) if name.eq_ignore_ascii_case("url") => {
                if !WITH_IMAGE.contains(&declaration.name) {
                    return None;
                }
                quoted(&mut tokens)?;
            }
            Token::Function(name)
                if FUNCTIONS
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known)) =>
            {
                open += 1;
            }
            Token::Open('(') if open > 0 => open += 1,
            Token::Close(')') => open = open.checked_sub(1)?,
            Token::Delim('+' | '-' | '*') if open > 0 => {}
            Token::Ident(_)
            | Token::Hash(..)
            | Token::Text(_)
            | Token::Number(_)
            | Token::Percentage(_)
            | Token::Dimension(..)
            | Token::Space
            | Token::Comma
            | Token::Delim('/') => {}
            _ => return None,
        }
    }
    let mut is_apart = true;
    let mut tokens = declaration.value.iter().peekable();
    while let Some(token) = tokens.next() {
        let address = match token {
            Token::Url(address) => Some(address),
            Token::Function(name) if name.eq_ignore_ascii_case("url") => Some(quoted(&mut tokens)?),
            _ => None,
        };
        // Two tokens that touch could be read as one.
        let touches = matches!(token, Token::Space | Token::Comma | Token::Close(_));
        if !is_apart && !touches {
            out.push(' ');
        }
        match (address, token, root) {
            (Some(address), ..) => match rewrite(address) {
                Some(address) => written::url(&address, out),
                None => out.push_str("none"),
            },
            (None, Token::Dimension(times, unit), Some(root))
                if unit.eq_ignore_ascii_case("rem") =>
            {
                // Writing to a string does not fail.
                let _ = write!(out, "{}px", limited(number(times) * root));
            }
            _ => written::token(token, out),
        }
        is_apart = matches!(
            token,
            Token::Space | Token::Comma | Token::Function(_) | Token::Open(_)
        ) && address.is_none();
    }
    out.extend(std::iter::repeat_n(')', open));
    Some(())
}

/// The string of a `url("...")` whose name was read, up to its parenthesis.
fn quoted<'t, 'x>(
    tokens: &mut std::iter::Peekable<std::slice::Iter<'t, Token<'x>>>,
) -> Option<&'t std::borrow::Cow<'x, str>> {
    while tokens.next_if(|token| **token == Token::Space).is_some() {}
    let Some(Token::Text(address)) = tokens.next() else {
        return None;
    };
    while tokens.next_if(|token| **token == Token::Space).is_some() {}
    // At the end of the sheet the parenthesis may be missing.
    match tokens.next() {
        None | Some(Token::Close(')')) => Some(address),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::css::sheet::declarations;

    /// The declarations written, each address asked for between `<` and `>`.
    fn cleaned(text: &str) -> (String, Vec<String>) {
        let mut asked = Vec::new();
        let mut out = String::new();
        for declaration in declarations(text) {
            let mut rewrite = |address: &str| {
                asked.push(address.to_owned());
                (!address.starts_with("no")).then(|| format!("/{address}"))
            };
            write(&declaration, None, &mut rewrite, &mut out);
        }
        (out, asked)
    }

    #[test]
    fn every_name_of_the_lists_is_a_property_or_a_function_in_its_place() {
        for list in [PROPERTIES, FUNCTIONS] {
            assert!(list.is_sorted());
            assert!(list.iter().all(|name| *name == name.to_ascii_lowercase()));
        }
        assert!(WITH_IMAGE.iter().all(|name| PROPERTIES.contains(name)));
    }

    #[test]
    fn a_value_is_kept_as_it_means() {
        for (text, wanted) in [
            ("COLOR:Red", "color:Red;"),
            (
                "font:12px/1.5 'A b',serif",
                "font:12px / 1.5 \"A b\",serif;",
            ),
            (
                "width:calc( (1px + 2%)*3 )",
                "width:calc( (1px + 2%) * 3 );",
            ),
            ("margin:0 auto!important", "margin:0 auto !important;"),
            ("color:rgba(1,2,3,.4)", "color:rgba(1,2,3,.4);"),
            ("color:rgb(1,2,3", "color:rgb(1,2,3);"),
            ("color:#0a0b0c", "color:#0a0b0c;"),
            ("width:1px/**/2px", "width:1px 2px;"),
            (
                "width:min(100%,600px);margin-inline:auto",
                "width:min(100%,600px);margin-inline:auto;",
            ),
        ] {
            assert_eq!(cleaned(text).0, wanted, "{text}");
        }
    }

    #[test]
    fn what_is_not_known_takes_its_declaration_alone() {
        for text in [
            "position:fixed",
            "position:absolute",
            "behavior:url(a)",
            "-moz-binding:url(a)",
            "content:'x'",
            "--x:url(a)",
            "width:expression(alert(1))",
            "width:e\\78 pression(alert(1))",
            "color:var(--x)",
            "width:attr(title)",
            "width:env(x)",
            "background:image-set('a' 1x)",
            "background:-webkit-image-set(url(a) 1x)",
            "background:cross-fade(url(a),url(b))",
            "background:element(#a)",
            "background:src('a')",
            "background-position:(1px)",
            "margin:1px + 2px",
            "left:1px",
            "width:url(a)",
            "background:url('a' x)",
            "background:url(a b)",
            "background:'a\nb'",
            "color:red}",
            "color:{red}",
            "color:[red]",
            "color:red\\",
            "color:",
            "color:<red>",
            "filter:url(a)",
            "cursor:url(a)",
        ] {
            let (out, asked) = cleaned(&format!("{text};\nheight:1px"));
            assert!(out.is_empty() || out == "height:1px;", "{text}: {out}");
            assert!(asked.is_empty(), "{text}: {asked:?}");
        }
        assert_eq!(cleaned("position:fixed;height:1px").0, "height:1px;");
    }

    #[test]
    fn every_address_is_asked_for_and_only_the_answer_is_written() {
        for text in [
            "background:url(a)",
            "background:URL( 'a' )",
            "background:u\\72l(\"\\61\")",
            "background:url(\\61",
            "background:url('a",
        ] {
            assert_eq!(
                cleaned(text),
                ("background:url(\"/a\");".to_owned(), vec!["a".to_owned()]),
                "{text}"
            );
        }
        let (out, asked) = cleaned("background:url(no) #fff,url(a)");
        assert_eq!(out, "background:none #fff,url(\"/a\");");
        assert_eq!(asked, ["no", "a"]);
    }

    #[test]
    fn the_size_of_the_page_stays_that_of_the_message() {
        let written = |root| {
            let mut out = String::new();
            for declaration in declarations("margin:1.6rem -1REM 2em calc(1px + 1e99rem)") {
                write(&declaration, root, &mut |_| None, &mut out);
            }
            out
        };
        assert_eq!(
            written(Some(10.0)),
            "margin:16px -10px 2em calc(1px + 1000000000px);"
        );
        assert_eq!(
            written(None),
            "margin:1.6rem -1REM 2em calc(1px + 1e99rem);"
        );
    }
}
