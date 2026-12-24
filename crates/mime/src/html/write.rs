//! A tree written as HTML.
//!
//! No text and no value holds `<` or `>` as such, so what is written is cut
//! into the same tags wherever it is put, inside of an element that reads its
//! content as raw text included.

use super::elements::is_void;
use super::tree::{Id, Step, Tree};

/// Escapes `text` for between two tags.
pub(super) fn escaped(text: &str, out: &mut String) {
    escape(text, &['&', '<', '>', '\u{a0}', '\r'], out);
}

/// Escapes `text` for a value in double quotes.
fn escaped_value(text: &str, out: &mut String) {
    escape(text, &['&', '<', '>', '"', '\u{a0}', '\r'], out);
}

fn escape(text: &str, special: &[char], out: &mut String) {
    let mut rest = text;
    while let Some(at) = rest.find(special) {
        let (before, after) = rest.split_at(at);
        out.push_str(before);
        let mut characters = after.chars();
        out.push_str(match characters.next() {
            // By number, these two are read in half the time.
            Some('&') => "&#38;",
            Some('"') => "&#34;",
            Some('<') => "&lt;",
            Some('>') => "&gt;",
            Some('\u{a0}') => "&nbsp;",
            // Written as such it would be read as a line feed.
            _ => "&#13;",
        });
        rest = characters.as_str();
    }
    out.push_str(rest);
}

/// Writes what is in `top`.
pub(super) fn inside(tree: &Tree, top: Id, out: &mut String) {
    for step in tree.walk(top) {
        match step {
            Step::Enter(id) => {
                if let Some(text) = tree.text(id) {
                    escaped(text, out);
                }
                let Some(name) = tree.name(id) else {
                    continue;
                };
                out.push('<');
                out.push_str(name);
                for (name, value) in tree.attributes(id) {
                    out.push(' ');
                    out.push_str(name);
                    out.push_str("=\"");
                    escaped_value(value, out);
                    out.push('"');
                }
                out.push('>');
                // The parser drops a line feed at the start of this one.
                let starts_with_line_feed = name == "pre"
                    && tree
                        .children(id)
                        .next()
                        .and_then(|child| tree.text(child))
                        .is_some_and(|text| text.starts_with('\n'));
                if starts_with_line_feed {
                    out.push('\n');
                }
            }
            Step::Leave(id) => {
                if let Some(name) = tree.name(id).filter(|name| !is_void(name)) {
                    out.push_str("</");
                    out.push_str(name);
                    out.push('>');
                }
            }
        }
    }
}
