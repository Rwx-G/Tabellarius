//! How many attributes a tag may have, told before the parser reads it.
//!
//! `html5ever` compares each attribute of a tag with all those before it. No
//! token leaves it before the tag ends, so the count has to come first. Only
//! the parser knows where a tag is a tag, and not a text of a comment or of a
//! script. So the scan takes every `<` for the start of one, and follows all
//! of these at once: a tag is in one of a few states, and for each state only
//! the one with the most attributes counts. The true tags are among them. The
//! count is then too high at worst, never too low.

use crate::steps::Steps;

/// Where in a tag a character is, as the tokenizer of the HTML standard has
/// it (section 13.2.5).
#[derive(Clone, Copy)]
enum State {
    TagName,
    BeforeName,
    Name,
    AfterName,
    BeforeValue,
    DoubleQuoted,
    SingleQuoted,
    Unquoted,
    AfterValue,
    SelfClosing,
}

const STATES: [State; 10] = [
    State::TagName,
    State::BeforeName,
    State::Name,
    State::AfterName,
    State::BeforeValue,
    State::DoubleQuoted,
    State::SingleQuoted,
    State::Unquoted,
    State::AfterValue,
    State::SelfClosing,
];

/// The state after `byte`, and whether an attribute starts with it. `None`
/// when the tag ends.
const fn after(state: State, byte: u8) -> Option<(State, bool)> {
    let is_space = matches!(byte, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ');
    let next = match (state, byte) {
        (State::DoubleQuoted, b'"') | (State::SingleQuoted, b'\'') => State::AfterValue,
        (State::DoubleQuoted | State::SingleQuoted, _) => state,
        (_, b'>') => return None,
        (State::Unquoted | State::TagName, _) if is_space => State::BeforeName,
        (State::Unquoted, _) => state,
        (State::BeforeValue, b'"') => State::DoubleQuoted,
        (State::BeforeValue, b'\'') => State::SingleQuoted,
        (State::BeforeValue, _) if is_space => state,
        (State::BeforeValue, _) => State::Unquoted,
        (_, b'/') => State::SelfClosing,
        (State::TagName, _) => state,
        (State::Name | State::AfterName, b'=') => State::BeforeValue,
        (State::Name | State::AfterName, _) if is_space => State::AfterName,
        (State::Name, _) => state,
        (_, _) if is_space => State::BeforeName,
        (_, _) => return Some((State::Name, true)),
    };
    Some((next, false))
}

/// The start of `text` in which no tag has more than `most` attributes. A tag
/// with more is not whole there, so the parser gives none. `None` once `go_on` says to
/// stop.
pub(super) fn bounded<'t>(
    text: &'t str,
    most: usize,
    go_on: &mut dyn FnMut() -> bool,
) -> Option<&'t str> {
    let mut steps = Steps::new(usize::MAX, go_on);
    let bytes = text.as_bytes();
    // For each state, the most attributes of a tag that may be in it.
    let mut counts: [Option<usize>; STATES.len()] = [None; STATES.len()];
    let mut at = 0;
    while at < bytes.len() {
        steps.take(1);
        if steps.is_stopped() {
            return None;
        }
        if counts.iter().all(Option::is_none) {
            let Some(next) = bytes[at..].iter().position(|&byte| byte == b'<') else {
                break;
            };
            at += next + 1;
            at += usize::from(bytes.get(at) == Some(&b'/'));
            if bytes.get(at).is_some_and(u8::is_ascii_alphabetic) {
                counts[State::TagName as usize] = Some(0);
                at += 1;
            }
            continue;
        }
        let byte = bytes[at];
        let mut next = [None; STATES.len()];
        for state in STATES {
            let Some(count) = counts[state as usize] else {
                continue;
            };
            if let Some((state, is_new)) = after(state, byte) {
                let count = count + usize::from(is_new);
                if count > most {
                    return Some(&text[..text.floor_char_boundary(at)]);
                }
                let known = &mut next[state as usize];
                *known = (*known).max(Some(count));
            }
        }
        // Another tag may start here, whatever the others are at.
        let starts = bytes[..at].ends_with(b"<") || bytes[..at].ends_with(b"</");
        if starts && byte.is_ascii_alphabetic() {
            let known = &mut next[State::TagName as usize];
            *known = (*known).max(Some(0));
        }
        counts = next;
        at += 1;
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use html5ever::buffer_queue::BufferQueue;
    use html5ever::tokenizer::states::RawKind;
    use html5ever::tokenizer::{
        TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
    };

    use super::*;
    use crate::choice::Choice;

    #[test]
    fn a_text_is_cut_in_the_tag_with_too_many_attributes() {
        for (text, wanted) in [
            ("<a b c><a b c>", "<a b c><a b c>"),
            ("<a b c d>", "<a b c "),
            ("x<a b/c/d>", "x<a b/c/"),
            ("<a b='c'd=e f>", "<a b='c'd=e "),
            ("<a b = 'c d e f' g>", "<a b = 'c d e f' g>"),
            ("</a b c d>", "</a b c "),
            ("a < b c d e f", "a < b c d e f"),
            ("<a \u{e9} \u{e9} \u{e9}>", "<a \u{e9} \u{e9} "),
            // A comment is no way round: its quote hides no tag.
            ("<!-- <a b=\" --><a b c d>", "<!-- <a b=\" --><a b c "),
            ("<a title='<b x y z'>", "<a title='<b x y "),
        ] {
            assert_eq!(bounded(text, 2, &mut || true), Some(wanted), "{text}");
        }
    }

    #[test]
    fn a_long_text_can_be_stopped_while_it_is_looked_at() {
        let text = "<a b c>".repeat(100_000);
        let mut asked = 0;
        let mut go_on = || {
            asked += 1;
            asked < 3
        };
        assert_eq!(bounded(&text, 2, &mut go_on), None);
        assert_eq!(asked, 3);
    }

    /// The most attributes a tag has, those that repeat a name left out.
    struct Most(Cell<usize>);

    impl TokenSink for Most {
        type Handle = ();

        fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
            if let Token::TagToken(tag) = token {
                self.0.set(self.0.get().max(tag.attrs.len()));
                if tag.kind == TagKind::StartTag && &*tag.name == "style" {
                    return TokenSinkResult::RawData(RawKind::Rawtext);
                }
            }
            TokenSinkResult::Continue
        }
    }

    const PIECES: &[&[u8]] = &[
        b"<a", b"</a", b"<style", b"</style", b"<!--", b"-->", b"<!", b"<?", b">", b"/", b" ",
        b"\t", b"\r", b"\n", b"\x0c", b"=", b"'", b"\"", b"b", b"c", b"d", b"<", b"&quot;",
    ];

    #[test]
    fn the_parser_never_finds_more_attributes() {
        let mut choice = Choice(0x5eed_0a77);
        let mut found = 0;
        for _ in 0..200_000 {
            let mut text = String::from_utf8(choice.row(PIECES, 40)).expect("pieces of UTF-8");
            // Each letter is another name, so none repeats.
            let mut names = 0_u32..;
            text = text
                .split_inclusive(['b', 'c', 'd'])
                .map(|piece| format!("{piece}{}", names.next().expect("a number")))
                .collect();
            let input = BufferQueue::default();
            input.push_back(bounded(&text, 2, &mut || true).expect("not stopped").into());
            let tokenizer = Tokenizer::new(Most(Cell::new(0)), TokenizerOpts::default());
            let _ = tokenizer.feed(&input);
            tokenizer.end();
            let most = tokenizer.sink.0.get();
            assert!(most <= 2, "{text}");
            found += usize::from(most == 2);
        }
        assert!(found > 1_000, "{found}");
    }
}
