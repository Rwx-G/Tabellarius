//! What a text somebody wrote may hold when others read it back in a list,
//! a log or a terminal.

use std::borrow::Cow;

/// Whether `text` is shown as the one line it is stored as: it holds no
/// control character, no line or paragraph separator and no character that
/// changes the direction of the text around it.
///
/// ```
/// use tabellarius_types::text::is_one_line;
///
/// assert!(is_one_line("caf\u{e9} \u{5d0}"));
/// assert!(!is_one_line("two\nlines"));
/// assert!(!is_one_line("two\u{2028}lines"));
/// assert!(!is_one_line("\u{202e}desrever"));
/// ```
pub fn is_one_line(text: &str) -> bool {
    !text
        .chars()
        .any(|character| character.is_control() || breaks_or_turns_a_line(character))
}

/// `text` on one line, as [`is_one_line`] asks: a tab, a line break or a
/// separator becomes a space, and the marks right-to-left text is written
/// with disappear: they show nothing, and mail in Arabic or Hebrew is full
/// of them. Any other character refused there becomes U+FFFD, those that
/// reverse the text around them included, so what could deceive leaves a
/// trace.
///
/// ```
/// use tabellarius_types::text::one_line;
///
/// assert_eq!(one_line("caf\u{e9}"), "caf\u{e9}");
/// assert_eq!(one_line("two\nlines"), "two lines");
/// assert_eq!(one_line("\u{200f}\u{5d0}"), "\u{5d0}");
/// assert_eq!(one_line("invoice\u{202e}fdp.exe"), "invoice\u{fffd}fdp.exe");
/// ```
pub fn one_line(text: &str) -> Cow<'_, str> {
    if is_one_line(text) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.chars().filter_map(on_one_line).collect())
}

/// What [`one_line`] makes of one character, `None` when it disappears: for a
/// text too long to be copied.
///
/// ```
/// use tabellarius_types::text::on_one_line;
///
/// assert_eq!(on_one_line('\n'), Some(' '));
/// assert_eq!(on_one_line('\0'), Some('\u{fffd}'));
/// assert_eq!(on_one_line('\u{200f}'), None);
/// ```
pub fn on_one_line(character: char) -> Option<char> {
    Some(match character {
        mark if is_direction_mark(mark) => return None,
        '\t'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}' => ' ',
        other if other.is_control() || breaks_or_turns_a_line(other) => char::REPLACEMENT_CHARACTER,
        other => other,
    })
}

/// The marks and the isolates of Unicode's bidirectional algorithm. Unlike
/// the overrides and the embeddings, they leave the order of the letters of
/// a word as it is.
const fn is_direction_mark(character: char) -> bool {
    matches!(
        character,
        '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2066}'..='\u{2069}'
    )
}

/// Whether `character` is one that shows nothing where it stands: two texts
/// that differ by it look the same. White space is not among them, except
/// what is drawn as a blank without being one.
///
/// ```
/// use tabellarius_types::text::shows_nothing;
///
/// assert!(shows_nothing('\u{200b}'));
/// assert!(!shows_nothing('a') && !shows_nothing(' '));
/// ```
pub const fn shows_nothing(character: char) -> bool {
    // The property `Default_Ignorable_Code_Point` of Unicode, then the
    // blank pattern of Braille.
    matches!(
        character,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
            | '\u{2800}'
    )
}

/// What a search reads of one character: `None` for one that
/// [shows nothing](shows_nothing), so that a word is found whatever invisible
/// character is put in it, and a space for one that is drawn as a blank, so
/// that no two words are joined. White space is kept as it is.
///
/// The text of a message, the rows of the index and what is searched in them
/// all go through this.
///
/// ```
/// use tabellarius_types::text::searched;
///
/// assert_eq!(searched('a'), Some('a'));
/// assert_eq!(searched('\u{ad}'), None);
/// assert_eq!(searched('\u{3164}'), Some(' '));
/// ```
pub const fn searched(character: char) -> Option<char> {
    if is_drawn_blank(character) {
        Some(' ')
    } else if shows_nothing(character) {
        None
    } else {
        Some(character)
    }
}

/// Whether `character` takes the room of a letter and shows nothing in it
/// without being white space: the fillers of Hangul that stand alone, in both
/// widths, and the blank pattern of Braille. The fillers of a part of a
/// syllable take none.
const fn is_drawn_blank(character: char) -> bool {
    matches!(character, '\u{2800}' | '\u{3164}' | '\u{ffa0}')
}

/// The separators of Unicode (Zl and Zp) and the characters with its
/// property `Bidi_Control`.
const fn breaks_or_turns_a_line(character: char) -> bool {
    matches!(
        character,
        '\u{2028}'
            | '\u{2029}'
            | '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_breaks_or_turns_a_line_is_found_and_its_neighbours_are_not() {
        let refused = [
            0x00..=0x1f,
            0x7f..=0x9f,
            0x61c..=0x61c,
            0x200e..=0x200f,
            0x2028..=0x202e,
            0x2066..=0x2069,
        ];
        for code in 0..=0x3000_u32 {
            let Some(character) = char::from_u32(code) else {
                continue;
            };
            let expected = !refused.iter().any(|range| range.contains(&code));
            assert_eq!(
                is_one_line(&format!("a{character}b")),
                expected,
                "U+{code:04X}"
            );
        }
        assert!(is_one_line(""));
    }

    #[test]
    fn what_turns_a_line_shows_nothing() {
        for character in '\0'..=char::MAX {
            if breaks_or_turns_a_line(character) && !character.is_whitespace() {
                assert!(shows_nothing(character), "{character:?}");
            }
            if character.is_ascii() || character.is_alphanumeric() {
                let is_filler =
                    matches!(character, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}');
                assert_eq!(shows_nothing(character), is_filler, "{character:?}");
            }
        }
    }

    /// Without this two words around one would be found as neither.
    #[test]
    fn what_separates_words_does_so_in_a_search() {
        for character in '\0'..=char::MAX {
            let found = searched(character);
            if is_drawn_blank(character) {
                assert!(shows_nothing(character), "{character:?}");
                assert_eq!(found, Some(' '), "{character:?}");
            } else if shows_nothing(character) {
                assert!(!character.is_whitespace(), "{character:?}");
                assert!(!character.is_control(), "{character:?}");
                assert_eq!(found, None, "{character:?}");
            } else {
                assert_eq!(found, Some(character));
            }
        }
    }

    #[test]
    fn a_text_made_one_line_keeps_what_was_accepted_and_replaces_the_rest() {
        for code in 0..=0x3000_u32 {
            let Some(character) = char::from_u32(code) else {
                continue;
            };
            let text = format!("a{character}b");
            let made = one_line(&text);
            let expected = match code {
                _ if is_one_line(&text) => text.clone(),
                0x61c | 0x200e | 0x200f | 0x2066..=0x2069 => "ab".to_owned(),
                _ if character.is_whitespace() => "a b".to_owned(),
                _ => "a\u{fffd}b".to_owned(),
            };
            assert_eq!(made, expected, "U+{code:04X}");
            assert!(is_one_line(&made), "U+{code:04X}");
        }
    }
}
