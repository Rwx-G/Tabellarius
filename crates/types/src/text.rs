//! What a text somebody wrote may hold when others read it back in a list,
//! a log or a terminal.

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
}
