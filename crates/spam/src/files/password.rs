//! Whether a text gives a password, as mail does that comes with an archive no
//! filter can look into.

/// The words for one, in lower case, in the languages most of that mail is in.
const WORDS: [&str; 14] = [
    "password",
    "passwort",
    "passcode",
    "pwd",
    "kennwort",
    "mot de passe",
    "contrase\u{f1}a",
    "clave",
    "senha",
    "palavra-passe",
    "wachtwoord",
    "has\u{142}o",
    "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
    "\u{5bc6}\u{7801}",
];

/// How much of the text after the word is looked at, in characters.
const AFTER: usize = 60;

/// Whether `text` gives a password: the word for one with something behind a
/// colon, or with a word soon after it that has a digit in it. A text that only
/// says that a password will come by telephone gives none.
pub(super) fn is_given(text: &str) -> bool {
    let text = text.to_lowercase();
    WORDS.iter().any(|word| {
        let mut places = text.match_indices(word);
        places.any(|(at, _)| follows(&text[at + word.len()..]))
    })
}

fn follows(after: &str) -> bool {
    let end = after
        .char_indices()
        .nth(AFTER)
        .map_or(after.len(), |(at, _)| at);
    let after = &after[..end];
    // The next sentence speaks of something else.
    let sentence = after.split(['\n', '!', '?']).next().unwrap_or_default();
    let sentence = sentence.split(". ").next().unwrap_or_default();
    if let Some((before, given)) = sentence.split_once([':', '=', '\u{ff1a}'])
        && before.split_whitespace().count() <= 4
        // What a table or a page puts below its title counts as well.
        && (!given.trim().is_empty() || !next_line(after).is_empty())
    {
        return true;
    }
    let mut words = sentence.split_whitespace().take(6);
    words.any(|word| {
        let word = word.trim_matches(|letter: char| !letter.is_alphanumeric());
        word.chars().count() >= 3 && word.contains(|letter: char| letter.is_ascii_digit())
    })
}

/// The line after the first one of `text`.
fn next_line(text: &str) -> &str {
    text.lines().nth(1).unwrap_or_default().trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_in_the_text_is_seen() {
        for text in [
            "The archive password: Infected",
            "Password : 1234",
            "the password is 7731 as usual",
            "Password for the file:\nabc",
            "Mot de passe\u{a0}: soleil",
            "Mot de passe du fichier joint : soleil",
            "Your PASSWORD to open it is abc123.",
            "Das Passwort lautet 2026xy",
            "\u{41f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}: 555",
            "\u{5bc6}\u{7801}\u{ff1a}abc",
        ] {
            assert!(is_given(text), "{text}");
        }
    }

    #[test]
    fn a_text_that_speaks_of_one_gives_none() {
        for text in [
            "",
            "I will send the password by telephone.",
            "You know the password",
            "Password:",
            "The password comes by SMS. The meeting is on 2026-12-25.",
            "We changed the password\nInvoice 2026-113 is attached",
        ] {
            assert!(!is_given(text), "{text}");
        }
    }
}
