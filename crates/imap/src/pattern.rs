//! The patterns of `LIST` and `LSUB`: `*` stands for anything, `%` for
//! anything within a level.

use tabellarius_store::MailboxName;
use tabellarius_types::limits::IMAP_LIST_COST_MAX;

use crate::name::{DELIMITER, below_inbox};

/// What one place of a pattern matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    One(char),
    /// `*`
    Any,
    /// `%`
    WithinLevel,
}

/// The names one pattern stands for.
///
/// ```
/// use tabellarius_imap::wire::{Cost, Pattern};
///
/// let mut cost = Cost::default();
/// let pattern = Pattern::new("Lists/%");
/// assert_eq!(pattern.matches("Lists/Rust", &mut cost), Some(true));
/// assert_eq!(pattern.matches("Lists/Rust/Users", &mut cost), Some(false));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern(Vec<Token>);

/// What is left of the budget of a list, [`IMAP_LIST_COST_MAX`] at its start.
#[derive(Debug)]
pub struct Cost {
    left: u64,
}

impl Default for Cost {
    fn default() -> Self {
        Self {
            left: IMAP_LIST_COST_MAX,
        }
    }
}

impl Cost {
    /// Pays `cost`, or gives nothing when so much is not left.
    pub(crate) fn spend(&mut self, cost: u64) -> Option<()> {
        self.left = self.left.checked_sub(cost)?;
        Some(())
    }
}

impl Pattern {
    /// The pattern `text`, compared with names in their normal form.
    pub fn new(text: &str) -> Self {
        let mut tokens: Vec<Token> = Vec::new();
        for character in MailboxName::normal_form(text).chars() {
            let token = match character {
                '*' => Token::Any,
                '%' => Token::WithinLevel,
                character => Token::One(character),
            };
            // Wildcards in a row say no more than the widest of them.
            match (tokens.last_mut(), token) {
                (Some(last @ (Token::Any | Token::WithinLevel)), Token::Any) => *last = Token::Any,
                (Some(Token::Any | Token::WithinLevel), Token::WithinLevel) => {}
                _ => tokens.push(token),
            }
        }
        Self(tokens)
    }

    /// Whether `name` matches, or nothing once `cost` is spent: each name
    /// costs its characters times the places of the pattern, and never more,
    /// for all the places it may be at are followed at once.
    ///
    /// The first level of a name is compared whatever its case when it is that
    /// of the Inbox.
    pub fn matches(&self, name: &str, cost: &mut Cost) -> Option<bool> {
        let places = self.0.len() + 1;
        cost.spend((places * (name.chars().count() + 1)) as u64)?;
        let of_inbox = below_inbox(name).map_or(0, |rest| name.len() - rest.len());
        let mut at = vec![false; places];
        at[0] = true;
        self.pass_wildcards(&mut at);
        for (index, character) in name.char_indices() {
            // From the last place on, so that each is read before it is
            // written.
            for place in (0..places).rev() {
                let stays = match self.0.get(place) {
                    Some(Token::Any) => at[place],
                    Some(Token::WithinLevel) => at[place] && character != DELIMITER,
                    Some(Token::One(_)) | None => false,
                };
                let comes = place.checked_sub(1).is_some_and(|before| {
                    let Token::One(expected) = self.0[before] else {
                        return false;
                    };
                    let is_same = expected == character
                        || index < of_inbox && expected.eq_ignore_ascii_case(&character);
                    at[before] && is_same
                });
                at[place] = stays || comes;
            }
            self.pass_wildcards(&mut at);
        }
        Some(at[places - 1])
    }

    /// A wildcard may stand for nothing.
    fn pass_wildcards(&self, at: &mut [bool]) {
        for (place, token) in self.0.iter().enumerate() {
            if at[place] && !matches!(token, Token::One(_)) {
                at[place + 1] = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, name: &str) -> bool {
        let matched = Pattern::new(pattern).matches(name, &mut Cost::default());
        matched.expect("within the budget")
    }

    #[test]
    fn a_wildcard_stands_for_anything_or_for_a_level() {
        for (pattern, names, others) in [
            ("*", &["a", "a/b/c"][..], &[][..]),
            ("%", &["a", "ab"], &["a/b"]),
            ("a", &["a"], &["A", "ab", "a/b", "ba"]),
            ("a*", &["a", "ab", "a/b"], &["b", "ba"]),
            ("a/%", &["a/b", "a/bc"], &["a", "a/b/c"]),
            ("%/%", &["a/b"], &["a", "a/b/c"]),
            ("*%", &["a", "a/b"], &[]),
            ("%*", &["a", "a/b"], &[]),
            ("*b", &["b", "a/b", "abb"], &["a", "ba"]),
            ("%b%", &["b", "abc"], &["a/b", "b/a"]),
            ("", &[], &["a"]),
            ("a/", &[], &["a", "a/b"]),
        ] {
            for name in names {
                assert!(matches(pattern, name), "{pattern} {name}");
            }
            for name in others {
                assert!(!matches(pattern, name), "{pattern} {name}");
            }
        }
    }

    #[test]
    fn the_inbox_matches_whatever_the_case_and_no_other_name_does() {
        for pattern in ["INBOX", "inbox", "iNb%", "*x"] {
            assert!(matches(pattern, "Inbox"), "{pattern}");
        }
        assert!(matches("INBOX/a", "Inbox/a"));
        assert!(!matches("INBOX/A", "Inbox/a"));
        assert!(!matches("INBOXES", "Inboxes"));
        assert!(!matches("a/INBOX", "a/Inbox"));
    }

    #[test]
    fn a_pattern_finds_a_name_written_otherwise() {
        assert!(matches("Cafe\u{301}*", "Caf\u{e9}s"));
    }

    /// The one of the story, on the longest names an account may have.
    #[test]
    fn a_pathological_pattern_costs_its_length_times_that_of_the_names() {
        use tabellarius_types::limits::MAILBOX_NAME_MAX_BYTES;
        let pattern = Pattern::new(&("*%".repeat(9) + "a"));
        assert_eq!(pattern, Pattern::new("*a"), "they say no more");
        let pattern = Pattern::new(&("*x".repeat(9) + "a"));
        let name = "x".repeat(MAILBOX_NAME_MAX_BYTES);
        let mut cost = Cost::default();
        let mut names = 0;
        while let Some(matched) = pattern.matches(&name, &mut cost) {
            assert!(!matched);
            names += 1;
        }
        let of_one = (pattern.0.len() + 1) * (name.len() + 1);
        assert_eq!(names, IMAP_LIST_COST_MAX / of_one as u64);
    }
}
