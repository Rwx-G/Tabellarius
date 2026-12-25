//! What the layers tell those that come after them.
//!
//! A signal explains a verdict, and a record leaves some out: nothing later is
//! decided on one. What a later layer goes by is a fact. Facts are bounded when
//! they are gathered, before anybody reads them, and a record has them all, so a
//! copy that is made later is judged by what the message was.

use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_types::limits::{
    SPAM_LINK_DOMAINS_MAX_BYTES, SPAM_PICTURE_HASH_MAX_BYTES, SPAM_PICTURE_HASHES_MAX,
    SPAM_TOKENS_MAX_BYTES,
};

/// What `text` takes in a record: its bytes, and their number.
fn taken(text: &str) -> usize {
    text.len() + if text.len() < 128 { 1 } else { 2 }
}

/// What is known of a message, for the layers that come later.
///
/// Each is there once, in the order they were told. `Debug` only counts them:
/// they come from the message.
///
/// ```
/// use tabellarius_spam::Facts;
///
/// let facts = Facts::new()
///     .link_domain("example.org")
///     .token("html-only")
///     .link_domain("example.org");
/// assert_eq!(facts.link_domains(), ["example.org"]);
/// assert_eq!(facts.left_out(), 0);
/// ```
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    picture_hashes: Vec<Vec<u8>>,
    link_domains: Vec<String>,
    tokens: Vec<String>,
    left_out: u32,
}

impl Facts {
    /// None.
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, with the perceptual `hash` of a picture.
    #[must_use]
    pub fn picture_hash(mut self, hash: &[u8]) -> Self {
        if self.picture_hashes.iter().any(|known| known == hash) {
            return self;
        }
        let fits = hash.len() <= SPAM_PICTURE_HASH_MAX_BYTES
            && self.picture_hashes.len() < SPAM_PICTURE_HASHES_MAX;
        if fits {
            self.picture_hashes.push(hash.to_vec());
        } else {
            self.left_out = self.left_out.saturating_add(1);
        }
        self
    }

    /// The same, with the `domain` a link leads to, in the form the DNS has.
    #[must_use]
    pub fn link_domain(mut self, domain: &str) -> Self {
        let most = SPAM_LINK_DOMAINS_MAX_BYTES;
        self.left_out =
            self.left_out
                .saturating_add(add_text(&mut self.link_domains, domain, most));
        self
    }

    /// The same, with a word of the layers for something the message has, such as
    /// a text nobody sees.
    #[must_use]
    pub fn token(mut self, token: &str) -> Self {
        let most = SPAM_TOKENS_MAX_BYTES;
        self.left_out = self
            .left_out
            .saturating_add(add_text(&mut self.tokens, token, most));
        self
    }

    /// The same, with those of `others` there is room for.
    pub(crate) fn and(self, others: Self) -> Self {
        let left_out = self.left_out.saturating_add(others.left_out);
        let facts = Self { left_out, ..self };
        let facts = others
            .picture_hashes
            .iter()
            .fold(facts, |facts, hash| facts.picture_hash(hash));
        let facts = others
            .link_domains
            .iter()
            .fold(facts, |facts, domain| facts.link_domain(domain));
        let tokens = others.tokens.iter();
        tokens.fold(facts, |facts, token| facts.token(token))
    }

    /// The perceptual hashes of its pictures.
    pub fn picture_hashes(&self) -> &[Vec<u8>] {
        &self.picture_hashes
    }

    /// The domains its links lead to.
    pub fn link_domains(&self) -> &[String] {
        &self.link_domains
    }

    /// The words of the layers for what it has.
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// Whether a layer said `token` of it.
    pub fn has_token(&self, token: &str) -> bool {
        self.tokens.iter().any(|known| known == token)
    }

    /// The facts there was no room for: nobody knows which.
    pub fn left_out(&self) -> u32 {
        self.left_out
    }

    /// The memory they take beside their own size, in bytes.
    pub(crate) fn memory(&self) -> usize {
        let hashes = self.picture_hashes.iter().map(Vec::len);
        let texts = self.link_domains.iter().chain(&self.tokens);
        let count =
            self.picture_hashes.capacity() + self.link_domains.capacity() + self.tokens.capacity();
        count * size_of::<String>() + hashes.sum::<usize>() + texts.map(String::len).sum::<usize>()
    }
}

/// Adds `text` to `texts`, which take `most` bytes of a record together, and
/// says how many are left out.
fn add_text(texts: &mut Vec<String>, text: &str, most: usize) -> u32 {
    if texts.iter().any(|known| known == text) {
        return 0;
    }
    let all: usize = texts.iter().map(|text| taken(text)).sum();
    if all + taken(text) > most {
        return 1;
    }
    texts.push(text.to_owned());
    0
}

impl fmt::Debug for Facts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Facts")
            .field("picture_hashes", &self.picture_hashes.len())
            .field("link_domains", &self.link_domains.len())
            .field("tokens", &self.tokens.len())
            .field("left_out", &self.left_out)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_store::encode_payload;
    use tabellarius_types::limits::SPAM_FACTS_MAX_BYTES;

    use super::*;

    /// As many as there is room for, and more.
    fn most(text_bytes: usize) -> Facts {
        let mut facts = Facts::new();
        for number in 0..2_000 {
            let text = format!("{number:0text_bytes$}");
            facts = facts
                .picture_hash(&[number.to_string().as_bytes(), &[7; 60]].concat())
                .link_domain(&text)
                .token(&text);
        }
        facts
    }

    #[test]
    fn a_record_has_room_for_the_most_there_is() {
        for text_bytes in [1, 4, 127, 128, 253] {
            let facts = most(text_bytes);
            assert!(facts.left_out() > 0);
            let size = encode_payload(&facts).expect("encoded").len();
            assert!(size <= SPAM_FACTS_MAX_BYTES, "{text_bytes}: {size}");
            assert!(size > SPAM_FACTS_MAX_BYTES / 2, "{text_bytes}: {size}");
        }
    }

    #[test]
    fn what_there_is_no_room_for_is_counted() {
        let facts = Facts::new().token(&"t".repeat(SPAM_TOKENS_MAX_BYTES));
        assert_eq!((facts.tokens().len(), facts.left_out()), (0, 1));
        let facts = facts.picture_hash(&[0; SPAM_PICTURE_HASH_MAX_BYTES + 1]);
        assert_eq!((facts.picture_hashes().len(), facts.left_out()), (0, 2));
        let facts = facts.token("small").and(most(9));
        assert!(facts.has_token("small") && !facts.has_token("other"));
        let (hashes, left_out) = (facts.picture_hashes().len(), most(9).left_out());
        assert_eq!(hashes, SPAM_PICTURE_HASHES_MAX);
        assert!(facts.left_out() > left_out + 2, "the token took a place");
        // One that is there already takes none.
        assert_eq!(facts.clone().and(facts.clone()).tokens(), facts.tokens());
    }

    #[test]
    fn no_debug_form_shows_them() {
        let facts = Facts::new().token("secret").link_domain("example.org");
        let shown = format!("{facts:?}");
        assert!(!shown.contains("secret") && !shown.contains("example"));
    }
}
