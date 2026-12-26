//! What a message is known by.

use std::collections::HashSet;
use std::fmt;
use std::ops::Range;

use icu_normalizer::ComposingNormalizerBorrowed;
use tabellarius_mime::{Message, fields, text_parts};
use tabellarius_sandbox::ImageHash;
use tabellarius_store::Store;
use tabellarius_types::limits::{
    SPAM_SHOWN_TEXT_MAX_BYTES, SPAM_TOKEN_TEXT_MAX_BYTES, SPAM_TOKEN_WINDOW,
    SPAM_TOKENS_FROM_THE_START, SPAM_TOKENS_OF_HEADER_MAX, SPAM_TOKENS_OF_LINKS_MAX,
    SPAM_TOKENS_OF_STRUCTURE_MAX, SPAM_TOKENS_PER_MESSAGE_MAX, SPAM_WORD_MAX_CHARACTERS,
    SPAM_WORDS_READ_MAX,
};
use tabellarius_types::text::searched;

use crate::author::{AuthorProof, author};
use crate::content::{Content, is_mail_of_anybody, registered};
use crate::facts::Facts;

/// Of the key that signs the tokens, which has other uses.
const LABEL: &[u8] = b"tabellarius spam token\0";

/// The bytes of a token.
pub(super) const TOKEN_BYTES: usize = 5;

/// The words between two looks at whether to go on.
const WORDS_IN_A_STEP: usize = 256;

/// The keyed hash the tokens are made with.
pub type Sign<'k> = &'k dyn Fn(&[u8]) -> [u8; 32];

/// The hash of the tokens of `store`, the same for as long as it exists.
///
/// All accounts have one key. One for each would hide nothing from whoever has
/// the keys of the server, who can read the mail as well, and no token of one
/// account could then be compared with those of the others.
pub fn sign_with(store: &Store) -> impl Fn(&[u8]) -> [u8; 32] + '_ {
    |data| store.lookup_key().sign(data)
}

/// What a token is about. Two of different kinds are never the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Word,
    Pair,
    AuthorAddress,
    AuthorDomain,
    AuthorName,
    ReplyTo,
    List,
    Program,
    Charset,
    Link,
    Structure,
}

impl Kind {
    /// Its number, and the version of how its text is made. The version goes up
    /// with any change of that text: the examples there are then say nothing by
    /// this kind and go on to speak by the others.
    const fn code(self) -> [u8; 2] {
        match self {
            Self::Word => [1, 1],
            Self::Pair => [2, 1],
            Self::AuthorAddress => [3, 1],
            Self::AuthorDomain => [4, 1],
            Self::AuthorName => [5, 1],
            Self::ReplyTo => [6, 1],
            Self::List => [7, 1],
            Self::Program => [8, 1],
            Self::Charset => [9, 1],
            Self::Link => [10, 1],
            Self::Structure => [11, 1],
        }
    }
}

/// A token of a message.
pub(super) struct Seen {
    pub(super) token: u64,
    pub(super) kind: Kind,
    /// The words it stands for, to explain a verdict.
    pub(super) words: Option<Box<str>>,
}

/// What is known of a message its tokens are made of.
#[derive(Clone, Copy)]
pub struct Said<'m> {
    /// What it says of itself.
    pub message: &'m Message,
    /// Its bytes.
    pub bytes: &'m [u8],
    /// What its texts say.
    pub content: &'m Content,
    /// What the layers told of it.
    pub facts: &'m Facts,
    /// Whether its author is proved.
    pub proof: AuthorProof,
}

/// The tokens of a message, [`SPAM_TOKENS_PER_MESSAGE_MAX`] at most, each once,
/// and the hashes of its pictures.
///
/// `Debug` shows how many there are.
///
/// ```
/// use tabellarius_spam::AuthorProof;
/// use tabellarius_spam::content::Content;
/// use tabellarius_spam::statistics::{Said, Tokens};
///
/// let mail = b"From: a@example.org\nSubject: Lunch\n\nAt noon";
/// let message = tabellarius_mime::read(mail);
/// let content = Content::of(&message, mail);
/// let said = Said {
///     message: &message,
///     bytes: mail,
///     content: &content,
///     facts: &Default::default(),
///     proof: AuthorProof::Undetermined,
/// };
/// // Not a hash to use.
/// let sign = |data: &[u8]| {
///     let mut sum = [0; 32];
///     data.iter().enumerate().for_each(|(at, byte)| sum[at % 5] ^= byte.rotate_left(at as u32));
///     sum
/// };
/// let tokens = Tokens::of(&said, &sign, &mut || true).expect("nothing stopped it");
/// assert!(!tokens.is_empty());
/// ```
pub struct Tokens {
    /// In the order of the tokens.
    pub(super) seen: Vec<Seen>,
    pub(super) pictures: Vec<ImageHash>,
    pub(super) is_author_proved: bool,
    /// What tells the author from others: the domain, or the address where anybody
    /// can have one.
    pub(super) author: Kind,
}

impl Default for Tokens {
    fn default() -> Self {
        Self {
            seen: Vec::new(),
            pictures: Vec::new(),
            is_author_proved: false,
            author: Kind::AuthorDomain,
        }
    }
}

impl fmt::Debug for Tokens {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tokens")
            .field("tokens", &self.seen.len())
            .field("pictures", &self.pictures.len())
            .finish_non_exhaustive()
    }
}

impl Tokens {
    /// Those of the message `said` is about, `None` once `go_on` says to stop.
    ///
    /// Those of the author, of the header, of the links and of the structure all
    /// have a place. When the words are too many, some come from the start and the
    /// others are those with the lowest hash: nobody without the key can tell
    /// which, and two copies have the same ones.
    pub fn of(said: &Said<'_>, sign: Sign<'_>, go_on: &mut dyn FnMut() -> bool) -> Option<Self> {
        Self::within(said, SPAM_TOKEN_WINDOW, sign, go_on)
    }

    /// The same with another `window` than
    /// [`SPAM_TOKEN_WINDOW`], to measure what it is worth.
    pub fn within(
        said: &Said<'_>,
        window: usize,
        sign: Sign<'_>,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Option<Self> {
        let mut making = Making {
            sign,
            data: LABEL.to_vec(),
            known: HashSet::new(),
            seen: Vec::new(),
            author: Kind::AuthorDomain,
        };
        making.header(said);
        making.links(said.facts);
        let structure = said.facts.tokens().iter();
        for token in structure.take(SPAM_TOKENS_OF_STRUCTURE_MAX) {
            making.add(Kind::Structure, token);
        }
        making.words(said, window, go_on)?;
        let mut seen = making.seen;
        seen.sort_unstable_by_key(|seen| seen.token);
        let hashes = said.facts.picture_hashes().iter();
        Some(Self {
            seen,
            pictures: hashes
                .filter_map(|kept| ImageHash::from_kept(kept))
                .collect(),
            is_author_proved: said.proof.is_aligned(),
            author: making.author,
        })
    }

    /// The memory it takes to make those of `message`, whose texts say `content`, for
    /// as long as they are made.
    pub(crate) fn memory_to_make(message: &Message, content: &Content) -> usize {
        // A character may stand for several words, and each word is there alone and
        // in pairs. A table that grows is there twice.
        let text = message.subject.len() + content.text.len();
        let words = (2 * text).min(SPAM_WORDS_READ_MAX) + 1;
        let tokens = words * SPAM_TOKEN_WINDOW + SPAM_TOKENS_PER_MESSAGE_MAX;
        let known = 4 * (size_of::<u64>() + 1);
        2 * (words * size_of::<Range<usize>>() + tokens * size_of::<Found>())
            + tokens * known
            + 4 * WORDS_MAX_BYTES.min(11 * text)
    }

    /// How many tokens there are.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// The tokens, from the lowest.
    pub fn numbers(&self) -> impl Iterator<Item = u64> {
        self.seen.iter().map(|seen| seen.token)
    }

    /// The hashes of the pictures.
    pub fn pictures(&self) -> &[ImageHash] {
        &self.pictures
    }
}

/// The tokens an author is known by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct AuthorTokens {
    /// That of the address.
    pub(crate) address: u64,
    /// That of its domain, and none where anybody can have an address.
    pub(crate) domain: Option<u64>,
}

impl AuthorTokens {
    /// Those a message written by `address` at `domain` has, as [`Tokens::of`] makes
    /// them.
    pub(crate) fn of(address: &str, domain: &str, proof: AuthorProof, sign: Sign<'_>) -> Self {
        let mut data = LABEL.to_vec();
        let whose = whose(proof);
        let domain = (!is_mail_of_anybody(domain)).then_some(domain);
        Self {
            address: hash(
                sign,
                &mut data,
                Kind::AuthorAddress,
                &[whose, plain(address).as_bytes()],
            ),
            domain: domain.map(|domain| {
                let texts = [whose, domain.as_bytes()];
                hash(sign, &mut data, Kind::AuthorDomain, &texts)
            }),
        }
    }
}

/// What tells the tokens of an author who is known to be forged from those of who is
/// not: that is somebody else. One nobody could check is not told apart, or nothing
/// learned of imported mail would say anything of the mail that comes.
fn whose(proof: AuthorProof) -> &'static [u8] {
    match proof {
        AuthorProof::NotAligned => b"forged\0",
        AuthorProof::Undetermined | AuthorProof::Aligned(_) => b"",
    }
}

/// The token of `texts`, made in `data`, which begins with [`LABEL`].
fn hash(sign: Sign<'_>, data: &mut Vec<u8>, kind: Kind, texts: &[&[u8]]) -> u64 {
    data.truncate(LABEL.len());
    data.extend(kind.code());
    for text in texts {
        data.extend_from_slice(text);
    }
    let mut number = [0; 8];
    number[8 - TOKEN_BYTES..].copy_from_slice(&sign(data)[..TOKEN_BYTES]);
    u64::from_be_bytes(number)
}

/// The characters of `text` without what shows nothing. Those that are written in
/// several ways and look the same, as with an accent of their own or in full width,
/// are the same (NFKC): another way to write a word would make another token of it.
fn letters(text: &str) -> impl Iterator<Item = char> {
    const FORM: ComposingNormalizerBorrowed<'static> = ComposingNormalizerBorrowed::new_nfkc();
    FORM.normalize_iter(text.chars().filter_map(searched))
}

/// `text` on one line in lower case without what shows nothing, and cut.
fn plain(text: &str) -> String {
    let mut plain = String::new();
    for letter in letters(text).flat_map(char::to_lowercase) {
        if plain.len() + letter.len_utf8() > SPAM_TOKEN_TEXT_MAX_BYTES {
            break;
        }
        plain.push(letter);
    }
    plain.trim().to_owned()
}

/// A token of the words, the place of its last word, and how far before it the other
/// one is, if there is one.
type Found = (u64, usize, usize);

struct Making<'k> {
    sign: Sign<'k>,
    /// The label, then what is hashed.
    data: Vec<u8>,
    known: HashSet<u64>,
    seen: Vec<Seen>,
    author: Kind,
}

impl Making<'_> {
    fn hash(&mut self, kind: Kind, texts: &[&[u8]]) -> u64 {
        hash(self.sign, &mut self.data, kind, texts)
    }

    fn add(&mut self, kind: Kind, text: &str) {
        self.add_of(kind, &[text.as_bytes()]);
    }

    fn add_of(&mut self, kind: Kind, texts: &[&[u8]]) {
        let token = self.hash(kind, texts);
        if self.known.insert(token) {
            self.seen.push(Seen {
                token,
                kind,
                words: None,
            });
        }
    }

    /// Who wrote the message and with what. Only what is named here counts: what
    /// another filter wrote in a header would give away what it thought.
    fn header(&mut self, said: &Said<'_>) {
        let message = said.message;
        let mut own_domain = None;
        if let Some(author) = author(message) {
            let whose = whose(said.proof);
            let domain = author.domain.as_str();
            self.add_of(
                Kind::AuthorAddress,
                &[whose, plain(author.address).as_bytes()],
            );
            self.add_of(Kind::AuthorDomain, &[whose, domain.as_bytes()]);
            if let Some(name) = author.name {
                self.add_of(Kind::AuthorName, &[whose, plain(name).as_bytes()]);
            }
            if is_mail_of_anybody(domain) {
                self.author = Kind::AuthorAddress;
            }
            own_domain = Some(domain.to_owned());
        }
        let mut answers = message.reply_to.iter().flat_map(|group| &group.mailboxes);
        let answered = answers.find_map(|mailbox| mailbox.address.as_deref());
        if let Some((_, domain)) = answered.and_then(|address| address.rsplit_once('@')) {
            let domain = plain(domain);
            if own_domain.as_ref() != Some(&domain) {
                self.add(Kind::ReplyTo, &domain);
            }
        }
        let header = message.parts.first().map(|whole| whole.header.clone());
        let header = header.and_then(|header| said.bytes.get(header));
        let (mut has_list, mut has_program) = (false, false);
        for (name, value) in fields(header.unwrap_or_default()) {
            let is = |wanted: &[u8]| name.eq_ignore_ascii_case(wanted);
            if is(b"list-id") && !has_list {
                has_list = true;
                let value = plain(&String::from_utf8_lossy(value));
                // The name before it changes with the letter.
                let id = value.rsplit_once('<').map_or(&*value, |(_, id)| id);
                self.add(Kind::List, id.trim_end_matches('>'));
            } else if (is(b"x-mailer") || is(b"user-agent")) && !has_program {
                has_program = true;
                let value = plain(&String::from_utf8_lossy(value));
                // Its version changes more often than the program.
                let program: String = value.chars().filter(|it| !it.is_numeric()).collect();
                self.add(Kind::Program, &program);
            }
        }
        for text in text_parts(message) {
            if self.seen.len() < SPAM_TOKENS_OF_HEADER_MAX
                && let Some(charset) = &message.parts[text.part].charset
            {
                self.add(Kind::Charset, &plain(charset));
            }
        }
    }

    /// The hosts the links lead to, each with the name somebody registered.
    fn links(&mut self, facts: &Facts) {
        let most = self.seen.len() + SPAM_TOKENS_OF_LINKS_MAX;
        for host in facts.link_domains() {
            for name in [host, registered(host)] {
                if self.seen.len() < most {
                    self.add(Kind::Link, name);
                }
            }
        }
    }

    /// Each word alone, and with each of those that follow it in the `window`.
    fn words(
        &mut self,
        said: &Said<'_>,
        window: usize,
        go_on: &mut dyn FnMut() -> bool,
    ) -> Option<()> {
        let room = SPAM_TOKENS_PER_MESSAGE_MAX - self.seen.len();
        let mut words = Words::default();
        let subject = &said.message.subject;
        words.read(said.message.as_searched(subject), go_on)?;
        words.read(&said.content.text, go_on)?;
        let mut found: Vec<Found> = Vec::new();
        for last in 0..words.places.len() {
            if last % WORDS_IN_A_STEP == 0 && !go_on() {
                return None;
            }
            for gap in 0..window.min(last + 1) {
                let word = words.at(last).as_bytes();
                let token = match gap {
                    0 => self.hash(Kind::Word, &[word]),
                    _ => {
                        let before = words.at(last - gap).as_bytes();
                        self.hash(Kind::Pair, &[&[gap as u8], before, b" ", word])
                    }
                };
                if self.known.insert(token) {
                    found.push((token, last, gap));
                }
            }
        }
        if found.len() > room {
            let rest = &mut found[SPAM_TOKENS_FROM_THE_START..];
            let drawn = room - SPAM_TOKENS_FROM_THE_START;
            rest.select_nth_unstable(drawn);
            found.truncate(room);
        }
        let seen = found.into_iter().map(|(token, last, gap)| {
            let (kind, text) = match gap {
                0 => (Kind::Word, words.at(last).to_owned()),
                _ => (
                    Kind::Pair,
                    format!("{} {}", words.at(last - gap), words.at(last)),
                ),
            };
            Seen {
                token,
                kind,
                words: Some(text.into()),
            }
        });
        self.seen.extend(seen);
        Some(())
    }
}

/// The most the words that are read take: those of a script without spaces are there
/// with each of their neighbours.
const WORDS_MAX_BYTES: usize = 2 * SPAM_SHOWN_TEXT_MAX_BYTES;

/// The words of some texts, as they are compared.
#[derive(Default)]
struct Words {
    text: String,
    places: Vec<Range<usize>>,
}

/// A word while it is read.
#[derive(Default)]
struct Word {
    text: String,
    characters: usize,
    /// The digits just read.
    digits: usize,
}

impl Word {
    fn take(&mut self, character: char) {
        self.characters += 1;
        if self.characters > SPAM_WORD_MAX_CHARACTERS {
            return;
        }
        if character.is_numeric() {
            self.digits += 1;
        } else {
            self.count_digits();
            self.text.extend(character.to_lowercase());
        }
    }

    /// Two numbers of as many digits are one word: which it is changes with each
    /// message.
    fn count_digits(&mut self) {
        if self.digits > 0 {
            self.text.push_str(&format!("#{}", self.digits));
            self.digits = 0;
        }
    }
}

/// Whether `character` is of a script that puts no space between two words.
const fn is_of_no_spaces(character: char) -> bool {
    matches!(
        character,
        // Thai, Lao, Myanmar, Khmer.
        '\u{e00}'..='\u{eff}' | '\u{1000}'..='\u{109f}' | '\u{1780}'..='\u{17ff}'
        // Hiragana, Katakana and the characters of Han.
        | '\u{3040}'..='\u{30ff}' | '\u{31f0}'..='\u{31ff}'
        | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}'
        | '\u{20000}'..='\u{3ffff}'
    )
}

/// The accents that are written after their letter, where no letter has them.
const fn is_accent(character: char) -> bool {
    matches!(character, '\u{300}'..='\u{36f}')
}

impl Words {
    fn at(&self, index: usize) -> &str {
        &self.text[self.places[index].clone()]
    }

    fn add(&mut self, word: &str) {
        let start = self.text.len();
        self.text.push_str(word);
        self.places.push(start..self.text.len());
    }

    fn end(&mut self, word: &mut Word) {
        if word.characters > SPAM_WORD_MAX_CHARACTERS {
            // Such as an address or a key: how long it is says more than what.
            let length = (word.characters / SPAM_WORD_MAX_CHARACTERS).ilog2();
            self.add(&format!("~{length}"));
        } else if word.characters > 1 {
            word.count_digits();
            self.add(&word.text);
        }
        *word = Word::default();
    }

    /// Whether there is no room for more.
    fn is_full(&self) -> bool {
        self.places.len() >= SPAM_WORDS_READ_MAX || self.text.len() >= WORDS_MAX_BYTES
    }

    /// Adds those of `text`, `None` once `go_on` says to stop. In a script without
    /// spaces, each two neighbours are a word.
    fn read(&mut self, text: &str, go_on: &mut dyn FnMut() -> bool) -> Option<()> {
        let mut word = Word::default();
        let mut neighbour: Option<char> = None;
        for (at, character) in letters(text).enumerate() {
            if at % (WORDS_IN_A_STEP * 8) == 0 && !go_on() {
                return None;
            }
            if self.is_full() {
                return Some(());
            }
            if is_of_no_spaces(character) {
                self.end(&mut word);
                if let Some(before) = neighbour {
                    self.add(&String::from_iter([before, character]));
                }
                neighbour = Some(character);
                continue;
            }
            neighbour = None;
            if character.is_alphanumeric() || is_accent(character) && word.characters > 0 {
                word.take(character);
            } else {
                self.end(&mut word);
            }
        }
        self.end(&mut word);
        Some(())
    }
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
