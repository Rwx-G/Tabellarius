//! Names of people and of domains that a reader takes for each other.
//!
//! Each is compared by a key, which two that look alike share: the skeleton of
//! UTS #39 with a little more. A key is not a text to show. It changes with the
//! version of Unicode ([`UNICODE_VERSION`]) and with this module ([`KEYS_VERSION`]):
//! whoever keeps keys makes them again then.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
use icu_properties::props::{
    DefaultIgnorableCodePoint, GeneralCategory, GeneralCategoryGroup, Script,
};
use icu_properties::script::{ScriptWithExtensions, ScriptWithExtensionsBorrowed};
use icu_properties::{
    CodePointMapData, CodePointMapDataBorrowed, CodePointSetData, CodePointSetDataBorrowed,
};

use crate::address_key::AddressKey;
use crate::host::DomainName;
use crate::limits::{
    LOOKALIKE_ADDRESSES_READ_MAX, LOOKALIKE_LABEL_MIN_CHARACTERS, LOOKALIKE_LABELS_READ_MAX,
    PIM_NAME_MAX_BYTES,
};
use crate::registered::{self, before_the_ending, registered};

include!(concat!(env!("OUT_DIR"), "/confusables.rs"));

/// The version of what this module does beside the tables of Unicode: it grows
/// when a key changes.
const OWN_VERSION: u32 = 2;

/// Another one says that the keys that are kept are to be made again. It is made of the
/// version of Unicode, that of the lists of [`registered`](mod@crate::registered) and that of this module.
pub const KEYS_VERSION: u32 =
    ((UNICODE_VERSION[0] * 100 + UNICODE_VERSION[1] * 10 + UNICODE_VERSION[2]) * 100
        + registered::VERSION)
        * 100
        + OWN_VERSION;

const _: () = assert!(
    UNICODE_VERSION[1] < 10
        && UNICODE_VERSION[2] < 10
        && registered::VERSION < 100
        && OWN_VERSION < 100
);

const _: () = assert!(
    size_of_val(&SOURCES) + size_of_val(&TARGETS) + PROTOTYPES.len() < 64 * 1024,
    "the table is part of the binary"
);

const NFD: DecomposingNormalizerBorrowed<'static> = DecomposingNormalizerBorrowed::new_nfd();
const NFKD: DecomposingNormalizerBorrowed<'static> = DecomposingNormalizerBorrowed::new_nfkd();
const SHOWS_NOTHING: CodePointSetDataBorrowed<'static> =
    CodePointSetData::new::<DefaultIgnorableCodePoint>();
const CATEGORIES: CodePointMapDataBorrowed<'static, GeneralCategory> = CodePointMapData::new();

fn scripts() -> ScriptWithExtensionsBorrowed<'static> {
    ScriptWithExtensions::new()
}

/// The words of a role, of a part of a house or of something else that is no person: who
/// holds a role changes, and each house has the same ones. What stands before a name of
/// things alone is among them.
const ROLES: &[&str] = &[
    "abuse",
    "accounting",
    "accounts",
    "accueil",
    "admin",
    "administration",
    "administrator",
    "assistance",
    "atencion",
    "billing",
    "booking",
    "bookings",
    "buchhaltung",
    "careers",
    "client",
    "clientes",
    "clients",
    "commercial",
    "comptabilite",
    "contabilidad",
    "contact",
    "customer",
    "department",
    "dept",
    "desk",
    "direction",
    "equipe",
    "equipo",
    "events",
    "facturacion",
    "facturation",
    "finance",
    "front",
    "guest",
    "hello",
    "help",
    "helpdesk",
    "hr",
    "human",
    "info",
    "information",
    "jobs",
    "kundendienst",
    "kundenservice",
    "legal",
    "mailer",
    "marketing",
    "news",
    "newsletter",
    "noreply",
    "notification",
    "notifications",
    "office",
    "orders",
    "postmaster",
    "press",
    "reception",
    "rechnung",
    "recruitment",
    "reply",
    "reservation",
    "reservations",
    "resources",
    "ressources",
    "rh",
    "sales",
    "secretariat",
    "security",
    "service",
    "services",
    "servicio",
    "shop",
    "soporte",
    "staff",
    "store",
    "support",
    "team",
    "the",
    "ventas",
    "ventes",
    "vertrieb",
    "webmaster",
    "wifi",
];

/// What stands before the name of a house of two words, such as `La Poste`.
const ARTICLES: &[&str] = &["das", "il", "la", "las", "les", "los"];

/// What stands before the name of a person and is no part of it.
const TITLES: &[&str] = &[
    "dr",
    "dra",
    "frau",
    "herr",
    "madame",
    "me",
    "miss",
    "mister",
    "mlle",
    "mme",
    "monsieur",
    "mr",
    "mrs",
    "ms",
    "mx",
    "prof",
    "professor",
    "sig",
    "sir",
    "sr",
    "sra",
    "srta",
];

/// The scripts whose letters nobody takes for Latin ones in a word of theirs. Two such
/// words are compared by their letters: a table of what looks alike has `\u{5d5}` and
/// `\u{5df}`, which every reader of Hebrew tells apart, as one line.
const OF_THEIR_OWN: [Script; 25] = [
    Script::Arabic,
    Script::Bengali,
    Script::Devanagari,
    Script::Ethiopic,
    Script::Gujarati,
    Script::Gurmukhi,
    Script::Han,
    Script::Hangul,
    Script::Hebrew,
    Script::Hiragana,
    Script::Kannada,
    Script::Katakana,
    Script::Khmer,
    Script::Lao,
    Script::Malayalam,
    Script::Mongolian,
    Script::Myanmar,
    Script::Oriya,
    Script::Sinhala,
    Script::Syriac,
    Script::Tamil,
    Script::Telugu,
    Script::Thaana,
    Script::Thai,
    Script::Tibetan,
];

/// The letters that some write as two: `c\u{e6}sar` and `caesar` are one word in two
/// spellings, and a house may have both.
const LIGATURES: [(char, &str); 2] = [('\u{e6}', "ae"), ('\u{153}', "oe")];

fn shows_nothing(character: char) -> bool {
    SHOWS_NOTHING.contains(character)
}

/// Whether `character` is a mark whose want leaves the word the same, such as an accent.
/// The vowels of Devanagari and of its kin are marks as well, and part of the word, and so
/// are the voiced sounds of Kana.
fn is_accent(character: char) -> bool {
    const VOICED: std::ops::RangeInclusive<char> = '\u{3099}'..='\u{309a}';
    GeneralCategoryGroup::Mark.contains(CATEGORIES.get(character))
        && !VOICED.contains(&character)
        && matches!(
            scripts().get_script_val(character),
            Script::Inherited | Script::Common | Script::Hebrew
        )
}

/// What the characters `character` looks like are, if they are others.
fn prototype(character: char) -> Option<&'static str> {
    let at = SOURCES.binary_search(&character).ok()?;
    let from = PROTOTYPES.get(usize::from(TARGETS[at])..)?;
    from.lines().next()
}

/// The skeleton of `text` (UTS #39, section 4): two texts with the same one look
/// alike. The order of the characters is that of the text, so it is for texts in one
/// direction.
///
/// ```
/// use tabellarius_types::lookalike::skeleton;
///
/// assert_eq!(skeleton("p\u{430}yp\u{430}1"), skeleton("paypal"));
/// assert_ne!(skeleton("paypals"), skeleton("paypal"));
/// ```
pub fn skeleton(text: &str) -> String {
    skeleton_but(text, |_| false)
}

/// The [`skeleton`] of `text`, in which the characters that are `kept` stay as they are.
fn skeleton_but(text: &str, kept: impl Fn(char) -> bool) -> String {
    // What is ASCII is as it was in its first form.
    let mut shown = String::with_capacity(text.len());
    let characters = NFD.normalize_iter(text.chars());
    for character in characters.filter(|&it| !shows_nothing(it)) {
        match prototype(character).filter(|_| !kept(character)) {
            Some(prototype) => shown.push_str(prototype),
            None => shown.push(character),
        }
    }
    NFD.normalize(&shown).into_owned()
}

/// `text` without the accents on its characters, which are taken apart.
fn without_marks(text: &str) -> String {
    let characters = NFKD.normalize_iter(text.chars());
    characters.filter(|&it| !is_accent(it)).collect()
}

/// Whether `word` has letters of one of the scripts [`OF_THEIR_OWN`] alone.
fn is_of_its_own(word: &str) -> bool {
    let mut letters = word.chars().map(|letter| scripts().get_script_val(letter));
    letters.all(|script| matches!(script, Script::Inherited) || OF_THEIR_OWN.contains(&script))
}

/// The form of a word of a name two that look alike share, whatever their case.
fn word_key(word: &str) -> String {
    /// That of each ASCII character: nothing in a word changes what another one becomes.
    /// The names of a large server are made of these.
    static OF_ASCII: LazyLock<[String; 128]> = LazyLock::new(|| {
        std::array::from_fn(|at| look(char::from(at as u8).encode_utf8(&mut [0])))
    });

    if word.is_ascii() {
        let characters = word.bytes();
        return characters
            .map(|byte| OF_ASCII[usize::from(byte)].as_str())
            .collect();
    }
    look(word)
}

/// The skeleton comes first: a capital may look like a letter its small form does not.
fn look(word: &str) -> String {
    let word = without_marks(word);
    if is_of_its_own(&word) {
        return word;
    }
    let shown = skeleton(&word).to_lowercase();
    let shown = without_marks(&skeleton(&shown));
    // `I` looks like `l`, and is the capital of `i`.
    shown.replace('i', "l")
}

/// Whether `character` is of a script whose names have no space inside.
fn is_dense(character: char) -> bool {
    const DENSE: [Script; 4] = [
        Script::Han,
        Script::Hiragana,
        Script::Katakana,
        Script::Hangul,
    ];
    DENSE.contains(&scripts().get_script_val(character))
}

/// What a name of a person is compared by.
///
/// `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct NameKey(String);

impl fmt::Debug for NameKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("NameKey").finish_non_exhaustive()
    }
}

/// How a name that is written in an odd way is read.
#[derive(Clone, Copy)]
struct Reading {
    /// Whether what is in brackets is part of it.
    has_brackets: bool,
    /// Whether the narrowest space ends a word.
    has_hair_spaces: bool,
}

const HAIR_SPACE: char = '\u{200a}';

impl NameKey {
    /// The key of `name`, as a message or an address book shows it. The order of its
    /// words, its case, its accents, its title, an address and the words of one letter do
    /// not count, nor do characters nobody sees. What is in brackets does when there is no
    /// name without it, and Chinese characters do when there is none beside them.
    ///
    /// There is none for a name too many share: one of a single word, or of fewer
    /// than three characters where words have no spaces. Nor is there one with the word of
    /// a role, such as `Support`, or for two words that begin like a thing: those are no
    /// persons.
    ///
    /// ```
    /// use tabellarius_types::lookalike::NameKey;
    ///
    /// let key = NameKey::of("Marie Martin").expect("a key");
    /// assert_eq!(Some(&key), NameKey::of("MARTIN, M\u{e1}rie (Sales)").as_ref());
    /// assert_ne!(Some(key), NameKey::of("Marie Martin-Dupont"));
    /// assert_eq!(NameKey::of("Marie"), None);
    /// ```
    pub fn of(name: &str) -> Option<Self> {
        let name = &name[..name.floor_char_boundary(PIM_NAME_MAX_BYTES)];
        let name = as_shown(name);
        let mut readings = [(false, false), (false, true), (true, false), (true, true)].into_iter();
        readings.find_map(|(has_brackets, has_hair_spaces)| {
            let reading = Reading {
                has_brackets,
                has_hair_spaces,
            };
            Self::read(&name, reading)
        })
    }

    fn read(name: &str, reading: Reading) -> Option<Self> {
        static OF_ROLES: LazyLock<BTreeSet<String>> = LazyLock::new(|| keys_of(ROLES));
        static OF_ARTICLES: LazyLock<BTreeSet<String>> = LazyLock::new(|| keys_of(ARTICLES));
        static OF_TITLES: LazyLock<BTreeSet<String>> = LazyLock::new(|| keys_of(TITLES));

        let name = match reading.has_hair_spaces {
            true => name.replace(HAIR_SPACE, " "),
            false => name.replace(HAIR_SPACE, ""),
        };
        let name = match reading.has_brackets {
            true => name,
            false => outside_brackets(&name),
        };
        let texts = name.split_whitespace();
        let texts = texts.filter(|text| !text.contains(AT_SIGNS));
        // A letter and its accent are one character here, and so is a syllable.
        let composed: Vec<String> = texts.map(|text| NFC.normalize(text).into_owned()).collect();
        let words = composed
            .iter()
            .flat_map(|text| text.split(|it: char| is_dense(it) || !is_in_a_word(it)));
        // Some accents are one character with a small letter alone, or a capital alone.
        let is_long = |word: &&str| word.chars().filter(|&it| !is_accent(it)).nth(1).is_some();
        let words = words.filter(is_long);
        // Of accents alone, nothing is left.
        let keys = |word| Some(word_key(word)).filter(|key| !key.is_empty());
        let mut words: Vec<String> = words.filter_map(keys).collect();
        let is_a_title = |word: &String| OF_TITLES.contains(word);
        if words.iter().filter(|word| !is_a_title(word)).count() > 1 {
            words.retain(|word| !is_a_title(word));
        }
        match words.len() {
            0 | 1 => {
                let dense = composed.iter().flat_map(|text| text.chars());
                // A radical such as U+2EAE is of their script, and no letter.
                if dense.filter(|&it| is_dense(it) && is_in_a_word(it)).count() < 3 {
                    return None;
                }
                let all = composed
                    .iter()
                    .flat_map(|text| text.split(|it: char| !is_in_a_word(it)));
                let all = all.filter(|word| is_long(word) || word.contains(is_dense));
                words = all.filter_map(keys).collect();
            }
            2 if words.iter().any(is_a_title) || OF_ARTICLES.contains(&words[0]) => return None,
            _ => {}
        }
        if words.iter().any(|word| OF_ROLES.contains(word)) {
            return None;
        }
        words.sort_unstable();
        Some(Self(words.join(" ")))
    }

    /// The key of the name the local part of `address` spells: two words such as
    /// `marie.martin`, each of two letters or more.
    ///
    /// ```
    /// use tabellarius_types::address_key::AddressKey;
    /// use tabellarius_types::lookalike::NameKey;
    ///
    /// let of = |address| NameKey::of_address(&AddressKey::of(address).expect("a key"));
    /// assert_eq!(of("marie.martin@example.org"), NameKey::of("Marie Martin"));
    /// assert_eq!(of("m.martin@example.org"), None);
    /// ```
    pub fn of_address(address: &AddressKey) -> Option<Self> {
        let words: Vec<&str> = address.local_part().split(['.', '_', '-']).collect();
        let is_a_word =
            |word: &&str| word.chars().count() >= 2 && word.chars().all(char::is_alphabetic);
        if words.len() != 2 || !words.iter().all(is_a_word) {
            return None;
        }
        Self::of(&words.join(" "))
    }

    /// The text of it, for a table of keys.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `name` without what is between brackets. One that is never closed hides nothing.
fn outside_brackets(name: &str) -> String {
    let mut shown = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(at) = rest.find(['(', '[', '<', '{']) {
        let (before, inside) = rest.split_at(at);
        let end = match inside.as_bytes()[0] {
            b'(' => ')',
            b'[' => ']',
            b'<' => '>',
            _ => '}',
        };
        shown.push_str(before);
        shown.push(' ');
        rest = match inside.find(end) {
            Some(end) => &inside[end + 1..],
            None => &inside[1..],
        };
    }
    shown.push_str(rest);
    shown
}

const NFC: ComposingNormalizerBorrowed<'static> = ComposingNormalizerBorrowed::new_nfc();

fn keys_of(words: &[&str]) -> BTreeSet<String> {
    words.iter().map(|word| word_key(word)).collect()
}

/// Whether `character` is of a word: a vowel of Devanagari is no letter by itself.
fn is_in_a_word(character: char) -> bool {
    character.is_alphanumeric() || GeneralCategoryGroup::Mark.contains(CATEGORIES.get(character))
}

/// `text` as it is seen: without what shows nothing or is no character, and with what is
/// told to be shown from right to left in the order it has then.
fn as_shown(text: &str) -> String {
    const BACKWARDS: char = '\u{202e}';
    const ENDS: [char; 6] = [
        '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{2068}', '\u{2069}',
    ];
    let mut ordered = String::with_capacity(text.len());
    for (at, part) in text.split(BACKWARDS).enumerate() {
        if at == 0 {
            ordered.push_str(part);
            continue;
        }
        let end = part.find(ENDS).unwrap_or(part.len());
        ordered.extend(part[..end].chars().rev());
        ordered.push_str(&part[end..]);
    }
    let is_shown = |it: &char| {
        let is_other = || GeneralCategoryGroup::Other.contains(CATEGORIES.get(*it));
        matches!(it, '\t' | '\n' | '\r') || !shows_nothing(*it) && *it != '\u{2800}' && !is_other()
    };
    ordered.chars().filter(is_shown).collect()
}

/// What a reader takes for the sign of an address.
const AT_SIGNS: [char; 3] = ['@', '\u{fe6b}', '\u{ff20}'];

/// The addresses written in `name`, which are not where a message comes from: the first
/// [`LOOKALIKE_ADDRESSES_READ_MAX`], each as it is seen.
///
/// ```
/// use tabellarius_types::address_key::AddressKey;
/// use tabellarius_types::lookalike::addresses_in;
///
/// let of = |name| -> Vec<_> { addresses_in(name).collect() };
/// let key = |address| AddressKey::of(address).expect("a key");
/// assert_eq!(of("Ann (ann@example.org)"), [key("ann@example.org")]);
/// assert_eq!(of("a@example.org, b@example.org").len(), 2);
/// assert_eq!(of("Ann"), []);
/// ```
pub fn addresses_in(name: &str) -> impl Iterator<Item = AddressKey> + use<> {
    let name = &name[..name.floor_char_boundary(PIM_NAME_MAX_BYTES)];
    let name = as_shown(name).replace([AT_SIGNS[1], AT_SIGNS[2]], "@");
    let is_of_a_domain = |it: char| is_in_a_word(it) || it == '-' || it == '.';
    let is_of_an_address = |it: char| is_of_a_domain(it) || "+_'=~#$%&*!?^`{}".contains(it);
    let mut found = Vec::new();
    for (at, _) in name.match_indices('@') {
        let (before, after) = (&name[..at], &name[at + 1..]);
        let start = before.trim_end_matches(is_of_an_address).len();
        let end = after.len() - after.trim_start_matches(is_of_a_domain).len();
        let local_part = before[start..].trim_start_matches(|it: char| !is_in_a_word(it));
        let domain = after[..end].trim_matches(['.', '-']);
        let address = AddressKey::of(&format!("{local_part}@{domain}"));
        found.extend(address.filter(|address| !found.contains(address)));
        if found.len() == LOOKALIKE_ADDRESSES_READ_MAX {
            break;
        }
    }
    found.into_iter()
}

/// What a domain is compared by: the part of it somebody registered.
///
/// `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainKey(String);

impl fmt::Debug for DomainKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("DomainKey").finish_non_exhaustive()
    }
}

/// The registered part of `domain` as a reader sees it.
fn shown(domain: &DomainName) -> String {
    let registered = registered(domain.as_str());
    let name = DomainName::parse(registered).ok();
    let shown = name.and_then(|name| name.to_unicode());
    shown.unwrap_or_else(|| registered.to_owned())
}

/// The form of a label two that look alike share. The capital comes last: `0` looks
/// like `O`. One of the [`LIGATURES`] is no other spelling here.
fn label_key(label: &str) -> String {
    let is_ligature = |it| LIGATURES.iter().any(|&(ligature, _)| ligature == it);
    skeleton_but(label, is_ligature).to_lowercase()
}

fn labels_key(shown: &str) -> String {
    shown
        .split('.')
        .map(label_key)
        .collect::<Vec<_>>()
        .join(".")
}

impl DomainKey {
    /// The key of `domain`.
    ///
    /// ```
    /// use tabellarius_types::host::DomainName;
    /// use tabellarius_types::lookalike::DomainKey;
    ///
    /// let of = |name| DomainKey::of(&DomainName::parse_typed(name).expect("a name"));
    /// assert_eq!(of("examp1e.org"), of("mail.example.org"));
    /// assert_ne!(of("example.com"), of("example.org"));
    /// ```
    pub fn of(domain: &DomainName) -> Self {
        Self(labels_key(&shown(domain)))
    }

    /// The text of it, for a table of keys.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The registered part of a domain as a reader sees it, to be compared with those of many
/// others.
///
/// Two are close when they differ by so little that a reader may miss it: by accents or
/// by `\u{153}` for `oe` alone, or by one letter that is there, is not, is another or has
/// changed places with its neighbor, in a long label. One digit more or
/// another one says nothing: many number what they have.
///
/// ```
/// use tabellarius_types::host::DomainName;
/// use tabellarius_types::lookalike::ShownDomain;
///
/// let of = |name| ShownDomain::of(&DomainName::parse_typed(name).expect("a name"));
/// assert!(of("exmaple.org").is_close_to(&of("example.org")));
/// assert!(of("ex\u{e1}mple.org").is_close_to(&of("example.org")));
/// assert!(!of("example.com").is_close_to(&of("example.org")));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownDomain {
    shown: String,
    without_marks: String,
    key: String,
}

impl ShownDomain {
    /// The registered part of `domain`.
    pub fn of(domain: &DomainName) -> Self {
        let shown = shown(domain);
        let without_marks = LIGATURES
            .iter()
            .fold(without_marks(&shown), |shown, &(ligature, letters)| {
                shown.replace(ligature, letters)
            });
        Self {
            key: labels_key(&without_marks),
            shown,
            without_marks,
        }
    }

    /// Whether the two are close, and not the same.
    pub fn is_close_to(&self, other: &Self) -> bool {
        self.shown != other.shown
            && (self.key == other.key
                || differ_by_one_edit(&self.without_marks, &other.without_marks))
    }
}

/// Whether one edit of one label makes one of these names the other.
fn differ_by_one_edit(one: &str, other: &str) -> bool {
    if one.split('.').count() != other.split('.').count() {
        return false;
    }
    let pairs = one.split('.').zip(other.split('.'));
    let mut pairs = pairs.filter(|(one, other)| one != other);
    match (pairs.next(), pairs.next()) {
        (Some((one, other)), None) => is_one_edit(one, other),
        _ => false,
    }
}

/// Whether one edit makes one of these labels the other, and it is no edit of a digit.
fn is_one_edit(one: &str, other: &str) -> bool {
    let (mut short, mut long): (Vec<char>, Vec<char>) =
        (one.chars().collect(), other.chars().collect());
    if short.len() > long.len() {
        std::mem::swap(&mut short, &mut long);
    }
    if short.len() < LOOKALIKE_LABEL_MIN_CHARACTERS || long.len() - short.len() > 1 {
        return false;
    }
    let start = short
        .iter()
        .zip(&long)
        .take_while(|(one, other)| one == other);
    let start = start.count();
    let (short, long) = (&short[start..], &long[start..]);
    let is_word = |edited: &[char]| !edited.iter().all(char::is_ascii_digit);
    if short.len() < long.len() {
        return short == &long[1..] && is_word(&long[..1]);
    }
    let is_changed = || short[1..] == long[1..] && is_word(&[short[0], long[0]]);
    let is_swapped = || {
        short.len() >= 2 && short[0] == long[1] && short[1] == long[0] && short[2..] == long[2..]
    };
    is_changed() || is_swapped() && is_word(&short[..2])
}

/// The names that stand whole in `domain` before its ending, which a narrow screen may
/// show alone: `example.org` in `example.org.shop.example` and in `example.org.github.io`.
///
/// ```
/// use tabellarius_types::host::DomainName;
/// use tabellarius_types::lookalike::names_before;
///
/// let name = DomainName::parse("example.org.shop.example").expect("a name");
/// let before: Vec<_> = names_before(&name).map(|name| name.to_string()).collect();
/// assert_eq!(before, ["example.org", "org.shop"]);
/// ```
pub fn names_before(domain: &DomainName) -> impl Iterator<Item = DomainName> + use<> {
    let before = before_the_ending(domain.as_str());
    let labels: Vec<&str> = before.split('.').take(LOOKALIKE_LABELS_READ_MAX).collect();
    let names = (2..=labels.len()).filter_map(|end| {
        let name = labels[..end].join(".");
        DomainName::parse(registered(&name)).ok()
    });
    let mut names: Vec<DomainName> = names.collect();
    names.dedup();
    names.into_iter()
}

/// What the scripts of a label are together.
struct Mix {
    /// The sets of scripts each of which could write all that is not Latin and all
    /// there is; none while nothing said anything.
    of_all: Option<Vec<Writing>>,
    of_others: Option<Vec<Writing>>,
}

/// A script, or one of the ways to write that has several.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Writing {
    One(Script),
    /// Chinese with its phonetic signs.
    Hanb,
    /// Japanese.
    Jpan,
    /// Korean.
    Kore,
}

/// The ways of writing `character` is of; none when it is of all of them.
fn writings(character: char) -> Option<Vec<Writing>> {
    let mut writings = Vec::new();
    for script in scripts().get_script_extensions_val(character).iter() {
        let more: &[Writing] = match script {
            Script::Common | Script::Inherited => return None,
            Script::Han => &[Writing::Hanb, Writing::Jpan, Writing::Kore],
            Script::Hiragana | Script::Katakana => &[Writing::Jpan],
            Script::Hangul => &[Writing::Kore],
            Script::Bopomofo => &[Writing::Hanb],
            _ => &[],
        };
        writings.push(Writing::One(script));
        writings.extend(
            more.iter()
                .filter(|more| !writings.contains(more))
                .collect::<Vec<_>>(),
        );
    }
    Some(writings)
}

fn narrow(known: &mut Option<Vec<Writing>>, writings: &[Writing]) {
    match known {
        Some(known) => known.retain(|writing| writings.contains(writing)),
        None => *known = Some(writings.to_vec()),
    }
}

impl Mix {
    fn of(label: &str) -> Self {
        let (mut of_all, mut of_others) = (None, None);
        for writings in label.chars().filter_map(writings) {
            narrow(&mut of_all, &writings);
            if !writings.contains(&Writing::One(Script::Latin)) {
                narrow(&mut of_others, &writings);
            }
        }
        Self { of_all, of_others }
    }

    /// Whether it is of the level *Highly Restrictive* of UTS #39, section 5.2: of one
    /// script, or of Latin beside Chinese, Japanese or Korean.
    fn is_highly_restrictive(&self) -> bool {
        const BESIDE_LATIN: [Writing; 3] = [Writing::Hanb, Writing::Jpan, Writing::Kore];
        let is_one = self.of_all.as_ref().is_none_or(|all| !all.is_empty());
        let others = self.of_others.as_ref();
        is_one || others.is_some_and(|others| BESIDE_LATIN.iter().any(|it| others.contains(it)))
    }
}

/// Whether a label of the registered part of `domain` mixes scripts that no language
/// writes together, such as Latin and Cyrillic.
///
/// ```
/// use tabellarius_types::host::DomainName;
/// use tabellarius_types::lookalike::mixes_scripts;
///
/// let name = |name| DomainName::parse_typed(name).expect("a name");
/// assert!(mixes_scripts(&name("p\u{430}ypal.example")));
/// assert!(!mixes_scripts(&name("\u{65e5}\u{672c}abc.example")));
/// ```
pub fn mixes_scripts(domain: &DomainName) -> bool {
    let shown = shown(domain);
    !shown.is_ascii()
        && !shown
            .split('.')
            .all(|label| Mix::of(label).is_highly_restrictive())
}

#[cfg(test)]
#[path = "lookalike_tests.rs"]
mod tests;
