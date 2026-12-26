//! What the layers tell those that come after them.
//!
//! A signal explains a verdict, and a record leaves some out: nothing later is
//! decided on one. What a later layer goes by is a fact. Facts are bounded when
//! they are gathered, before anybody reads them, and a record has them all, so a
//! copy that is made later is judged by what the message was.

use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_sandbox::Unknown;
use tabellarius_types::limits::{
    DOMAIN_NAME_MAX_BYTES, SPAM_LINK_DOMAINS_MAX_BYTES, SPAM_NOT_LOOKED_AT_MAX,
    SPAM_PICTURE_HASH_MAX_BYTES, SPAM_PICTURE_HASHES_MAX, SPAM_PICTURE_KINDS_MAX,
    SPAM_TOKENS_MAX_BYTES, SPAM_WARNINGS_MAX,
};

use crate::texts::TextHash;

/// Declares an enum with the list of its values, which cannot miss one.
macro_rules! listed {
    ($(#[$about_all:meta])* $name:ident { $($(#[$about:meta])* $value:ident,)* }) => {
        $(#[$about_all])*
        ///
        /// A record has them by their place in this list: a new one goes at its
        /// end.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $($(#[$about])* $value,)*
        }

        impl $name {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$value,)*];
        }
    };
}

listed! {
    /// What is known of a picture that has no hash. None of it says that the
    /// picture is harmless: a sender can make one that is any of these.
    PictureWithoutHash {
        /// It says it is an icon, a line or a point.
        Small,
        /// It is large enough, and of one color.
        Plain,
        /// It has too little detail to be told from another.
        Faint,
        /// It is damaged, or says it is a picture and is none that is known.
        Undecodable,
        /// Its file, its pixels or the memory they take are past the limits.
        TooLarge,
        /// The message has larger ones, as many or as long as are looked at.
        TooMany,
        /// It ended the process that decoded it.
        Died,
        /// That process answered nonsense.
        Garbled,
        /// The time of the pictures of the message was over.
        Late,
        /// This server had other pictures to look at.
        Busy,
        /// This server had no memory left for it.
        NoMemory,
        /// This server was too slow to begin.
        SlowStart,
        /// This server could not look at any picture.
        Unavailable,
        /// This server stopped.
        Stopped,
        /// It is of a format that is known and not read, which some readers show.
        NotRead,
    }
}

listed! {
    /// Why not all of a message was looked at for pictures: it may have one that
    /// is counted nowhere.
    NotLookedAt {
        /// The reading of the message stopped at a limit, such as that of its parts,
        /// or one of its parts could not be read.
        Limits,
        /// This server had no memory left to look for them.
        NoMemory,
        /// A file is encoded as is not read: with uuencode in a text, or in a
        /// transfer encoding nobody knows.
        Encoded,
        /// The files are in one of Outlook, `winmail.dat` (TNEF).
        Winmail,
        /// A message is there as a file, and does not say that it is a message.
        MessageAsFile,
        /// A picture is an animation, of which the first frame alone is looked at.
        LaterFrames,
    }
}

listed! {
    /// What the reader of a message is to be told of its author, whatever its score. Which
    /// domain is taken for which is in [`Facts::looks_alike`].
    Warning {
        /// The account has no mail of the address, but for some in Junk.
        FirstFromTheAddress,
        /// Nor has it any of its domain.
        FirstFromTheDomain,
        /// The name is that of somebody the account wrote to or of another User of its
        /// Hosted domain, and the address is not.
        NameOfSomebodyKnown,
        /// The name is that of the reader.
        NameOfTheReader,
        /// The name shows the address of somebody else, whom the account knows or who is
        /// of a Hosted domain, or one that looks like such an address.
        AddressInTheName,
        /// The domain looks like a Hosted domain, or like that of somebody the account
        /// wrote to.
        DomainLooksLikeAnother,
        /// The whole of such a domain stands in the domain, before its own part.
        DomainBeginsWithAnother,
        /// The domain is one letter or some accents away from a Hosted domain.
        DomainNearlyAnother,
        /// A link leads to a domain that looks like such a domain, or in which the whole of
        /// one stands.
        LinkLooksLikeAnother,
        /// The domain, or that of a link, mixes letters that no language writes together.
        MixedScripts,
    }
}

impl Warning {
    /// Its name in the commands, and that of its signal, which never changes.
    pub const fn code(self) -> &'static str {
        match self {
            Self::FirstFromTheAddress => "first-from-the-address",
            Self::FirstFromTheDomain => "first-from-the-domain",
            Self::NameOfSomebodyKnown => "name-of-somebody-known",
            Self::NameOfTheReader => "name-of-the-reader",
            Self::AddressInTheName => "address-in-the-name",
            Self::DomainLooksLikeAnother => "domain-looks-like-another",
            Self::DomainBeginsWithAnother => "domain-begins-with-another",
            Self::DomainNearlyAnother => "domain-nearly-another",
            Self::LinkLooksLikeAnother => "link-looks-like-another",
            Self::MixedScripts => "mixed-scripts",
        }
    }
}

const _: () = assert!(Warning::ALL.len() <= SPAM_WARNINGS_MAX);
const _: () = assert!(PictureWithoutHash::ALL.len() <= SPAM_PICTURE_KINDS_MAX);
const _: () = assert!(NotLookedAt::ALL.len() <= SPAM_NOT_LOOKED_AT_MAX);

impl From<Unknown> for PictureWithoutHash {
    fn from(cause: Unknown) -> Self {
        match cause {
            Unknown::Undecodable => Self::Undecodable,
            Unknown::NotRead => Self::NotRead,
            Unknown::TooLarge => Self::TooLarge,
            Unknown::TooMany => Self::TooMany,
            Unknown::Died => Self::Died,
            Unknown::Garbled => Self::Garbled,
            Unknown::Late => Self::Late,
            Unknown::Busy => Self::Busy,
            Unknown::NoMemory => Self::NoMemory,
            Unknown::SlowStart => Self::SlowStart,
            Unknown::Unavailable => Self::Unavailable,
            Unknown::Stopped => Self::Stopped,
        }
    }
}

impl PictureWithoutHash {
    /// Its name, in the commands and in the metric of the pictures.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Plain => "plain",
            Self::Faint => "faint",
            Self::Undecodable => "undecodable",
            Self::TooLarge => "too_large",
            Self::TooMany => "too_many",
            Self::Died => "died",
            Self::Garbled => "garbled",
            Self::Late => "late",
            Self::Busy => "busy",
            Self::NoMemory => "no_memory",
            Self::SlowStart => "slow_start",
            Self::Unavailable => "unavailable",
            Self::Stopped => "stopped",
            Self::NotRead => "not_read",
        }
    }
}

impl NotLookedAt {
    /// Its name in the commands.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Limits => "limits",
            Self::NoMemory => "no_memory",
            Self::Encoded => "encoded",
            Self::Winmail => "winmail",
            Self::MessageAsFile => "message_as_file",
            Self::LaterFrames => "later_frames",
        }
    }
}

/// Two domains a reader takes for each other, as they were registered.
///
/// `known` is that of somebody the account knows, or a Hosted domain. It is for the reader
/// alone: whoever looks after the server does not learn whom an account writes to, so no
/// `Debug` form and no command shows it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alike {
    /// The domain in the message.
    pub shown: String,
    /// The one it is taken for.
    pub known: String,
}

/// Without the domains.
impl fmt::Debug for Alike {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Alike").finish_non_exhaustive()
    }
}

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
    pictures_without_hash: Vec<(PictureWithoutHash, u32)>,
    not_looked_at: Vec<NotLookedAt>,
    text_hash: Option<TextHash>,
    warnings: Vec<Warning>,
    alike: Option<Alike>,
}

impl Facts {
    /// None.
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, with the perceptual `hash` of a picture, as
    /// [`ImageHash::to_kept`](tabellarius_sandbox::ImageHash::to_kept) gives it.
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

    /// The same, with `count` more pictures without a hash, of one `kind`.
    #[must_use]
    pub fn pictures_without_hash(mut self, kind: PictureWithoutHash, count: u32) -> Self {
        let mut known = self.pictures_without_hash.iter_mut();
        match known.find(|(known, _)| *known == kind) {
            Some((_, known)) => *known = known.saturating_add(count),
            None => self.pictures_without_hash.push((kind, count)),
        }
        self
    }

    /// The same, of a message not all of which was looked at, for this `cause`.
    #[must_use]
    pub fn not_looked_at(mut self, cause: NotLookedAt) -> Self {
        if !self.not_looked_at.contains(&cause) {
            self.not_looked_at.push(cause);
        }
        self
    }

    /// The same, with something its reader is to be told.
    #[must_use]
    pub fn warning(mut self, warning: Warning) -> Self {
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
        self
    }

    /// The same, with two domains its reader takes for each other. The first pair is kept.
    /// One that is no domain, for its length, is left out.
    #[must_use]
    pub fn alike(mut self, alike: Alike) -> Self {
        let fits = |domain: &str| domain.len() <= DOMAIN_NAME_MAX_BYTES;
        if fits(&alike.shown) && fits(&alike.known) {
            self.alike.get_or_insert(alike);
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

    /// The same, with the fuzzy `hash` of the text it shows. The first one is
    /// kept.
    #[must_use]
    pub fn of_text(mut self, hash: TextHash) -> Self {
        self.text_hash.get_or_insert(hash);
        self
    }

    /// The same, with those of `others` there is room for.
    pub(crate) fn and(self, others: Self) -> Self {
        let left_out = self.left_out.saturating_add(others.left_out);
        let facts = Self {
            left_out,
            text_hash: self.text_hash.or(others.text_hash),
            alike: self.alike.or(others.alike),
            ..self
        };
        let facts = others
            .picture_hashes
            .iter()
            .fold(facts, |facts, hash| facts.picture_hash(hash));
        let facts = others
            .pictures_without_hash
            .iter()
            .fold(facts, |facts, &(kind, count)| {
                facts.pictures_without_hash(kind, count)
            });
        let causes = others.not_looked_at.iter();
        let facts = causes.fold(facts, |facts, &cause| facts.not_looked_at(cause));
        let warnings = others.warnings.iter();
        let facts = warnings.fold(facts, |facts, &warning| facts.warning(warning));
        let facts = others
            .link_domains
            .iter()
            .fold(facts, |facts, domain| facts.link_domain(domain));
        let tokens = others.tokens.iter();
        tokens.fold(facts, |facts, token| facts.token(token))
    }

    /// The perceptual hashes of its pictures, each once.
    /// [`ImageHash::from_kept`](tabellarius_sandbox::ImageHash::from_kept) reads
    /// one.
    pub fn picture_hashes(&self) -> &[Vec<u8>] {
        &self.picture_hashes
    }

    /// Its pictures without a hash: the kinds there are, and how many of each.
    pub fn kinds_without_hash(&self) -> &[(PictureWithoutHash, u32)] {
        &self.pictures_without_hash
    }

    /// Why not all of it was looked at for pictures; nothing when all was, by
    /// what the layers know.
    pub fn causes_not_looked_at(&self) -> &[NotLookedAt] {
        &self.not_looked_at
    }

    /// What its reader is to be told.
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// The two domains its reader may take for each other, for a warning to name both:
    /// the Webmail shows them, and nothing else may.
    pub fn looks_alike(&self) -> Option<&Alike> {
        self.alike.as_ref()
    }

    /// The domains its links lead to.
    pub fn link_domains(&self) -> &[String] {
        &self.link_domains
    }

    /// The words of the layers for what it has.
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }

    /// The fuzzy hash of the text it shows; none for a short one.
    pub fn text_hash(&self) -> Option<TextHash> {
        self.text_hash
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
        let kinds = self.pictures_without_hash.capacity() * size_of::<(PictureWithoutHash, u32)>();
        let causes = self.not_looked_at.capacity() * size_of::<NotLookedAt>();
        let warnings = self.warnings.capacity() * size_of::<Warning>();
        let alike = self.alike.iter();
        let alike = alike.map(|alike| alike.shown.len() + alike.known.len());
        kinds
            + alike.sum::<usize>()
            + causes
            + warnings
            + count * size_of::<String>()
            + hashes.sum::<usize>()
            + texts.map(String::len).sum::<usize>()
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
            .field("pictures_without_hash", &self.pictures_without_hash)
            .field("not_looked_at", &self.not_looked_at)
            .field("warnings", &self.warnings)
            .field("link_domains", &self.link_domains.len())
            .field("tokens", &self.tokens.len())
            .field("has_text_hash", &self.text_hash.is_some())
            .field("alike", &self.alike)
            .field("left_out", &self.left_out)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use tabellarius_store::encode_payload;
    use tabellarius_types::limits::{
        SPAM_FACTS_MAX_BYTES, SPAM_FINDINGS_BYTES, SPAM_TEXT_HASH_BYTES,
    };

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
        for &kind in PictureWithoutHash::ALL {
            facts = facts.pictures_without_hash(kind, u32::MAX);
        }
        for &cause in NotLookedAt::ALL {
            facts = facts.not_looked_at(cause);
        }
        let facts = facts.of_text(text_hash('F'));
        let warnings = Warning::ALL.iter();
        let facts = warnings.fold(facts, |facts, &warning| facts.warning(warning));
        let domain = |letter: &str| letter.repeat(DOMAIN_NAME_MAX_BYTES);
        let alike = |shown: &str| Alike {
            shown: domain(shown),
            known: domain("k"),
        };
        let facts = facts.alike(alike("s")).alike(alike("t"));
        assert_eq!(facts.looks_alike(), Some(&alike("s")));
        facts
    }

    fn text_hash(digit: char) -> TextHash {
        let digits = digit.to_string().repeat(2 * SPAM_TEXT_HASH_BYTES);
        format!("T1{digits}").parse().expect("a hash")
    }

    #[test]
    fn a_message_has_one_text() {
        let (first, second) = (text_hash('1'), text_hash('2'));
        let of = |hash| Facts::new().of_text(hash);
        assert_eq!(of(first).and(of(second)).text_hash(), Some(first));
        assert_eq!(Facts::new().and(of(second)).text_hash(), Some(second));
        assert_eq!(of(first).of_text(second).text_hash(), Some(first));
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
        assert!(facts.tokens().iter().any(|token| token == "small"));
        let (hashes, left_out) = (facts.picture_hashes().len(), most(9).left_out());
        assert_eq!(hashes, SPAM_PICTURE_HASHES_MAX);
        assert!(facts.left_out() > left_out + 2, "the token took a place");
        // One that is there already takes none.
        assert_eq!(facts.clone().and(facts.clone()).tokens(), facts.tokens());
    }

    #[test]
    fn pictures_of_a_kind_are_counted_together() {
        let (faint, late) = (PictureWithoutHash::Faint, PictureWithoutHash::Late);
        let facts = Facts::new().pictures_without_hash(faint, 2);
        let others = Facts::new()
            .pictures_without_hash(late, 1)
            .pictures_without_hash(faint, 1);
        let facts = facts.and(others);
        assert_eq!(facts.kinds_without_hash(), [(faint, 3), (late, 1)]);
        let many = facts.pictures_without_hash(faint, u32::MAX);
        assert_eq!(many.kinds_without_hash()[0], (faint, u32::MAX));
        assert_eq!(many.left_out(), 0);
    }

    #[test]
    fn a_cause_is_told_once() {
        let (limits, encoded) = (NotLookedAt::Limits, NotLookedAt::Encoded);
        let facts = Facts::new().not_looked_at(limits).not_looked_at(limits);
        let others = Facts::new().not_looked_at(encoded).not_looked_at(limits);
        assert_eq!(facts.and(others).causes_not_looked_at(), [limits, encoded]);
    }

    #[test]
    fn a_warning_is_told_once_and_has_a_name_of_its_own() {
        let (name, link) = (Warning::NameOfTheReader, Warning::LinkLooksLikeAnother);
        let facts = Facts::new().warning(name).warning(name);
        let facts = facts.and(Facts::new().warning(link).warning(name));
        assert_eq!(facts.warnings(), [name, link]);
        let codes: BTreeSet<_> = Warning::ALL.iter().map(|it| it.code()).collect();
        assert_eq!(codes.len(), Warning::ALL.len());
    }

    /// Each list takes its room, that of the short values too.
    #[test]
    fn the_memory_of_every_fact_is_counted() {
        let kinds = PictureWithoutHash::ALL.iter();
        let kinds = kinds.fold(Facts::new(), |facts, &kind| {
            facts.pictures_without_hash(kind, 1)
        });
        let least = PictureWithoutHash::ALL.len() * size_of::<(PictureWithoutHash, u32)>();
        assert!(kinds.memory() >= least);
        let causes = NotLookedAt::ALL.iter();
        let causes = causes.fold(Facts::new(), |facts, &cause| facts.not_looked_at(cause));
        assert!(causes.memory() >= NotLookedAt::ALL.len());
        assert!(Facts::new().warning(Warning::MixedScripts).memory() > 0);
        assert!(most(1).memory() <= SPAM_FINDINGS_BYTES);
        assert_eq!(Facts::new().memory(), 0);
    }

    #[test]
    fn no_debug_form_shows_them() {
        let facts = Facts::new().token("secret").link_domain("example.org");
        let shown = format!("{facts:?}");
        assert!(!shown.contains("secret") && !shown.contains("example"));
    }
}
