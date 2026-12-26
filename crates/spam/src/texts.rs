//! The layer that knows a text again.
//!
//! The text a message shows has a fuzzy hash ([`TextHash`]): two that say nearly
//! the same have two that are near each other. The server has a list of the
//! hashes of unwanted texts, and a text near one of them counts against its
//! message. It is a weak sign, which a paragraph of random words defeats, so it
//! never refuses a message nor files it on its own.
//!
//! The list is read for each text that has a hash, and nothing of it is kept in
//! memory: it takes none on a server that has no list.

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Weak};

use serde::{Deserialize, Serialize};
use tabellarius_store::{Batch, DatabaseName, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::{
    SPAM_SHOWN_TEXT_MAX_BYTES, SPAM_TEXT_DISTANCE_MAX, SPAM_TEXT_HASH_BYTES,
    SPAM_TEXT_HASHED_MIN_BYTES, SPAM_TEXT_RETENTION,
};
use tlsh2::{TlshDefault, TlshDefaultBuilder};

use crate::compute::Compute;
use crate::content::has_address;
use crate::facts::Facts;
use crate::family::{PruneSpamTexts, SpamFamily, SpamOp};
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;
use crate::score::Score;

/// What a text on the list gets.
pub(crate) const KNOWN_TEXT: Score = Score::points(3);

/// The fuzzy hash (TLSH) of the text of a message. It tells nothing of what the
/// text says, but whoever has the text can tell that it is of it: it never
/// leaves the server.
///
/// ```
/// use tabellarius_spam::TextHash;
///
/// let text = |name: &str, amount: &str| {
///     let lines = (0..20).map(|line| format!("The {line}th reason to buy one more lamp today. "));
///     format!("Dear {name}, pay {amount} only! {}", lines.collect::<String>())
/// };
/// let first = TextHash::of(&text("Alice", "12.50")).expect("long enough");
/// let second = TextHash::of(&text("Bob", "99.95")).expect("long enough");
/// assert!(first.distance(second) < 30);
/// assert_eq!(first.to_string().parse(), Ok(first));
/// assert_eq!(TextHash::of("Hello"), None);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct TextHash([u8; SPAM_TEXT_HASH_BYTES]);

/// What a written hash starts with: the version of its form.
const VERSION: &str = "T1";

/// It is not the fuzzy hash of a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the hash of a text is `{VERSION}` and {} hexadecimal digits, as `tabellarius admin spam explain` shows it",
    2 * SPAM_TEXT_HASH_BYTES
)]
pub struct InvalidTextHash;

impl TextHash {
    /// That of `text`, as a message shows it; none when it is short, or says the
    /// same few letters over and over. What a sender changes from one message to
    /// the next counts little: capitals, digits, addresses and spaces.
    pub fn of(text: &str) -> Option<Self> {
        let plain = plain(text);
        if plain.len() < SPAM_TEXT_HASHED_MIN_BYTES {
            return None;
        }
        let hash = TlshDefaultBuilder::build_from(plain.as_bytes())?.hash();
        std::str::from_utf8(&hash).ok()?.parse().ok()
    }

    /// How far it is from `other`: zero for the same text, and past a hundred
    /// for two that have nothing in common.
    pub fn distance(self, other: Self) -> u32 {
        match (self.comparable(), other.comparable()) {
            (Some(this), Some(other)) => this.diff(&other, true).unsigned_abs(),
            // Every value of the type is one: this keeps the two apart.
            _ => u32::MAX,
        }
    }

    fn comparable(self) -> Option<TlshDefault> {
        self.to_string().parse().ok()
    }

    /// Its bytes.
    pub(crate) const fn as_bytes(&self) -> &[u8; SPAM_TEXT_HASH_BYTES] {
        &self.0
    }
}

/// `text` as it is hashed: small letters, `0` for the digits in a row, no
/// address, and one space between two words. Its start alone, of a long one.
fn plain(text: &str) -> String {
    let mut plain = String::with_capacity(text.len().min(SPAM_SHOWN_TEXT_MAX_BYTES));
    for word in text.split_whitespace() {
        if has_address(word) || word.contains('@') {
            continue;
        }
        if !plain.is_empty() {
            plain.push(' ');
        }
        for letter in word.chars().flat_map(char::to_lowercase) {
            if plain.len() + letter.len_utf8() > SPAM_SHOWN_TEXT_MAX_BYTES {
                return plain;
            }
            if !letter.is_numeric() {
                plain.push(letter);
            } else if !plain.ends_with('0') {
                plain.push('0');
            }
        }
    }
    plain
}

impl fmt::Display for TextHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(VERSION)?;
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02X}"))
    }
}

impl fmt::Debug for TextHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "TextHash({self})")
    }
}

impl FromStr for TextHash {
    type Err = InvalidTextHash;

    fn from_str(text: &str) -> Result<Self, InvalidTextHash> {
        let digits = text.strip_prefix(VERSION).ok_or(InvalidTextHash)?;
        let digit = |digit: u8| char::from(digit).to_digit(16);
        let mut bytes = [0; SPAM_TEXT_HASH_BYTES];
        if digits.len() != 2 * bytes.len() {
            return Err(InvalidTextHash);
        }
        for (byte, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks(2)) {
            let value = match pair {
                [high, low] => digit(*high).zip(digit(*low)),
                _ => None,
            };
            let (high, low) = value.ok_or(InvalidTextHash)?;
            *byte = u8::try_from(high << 4 | low).map_err(|_| InvalidTextHash)?;
        }
        Ok(Self(bytes))
    }
}

impl TryFrom<Vec<u8>> for TextHash {
    type Error = InvalidTextHash;

    fn try_from(bytes: Vec<u8>) -> Result<Self, InvalidTextHash> {
        bytes.try_into().map(Self).map_err(|_| InvalidTextHash)
    }
}

impl From<TextHash> for Vec<u8> {
    fn from(hash: TextHash) -> Self {
        hash.0.to_vec()
    }
}

/// A text on the list of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListedText {
    /// Its hash.
    pub hash: TextHash,
    /// When it was last added, UTC Unix milliseconds.
    pub added_at_unix_ms: i64,
}

/// The list of texts of `store`, the latest first:
/// [`SPAM_TEXTS_MAX`](tabellarius_types::limits::SPAM_TEXTS_MAX) at most.
pub async fn listed_texts(store: &Store) -> Result<Vec<ListedText>, StoreError> {
    let texts = store.read(DatabaseName::Global, |connection| {
        let mut select = connection
            .prepare("SELECT hash, added_at FROM spam_texts ORDER BY added_at DESC, hash")?;
        let mut rows = select.query(())?;
        let mut texts = Vec::new();
        while let Some(row) = rows.next()? {
            texts.push(ListedText {
                hash: TextHash(row.get(0)?),
                added_at_unix_ms: row.get(1)?,
            });
        }
        Ok(texts)
    });
    texts.await
}

/// The text of the list of `store` that is the nearest to `hash`, and how far it
/// is, if it is near enough to be the same.
async fn nearest(store: &Store, hash: TextHash) -> Result<Option<(TextHash, u32)>, StoreError> {
    let nearest = store.read(DatabaseName::Global, move |connection| {
        let mut select = connection.prepare("SELECT hash FROM spam_texts")?;
        let mut rows = select.query(())?;
        let mut nearest = None;
        while let Some(row) = rows.next()? {
            let listed = TextHash(row.get(0)?);
            let distance = hash.distance(listed);
            let least = nearest.map_or(SPAM_TEXT_DISTANCE_MAX, |(_, least)| least);
            if distance < least || (nearest.is_none() && distance == least) {
                nearest = Some((listed, distance));
            }
        }
        Ok(nearest)
    });
    nearest.await
}

/// Takes off the list the texts that were last added longer than
/// [`SPAM_TEXT_RETENTION`] before `now_unix_ms`. Without any, nothing is
/// written.
pub async fn prune_texts(store: &Store, now_unix_ms: i64) -> Result<(), StoreError> {
    let retention = milliseconds(SPAM_TEXT_RETENTION);
    let added_before_unix_ms = now_unix_ms.saturating_sub(retention);
    let is_due = store.read(DatabaseName::Global, move |connection| {
        let due = "SELECT EXISTS (SELECT 1 FROM spam_texts WHERE added_at < ?1)";
        connection.query_row(due, [added_before_unix_ms], |row| row.get(0))
    });
    if !is_due.await? {
        return Ok(());
    }
    let mut batch = Batch::new(Actor::new(Principal::System), Origin::System, now_unix_ms);
    batch.push::<SpamFamily>(SpamOp::PruneSpamTexts(PruneSpamTexts {
        added_before_unix_ms,
    }));
    store.submit(DatabaseName::Global, batch).await?;
    Ok(())
}

/// The server layer that knows the texts of the list again. It tells the hash
/// of each text as a fact ([`Facts::text_hash`]), on the list or not.
///
/// It does not keep the store open: the filter it is in outlives the store at a
/// stop.
pub struct Texts(Weak<Store>);

impl Texts {
    /// The one that reads the list in `store`.
    pub fn new(store: &Arc<Store>) -> Self {
        Self(Arc::downgrade(store))
    }
}

impl ServerLayer for Texts {
    const NAME: &'static str = "texts";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _earlier: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let content = mail.content(compute).await?;
        if content.text.len() < SPAM_TEXT_HASHED_MIN_BYTES {
            return Ok(ServerReport::new());
        }
        let hash = compute.run(move |_| Ok(TextHash::of(&content.text)));
        let Some(hash) = hash.await? else {
            return Ok(ServerReport::new());
        };
        let report = ServerReport::new().tell(Facts::new().of_text(hash));
        let store = self.0.upgrade().ok_or(Cause::Unavailable)?;
        let nearest = nearest(&store, hash).await;
        Ok(match nearest.map_err(|_| Cause::Unavailable)? {
            Some((listed, distance)) => {
                let detail = format!("{distance} from {listed}");
                report.signal("listed-text", KNOWN_TEXT, Some(&detail))
            }
            None => report,
        })
    }
}

#[cfg(test)]
#[path = "texts_tests.rs"]
mod tests;
