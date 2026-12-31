//! The secrets the server draws for a program, one kind of them being the App
//! passwords and another the credentials of Sending identities: found by a
//! keyed hash made for their holder, whose key is replaced as they are used
//! (AD-9).

use std::fmt;
use std::num::NonZeroU64;

use tabellarius_crypto::{AppPasswordSecret, CredentialLabel, KeyGeneration, MAC_TAG_LEN};
use tabellarius_store::{Batch, DatabaseName, Store, StoreError};
use tabellarius_types::actor::{Actor, Origin, Principal as ActingPrincipal};
use tabellarius_types::id::AllocatedId;
use tabellarius_types::limits::APP_PASSWORD_LABEL_MAX_CODE_POINTS;
use tabellarius_types::text::{is_one_line, shows_nothing};
use zeroize::Zeroizing;

use crate::ops::{id_of, number};
use crate::{AuthError, AuthFamily, AuthOp, Unavailable, refusal};

/// A kind of secrets, each a row of one table.
pub(crate) trait Kind: 'static {
    /// What a secret is named by.
    type Id: AllocatedId + fmt::Display + Send + 'static;
    /// Whom it is of.
    type Holder: AllocatedId;

    /// What it is called in a log.
    const WHAT: &'static str;
    /// The label of the keys of its hashes.
    const LABEL: CredentialLabel;
    const TABLE: &'static str;
    /// The column of its holder.
    const HOLDER: &'static str;
    /// What says which protocols it opens, in SQL; 0 when that is no matter of
    /// its row.
    const SCOPES: &'static str;

    /// The op that gives `id` another hash.
    fn rehash(
        id: Self::Id,
        holder: Self::Holder,
        generation: u32,
        hash: [u8; MAC_TAG_LEN],
    ) -> AuthOp;
}

/// Why a text is no label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LabelRule {
    /// Nothing of it can be seen.
    #[error("the label is empty")]
    Empty,
    /// It has too many characters.
    #[error("a label has at most {APP_PASSWORD_LABEL_MAX_CODE_POINTS} characters")]
    TooLong,
    /// It would not be shown as the one line it is.
    #[error(
        "a label is one line, without control characters nor marks that change the direction of the text"
    )]
    NotOneLine,
}

/// `typed` without the white space around it, when that is a label.
pub(crate) fn label(typed: &str) -> Result<String, LabelRule> {
    let label = typed.trim();
    if !label
        .chars()
        .any(|character| !character.is_whitespace() && !shows_nothing(character))
    {
        return Err(LabelRule::Empty);
    }
    if label.chars().count() > APP_PASSWORD_LABEL_MAX_CODE_POINTS {
        return Err(LabelRule::TooLong);
    }
    if !is_one_line(label) {
        return Err(LabelRule::NotOneLine);
    }
    Ok(label.to_owned())
}

/// A secret that was just created. Nothing gives it again, and nothing formats
/// it.
pub struct NewSecret<Id> {
    /// Its id.
    pub id: Id,
    /// Its label, as it is stored.
    pub label: String,
    pub(crate) secret: AppPasswordSecret,
}

impl<Id> NewSecret<Id> {
    /// The secret in groups, for the one time it is shown.
    pub fn secret(&self) -> Zeroizing<String> {
        self.secret.grouped()
    }
}

/// Shows its id, and nothing else.
impl<Id: fmt::Debug> fmt::Debug for NewSecret<Id> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewSecret")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What the hash of a secret of `holder` is keyed for.
pub(crate) const fn hash_scope(holder: i64) -> [u8; 8] {
    holder.to_be_bytes()
}

/// The row a secret was found by.
pub(crate) struct Found<Id> {
    pub(crate) id: Id,
    /// The bits of [`Kind::SCOPES`].
    pub(crate) scopes: u32,
    /// The hash it is to have instead, when a generation is newer.
    pub(crate) renewed: Option<(KeyGeneration, [u8; MAC_TAG_LEN])>,
}

/// The secret of `holder` that is `secret`.
pub(crate) async fn find<K: Kind>(
    store: &Store,
    holder: i64,
    secret: &AppPasswordSecret,
) -> Result<Option<Found<K::Id>>, StoreError> {
    find_by::<K, _>(store, holder, || {
        let hasher = store.keyed_hasher(K::LABEL, &hash_scope(holder))?;
        let hashes: Vec<_> = hasher.candidates(secret.expose().as_bytes()).collect();
        Ok(hashes)
    })
    .await
}

/// The secret of `holder` that has one of the hashes `hash` gives, that of the
/// newest key first. A miss is looked for again when a key was drawn meanwhile:
/// another sign-in may have stored the hash under that one.
pub(crate) async fn find_by<K: Kind, H>(
    store: &Store,
    holder: i64,
    hash: impl Fn() -> Result<H, StoreError>,
) -> Result<Option<Found<K::Id>>, StoreError>
where
    H: IntoIterator<Item = (KeyGeneration, [u8; MAC_TAG_LEN])> + Send + 'static,
{
    let sql = format!(
        "SELECT id, {} FROM {} WHERE hash = ?1 AND key_generation = ?2 AND {} = ?3",
        K::SCOPES,
        K::TABLE,
        K::HOLDER
    );
    loop {
        let (hashes, sql) = (hash()?, sql.clone());
        let (newest, found) = store
            .read(DatabaseName::Global, move |connection| {
                // All of one moment: another sign-in may store the hash under
                // the newest key between two of them.
                let snapshot = connection.unchecked_transaction()?;
                let mut select = snapshot.prepare(&sql)?;
                let mut first = None;
                for (generation, hash) in hashes {
                    let newest = *first.get_or_insert((generation, hash));
                    let mut rows = select.query((hash, generation.get(), holder))?;
                    if let Some(row) = rows.next()? {
                        let (id, scopes) = (id_of(row.get(0)?), row.get(1)?);
                        let found = id.map(|id| Found {
                            id,
                            scopes,
                            renewed: (newest.0 != generation).then_some(newest),
                        });
                        return Ok((Some(newest.0), found));
                    }
                }
                Ok((first.map(|(generation, _)| generation), None))
            })
            .await?;
        let is_newest = |(generation, _)| Some(generation) == newest;
        if found.is_some() || hash()?.into_iter().next().is_none_or(is_newest) {
            return Ok(found);
        }
    }
}

/// Whether `holder` has the secret `id` still.
pub(crate) async fn is_there<K: Kind>(
    store: &Store,
    holder: K::Holder,
    id: K::Id,
) -> Result<bool, StoreError> {
    let sql = format!(
        "SELECT EXISTS (SELECT 1 FROM {} WHERE id = ?1 AND {} = ?2)",
        K::TABLE,
        K::HOLDER
    );
    let row = (number(id), number(holder));
    store
        .read(DatabaseName::Global, move |connection| {
            connection.query_row(&sql, row, |row| row.get(0))
        })
        .await
}

/// The id of the next secret. The writer refuses to create it with another. The
/// caller has [`Auth::numbering`](crate::Auth) until that is committed.
pub(crate) async fn next_id<K: Kind>(store: &Store) -> Result<K::Id, StoreError> {
    let last: i64 = store
        .read(DatabaseName::Global, |connection| {
            connection.query_row(
                "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = ?1",
                [K::TABLE],
                |row| row.get(0),
            )
        })
        .await?;
    // Past the last id, the allocation in the writer says there is none.
    let last = u64::try_from(last).unwrap_or(0);
    Ok(K::Id::from_allocated(NonZeroU64::MIN.saturating_add(last)))
}

/// A new secret of `holder`, with its hash and the generation of its key.
pub(crate) fn draw<K: Kind>(
    store: &Store,
    holder: K::Holder,
) -> Result<(AppPasswordSecret, u32, [u8; MAC_TAG_LEN]), Unavailable> {
    let secret = AppPasswordSecret::generate()?;
    let hasher = store.keyed_hasher(K::LABEL, &hash_scope(number(holder)))?;
    let (generation, hash) = hasher.newest(secret.expose().as_bytes());
    Ok((secret, generation.get(), hash))
}

/// Stores the hash of `id` under the newest generation, so that an older one
/// can retire (AD-9). Whoever signs in is signed in without it: the next
/// sign-in tries again.
pub(crate) async fn rehash<K: Kind>(
    store: &Store,
    holder: K::Holder,
    id: K::Id,
    generation: KeyGeneration,
    hash: [u8; MAC_TAG_LEN],
) {
    let submitted = async {
        let mut batch = Batch::new(
            Actor::new(ActingPrincipal::System),
            Origin::System,
            store.wall_time_unix_ms()?,
        );
        batch.push::<AuthFamily>(K::rehash(id, holder, generation.get(), hash));
        store.submit(DatabaseName::Global, batch).await
    };
    if let Err(error) = submitted.await
        && !matches!(
            refusal(&error),
            Some(AuthError::AppPasswordGone | AuthError::SendingCredentialGone)
        )
    {
        let what = K::WHAT;
        tracing::error!("the hash of {what} {id} stays under an old key: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_one_visible_line() {
        let longest = "\u{e9}".repeat(APP_PASSWORD_LABEL_MAX_CODE_POINTS);
        for (typed, expected) in [
            ("Pixel", Ok("Pixel")),
            ("  a phone\n", Ok("a phone")),
            ("\u{1f4f1}", Ok("\u{1f4f1}")),
            (&longest, Ok(&*longest)),
            ("", Err(LabelRule::Empty)),
            (" \t", Err(LabelRule::Empty)),
            ("\u{200b} \u{3164}", Err(LabelRule::Empty)),
            (&format!("{longest}s"), Err(LabelRule::TooLong)),
            ("two\nlines", Err(LabelRule::NotOneLine)),
            ("a\u{1b}[2Jb", Err(LabelRule::NotOneLine)),
            ("a\u{202e}b", Err(LabelRule::NotOneLine)),
        ] {
            assert_eq!(label(typed), expected.map(str::to_owned), "{typed:?}");
        }
    }
}
