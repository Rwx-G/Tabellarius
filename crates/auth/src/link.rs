//! Activation links: what their holder is handed, and what is stored of
//! them.

use std::fmt;

use tabellarius_audit::{Action, AuditFamily, Target};
use tabellarius_crypto::{CredentialLabel, KeyGeneration, MAC_TAG_LEN, RandomToken};
use tabellarius_store::{Batch, Store, StoreError};
use tabellarius_types::clock::milliseconds;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::ACTIVATION_LINK_LIFETIME;
use zeroize::Zeroizing;

use crate::hashing::Unavailable;
use crate::{AuthFamily, AuthOp, IssueActivationLink, PrincipalType};

/// The path of the page a link leads to.
const PATH: &str = "/activate";

/// An Activation link, for the one time it is shown. Its token is wiped on
/// drop, and nothing formats it.
pub struct ActivationLink {
    token: RandomToken,
    /// When it stops working, UTC Unix milliseconds.
    pub expires_at_unix_ms: i64,
}

impl ActivationLink {
    /// The link on the web host `host`. The token is in the fragment, which a
    /// browser sends to nobody.
    pub fn url(&self, host: &DomainName) -> Zeroizing<String> {
        let before = format!("https://{host}{PATH}#");
        let token = self.token.expose();
        // Never grown, so no copy is left behind unzeroized.
        let mut url = Zeroizing::new(String::with_capacity(before.len() + token.len()));
        url.push_str(&before);
        url.push_str(token);
        url
    }
}

/// Shows when it expires, and nothing else.
impl fmt::Debug for ActivationLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ActivationLink")
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

/// What makes an [`ActivationLink`] work once it is committed.
#[derive(Debug)]
pub struct LinkRecord {
    principal: PrincipalType,
    generation: KeyGeneration,
    hash: [u8; MAC_TAG_LEN],
    issued_at_unix_ms: i64,
    expires_at_unix_ms: i64,
}

impl LinkRecord {
    /// Adds to `batch` what gives the link to `account`, in the place of the
    /// one it had, with its audit entry.
    pub fn add_to(self, account: AccountId, batch: &mut Batch) {
        batch.push::<AuthFamily>(AuthOp::IssueActivationLink(IssueActivationLink {
            account,
            principal: self.principal,
            generation: self.generation.get(),
            hash: self.hash,
            issued_at_unix_ms: self.issued_at_unix_ms,
            expires_at_unix_ms: self.expires_at_unix_ms,
        }));
        batch.push::<AuditFamily>(tabellarius_audit::entry(
            Action::AccountActivationLinkIssue,
            Target::Account(account),
        ));
    }
}

/// Draws a link for a principal of type `principal`, which works from the
/// commit of its record on.
pub(crate) fn draw(
    store: &Store,
    principal: PrincipalType,
) -> Result<(ActivationLink, LinkRecord), Unavailable> {
    let lifetime = milliseconds(ACTIVATION_LINK_LIFETIME);
    let issued_at_unix_ms = store.wall_time_unix_ms()?;
    let expires_at_unix_ms = issued_at_unix_ms.saturating_add(lifetime);
    let token = RandomToken::generate()?;
    let hasher = store.keyed_hasher(CredentialLabel::ActivationLink, principal.link_scope())?;
    let (generation, hash) = hasher.newest(token.expose().as_bytes());
    let link = ActivationLink {
        token,
        expires_at_unix_ms,
    };
    let record = LinkRecord {
        principal,
        generation,
        hash,
        issued_at_unix_ms,
        expires_at_unix_ms,
    };
    Ok((link, record))
}

/// The hashes the record of a link may have, `typed` being the whole link or
/// its token alone.
pub(crate) fn hashes(
    store: &Store,
    principal: PrincipalType,
    typed: &str,
) -> Result<Vec<(KeyGeneration, [u8; MAC_TAG_LEN])>, StoreError> {
    let typed = typed.trim();
    let token = typed.rsplit_once('#').map_or(typed, |(_, token)| token);
    let hasher = store.keyed_hasher(CredentialLabel::ActivationLink, principal.link_scope())?;
    Ok(hasher.candidates(token.as_bytes()).collect())
}
