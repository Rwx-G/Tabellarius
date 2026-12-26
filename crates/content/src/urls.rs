//! The URLs of the Content origin.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_crypto::{KeyGeneration, MacKey};
use tabellarius_store::{Store, StoreError};
use tabellarius_types::Clock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::CONTENT_URL_LIFE;

use crate::token::{Object, Principal, Purpose, SCOPE, write};

/// A signed URL: whoever has it reads what it names until it expires. It is
/// for the reader alone, never for a log, and its `Debug` form does not show
/// it.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentUrl(String);

impl ContentUrl {
    /// The URL, for the page of its reader.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ContentUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ContentUrl(..)")
    }
}

/// Signs the URLs of the content of messages.
///
/// Whoever calls it has checked that the reader may read the messages of the
/// account. Those of the sample of the Shadow mode have their URLs from
/// [`SampleReads`](crate::SampleReads) alone. A URL that lives for `life` is cut to [`CONTENT_URL_LIFE`]. It is
/// not checked that there is such a message, or such a part.
#[derive(Clone)]
pub struct ContentUrls {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    host: DomainName,
}

impl ContentUrls {
    /// The URLs under `host`, the content host of the server.
    pub fn new(store: Arc<Store>, clock: Arc<dyn Clock>, host: DomainName) -> Self {
        Self { store, clock, host }
    }

    /// The body of `message` as a page, which opens in a frame of the web host
    /// alone.
    pub fn page(
        &self,
        account: AccountId,
        message: MessageId,
        life: Duration,
    ) -> Result<ContentUrl, StoreError> {
        self.sign(Purpose::Page, account.into(), message, None, life)
    }

    /// The body of `message` of the sample, as [`ContentUrls::page`] is.
    pub(crate) fn page_of_sample(
        &self,
        message: MessageId,
        life: Duration,
    ) -> Result<ContentUrl, StoreError> {
        self.sign(Purpose::Page, Principal::ShadowSample, message, None, life)
    }

    /// The picture at the place `part` among the parts of `message`.
    pub fn image(
        &self,
        account: AccountId,
        message: MessageId,
        part: u32,
        life: Duration,
    ) -> Result<ContentUrl, StoreError> {
        self.sign(Purpose::Image, account.into(), message, Some(part), life)
    }

    /// The file at the place `part` among the parts of `message`, or all of
    /// the message.
    pub fn download(
        &self,
        account: AccountId,
        message: MessageId,
        part: Option<u32>,
        life: Duration,
    ) -> Result<ContentUrl, StoreError> {
        self.sign(Purpose::Download, account.into(), message, part, life)
    }

    fn sign(
        &self,
        purpose: Purpose,
        principal: Principal,
        message: MessageId,
        part: Option<u32>,
        life: Duration,
    ) -> Result<ContentUrl, StoreError> {
        let life = life.min(CONTENT_URL_LIFE).as_millis();
        let life = i64::try_from(life).unwrap_or(0);
        let object = Object {
            purpose,
            principal,
            message,
            part,
        };
        let expires_at = self.clock.now_unix_ms().saturating_add(life);
        Ok(self.signer()?.sign(&object, expires_at))
    }

    /// The newest key, for the URLs of one page: no more is asked of the store
    /// for them.
    pub(crate) fn signer(&self) -> Result<Signer, StoreError> {
        let generation = self.store.newest_server_dek_generation()?;
        Ok(Signer {
            generation,
            key: self.store.url_key(generation, SCOPE)?,
            host: self.host.clone(),
        })
    }
}

/// Signs with one key.
pub(crate) struct Signer {
    generation: KeyGeneration,
    key: MacKey,
    host: DomainName,
}

impl Signer {
    pub(crate) fn sign(&self, object: &Object, expires_at: i64) -> ContentUrl {
        let token = write(object, expires_at, self.generation, &self.key);
        ContentUrl(format!("https://{}/{token}", self.host))
    }

    #[cfg(test)]
    pub(crate) fn of_the_tests() -> Self {
        Self {
            generation: KeyGeneration::new(1).expect("small"),
            key: MacKey::ephemeral().expect("drawn"),
            host: DomainName::parse("content.mail.example.com").expect("a name"),
        }
    }
}
