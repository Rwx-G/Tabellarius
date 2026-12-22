//! Who made a change, and through which path (AD-5): every mutating API
//! takes an [`Actor`], and every logged op records it with its [`Origin`].
//!
//! Both are encoded by explicit codes, never by declaration order, so
//! adding a variant never changes the bytes of an op already logged.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::id::{AccountId, AllocatedId};
use crate::limits::ACTOR_TEXT_MAX_BYTES;

/// The party on whose behalf a change is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Principal {
    /// The server itself: background jobs, retention, rotation, setup.
    System,
    /// An account: a User, or an Administrator, which is an account too.
    Account(AccountId),
    /// A local process on the CLI socket, by its uid (AD-30).
    LocalPeer {
        /// The peer's uid.
        uid: u32,
    },
}

impl Principal {
    const SYSTEM: u8 = 0;
    const ACCOUNT: u8 = 1;
    const LOCAL_PEER: u8 = 2;

    /// The stored form: a code naming the variant and the value it holds
    /// (zero for [`Principal::System`]).
    fn to_parts(self) -> (u8, u64) {
        match self {
            Principal::System => (Self::SYSTEM, 0),
            Principal::Account(account) => (Self::ACCOUNT, account.allocated().get()),
            Principal::LocalPeer { uid } => (Self::LOCAL_PEER, u64::from(uid)),
        }
    }

    fn from_parts(code: u8, value: u64) -> Option<Self> {
        match code {
            Self::SYSTEM if value == 0 => Some(Principal::System),
            Self::ACCOUNT => std::num::NonZeroU64::new(value)
                .map(|value| Principal::Account(AccountId::from_allocated(value))),
            Self::LOCAL_PEER => u32::try_from(value)
                .ok()
                .map(|uid| Principal::LocalPeer { uid }),
            _ => None,
        }
    }
}

impl Serialize for Principal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_parts().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Principal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (code, value) = <(u8, u64)>::deserialize(deserializer)?;
        Principal::from_parts(code, value).ok_or_else(|| {
            D::Error::custom(format_args!(
                "no principal has code {code} and value {value}"
            ))
        })
    }
}

/// Who made a change: the principal, why, and through which client. Every
/// mutating API of a store takes one, and every op logged records it.
///
/// ```
/// use tabellarius_types::actor::{Actor, Principal};
///
/// let actor = Actor::new(Principal::System).with_reason("retention prune")?;
/// assert_eq!(actor.reason.as_deref(), Some("retention prune"));
/// assert_eq!(actor.client, None);
/// # Ok::<(), tabellarius_types::actor::ReasonTooLong>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Actor {
    /// On whose behalf.
    pub principal: Principal,
    /// Why, when the caller states it (an Administrator's reason, the job
    /// that made the change).
    pub reason: Option<String>,
    /// The client identification, when the change came through one (an
    /// IMAP `ID`, a user agent).
    pub client: Option<String>,
}

impl Actor {
    /// An actor for `principal`, with no reason and no client.
    pub fn new(principal: Principal) -> Self {
        Self {
            principal,
            reason: None,
            client: None,
        }
    }

    /// The same actor, giving `reason`, which must fit in
    /// [`ACTOR_TEXT_MAX_BYTES`].
    pub fn with_reason(mut self, reason: impl Into<String>) -> Result<Self, ReasonTooLong> {
        let reason = reason.into();
        if reason.len() > ACTOR_TEXT_MAX_BYTES {
            return Err(ReasonTooLong {
                bytes: reason.len(),
            });
        }
        self.reason = Some(reason);
        Ok(self)
    }

    /// The same actor, acting through `client`, cut to at most
    /// [`ACTOR_TEXT_MAX_BYTES`] on a character boundary: the peer chose it.
    pub fn with_client(mut self, client: impl Into<String>) -> Self {
        let mut client = client.into();
        if client.len() > ACTOR_TEXT_MAX_BYTES {
            let mut end = ACTOR_TEXT_MAX_BYTES;
            while !client.is_char_boundary(end) {
                end -= 1;
            }
            client.truncate(end);
        }
        self.client = Some(client);
        self
    }

    /// Whether `reason` and `client` fit in [`ACTOR_TEXT_MAX_BYTES`]; the
    /// fields are public, so a store checks it again before logging.
    pub fn fits(&self) -> bool {
        [&self.reason, &self.client]
            .into_iter()
            .flatten()
            .all(|text| text.len() <= ACTOR_TEXT_MAX_BYTES)
    }
}

/// A reason longer than [`ACTOR_TEXT_MAX_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a reason of {bytes} bytes is longer than {ACTOR_TEXT_MAX_BYTES}")]
pub struct ReasonTooLong {
    /// Its length in bytes.
    pub bytes: usize,
}

/// The path a change came through, which decides some of its effects (an
/// import mirrors its source, a User's move into Junk trains the spam
/// filter).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Origin {
    /// A User's own action, through a protocol, the webmail or the portal.
    User,
    /// An Administrator's action, through the console, the admin API or the
    /// CLI.
    Administrator,
    /// Inbound delivery.
    Delivery,
    /// The importer (`migrate`).
    Import,
    /// A notification delivered by the server.
    Notification,
    /// The server itself: background jobs, retention, rotation, setup.
    System,
}

impl Origin {
    /// Every origin.
    pub const ALL: [Origin; 6] = [
        Origin::User,
        Origin::Administrator,
        Origin::Delivery,
        Origin::Import,
        Origin::Notification,
        Origin::System,
    ];

    /// The code stored in op envelopes.
    pub const fn code(self) -> u8 {
        match self {
            Origin::User => 1,
            Origin::Administrator => 2,
            Origin::Delivery => 3,
            Origin::Import => 4,
            Origin::Notification => 5,
            Origin::System => 6,
        }
    }

    /// The origin stored as `code`.
    pub fn from_code(code: u8) -> Option<Origin> {
        Origin::ALL.into_iter().find(|origin| origin.code() == code)
    }
}

impl Serialize for Origin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.code())
    }
}

impl<'de> Deserialize<'de> for Origin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u8::deserialize(deserializer)?;
        Origin::from_code(code)
            .ok_or_else(|| D::Error::custom(format_args!("no origin has code {code}")))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroU64;

    use super::*;

    #[test]
    fn a_reason_past_the_cap_is_refused_and_a_client_is_cut_on_a_char_boundary() {
        let at_cap = "r".repeat(ACTOR_TEXT_MAX_BYTES);
        let actor = Actor::new(Principal::System)
            .with_reason(at_cap.clone())
            .expect("at the cap");
        assert_eq!(actor.reason.as_deref(), Some(at_cap.as_str()));
        assert_eq!(
            Actor::new(Principal::System).with_reason(format!("{at_cap}r")),
            Err(ReasonTooLong {
                bytes: ACTOR_TEXT_MAX_BYTES + 1
            })
        );
        // A two-byte character straddling the cap is dropped whole.
        let straddling = format!("{}\u{e9}", "c".repeat(ACTOR_TEXT_MAX_BYTES - 1));
        let client = Actor::new(Principal::System).with_client(straddling).client;
        assert_eq!(client, Some("c".repeat(ACTOR_TEXT_MAX_BYTES - 1)));
        let mut unchecked = Actor::new(Principal::System);
        assert!(unchecked.fits());
        unchecked.reason = Some(format!("{at_cap}r"));
        assert!(!unchecked.fits());
    }

    #[test]
    fn origin_codes_are_unique_and_found_again() {
        let codes: BTreeSet<u8> = Origin::ALL.iter().map(|origin| origin.code()).collect();
        assert_eq!(codes.len(), Origin::ALL.len());
        for origin in Origin::ALL {
            assert_eq!(Origin::from_code(origin.code()), Some(origin));
        }
        assert_eq!(Origin::from_code(0), None);
    }

    #[test]
    fn principals_round_trip_through_their_parts() {
        let account = AccountId::from_allocated(NonZeroU64::MIN);
        for principal in [
            Principal::System,
            Principal::Account(account),
            Principal::LocalPeer { uid: 0 },
            Principal::LocalPeer { uid: u32::MAX },
        ] {
            let (code, value) = principal.to_parts();
            assert_eq!(Principal::from_parts(code, value), Some(principal));
        }
    }

    #[test]
    fn parts_no_principal_has_are_refused() {
        assert_eq!(Principal::from_parts(Principal::SYSTEM, 1), None);
        assert_eq!(Principal::from_parts(Principal::ACCOUNT, 0), None);
        assert_eq!(
            Principal::from_parts(Principal::LOCAL_PEER, u64::from(u32::MAX) + 1),
            None
        );
        assert_eq!(Principal::from_parts(u8::MAX, 0), None);
    }
}
