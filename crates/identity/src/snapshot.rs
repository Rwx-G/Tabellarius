//! The Sending identities at one moment.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use tabellarius_audit::SendingIdentityDescribed;
use tabellarius_auth::Admission;
use tabellarius_types::address::Address;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::{
    SENDING_IDENTITIES_BYTES, SENDING_IDENTITIES_MAX, SENDING_IDENTITY_NAME_MAX_LEN,
    SENDING_IDENTITY_SENDERS_MAX, SENDING_IDENTITY_SOURCES_MAX,
};
use tabellarius_types::sending::{
    AllowedSender, SendingIdentityName, SendingIdentityType, SourceNetwork,
};

use crate::Attributes;

/// A Sending identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendingIdentity {
    /// Its name, which it signs in with.
    pub name: SendingIdentityName,
    /// What it sends.
    pub kind: SendingIdentityType,
    /// Whether it is suspended: it signs in nowhere, and keeps its credentials.
    pub is_suspended: bool,
    /// What it may send as, from where and how much.
    pub attributes: Attributes,
    /// When it was created, UTC Unix milliseconds.
    pub created_at_unix_ms: i64,
}

impl SendingIdentity {
    /// Whether it signs in from `client`.
    pub fn admits(&self, client: IpAddr) -> Admission {
        let sources = &self.attributes.sources;
        if self.is_suspended {
            Admission::Suspended
        } else if sources.is_empty() || sources.iter().any(|source| source.contains(client)) {
            Admission::Admitted
        } else {
            Admission::OtherSource
        }
    }

    /// What an audit entry tells of it.
    pub(crate) fn described(&self) -> SendingIdentityDescribed {
        SendingIdentityDescribed {
            kind: self.kind,
            senders: self.attributes.senders.len(),
            sources: self.attributes.sources.len(),
            limits: self.attributes.limits,
        }
    }
}

type Entry = (SendingIdentityId, Arc<SendingIdentity>);

/// What the largest identity takes: a set has room for up to twice what it
/// holds, and an `Arc` counts its holders beside what it holds.
const IDENTITY_BYTES: usize = size_of::<SendingIdentity>()
    + 2 * size_of::<usize>()
    + SENDING_IDENTITY_NAME_MAX_LEN
    + SENDING_IDENTITY_SENDERS_MAX * (2 * size_of::<AllowedSender>() + Address::MAX_LEN)
    + SENDING_IDENTITY_SOURCES_MAX * 2 * size_of::<SourceNetwork>();

// The one that is changed is there twice until nobody reads what it was, and so
// is the map.
const _: () = assert!(
    ((SENDING_IDENTITIES_MAX + 1) * IDENTITY_BYTES
        + 2 * SENDING_IDENTITIES_MAX * 2 * size_of::<Entry>()) as u64
        <= SENDING_IDENTITIES_BYTES,
    "the Sending identities take more memory than their bound"
);

/// The Sending identities at one moment. It never changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub(crate) identities: BTreeMap<SendingIdentityId, Arc<SendingIdentity>>,
}

impl Snapshot {
    /// The one whose id is `id`.
    pub fn get(&self, id: SendingIdentityId) -> Option<&Arc<SendingIdentity>> {
        self.identities.get(&id)
    }

    /// The one whose name is `name`, with its id. There are few enough to look
    /// at each.
    pub fn named(
        &self,
        name: &SendingIdentityName,
    ) -> Option<(SendingIdentityId, &Arc<SendingIdentity>)> {
        self.iter().find(|(_, identity)| identity.name == *name)
    }

    /// All of them, in the order they were created in.
    pub fn iter(&self) -> impl Iterator<Item = (SendingIdentityId, &Arc<SendingIdentity>)> {
        self.identities.iter().map(|(id, identity)| (*id, identity))
    }
}
