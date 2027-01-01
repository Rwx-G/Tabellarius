//! The recipients of a transaction that a Suppression list refused, until they
//! are recorded.

use std::sync::Arc;

use tabellarius_queue::{SuppressedBy, SuppressedRecipient};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::SendingIdentityId;
use tabellarius_types::limits::SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX;

use super::SubmissionServer;
use super::addresses::Addresses;
use crate::session::contain;

/// Those of one transaction, each address once. What is left when this is
/// dropped goes to the server without a message: a transaction ends in many ways.
pub(super) struct Suppressed {
    server: Arc<SubmissionServer>,
    identity: SendingIdentityId,
    recipients: Addresses,
    /// The entry that refused each, in the same order.
    by: Vec<SuppressedBy>,
    /// How often one of them was named.
    named: usize,
}

impl Suppressed {
    pub(super) fn new(server: Arc<SubmissionServer>, identity: SendingIdentityId) -> Self {
        Self {
            server,
            identity,
            recipients: Addresses::default(),
            by: Vec::new(),
            named: 0,
        }
    }

    /// Keeps `address`, which `by` refused. Whether there is room for it.
    pub(super) fn note(&mut self, key: &AddressKey, address: String, by: SuppressedBy) -> bool {
        if !self.recipients.contains(key) {
            if self.recipients.len() >= SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX {
                return false;
            }
            self.recipients.push(key, address);
            self.by.push(by);
        }
        self.named += 1;
        true
    }

    /// How many `RCPT` were refused so.
    pub(super) fn named(&self) -> usize {
        self.named
    }

    /// Those so far, for the message that is stored with them.
    pub(super) fn list(&self) -> Vec<SuppressedRecipient> {
        let refused = self.recipients.written().iter().zip(&self.by);
        let refused = refused.map(|(address, &by)| SuppressedRecipient {
            address: address.clone(),
            by,
        });
        refused.collect()
    }

    /// They are stored with a message.
    pub(super) fn stored(&mut self) {
        self.recipients.clear();
        self.by.clear();
    }
}

impl Drop for Suppressed {
    fn drop(&mut self) {
        if self.recipients.is_empty() {
            return;
        }
        let recipients = self.list();
        let Self {
            server, identity, ..
        } = self;
        // A panic here would end the process if another one is under way.
        contain(|| {
            let at_unix_ms = server.clock.now_unix_ms();
            server
                .site
                .note_suppressed(*identity, at_unix_ms, recipients);
        });
    }
}
