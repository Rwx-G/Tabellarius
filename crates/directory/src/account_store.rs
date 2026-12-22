//! The flow that gives a new account its store (AD-27): from the batch of
//! `global.db` that creates the account, with its keys, to the batch of its
//! `account.db` that creates its Mailboxes. The account exists from the
//! first; whatever stops the second is made up for at the next start or the
//! next maintenance run.

use std::convert::Infallible;

use serde::{Deserialize, Serialize};
use tabellarius_store::{
    Batch, DatabaseKind, DatabaseName, IntentHandler, IntentHome, IntentId, IntentIdError,
    MailboxFamily, MailboxOp, Store,
};
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::intent::IntentKind;

/// What the id of an intent is a MAC of, before the account: no other use of
/// the key signs a text that starts so.
const ID_LABEL: &[u8] = b"tabellarius intent create-account-store v1\0";

/// The bytes of that MAC an id shows.
const ID_BYTES: usize = 16;

/// The handler of [`IntentKind::CREATE_ACCOUNT_STORE`].
pub struct CreateAccountStore;

/// What the flow carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAccountStore {
    /// The account whose store is created.
    pub account: AccountId,
    /// The UIDVALIDITY of its first Mailbox, decided with the account: the
    /// store gets the same whenever it is created.
    pub first_uid_validity: u32,
}

impl IntentHandler for CreateAccountStore {
    const KIND: IntentKind = IntentKind::CREATE_ACCOUNT_STORE;
    const HOME: IntentHome = IntentHome::Global;
    const AUTHORITATIVE: DatabaseKind = DatabaseKind::Global;
    // Nobody settles the flow of an account that has no store, and the one op
    // of the follow-up changes nothing when it finds what it created.
    const EXPIRES: bool = false;

    type Payload = NewAccountStore;
    type Error = Infallible;

    fn targets(&self, payload: &NewAccountStore) -> Result<Vec<DatabaseName>, Infallible> {
        Ok(vec![DatabaseName::Account(payload.account)])
    }

    fn follow_up(
        &self,
        payload: &NewAccountStore,
        _: DatabaseName,
        batch: &mut Batch,
    ) -> Result<(), Infallible> {
        batch.push::<MailboxFamily>(MailboxOp::create_role_mailboxes(payload.first_uid_validity));
        Ok(())
    }
}

/// The id of the intent about `account`. Alerts and logs show it, so it is a
/// pseudonym: only the server can tell which account it is about. The key it
/// is made with never changes, and the account has one such intent ever.
pub(crate) fn intent_id(store: &Store, account: AccountId) -> Result<IntentId, IntentIdError> {
    let account = account.allocated().get().to_be_bytes();
    let mac = store.lookup_key().sign(&[ID_LABEL, &account].concat());
    let shown: String = mac[..ID_BYTES]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    IntentId::new(shown)
}
