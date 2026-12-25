//! Accounts that learned from mail.

use std::num::NonZeroU64;

use tabellarius_spam::content::Content;
use tabellarius_spam::statistics::{Example, Label, Said, Source, Tokens, sign_with, train};
use tabellarius_spam::{AuthorProof, Facts};
use tabellarius_store::{Batch, DatabaseName, Store};
use tabellarius_types::actor::Origin;
use tabellarius_types::id::{AccountId, AllocatedId, MessageId};
use tabellarius_types::limits::SPAM_EXAMPLES_PER_BATCH;

use super::support::system;

/// The example `number`, of the message `text`.
pub fn example(store: &Store, number: u64, label: Label, text: &[u8]) -> Example {
    let message = tabellarius_mime::read(text);
    let said = Said {
        message: &message,
        bytes: text,
        content: &Content::of(&message, text),
        facts: &Facts::new(),
        proof: AuthorProof::Undetermined,
    };
    let tokens = Tokens::of(&said, &sign_with(store), &mut || true).expect("nothing stopped it");
    let id = MessageId::from_allocated(NonZeroU64::new(number).expect("not zero"));
    Example::new(id, label, Source::User, 0, &tokens)
}

/// Has `account` learn `examples`, as many at once as a batch may have.
pub async fn learn(store: &Store, account: AccountId, examples: &[Example]) {
    for examples in examples.chunks(SPAM_EXAMPLES_PER_BATCH) {
        let training = train(store, account, examples.to_vec(), 0).await;
        let mut batch = Batch::new(system(), Origin::User, 0);
        training.expect("planned").add_to(&mut batch);
        let committed = store.submit(DatabaseName::Account(account), batch).await;
        committed.expect("learned");
    }
}
