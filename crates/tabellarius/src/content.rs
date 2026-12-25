//! What the Content origin asks of the server: whether the messages of an
//! account may be read now, and memory.

use std::sync::Arc;

use tabellarius_content::{Awaited, Memory, Share, Site};
use tabellarius_delivery::{Delivery, LentMemory};
use tabellarius_directory::{AccountState, Directory};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{CONTENT_MEMORY_LOOK, CONTENT_MEMORY_POLL};
use tokio::time::{sleep, timeout};

/// The accounts of `directory`, and memory of `delivery`: the ceiling of the
/// server has no room for more beside the largest message that comes in. The
/// messages come first: what makes a page leaves its memory to those that wait,
/// unless they keep coming, and what is read slowly has little.
pub(crate) struct ContentSite {
    pub(crate) directory: Arc<Directory>,
    pub(crate) delivery: Arc<Delivery>,
}

struct Lent(LentMemory);

impl Memory for Lent {
    fn shrink_to(&mut self, bytes: u64) {
        self.0.shrink_to(bytes);
    }
}

impl Site for ContentSite {
    fn may_read(&self, account: AccountId) -> bool {
        let snapshot = self.directory.snapshot();
        let state = snapshot.account(account).map(|account| account.state());
        state == Some(AccountState::Active)
    }

    fn memory(&self, share: Share, bytes: u64) -> Awaited<'_> {
        Box::pin(async move {
            let lent = match share {
                Share::Making => {
                    let looks = async {
                        loop {
                            if let Some(lent) = self.delivery.lend_for_a_page_now(bytes) {
                                break lent;
                            }
                            sleep(CONTENT_MEMORY_POLL).await;
                        }
                    };
                    match timeout(CONTENT_MEMORY_LOOK, looks).await {
                        Ok(lent) => lent,
                        Err(_) => self.delivery.lend_for_a_page(bytes).await?,
                    }
                }
                Share::Sent => self.delivery.lend_for_long(bytes).await?,
            };
            Some(Box::new(Lent(lent)) as Box<dyn Memory>)
        })
    }
}
