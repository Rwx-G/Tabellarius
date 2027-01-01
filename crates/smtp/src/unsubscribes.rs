//! What becomes of the mail to the addresses that List mail has for an
//! unsubscribe (RFC 2369).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tabellarius_queue::{UnsubscribeWay, Unsubscribes};
use tabellarius_store::Store;
use tabellarius_types::limits::SMTP_DELIVERY_TIMEOUT;
use tabellarius_types::unsubscribe::{UnsubscribeOutcome, UnsubscribeToken, Unsubscriber};
use tokio::time::timeout;

use crate::bounces::{BounceRefusal, BounceTaken};

/// What a session asks of who unsubscribes those who write for it. The recipient
/// comes first, which changes nothing, then its message.
pub trait TakeUnsubscribes: Send + Sync {
    /// Whom `token` is of, if this server made it, it is not too old and they can
    /// unsubscribe. Anybody may write such a token.
    fn find(
        &self,
        token: UnsubscribeToken,
    ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, BounceRefusal>> + Send + '_>>;

    /// Told of a message that was refused before it was there whole, so that
    /// [`TakeUnsubscribes::take`] never hears of it.
    fn not_received(&self, of: Unsubscriber);

    /// Unsubscribes `of`, whose message was there whole at `at_unix_ms` (UTC Unix
    /// milliseconds). It is committed by then, or the message has to come again.
    /// What [`Deliver::deliver`](crate::Deliver::deliver) says of the time and of a
    /// session that is dropped holds here too.
    fn take(
        &self,
        of: Unsubscriber,
        at_unix_ms: i64,
    ) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>>;
}

/// Unsubscribes whoever has mail sent to the address of their copy.
pub struct MailedUnsubscribes {
    /// Where the Suppression lists are.
    pub store: Arc<Store>,
    /// Whose addresses they are.
    pub unsubscribes: Arc<Unsubscribes>,
    /// Told of each outcome, once it is there.
    pub happened: Arc<dyn Fn(UnsubscribeOutcome) + Send + Sync>,
}

impl MailedUnsubscribes {
    fn refuse(&self, outcome: UnsubscribeOutcome) -> BounceRefusal {
        (self.happened)(outcome);
        match outcome {
            UnsubscribeOutcome::StoreFailed => BounceRefusal::NotNow,
            _ => BounceRefusal::Unknown,
        }
    }
}

impl TakeUnsubscribes for MailedUnsubscribes {
    fn find(
        &self,
        token: UnsubscribeToken,
    ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, BounceRefusal>> + Send + '_>> {
        Box::pin(async move {
            let found = self.unsubscribes.find(&self.store, &token).await;
            found.map_err(|outcome| self.refuse(outcome))
        })
    }

    fn not_received(&self, of: Unsubscriber) {
        let outcome = UnsubscribeOutcome::NotReceived;
        (self.happened)(outcome);
        tracing::info!(delivery = %of.delivery, outcome = outcome.name(), "unsubscribe refused");
    }

    fn take(
        &self,
        of: Unsubscriber,
        at_unix_ms: i64,
    ) -> Pin<Box<dyn Future<Output = BounceTaken> + Send + '_>> {
        Box::pin(async move {
            let way = UnsubscribeWay::Mail;
            let happened = Arc::clone(&self.happened);
            let over = move |outcome| happened(outcome);
            let taken = self
                .unsubscribes
                .unsubscribe(&self.store, of, way, at_unix_ms, over);
            // One that is committed after that was there already when it comes again.
            match timeout(SMTP_DELIVERY_TIMEOUT, taken).await {
                Ok(UnsubscribeOutcome::StoreFailed) | Err(_) => BounceTaken::NotNow,
                Ok(_) => BounceTaken::Taken,
            }
        })
    }
}
