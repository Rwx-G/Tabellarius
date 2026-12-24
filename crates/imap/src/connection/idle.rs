//! `IDLE`: the client is told what changes in the Mailbox it selected, until it
//! says `DONE` (RFC 2177).
//!
//! Nothing is asked of the store while nothing is committed for the account.

use tabellarius_store::AccountSubscription;
use tabellarius_types::limits::IMAP_IDLE_GROUPING;
use tokio::time::{Instant, sleep_until};

use super::mail::{Halt, Removals, UNAVAILABLE};
use super::*;

/// The `IDLE` of a session.
pub(super) struct Idling {
    tag: String,
    /// None when no Mailbox is selected, or not any more.
    subscription: Option<AccountSubscription>,
    /// When its Mailbox may be read again.
    next: Instant,
    /// When its client has to have ended it.
    until: Instant,
}

impl Idling {
    /// Waits until there is something to read. Nothing is lost when this is
    /// dropped.
    pub(super) async fn changed(&mut self) -> Result<(), StoreError> {
        let Some(subscription) = &mut self.subscription else {
            return pending().await;
        };
        sleep_until(self.next).await;
        subscription.changed().await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    /// Tells what changed until now, then that the client may wait. Says how
    /// the session ended if it did.
    pub(super) async fn start_idle(&mut self, tag: String) -> io::Result<Option<Ended>> {
        let until = sleep(IMAP_IDLE_TIMEOUT).deadline();
        // Before the Mailbox is read: what is committed next is told by one or
        // by the other.
        let subscription = match self.subscribe_to_changes() {
            Ok(subscription) => subscription,
            Err(error) => return Ok(self.put_off_idle(&tag, &error)),
        };
        match self.catch_up_for_idle().await? {
            Ok(None) => {}
            Ok(Some(error)) => return Ok(self.put_off_idle(&tag, &error)),
            Err(ended) => return Ok(Some(ended)),
        }
        line(&mut self.output, "+ Idling");
        self.commands.expect_response();
        self.idling = Some(Box::new(Idling {
            tag,
            subscription,
            next: sleep(IMAP_IDLE_GROUPING).deadline(),
            until,
        }));
        self.go_on_idling();
        Ok(None)
    }

    fn subscribe_to_changes(&self) -> Result<Option<AccountSubscription>, StoreError> {
        let session = &self.visit.session;
        match (&session.selected, session.account()) {
            (Selected::Open(_), Some(account)) => self.server.store.subscribe(account).map(Some),
            _ => Ok(None),
        }
    }

    fn put_off_idle(&mut self, tag: &str, error: &StoreError) -> Option<Ended> {
        self.report(error);
        let session = &mut self.visit.session;
        session.finish(tag, &UNAVAILABLE, &mut self.output);
        None
    }

    /// Tells what changed, or gives why the store cannot say, or how the
    /// session ended.
    async fn catch_up_for_idle(&mut self) -> io::Result<Result<Option<StoreError>, Ended>> {
        let cut = self.visit.stop.cut.clone();
        let refreshed = tokio::select! {
            biased;
            () = cut.cancelled() => Err(Halt::Stopping),
            refreshed = Box::pin(self.refresh_or_warn(Removals::Told)) => refreshed,
        };
        self.visit.session.settle(&mut self.output);
        Ok(match refreshed {
            Ok(()) => Ok(None),
            Err(Halt::Unavailable(error)) => Ok(Some(error)),
            Err(Halt::Failed(error)) => return Err(error),
            Err(Halt::Late) => Err(self.close_late()),
            Err(Halt::SignedOut) => Err(self.sign_out()),
            Err(Halt::Stopping) => Err(self.say_goodbye()),
            Err(Halt::Broken) => Err(Ended::ByServer),
        })
    }

    /// Tells a client that waits what `changed`. Says how the session ended if
    /// it did.
    pub(super) async fn tell_idle(
        &mut self,
        changed: Result<(), StoreError>,
    ) -> io::Result<Option<Ended>> {
        let caught_up = match changed {
            Ok(()) => self.catch_up_for_idle().await?,
            Err(error) => Ok(Some(error)),
        };
        match caught_up {
            Ok(None) => {}
            Ok(Some(error)) => {
                // Its client would wait for nothing.
                self.report(&error);
                self.last_words("[UNAVAILABLE] Come back later");
                return Ok(Some(Ended::ByServer));
            }
            Err(ended) => return Ok(Some(ended)),
        }
        let is_open = matches!(self.visit.session.selected, Selected::Open(_));
        if let Some(idling) = &mut self.idling {
            idling.next = sleep(IMAP_IDLE_GROUPING).deadline();
            if !is_open {
                idling.subscription = None;
            }
        }
        self.go_on_idling();
        Ok(None)
    }

    /// Gives the client what is left of its time: an answer has one of its own.
    fn go_on_idling(&mut self) {
        if let Some(idling) = &self.idling {
            self.visit.deadline.as_mut().reset(idling.until);
        }
    }

    /// Ends `idling` with what the client sent. Says how the session ended if
    /// it did.
    pub(super) async fn end_idle(
        &mut self,
        idling: Idling,
        received: Received,
    ) -> io::Result<Option<Ended>> {
        let Idling { tag, .. } = idling;
        match received {
            Received::Command(done) if done.eq_ignore_ascii_case(b"DONE\r\n") => {}
            Received::InvalidFraming => {
                let why = "A bare CR or LF is not allowed";
                return Ok(Some(self.close_with(Event::InvalidFraming, why)));
            }
            _ => {
                line(&mut self.output, &format!("{tag} BAD Only DONE ends IDLE"));
                let why = "Something else than DONE came";
                return Ok(Some(self.close_with(Event::IdleBroken, why)));
            }
        }
        let start = self.output.len();
        let session = &mut self.visit.session;
        session.finish(&tag, "OK Done", &mut self.output);
        let ended = self.keep_up(start, Removals::Told).await?;
        self.expect_command();
        Ok(ended)
    }
}
