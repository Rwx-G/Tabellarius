//! Who has to come back (FR-30): the layer that reads the [greylist](crate::greylist).
//!
//! # Only who looks like no mail server
//!
//! A client is suspicious when it has no reverse name, one that does not lead
//! back or one of a line, when a list that makes mistakes has it, or when it
//! talked before it was greeted. Of nobody else is anything asked, however new
//! they are: a code to sign in with is of no use minutes later.
//!
//! # Whom it never asks to wait
//!
//! - A client whose name leads back, for a message authentication proves: that is
//!   what well-run senders have, on a list or not.
//! - One that came through a Trusted relay: the relay tries again for everybody.
//! - One that came back before, or for this message.
//! - Anybody, when there is no room to remember who waits, or when nobody can
//!   read who does.
//!
//! An account that knows the author, and an address that takes the reports of
//! strangers, have the message accepted whatever this layer says
//! ([`ServerReport::defer`]).

use std::sync::{Arc, OnceLock, Weak};

use tabellarius_store::{Store, StoreError};

use crate::author::AuthorProof;
use crate::compute::{Compute, now};
use crate::connection::ReverseName;
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::greylist::{Attempt, Patience};
use crate::layer::ServerLayer;
use crate::mail::{Mail, Session};
use crate::reputation::Confidence;

/// What the greylist says of one message, for whoever answers its sender: the
/// layer writes nothing. Empty until the message is judged, and when its client
/// is not one that may have to wait.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Greylisting {
    told: Arc<OnceLock<Told>>,
    /// Whether the message is a copy, for the Shadow mode.
    is_of_a_copy: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Told {
    attempt: Attempt,
    patience: Patience,
    at_unix_ms: i64,
}

impl Greylisting {
    /// That of a copy the Shadow mode judges: it is told whether the client would
    /// have to come back, had it brought the message here itself, and nobody is
    /// asked to. The layer finds what it finds of any message of a Trusted relay.
    pub fn of_a_copy() -> Self {
        Self {
            is_of_a_copy: true,
            ..Self::default()
        }
    }

    /// What is known of the patience of the client.
    pub fn patience(&self) -> Option<Patience> {
        self.told.get().map(|told| told.patience)
    }

    /// Has it remembered, with the next journal rows, that the message has to
    /// come again. For one its sender was told so of.
    pub async fn note_deferred(&self, store: &Store) -> Result<(), StoreError> {
        match self.told.get() {
            Some(told) if told.patience == Patience::HasToWait => {
                told.attempt.note_wait(store, told.at_unix_ms).await
            }
            _ => Ok(()),
        }
    }

    /// Has it remembered, with the next journal rows, that the client is a
    /// patient one, if it is. For a message that was stored.
    pub async fn note_stored(&self, store: &Store) -> Result<(), StoreError> {
        match self.told.get() {
            Some(told) if matches!(told.patience, Patience::Waited | Patience::Known) => {
                told.attempt.note_taken(store, told.at_unix_ms).await
            }
            _ => Ok(()),
        }
    }
}

/// The layer that has the message of a suspicious client come again later. It
/// goes in a round after the one that authenticates the author.
///
/// It does not keep the store open, not even while it reads: a layer that is
/// given up ends when its task does.
pub struct Greylist(Weak<Store>);

impl Greylist {
    /// The one that reads the greylist in `store`.
    pub fn new(store: &Arc<Store>) -> Self {
        Self(Arc::downgrade(store))
    }
}

/// Whether a client whose reverse zone says `name` is taken at once for an author
/// with this `proof`, whatever else is known of it.
fn is_well_run(name: &ReverseName, proof: AuthorProof) -> bool {
    matches!(name, ReverseName::Confirmed { .. }) && proof.is_aligned()
}

/// Whether `name` is that of no mail server. One nobody could look up is, when
/// authentication says that the author is forged: a fault of the DNS costs
/// honest senders nothing then.
fn is_suspicious(name: &ReverseName, proof: AuthorProof) -> bool {
    match name {
        ReverseName::Absent | ReverseName::Unconfirmed { .. } => true,
        ReverseName::Confirmed { is_dynamic, .. } => *is_dynamic,
        ReverseName::Unavailable => proof == AuthorProof::NotAligned,
    }
}

/// The message as the greylist knows it, when `session` is one of a client that
/// may have to wait.
async fn attempt(
    store: &Weak<Store>,
    mail: &Mail,
    session: &Session,
    proof: AuthorProof,
) -> Result<Option<Attempt>, Cause> {
    let Some(check) = session.client_check.as_ref() else {
        return Ok(None);
    };
    if check.is_relayed() && !session.greylisting.is_of_a_copy {
        return Ok(None);
    }
    // The round before waited for both as long as they are worth.
    let (name, answers) = (check.name(now()).await, check.answers(now()).await);
    if is_well_run(&name, proof) {
        return Ok(None);
    }
    let is_listed = answers
        .iter()
        .any(|answer| answer.opinion.against() == Some(Confidence::Low));
    if !(is_suspicious(&name, proof) || is_listed || session.talked_early) {
        return Ok(None);
    }
    let envelope = mail.envelope();
    let store = store.upgrade().ok_or(Cause::Unavailable)?;
    let recipients = envelope.recipients.iter().map(String::as_str);
    let sender = envelope.sender.as_deref();
    let attempt = Attempt::new(&store, &check.client(&name), sender, recipients);
    attempt.map(Some).map_err(|_| Cause::Unavailable)
}

impl ServerLayer for Greylist {
    const NAME: &'static str = "greylist";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        earlier: &ServerFindings,
        _compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let report = ServerReport::new();
        let envelope = mail.envelope();
        let Some(session) = &envelope.session else {
            return Ok(report);
        };
        let attempt = attempt(&self.0, mail, session, earlier.author_proof()).await?;
        let Some(attempt) = attempt else {
            return Ok(report);
        };
        let at_unix_ms = envelope.received_at_unix_ms;
        let reading = {
            let store = self.0.upgrade().ok_or(Cause::Unavailable)?;
            attempt.patience(&store, at_unix_ms)
        };
        let patience = reading.await.map_err(|_| Cause::Unavailable)?;
        // A message is judged once.
        let _ = session.greylisting.told.set(Told {
            attempt,
            patience,
            at_unix_ms,
        });
        Ok(match patience {
            Patience::HasToWait if !session.greylisting.is_of_a_copy => {
                report.defer("has-to-come-back", None)
            }
            Patience::HasToWait | Patience::Known | Patience::Waited | Patience::NoRoom => report,
        })
    }
}

#[cfg(test)]
#[path = "greylisting_tests.rs"]
mod tests;
