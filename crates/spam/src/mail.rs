//! What the layers see of a message.

use std::fmt;
use std::sync::Arc;

use tabellarius_mime::Message;
use tabellarius_types::peer::OriginalClient;

/// What is known of a message beside its bytes. A peer said nearly all of
/// it: nothing here was checked. Nothing is known of a message no client sent.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Envelope {
    /// The client to judge as the sender: the peer, or the one a Trusted relay
    /// speaks for, as far as it is known.
    pub client: OriginalClient,
    /// The sender, as the peer wrote it; `None` for the null reverse path.
    pub sender: Option<String>,
    /// Whether the peer said `SMTPUTF8`.
    pub smtputf8: bool,
    /// The recipients taken, as the peer wrote them and in the order they were
    /// named.
    pub recipients: Vec<String>,
    /// When the server received the message, UTC Unix milliseconds.
    pub received_at_unix_ms: i64,
}

impl Envelope {
    /// The memory it takes beside its own size, in bytes.
    pub fn memory(&self) -> usize {
        let text = |text: &Option<String>| text.as_ref().map_or(0, String::len);
        let recipients = self.recipients.iter();
        text(&self.client.helo)
            + text(&self.sender)
            + recipients
                .map(|recipient| size_of::<String>() + recipient.len())
                .sum::<usize>()
    }
}

/// Shows nothing of what the peer said.
impl fmt::Debug for Envelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Envelope")
            .field("recipients", &self.recipients.len())
            .finish_non_exhaustive()
    }
}

/// A message to judge.
pub struct Mail {
    bytes: Arc<dyn AsRef<[u8]> + Send + Sync>,
    message: Arc<Message>,
    envelope: Arc<Envelope>,
}

impl Mail {
    /// The message of `bytes`, as it is stored, trace headers included, that
    /// says `message` of itself and came with `envelope`.
    pub fn new(
        bytes: impl AsRef<[u8]> + Send + Sync + 'static,
        message: Arc<Message>,
        envelope: Arc<Envelope>,
    ) -> Self {
        Self {
            bytes: Arc::new(bytes),
            message,
            envelope,
        }
    }

    /// Its bytes. Work on them goes through
    /// [`Compute::run`](crate::Compute::run).
    pub fn bytes(&self) -> &[u8] {
        (*self.bytes).as_ref()
    }

    /// What it says about itself.
    pub fn message(&self) -> &Message {
        &self.message
    }

    /// What came with it.
    pub fn envelope(&self) -> &Envelope {
        &self.envelope
    }

    /// The same, for who keeps it longer than the message.
    pub fn shared_envelope(&self) -> Arc<Envelope> {
        Arc::clone(&self.envelope)
    }
}

/// Shows nothing of it but its size.
impl fmt::Debug for Mail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Mail")
            .field("size", &self.bytes().len())
            .field("envelope", &self.envelope)
            .finish_non_exhaustive()
    }
}
