//! What the layers see of a message.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tabellarius_mime::Message;
use tabellarius_types::host::DomainName;
use tabellarius_types::peer::OriginalClient;
use tokio::sync::OnceCell;

use crate::compute::Compute;
use crate::content::{self, Content};
use crate::findings::Cause;

use crate::authentication::SenderCheck;
use crate::connection::ClientCheck;
use crate::greylisting::Greylisting;

/// The SMTP session a message came in.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    /// The name of the server then.
    pub mail_host: DomainName,
    /// The version of TLS that protected it, such as `TLSv1.3`; none without
    /// TLS.
    pub tls_version: Option<&'static str>,
    /// The check of the sender, if it started before the message was there.
    pub sender_check: Option<SenderCheck>,
    /// The check of the client, started then too; none when there is nothing to
    /// ask about it.
    pub client_check: Option<ClientCheck>,
    /// Whether the peer talked before it was greeted, which no server does.
    pub talked_early: bool,
    /// What the greylist says of the message, once it is judged.
    pub greylisting: Greylisting,
}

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
    /// The session it came in. None for a message no client sent: nothing is
    /// said then of who sent it.
    pub session: Option<Session>,
}

impl Envelope {
    /// The memory it takes beside its own size, in bytes.
    pub fn memory(&self) -> usize {
        let text = |text: &Option<String>| text.as_ref().map_or(0, String::len);
        let recipients = self.recipients.iter();
        let host = self
            .session
            .iter()
            .map(|session| session.mail_host.as_str().len());
        text(&self.client.helo)
            + host.sum::<usize>()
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
    /// Where what the client sent starts: our trace is before it.
    received_from: usize,
    message: Arc<Message>,
    envelope: Arc<Envelope>,
    content: OnceCell<Arc<Content>>,
    /// Whether a layer had not the time to read its texts.
    are_given_up: AtomicBool,
}

/// Why what was read of a message is not kept for the next layer.
enum NotKept {
    Failed(Cause),
    /// There was no memory to read any of it. There may be for the next one.
    Nothing(Arc<Content>),
}

impl Mail {
    /// The message of `bytes`, as it is stored, trace headers included, that
    /// says `message` of itself and came with `envelope`.
    /// See [`Mail::with_trace`].
    pub fn new(
        bytes: impl AsRef<[u8]> + Send + Sync + 'static,
        message: Arc<Message>,
        envelope: Arc<Envelope>,
    ) -> Self {
        Self {
            bytes: Arc::new(bytes),
            received_from: 0,
            message,
            envelope,
            content: OnceCell::new(),
            are_given_up: AtomicBool::new(false),
        }
    }

    /// What its texts say and where they lead. The first layer that asks has them
    /// read, in its own time; the others wait for it, and theirs does not go by.
    /// The memory is borrowed, and there may be less than it takes:
    /// [`Content::unread`] says so.
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use tabellarius_spam::{Cause, Compute, Mail};
    ///
    /// async fn leads_somewhere(mail: &Arc<Mail>, compute: &Compute) -> Result<bool, Cause> {
    ///     Ok(!mail.content(compute).await?.links.is_empty())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Why the texts were not read: that of the work of this layer. The next
    /// layer that asks tries again, unless one had all the time there is and
    /// it was not enough: it is late for each of them then.
    pub async fn content(self: &Arc<Self>, compute: &Compute) -> Result<Arc<Content>, Cause> {
        let _waits = compute.waits();
        let read = self.content.get_or_try_init(|| async {
            let content = content::read(self, compute).await;
            let content = Arc::new(content.map_err(NotKept::Failed)?);
            if content.unread.is_nothing_read {
                return Err(NotKept::Nothing(content));
            }
            Ok(content)
        });
        match read.await {
            Ok(content) => Ok(Arc::clone(content)),
            Err(NotKept::Nothing(content)) => Ok(content),
            Err(NotKept::Failed(cause)) => Err(cause),
        }
    }

    /// Reading its texts took longer than a layer has: no other one starts again.
    pub(crate) fn give_texts_up(&self) {
        self.are_given_up.store(true, Ordering::Relaxed);
    }

    pub(crate) fn are_texts_given_up(&self) -> bool {
        self.are_given_up.load(Ordering::Relaxed)
    }

    /// The same, whose first `length` bytes are headers of ours and not what
    /// the client sent.
    #[must_use]
    pub fn with_trace(mut self, length: usize) -> Self {
        self.received_from = length;
        self
    }

    /// The bytes the client sent, which signatures are about. See
    /// [`Mail::bytes`].
    pub fn as_received(&self) -> &[u8] {
        let bytes = self.bytes();
        bytes.get(self.received_from..).unwrap_or(bytes)
    }

    /// Whether a layer had its texts read.
    #[cfg(test)]
    pub(crate) fn has_read_content(&self) -> bool {
        self.content.initialized()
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
