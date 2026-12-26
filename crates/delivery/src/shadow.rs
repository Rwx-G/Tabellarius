//! What would become of a message another server delivers: the copies of the
//! Shadow mode (FR-35).
//!
//! A copy waits for the same turns as mail, holds the same memory, and goes to
//! the same spam filter with the same trace headers above it. It ends there:
//! nothing here commits, records or files, and a [`ShadowCopy`] is none of what
//! the rest of the crate takes.

use std::io::Read;
use std::sync::Arc;

use tabellarius_spam::shadow::{Outcome, Verdict, WithheldAnswer};
use tabellarius_spam::{
    Account, Envelope, Greylisting, Patience, RefusalReason, Refusals, ServerFindings, Session,
    Standing,
};
use tabellarius_store::{MessageMetadata, Store};
use tabellarius_types::id::AccountId;
use tabellarius_types::peer::OriginalClient;

use crate::content::{Body, stored_size, trace_of_mail};
use crate::fan_out::trace_of;
use crate::pipeline::Delivery;
use crate::reception::ReceiveError;

/// A copy of a message another server delivers.
///
/// No delivery takes it:
///
/// ```compile_fail,E0308
/// # use std::sync::Arc;
/// # use tabellarius_delivery::{Reception, ShadowCopy};
/// # use tabellarius_store::Store;
/// # type Text = fn() -> std::io::Empty;
/// async fn receive(reception: &Reception, store: &Arc<Store>, copy: ShadowCopy<Text>) {
///     let _ = reception.receive(store, copy).await;
/// }
/// ```
///
/// ```compile_fail,E0308
/// # use tabellarius_delivery::{Delivery, ShadowCopy};
/// # use tabellarius_directory::Directory;
/// # use tabellarius_store::Store;
/// # type Text = fn() -> std::io::Empty;
/// async fn deliver(to: &Delivery, store: &Store, all: &Directory, copy: ShadowCopy<Text>) {
///     let _ = to.deliver(store, all, copy, &[]).await;
/// }
/// ```
///
/// It is judged:
///
/// ```
/// # use tabellarius_delivery::{Delivery, ShadowCopy};
/// # use tabellarius_store::Store;
/// # type Text = fn() -> std::io::Empty;
/// async fn judge(by: &Delivery, store: &Store, copy: ShadowCopy<Text>) {
///     let _ = by.judge_copy(store, copy).await;
/// }
/// ```
pub struct ShadowCopy<S> {
    /// The client that brought the message to the other server, as far as that
    /// one said it.
    pub client: OriginalClient,
    /// The sender, as the peer wrote it; `None` for the null reverse path.
    pub sender: Option<String>,
    /// Whether the peer said `SMTPUTF8`.
    pub smtputf8: bool,
    /// The recipients, in the order they were named.
    pub recipients: Vec<CopiedRecipient>,
    /// The lines of the `Received` header mail would have above it.
    pub received: Vec<String>,
    /// When its end was read, UTC Unix milliseconds.
    pub received_at_unix_ms: i64,
    /// The size of the message, in bytes.
    pub size: u64,
    /// Makes a reader of the message, which the server has already.
    pub text: S,
    /// The session it came in.
    pub session: Session,
}

/// A recipient of a copy.
#[derive(Clone, PartialEq, Eq)]
pub struct CopiedRecipient {
    /// The address, without the mark of a copy.
    pub address: String,
    /// The tag of a plus-address.
    pub tag: Option<String>,
    /// The accounts it leads to that take mail, if any does.
    pub accounts: Vec<AccountId>,
    /// Whether mail to it is taken whatever it holds.
    pub is_exempt: bool,
}

/// What would have become of a message.
pub struct JudgedCopy {
    /// What the server layers found.
    pub findings: Arc<ServerFindings>,
    /// The refusal that would have been made.
    pub refusal: Option<RefusalReason>,
    /// The other answers that would have been given.
    pub withheld: Vec<WithheldAnswer>,
    /// One verdict for each account the recipients lead to, and one for those
    /// that lead to none. An account that both an exempt recipient and another
    /// one lead to has two.
    pub verdicts: Vec<Verdict>,
    /// What stands above the message as it was judged: mail is stored with it.
    pub above: Vec<u8>,
    /// What the message says of itself, with that above it.
    pub said: MessageMetadata,
}

/// The recipients one verdict is for.
struct Together {
    account: Option<Account>,
    is_exempt: bool,
    recipients: Vec<String>,
}

/// `recipients` by what they lead to, in the order they were named.
fn together(recipients: Vec<CopiedRecipient>) -> Vec<Together> {
    let mut all: Vec<Together> = Vec::new();
    for recipient in recipients {
        let tag: Option<Arc<str>> = recipient.tag.map(Arc::from);
        let accounts = recipient.accounts.into_iter().map(Some);
        let mut accounts: Vec<_> = accounts.collect();
        if accounts.is_empty() {
            accounts.push(None);
        }
        for id in accounts {
            let same = all.iter_mut().find(|other| {
                other.is_exempt == recipient.is_exempt
                    && other.account.as_ref().map(|account| account.id) == id
            });
            let address = recipient.address.clone();
            match same {
                Some(same) => same.recipients.push(address),
                None => all.push(Together {
                    account: id.map(|id| Account {
                        id,
                        tag: tag.clone(),
                    }),
                    is_exempt: recipient.is_exempt,
                    recipients: vec![address],
                }),
            }
        }
    }
    all
}

/// The accounts that are asked whether they know the author before a message is
/// refused: those of the recipients it may be refused for.
fn asked(recipients: &[Together]) -> Vec<AccountId> {
    let is_never_refused = recipients.iter().all(|one| one.is_exempt);
    let asked = recipients
        .iter()
        .filter(|one| is_never_refused || !one.is_exempt)
        .filter_map(|one| one.account.as_ref());
    let mut asked: Vec<_> = asked.map(|account| account.id).collect();
    asked.sort_unstable();
    asked.dedup();
    asked
}

impl Delivery {
    /// Judges `copy` as the mail of the same client would be, and says what
    /// would have become of it. Nothing is written, and nobody but the caller
    /// is told: neither the greylist, nor the rejection log, nor the counters of
    /// the mail that is delivered.
    ///
    /// An error means that it was not judged.
    pub async fn judge_copy<S, R>(
        &self,
        store: &Store,
        copy: ShadowCopy<S>,
    ) -> Result<JudgedCopy, ReceiveError>
    where
        S: FnOnce() -> R,
        R: Read + Send + 'static,
    {
        let (return_path, received) = trace_of(copy.sender.as_deref(), &copy.received)?;
        let trace = trace_of_mail(&return_path, &[received]);
        let size = usize::try_from(copy.size).unwrap_or(usize::MAX);
        let addresses = copy.recipients.iter();
        let envelope = Envelope {
            client: copy.client,
            sender: copy.sender,
            smtputf8: copy.smtputf8,
            recipients: addresses.map(|one| one.address.clone()).collect(),
            received_at_unix_ms: copy.received_at_unix_ms,
            session: Some(Session {
                greylisting: Greylisting::of_a_copy(),
                ..copy.session
            }),
        };
        let recipients = together(copy.recipients);
        let read = self.read_to_judge(store, stored_size(&trace, size), || {
            (Body::new(trace, size, (copy.text)()), envelope, ())
        });
        let (message, ()) = read.await?;
        let (pool, mail) = (store.blocking(), message.mail());
        let accounts = asked(&recipients);
        let of_the_server = self
            .filter()
            .judge_message(&pool, mail, &accounts, Refusals::Withheld);
        let findings = of_the_server.await.findings;
        let refusal = findings
            .withheld()
            .filter(|withheld| !withheld.is_protected)
            .and_then(|withheld| RefusalReason::from_code(&withheld.reason));
        let mut verdicts = Vec::with_capacity(recipients.len());
        for one in &recipients {
            let judged = match &one.account {
                Some(account) => {
                    let of_the_account =
                        self.filter().judge_account(&pool, mail, &findings, account);
                    of_the_account.await
                }
                None => self.filter().judge_without_account(&findings),
            };
            verdicts.push(Verdict {
                recipients: one.recipients.clone(),
                outcome: if refusal.is_some() && !one.is_exempt {
                    Outcome::Refused
                } else {
                    Outcome::Filed(judged.decision)
                },
                record: judged.record,
            });
        }
        let is_never_refused = recipients.iter().all(|one| one.is_exempt);
        let session = mail.envelope().session.as_ref();
        let patience = session.and_then(|session| session.greylisting.patience());
        let mut standings = verdicts
            .iter()
            .filter_map(|verdict| verdict.record.standing);
        let is_protected = standings.any(Standing::protects);
        let mut withheld = Vec::new();
        if refusal.is_none() && !is_never_refused {
            if patience == Some(Patience::HasToWait) && !is_protected {
                withheld.push(WithheldAnswer::Wait);
            }
            if findings.withheld_deferral() {
                withheld.push(WithheldAnswer::Deferral);
            }
        }
        let (above, said) = message.told();
        Ok(JudgedCopy {
            findings,
            refusal: refusal.filter(|_| !is_never_refused),
            withheld,
            verdicts,
            above,
            said,
        })
    }
}
