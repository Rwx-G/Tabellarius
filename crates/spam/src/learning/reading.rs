//! Reads a message to learn from it, in the time it has.
//!
//! A stranger wrote the message, and a fault nobody knows may have its reading panic or
//! never end. Either costs that message alone: it teaches nothing, and the learner goes
//! on. So the work has lanes of its own, with a budget, as that of the layers has.

use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use tabellarius_store::Store;
use tabellarius_types::id::{AccountId, MessageId};
use tabellarius_types::limits::{
    SPAM_CONTENT_MAX_BYTES, SPAM_HELD_AFTER, SPAM_LEARNER_MEMORY_TRIES, SPAM_LEARNER_MEMORY_WAIT,
    SPAM_LEARNER_READ_TIME, SPAM_TEXT_SOURCE_MAX_BYTES, SPAM_THREADS_LOST_MAX,
    spam_text_memory_bytes,
};
use tokio::sync::Notify;
use tokio::time::{sleep, sleep_until};

use super::learner::{Counted, Learner, LearningError, Reading, record_of};
use crate::author::AuthorProof;
use crate::compute::{Budget, Compute, Lender, Stopped, now as instant};
use crate::content::Content;
use crate::facts::Facts;
use crate::filter::LayerHealth;
use crate::findings::Cause;
use crate::statistics::{Said, Tokens, signing};
use crate::turns::Client;

/// What the learner is called where the layers are named.
const NAME: &str = "learner";

/// How long a message waits for a thread that another one keeps, its own time included.
/// The learner counts that one as lost before.
const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(
    2 * SPAM_HELD_AFTER.as_secs() + SPAM_LEARNER_READ_TIME.as_secs(),
);

/// The threads that work which never ends takes until none is left: the one that may be
/// lost, and the one that took its place.
const THREADS: usize = SPAM_THREADS_LOST_MAX + 1;

impl<R: Reading> Learner<R> {
    /// How it goes with the messages it reads, and with their threads. Once none is left the
    /// accounts wait, until the server starts again.
    pub fn health(&self) -> LayerHealth {
        LayerHealth {
            layer: NAME,
            are_lost: self.jobs.never_end(),
            are_held: self.jobs.are_held(),
            panics: self.jobs.panics(),
            defers: false,
        }
    }

    /// The tokens of `message`, or why it teaches nothing: it is gone, its bytes are lost
    /// or it cannot be read. They are made of the message as it is stored, with what the
    /// layers told of it then.
    pub(super) async fn tokens(
        &self,
        account: AccountId,
        message: MessageId,
    ) -> Result<Result<Tokens, Counted>, LearningError> {
        for _ in 0..SPAM_LEARNER_MEMORY_TRIES {
            self.go_on()?;
            // Work that never ends keeps the turn of its message, and the deliveries
            // need theirs: no more is begun once a lane is held.
            if self.jobs.are_held() {
                return self.without_a_thread(account);
            }
            let Some(copy) = self.store.judged_copy(account, message).await? else {
                return Ok(Err(Counted::GoneBefore));
            };
            let size = usize::try_from(copy.size).unwrap_or(usize::MAX);
            let turn = self.reading.turn(size).await;
            let turn = turn.ok_or(LearningError::Stopped)?;
            let bytes = Vec::with_capacity(size);
            let opened = self.store.open_message_aside(account, message, bytes);
            let bytes = match opened.await {
                Ok(Some((_, bytes))) => bytes,
                Ok(None) => return Ok(Err(Counted::GoneBefore)),
                Err(error) if error.is_blob_lost() => return Ok(Err(Counted::GoneBefore)),
                Err(error) => return Err(error.into()),
            };
            let (facts, proof) = match record_of(copy.verdict.as_deref()) {
                Some(record) => (record.facts, record.author_proof),
                None => (Facts::new(), AuthorProof::Undetermined),
            };
            let (store, lender) = (Arc::downgrade(&self.store), self.reading.lender());
            let made = self.read_in_time(move |budget| {
                // It goes on when nobody waits for it any more, with its turn.
                let _turn = &turn;
                make_tokens(&bytes, &facts, proof, &*lender, (&store, budget))
            });
            match made.await {
                Ok(Some(tokens)) => return Ok(Ok(tokens)),
                Ok(None) => {}
                Err(cause @ (Cause::Late | Cause::Panicked)) => {
                    if cause == Cause::Panicked {
                        self.jobs.panicked();
                    }
                    tracing::error!(%account, ?message, ?cause, "a message cannot be read to learn from it: it teaches nothing");
                    self.unreadable.add(account, message, cause == Cause::Late);
                    return Ok(Err(Counted::Unreadable));
                }
                Err(Cause::Held) => return self.without_a_thread(account),
                // The pool started no thread, or nobody began in time. The others are of
                // layers.
                Err(Cause::Unavailable | Cause::Lost | Cause::NoAccount) => {
                    return Err(LearningError::NoThread);
                }
            }
            // With nothing held meanwhile, or two could wait for each other.
            sleep(SPAM_LEARNER_MEMORY_WAIT).await;
        }
        Err(LearningError::NoMemory)
    }

    /// What a message of `account` teaches that no thread is left for. It waits: the next
    /// start brings the threads back, and a message that never ends costs one of them
    /// before its page is read. Two of one page would take both after each start, and
    /// nobody would learn any more: then what is learned with them is given up.
    fn without_a_thread(
        &self,
        account: AccountId,
    ) -> Result<Result<Tokens, Counted>, LearningError> {
        match self.unreadable.ahead(account) >= THREADS {
            true => Ok(Err(Counted::Unreadable)),
            false => Err(LearningError::NoThread),
        }
    }

    /// What `work` gives within [`SPAM_LEARNER_READ_TIME`]. [`Cause::Late`] says that the
    /// work itself was too long.
    async fn read_in_time<T: Send + 'static>(
        &self,
        work: impl Fn(&Budget) -> Result<T, Stopped> + Send + Sync + 'static,
    ) -> Result<T, Cause> {
        let end = instant() + WAIT_MAX;
        let changed = Arc::new(Notify::new());
        let compute = Compute::new(
            self.store.blocking(),
            self.reading.lender(),
            (self.jobs.clone(), Client::default()),
            SPAM_LEARNER_READ_TIME,
            (end, end),
            Arc::clone(&changed),
        );
        let has_begun = Arc::new(AtomicBool::new(false));
        let begins = Arc::clone(&has_begun);
        let mut reading = pin!(compute.run(move |budget| {
            begins.store(true, Ordering::Relaxed);
            work(budget)
        }));
        loop {
            tokio::select! {
                biased;
                read = &mut reading => return read,
                () = changed.notified() => {}
                () = sleep_until(compute.until()) => {
                    if compute.until() <= instant() {
                        // Of a message nobody began to read nothing is known.
                        return Err(match has_begun.load(Ordering::Relaxed) {
                            true => Cause::Late,
                            false => Cause::Unavailable,
                        });
                    }
                }
            }
        }
    }
}

/// The tokens of the message of `bytes`, or none when there is not the memory now. Once
/// the store is closed they are of no use, and nothing takes them.
fn make_tokens(
    bytes: &[u8],
    facts: &Facts,
    proof: AuthorProof,
    lender: &dyn Lender,
    (store, budget): (&Weak<Store>, &Budget),
) -> Result<Option<Tokens>, Stopped> {
    let mut go_on = || budget.step().is_ok() && store.strong_count() > 0;
    let message = tabellarius_mime::read(bytes);
    let parts = tabellarius_mime::text_parts(&message);
    let source = parts.iter().map(|text| message.parts[text.part].body.len());
    let source = source.sum::<usize>().min(SPAM_TEXT_SOURCE_MAX_BYTES);
    let Some(_kept) = lender.lend(SPAM_CONTENT_MAX_BYTES) else {
        return Ok(None);
    };
    let content = {
        let beside = spam_text_memory_bytes(source).saturating_sub(SPAM_CONTENT_MAX_BYTES);
        let Some(_beside) = lender.lend(beside) else {
            return Ok(None);
        };
        Content::of_while(&message, bytes, &mut go_on).ok_or(Stopped)?
    };
    let Some(_words) = lender.lend(Tokens::memory_to_make(&message, &content)) else {
        return Ok(None);
    };
    let said = Said {
        message: &message,
        bytes,
        content: &content,
        facts,
        proof,
    };
    let tokens = Tokens::of(&said, &signing(store), &mut go_on);
    tokens.map(Some).ok_or(Stopped)
}
