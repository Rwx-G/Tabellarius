//! The layer that judges a copy by what its account learned.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tabellarius_store::{Store, StoreError, encode_payload};
use tabellarius_types::limits::{SPAM_EXAMPLES_ENOUGH, SPAM_TOKENS_KEPT_MESSAGES};
use tokio::sync::OnceCell;

use crate::compute::{Compute, Stopped};
use crate::findings::{AccountFindings, AccountReport, Cause, ServerFindings};
use crate::layer::{Account, AccountLayer};
use crate::mail::Mail;
use crate::ordinary;
use crate::score::Score;

use super::combine::{Counts, Judgement, Supplement, judge};
use super::examples::{build_counts, learned, totals};
use super::server::{self, Has};
use super::tokens::{Said, Tokens};

/// Of the key that tells the messages apart, which has other uses.
const MESSAGE_LABEL: &[u8] = b"tabellarius spam message\0";

/// The bytes of a message between two looks at whether to go on.
const STEP: usize = 64 * 1024;

type MessageKey = [u8; 32];

/// Where the tokens of a message come, once a copy made them.
type Place = Arc<OnceCell<Arc<Tokens>>>;

type Places = VecDeque<(MessageKey, Place)>;

/// The tokens of the last messages, each made by the first copy that asks while the
/// others wait for it.
#[derive(Default)]
struct Kept(Mutex<Places>);

impl Kept {
    fn lock(&self) -> MutexGuard<'_, Places> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The place of the tokens of the message `key` says. The one asked for the
    /// longest ago leaves for a new one.
    fn of(&self, key: MessageKey) -> Place {
        let mut kept = self.lock();
        let known = kept.iter().position(|(known, _)| *known == key);
        let place = match known.and_then(|at| kept.remove(at)) {
            Some((_, place)) => place,
            None => Arc::default(),
        };
        kept.push_front((key, Arc::clone(&place)));
        kept.truncate(SPAM_TOKENS_KEPT_MESSAGES);
        place
    }
}

/// Judges the copy of an account by the mail it learned from, and by what the
/// others learned as long as it has too few examples.
///
/// An account that never learned anything, on a server where nobody else did, has no
/// signal. Otherwise there is one, which says how much the message is like spam,
/// how many examples of the account that comes from, and which of its words tell the
/// most. A word is named only when what the account itself learned of it says the same.
/// Another takes away the points beyond the bound of the ordinary signs, unless enough
/// pairs of the words are known from spam: then the first is named after that.
///
/// The tokens of a message are made once for all its copies. This does not keep the
/// store open.
pub struct AccountStatistics {
    store: Weak<Store>,
    reads_the_others: Box<dyn Fn() -> bool + Send + Sync>,
    kept: Kept,
}

/// The signal of a message like spam, by words that may bring it to Junk beside signs of
/// honest mail, and by words that may not.
const KNOWN: &str = "known-learned-spam";
const LIKE: &str = "like-learned-spam";

/// The report of `judgement`, whose points have what is `left` of the bound of ordinary
/// signs when they may not decide.
fn report(judgement: &Judgement, detail: &str, left: Score) -> AccountReport {
    let points = judgement.points;
    let (name, left) = match judgement.decides() {
        _ if points < Score::ZERO => ("like-learned-wanted", left),
        _ if points == Score::ZERO => ("compared-with-learned", left),
        true => (KNOWN, points),
        false => (LIKE, left),
    };
    ordinary::within(AccountReport::new(), left, (name, points), Some(detail))
}

impl AccountStatistics {
    /// The points `findings` lost for words like those of wanted mail.
    pub(crate) fn taken_off_for_words(findings: &AccountFindings) -> Score {
        let signals = findings.found.signals.iter();
        let own = signals.filter(|signal| signal.layer == Self::NAME);
        let points: Score = own.map(|signal| signal.score).sum();
        Score::hundredths(-points.in_hundredths().min(0))
    }

    /// The points `findings` have for words that count in the bound of ordinary signs.
    pub(crate) fn of_words_that_do_not_decide(findings: &AccountFindings) -> Score {
        let signals = findings.found.signals.iter();
        let own = signals.filter(|signal| signal.layer == Self::NAME);
        if own.clone().any(|signal| signal.name == KNOWN) {
            return Score::ZERO;
        }
        let points: Score = own.map(|signal| signal.score).sum();
        points.max(Score::ZERO)
    }

    /// What it reports of `judgement`, when so much of the bound is `left`.
    #[cfg(test)]
    pub(crate) fn report_of(judgement: &Judgement, left: Score) -> AccountReport {
        report(judgement, "", left)
    }

    /// The layer over the accounts of `store`. It uses what the other accounts
    /// learned while `reads_the_others` says so, asked for each copy.
    pub fn new(
        store: &Arc<Store>,
        reads_the_others: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            store: Arc::downgrade(store),
            reads_the_others: Box::new(reads_the_others),
            kept: Kept::default(),
        }
    }

    /// The tokens of `mail`, of which the server layers found `found`.
    async fn tokens(
        &self,
        mail: &Arc<Mail>,
        found: &ServerFindings,
        compute: &Compute,
    ) -> Result<Arc<Tokens>, Cause> {
        let told = (found.facts(), found.author_proof());
        let told = encode_payload(&told).map_err(|_| Cause::Unavailable)?;
        let (work, store) = (Arc::clone(mail), Weak::clone(&self.store));
        let key = compute.run(move |budget| {
            let sign = signing(&store);
            let mut data = MESSAGE_LABEL.to_vec();
            for bytes in work.as_received().chunks(STEP) {
                budget.step()?;
                data.extend(sign(bytes));
            }
            data.extend_from_slice(&told);
            let key = sign(&data);
            // Without the store, there was no key.
            is_open(&store).then_some(key).ok_or(Stopped)
        });
        let place = self.kept.of(key.await?);
        let made = place.get_or_try_init(|| async {
            let content = mail.content(compute).await?;
            // Its header alone would pass for a short message.
            if content.unread.is_nothing_read {
                return Err(Cause::Unavailable);
            }
            let (work, store) = (Arc::clone(mail), Weak::clone(&self.store));
            let (facts, proof) = (found.facts().clone(), found.author_proof());
            let lender = compute.clone();
            let made = compute.run(move |budget| {
                // Borrowed here, on the thread, where few messages are at once.
                let memory = Tokens::memory_to_make(work.message(), &content);
                let Some(_borrowed) = lender.borrow(memory) else {
                    return Ok(None);
                };
                let said = Said {
                    message: work.message(),
                    bytes: work.bytes(),
                    content: &content,
                    facts: &facts,
                    proof,
                };
                let mut go_on = || budget.step().is_ok() && is_open(&store);
                let tokens = Tokens::of(&said, &signing(&store), &mut go_on);
                let tokens = tokens.filter(|_| is_open(&store)).ok_or(Stopped)?;
                Ok(Some(tokens))
            });
            made.await?.map(Arc::new).ok_or(Cause::Unavailable)
        });
        made.await.map(Arc::clone)
    }
}

fn is_open(store: &Weak<Store>) -> bool {
    store.strong_count() > 0
}

/// Signs with the key of `store`, which it holds for one hash at a time: at a stop,
/// work that goes on would keep the store from closing. Once the store is closed
/// what it gives is worth nothing, and [`is_open`] says so.
pub(crate) fn signing(store: &Weak<Store>) -> impl Fn(&[u8]) -> [u8; 32] + '_ {
    |data| {
        let store = store.upgrade();
        store.map_or([0; 32], |store| store.lookup_key().sign(data))
    }
}

fn unavailable(_: StoreError) -> Cause {
    Cause::Unavailable
}

/// What a verdict says of `judgement`, made with `examples` of the account.
fn detail(judgement: &Judgement, probability: f64, examples: Counts) -> String {
    let mut detail = format!(
        "{probability:.2} like spam; learned from {} spam and {} wanted",
        examples.spam, examples.wanted
    );
    if !judgement.words.is_empty() {
        detail.push_str("; words: ");
        detail.push_str(&judgement.words.join(", "));
    }
    detail
}

impl AccountLayer for AccountStatistics {
    const NAME: &'static str = "statistics";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        account: &Account,
        of_the_server: &ServerFindings,
        earlier: &AccountFindings,
        compute: &Compute,
    ) -> Result<AccountReport, Cause> {
        let open = || self.store.upgrade().ok_or(Cause::Unavailable);
        let store = open()?;
        // Those of an account that was there before them. It has none to build
        // them of, unless a later build changed how they are made.
        let built = build_counts(&store, account.id).await;
        built.map_err(unavailable)?;
        let own = totals(&store, account.id).await;
        let own = own.map_err(unavailable)?.ok_or(Cause::Unavailable)?;
        let is_enough = own.spam.min(own.wanted) >= SPAM_EXAMPLES_ENOUGH;
        let has = if is_enough || !(self.reads_the_others)() {
            Has::default()
        } else {
            server::labels(&store).await.map_err(unavailable)?
        };
        // Nothing can be compared with nothing.
        if (own.spam == 0 && !has.spam) || (own.wanted == 0 && !has.wanted) {
            return Ok(AccountReport::new());
        }
        drop(store);

        let tokens = self.tokens(mail, of_the_server, compute).await?;
        let store = open()?;
        let others = async {
            if has == Has::default() {
                return Ok(Supplement::default());
            }
            server::supplement(&store, &tokens, has).await
        };
        let (known, others) = tokio::join!(learned(&store, account.id, &tokens), others);
        let known = known.map_err(unavailable)?.ok_or(Cause::Unavailable)?;
        let others = others.map_err(unavailable)?;
        drop(store);
        let examples = known.examples;
        let judged = compute.run(move |_| Ok(judge(&tokens, &known, &others)));
        let judgement = judged.await?;
        let Some(probability) = judgement.probability else {
            return Ok(AccountReport::new());
        };
        let detail = detail(&judgement, probability, examples);
        let left = ordinary::left(of_the_server, earlier);
        Ok(report(&judgement, &detail, left))
    }
}

#[cfg(test)]
#[path = "layer_tests.rs"]
mod tests;
