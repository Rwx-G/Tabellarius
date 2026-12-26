//! The layer in its filter.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tabellarius_store::DatabaseName;
use tabellarius_types::id::{AllocatedId, MessageId};
use tabellarius_types::limits::{
    SPAM_EXAMPLES_PER_LABEL_MAX, SPAM_SERVER_ACCOUNTS_MIN, SPAM_SERVER_EXAMPLES_MIN,
    SPAM_SERVER_TOKEN_EXAMPLES_MIN, SPAM_SERVER_TOKENS_MAX, SPAM_TOKENS_PER_MESSAGE_MAX,
};
use tabellarius_types::{Clock, SystemClock};

use crate::compute::{Borrowed, Lender};
use crate::content::Content;
use crate::filter::AccountVerdict;
use crate::findings::ServerReport;
use crate::statistics::examples::tests::{
    SPAM, WANTED, account_of, await_builder, site_of, teach, teach_all,
};
use crate::statistics::tokens::tests::{ALIGNED, tokens_signed};
use crate::statistics::{Example, Label, Source, refresh_the_others, sign_with};
use crate::test_support::Site;
use crate::{AccountRound, AuthorProof, Envelope, Facts, Filter, Layers, Thresholds};

use super::*;

/// Lends as much as is asked, or nothing.
#[derive(Clone, Default)]
struct Purse {
    is_empty: Arc<AtomicBool>,
    /// The one loan it refuses.
    refused: Arc<AtomicUsize>,
    /// What was asked for, and all that is not given back.
    asked: Arc<Mutex<Vec<usize>>>,
    lent: Arc<()>,
}

impl Lender for Purse {
    fn lend(&self, bytes: usize) -> Option<Borrowed> {
        self.asked.lock().expect("a list").push(bytes);
        let is_refused =
            self.is_empty.load(Ordering::Relaxed) || self.refused.load(Ordering::Relaxed) == bytes;
        (!is_refused).then(|| Borrowed::new(Arc::clone(&self.lent)))
    }
}

/// As many as the server needs to say anything.
const OTHERS: u64 = SPAM_SERVER_ACCOUNTS_MIN as u64;

struct Stage {
    site: Site,
    filter: Filter,
    reads_the_others: Arc<AtomicBool>,
    purse: Purse,
}

impl Stage {
    async fn new(name: &str, accounts: u64) -> Self {
        let site = site_of(name, accounts).await;
        let reads_the_others = Arc::new(AtomicBool::new(true));
        let reads = Arc::clone(&reads_the_others);
        let layer = AccountStatistics::new(site.store(), move || reads.load(Ordering::Relaxed));
        let layers = Layers::none().then_account(AccountRound::new().with(layer));
        let purse = Purse::default();
        let filter = Filter::new(layers, Thresholds::default).expect("a filter");
        let filter = filter.borrowing_from(Arc::new(purse.clone()));
        Self {
            site,
            filter,
            reads_the_others,
            purse,
        }
    }

    /// Has the account `id` learn `count` messages that say `text`, with ids from
    /// `first` on.
    async fn teach(&self, id: u64, label: Label, (first, count): (u64, u64), text: &str) {
        let sign = sign_with(self.site.store());
        let tokens = tokens_signed(text, &Facts::new(), AuthorProof::Undetermined, &sign);
        teach(&self.site, id, label, (first, count), &tokens).await;
    }

    /// Has the server learn from `accounts`, without the pauses.
    async fn refresh(&self, accounts: std::ops::RangeInclusive<u64>) {
        tokio::time::pause();
        let accounts = accounts.map(account_of).collect();
        let refreshed = refresh_the_others(self.site.store(), accounts, 1).await;
        tokio::time::resume();
        refreshed.expect("made");
    }

    /// The verdict on `mail` for the account `id`.
    async fn judged(&self, id: u64, mail: &Arc<Mail>, proof: AuthorProof) -> AccountVerdict {
        let mut found = ServerFindings::default();
        found.add("a", Ok(ServerReport::new().author_proof(proof)));
        self.judged_beside(found, id, mail).await
    }

    /// The same beside what the server layers `found`.
    async fn judged_beside(
        &self,
        found: ServerFindings,
        id: u64,
        mail: &Arc<Mail>,
    ) -> AccountVerdict {
        let found = Arc::new(found);
        let account = Account {
            id: account_of(id),
            tag: None,
        };
        let pool = self.site.store().blocking();
        let judged = self.filter.judge_account(&pool, mail, &found, &account);
        judged.await
    }

    /// The points and the text of the signal on `text` for the account `id`.
    async fn said(&self, id: u64, text: &str) -> Option<(String, Score, String)> {
        let mail = mail(text);
        let judged = self.judged(id, &mail, AuthorProof::Undetermined).await;
        assert_eq!(judged.failures, []);
        let mut signals = judged.record.signals.into_iter();
        let said = signals.find(|signal| signal.layer == AccountStatistics::NAME);
        said.map(|signal| {
            let detail = signal.detail.expect("it says why");
            (signal.name, signal.score, detail)
        })
    }
}

fn mail(text: &str) -> Arc<Mail> {
    let message = Arc::new(tabellarius_mime::read(text.as_bytes()));
    let bytes = text.as_bytes().to_vec();
    Arc::new(Mail::new(bytes, message, Arc::new(Envelope::default())))
}

/// It costs next to nothing where nobody trained anything.
#[tokio::test]
async fn nobody_who_trained_nothing_has_a_signal() {
    let stage = Stage::new("untrained", 1).await;
    let mail = mail(SPAM);
    let judged = stage.judged(1, &mail, AuthorProof::Undetermined).await;
    assert_eq!((judged.record.signals, judged.failures), (vec![], vec![]));
    assert_eq!(judged.record.layers.len(), 2);
    assert!(!mail.has_read_content());
    // One label cannot be compared with the other.
    stage.teach(1, Label::Spam, (1, 30), SPAM).await;
    assert_eq!(stage.said(1, SPAM).await, None);
}

#[tokio::test]
async fn an_account_is_told_what_its_mail_is_like() {
    let stage = Stage::new("told", 2).await;
    // Both have the common words of their language.
    let spam = format!("{SPAM} and this is what you have been to see for all of it");
    let wanted = format!("{WANTED} and this is what you have been to see for all of it");
    let (spam, wanted) = (spam.as_str(), wanted.as_str());
    for (label, first, text) in [(Label::Spam, 1, spam), (Label::Wanted, 1_000, wanted)] {
        stage.teach(1, label, (first, 400), text).await;
    }
    let (name, points, detail) = stage.said(1, spam).await.expect("a signal");
    assert_eq!(name, "known-learned-spam");
    assert_eq!(points, Judgement::MOST_POINTS);
    let start = "1.00 like spam; learned from 400 spam and 400 wanted; words: ";
    let words = detail.strip_prefix(start).expect(&detail);
    assert!(words.split(", ").count() > 1, "{words}");
    let said = stage.said(1, wanted).await.expect("a signal");
    assert_eq!(said.0, "compared-with-learned");
    assert_eq!(said.1, Score::ZERO);

    // The same message, whose author is proved now, has other tokens.
    let proved = ALIGNED;
    let judged = stage.judged(1, &mail(wanted), proved).await;
    assert_eq!(judged.record.signals[0].name, "like-learned-wanted");
    assert_eq!(judged.record.score, Score::points(-3));
    // What one learned is nothing to the other.
    assert_eq!(stage.said(2, SPAM).await, None);
}

/// Beside the signs of an honest client that is badly set up, words of spam have all
/// their points only when enough of what stands together is known.
#[tokio::test]
async fn learned_words_share_the_bound_of_the_ordinary_signs() {
    let stage = Stage::new("shares", 1).await;
    let common = "and this is what you have been to see for all of it";
    let spam = format!("{SPAM} {common} before the shops close on sunday evening");
    for (label, first, text) in [
        (Label::Spam, 1, &spam),
        (Label::Wanted, 1_000, &format!("{WANTED} {common}")),
    ] {
        stage.teach(1, label, (first, 400), text).await;
    }
    // The same words in another order, so that no two stand together as they did.
    let (header, words) = spam.rsplit_once("\n\n").expect("a text");
    let mut words: Vec<_> = words.split_whitespace().collect();
    words.sort_unstable_by_key(|word| std::cmp::Reverse(word.chars().rev().collect::<String>()));
    let mixed = format!("{header}\n\n{}", words.join(" "));
    let ordinary = Score::points(4);
    for (text, is_held_back) in [(&spam, false), (&mixed, true)] {
        let mut found = ServerFindings::default();
        let client = ServerReport::new().signal("no-reverse-name", ordinary, None);
        found.add("connection", Ok(client));
        let judged = stage.judged_beside(found, 1, &mail(text)).await;
        assert_eq!(judged.failures, []);
        let (_, alone, _) = stage.said(1, text).await.expect("a signal");
        assert!(alone > Score::points(2), "{alone}");
        let beside = if is_held_back {
            Score::hundredths(49)
        } else {
            alone
        };
        assert_eq!(judged.record.score, ordinary + beside, "{text}");
    }
}

/// Each copy of the fan-out reads the message again, with a `Mail` of its own.
#[tokio::test]
async fn the_tokens_for_a_hundred_recipients_are_made_once() {
    let stage = Stage::new("hundred", 100).await;
    for id in 1..=100 {
        stage.teach(id, Label::Spam, (1, 1), SPAM).await;
        stage.teach(id, Label::Wanted, (2, 1), WANTED).await;
    }
    let mails: Vec<_> = (0..100).map(|_| mail(SPAM)).collect();
    let undetermined = AuthorProof::Undetermined;
    let judged = (1..).zip(&mails);
    let judged = judged.map(|(id, mail)| stage.judged(id, mail, undetermined));
    let mut judged: Vec<_> = judged.map(Box::pin).collect();
    std::future::poll_fn(|context| {
        judged.retain_mut(|judged| match judged.as_mut().poll(context) {
            std::task::Poll::Ready(verdict) => {
                assert_eq!(verdict.failures, []);
                assert_eq!(verdict.record.signals.len(), 1);
                false
            }
            std::task::Poll::Pending => true,
        });
        match judged.is_empty() {
            true => std::task::Poll::Ready(()),
            false => std::task::Poll::Pending,
        }
    })
    .await;
    let read = mails.iter().filter(|mail| mail.has_read_content());
    assert_eq!(read.count(), 1);
    // Four others, and it is forgotten.
    for number in 0..SPAM_TOKENS_KEPT_MESSAGES {
        stage.said(1, &format!("{WANTED} {number}")).await;
    }
    let again = mail(SPAM);
    stage.judged(1, &again, undetermined).await;
    assert!(again.has_read_content());
}

#[tokio::test]
async fn the_others_stand_in_for_what_an_account_has_not_learned() {
    let stage = Stage::new("others", 1 + OTHERS).await;
    let few = u64::from(SPAM_SERVER_EXAMPLES_MIN);
    for id in 2..=1 + OTHERS {
        stage.teach(id, Label::Spam, (1, few), SPAM).await;
        stage.teach(id, Label::Wanted, (100, few), WANTED).await;
    }
    assert_eq!(stage.said(1, SPAM).await, None);
    stage.refresh(2..=1 + OTHERS).await;
    let (name, points, detail) = stage.said(1, SPAM).await.expect("a signal");
    assert_eq!(name, "like-learned-spam");
    assert!(
        points > Score::ZERO && points < Score::points(1),
        "{points}"
    );
    // The account has none of these words, and is not told that others do.
    assert_eq!(detail, "1.00 like spam; learned from 0 spam and 0 wanted");
    // The next message does without them.
    stage.reads_the_others.store(false, Ordering::Relaxed);
    assert_eq!(stage.said(1, SPAM).await, None);
}

/// An account of an older build, whose counts nobody made yet.
#[tokio::test]
async fn counts_that_wait_for_their_builder_are_built_for_the_message() {
    let stage = Stage::new("builds", 1).await;
    stage.teach(1, Label::Spam, (1, 20), SPAM).await;
    stage.teach(1, Label::Wanted, (100, 20), WANTED).await;
    let before = stage.said(1, SPAM).await;
    assert!(before.is_some());
    await_builder(&stage.site).await;
    assert_eq!(stage.said(1, SPAM).await, before);
}

#[tokio::test]
async fn an_account_that_cannot_be_read_is_not_evaluated() {
    let mut stage = Stage::new("unread", 1).await;
    let gone = "DROP TABLE spam_examples";
    let database = DatabaseName::Account(account_of(1));
    let altered = stage.site.store().tamper(database, gone);
    altered.await.expect("altered");
    let mail = mail(SPAM);
    let judged = stage.judged(1, &mail, AuthorProof::Undetermined).await;
    let causes: Vec<_> = judged.failures.iter().map(|it| it.cause).collect();
    assert_eq!(causes, [Cause::Unavailable]);
    // Nor is one of a store that closed, which the layer does not keep open.
    stage.site.start_again().await;
    let judged = stage.judged(1, &mail, AuthorProof::Undetermined).await;
    let causes: Vec<_> = judged.failures.iter().map(|it| it.cause).collect();
    assert_eq!(causes, [Cause::Unavailable]);
}

/// The next copy, for which there is memory, is not judged by the header alone.
#[tokio::test]
async fn a_message_there_was_no_memory_to_read_is_not_evaluated() {
    let stage = Stage::new("memory", 1).await;
    stage.teach(1, Label::Spam, (1, 20), SPAM).await;
    stage.teach(1, Label::Wanted, (100, 20), WANTED).await;
    stage.purse.is_empty.store(true, Ordering::Relaxed);
    let mail = mail(SPAM);
    let judged = stage.judged(1, &mail, AuthorProof::Undetermined).await;
    let causes: Vec<_> = judged.failures.iter().map(|it| it.cause).collect();
    assert_eq!(causes, [Cause::Unavailable]);
    stage.purse.is_empty.store(false, Ordering::Relaxed);
    assert!(stage.said(1, SPAM).await.is_some());
}

/// The tokens are made in memory that is borrowed, and given back once they are.
#[tokio::test]
async fn the_tokens_are_made_in_borrowed_memory() {
    let stage = Stage::new("borrowed", 1).await;
    stage.teach(1, Label::Spam, (1, 20), SPAM).await;
    stage.teach(1, Label::Wanted, (100, 20), WANTED).await;
    let mail = mail(SPAM);
    let content = Content::of(mail.message(), SPAM.as_bytes());
    let memory = Tokens::memory_to_make(mail.message(), &content);
    stage.purse.refused.store(memory, Ordering::Relaxed);
    let judged = stage.judged(1, &mail, AuthorProof::Undetermined).await;
    let causes: Vec<_> = judged.failures.iter().map(|it| it.cause).collect();
    assert_eq!(causes, [Cause::Unavailable]);
    assert_eq!(
        stage.purse.asked.lock().expect("a list").last(),
        Some(&memory)
    );
    // The next copy asks again.
    stage.purse.refused.store(0, Ordering::Relaxed);
    let judged = stage.judged(1, &mail, AuthorProof::Undetermined).await;
    assert_eq!((judged.failures, judged.record.signals.len()), (vec![], 1));
    drop(mail);
    assert_eq!(Arc::strong_count(&stage.purse.lent), 2);
}

/// An account that has enough spam and hardly any wanted mail still has the others.
#[tokio::test]
async fn an_account_with_enough_of_one_label_has_the_others_for_the_other() {
    let stage = Stage::new("one-label", 1 + OTHERS).await;
    let few = u64::from(SPAM_SERVER_EXAMPLES_MIN);
    for id in 2..=1 + OTHERS {
        stage.teach(id, Label::Spam, (1, few), SPAM).await;
        stage.teach(id, Label::Wanted, (100, few), WANTED).await;
    }
    let enough = u64::from(SPAM_EXAMPLES_ENOUGH);
    stage.teach(1, Label::Spam, (1, enough), SPAM).await;
    assert_eq!(stage.said(1, SPAM).await, None);
    stage.refresh(2..=1 + OTHERS).await;
    let (name, _, detail) = stage.said(1, SPAM).await.expect("a signal");
    assert_eq!(name, "like-learned-spam");
    assert!(
        detail.contains("learned from 200 spam and 0 wanted"),
        "{detail}"
    );
}

/// What an account at its bounds costs: its file, and each copy, of a message that
/// was not seen before. The last account has learned little and reads what others
/// learned as well, as much of it as is kept.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "measures the machine: sh scripts/check.sh cost"]
async fn an_account_at_its_bounds_costs_little() {
    const FILE_MAX_MB: i64 = 60;
    const COPY_MAX: Duration = Duration::from_millis(20);
    const COPIES: usize = 200;
    // The first has the most tokens there can be. The next say the same, with each
    // token often enough to be told to the last.
    let others = 2..=1 + SPAM_SERVER_ACCOUNTS_MIN as u64;
    let few = others.end() + 1;
    let stage = Stage::new("bounds", few).await;
    let store = stage.site.store();
    // Enough words that all differ for the most tokens a message has.
    let text = |of: &dyn Fn(usize) -> String| {
        let words = (0..SPAM_TOKENS_PER_MESSAGE_MAX).map(of);
        let words: Vec<_> = words.collect();
        format!("Subject: {}\r\n\r\n{}\r\n", words[0], words[1..].join(" "))
    };
    // In letters: a word of digits is no token.
    let spelled = |number: usize| {
        let digits = format!("{number:07}");
        let letters = digits.bytes().map(|digit| char::from(digit - b'0' + b'a'));
        letters.collect::<String>()
    };
    let known = |id: u64, word: usize| spelled(usize::try_from(id).expect("small") * 1_000 + word);
    let learned = |id: u64| text(&|word| known(id, word));
    let size = async |id| {
        let read = store.read(DatabaseName::Account(account_of(id)), |of| {
            let size = "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size";
            of.query_row(size, [], |row| row.get::<_, i64>(0))
        });
        read.await.expect("read")
    };
    let empty = size(1).await;
    let sign = sign_with(store);
    let most = SPAM_EXAMPLES_PER_LABEL_MAX as u64;
    let texts = |repeated: u64| {
        let examples = (0..most * 2).map(|number| {
            let label = Label::ALL[usize::from(number % 2 == 1)];
            let proof = AuthorProof::Undetermined;
            let text = learned(number / (2 * repeated) * 2 + number % 2);
            let tokens = tokens_signed(&text, &Facts::new(), proof, &sign);
            assert_eq!(tokens.numbers().count(), SPAM_TOKENS_PER_MESSAGE_MAX);
            let id = MessageId::from_allocated(NonZeroU64::MIN.saturating_add(number));
            Example::new(id, label, Source::User, 0, &tokens)
        });
        examples.collect::<Vec<_>>()
    };
    let examples = texts(1);
    let begun = SystemClock.monotonic();
    teach_all(&stage.site, 1, &examples).await;
    let taught = SystemClock.monotonic() - begun;
    let file = (size(1).await - empty) / 1_000_000;
    println!("{taught:?} to teach an account, which has {file} MB of it, its op log included");
    // Twice as often as makes a token count, so that it says something.
    let often = u64::from(2 * SPAM_SERVER_TOKEN_EXAMPLES_MIN);
    let examples = texts(often);
    for id in others {
        teach_all(&stage.site, id, &examples).await;
    }
    // Far below what makes an account sure of itself.
    teach_all(&stage.site, few, &examples[..20]).await;
    let begun = SystemClock.monotonic();
    let all = (1..=few).map(account_of).collect();
    refresh_the_others(store, all, 0).await.expect("made");
    let took = SystemClock.monotonic() - begun;
    let count = store.read(DatabaseName::Global, |of| {
        let count = "SELECT count(*) FROM spam_server_tokens";
        of.query_row(count, [], |row| row.get::<_, i64>(0))
    });
    let count = count.await.expect("read");
    println!("{took:?} to make {count} rows of what they learned together");
    // Of a long message the tokens with the lowest hash are kept, so the parts of the
    // table are not filled alike.
    assert!(count > SPAM_SERVER_TOKENS_MAX as i64 / 4, "{count}");

    for id in [1, few] {
        let mut times = Vec::new();
        for copy in 0..COPIES as u64 {
            // Half its words are those of a message that was learned.
            let like = (copy * 7) % (2 * (most / often));
            let mail = mail(&text(&|word| match word % 40 < 20 {
                true => known(like, word),
                false => known(3_000 + 1_000 * id + copy, word),
            }));
            let begun = SystemClock.monotonic();
            let judged = stage.judged(id, &mail, AuthorProof::Undetermined).await;
            times.push(SystemClock.monotonic() - begun);
            assert_eq!(judged.failures, []);
            assert_eq!(judged.record.signals.len(), 1);
        }
        times.sort_unstable();
        let (median, slow) = (times[COPIES / 2], times[COPIES * 95 / 100]);
        println!("account {id}: {median:?} at the median, {slow:?} for one in twenty");
        assert!(median <= COPY_MAX, "{median:?}");
    }
    assert!(file <= FILE_MAX_MB, "{file} MB");
}
