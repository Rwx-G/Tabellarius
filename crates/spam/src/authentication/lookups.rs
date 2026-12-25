//! What the verifiers ask the DNS for one message.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use mail_auth_tab::dns::{Answer, Record, RecordType, Resolver, ResolverFuture, ResponseCode};
use mail_auth_tab::spf::{Directive, Macro};
use tabellarius_types::limits::{
    KEY_ANSWER_MAX_BYTES, KEY_LOOKUPS_COUNTED, SPF_RECORDS_MAX_BYTES, SPF_REVERSE_TIME_MAX,
};
use tokio::sync::OnceCell;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

use crate::compute::now;

type Question = (Box<str>, RecordType);

/// What the allocator takes for one byte.
const LEAST_ALLOCATED_BYTES: usize = 32;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `name` as every question about it has it.
fn plain(name: &str) -> Box<str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.to_ascii_lowercase().into()
}

fn question(name: &str, record_type: RecordType) -> Question {
    (plain(name), record_type)
}

fn late() -> Answer {
    Answer::Unavailable("no answer in time".to_owned())
}

/// Whether `answer` takes more than [`KEY_ANSWER_MAX_BYTES`].
fn is_long(answer: &Answer) -> bool {
    let Answer::Records { records, .. } = answer else {
        return false;
    };
    let texts = records.iter().map(|record| match record {
        Record::Txt(text) => text.len() + LEAST_ALLOCATED_BYTES,
        _ => 0,
    });
    size_of_val(records.as_slice()) + texts.sum::<usize>() > KEY_ANSWER_MAX_BYTES
}

/// The lookups of one message. Each question is asked once, whoever asks, and
/// what has no answer when the time is over is unavailable.
pub(super) struct Lookups {
    resolver: Arc<dyn Resolver>,
    until: Mutex<Instant>,
    /// The questions there still is memory for.
    room: AtomicUsize,
    answers: Mutex<HashMap<Question, Arc<OnceCell<Answer>>>>,
}

impl Lookups {
    pub(super) fn new(resolver: Arc<dyn Resolver>, until: Instant) -> Arc<Self> {
        Arc::new(Self {
            resolver,
            until: Mutex::new(until),
            room: AtomicUsize::new(KEY_LOOKUPS_COUNTED),
            answers: Mutex::default(),
        })
    }

    /// Has what is asked from now on wait until `until`.
    pub(super) fn wait_until(&self, until: Instant) {
        *lock(&self.until) = until;
    }

    /// Has memory for `count` questions more. What is asked past it is unavailable.
    pub(super) fn make_room(&self, count: usize) {
        self.room.fetch_add(count, Ordering::Relaxed);
    }

    fn cell(&self, question: Question) -> Arc<OnceCell<Answer>> {
        Arc::clone(lock(&self.answers).entry(question).or_default())
    }

    async fn answer(&self, name: &str, record_type: RecordType) -> Answer {
        let cell = self.cell(question(name, record_type));
        let answer = cell.get_or_init(|| async {
            let take = |room: usize| room.checked_sub(1);
            let taken = self
                .room
                .try_update(Ordering::Relaxed, Ordering::Relaxed, take);
            if taken.is_err() {
                return Answer::Unavailable("no memory for the answer".to_owned());
            }
            let answer = self.resolver.resolve(name, record_type).await;
            if is_long(&answer) {
                Answer::Unavailable("the answer is too long".to_owned())
            } else {
                answer
            }
        });
        let until = *lock(&self.until);
        match timeout_at(until, answer).await {
            Ok(answer) => answer.clone(),
            Err(_) => late(),
        }
    }

    /// Asks for the texts of `names` in `tasks`, `at_once` at a time. The
    /// first ones come first: those behind may never have their turn.
    pub(super) fn ask_ahead(
        self: &Arc<Self>,
        tasks: &mut JoinSet<()>,
        names: &[String],
        at_once: usize,
    ) {
        let mut seen = HashSet::new();
        let names = names.iter().filter(|name| seen.insert(*name));
        let queue: Arc<Mutex<VecDeque<_>>> = Arc::new(Mutex::new(names.cloned().collect()));
        for _ in 0..at_once.min(seen.len()) {
            let (lookups, queue) = (Arc::clone(self), Arc::clone(&queue));
            tasks.spawn(async move {
                let next = || lock(&queue).pop_front();
                while let Some(name) = next() {
                    lookups.answer(&name, RecordType::Txt).await;
                }
            });
        }
    }
}

impl Resolver for Lookups {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        Box::pin(self.answer(name, record_type))
    }
}

/// Answers at once with what is known, for a verifier that runs where nothing
/// can be waited for, and notes the rest.
pub(super) struct Known {
    lookups: Arc<Lookups>,
    missing: Mutex<Vec<String>>,
}

impl Known {
    pub(super) fn of(lookups: Arc<Lookups>) -> Arc<Self> {
        Arc::new(Self {
            lookups,
            missing: Mutex::default(),
        })
    }

    /// The names nothing is known of, asked since the last call.
    pub(super) fn take_missing(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.missing))
    }

    /// Whether the text of `name` was asked for and could not be had, or
    /// never had its turn.
    pub(super) fn is_missing(&self, name: &str) -> bool {
        let cell = self.lookups.cell(question(name, RecordType::Txt));
        matches!(cell.get(), None | Some(Answer::Unavailable(_)))
    }
}

/// Whether `name` is one of what no result here is made of: where to report
/// a failure to (RFC 6651), which nobody does, and who may sign for another
/// domain (RFC 6541), which is not believed.
fn is_of_no_use(name: &str) -> bool {
    name.starts_with("_report._domainkey.") || name.contains("._atps.")
}

impl Resolver for Known {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        let answer = if is_of_no_use(name) {
            Answer::Absent {
                code: ResponseCode::NXDomain,
                negative_ttl: None,
            }
        } else {
            let cell = self.lookups.cell(question(name, record_type));
            cell.get().cloned().unwrap_or_else(|| {
                lock(&self.missing).push(name.to_owned());
                late()
            })
        };
        Box::pin(std::future::ready(answer))
    }
}

/// What every record of SPF starts with.
const SPF_VERSION: &[u8] = b"v=spf1";

/// A record of SPF that is a `permerror`.
const UNREADABLE_SPF: &[u8] = b"v=spf1 !";

fn is_spf(text: &[u8]) -> bool {
    let version = text.get(..SPF_VERSION.len());
    version.is_some_and(|version| version.eq_ignore_ascii_case(SPF_VERSION))
}

/// What the record of SPF `text` takes once read, at most: its characters, a place
/// for each term, and for each macro one with the characters after it.
fn memory_of_spf(text: &[u8]) -> usize {
    const TERM_BYTES: usize = size_of::<Directive>() + LEAST_ALLOCATED_BYTES;
    const MACRO_BYTES: usize = 2 * size_of::<Macro>() + LEAST_ALLOCATED_BYTES;
    let terms = text.split(u8::is_ascii_whitespace);
    let terms = terms.filter(|term| !term.is_empty()).count();
    let macros = text.iter().filter(|byte| **byte == b'%').count();
    text.len() + terms * TERM_BYTES + macros * MACRO_BYTES
}

/// The lookups of one SPF check.
///
/// Those of the names of the client have a short time: its reverse zone is its own.
/// Without that, a client that forges a sender would have the whole check take all
/// its time.
///
/// Its records have [`SPF_RECORDS_MAX_BYTES`] together. The check holds each record
/// until those it includes are looked at, a term of two bytes takes many times that
/// once read, and whoever sends chooses what stands there. Past it a record cannot
/// be read, which is a `permerror`.
pub(super) struct SpfLookups {
    resolver: Arc<dyn Resolver>,
    /// The time those lookups have left, all together.
    left: Mutex<Duration>,
    /// The names the reverse zone gave.
    names: Mutex<HashSet<Box<str>>>,
    ran_out: AtomicBool,
    /// The memory left for its records.
    left_for_records: AtomicUsize,
}

impl SpfLookups {
    pub(super) fn new(resolver: Arc<dyn Resolver>) -> Arc<Self> {
        Arc::new(Self {
            resolver,
            left: Mutex::new(SPF_REVERSE_TIME_MAX),
            names: Mutex::default(),
            ran_out: AtomicBool::new(false),
            left_for_records: AtomicUsize::new(SPF_RECORDS_MAX_BYTES),
        })
    }

    /// Whether an answer did not come within that time. It may have been a
    /// match, which the verifiers cannot tell from none (RFC 7208, section 5.5).
    pub(super) fn has_run_out(&self) -> bool {
        self.ran_out.load(Ordering::Relaxed)
    }

    /// `answer` with its SPF records alone, of which those there is no memory for
    /// make no sense any more.
    fn with_short_records(&self, answer: Answer) -> Answer {
        let Answer::Records { records, expires } = answer else {
            return answer;
        };
        let (mut texts, mut records): (Vec<_>, Vec<_>) = records
            .into_iter()
            .partition(|record| matches!(record, Record::Txt(_)));
        if texts.is_empty() {
            return Answer::Records { records, expires };
        }
        texts.retain(|record| matches!(record, Record::Txt(text) if is_spf(text)));
        for record in &mut texts {
            let Record::Txt(text) = record else {
                continue;
            };
            let taken =
                self.left_for_records
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                        left.checked_sub(memory_of_spf(text))
                    });
            if taken.is_err() {
                *text = UNREADABLE_SPF.to_vec();
            }
        }
        if texts.is_empty() {
            // The name has texts, and no record of SPF.
            texts.push(Record::Txt(Vec::new()));
        }
        records.append(&mut texts);
        Answer::Records { records, expires }
    }

    async fn in_short(&self, name: &str, record_type: RecordType) -> Answer {
        let (began, left) = (now(), *lock(&self.left));
        let answer = timeout(left, self.resolver.resolve(name, record_type)).await;
        *lock(&self.left) = left.saturating_sub(now().saturating_duration_since(began));
        answer.unwrap_or_else(|_| {
            self.ran_out.store(true, Ordering::Relaxed);
            late()
        })
    }
}

impl Resolver for SpfLookups {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        Box::pin(async move {
            let is_reverse = match record_type {
                RecordType::Ptr => true,
                RecordType::A | RecordType::Aaaa => lock(&self.names).contains(&plain(name)),
                RecordType::Mx | RecordType::Txt => false,
            };
            if !is_reverse {
                let answer = self.resolver.resolve(name, record_type).await;
                return self.with_short_records(answer);
            }
            let answer = self.in_short(name, record_type).await;
            if let Answer::Records { records, .. } = &answer {
                let names = records.iter().filter_map(|record| match record {
                    Record::Ptr(name) => Some(plain(name)),
                    _ => None,
                });
                lock(&self.names).extend(names);
            }
            answer
        })
    }
}
