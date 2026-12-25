//! What the verifiers ask the DNS for one message.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use mail_auth_tab::dns::{Answer, Record, RecordType, Resolver, ResolverFuture, ResponseCode};
use tabellarius_types::limits::SPF_REVERSE_TIME_MAX;
use tokio::sync::OnceCell;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

use crate::compute::now;

type Question = (Box<str>, RecordType);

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

/// The lookups of one message. Each question is asked once, whoever asks, and
/// what has no answer when the time is over is unavailable.
pub(super) struct Lookups {
    resolver: Arc<dyn Resolver>,
    until: Mutex<Instant>,
    answers: Mutex<HashMap<Question, Arc<OnceCell<Answer>>>>,
}

impl Lookups {
    pub(super) fn new(resolver: Arc<dyn Resolver>, until: Instant) -> Arc<Self> {
        Arc::new(Self {
            resolver,
            until: Mutex::new(until),
            answers: Mutex::default(),
        })
    }

    /// Has what is asked from now on wait until `until`.
    pub(super) fn wait_until(&self, until: Instant) {
        *lock(&self.until) = until;
    }

    fn cell(&self, question: Question) -> Arc<OnceCell<Answer>> {
        Arc::clone(lock(&self.answers).entry(question).or_default())
    }

    async fn answer(&self, name: &str, record_type: RecordType) -> Answer {
        let cell = self.cell(question(name, record_type));
        let answer = cell.get_or_init(|| self.resolver.resolve(name, record_type));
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

/// The lookups of one SPF check, with a short time for those of the names of
/// the client: its reverse zone is its own. Without that, a client that forges a
/// sender would have the whole check take all its time.
pub(super) struct ReverseInShort {
    resolver: Arc<dyn Resolver>,
    /// The time those lookups have left, all together.
    left: Mutex<Duration>,
    /// The names the reverse zone gave.
    names: Mutex<HashSet<Box<str>>>,
    ran_out: AtomicBool,
}

impl ReverseInShort {
    pub(super) fn new(resolver: Arc<dyn Resolver>) -> Arc<Self> {
        Arc::new(Self {
            resolver,
            left: Mutex::new(SPF_REVERSE_TIME_MAX),
            names: Mutex::default(),
            ran_out: AtomicBool::new(false),
        })
    }

    /// Whether an answer did not come within that time. It may have been a
    /// match, which the verifiers cannot tell from none (RFC 7208, section 5.5).
    pub(super) fn has_run_out(&self) -> bool {
        self.ran_out.load(Ordering::Relaxed)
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

impl Resolver for ReverseInShort {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        Box::pin(async move {
            let is_reverse = match record_type {
                RecordType::Ptr => true,
                RecordType::A | RecordType::Aaaa => lock(&self.names).contains(&plain(name)),
                RecordType::Mx | RecordType::Txt => false,
            };
            if !is_reverse {
                return self.resolver.resolve(name, record_type).await;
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
