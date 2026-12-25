//! The service log: `tracing` events, one line each, to standard error for
//! the journal, which stamps them and reads their priority from a prefix.
//!
//! What goes in a line is chosen where it is written: a peer is logged by
//! its pseudonym. [`Scrubber`] stands behind that on every line, at every
//! level: an address or the id of an account or an Alias that reaches it,
//! inside the text of an error for instance, leaves as a pseudonym (NFR-24),
//! and the message of a panic, which may carry anything, does not leave. Nor
//! does a secret of the server.
//!
//! A line that cannot be written is lost and nothing else: a server whose
//! standard error is gone keeps serving.

use std::error::Error;
use std::io::{self, Write};
use std::ops::Range;
use std::sync::Arc;

use prometheus_client::metrics::counter::Counter;
use tabellarius_config::SecretHandle;
use tabellarius_store::LogStream;
use tabellarius_types::id::{AccountId, ID_TEXT_LEN};
use tabellarius_types::lifecycle::{
    DeletionHook, Lifecycle, LifecycleClass, PersonalData, Retention,
};
use tabellarius_types::limits::SERVICE_LOG_RETENTION;
use tracing::level_filters::LevelFilter;
use tracing::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

use crate::bootstrap::LogLevel;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::settings::ReputationSettings;

/// How the targets of the events of the resolver library start. It reports
/// each answer it finds wrong as a warning or an error, with the answer:
/// whoever a name points to would write as much of the log as it likes. What
/// matters in them reaches the caller, so they are kept for `debug` only.
const RESOLVER_TARGET: &str = "hickory_";

/// The one log stream of this binary: what the service did and for whom,
/// by pseudonym.
pub(crate) const SERVICE_LOG: LogStream = LogStream {
    name: "service log",
    class: LifecycleClass::Journal,
    lifecycle: Lifecycle {
        personal_data: PersonalData::Activity,
        retention: Retention::Fixed(SERVICE_LOG_RETENTION),
        deletion: &[DeletionHook::RetentionPrune],
    },
};

/// systemd sets it for a service whose standard streams are the journal.
const JOURNAL_VARIABLE: &str = "JOURNAL_STREAM";

impl From<LogLevel> for LevelFilter {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => LevelFilter::ERROR,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Trace => LevelFilter::TRACE,
        }
    }
}

/// Sends the events of the process at `level` and above to standard error.
/// From then on each panic is counted in `panics` and logged by its place.
/// Called once, by the process that serves.
pub(crate) fn start(level: LogLevel, scrubber: Scrubber, panics: Counter) {
    let journal = std::env::var_os(JOURNAL_VARIABLE).is_some();
    let subscriber = subscriber(level, scrubber, journal, io::stderr);
    if tracing::subscriber::set_global_default(subscriber).is_err() {
        // Another subscriber is in place, which only a test harness does:
        // it keeps the events.
        return;
    }
    std::panic::set_hook(Box::new(move |panic| {
        panics.inc();
        let place = panic.location().map(ToString::to_string);
        tracing::error!(
            place = place.as_deref().unwrap_or("unknown"),
            "internal failure: a panic"
        );
    }));
}

/// The subscriber writing scrubbed lines to what `output` opens, with their
/// priority in front when it is the `journal`.
pub(crate) fn subscriber<W: Write + 'static>(
    level: LogLevel,
    scrubber: Scrubber,
    journal: bool,
    output: impl Fn() -> W + Send + Sync + 'static,
) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::fmt()
        .with_max_level(LevelFilter::from(level))
        .without_time()
        .with_ansi(false)
        .with_target(false)
        // Its report of a line that cannot be written panics when standard
        // error is what failed.
        .log_internal_errors(false)
        .with_writer(ScrubbedOutput {
            scrubber,
            journal,
            resolver_events: LevelFilter::from(level) >= LevelFilter::DEBUG,
            output,
        })
        .finish()
}

/// The priority systemd parses at the start of a line (`sd-daemon(3)`).
fn priority(level: Level) -> &'static str {
    match level {
        Level::ERROR => "<3>",
        Level::WARN => "<4>",
        Level::INFO => "<6>",
        Level::DEBUG | Level::TRACE => "<7>",
    }
}

struct ScrubbedOutput<O> {
    scrubber: Scrubber,
    journal: bool,
    /// Whether the events of the resolver library are written.
    resolver_events: bool,
    output: O,
}

impl<'a, W: Write, O: Fn() -> W> MakeWriter<'a> for ScrubbedOutput<O>
where
    O: 'a,
    W: 'a,
{
    type Writer = ScrubbedLine<'a, W>;

    fn make_writer(&'a self) -> Self::Writer {
        ScrubbedLine {
            scrubber: &self.scrubber,
            prefix: "",
            written: true,
            output: (self.output)(),
        }
    }

    fn make_writer_for(&'a self, event: &Metadata<'_>) -> Self::Writer {
        let mut line = self.make_writer();
        if self.journal {
            line.prefix = priority(*event.level());
        }
        line.written = self.resolver_events || !event.target().starts_with(RESOLVER_TARGET);
        line
    }
}

/// Takes the one write the formatter makes per event.
struct ScrubbedLine<'a, W> {
    scrubber: &'a Scrubber,
    prefix: &'static str,
    written: bool,
    output: W,
}

impl<W: Write> Write for ScrubbedLine<'_, W> {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        if !self.written {
            return Ok(line.len());
        }
        let scrubbed = self.scrubber.line(&String::from_utf8_lossy(line));
        self.output
            .write_all(format!("{}{scrubbed}", self.prefix).as_bytes())?;
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

/// `error` with its causes, which the text of some errors leaves out.
pub(crate) fn describe(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(source) = cause {
        let reason = source.to_string();
        if !text.contains(&reason) {
            text = format!("{text}: {reason}");
        }
        cause = source.source();
    }
    text
}

/// `text` without what follows the word every report of a panic uses: its
/// message, in whatever form the reporter gives it.
pub(crate) fn without_panic_message(text: &str) -> String {
    const PANICKED: &str = "panicked";
    // Lowered in ASCII only, so the places in it are those in `text`.
    match text.to_ascii_lowercase().find(PANICKED) {
        Some(start) if start + PANICKED.len() < text.len() => {
            format!("{}{PANICKED} (message withheld)", &text[..start])
        }
        _ => text.to_owned(),
    }
}

/// What stands in the place of a secret.
const SECRET_WITHHELD: &str = "secret-withheld";

/// Replaces what identifies a person in a log line, and the secrets of the
/// server.
#[derive(Clone)]
pub(crate) struct Scrubber {
    pseudonyms: Arc<Pseudonyms>,
    /// The secrets that are part of a name the server asks for, so of what
    /// the resolver library says of its questions.
    secrets: Vec<SecretHandle>,
}

impl Scrubber {
    /// The one of a server: it hides each key `reputation` holds, from the
    /// moment there is one.
    pub(crate) fn of_server(pseudonyms: Arc<Pseudonyms>, reputation: &ReputationSettings) -> Self {
        Self {
            pseudonyms,
            secrets: reputation.keys(),
        }
    }

    /// `line`, one line whatever its fields hold, without the message of a
    /// panic, its addresses and ids replaced by pseudonyms.
    fn line(&self, line: &str) -> String {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let mut single = String::with_capacity(line.len());
        for character in content.chars() {
            if character.is_control() {
                single.extend(character.escape_default());
            } else {
                single.push(character);
            }
        }
        let mut scrubbed = self.text(&single);
        scrubbed.push('\n');
        scrubbed
    }

    /// `text` without the message of a panic and the secrets, its addresses
    /// and the ids of accounts and Aliases replaced by pseudonyms.
    ///
    /// The secrets go last, so that none changes the words by which an id or
    /// an address is known. Both of those are replaced by whole words, which a
    /// secret is within: what is left of the text holds it whole or not at
    /// all.
    pub(crate) fn text(&self, text: &str) -> String {
        self.without_secrets(&self.ids(&self.addresses(&without_panic_message(text))))
    }

    /// `text` without the secrets, in whatever case: a name may be written
    /// in another. All are looked for in the same text, and what they cover
    /// together goes at once: one that begins or holds another would else
    /// leave its rest.
    fn without_secrets(&self, text: &str) -> String {
        // Lowered in ASCII only, so the places in it are those in the text.
        let lowered = text.to_ascii_lowercase();
        let mut covered: Vec<Range<usize>> = Vec::new();
        for secret in self.secrets.iter().flat_map(SecretHandle::to_hide) {
            let places = lowered.match_indices(secret.expose());
            covered.extend(places.map(|(start, found)| start..start + found.len()));
        }
        covered.sort_by_key(|place| place.start);
        let mut scrubbed = String::with_capacity(text.len());
        let mut from = 0;
        for place in covered {
            if place.start >= from {
                scrubbed.push_str(&text[from..place.start]);
                scrubbed.push_str(SECRET_WITHHELD);
            }
            from = from.max(place.end);
        }
        scrubbed.push_str(&text[from..]);
        scrubbed
    }

    fn addresses(&self, text: &str) -> String {
        let mut scrubbed = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(first) = rest.find('@') {
            let (start, at) = quoted_local_part(rest, first)
                .unwrap_or_else(|| (first - local_part(&rest[..first]).len(), first));
            let domain_on = &rest[at + 1..];
            let domain = domain(domain_on);
            if domain.is_empty() {
                scrubbed.push_str(&rest[..=at]);
                rest = domain_on;
                continue;
            }
            scrubbed.push_str(&rest[..start]);
            let address = format!("{}@{domain}", &rest[start..at]).to_lowercase();
            scrubbed.push_str(&self.pseudonyms.of(Kind::Address, &address));
            rest = &domain_on[domain.len()..];
        }
        scrubbed.push_str(rest);
        scrubbed
    }

    fn ids(&self, text: &str) -> String {
        let mut scrubbed = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find(|character: char| character.is_ascii_alphanumeric()) {
            let (before, word_on) = rest.split_at(start);
            scrubbed.push_str(before);
            let end = word_on
                .find(|character: char| !character.is_ascii_alphanumeric())
                .unwrap_or(word_on.len());
            let (word, after) = word_on.split_at(end);
            match kind_of_id(&scrubbed, word) {
                Some(kind) => scrubbed.push_str(&self.pseudonyms.of(kind, word)),
                None => scrubbed.push_str(word),
            }
            rest = after;
        }
        scrubbed.push_str(rest);
        scrubbed
    }
}

/// What `word`, found after `before`, is the id of. The ids of accounts and
/// of Aliases have one form, and some English words have it too, so it must
/// follow the word `account` or `Alias`, or start as every id below 2^34
/// does: it is then taken for the one of an account.
fn kind_of_id(before: &str, word: &str) -> Option<Kind> {
    const SMALL_ID_PREFIX: &str = "aaaaaa";
    if word.len() != ID_TEXT_LEN || word.parse::<AccountId>().is_err() {
        return None;
    }
    let before = before.trim_end_matches(|character: char| !character.is_ascii_alphanumeric());
    if before.ends_with("Alias") || before.ends_with("alias") {
        return Some(Kind::Alias);
    }
    let named = before.ends_with("account") || before.ends_with("accounts");
    (named || word.starts_with(SMALL_ID_PREFIX)).then_some(Kind::Account)
}

/// Where a quoted local part around the `@` at `inside` starts, and where the
/// `@` that follows it is.
fn quoted_local_part(text: &str, inside: usize) -> Option<(usize, usize)> {
    let start = text[..inside].rfind('"')?;
    let closing = inside + text[inside..].find('"')?;
    (text[closing + 1..].starts_with('@')).then_some((start, closing + 1))
}

/// The local part of an address that ends `text`, or nothing: the widest
/// run RFC 5321 and RFC 6531 allow, escaped characters included, since a
/// character too many is better than a part of a name left.
fn local_part(text: &str) -> &str {
    if let Some(quoted) = text.strip_suffix('"')
        && let Some(open) = quoted.rfind('"')
    {
        return &text[open..];
    }
    let is_local = |character: char| {
        !character.is_ascii()
            || character.is_ascii_alphanumeric()
            || "!#$%&'*+-/=?^_`{|}~.\\".contains(character)
    };
    let start = text
        .char_indices()
        .rev()
        .take_while(|&(_, character)| is_local(character))
        .last()
        .map_or(text.len(), |(index, _)| index);
    &text[start..]
}

/// The domain or address literal that starts `text`, or nothing.
fn domain(text: &str) -> &str {
    let end_of = |allowed: &str| {
        text.find(|character: char| {
            character.is_ascii()
                && !character.is_ascii_alphanumeric()
                && !allowed.contains(character)
        })
        .unwrap_or(text.len())
    };
    if text.starts_with('[') {
        let end = text
            .find(']')
            .map_or_else(|| end_of("[-._:"), |close| close + 1);
        return &text[..end];
    }
    text[..end_of("-._\\{}")].trim_end_matches(['.', '\\'])
}

#[cfg(test)]
pub(crate) mod tests {
    use std::num::NonZeroU64;
    use std::sync::{Mutex, PoisonError};

    use tabellarius_types::ManualClock;
    use tabellarius_types::id::AllocatedId;

    use super::*;

    /// Keeps what is written, for the tests that read a log.
    #[derive(Clone)]
    pub(crate) struct Captured {
        written: Arc<Mutex<Vec<u8>>>,
        /// With one subscriber alive, `tracing` disables for good a log line
        /// that a thread without it, that of another test, comes to first.
        _second_subscriber: tracing::Dispatch,
    }

    impl Default for Captured {
        fn default() -> Self {
            Self {
                written: Arc::default(),
                _second_subscriber: tracing::Dispatch::new(
                    tracing::subscriber::NoSubscriber::default(),
                ),
            }
        }
    }

    impl Captured {
        pub(crate) fn text(&self) -> String {
            let bytes = self.written.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8(bytes.clone()).expect("text")
        }
    }

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.written
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn scrubber() -> Scrubber {
        Scrubber {
            pseudonyms: Arc::new(Pseudonyms::new(Arc::new(ManualClock::new(0)))),
            secrets: Vec::new(),
        }
    }

    fn account(number: u64) -> String {
        AccountId::from_allocated(NonZeroU64::new(number).expect("not zero")).to_string()
    }

    #[test]
    fn an_address_never_leaves_whole_or_in_part() {
        let scrubber = scrubber();
        for (local, domain) in [
            ("user01", "example.com"),
            ("first.last+tag", "mail.example.com"),
            ("bounce+user01=example.org", "example.com"),
            ("\"a user\"", "example.com"),
            ("andr\u{e9}", "ex\u{e4}mple.com"),
            ("user01", "[192.0.2.10]"),
            ("user01", "[192.0.2.10"),
            ("user01", "[IPv6:2001:db8::1"),
            ("\"user01@home\"", "example.com"),
            ("\"some user01@home now\"", "example.com"),
            ("user01@home", "example.com"),
            ("andre\\u{301}", "example.com"),
            ("user01", "exa\\u{301}mple.com"),
        ] {
            for line in [
                format!("rcpt <{local}@{domain}> refused\n"),
                format!("{local}@{domain}\n"),
                format!("to={local}@{domain}, then more: {local}@{domain}.\n"),
            ] {
                let scrubbed = scrubber.line(&line);
                let words = local.split(['@', ' ', '"', '\\']);
                let hosts = domain.split(['\\', '[']);
                for part in words.chain(hosts).filter(|part| part.len() > 3) {
                    assert!(!scrubbed.contains(part), "{line} -> {scrubbed}");
                }
                assert!(scrubbed.contains("address-withheld"), "{scrubbed}");
            }
        }
    }

    #[test]
    fn an_id_leaves_as_a_pseudonym_and_words_stay() {
        let scrubber = scrubber();
        for number in [1, 42, 1 << 33, u64::MAX] {
            let id = account(number);
            for text in [
                format!("accounts/{id}/account.db"),
                format!("account {id} is not open"),
                format!("account=\"{id}\""),
            ] {
                let scrubbed = scrubber.line(&text);
                assert!(!scrubbed.contains(&id), "{scrubbed}");
                assert!(scrubbed.contains("account-withheld"), "{scrubbed}");
            }
        }
        assert!(!scrubber.line(&account(42)).contains(&account(42)));
        for number in [1, u64::MAX] {
            let id = account(number);
            for text in [
                format!("the stored Alias {id} is refused"),
                format!("alias=\"{id}\""),
            ] {
                let scrubbed = scrubber.line(&text);
                assert!(!scrubbed.contains(&id), "{scrubbed}");
                assert!(scrubbed.contains("alias-withheld"), "{scrubbed}");
            }
        }
        let words = "automatically, unfortunately: a@ 13 letters\n";
        assert_eq!(scrubber.line(words), words);
    }

    #[test]
    fn a_field_cannot_forge_a_line() {
        let scrubbed = scrubber().line("one\nERROR two\r\u{1b}[31m\n");
        assert_eq!(scrubbed, "one\\nERROR two\\r\\u{1b}[31m\n");
    }

    #[test]
    fn events_are_scrubbed_and_filtered_by_level() {
        for (name, level) in LogLevel::ALL {
            let captured = Captured::default();
            let output = captured.clone();
            let subscriber = subscriber(level, scrubber(), false, move || output.clone());
            tracing::subscriber::with_default(subscriber, || {
                tracing::error!(from = "user01@example.com", "at error");
                tracing::warn!("at warn");
                tracing::info!("at info");
                tracing::debug!("at debug");
                tracing::trace!("at trace");
            });
            let text = captured.text();
            let expected = LogLevel::ALL.iter().position(|(known, _)| *known == name);
            assert_eq!(
                text.lines().count(),
                expected.expect("listed") + 1,
                "{text}"
            );
            assert!(text.contains(&format!("at {name}")), "{text}");
            assert!(!text.contains("user01"), "{text}");
        }
    }

    #[test]
    fn the_resolver_library_is_heard_for_debugging_only() {
        for (level, heard) in [(LogLevel::Warn, false), (LogLevel::Debug, true)] {
            let captured = Captured::default();
            let output = captured.clone();
            let subscriber = subscriber(level, scrubber(), false, move || output.clone());
            tracing::subscriber::with_default(subscriber, || {
                tracing::error!(target: "hickory_net::dnssec", "a long answer");
                tracing::error!("ours");
            });
            let text = captured.text();
            assert_eq!(text.contains("a long answer"), heard, "{text}");
            assert!(text.contains("ours"), "{text}");
        }
    }

    #[test]
    fn the_journal_gets_the_priority_of_each_line() {
        for (journal, expected) in [
            (
                true,
                ["<3>ERROR", "<4> WARN", "<6> INFO", "<7>DEBUG", "<7>TRACE"],
            ),
            (false, ["ERROR", " WARN", " INFO", "DEBUG", "TRACE"]),
        ] {
            let captured = Captured::default();
            let output = captured.clone();
            let subscriber =
                subscriber(LogLevel::Trace, scrubber(), journal, move || output.clone());
            tracing::subscriber::with_default(subscriber, || {
                tracing::error!("line");
                tracing::warn!("line");
                tracing::info!("line");
                tracing::debug!("line");
                tracing::trace!("line");
            });
            let text = captured.text();
            for (line, start) in text.lines().zip(expected) {
                assert!(line.starts_with(start), "{line}");
            }
            assert_eq!(text.lines().count(), expected.len(), "{text}");
        }
    }

    #[test]
    fn the_message_of_a_panic_is_withheld_whoever_reports_it() {
        let scrubber = scrubber();
        for report in [
            "the writer panicked: secret",
            "task 7 panicked with message \"secret\"",
            "left open: Panicked { message: \"secret\" }",
            "thread 'main' panicked at src/main.rs:1:1:\nsecret",
        ] {
            let scrubbed = scrubber.line(report);
            assert!(!scrubbed.contains("secret"), "{scrubbed}");
            assert!(
                scrubbed.ends_with("panicked (message withheld)\n"),
                "{scrubbed}"
            );
        }
        for kept in ["a rollback failed\n", "a job on the pool panicked\n"] {
            assert_eq!(scrubber.line(kept), kept);
        }
    }

    #[test]
    fn an_error_is_described_with_the_causes_its_text_leaves_out() {
        let error = tabellarius_store::StoreError::Io {
            action: "read",
            path: "/data/server.keys".into(),
            source: io::Error::other("the disk is gone"),
        };
        assert_eq!(
            describe(&error),
            "cannot read /data/server.keys: the disk is gone"
        );
    }
}
