//! What the layers find.

use std::fmt;

use serde::{Deserialize, Serialize};
use tabellarius_mime::MethodResult;
use tabellarius_store::StoreError;
use tabellarius_types::limits::{
    SPAM_LAYER_NAME_MAX_BYTES, SPAM_SIGNAL_DETAIL_MAX_BYTES, SPAM_SIGNAL_NAME_MAX_BYTES,
    SPAM_SIGNALS_PER_LAYER_MAX,
};
use tabellarius_types::text::on_one_line;

use crate::authentication::Authentication;
use crate::author::AuthorProof;
use crate::facts::Facts;
use crate::files::DangerousFile;
use crate::mail::Session;
use crate::refusal::HardSignal;
use crate::score::Score;
use crate::standing::Standing;

/// Declares [`Cause`] with the list of its values, which cannot miss one.
macro_rules! causes {
    ($($(#[$about:meta])* $cause:ident = $name:literal,)*) => {
        /// Why a layer was not evaluated.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Cause {
            $($(#[$about])* $cause,)*
        }

        impl Cause {
            /// Every one of them.
            pub const ALL: &[Self] = &[$(Self::$cause,)*];

            /// Its name in the records and the metrics, which never changes.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$cause => $name,)*
                }
            }
        }
    };
}

causes! {
    /// Its code failed.
    Panicked = "panicked",
    /// It took longer than it may.
    Late = "late",
    /// Its work on an earlier message never ends.
    Held = "held",
    /// It says that it cannot tell now: what it asks does not answer.
    Unavailable = "unavailable",
    /// It was, but what it found was not kept until the copy was made, or this
    /// build cannot read it.
    Lost = "lost",
    /// It is one of an account, and the recipients lead to none here.
    NoAccount = "no-account",
}

/// Why a layer has no answer when the store gave it this error. Its code runs on a thread
/// of the store: what fails there is a failure of its own, which the operator is told of.
impl From<StoreError> for Cause {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::BlockingJobPanicked => Self::Panicked,
            _ => Self::Unavailable,
        }
    }
}

/// Something a layer found in a message.
///
/// `Debug` shows its names and its score: the detail may quote the message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    /// The layer.
    pub layer: String,
    /// What it found, in the words of the layer.
    pub name: String,
    /// The points it adds.
    pub score: Score,
    /// What explains it, for an Administrator: one line, whatever the message
    /// holds.
    pub detail: Option<String>,
    /// Whether it decides alone, whatever the points.
    pub is_decisive: bool,
}

impl fmt::Debug for Signal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Signal")
            .field("layer", &self.layer)
            .field("name", &self.name)
            .field("score", &self.score)
            .finish_non_exhaustive()
    }
}

/// `text` on one line, cut to `most` bytes.
pub(crate) fn short(text: &str, most: usize) -> String {
    let mut short = String::new();
    for character in text.chars().filter_map(on_one_line) {
        if short.len() + character.len_utf8() > most {
            break;
        }
        short.push(character);
    }
    short
}

/// Puts the signals that tell the most first: those that decide, then by
/// their points, for or against.
pub(crate) fn sort_by_weight(signals: &mut [Signal]) {
    signals.sort_by_key(|signal| std::cmp::Reverse((signal.is_decisive, signal.score.magnitude())));
}

/// What an account layer found in one message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountReport {
    /// Without the name of the layer, which is put there when it is gathered.
    signals: Vec<Signal>,
    files_to_junk: bool,
    facts: Facts,
}

impl AccountReport {
    /// Nothing found.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `score` for `name`, which `detail` explains.
    #[must_use]
    pub fn signal(self, name: &str, score: Score, detail: Option<&str>) -> Self {
        self.with(name, score, detail, false)
    }

    /// Has the message filed in Junk whatever its score, for `name`.
    #[must_use]
    pub fn file_to_junk(mut self, name: &str, detail: Option<&str>) -> Self {
        self.files_to_junk = true;
        self.with(name, Score::ZERO, detail, true)
    }

    /// Tells `facts` to the account layers that come later.
    #[must_use]
    pub fn tell(mut self, facts: Facts) -> Self {
        self.facts = self.facts.and(facts);
        self
    }

    fn with(mut self, name: &str, score: Score, detail: Option<&str>, is_decisive: bool) -> Self {
        self.signals.push(Signal {
            layer: String::new(),
            name: short(name, SPAM_SIGNAL_NAME_MAX_BYTES),
            score: score.of_one_signal(),
            detail: detail.map(|detail| short(detail, SPAM_SIGNAL_DETAIL_MAX_BYTES)),
            is_decisive,
        });
        self
    }
}

/// What a server layer found in one message.
///
/// ```
/// use tabellarius_spam::{HardSignal, Score, ServerReport};
///
/// let report = ServerReport::new()
///     .signal("spf-softfail", Score::hundredths(150), Some("example.org"))
///     .refuse(HardSignal::DmarcReject, Some("p=reject"));
/// assert_ne!(report, ServerReport::new());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerReport {
    found: AccountReport,
    refuses: Option<HardSignal>,
    refused_file: Option<DangerousFile>,
    defers: bool,
    author_proof: Option<AuthorProof>,
    authentication: Vec<MethodResult>,
}

impl ServerReport {
    /// Nothing found.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `score` for `name`, which `detail` explains.
    #[must_use]
    pub fn signal(mut self, name: &str, score: Score, detail: Option<&str>) -> Self {
        self.found = self.found.signal(name, score, detail);
        self
    }

    /// Has the message filed in Junk whatever its score, for `name`.
    #[must_use]
    pub fn file_to_junk(mut self, name: &str, detail: Option<&str>) -> Self {
        self.found = self.found.file_to_junk(name, detail);
        self
    }

    /// Has the message refused whatever its score. The first one counts, of
    /// all the layers in their order.
    #[must_use]
    pub fn refuse(mut self, signal: HardSignal, detail: Option<&str>) -> Self {
        self.found = self.found.with(signal.code(), Score::ZERO, detail, true);
        self.refuses.get_or_insert(signal);
        self
    }

    /// Has the message refused for `file`, of a kind that is not taken.
    #[must_use]
    pub fn refuse_file(mut self, file: DangerousFile) -> Self {
        self.refused_file.get_or_insert(file);
        self.refuse(HardSignal::ForbiddenAttachment, Some(&file.to_string()))
    }

    /// Has the sender try again later, for `name`: the message may be welcome,
    /// and who sends it has to show more patience than a sender of spam. One that
    /// is refused, that an account protects or that may not be refused is not
    /// deferred.
    #[must_use]
    pub fn defer(mut self, name: &str, detail: Option<&str>) -> Self {
        self.found = self.found.with(name, Score::ZERO, detail, true);
        self.defers = true;
        self
    }

    /// Tells `facts` to the layers that come later, those of the accounts
    /// included.
    #[must_use]
    pub fn tell(mut self, facts: Facts) -> Self {
        self.found = self.found.tell(facts);
        self
    }

    /// Says whether authentication proves the [author](crate::author()) of the
    /// message. The first layer that says it counts, in their order.
    #[must_use]
    pub fn author_proof(mut self, proof: AuthorProof) -> Self {
        self.author_proof = Some(proof);
        self
    }

    /// Gives what authentication found, those that tell the most first: it is
    /// written in the `Authentication-Results` header of the message, but for
    /// what is no plain word or name there.
    #[must_use]
    pub fn authentication(mut self, results: Vec<MethodResult>) -> Self {
        self.authentication = results;
        self
    }
}

/// A layer that had a message to judge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgedLayer {
    /// The layer.
    pub name: String,
    /// Why it was not evaluated, by the name of the [`Cause`]; none when it
    /// was.
    pub not_evaluated: Option<String>,
    /// The points of its signals, the ones not kept included.
    pub score: Score,
}

/// What some layers found together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Found {
    /// That of every signal, the ones not kept included.
    pub(crate) score: Score,
    pub(crate) signals: Vec<Signal>,
    /// The signals not kept, for there were too many.
    pub(crate) left_out: u32,
    pub(crate) files_to_junk: bool,
    pub(crate) layers: Vec<JudgedLayer>,
    pub(crate) facts: Facts,
}

impl Found {
    fn add(&mut self, layer: &str, report: Result<AccountReport, Cause>) {
        let signals = report.iter().flat_map(|report| &report.signals);
        let score: Score = signals.map(|signal| signal.score).sum();
        self.layers.push(JudgedLayer {
            name: layer.to_owned(),
            not_evaluated: report.as_ref().err().map(|cause| cause.name().to_owned()),
            score,
        });
        let Ok(AccountReport {
            mut signals,
            files_to_junk,
            facts,
        }) = report
        else {
            return;
        };
        self.files_to_junk |= files_to_junk;
        self.facts = std::mem::take(&mut self.facts).and(facts);
        self.score = self.score + score;
        if signals.len() > SPAM_SIGNALS_PER_LAYER_MAX {
            let left_out = signals.len() - SPAM_SIGNALS_PER_LAYER_MAX;
            let left_out = u32::try_from(left_out).unwrap_or(u32::MAX);
            self.left_out = self.left_out.saturating_add(left_out);
            sort_by_weight(&mut signals);
            signals.truncate(SPAM_SIGNALS_PER_LAYER_MAX);
        }
        self.signals
            .extend(signals.into_iter().map(|signal| Signal {
                layer: layer.to_owned(),
                ..signal
            }));
    }

    fn has_evaluated(&self, layer: &str) -> bool {
        let mut layers = self.layers.iter();
        layers.any(|judged| judged.name == layer && judged.not_evaluated.is_none())
    }
}

/// A refusal that was not made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withheld {
    /// The [code](crate::RefusalReason::code) of its reason: a later build may
    /// have others.
    pub reason: String,
    /// Whether it was for the score alone.
    pub is_for_the_score: bool,
    /// Whether an account protects the message, or could not say. It would then
    /// have been refused to nobody. Otherwise it is only for an address, or a
    /// mode of the server, that refuses nothing.
    pub is_protected: bool,
}

/// What the server layers found in a message.
///
/// `Debug` shows no text of the message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerFindings {
    pub(crate) found: Found,
    /// What refuses the message whatever its score. It is only read before the
    /// message is stored.
    pub(crate) hard: Option<HardSignal>,
    /// The file `hard` is about: read as it is.
    pub(crate) refused_file: Option<DangerousFile>,
    /// Whether a layer defers it: read as `hard` is.
    pub(crate) defers: bool,
    pub(crate) author_proof: Option<AuthorProof>,
    /// What the layers gave for the header, until it is made.
    pub(crate) results: Vec<MethodResult>,
    pub(crate) authentication: Option<Authentication>,
    pub(crate) withheld: Option<Withheld>,
    pub(crate) withheld_deferral: bool,
}

impl ServerFindings {
    pub(crate) fn add(&mut self, layer: &str, report: Result<ServerReport, Cause>) {
        let report = report.map(|report| {
            if self.hard.is_none() {
                self.hard = report.refuses;
                self.refused_file = report.refused_file;
            }
            self.defers |= report.defers;
            self.author_proof = self.author_proof.or(report.author_proof);
            self.results.extend(report.authentication);
            report.found
        });
        self.found.add(layer, report);
    }

    /// What `layer` alone found, for the row of a message that is refused before
    /// its text is there.
    ///
    /// ```
    /// use tabellarius_spam::{HardSignal, ServerFindings, ServerReport};
    ///
    /// let signal = HardSignal::HighConfidenceListing;
    /// let report = ServerReport::new().refuse(signal, Some("zone.example.org"));
    /// let findings = ServerFindings::of_one_layer("lists", report);
    /// assert_eq!(findings.signals()[0].name, signal.code());
    /// ```
    pub fn of_one_layer(layer: &str, report: ServerReport) -> Self {
        let mut findings = Self::default();
        findings.add(&short(layer, SPAM_LAYER_NAME_MAX_BYTES), Ok(report));
        findings
    }

    /// Makes the header of what was found of who sent the message.
    pub(crate) fn authenticate(&mut self, session: &Session) {
        let results = std::mem::take(&mut self.results);
        self.authentication = Some(Authentication::of(session, results));
    }

    /// The sum of the points.
    pub fn score(&self) -> Score {
        self.found.score
    }

    /// What was found, layer by layer, to explain it. A copy that is made later
    /// may not have them all: nothing is decided on one, but on
    /// [`ServerFindings::facts`].
    pub fn signals(&self) -> &[Signal] {
        &self.found.signals
    }

    /// Whether `layer` was evaluated.
    pub fn has_evaluated(&self, layer: &str) -> bool {
        self.found.has_evaluated(layer)
    }

    /// What the server layers tell those that come later.
    pub fn facts(&self) -> &Facts {
        &self.found.facts
    }

    /// Whether authentication proves the [author](crate::author()) of the
    /// message: undetermined when no layer could say.
    pub fn author_proof(&self) -> AuthorProof {
        self.author_proof.unwrap_or_default()
    }

    /// What the server says of who sent the message, and the header it says it
    /// in. None for a message that came in no session.
    pub fn authentication(&self) -> Option<&Authentication> {
        self.authentication.as_ref()
    }

    /// The file for which the message is refused, when it is refused for one.
    pub fn refused_file(&self) -> Option<DangerousFile> {
        let is_the_reason = self.hard == Some(HardSignal::ForbiddenAttachment);
        self.refused_file.filter(|_| is_the_reason)
    }

    /// The refusal that was not made, for whom the message is for.
    pub fn withheld(&self) -> Option<&Withheld> {
        self.withheld.as_ref()
    }

    /// Whether the message would have been deferred, had it been for others.
    pub fn withheld_deferral(&self) -> bool {
        self.withheld_deferral
    }

    /// The memory it takes beside its own size, in bytes.
    pub fn memory(&self) -> usize {
        let signals = self.found.signals.iter().map(|signal| {
            let detail = signal.detail.as_ref().map_or(0, String::len);
            size_of::<Signal>() + signal.layer.len() + signal.name.len() + detail
        });
        let layers = self.found.layers.iter().map(|layer| {
            let cause = layer.not_evaluated.as_ref().map_or(0, String::len);
            size_of::<JudgedLayer>() + layer.name.len() + cause
        });
        let authentication = self.authentication.as_ref();
        let authentication = authentication.map_or(0, Authentication::memory);
        signals.sum::<usize>() + layers.sum::<usize>() + self.found.facts.memory() + authentication
    }
}

/// What the account layers found in the copy of one account. Nothing that
/// refuses a message takes it.
///
/// `Debug` shows no text of the message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountFindings {
    pub(crate) found: Found,
    pub(crate) standing: Option<Standing>,
}

impl AccountFindings {
    pub(crate) fn add(&mut self, layer: &str, report: Result<AccountReport, Cause>) {
        self.found.add(layer, report);
    }

    /// Notes that `protection` could not tell what the author is to the
    /// account.
    pub(crate) fn untold(&mut self, protection: &str, cause: Cause) {
        self.found.add(protection, Err(cause));
    }

    /// What the author of the message is to the account; none when nobody
    /// could tell, or not soon enough.
    pub fn standing(&self) -> Option<Standing> {
        self.standing
    }

    /// The sum of the points, those of the server layers not included.
    pub fn score(&self) -> Score {
        self.found.score
    }

    /// What was found, layer by layer, to explain it. A copy that is made later
    /// may not have them all: nothing is decided on one, but on
    /// [`AccountFindings::facts`].
    pub fn signals(&self) -> &[Signal] {
        &self.found.signals
    }

    /// What the account layers tell those that come later.
    pub fn facts(&self) -> &Facts {
        &self.found.facts
    }

    /// Whether `layer` was evaluated.
    pub fn has_evaluated(&self, layer: &str) -> bool {
        self.found.has_evaluated(layer)
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::host::DomainName;
    use tabellarius_types::limits::{
        AUTHENTICATION_HEADER_MAX_BYTES, SPAM_FINDINGS_BYTES, SPAM_LAYERS_MAX,
        SPAM_LINK_DOMAINS_MAX_BYTES, SPAM_TOKENS_MAX_BYTES,
    };

    use super::*;

    #[test]
    fn a_read_that_panics_is_no_store_that_cannot_be_read() {
        assert_eq!(
            Cause::from(StoreError::BlockingJobPanicked),
            Cause::Panicked
        );
        assert_eq!(Cause::from(StoreError::Closed), Cause::Unavailable);
    }

    #[test]
    fn the_most_the_layers_find_takes_what_is_counted_for_it() {
        let mut findings = ServerFindings::default();
        for layer in 0..SPAM_LAYERS_MAX {
            let mut report = ServerReport::new();
            for _ in 0..=SPAM_SIGNALS_PER_LAYER_MAX {
                let name = "n".repeat(SPAM_SIGNAL_NAME_MAX_BYTES);
                let detail = "d".repeat(SPAM_SIGNAL_DETAIL_MAX_BYTES);
                report = report.signal(&name, Score::points(1), Some(&detail));
            }
            let name = format!("{layer:0width$}", width = SPAM_LAYER_NAME_MAX_BYTES);
            findings.add(&name, Ok(report));
        }
        // Short texts are what takes the most beside its bytes.
        let mut facts = Facts::new();
        for number in 0..SPAM_LINK_DOMAINS_MAX_BYTES.max(SPAM_TOKENS_MAX_BYTES) {
            let text = char::from_u32(0x100 + u32::try_from(number).expect("small"));
            let text = text.expect("a character").to_string();
            facts = facts.link_domain(&text).token(&text);
        }
        findings.add("facts", Ok(ServerReport::new().tell(facts)));
        // As many results as there is room for in the header.
        let short = MethodResult {
            method: "m".to_owned(),
            result: "r".to_owned(),
            properties: (0..4).map(|_| ("p".to_owned(), "v".to_owned())).collect(),
        };
        findings.results = vec![short; AUTHENTICATION_HEADER_MAX_BYTES];
        findings.authenticate(&Session {
            mail_host: DomainName::parse("mail.example.org").expect("a name"),
            tls_version: None,
            sender_check: None,
            client_check: None,
            talked_early: false,
            greylisting: crate::Greylisting::default(),
        });
        let taken = findings.memory();
        assert!(taken <= SPAM_FINDINGS_BYTES, "{taken}");
        assert!(taken > SPAM_FINDINGS_BYTES / 2, "{taken}");
    }

    #[test]
    fn the_points_of_the_signals_left_out_count() {
        let many = SPAM_SIGNALS_PER_LAYER_MAX + 5;
        let mut report = ServerReport::new().file_to_junk("quarantine", None);
        for _ in 1..many {
            report = report.signal("small", Score::hundredths(10), None);
        }
        let report = report.signal("large", Score::points(-3), None);
        let mut findings = ServerFindings::default();
        findings.add("a", Ok(report));
        let small = i32::try_from(many - 1).expect("few");
        assert_eq!(findings.score(), Score::hundredths(10 * small - 300));
        assert_eq!(findings.signals().len(), SPAM_SIGNALS_PER_LAYER_MAX);
        assert_eq!(findings.found.left_out, 6);
        let kept: Vec<_> = findings.signals()[..2]
            .iter()
            .map(|kept| &kept.name)
            .collect();
        assert_eq!(kept, ["quarantine", "large"]);
    }

    #[test]
    fn a_detail_is_one_short_line_and_no_debug_shows_it() {
        let detail = format!("two\nlines\u{202e} {}", "\u{e9}".repeat(1_000));
        let mut findings = AccountFindings::default();
        let report =
            AccountReport::new().signal(&"n".repeat(1_000), Score::points(1), Some(&detail));
        findings.add("a", Ok(report));
        let [signal] = findings.signals() else {
            panic!("one signal");
        };
        assert_eq!(signal.name.len(), SPAM_SIGNAL_NAME_MAX_BYTES);
        let shown = signal.detail.as_deref().expect("a detail");
        assert!(shown.len() <= SPAM_SIGNAL_DETAIL_MAX_BYTES);
        assert!(shown.starts_with("two lines\u{fffd} \u{e9}"), "{shown}");
        assert!(!format!("{findings:?}").contains("two"));
    }

    #[test]
    fn a_layer_that_was_not_evaluated_is_named_with_its_cause() {
        for &cause in Cause::ALL {
            let mut findings = ServerFindings::default();
            findings.add("a", Err(cause));
            findings.add("b", Ok(ServerReport::new()));
            assert!(!findings.has_evaluated("a") && findings.has_evaluated("b"));
            let cause = Some(cause.name().to_owned());
            assert_eq!(findings.found.layers[0].not_evaluated, cause);
        }
    }

    #[test]
    fn the_first_layer_that_speaks_of_the_author_is_believed() {
        let mut findings = ServerFindings::default();
        findings.add("a", Err(Cause::Late));
        findings.add("b", Ok(ServerReport::new()));
        assert_eq!(findings.author_proof(), AuthorProof::Undetermined);
        let says = |proof| Ok(ServerReport::new().author_proof(proof));
        findings.add("c", says(AuthorProof::NotAligned));
        let aligned = AuthorProof::aligned(true, true).expect("aligned");
        findings.add("d", says(aligned));
        assert_eq!(findings.author_proof(), AuthorProof::NotAligned);
    }

    #[test]
    fn the_first_hard_signal_is_the_reason() {
        let mut findings = ServerFindings::default();
        let hash = ServerReport::new().refuse(HardSignal::MaliciousHash, None);
        findings.add("a", Ok(ServerReport::new()));
        findings.add("b", Ok(hash.refuse(HardSignal::ForbiddenAttachment, None)));
        findings.add(
            "c",
            Ok(ServerReport::new().refuse(HardSignal::DmarcReject, None)),
        );
        assert_eq!(findings.hard, Some(HardSignal::MaliciousHash));
        assert_eq!(findings.signals().len(), 3);
    }
}
