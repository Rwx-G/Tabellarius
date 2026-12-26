//! What is kept of a judgement: the verdict beside a message, and the findings
//! of the server layers in the record of a message for several accounts.
//!
//! The store and the queue hold them as bytes they never read. The first one
//! is the format of the others, which are `postcard`: it names no field, so
//! one more field is one more format, and the struct of each stays as it is
//! for as long as its bytes may be read.

use serde::{Deserialize, Serialize};
use tabellarius_mime::MethodResult;
use tabellarius_store::{CodecError, decode_payload, encode_payload};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    SPAM_FINDINGS_RECORD_MAX_BYTES, SPAM_RECORD_MAX_BYTES, SPAM_SIGNAL_DETAIL_MAX_BYTES,
};

use crate::authentication::Authentication;
use crate::author::AuthorProof;
use crate::decision::{Decision, Thresholds};
use crate::facts::Facts;
use crate::findings::{
    AccountFindings, Found, JudgedLayer, ServerFindings, Signal, Withheld, short, sort_by_weight,
};
use crate::score::Score;
use crate::standing::Standing;

/// The most bytes `postcard` takes for the length of a list, more than for the
/// empty one.
const LENGTH_BYTES: usize = 9;

/// Why the bytes of a record say nothing.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// There is none.
    #[error("the record is empty")]
    Empty,
    /// A later build wrote it.
    #[error("a later version wrote this record, in format {0}")]
    LaterFormat(u8),
    /// The bytes are not those of the format.
    #[error("the record is damaged: {0}")]
    Damaged(#[from] CodecError),
    /// The server it says judged the message has no name.
    #[error("the record is damaged: the mail host is no name")]
    NoMailHost,
    /// This build does not know what it says became of the message.
    #[error("the record is damaged: it has no outcome that is known")]
    NoOutcome,
}

/// What the texts that explain the signals are cut to, one after the other,
/// until there is room for every signal.
const DETAILS_CUT_TO: [usize; 4] = [SPAM_SIGNAL_DETAIL_MAX_BYTES / 4, 32, 16, 0];

/// Has `signals` take `room` bytes together, those that tell the most first,
/// and says how many are left out: none while cutting their texts is enough.
pub(crate) fn fit(signals: &mut Vec<Signal>, room: usize) -> Result<u32, CodecError> {
    sort_by_weight(signals);
    let room = room.saturating_sub(LENGTH_BYTES);
    let sizes = |signals: &[Signal]| -> Result<Vec<usize>, CodecError> {
        let sizes = signals.iter().map(encode_payload);
        sizes.map(|bytes| Ok(bytes?.len())).collect()
    };
    let mut taken = sizes(signals)?;
    for most in DETAILS_CUT_TO {
        if taken.iter().sum::<usize>() <= room {
            return Ok(0);
        }
        for signal in signals.iter_mut() {
            let detail = signal.detail.take().map(|detail| short(&detail, most));
            signal.detail = detail.filter(|detail| !detail.is_empty());
        }
        taken = sizes(signals)?;
    }
    let mut left = room;
    // The first there is no room for ends it: those that are left out tell less
    // than those that are kept.
    let kept = taken.iter().take_while(|size| {
        let fits = **size <= left;
        left = left.saturating_sub(**size);
        fits
    });
    let kept = kept.count();
    let left_out = u32::try_from(signals.len() - kept).unwrap_or(u32::MAX);
    signals.truncate(kept);
    Ok(left_out)
}

/// `format`, then `payload`.
pub(crate) fn in_format<T: Serialize>(format: u8, payload: &T) -> Result<Vec<u8>, CodecError> {
    let mut bytes = vec![format];
    bytes.extend(encode_payload(payload)?);
    Ok(bytes)
}

/// One result of [`Authentication`] in the first formats.
#[derive(Serialize, Deserialize)]
struct MethodResultV1 {
    method: String,
    result: String,
    properties: Vec<(String, String)>,
}

impl From<&MethodResult> for MethodResultV1 {
    fn from(result: &MethodResult) -> Self {
        Self {
            method: result.method.clone(),
            result: result.result.clone(),
            properties: result.properties.clone(),
        }
    }
}

fn read_results(results: Vec<MethodResultV1>) -> Vec<MethodResult> {
    let results = results.into_iter();
    results
        .map(|result| MethodResult {
            method: result.method,
            result: result.result,
            properties: result.properties,
        })
        .collect()
}

/// The first format of a verdict. It never changes.
#[derive(Serialize, Deserialize)]
struct VerdictV1 {
    score: Score,
    junk_threshold: Score,
    refusal_threshold: Score,
    is_junk: bool,
    withheld: Option<Withheld>,
    is_protected: bool,
    layers: Vec<JudgedLayer>,
    signals: Vec<Signal>,
    signals_left_out: u32,
    withheld_deferral: bool,
    authentication: Vec<MethodResultV1>,
    standing: Option<Standing>,
    facts: Facts,
    author_proof: AuthorProof,
}

const VERDICT_V1: u8 = 1;

/// Why the copy of an account is where it is, kept beside the message.
///
/// `Debug` shows no text of the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerdictRecord {
    /// The points of every signal, the ones left out included.
    pub score: Score,
    /// The thresholds there were.
    pub thresholds: Thresholds,
    /// Where the copy went.
    pub decision: Decision,
    /// The refusal that was not made.
    pub withheld: Option<Withheld>,
    /// Whether the account protects the message, which its score alone would
    /// have filed in Junk.
    pub is_protected: bool,
    /// The layers there were, those of the server first.
    pub layers: Vec<JudgedLayer>,
    /// What they found, those that tell the most first.
    pub signals: Vec<Signal>,
    /// The signals there was no room for.
    pub signals_left_out: u32,
    /// Whether the sender would have been told to try again later, had the
    /// message been for others.
    pub withheld_deferral: bool,
    /// What was found of who sent the message, as its `Authentication-Results`
    /// header says it. Empty for a message no client sent.
    pub authentication: Vec<MethodResult>,
    /// What the author was to the account then, wherever the copy went; none
    /// when nobody could tell.
    pub standing: Option<Standing>,
    /// What the layers told each other of the message, for the account to learn
    /// from it later: they are never cut, and nobody could find them again.
    pub facts: Facts,
    /// Whether the author was proved, likewise.
    pub author_proof: AuthorProof,
}

impl VerdictRecord {
    pub(crate) fn of(
        server: &ServerFindings,
        account: &AccountFindings,
        thresholds: Thresholds,
        decision: Decision,
        is_protected: bool,
    ) -> Self {
        let mut signals = [server.signals(), account.signals()].concat();
        sort_by_weight(&mut signals);
        Self {
            score: server.score() + account.score(),
            thresholds,
            decision,
            withheld: server.withheld.clone(),
            is_protected,
            layers: [&server.found.layers[..], &account.found.layers].concat(),
            signals,
            signals_left_out: server.found.left_out.saturating_add(account.found.left_out),
            withheld_deferral: server.withheld_deferral,
            authentication: server
                .authentication()
                .map_or_else(Vec::new, |found| found.results().to_vec()),
            standing: account.standing,
            facts: server.facts().clone().and(account.found.facts.clone()),
            author_proof: server.author_proof(),
        }
    }

    /// The score without the points of `layers`: what the others say alone, for
    /// whoever would teach those layers by it.
    pub fn score_without(&self, layers: &[&str]) -> Score {
        let is_other = |judged: &&JudgedLayer| !layers.contains(&judged.name.as_str());
        let others = self.layers.iter().filter(is_other);
        others.map(|judged| judged.score).sum()
    }

    /// The bytes to keep: [`SPAM_RECORD_MAX_BYTES`] at most. In a longer one the
    /// texts that explain the signals are cut. When that is not enough the
    /// signals that tell the least are left out, and it says how many.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut record = VerdictV1 {
            score: self.score,
            junk_threshold: self.thresholds.junk,
            refusal_threshold: self.thresholds.refusal,
            is_junk: self.decision == Decision::Junk,
            withheld: self.withheld.clone(),
            is_protected: self.is_protected,
            layers: self.layers.clone(),
            signals: Vec::new(),
            // The longest there is, until it is known.
            signals_left_out: u32::MAX,
            withheld_deferral: self.withheld_deferral,
            authentication: self.authentication.iter().map(From::from).collect(),
            standing: self.standing,
            facts: self.facts.clone(),
            author_proof: self.author_proof,
        };
        let taken = in_format(VERDICT_V1, &record)?.len();
        record.signals.clone_from(&self.signals);
        let left_out = fit(
            &mut record.signals,
            SPAM_RECORD_MAX_BYTES.saturating_sub(taken),
        )?;
        record.signals_left_out = self.signals_left_out.saturating_add(left_out);
        in_format(VERDICT_V1, &record)
    }

    /// The record of `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        match bytes.split_first() {
            None => Err(RecordError::Empty),
            Some((&VERDICT_V1, record)) => Ok(decode_payload::<VerdictV1>(record)?.into()),
            Some((&format, _)) => Err(RecordError::LaterFormat(format)),
        }
    }
}

impl From<VerdictV1> for VerdictRecord {
    fn from(record: VerdictV1) -> Self {
        Self {
            score: record.score,
            thresholds: Thresholds {
                junk: record.junk_threshold,
                refusal: record.refusal_threshold,
            },
            decision: if record.is_junk {
                Decision::Junk
            } else {
                Decision::Inbox
            },
            withheld: record.withheld,
            is_protected: record.is_protected,
            layers: record.layers,
            signals: record.signals,
            signals_left_out: record.signals_left_out,
            withheld_deferral: record.withheld_deferral,
            authentication: read_results(record.authentication),
            standing: record.standing,
            facts: Facts::new().and(record.facts),
            author_proof: record.author_proof,
        }
    }
}

/// The first format of the findings. It never changes.
#[derive(Serialize, Deserialize)]
struct FindingsV1 {
    score: Score,
    files_to_junk: bool,
    withheld: Option<Withheld>,
    layers: Vec<JudgedLayer>,
    signals: Vec<Signal>,
    signals_left_out: u32,
    facts: Facts,
    withheld_deferral: bool,
    author_proof: Option<AuthorProof>,
    authentication: Option<AuthenticationV1>,
}

/// The first format of [`Authentication`].
#[derive(Serialize, Deserialize)]
struct AuthenticationV1 {
    mail_host: String,
    header: String,
    results: Vec<MethodResultV1>,
}

const FINDINGS_V1: u8 = 1;

impl ServerFindings {
    /// The bytes that go with a message until each account has its copy:
    /// [`SPAM_FINDINGS_RECORD_MAX_BYTES`] at most, as for
    /// [`VerdictRecord::to_bytes`]. All that decides where a copy goes is among
    /// them, the facts included: only the explanation is cut.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut record = FindingsV1 {
            score: self.found.score,
            files_to_junk: self.found.files_to_junk,
            withheld: self.withheld.clone(),
            layers: self.found.layers.clone(),
            signals: Vec::new(),
            signals_left_out: u32::MAX,
            facts: self.found.facts.clone(),
            withheld_deferral: self.withheld_deferral,
            author_proof: self.author_proof,
            authentication: self.authentication.as_ref().map(|found| AuthenticationV1 {
                mail_host: found.mail_host.to_string(),
                header: found.header.clone(),
                results: found.results.iter().map(From::from).collect(),
            }),
        };
        let taken = in_format(FINDINGS_V1, &record)?.len();
        record.signals.clone_from(&self.found.signals);
        let left_out = fit(
            &mut record.signals,
            SPAM_FINDINGS_RECORD_MAX_BYTES.saturating_sub(taken),
        )?;
        record.signals_left_out = self.found.left_out.saturating_add(left_out);
        in_format(FINDINGS_V1, &record)
    }

    /// The findings of `bytes`. What refused the message is not among them:
    /// the message was accepted.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let record: FindingsV1 = match bytes.split_first() {
            None => return Err(RecordError::Empty),
            Some((&FINDINGS_V1, record)) => decode_payload(record)?,
            Some((&format, _)) => return Err(RecordError::LaterFormat(format)),
        };
        let authentication = record.authentication.map(|found| {
            let mail_host = DomainName::parse(&found.mail_host);
            Ok::<_, RecordError>(Authentication {
                mail_host: mail_host.map_err(|_| RecordError::NoMailHost)?,
                header: found.header,
                results: read_results(found.results),
            })
        });
        Ok(Self {
            found: Found {
                score: record.score,
                signals: record.signals,
                left_out: record.signals_left_out,
                files_to_junk: record.files_to_junk,
                layers: record.layers,
                facts: Facts::new().and(record.facts),
            },
            hard: None,
            refused_file: None,
            defers: false,
            author_proof: record.author_proof,
            results: Vec::new(),
            authentication: authentication.transpose()?,
            withheld: record.withheld,
            withheld_deferral: record.withheld_deferral,
        })
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_types::limits::{
        SPAM_LAYER_NAME_MAX_BYTES, SPAM_LAYERS_MAX, SPAM_SIGNAL_DETAIL_MAX_BYTES,
        SPAM_SIGNAL_NAME_MAX_BYTES, SPAM_SIGNALS_PER_LAYER_MAX,
    };

    use super::*;
    use crate::author::AlignedBy;
    use crate::facts::{Alike, NotLookedAt, PictureWithoutHash, Warning};
    use crate::findings::{AccountReport, Cause, ServerReport};
    use crate::mail::Session;
    use crate::refusal::HardSignal;

    /// One of each field, none with its default value.
    fn sample() -> (ServerFindings, AccountFindings) {
        let mut server = ServerFindings::default();
        let report = ServerReport::new()
            .signal("listed", Score::hundredths(450), Some("192.0.2.7"))
            .refuse(HardSignal::DmarcReject, Some("example.org"))
            .file_to_junk("quarantine", None)
            .tell(
                Facts::new()
                    .picture_hash(&[1, 2, 3])
                    .link_domain("example.net")
                    .token("html-only")
                    .pictures_without_hash(PictureWithoutHash::Faint, 2)
                    .not_looked_at(NotLookedAt::Encoded)
                    .of_text(format!("T1{}", "2D".repeat(35)).parse().expect("a hash")),
            )
            .author_proof(AuthorProof::Aligned(AlignedBy::Dkim))
            .authentication(vec![MethodResult {
                method: "dkim".to_owned(),
                result: "pass".to_owned(),
                properties: vec![("header.d".to_owned(), "example.org".to_owned())],
            }]);
        server.add("senders", Ok(report));
        server.authenticate(&Session {
            mail_host: DomainName::parse("mail.example.org").expect("a name"),
            tls_version: Some("TLSv1.3"),
            sender_check: None,
            client_check: None,
            talked_early: false,
            greylisting: crate::Greylisting::default(),
        });
        server.add("links", Err(Cause::Late));
        server.withheld = Some(Withheld {
            reason: "dmarc-reject".to_owned(),
            is_for_the_score: false,
            is_protected: true,
        });
        server.withheld_deferral = true;
        server.found.left_out = 3;
        let mut account = AccountFindings::default();
        let report = AccountReport::new().signal("learned", Score::hundredths(-125), None);
        let report = report.tell(Facts::new().warning(Warning::NameOfTheReader).alike(Alike {
            shown: "examp1e.org".to_owned(),
            known: "example.org".to_owned(),
        }));
        account.add("words", Ok(report));
        account.standing = Some(Standing::Known(server.author_proof()));
        (server, account)
    }

    fn verdict() -> VerdictRecord {
        let (server, account) = sample();
        let thresholds = Thresholds {
            junk: Score::points(5),
            refusal: Score::points(20),
        };
        VerdictRecord::of(&server, &account, thresholds, Decision::Junk, true)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn from_hex(text: &str) -> Vec<u8> {
        let pairs = text.trim().as_bytes().chunks(2);
        let byte = |pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
        pairs.map(|pair| byte(pair).expect("hex")).collect()
    }

    /// Each layer has its own points, also those of the signals nobody kept.
    #[test]
    fn the_score_can_be_told_without_some_of_the_layers() {
        let verdict = verdict();
        let read = VerdictRecord::from_bytes(&verdict.to_bytes().expect("encoded"));
        let read = read.expect("read");
        assert_eq!(read.score, Score::hundredths(325));
        assert_eq!(read.score_without(&["words"]), Score::hundredths(450));
        assert_eq!(read.score_without(&["senders"]), Score::hundredths(-125));
        assert_eq!(read.score_without(&["nobody"]), read.score);
        assert_eq!(
            read.score_without(&["words", "senders"]),
            read.score_without(&["words"]) + Score::hundredths(-450)
        );
        let long = longest(0);
        let layers = long.found.layers.iter().map(|layer| layer.score);
        assert_eq!(layers.sum::<Score>(), long.score());
        assert!(long.found.left_out > 0);
    }

    /// The messages of an account keep the bytes they were stored with.
    #[test]
    fn the_first_formats_are_read_and_written_as_they_were() {
        let bytes = verdict().to_bytes().expect("encoded");
        assert_eq!(hex(&bytes), VERDICT_FIXTURE);
        let read = VerdictRecord::from_bytes(&from_hex(VERDICT_FIXTURE));
        assert_eq!(read.expect("read"), verdict());

        let (findings, _) = sample();
        let bytes = findings.to_bytes().expect("encoded");
        assert_eq!(hex(&bytes), FINDINGS_FIXTURE);
        let read = ServerFindings::from_bytes(&from_hex(FINDINGS_FIXTURE)).expect("read");
        let mut expected = ServerFindings {
            hard: None,
            ..findings
        };
        sort_by_weight(&mut expected.found.signals);
        assert_eq!(read, expected);
    }

    const VERDICT_FIXTURE: &str = include_str!("../tests/fixtures/verdict.v1.hex").trim_ascii_end();
    const FINDINGS_FIXTURE: &str =
        include_str!("../tests/fixtures/findings.v1.hex").trim_ascii_end();

    /// A signal in every place there is, those that tell the most last.
    fn longest(detail_bytes: usize) -> ServerFindings {
        let name = "l".repeat(SPAM_LAYER_NAME_MAX_BYTES);
        let mut findings = ServerFindings::default();
        let mut points = 0;
        for layer in 0..SPAM_LAYERS_MAX {
            let mut report = ServerReport::new();
            for _ in 0..=SPAM_SIGNALS_PER_LAYER_MAX {
                points += 1;
                report = report.signal(
                    &"n".repeat(SPAM_SIGNAL_NAME_MAX_BYTES),
                    Score::hundredths(points),
                    Some(&"d".repeat(detail_bytes)),
                );
            }
            let report = report.file_to_junk("j", None);
            findings.add(&format!("{layer:02}{}", &name[2..]), Ok(report));
        }
        findings
    }

    fn verdict_of(findings: &ServerFindings) -> VerdictRecord {
        let nothing = AccountFindings::default();
        let thresholds = Thresholds::default();
        VerdictRecord::of(findings, &nothing, thresholds, Decision::Junk, false)
    }

    #[test]
    fn the_longest_record_is_cut_from_its_least_signal_up() {
        let findings = longest(SPAM_SIGNAL_DETAIL_MAX_BYTES);
        let whole = verdict_of(&findings);
        let bytes = whole.to_bytes().expect("encoded");
        let found = findings.to_bytes().expect("encoded");
        for (bytes, most) in [
            (&bytes, SPAM_RECORD_MAX_BYTES),
            (&found, SPAM_FINDINGS_RECORD_MAX_BYTES),
        ] {
            assert!(bytes.len() <= most);
            assert!(bytes.len() > most / 2, "{}", bytes.len());
        }
        let read = VerdictRecord::from_bytes(&bytes).expect("read");
        assert_eq!(read.score, findings.score());
        assert_eq!(read.layers.len(), SPAM_LAYERS_MAX);
        let (kept, left_out) = (read.signals.len(), read.signals_left_out as usize);
        let in_all = SPAM_LAYERS_MAX * (SPAM_SIGNALS_PER_LAYER_MAX + 2);
        assert_eq!(kept + left_out, in_all);
        let points = |signals: &[Signal]| -> Vec<Score> {
            signals.iter().map(|signal| signal.score).collect()
        };
        assert_eq!(points(&read.signals), points(&whole.signals[..kept]));
        assert!(read.signals.iter().all(|signal| signal.detail.is_none()));
        assert!(read.signals[0].is_decisive);
    }

    /// Every signal is there as long as shorter texts are enough for that.
    #[test]
    fn texts_are_cut_before_a_signal_is_left_out() {
        let mut findings = ServerFindings::default();
        for layer in 0..4 {
            let report = (0..20).fold(ServerReport::new(), |report, _| {
                let detail = "d".repeat(SPAM_SIGNAL_DETAIL_MAX_BYTES);
                report.signal("same", Score::ZERO, Some(&detail))
            });
            findings.add(&layer.to_string(), Ok(report));
        }
        let bytes = verdict_of(&findings).to_bytes().expect("encoded");
        let read = VerdictRecord::from_bytes(&bytes).expect("read");
        assert_eq!((read.signals.len(), read.signals_left_out), (80, 0));
        let details = read.signals.iter().map(|signal| signal.detail.as_deref());
        for detail in details {
            assert_eq!(detail.map(str::len), Some(SPAM_SIGNAL_DETAIL_MAX_BYTES / 4));
        }
    }

    /// One that is left out tells less than all that are kept.
    #[test]
    fn the_first_signal_without_room_ends_the_record() {
        let signal = |points, name: &str| Signal {
            layer: "l".to_owned(),
            name: name.to_owned(),
            score: Score::hundredths(points),
            detail: None,
            is_decisive: false,
        };
        let long = "n".repeat(SPAM_SIGNAL_NAME_MAX_BYTES);
        let mut signals = vec![signal(3, "a"), signal(2, &long), signal(1, "b")];
        let left_out = fit(&mut signals, LENGTH_BYTES + 30).expect("encoded");
        assert_eq!((signals, left_out), (vec![signal(3, "a")], 2));
    }

    /// What a later layer decides on is there, however long the rest is.
    #[test]
    fn a_record_has_all_the_facts_whatever_it_leaves_out() {
        let mut findings = longest(SPAM_SIGNAL_DETAIL_MAX_BYTES);
        let facts = (0..2_000).fold(Facts::new(), |facts, number| {
            let text = format!("{number}.example.org");
            let hash = [text.as_bytes(), &[0; 40]].concat();
            facts.picture_hash(&hash).link_domain(&text).token(&text)
        });
        findings.add("facts", Ok(ServerReport::new().tell(facts.clone())));
        let bytes = findings.to_bytes().expect("encoded");
        assert!(bytes.len() <= SPAM_FINDINGS_RECORD_MAX_BYTES);
        let read = ServerFindings::from_bytes(&bytes).expect("read");
        assert!(read.found.left_out > 0);
        assert_eq!(read.facts(), &facts);
        assert_eq!(read.found.layers, findings.found.layers);

        let bytes = verdict_of(&findings).to_bytes().expect("encoded");
        assert!(bytes.len() <= SPAM_RECORD_MAX_BYTES);
        let read = VerdictRecord::from_bytes(&bytes).expect("read");
        assert!(read.signals_left_out > 0);
        assert_eq!(read.facts, facts);
    }

    #[test]
    fn bytes_that_are_no_record_say_which() {
        let bytes = verdict().to_bytes().expect("encoded");
        let refused = |bytes: &[u8]| VerdictRecord::from_bytes(bytes).expect_err("refused");
        assert!(matches!(refused(&[]), RecordError::Empty));
        let later = [&[VERDICT_V1 + 1], &bytes[1..]].concat();
        assert!(matches!(refused(&later), RecordError::LaterFormat(2)));
        let cut = &bytes[..bytes.len() - 1];
        assert!(matches!(refused(cut), RecordError::Damaged(_)));

        let refused = |bytes: &[u8]| ServerFindings::from_bytes(bytes).expect_err("refused");
        assert!(matches!(refused(&[]), RecordError::Empty));
        assert!(matches!(refused(&[9, 0]), RecordError::LaterFormat(9)));
        assert!(matches!(refused(&[FINDINGS_V1]), RecordError::Damaged(_)));
    }
}
