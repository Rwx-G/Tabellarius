//! The layer that goes by the files of a message: what kinds are not taken, and
//! what the hash services know.
//!
//! What a file is comes from [`tabellarius_mime`]: its names, its bytes and its
//! declared type. This layer says what that costs ([`FileClass`]), and it is the
//! whole of what the server does about malware, with the services. No file is
//! opened by its format, decompressed or run.
//!
//! # What leaves this host
//!
//! The digests of the files that may be malware, for the services in use, and
//! only of a message the policy takes. None of a picture, a sound, a film, a
//! text, an appointment, a card, a signature or a message: malware is not sent
//! as one of these, and the digest of a personal file tells who else has it.
//! What is called a text and whose bytes are none is a file of no known kind.

mod class;
mod password;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_mime::{
    Bodies, BodyError, Content, Disposition, Examined, FileKind, Format, Message, Part, Source,
    TransferEncoding, examine, extension, extension_of_type,
};
use tokio::time::timeout;

use crate::compute::{Budget, Compute, Stopped, now};
use crate::findings::{Cause, ServerFindings, ServerReport};
use crate::layer::ServerLayer;
use crate::mail::Mail;
use crate::pictures::{opened_bytes, reads_as_text};
use crate::refusal::HardSignal;
use crate::reputation::{Confidence, FileDigest, FileHasher, Reputation, Subjects};
use crate::score::Score;

pub use class::{DangerousFile, FileClass, FilePolicy, FileRule, SCORED_INSTEAD};

/// What a message gets of which not all was read: nobody knows what files the
/// rest has.
const NOT_WHOLE: Score = Score::points(4);
const NOT_WHOLE_NAME: &str = "message-not-whole";

/// What a message with a locked archive gets when it gives the password too.
const PASSWORD_GIVEN: Score = Score::points(2);

/// What a file gets that a service lists and is not sure of.
const LISTED: Score = Score::points(5);

/// What of its time the layer keeps to tell what it has, whatever the services
/// do.
const TIME_TO_ANSWER: Duration = Duration::from_millis(250);

/// The server layer of the files.
pub struct Files {
    policy: Box<dyn Fn() -> FilePolicy + Send + Sync>,
    services: Arc<Reputation>,
}

impl Files {
    /// The most points of one sign that the files of honest mail have as well.
    pub(crate) const MOST_OF_ONE_HONEST_FILE: Score = {
        let of_file = DangerousFile::MOST_OF_HONEST_MAIL;
        if of_file.in_hundredths() > NOT_WHOLE.in_hundredths() {
            of_file
        } else {
            NOT_WHOLE
        }
    };

    /// The points `findings` have for files honest mail has as well: not those of a
    /// script or of macros a file is sent for, of a service that lists a file, nor of a
    /// password that is given beside what it opens.
    pub(crate) fn of_honest_files(findings: &ServerFindings) -> Score {
        let classes = FileClass::ALL.iter();
        let classes = classes.filter(|class| class.is_of_honest_mail());
        let names: Vec<_> = classes
            .map(|class| class.name())
            .chain([NOT_WHOLE_NAME])
            .collect();
        let signals = findings.signals().iter();
        let ordinary =
            signals.filter(|signal| signal.layer == Self::NAME && names.contains(&&*signal.name));
        ordinary.map(|signal| signal.score).sum()
    }

    /// The layer that goes by `policy`, read for each message, and by what
    /// `services` know of the files it does not refuse.
    pub fn new(
        policy: impl Fn() -> FilePolicy + Send + Sync + 'static,
        services: Arc<Reputation>,
    ) -> Self {
        Self {
            policy: Box::new(policy),
            services,
        }
    }

    /// What the services say of the files with these `digests`, added to
    /// `report`; and whether they were asked about all of them.
    async fn ask(
        &self,
        report: ServerReport,
        digests: &[FileDigest],
        compute: &Compute,
    ) -> (ServerReport, bool) {
        if digests.is_empty() {
            return (report, true);
        }
        let left = compute.until().saturating_duration_since(now());
        let subjects = Subjects {
            files: digests,
            ..Subjects::default()
        };
        let side_panic = compute.side_panic();
        let asked = self.services.ask_until(subjects, None, side_panic);
        // What the policy found does not wait for them.
        let Ok(said) = timeout(left.saturating_sub(TIME_TO_ANSWER), asked).await else {
            return (report, true);
        };
        let answers = said.files.each.iter().flat_map(|(digest, answers)| {
            answers.iter().filter_map(move |answer| {
                let sure = answer.opinion.against()?;
                Some((sure, listing(answer.service.name(), digest)))
            })
        });
        let mut answers: Vec<_> = answers.collect();
        answers.sort_by_key(|(sure, _)| std::cmp::Reverse(*sure));
        let report = match answers.first() {
            Some((Confidence::High, listing)) => {
                report.refuse(HardSignal::MaliciousHash, Some(listing))
            }
            Some((Confidence::Low, listing)) => report.signal("listed-file", LISTED, Some(listing)),
            None => report,
        };
        (report, said.files.left_out == 0)
    }
}

/// `service` and the digest, for who wants to look it up.
fn listing(service: &str, digest: &FileDigest) -> String {
    let mut listing = format!("{service} ");
    for byte in digest.as_bytes() {
        // A text takes all that is written to it.
        let _ = write!(listing, "{byte:02x}");
    }
    listing
}

/// Whether `part` of `message` is a text its reader sees as a part of the
/// message, and no file, by each of the types it declares: that of a message in
/// this one too. Some programs name the texts of which one is shown.
fn is_text_of_a_message(message: &Message, part: &Part) -> bool {
    let is_attached = matches!(
        part.disposition,
        Some(Disposition::Attachment | Disposition::Other(_))
    );
    let holder = part.parent.map(|parent| &message.parts[parent]);
    let is_one_of_several = holder.is_some_and(|holder| {
        holder.media_type == "multipart" && holder.media_subtype == "alternative"
    });
    let names = &part.file_names;
    let ends = names.ends.iter().chain(&names.cut_ends);
    (part.file_name.is_none() || is_one_of_several)
        && !is_attached
        && part.media_type == "text"
        && matches!(part.media_subtype.as_str(), "plain" | "html")
        && kinds(ends.chain(&names.declared))
            .all(|kind| matches!(kind, FileKind::Text | FileKind::Page))
}

/// The ends that say what `part` is before its bytes do: those of its names, and
/// those of its declared types when no name has one. A reader opens a file by
/// its name, and many senders declare a wrong type.
fn ends(part: &Part) -> Vec<&'static str> {
    let names = &part.file_names;
    // The end of an address is no end of a name.
    let is_said = kinds(&names.ends).any(|kind| kind != FileKind::OldProgram);
    let declared = names.declared.iter().filter(|_| !is_said);
    names.ends.iter().chain(declared).copied().collect()
}

fn kind_of(end: &str) -> Option<FileKind> {
    FileKind::of_extension(end)
}

fn kinds<'a>(ends: impl IntoIterator<Item = &'a &'static str>) -> impl Iterator<Item = FileKind> {
    ends.into_iter().filter_map(|end| kind_of(end))
}

/// Whether a browser may open `part` as a drawing: it goes by the type as often
/// as by the name.
fn is_drawing(part: &Part) -> bool {
    let names = &part.file_names;
    kinds(names.ends.iter().chain(&names.declared)).any(|kind| kind == FileKind::Drawing)
}

/// What stands against one file, by `class_of` the kind each of `ends` says.
fn by_ends<'a>(
    ends: impl IntoIterator<Item = &'a &'static str>,
    is_in_archive: bool,
    class_of: impl Fn(FileKind) -> Option<FileClass>,
) -> impl Iterator<Item = DangerousFile> {
    ends.into_iter().filter_map(move |end| {
        Some(DangerousFile {
            class: class_of(kind_of(end)?)?,
            extension: Some(end),
            is_in_archive,
        })
    })
}

/// What the types `part` declares say against it, when no name says it. A type is
/// what the sender's program made of the name, so it says all of a file whose
/// name has no end. Of one with an end nobody knows here, as `plan.dwg`, it is
/// often wrong, and never refuses. An address and an old program end alike: the
/// bytes tell them apart.
fn against_types(part: &Part) -> impl Iterator<Item = DangerousFile> {
    let has_end = part
        .file_name
        .as_ref()
        .is_some_and(|name| extension(name.as_text()).is_some());
    let is_said = !part.file_names.ends.is_empty();
    let declared = part.file_names.declared.iter().filter(move |_| !is_said);
    let classes = kinds(declared).filter_map(DangerousFile::attached_class);
    classes.map(move |class| DangerousFile {
        class: match class {
            FileClass::Unread => class,
            _ if has_end => FileClass::UnclearName,
            _ => class,
        },
        extension: None,
        is_in_archive: false,
    })
}

/// What the names of `part` of `message`, or its types without one that says it,
/// say against it. A message or several parts may have a name too, and be saved
/// by it.
fn against_names(message: &Message, part: &Part) -> Vec<DangerousFile> {
    if is_text_of_a_message(message, part) {
        return Vec::new();
    }
    let is_leaf = part.content == Content::Leaf;
    let class_of = |kind| match kind {
        // Its parts are read.
        FileKind::Message if !is_leaf => None,
        kind => DangerousFile::attached_class(kind),
    };
    let attached = by_ends(&part.file_names.ends, false, class_of);
    let compressed = &part.file_names.compressed;
    let compressed = by_ends(compressed, true, DangerousFile::archived_class);
    let by_names = attached.chain(compressed);
    by_names.chain(against_types(part)).collect()
}

/// What the names of `part` say against it to a reader that cuts them.
fn against_cut_names(part: &Part) -> impl Iterator<Item = DangerousFile> {
    let class_of = |kind| {
        DangerousFile::attached_class(kind)
            .filter(|class| *class != FileClass::Unread)
            .map(|_| FileClass::UnclearName)
    };
    by_ends(&part.file_names.cut_ends, false, class_of)
}

/// What stands against `part` of `message`, which holds others, by its name
/// alone.
fn against_holder(message: &Message, part: &Part) -> Vec<DangerousFile> {
    let mut against = against_names(message, part);
    against.extend(against_cut_names(part));
    if part.repeated {
        against.push(DangerousFile {
            class: FileClass::OddName,
            extension: None,
            is_in_archive: false,
        });
    }
    against
}

/// Whether a file of the kind `declared` is often sent as one of the kind
/// `named`.
fn agree(declared: FileKind, named: FileKind) -> bool {
    use FileKind::{
        Archive, Document, Drawing, MacroDocument, OldProgram, Page, Picture, Program, RichText,
        Script, Text,
    };
    declared == named
        // Any of these is a text, an archive or a document for who knows no more.
        || matches!(declared, Text)
        || matches!(
            (declared, named),
            (Archive, Document | MacroDocument | Program | Drawing)
                | (Document, MacroDocument | RichText | Text)
                | (RichText, Document)
                | (Page, Text | Drawing)
                | (Picture, Drawing)
                | (Script, Text)
                | (Program, OldProgram)
        )
}

/// Whether the name of `part` is not what its bytes or its type are, or is
/// written to deceive.
fn has_odd_name(part: &Part, format: Option<Format>) -> bool {
    // Readers do not take the same of two headers.
    if part.repeated {
        return true;
    }
    let Some(name) = &part.file_name else {
        return false;
    };
    // What stands where a character was that turns the text or shows nothing.
    if name.as_text().contains(char::REPLACEMENT_CHARACTER) {
        return true;
    }
    let named = kinds(&part.file_names.ends);
    // The end of an address is no end of a name.
    let named: Vec<_> = named.filter(|kind| *kind != FileKind::OldProgram).collect();
    if named.is_empty() {
        return false;
    }
    let of_type = extension_of_type(&part.media_type, &part.media_subtype).and_then(kind_of);
    format.is_some_and(|format| !named.iter().any(|kind| format.is_usual_for(*kind)))
        || of_type.is_some_and(|declared| !named.iter().any(|kind| agree(declared, *kind)))
}

/// What stands against `part` of `message`, whose bytes say `found`; nothing when
/// they could not be read.
fn against(message: &Message, part: &Part, found: Option<&Examined>) -> Vec<DangerousFile> {
    let ends = ends(part);
    // The sender of a refused file looks for one that ends so.
    let first = part.file_names.ends.first().copied();
    let attached = |class| DangerousFile {
        class,
        extension: first,
        is_in_archive: false,
    };
    let is_text = is_text_of_a_message(message, part);
    let is_program = found
        .and_then(|found| found.format)
        .is_some_and(|format| format.kind() == FileKind::Program);
    // What such an encoding hides is not what was read.
    let (is_encoded, has_a_file) = match &part.encoding {
        // It holds a file by its name, and mail programs open it.
        TransferEncoding::Other(name) => (true, name.to_ascii_lowercase().contains("uue")),
        _ => (false, false),
    };
    if is_text {
        return [
            (is_program, FileClass::Program),
            (has_a_file, FileClass::Unread),
            (part.repeated, FileClass::OddName),
        ]
        .into_iter()
        .filter(|(is_so, _)| *is_so)
        .map(|(_, class)| attached(class))
        .collect();
    }
    let mut against = against_names(message, part);
    let format = found.and_then(|found| found.format);
    if has_odd_name(part, format) {
        against.push(attached(FileClass::OddName));
    }
    let Some(found) = found.filter(|_| !is_encoded) else {
        against.push(attached(FileClass::Unread));
        return against;
    };
    let is_partial = part.media_type == "message" && part.media_subtype == "partial";
    if is_partial {
        against.push(attached(FileClass::Unread));
    }
    // The type says little beside a name: the bytes say more.
    let named: Vec<FileKind> = match &part.file_name {
        Some(_) => kinds(&part.file_names.ends).collect(),
        None => kinds(&ends).collect(),
    };
    let is_named = |kinds: &[FileKind]| named.iter().any(|kind| kinds.contains(kind));
    // Of a name that readers cut otherwise, the bytes say which end is meant.
    let is_as_named =
        format.is_some_and(|format| named.iter().any(|kind| format.is_usual_for(*kind)));
    if !is_as_named {
        against.extend(against_cut_names(part));
    }
    let is_only_a_text = !named.is_empty() && named.iter().all(|kind| *kind == FileKind::Text);
    let by_bytes = match format {
        _ if is_program => Some(FileClass::Program),
        Some(Format::Notebook) => Some(FileClass::Risky),
        // By another name it is opened as something else.
        Some(Format::Html) if named.is_empty() => Some(FileClass::ActivePage),
        Some(Format::Rtf) if found.is_active => Some(FileClass::Risky),
        _ if found.is_active && (is_drawing(part) || !is_only_a_text) => {
            Some(FileClass::ActivePage)
        }
        _ => None,
    };
    against.extend(by_bytes.map(attached));
    // What a project or a folder of documents has among its files is not what
    // one opens first.
    let among_others = |class| match class {
        FileClass::Script if found.is_project => FileClass::Risky,
        FileClass::Macros if found.has_several_files => FileClass::Risky,
        class => class,
    };
    let is_document = is_named(&[FileKind::Document, FileKind::MacroDocument]);
    if found.has_macros {
        let is_one = matches!(format, Some(Format::Compound | Format::FlatDocument));
        let is_archive = !is_document && !found.is_office_zip && !is_one;
        let class = FileClass::Macros;
        against.push(DangerousFile {
            is_in_archive: is_archive,
            ..attached(if is_archive {
                among_others(class)
            } else {
                class
            })
        });
    }
    if found.is_locked {
        against.push(attached(FileClass::Locked));
    }
    if found.is_unread {
        against.push(attached(FileClass::Unread));
    }
    // The pages, scripts and drawings of a book or a document are its own: what
    // opens it by its name shows no list of them. A sheet with macros in one is
    // opened from it.
    let is_one_document = !named.is_empty()
        && named
            .iter()
            .all(|kind| matches!(kind, FileKind::Document | FileKind::MacroDocument));
    let class_of = |kind| match DangerousFile::archived_class(kind)? {
        class if !is_one_document => Some(among_others(class)),
        FileClass::Program => Some(FileClass::Program),
        FileClass::Macros => Some(FileClass::Risky),
        _ => None,
    };
    // Python writes the compiled ones beside its sources.
    let has_sources = found.names.contains("py");
    let names = found.names.iter();
    let names = names.filter(|end| !(has_sources && matches!(**end, "pyc" | "pyo")));
    against.extend(by_ends(names, true, class_of));
    let formats = found.formats.iter().filter_map(|format| {
        let kind = format.kind();
        let class = match kind {
            FileKind::Program | FileKind::Shortcut => DangerousFile::archived_class(kind)?,
            // A document is an archive too, and its name says it.
            _ => return None,
        };
        Some(DangerousFile {
            class,
            extension: None,
            is_in_archive: true,
        })
    });
    against.extend(formats);
    against
}

/// The place of a file among those the services are asked about, for they are
/// asked about few: the most dangerous first. None when they never are.
fn turn(message: &Message, part: &Part, found: &Examined, reads_as_text: bool) -> Option<u8> {
    /// Those nobody sends malware as, or that say too much of somebody.
    const fn turn_of(kind: FileKind) -> Option<u8> {
        Some(match kind {
            FileKind::Program | FileKind::OldProgram => 0,
            FileKind::Script | FileKind::ProjectScript => 1,
            FileKind::MacroDocument => 2,
            FileKind::Document | FileKind::RichText => 3,
            FileKind::Pdf => 4,
            FileKind::Archive | FileKind::OutlookFiles => 5,
            FileKind::Page | FileKind::Drawing => 6,
            FileKind::Shortcut => 7,
            FileKind::Picture
            | FileKind::Media
            | FileKind::Text
            | FileKind::Calendar
            | FileKind::Contact
            | FileKind::Signature
            | FileKind::Message => return None,
        })
    }
    const UNKNOWN: u8 = 8;
    if is_text_of_a_message(message, part) {
        return None;
    }
    let mut named: Vec<FileKind> = kinds(&ends(part)).collect();
    if let Some(format) = found.format {
        let kind = format.kind();
        let of_bytes = turn_of(kind)?;
        // A zip is what its name says it is.
        named.retain(|named| format.is_usual_for(*named));
        let of_name = named.into_iter().filter_map(turn_of).min();
        let of_macros = found.has_macros.then_some(2);
        return Some(
            of_name
                .unwrap_or(of_bytes)
                .min(of_macros.unwrap_or(UNKNOWN)),
        );
    }
    // Anything can be declared a text, or named one: the bytes have to be one.
    let may_be_a_text = named.iter().all(|kind| *kind == FileKind::Text);
    let is_unknown = may_be_a_text && !reads_as_text;
    let turn = named.into_iter().filter_map(turn_of).min();
    turn.or(is_unknown.then_some(UNKNOWN))
}

/// Whether what starts with `start` may be a text of units of two bytes: it says
/// so, or each unit is a letter of the first 256.
fn reads_as_wide_text(start: &[u8]) -> bool {
    /// As far as the start of a file is looked at.
    const LOOKED_AT: usize = 512;
    let units = |unit: fn([u8; 2]) -> u16| {
        let (pairs, _) = start.as_chunks();
        pairs
            .iter()
            .take(LOOKED_AT / 2)
            .map(move |pair| unit(*pair))
    };
    [u16::from_le_bytes, u16::from_be_bytes]
        .into_iter()
        .any(|unit| {
            let mut units = units(unit).peekable();
            let is_marked = units.next_if_eq(&0xfeff).is_some();
            let mut is_empty = true;
            let is_text = units.all(|unit| {
                is_empty = false;
                let is_control = unit < 0x20 && !matches!(unit, 0x09..=0x0d);
                !is_control && (is_marked || unit < 0x100)
            });
            is_text && !is_empty
        })
}

/// What the files of a message are.
#[derive(Debug, Default, PartialEq, Eq)]
struct Looked {
    against: Vec<DangerousFile>,
    /// The parts to ask about, those that matter the most first.
    to_ask: Vec<usize>,
}

/// Looks at each file of `mail`: those in a message that is encoded only when it
/// `may_open` them, for they take memory.
fn look_at_each(mail: &Mail, may_open: bool, budget: &Budget) -> Result<Looked, Stopped> {
    let goes_on = || budget.step().is_ok();
    let message = mail.message();
    let mut bodies = Bodies::new(message, mail.bytes());
    let mut looked = Looked::default();
    let mut to_ask = BTreeSet::new();
    for (place, part) in message.parts.iter().enumerate() {
        budget.step()?;
        if part.content != Content::Leaf {
            looked.against.extend(against_holder(message, part));
            continue;
        }
        let is_there = may_open || part.source == Source::Message;
        let mut file = match is_there.then(|| bodies.file(place, &goes_on)) {
            Some(Ok(file)) => file,
            Some(Err(BodyError::Stopped)) => return Err(Stopped),
            Some(Err(BodyError::NoSuchPart | BodyError::OverBudget)) | None => {
                looked.against.extend(against(message, part, None));
                continue;
            }
        };
        let named = ends(part);
        let named: Vec<&str> = named
            .iter()
            .chain(&part.file_names.compressed)
            .copied()
            .chain(is_drawing(part).then_some("svg"))
            .collect();
        let found = examine(&mut file, &named).map_err(|_| Stopped)?;
        let is_text = match file.at(0) {
            Ok(start) => reads_as_text(start) || reads_as_wide_text(start),
            Err(tabellarius_mime::Unread::Stopped) => return Err(Stopped),
            Err(tabellarius_mime::Unread::TooLong) => false,
        };
        looked.against.extend(against(message, part, Some(&found)));
        to_ask.extend(turn(message, part, &found, is_text).map(|turn| (turn, place)));
    }
    looked.to_ask = to_ask.into_iter().map(|(_, place)| place).collect();
    Ok(looked)
}

/// The digests of the files of `mail` in `parts`, in their order. An empty file
/// has none, nor one that costs more to read than its size allows.
fn digests(mail: &Mail, parts: &[usize], budget: &Budget) -> Result<Vec<FileDigest>, Stopped> {
    let goes_on = || budget.step().is_ok();
    let mut bodies = Bodies::new(mail.message(), mail.bytes());
    let mut digests = Vec::new();
    for &part in parts {
        budget.step()?;
        let mut file = match bodies.file(part, &goes_on) {
            Ok(file) => file,
            Err(BodyError::Stopped) => return Err(Stopped),
            Err(BodyError::NoSuchPart | BodyError::OverBudget) => continue,
        };
        let mut hasher = FileHasher::default();
        match file.each_piece(|piece| hasher.update(piece)) {
            Ok(()) => digests.extend(hasher.finish()),
            Err(tabellarius_mime::Unread::Stopped) => return Err(Stopped),
            Err(tabellarius_mime::Unread::TooLong) => {}
        }
    }
    Ok(digests)
}

/// Adds what the files in `against` cost: what weighs the most. The other classes
/// are named and add nothing, for two doubts about honest files are no more than
/// one: a web site with a folder called `example.com` is in no way a program.
fn scored(report: ServerReport, against: &[DangerousFile]) -> ServerReport {
    // The first of those that cost the most.
    let worst = |files: &mut dyn DoubleEndedIterator<Item = DangerousFile>| {
        files.rev().max_by_key(|file| file.score())
    };
    let of_classes = FileClass::ALL.iter().filter_map(|class| {
        let mut of_class = against.iter().copied().filter(|file| file.class == *class);
        worst(&mut of_class)
    });
    let of_classes: Vec<_> = of_classes.collect();
    let counted = worst(&mut of_classes.iter().copied());
    of_classes.iter().fold(report, |report, file| {
        let is_counted = counted.is_some_and(|counted| counted.class == file.class);
        let score = if is_counted {
            file.score()
        } else {
            Score::ZERO
        };
        report.signal(file.class.name(), score, Some(&file.to_string()))
    })
}

impl ServerLayer for Files {
    const NAME: &'static str = "files";

    /// Whoever makes it late, or fail, would have a program taken.
    const MUST_JUDGE: bool = true;

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _earlier: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let policy = (self.policy)();
        let message = mail.message();
        let mut report = ServerReport::new();
        // Before anything is read: nothing its bytes say takes it back.
        let parts = message.parts.iter();
        let mut named = parts.flat_map(|part| against_names(message, part));
        if let Some(file) = named.find(|file| file.is_refused(policy)) {
            return Ok(report.refuse_file(file));
        }
        if !message.is_whole() {
            report = report.signal(NOT_WHOLE_NAME, NOT_WHOLE, None);
        }
        let opened = opened_bytes(message);
        let memory = (opened > 0).then(|| compute.borrow(opened));
        let may_open = !matches!(memory, Some(None));
        let memory = Arc::new(memory);
        let (held, work) = (Arc::clone(&memory), Arc::clone(mail));
        let looked = compute.run(move |budget| {
            let _held = &held;
            look_at_each(&work, may_open, budget)
        });
        let Looked {
            mut against,
            to_ask,
        } = looked.await?;
        if let Some(file) = against.iter().find(|file| file.is_refused(policy)) {
            return Ok(report.refuse_file(*file));
        }
        let is_locked = against.iter().any(|file| file.class == FileClass::Locked);
        if is_locked
            // Without the text there is nothing to add: the layer goes on.
            && let Ok(content) = mail.content(compute).await
            && password::is_given(&content.text)
        {
            report = report.signal("password-given", PASSWORD_GIVEN, None);
        }
        let digests = if to_ask.is_empty() || !self.services.tells_of_files() {
            Vec::new()
        } else {
            let (held, work) = (Arc::clone(&memory), Arc::clone(mail));
            let digests = compute.run(move |budget| {
                let _held = &held;
                digests(&work, &to_ask, budget)
            });
            digests.await?
        };
        // Nothing is held while the services answer.
        drop(memory);
        let (report, is_all) = self.ask(report, &digests, compute).await;
        if !is_all {
            against.push(DangerousFile {
                class: FileClass::Unread,
                extension: None,
                is_in_archive: false,
            });
        }
        Ok(scored(report, &against))
    }
}
