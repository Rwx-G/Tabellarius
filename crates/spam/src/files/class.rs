//! What a file of a message is taken for, and what that costs the message.

use std::fmt;

use tabellarius_mime::FileKind;

use crate::score::Score;

/// Declares [`FileClass`] with the list of its values, which cannot miss one.
macro_rules! classes {
    ($($(#[$about:meta])* $class:ident = $name:literal, $words:literal,)*) => {
        /// Why a file of a message counts against it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum FileClass {
            $($(#[$about])* $class,)*
        }

        impl FileClass {
            /// Every one of them, those that weigh the most first.
            pub const ALL: &[Self] = &[$(Self::$class,)*];

            /// The name of its signal, which never changes.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$class => $name,)*
                }
            }

            /// What it is, in the words the sender of a refused message reads.
            pub const fn words(self) -> &'static str {
                match self {
                    $(Self::$class => $words,)*
                }
            }
        }
    };
}

classes! {
    /// It runs, installs or mounts when it is opened.
    Program = "program", "a program",
    /// A program that is a text.
    Script = "script", "a script",
    /// A document or a database with macros.
    Macros = "macros", "a document with macros",
    /// A page, or a drawing with a script in it.
    ActivePage = "active-page", "a web page",
    /// It leads elsewhere, or holds another file to open.
    Risky = "risky-file", "a file that holds, opens or runs others",
    /// Some of it is encrypted, so nobody but its reader sees what it is.
    Locked = "locked-file", "a file with a password",
    /// It may be one of those above: its name has not the quotes it needs, and
    /// who cuts it takes the file for one, it ends as an old program and as an
    /// address do, or its type alone says it, beside a name that ends otherwise.
    UnclearName = "unclear-file-name", "a file some programs take for another kind",
    /// Not all of it was read. This is no word on what it is.
    Unread = "unread-file", "a file that cannot be read",
    /// It is not what its name or its type says, or its name deceives.
    OddName = "odd-file-name", "a file that is not what its name says",
}

impl FileClass {
    /// Whether honest mail has such files too. A program, or a script or macros that
    /// are what a file is sent for, are not among them.
    pub(super) const fn is_of_honest_mail(self) -> bool {
        match self {
            Self::Program | Self::Script | Self::Macros => false,
            Self::ActivePage
            | Self::Risky
            | Self::Locked
            | Self::UnclearName
            | Self::Unread
            | Self::OddName => true,
        }
    }
}

/// What is done with a message that has a program, or a document with macros.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileRule {
    /// It is refused.
    #[default]
    Refuse,
    /// It gets [`SCORED_INSTEAD`]: Junk, but for whom the account knows.
    Score,
}

impl FileRule {
    /// Each of them.
    pub const ALL: [Self; 2] = [Self::Refuse, Self::Score];

    /// Its name in the settings.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::Score => "score",
        }
    }

    /// The rule named `name`.
    ///
    /// ```
    /// use tabellarius_spam::FileRule;
    ///
    /// assert_eq!(FileRule::from_name("score"), Some(FileRule::Score));
    /// assert_eq!(FileRule::from_name("allow"), None);
    /// ```
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.name() == name)
    }
}

/// What a file gets that would be refused under [`FileRule::Refuse`].
pub const SCORED_INSTEAD: Score = Score::points(8);

/// What the Operator wants of the files that are refused at first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilePolicy {
    /// Of programs, and of the scripts that are attached as they are.
    pub programs: FileRule,
    /// Of documents with macros that are attached as they are.
    pub macros: FileRule,
}

/// A file that counts against a message.
///
/// It has nothing the sender wrote: the end of its name is one of the table of
/// [`FileKind`], or is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DangerousFile {
    /// Why.
    pub class: FileClass,
    /// The end of its name.
    pub extension: Option<&'static str>,
    /// Whether it is in an archive, which it was not taken out of.
    pub is_in_archive: bool,
}

/// `a program (.exe), in an archive`.
impl fmt::Display for DangerousFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.class.words())?;
        if let Some(extension) = self.extension {
            write!(formatter, " (.{extension})")?;
        }
        formatter.write_str(if self.is_in_archive {
            ", in an archive"
        } else {
            ", attached"
        })
    }
}

impl DangerousFile {
    /// Whether `policy` refuses the message for it.
    pub fn is_refused(self, policy: FilePolicy) -> bool {
        let rule = match self.class {
            FileClass::Program => policy.programs,
            FileClass::Script if !self.is_in_archive => policy.programs,
            FileClass::Macros if !self.is_in_archive => policy.macros,
            _ => return false,
        };
        rule == FileRule::Refuse
    }

    /// What it adds to the score of a message that is not refused for it.
    pub const fn score(self) -> Score {
        match self.class {
            FileClass::Program => SCORED_INSTEAD,
            // Those that are what the archive is sent for: Junk.
            FileClass::Script | FileClass::Macros if self.is_in_archive => Score::points(6),
            FileClass::Script | FileClass::Macros => SCORED_INSTEAD,
            FileClass::ActivePage
            | FileClass::Risky
            | FileClass::Locked
            | FileClass::UnclearName => Score::points(4),
            FileClass::Unread => Score::points(2),
            FileClass::OddName => Score::points(1),
        }
    }

    /// The most points of a file that honest mail has as well.
    pub(super) const MOST_OF_HONEST_MAIL: Score = {
        let (mut most, mut at) = (0, 0);
        while at < FileClass::ALL.len() {
            let file = Self {
                class: FileClass::ALL[at],
                extension: None,
                is_in_archive: false,
            };
            let points = file.score().in_hundredths();
            if file.class.is_of_honest_mail() && points > most {
                most = points;
            }
            at += 1;
        }
        Score::hundredths(most)
    };

    /// What a file that is attached is, when its name says `kind`.
    pub(super) const fn attached_class(kind: FileKind) -> Option<FileClass> {
        match kind {
            FileKind::Program => Some(FileClass::Program),
            FileKind::Script | FileKind::ProjectScript => Some(FileClass::Script),
            FileKind::MacroDocument => Some(FileClass::Macros),
            FileKind::Page => Some(FileClass::ActivePage),
            FileKind::Shortcut => Some(FileClass::Risky),
            // Its parts were not read: it did not say that it is a message.
            FileKind::Message => Some(FileClass::Unread),
            // The bytes say it, or nobody opens it.
            FileKind::OldProgram
            | FileKind::Drawing
            | FileKind::RichText
            | FileKind::Document
            | FileKind::Pdf
            | FileKind::Archive
            | FileKind::OutlookFiles
            | FileKind::Picture
            | FileKind::Media
            | FileKind::Text
            | FileKind::Calendar
            | FileKind::Contact
            | FileKind::Signature => None,
        }
    }

    /// The same, of a file in an archive, of which the name is all there is.
    pub(super) const fn archived_class(kind: FileKind) -> Option<FileClass> {
        match kind {
            // `format.com` or `example.com`: nothing here tells one from the other.
            FileKind::OldProgram => Some(FileClass::UnclearName),
            FileKind::Archive => Some(FileClass::Unread),
            // The project of a pupil has them too.
            FileKind::ProjectScript => Some(FileClass::Risky),
            // As closed as any other document.
            FileKind::Message => None,
            kind => Self::attached_class(kind),
        }
    }
}
