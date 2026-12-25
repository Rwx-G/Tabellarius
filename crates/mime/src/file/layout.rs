//! How the files of an archive stand to each other: whether a script among them
//! is a part of a project, or what the reader is to open.

use std::collections::BTreeSet;

use super::kinds::{FileKind, compressed_extension, held_extension};

/// So many files beside a script or a document with macros, and it is no longer
/// what an archive is sent for: one that is comes alone or with a decoy or two.
const SEVERAL: usize = 5;

/// So many are enough with a file that only a project has, itself counted: a
/// page, its style and its script are a whole web site.
const WITH_A_MARK: usize = 2;

/// Files by which the tools of a project find it, and the first page of a site.
const MARKS: &[&str] = &[
    "package.json",
    "tsconfig.json",
    "deno.json",
    "composer.json",
    "manifest.json",
    "pyproject.toml",
    "setup.py",
    "requirements.txt",
    "manage.py",
    "cargo.toml",
    "go.mod",
    "gemfile",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "cmakelists.txt",
    "makefile",
    "dockerfile",
    ".gitignore",
    "index.html",
    "index.htm",
    "index.php",
];

/// The same, by their ends.
const MARK_ENDS: &[&str] = &[".sln", ".csproj", ".vbproj", ".vcxproj"];

/// What is known of the places of the files, as their names are read. A place is
/// how many folders a file is in.
#[derive(Default)]
pub(super) struct Layout {
    /// The folder that has all of them.
    common: Option<Vec<String>>,
    /// The files that are nothing to run, up to [`SEVERAL`].
    ordinary: BTreeSet<String>,
    /// The place of the script nearest to the top.
    script: Option<usize>,
    /// The place of the mark nearest to the top.
    mark: Option<usize>,
}

impl Layout {
    /// Takes the `path` of a file, in lower case and with `/` between folders.
    pub(super) fn take(&mut self, path: &str) {
        let mut folders: Vec<&str> = path
            .split('/')
            .filter(|part| !matches!(*part, "" | "."))
            .collect();
        let Some(name) = folders.pop() else {
            return;
        };
        // What macOS adds to the archives it makes.
        if folders.first() == Some(&"__macosx") || name == ".ds_store" {
            return;
        }
        match &mut self.common {
            Some(common) => {
                let same = common.iter().zip(&folders).take_while(|(a, b)| a == b);
                let same = same.count();
                common.truncate(same);
            }
            None => self.common = Some(folders.iter().map(ToString::to_string).collect()),
        }
        let place = folders.len();
        let nearest = |found: Option<usize>| Some(found.map_or(place, |found| found.min(place)));
        let kinds = [held_extension(name), compressed_extension(name)];
        let kinds = kinds
            .into_iter()
            .flatten()
            .filter_map(FileKind::of_extension);
        let mut is_ordinary = true;
        for kind in kinds {
            if kind == FileKind::Script {
                self.script = nearest(self.script);
            }
            is_ordinary &= !matches!(
                kind,
                FileKind::Program
                    | FileKind::OldProgram
                    | FileKind::Script
                    | FileKind::ProjectScript
                    | FileKind::MacroDocument
                    | FileKind::Shortcut
                    | FileKind::Archive
            );
        }
        if !is_ordinary {
            return;
        }
        if MARKS.contains(&name) || MARK_ENDS.iter().any(|end| name.ends_with(end)) {
            self.mark = nearest(self.mark);
        }
        // An archive may name a file twice.
        if self.ordinary.len() < SEVERAL {
            self.ordinary.insert(path.to_owned());
        }
    }

    pub(super) fn has_several_files(&self) -> bool {
        self.ordinary.len() >= SEVERAL
    }

    /// Whether the scripts are parts of a project: a mark is above them or beside
    /// them, or they are in a folder and other files are there to be seen first.
    pub(super) fn is_project(&self) -> bool {
        let (Some(script), Some(common)) = (self.script, &self.common) else {
            return false;
        };
        let has_mark = self.mark.is_some_and(|mark| mark <= script);
        has_mark && self.ordinary.len() >= WITH_A_MARK
            || script > common.len() && self.has_several_files()
    }
}
