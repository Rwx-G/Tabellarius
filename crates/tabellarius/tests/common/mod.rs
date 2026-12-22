//! Helpers shared by the policy tests of this directory.

use std::path::{Path, PathBuf};

pub const SPINE: &str =
    "docs/prd/architecture/architecture-tabellarius-2026-12-06/ARCHITECTURE-SPINE.md";

pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/tabellarius sits two levels under the workspace root")
        .to_path_buf()
}

pub fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

pub fn spine_text() -> String {
    read(&workspace_root().join(SPINE))
}

/// The backticked spans of a Markdown cell or sentence, in order.
pub fn backticked(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[track_caller]
pub fn assert_names(problems: &[String], expected: &str) {
    assert!(
        problems.iter().any(|problem| problem.contains(expected)),
        "no problem names `{expected}`; got {problems:#?}"
    );
}

/// A fresh, empty directory for one test, removed when dropped.
pub struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Best effort: a directory left behind only takes space.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A scratch directory under `CARGO_TARGET_TMPDIR`, which every run sharing
/// the target directory shares: its name carries this process's id and a
/// random suffix, so two runs at once never meet.
pub fn scratch_dir(name: &str) -> Scratch {
    use std::hash::{BuildHasher, RandomState};
    let suffix = RandomState::new().hash_one(name);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}-{}-{suffix:016x}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the scratch directory is creatable");
    Scratch(dir)
}
