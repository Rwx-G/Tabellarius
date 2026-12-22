//! Helpers shared by the unit tests (through a `#[path]` module in
//! `src/test_support.rs`) and the integration tests: test KEKs, the running
//! user, and file snapshots.

#![allow(
    dead_code,
    reason = "each test binary includes this module and uses part of it"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// A KEK in credential form, distinct for each generation, never all
/// zeros.
pub fn kek_hex(generation: u32) -> String {
    let seed = u8::try_from(generation).expect("a small test generation");
    (0..32u8)
        .map(|offset| format!("{:02x}", seed.wrapping_mul(37).wrapping_add(offset) | 1))
        .collect()
}

/// The effective uid of this process.
pub fn running_user() -> u32 {
    fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|id| id.parse().ok())
        .expect("effective uid")
}

/// The bytes and modification time of every file under `directory`, links
/// included as what they point to by name.
pub fn snapshot(directory: &Path) -> BTreeMap<PathBuf, (Vec<u8>, SystemTime)> {
    let mut files = BTreeMap::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).expect("listed") {
            let path = entry.expect("entry").path();
            let metadata = fs::symlink_metadata(&path).expect("metadata");
            let modified = metadata.modified().expect("modification time");
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.file_type().is_symlink() {
                let target = fs::read_link(&path).expect("link target");
                files.insert(
                    path,
                    (target.into_os_string().into_encoded_bytes(), modified),
                );
            } else {
                files.insert(path.clone(), (fs::read(&path).expect("read"), modified));
            }
        }
    }
    files
}
