//! For the forced-kill loops of several crates, whose children write lines to a side
//! channel.

use std::fs::OpenOptions;
use std::path::Path;

/// Drops the end of the last line when the kill cut it: it tells nothing, and
/// the next child writes after it. A kill lands within a write that crosses a
/// page of the file, and what is left of `answered 160` may read `answered 16`.
pub fn drop_cut_line(path: &Path) {
    let text = std::fs::read(path).expect("side channel");
    let whole = text.iter().rposition(|&byte| byte == b'\n');
    let file = OpenOptions::new().write(true).open(path).expect("opened");
    file.set_len(whole.map_or(0, |end| end as u64 + 1))
        .expect("cut");
}
