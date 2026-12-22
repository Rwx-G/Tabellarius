//! The `unsafe` register of `vfs` (AD-15): every item of the crate under
//! an `allow` or `expect` of `unsafe_code` has a row in
//! `crates/vfs/UNSAFE.md`, and every row names an item that still has one.
//! A module-wide `#![allow(unsafe_code)]` and any allow of
//! `clippy::undocumented_unsafe_blocks` fail. Every other crate forbids
//! `unsafe_code` (`workspace_policy.rs`), so `vfs` is the only crate to
//! scan.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;

#[allow(
    dead_code,
    reason = "the helpers are shared with the other policy tests, which use the rest"
)]
mod common;
use common::{assert_names, backticked, read, workspace_root};

const CRATE_DIRECTORY: &str = "crates/vfs";
const REGISTER: &str = "UNSAFE.md";
const REGISTER_COLUMNS: [&str; 4] = ["File", "Function", "Assumes", "Why it holds"];
const UNSAFE_CODE: &str = "unsafe_code";
const UNDOCUMENTED_UNSAFE_BLOCKS: &str = "clippy::undocumented_unsafe_blocks";
/// Attributes that silence a lint for what they sit on.
const SILENCING_ATTRIBUTES: [&str; 2] = ["allow", "expect"];

/// An item under an allow of `unsafe_code`: its file relative to the crate
/// directory and its name (`x_open`, `impl InnerFile`,
/// `impl Send for Regions`).
type Site = (String, String);

/// One attribute of a source file: the byte and line of its `#`, whether
/// it is an inner `#![...]` one, its text between the brackets, and the
/// byte just after its closing bracket.
struct Attribute {
    start: usize,
    line: usize,
    inner: bool,
    content: String,
    end: usize,
}

/// The end of the string, character or raw string literal starting at
/// `start`, or `None` when `start` opens none (a lifetime, for one).
fn literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    match bytes[start] {
        b'"' => {
            let mut index = start + 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'\\' => index += 2,
                    b'"' => return Some(index + 1),
                    _ => index += 1,
                }
            }
            Some(bytes.len())
        }
        b'r' if matches!(bytes.get(start + 1), Some(b'"' | b'#')) => {
            let hashes = bytes[start + 1..]
                .iter()
                .take_while(|&&byte| byte == b'#')
                .count();
            let open = start + 1 + hashes;
            if bytes.get(open) != Some(&b'"') {
                return None;
            }
            let mut closing = vec![b'"'];
            closing.extend(std::iter::repeat_n(b'#', hashes));
            let end = bytes[open + 1..]
                .windows(closing.len())
                .position(|window| window == closing.as_slice())
                .map_or(bytes.len(), |at| open + 1 + at + closing.len());
            Some(end)
        }
        b'\'' => match (bytes.get(start + 1), bytes.get(start + 2)) {
            (Some(b'\\'), _) => bytes[start + 2..]
                .iter()
                .position(|&byte| byte == b'\'')
                .map(|at| start + 2 + at + 1),
            (Some(_), Some(b'\'')) => Some(start + 3),
            _ => None,
        },
        _ => None,
    }
}

/// The end of the comment starting at `start`, if one does.
fn comment_end(bytes: &[u8], start: usize) -> Option<usize> {
    match bytes.get(start..start + 2) {
        Some(b"//") => Some(
            bytes[start..]
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(bytes.len(), |at| start + at),
        ),
        Some(b"/*") => Some(
            bytes[start + 2..]
                .windows(2)
                .position(|window| window == b"*/")
                .map_or(bytes.len(), |at| start + 2 + at + 2),
        ),
        _ => None,
    }
}

/// Every attribute of `text`, outside comments and literals.
fn attributes(text: &str) -> Vec<Attribute> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = comment_end(bytes, index).or_else(|| literal_end(bytes, index)) {
            index = end;
            continue;
        }
        let inner = bytes[index..].starts_with(b"#![");
        if !inner && !bytes[index..].starts_with(b"#[") {
            index += 1;
            continue;
        }
        let open = index + if inner { 3 } else { 2 };
        let mut depth = 1;
        let mut cursor = open;
        while cursor < bytes.len() && depth > 0 {
            if let Some(end) = literal_end(bytes, cursor) {
                cursor = end;
                continue;
            }
            match bytes[cursor] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {}
            }
            cursor += 1;
        }
        found.push(Attribute {
            start: index,
            line: text[..index].matches('\n').count() + 1,
            inner,
            content: text[open..cursor.saturating_sub(1)].to_owned(),
            end: cursor,
        });
        index = cursor;
    }
    found
}

/// `text` split at its top-level commas.
fn top_level_arguments(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut arguments = Vec::new();
    let (mut depth, mut start, mut index) = (0usize, 0, 0);
    while index < bytes.len() {
        if let Some(end) = literal_end(bytes, index) {
            index = end;
            continue;
        }
        match bytes[index] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                arguments.push(text[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    arguments.push(text[start..].trim());
    arguments.retain(|argument| !argument.is_empty());
    arguments
}

/// The lints an attribute's content silences: the lint list of an `allow`
/// or `expect`, also inside a `cfg_attr`, without its `reason`.
fn silenced_lints(content: &str) -> Vec<String> {
    let content = content.trim();
    let Some(open) = content.find('(') else {
        return Vec::new();
    };
    let name = content[..open].trim();
    let arguments = content[open + 1..]
        .strip_suffix(')')
        .unwrap_or(&content[open + 1..]);
    if name == "cfg_attr" {
        return top_level_arguments(arguments)
            .into_iter()
            .skip(1)
            .flat_map(silenced_lints)
            .collect();
    }
    if !SILENCING_ATTRIBUTES.contains(&name) {
        return Vec::new();
    }
    top_level_arguments(arguments)
        .into_iter()
        .filter(|argument| !argument.contains('='))
        .map(|lint| lint.split_whitespace().collect())
        .collect()
}

/// The name of the item a declaration starts, if it is a function or an
/// `impl` block.
fn item_name(declaration: &str) -> Option<String> {
    let declaration = declaration.split_whitespace().collect::<Vec<_>>().join(" ");
    let impl_block = declaration.strip_prefix("unsafe ").unwrap_or(&declaration);
    if impl_block.starts_with("impl ") {
        return Some(impl_block.to_owned());
    }
    let mut words = declaration.split_whitespace();
    words.by_ref().find(|&word| word == "fn")?;
    let name = words.next()?;
    let end = name.find(['(', '<']).unwrap_or(name.len());
    Some(name[..end].to_owned())
}

/// The declaration after the attribute ending at `end`: further attributes
/// and comments skipped, up to its body or its semicolon.
fn declaration_after(text: &str, end: usize, later: &[Attribute]) -> String {
    let bytes = text.as_bytes();
    let mut index = end;
    loop {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if let Some(after) = comment_end(bytes, index) {
            index = after;
        } else if let Some(attribute) = later.iter().find(|attribute| attribute.start == index) {
            index = attribute.end;
        } else {
            break;
        }
    }
    let rest = &text[index..];
    let stop = rest.find(['{', ';']).unwrap_or(rest.len());
    rest[..stop].trim().to_owned()
}

/// Every item of `text` under an allow of `unsafe_code`, with the line of
/// its attribute, and the problems: an allow on anything but a function
/// or an `impl` block, a module-wide allow, and an allow of
/// `clippy::undocumented_unsafe_blocks`.
fn sites_in(file: &str, text: &str) -> (Vec<(Site, usize)>, Vec<String>) {
    let found = attributes(text);
    let mut sites = Vec::new();
    let mut problems = Vec::new();
    for (position, attribute) in found.iter().enumerate() {
        let lints = silenced_lints(&attribute.content);
        let at = format!("{file}:{}", attribute.line);
        if lints.iter().any(|lint| lint == UNDOCUMENTED_UNSAFE_BLOCKS) {
            problems.push(format!(
                "{at}: `{UNDOCUMENTED_UNSAFE_BLOCKS}` is silenced; every unsafe block carries a SAFETY comment"
            ));
        }
        if !lints.iter().any(|lint| lint == UNSAFE_CODE) {
            continue;
        }
        if attribute.inner {
            problems.push(format!(
                "{at}: `#![allow(unsafe_code)]` covers a whole module; put it on a function or an impl block"
            ));
            continue;
        }
        let declaration = declaration_after(text, attribute.end, &found[position + 1..]);
        match item_name(&declaration) {
            Some(name) => sites.push(((file.to_owned(), name), attribute.line)),
            None => problems.push(format!(
                "{at}: `allow(unsafe_code)` must sit on a function or an impl block"
            )),
        }
    }
    (sites, problems)
}

/// The rows of the register table, as (file, function).
fn register_rows(text: &str) -> Result<Vec<Site>, String> {
    let cells = |line: &str| -> Vec<String> {
        line.trim()
            .trim_matches('|')
            .split('|')
            .map(|cell| cell.trim().to_owned())
            .collect()
    };
    let mut lines = text
        .lines()
        .skip_while(|line| cells(line) != REGISTER_COLUMNS);
    lines
        .next()
        .ok_or_else(|| format!("{REGISTER} has no table with the columns {REGISTER_COLUMNS:?}"))?;
    lines.next();
    let mut rows = Vec::new();
    for line in lines.take_while(|line| line.trim_start().starts_with('|')) {
        let row = cells(line);
        let named = |cell: &String| backticked(cell).into_iter().next();
        let (Some(file), Some(function)) =
            (row.first().and_then(named), row.get(1).and_then(named))
        else {
            return Err(format!(
                "{REGISTER}: row without a backticked file and function: {line}"
            ));
        };
        if row.len() != REGISTER_COLUMNS.len() || row[2..].iter().any(String::is_empty) {
            return Err(format!(
                "{REGISTER}: `{file}` `{function}` needs what it assumes and why it holds"
            ));
        }
        rows.push((file, function));
    }
    Ok(rows)
}

/// Sites without a row, rows without a site, and rows or sites that are
/// not unique.
fn register_problems(sites: &[(Site, usize)], rows: &[Site]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut site_lines: BTreeMap<&Site, Vec<usize>> = BTreeMap::new();
    for (site, line) in sites {
        site_lines.entry(site).or_default().push(*line);
    }
    let mut row_counts: BTreeMap<&Site, usize> = BTreeMap::new();
    for row in rows {
        *row_counts.entry(row).or_default() += 1;
    }
    for (site @ (file, item), lines) in &site_lines {
        if lines.len() > 1 {
            problems.push(format!(
                "{CRATE_DIRECTORY}/{file}: `{item}` has `allow(unsafe_code)` on lines {lines:?}; one register row cannot tell them apart"
            ));
        }
        if !row_counts.contains_key(site) {
            problems.push(format!(
                "{CRATE_DIRECTORY}/{file}:{}: `{item}` has `allow(unsafe_code)` but no row in {CRATE_DIRECTORY}/{REGISTER}",
                lines[0]
            ));
        }
    }
    for (row @ (file, item), count) in &row_counts {
        if *count > 1 {
            problems.push(format!(
                "{REGISTER}: `{file}` `{item}` is listed {count} times"
            ));
        }
        if !site_lines.contains_key(row) {
            problems.push(format!(
                "{REGISTER}: `{file}` `{item}` names no item under `allow(unsafe_code)`"
            ));
        }
    }
    problems
}

/// Every Rust file under `directory` (`build.rs` included), as its path
/// relative to `crate_directory` and its text; build output is skipped.
fn rust_files(directory: &Path, crate_directory: &Path, files: &mut Vec<(String, String)>) {
    let entries = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", directory.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                rust_files(&path, crate_directory, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let relative = path
                .strip_prefix(crate_directory)
                .expect("under the crate directory")
                .to_string_lossy()
                .replace('\\', "/");
            files.push((relative, read(&path)));
        }
    }
}

#[test]
fn every_unsafe_site_of_vfs_matches_the_register() {
    let crate_directory = workspace_root().join(CRATE_DIRECTORY);
    let mut files = Vec::new();
    rust_files(&crate_directory, &crate_directory, &mut files);
    assert!(!files.is_empty(), "no Rust file under {CRATE_DIRECTORY}");
    let mut sites = Vec::new();
    let mut problems = Vec::new();
    for (file, text) in &files {
        let (found, file_problems) = sites_in(file, text);
        sites.extend(found);
        problems.extend(file_problems);
    }
    assert!(
        !sites.is_empty(),
        "no `allow(unsafe_code)` found in {CRATE_DIRECTORY}"
    );
    let rows = register_rows(&read(&crate_directory.join(REGISTER)))
        .unwrap_or_else(|problem| panic!("{problem}"));
    problems.extend(register_problems(&sites, &rows));
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn the_scan_covers_build_scripts_and_skips_build_output() {
    let directory = std::env::temp_dir().join(format!(
        "tabellarius-unsafe-register-{}",
        std::process::id()
    ));
    if directory.exists() {
        std::fs::remove_dir_all(&directory).expect("clear the scratch directory");
    }
    for (file, text) in [
        ("build.rs", "fn main() {}\n"),
        ("src/lib.rs", "pub fn f() {}\n"),
        ("target/debug/out.rs", "fn generated() {}\n"),
    ] {
        let path = directory.join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create directories");
        std::fs::write(&path, text).expect("write a fixture file");
    }
    let mut files = Vec::new();
    rust_files(&directory, &directory, &mut files);
    let mut names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["build.rs", "src/lib.rs"]);
    std::fs::remove_dir_all(&directory).expect("clean up");
}

const REGISTER_FIXTURE: &str = "\
# register

| File | Function | Assumes | Why it holds |
|------|----------|---------|--------------|
| `src/ffi.rs` | `x_open` | the block | SQLite |
| `src/shm.rs` | `impl Send for Regions` | owned | locks |
";

const SOURCE_FIXTURE: &str = r#"
#[allow(unsafe_code, reason = "registered")]
unsafe extern "C" fn x_open(vfs: *mut Vfs) -> c_int {
    0
}
"#;

const SHM_FIXTURE: &str = r#"
#[allow(
    unsafe_code,
    reason = "registered"
)]
// SAFETY: owned.
unsafe impl Send for Regions {}
"#;

fn fixture_problems(extra_file: Option<(&str, &str)>, register: &str) -> Vec<String> {
    let mut sites = Vec::new();
    let mut problems = Vec::new();
    let mut files = vec![("src/ffi.rs", SOURCE_FIXTURE), ("src/shm.rs", SHM_FIXTURE)];
    files.extend(extra_file);
    for (file, text) in files {
        let (found, file_problems) = sites_in(file, text);
        sites.extend(found);
        problems.extend(file_problems);
    }
    match register_rows(register) {
        Ok(rows) => problems.extend(register_problems(&sites, &rows)),
        Err(problem) => problems.push(problem),
    }
    problems
}

/// The site `sites_in` finds in `text`, which must hold exactly one.
fn only_site(text: &str) -> Site {
    let (sites, problems) = sites_in("src/file.rs", text);
    assert_eq!(problems, Vec::<String>::new());
    match sites.as_slice() {
        [(site, _)] => site.clone(),
        other => panic!("expected one site, found {other:?}"),
    }
}

#[test]
fn the_fixtures_match_their_register() {
    assert_eq!(
        fixture_problems(None, REGISTER_FIXTURE),
        Vec::<String>::new()
    );
}

#[test]
fn an_allow_without_a_register_row_fails_naming_the_site() {
    let added = "\n#[test]\n#[allow(unsafe_code, reason = \"new\")]\npub(crate) fn read_raw() {}\n";
    let problems = fixture_problems(Some(("src/file.rs", added)), REGISTER_FIXTURE);
    assert_names(
        &problems,
        "crates/vfs/src/file.rs:3: `read_raw` has `allow(unsafe_code)` but no row",
    );
}

#[test]
fn every_way_to_silence_unsafe_code_on_an_item_is_a_site() {
    let forms = [
        "#[allow(dead_code, unsafe_code)]\nfn listed_second() {}\n",
        "#[expect(unsafe_code, reason = \"x\")]\nfn expected() {}\n",
        "#[cfg_attr(test, allow(unsafe_code))]\nfn under_cfg_attr() {}\n",
        "#[cfg_attr(all(test, unix), expect(dead_code, unsafe_code))]\nfn nested() {}\n",
        "#[allow(unsafe_code)] fn on_one_line() {}\n",
        "#[allow(unsafe_code)] #[inline] pub unsafe fn after_another_attribute() {}\n",
        "#[allow(unsafe_code)]\n/// Documented.\n#[must_use]\nfn after_docs(\n    x: u8,\n) -> u8 {\n    x\n}\n",
    ];
    let names = [
        "listed_second",
        "expected",
        "under_cfg_attr",
        "nested",
        "on_one_line",
        "after_another_attribute",
        "after_docs",
    ];
    for (form, name) in forms.into_iter().zip(names) {
        assert_eq!(
            only_site(form),
            ("src/file.rs".to_owned(), name.to_owned()),
            "{form}"
        );
    }
}

#[test]
fn a_module_wide_allow_of_unsafe_code_fails() {
    let (sites, problems) = sites_in("src/file.rs", "#![allow(unsafe_code)]\nfn f() {}\n");
    assert!(sites.is_empty());
    assert_names(
        &problems,
        "src/file.rs:1: `#![allow(unsafe_code)]` covers a whole module",
    );
}

#[test]
fn silencing_undocumented_unsafe_blocks_fails_in_any_form() {
    for form in [
        "#![allow(clippy::undocumented_unsafe_blocks)]\n",
        "#[allow(clippy::undocumented_unsafe_blocks)]\nfn f() {}\n",
        "#[expect(clippy :: undocumented_unsafe_blocks, reason = \"x\")]\nfn f() {}\n",
        "#[cfg_attr(test, allow(unsafe_code, clippy::undocumented_unsafe_blocks))]\nfn f() {}\n",
    ] {
        let (_, problems) = sites_in("src/file.rs", form);
        assert_names(
            &problems,
            "src/file.rs:1: `clippy::undocumented_unsafe_blocks` is silenced",
        );
    }
}

#[test]
fn attributes_in_comments_and_strings_are_not_sites() {
    let text = "// #[allow(unsafe_code)]\n/* #[allow(unsafe_code)] */\nconst S: &str = \"#[allow(unsafe_code)]\";\nconst R: &str = r#\"#[allow(unsafe_code)]\"#;\nfn f<'a>(x: &'a u8) -> char { let _ = x; ']' }\n";
    assert_eq!(sites_in("src/file.rs", text), (Vec::new(), Vec::new()));
}

#[test]
fn a_row_whose_site_is_gone_fails_naming_it() {
    let register = format!("{REGISTER_FIXTURE}| `src/ffi.rs` | `x_gone` | a | b |\n");
    let problems = fixture_problems(None, &register);
    assert_names(&problems, "`src/ffi.rs` `x_gone` names no item");
}

#[test]
fn a_row_moved_to_another_file_fails_both_ways() {
    let register = REGISTER_FIXTURE.replace("`src/ffi.rs`", "`src/file.rs`");
    let problems = fixture_problems(None, &register);
    assert_names(
        &problems,
        "crates/vfs/src/ffi.rs:2: `x_open` has `allow(unsafe_code)` but no row",
    );
    assert_names(&problems, "`src/file.rs` `x_open` names no item");
}

#[test]
fn a_row_without_its_reasoning_fails() {
    let register = format!("{REGISTER_FIXTURE}| `src/ffi.rs` | `x_read` |  | b |\n");
    let problems = fixture_problems(None, &register);
    assert_names(
        &problems,
        "`src/ffi.rs` `x_read` needs what it assumes and why it holds",
    );
}

#[test]
fn an_allow_on_anything_but_a_function_or_impl_fails() {
    let added = "#[allow(unsafe_code)]\nstatic TABLE: Table = Table;\n";
    let problems = fixture_problems(Some(("src/ffi.rs", added)), REGISTER_FIXTURE);
    assert_names(
        &problems,
        "src/ffi.rs:1: `allow(unsafe_code)` must sit on a function or an impl block",
    );
}

#[test]
fn two_allows_on_items_of_one_name_in_one_file_fail() {
    let added = "#[allow(unsafe_code)]\nfn x_open() {}\n";
    let problems = fixture_problems(Some(("src/ffi.rs", added)), REGISTER_FIXTURE);
    assert_names(&problems, "`x_open` has `allow(unsafe_code)` on lines");
}

#[test]
fn other_allows_are_not_sites() {
    let added = "#[allow(dead_code, reason = \"fixture\")]\nfn unused() {}\n#[deny(unsafe_code)]\nfn guarded() {}\n";
    assert_eq!(
        fixture_problems(Some(("src/ffi.rs", added)), REGISTER_FIXTURE),
        Vec::<String>::new()
    );
}
