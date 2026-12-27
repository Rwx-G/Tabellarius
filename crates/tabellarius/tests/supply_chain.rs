//! Supply-chain policy (AD-10, AD-24, NFR-31, NFR-32): `deny.toml` refuses
//! what it must, exact pins hold, every action and container image is
//! pinned by hash, the CI image carries the pinned toolchain and tools, the
//! advisory ignores agree, and `THIRD_PARTY.md` matches the tree.
//!
//! Each check reads one source: `deny.toml`, `[workspace.metadata.tabellarius]`
//! of `Cargo.toml`, the tables of `THIRD_PARTY.md` or the spine. Fixtures
//! under `tests/policy/` and `tests/fixtures/deny-*` exercise the failures.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

mod common;
use common::{
    SPINE, Scratch, assert_names, backticked, read, scratch_dir, spine_text, workspace_root,
};

const THIRD_PARTY: &str = "THIRD_PARTY.md";
const CI_DOCKERFILE: &str = "docker/ci.Dockerfile";
const PROVENANCE_HEADER_LINES: usize = 30;
const PROVENANCE_MARKER: &str = "Copied from:";
const PROVENANCE_CHANGED: &str = "Changed for Tabellarius:";
const WALK_SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".claude",
    "_bmad",
    "_bmad-output",
    "node_modules",
    "target",
];

// ---------------------------------------------------------------------------
// Inputs

fn root_file(name: &str) -> String {
    read(&workspace_root().join(name))
}

fn parse_toml(name: &str, text: &str) -> toml::Table {
    toml::from_str(text).unwrap_or_else(|error| panic!("{name} does not parse: {error}"))
}

fn cargo_toml() -> toml::Table {
    parse_toml("Cargo.toml", &root_file("Cargo.toml"))
}

fn deny_toml() -> toml::Table {
    parse_toml("deny.toml", &root_file("deny.toml"))
}

/// A TOML value reached through nested tables.
fn toml_at<'a>(table: &'a toml::Table, path: &[&str]) -> Option<&'a toml::Value> {
    let (last, parents) = path.split_last()?;
    let mut current = table;
    for key in parents {
        current = current.get(*key)?.as_table()?;
    }
    current.get(*last)
}

fn strings_at(table: &toml::Table, path: &[&str]) -> Vec<String> {
    toml_at(table, path)
        .and_then(toml::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn exact_pins() -> Vec<String> {
    let pins = strings_at(
        &cargo_toml(),
        &["workspace", "metadata", "tabellarius", "exact-pins"],
    );
    assert!(
        !pins.is_empty(),
        "Cargo.toml has no [workspace.metadata.tabellarius] exact-pins"
    );
    pins
}

fn allowed_licenses() -> BTreeSet<String> {
    let allowed: BTreeSet<String> = strings_at(&deny_toml(), &["licenses", "allow"])
        .into_iter()
        .collect();
    assert!(!allowed.is_empty(), "deny.toml allows no license");
    allowed
}

fn layers_forks() -> BTreeSet<String> {
    parse_toml("layers.toml", &root_file("layers.toml"))
        .get("forks")
        .and_then(toml::Value::as_table)
        .map(|forks| forks.keys().cloned().collect())
        .unwrap_or_default()
}

#[derive(Debug, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    source: Option<String>,
    dependencies: Vec<Dependency>,
    #[serde(default)]
    rust_version: Option<String>,
    #[serde(default)]
    manifest_path: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
struct Dependency {
    name: String,
    req: String,
}

fn parse_metadata(text: &str) -> Metadata {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("metadata does not parse: {error}"))
}

fn real_metadata() -> Metadata {
    let output = Command::new(env!("CARGO"))
        .current_dir(workspace_root())
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    parse_metadata(&String::from_utf8(output.stdout).expect("cargo metadata prints UTF-8"))
}

fn fixture(name: &str) -> String {
    read(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/policy")
            .join(name),
    )
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("a file has a parent"))
        .expect("the parent directory is creatable");
    std::fs::write(path, text).expect("the file is writable");
}

/// Every regular file under `root`, skipping build output, VCS data and
/// tool installs, sorted for stable messages. Symbolic links are not
/// followed, so a link cannot loop the walk or lead it out of the tree.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("cannot list {}: {error}", dir.display()));
        for entry in entries {
            let entry = entry.expect("a directory entry");
            let file_type = entry.file_type().expect("a directory entry has a type");
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if file_type.is_dir() {
                if !WALK_SKIPPED_DIRS.contains(&name) {
                    pending.push(path);
                }
            } else if file_type.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

// ---------------------------------------------------------------------------
// The spine

/// The text of the AD-24 bullet that starts with `**<label>.**`.
fn ad24_bullet(spine: &str, label: &str) -> Result<String, String> {
    let marker = format!("**{label}.**");
    spine
        .lines()
        .skip_while(|line| !line.starts_with("### AD-24:"))
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .find(|line| line.contains(&marker))
        .map(str::to_owned)
        .ok_or_else(|| format!("no `{marker}` bullet in the AD-24 section of {SPINE}"))
}

/// The crates the AD-24 Pins rule names before "use exact".
fn spine_pins(spine: &str) -> Result<BTreeSet<String>, String> {
    let bullet = ad24_bullet(spine, "Pins")?;
    let (named, _) = bullet
        .split_once(" use exact")
        .ok_or_else(|| "the AD-24 Pins bullet does not say `use exact`".to_owned())?;
    Ok(backticked(named).into_iter().collect())
}

/// The spine Stack table: name cell to version cell.
fn spine_stack(spine: &str) -> BTreeMap<String, String> {
    spine
        .lines()
        .skip_while(|line| *line != "## Stack")
        .skip(1)
        .take_while(|line| !line.starts_with("## "))
        .filter(|line| line.starts_with('|'))
        .skip(2)
        .filter_map(|line| {
            let cells: Vec<&str> = line
                .trim()
                .trim_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            match cells[..] {
                [name, version] => Some((name.to_owned(), version.to_owned())),
                _ => None,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// cargo deny on fixtures that must fail

/// Runs `cargo deny check <which>` on `tests/fixtures/<fixture>` with the
/// workspace deny.toml; returns whether it passed and its diagnostics.
fn cargo_deny_fixture(fixture: &str, which: &str) -> (bool, String) {
    cargo_deny(
        &workspace_root()
            .join("tests/fixtures")
            .join(fixture)
            .join("Cargo.toml"),
        which,
    )
}

/// Runs `cargo deny check <which>` on the manifest `manifest` with the
/// workspace deny.toml; returns whether it passed and its diagnostics.
fn cargo_deny(manifest: &Path, which: &str) -> (bool, String) {
    let root = workspace_root();
    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["deny", "--locked", "--color", "never", "--config"])
        .arg(root.join("deny.toml"))
        .arg("--manifest-path")
        .arg(manifest)
        .args(["check", which])
        .output()
        .expect("cargo deny runs (the CI image of docker/ci.Dockerfile ships it)");
    let mut text = String::from_utf8_lossy(&output.stderr).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    (output.status.success(), text)
}

#[test]
fn an_mpl_licensed_dependency_fails_the_license_check() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-mpl", "licenses");
    assert!(!passed, "cargo deny accepted MPL-2.0:\n{diagnostics}");
    assert!(
        diagnostics.contains("error[rejected]")
            && diagnostics.contains("MPL-2.0")
            && diagnostics.contains("option-ext"),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
}

#[test]
fn ring_fails_the_crypto_ban() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-ring", "bans");
    assert!(!passed, "cargo deny accepted ring:\n{diagnostics}");
    assert!(
        diagnostics.contains("error[banned]: crate 'ring "),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
}

#[test]
fn two_aws_lc_sys_versions_fail_the_single_version_rule() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-aws-lc-sys-versions", "bans");
    assert!(
        !passed,
        "cargo deny accepted two aws-lc-sys versions:\n{diagnostics}"
    );
    assert!(
        diagnostics.contains("error[duplicate]: found 2 duplicate entries for crate 'aws-lc-sys'"),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
}

#[test]
fn rusqlite_outside_its_wrappers_fails_the_ban() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-rusqlite", "bans");
    assert!(!passed, "cargo deny accepted rusqlite:\n{diagnostics}");
    assert!(
        diagnostics.contains("error[banned]: crate 'rusqlite "),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
}

#[test]
fn rustls_outside_tls_fails_the_ban() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-rustls", "bans");
    assert!(!passed, "cargo deny accepted rustls:\n{diagnostics}");
    assert!(
        diagnostics.contains("error[banned]: crate 'rustls "),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
}

#[test]
fn argon2_outside_auth_fails_the_ban() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-argon2", "bans");
    assert!(!passed, "cargo deny accepted argon2:\n{diagnostics}");
    assert!(
        diagnostics.contains("error[banned]: crate 'argon2 "),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
}

#[test]
fn a_wildcard_requirement_fails_the_ban() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-wildcard", "bans");
    assert!(!passed, "cargo deny accepted a wildcard:\n{diagnostics}");
    assert!(
        diagnostics.contains("error[wildcard]"),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
}

/// Runs `git` in `dir` with a fixed identity and no signing, so the
/// commits of a fixture do not depend on the machine's configuration.
fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .expect("git runs (the CI image ships it)");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// `tests/fixtures/deny-unknown-git` committed to a local repository, and a
/// crate depending on it by `git = "file://..."`: no network is involved.
#[test]
fn a_git_dependency_fails_the_source_check() {
    let fixture = workspace_root().join("tests/fixtures/deny-unknown-git");
    let scratch = scratch_dir("deny-unknown-git");
    let upstream = scratch.join("upstream");
    for file in ["Cargo.toml", "src/lib.rs"] {
        write(&upstream.join(file), &read(&fixture.join(file)));
    }
    git(&upstream, &["init", "-q"]);
    git(&upstream, &["add", "."]);
    git(&upstream, &["commit", "-q", "-m", "upstream"]);

    let consumer = scratch.join("consumer");
    write(
        &consumer.join("Cargo.toml"),
        &format!(
            "[workspace]\n\n[package]\nname = \"deny-unknown-git\"\nversion = \"0.0.0\"\n\
             edition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n\n\
             [dependencies]\ndeny-git-upstream = {{ git = \"file://{}\" }}\n",
            upstream.display()
        ),
    );
    write(&consumer.join("src/lib.rs"), "#![forbid(unsafe_code)]\n");
    let locked = Command::new(env!("CARGO"))
        .arg("generate-lockfile")
        .arg("--manifest-path")
        .arg(consumer.join("Cargo.toml"))
        .output()
        .expect("cargo runs");
    assert!(
        locked.status.success(),
        "cargo generate-lockfile failed: {}",
        String::from_utf8_lossy(&locked.stderr)
    );

    let (passed, diagnostics) = cargo_deny(&consumer.join("Cargo.toml"), "sources");
    assert!(!passed, "cargo deny accepted a git source:\n{diagnostics}");
    assert!(
        diagnostics.contains("error[git-source-banned]")
            || diagnostics.contains("error[source-not-allowed]"),
        "cargo deny failed for another reason:\n{diagnostics}"
    );
    assert!(
        diagnostics.contains("deny-git-upstream"),
        "cargo deny did not name the git dependency:\n{diagnostics}"
    );
}

#[test]
fn rusqlite_inside_its_wrapper_passes_the_ban() {
    let (passed, diagnostics) = cargo_deny_fixture("deny-store-wrapper", "bans");
    assert!(
        passed && diagnostics.contains("bans ok"),
        "cargo deny refused rusqlite under tabellarius-store:\n{diagnostics}"
    );
}

// ---------------------------------------------------------------------------
// Exact pins

/// `=MAJOR.MINOR.PATCH`, with an optional pre-release or build suffix.
fn is_exact(req: &str) -> bool {
    let Some(version) = req.trim().strip_prefix('=') else {
        return false;
    };
    let core = version.trim().split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    !version.contains(',')
        && parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

/// Every requirement a local package or `[workspace.dependencies]` places
/// on a pinned crate is exact. A pinned crate nothing depends on is fine.
fn check_exact_pins(
    pins: &[String],
    metadata: &Metadata,
    workspace_dependencies: &toml::Table,
) -> Vec<String> {
    let mut problems = Vec::new();
    for package in metadata.packages.iter().filter(|p| p.source.is_none()) {
        for dependency in &package.dependencies {
            if pins.contains(&dependency.name) && !is_exact(&dependency.req) {
                problems.push(format!(
                    "`{}` requires `{}` as `{}`, not an exact `=` pin",
                    package.name, dependency.name, dependency.req
                ));
            }
        }
    }
    for (name, spec) in workspace_dependencies {
        if !pins.contains(name) {
            continue;
        }
        let version = spec
            .as_str()
            .or_else(|| spec.get("version").and_then(toml::Value::as_str))
            .unwrap_or("");
        if !is_exact(version) {
            problems.push(format!(
                "[workspace.dependencies] `{name}` is `{version}`, not an exact `=` pin"
            ));
        }
    }
    problems
}

fn check_pins_against_spine(pins: &[String], spine: &str) -> Vec<String> {
    let named = match spine_pins(spine) {
        Ok(named) => named,
        Err(problem) => return vec![problem],
    };
    let listed: BTreeSet<String> = pins.iter().cloned().collect();
    let mut problems = Vec::new();
    for pin in listed.difference(&named) {
        problems.push(format!(
            "exact pin `{pin}` is not in the AD-24 Pins rule of the spine"
        ));
    }
    for pin in named.difference(&listed) {
        problems.push(format!(
            "AD-24 pins `{pin}`, which [workspace.metadata.tabellarius] exact-pins lacks"
        ));
    }
    problems
}

fn real_workspace_dependencies() -> toml::Table {
    toml_at(&cargo_toml(), &["workspace", "dependencies"])
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default()
}

#[test]
fn the_workspace_keeps_its_exact_pins() {
    let problems = check_exact_pins(
        &exact_pins(),
        &real_metadata(),
        &real_workspace_dependencies(),
    );
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn exact_pins_match_the_spine() {
    let problems = check_pins_against_spine(&exact_pins(), &spine_text());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_loose_requirement_on_a_pinned_crate_fails() {
    let pins = exact_pins();
    let metadata = parse_metadata(&fixture("loose-pin.json"));
    let loose = &metadata.packages[0].dependencies[0];
    let exact = &metadata.packages[0].dependencies[1];
    assert!(
        pins.contains(&loose.name) && pins.contains(&exact.name),
        "loose-pin.json must depend on two pinned crates"
    );

    let problems = check_exact_pins(&pins, &metadata, &toml::Table::new());
    assert_names(
        &problems,
        &format!(
            "`{}` requires `{}` as `{}`",
            metadata.packages[0].name, loose.name, loose.req
        ),
    );
    assert!(
        !problems
            .iter()
            .any(|p| p.contains(&format!("`{}`", exact.name))),
        "an exact requirement passes: {problems:#?}"
    );
}

#[test]
fn a_loose_workspace_dependency_on_a_pinned_crate_fails() {
    let pins = exact_pins();
    let mut dependencies = toml::Table::new();
    dependencies.insert(pins[0].clone(), toml::Value::from("1.0.4"));
    let mut table = toml::Table::new();
    table.insert("version".to_owned(), toml::Value::from("=1.0.4"));
    dependencies.insert(pins[1].clone(), toml::Value::Table(table));

    let problems = check_exact_pins(&pins, &Metadata { packages: vec![] }, &dependencies);
    assert_names(
        &problems,
        &format!(
            "[workspace.dependencies] `{}` is `1.0.4`, not an exact `=` pin",
            pins[0]
        ),
    );
    assert_eq!(problems.len(), 1, "{problems:#?}");
}

#[test]
fn exact_pins_drifting_from_the_spine_fail() {
    let mut pins = exact_pins();
    let dropped = pins.remove(0);
    pins.push("ghost".to_owned());

    let problems = check_pins_against_spine(&pins, &spine_text());
    assert_names(
        &problems,
        &format!("AD-24 pins `{dropped}`, which [workspace.metadata.tabellarius] exact-pins lacks"),
    );
    assert_names(&problems, "exact pin `ghost` is not in the AD-24 Pins rule");
}

#[test]
fn a_pins_rule_without_use_exact_fails() {
    let spine = "### AD-24: t\n\n- **Pins.** `mail-parser` is pinned.\n";
    assert_eq!(
        check_pins_against_spine(&exact_pins(), spine),
        ["the AD-24 Pins bullet does not say `use exact`"]
    );
}

#[test]
fn exact_requirements_are_recognised() {
    for exact in ["=1.2.0", "= 2.0.0-alpha.10", "=0.17.0"] {
        assert!(is_exact(exact), "{exact}");
    }
    for loose in ["1.2.0", "^1.2.0", "=1.2", "=1.2.0, <2", ">=1.2.0", "*", ""] {
        assert!(!is_exact(loose), "{loose}");
    }
}

// ---------------------------------------------------------------------------
// Action and image pins

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// `name:tag@sha256:<64 hex>`: a tag for the reader, a digest for the bytes.
fn is_pinned_image(image: &str) -> bool {
    let Some((name_and_tag, digest)) = image.split_once("@sha256:") else {
        return false;
    };
    let last_segment = name_and_tag.rsplit('/').next().unwrap_or("");
    is_hex(digest, 64)
        && last_segment
            .split_once(':')
            .is_some_and(|(_, tag)| !tag.is_empty())
}

/// `vX.Y.Z`
fn is_version_comment(comment: &str) -> bool {
    comment.strip_prefix('v').is_some_and(|version| {
        let parts: Vec<&str> = version.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    })
}

/// The value of a `key:` YAML line, list dash allowed, without quotes and
/// trailing comment; `None` for another key or a nested mapping.
fn yaml_value<'a>(line: &'a str, key: &str) -> Option<(&'a str, Option<&'a str>)> {
    let line = line.trim_start();
    let line = line.strip_prefix("- ").unwrap_or(line).trim_start();
    let rest = line.strip_prefix(key)?.strip_prefix(':')?;
    let (value, comment) = match rest.split_once(" #") {
        Some((value, comment)) => (value, Some(comment.trim())),
        None => (rest, None),
    };
    let value = value.trim().trim_matches(['"', '\'']);
    (!value.is_empty()).then_some((value, comment))
}

/// Workflows and Compose files: every `uses:` is a local action, a pinned
/// `docker://` image, or an action at a 40-hex commit with a `# vX.Y.Z`
/// comment; every `image:` and `container:` is pinned by tag and digest.
fn check_yaml_pins(file: &str, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let at = format!("{file}:{}", index + 1);
        if let Some((target, comment)) = yaml_value(line, "uses") {
            let pinned = if target.starts_with("./") {
                true
            } else if let Some(image) = target.strip_prefix("docker://") {
                is_pinned_image(image)
            } else {
                target
                    .split_once('@')
                    .is_some_and(|(_, commit)| is_hex(commit, 40))
                    && comment.is_some_and(is_version_comment)
            };
            if !pinned {
                problems.push(format!(
                    "{at}: `uses: {target}` is not pinned to a commit SHA with a `# vX.Y.Z` comment"
                ));
            }
        }
        for key in ["image", "container"] {
            if let Some((image, _)) = yaml_value(line, key)
                && !is_pinned_image(image)
            {
                problems.push(format!(
                    "{at}: image `{image}` is not pinned by tag and digest"
                ));
            }
        }
    }
    problems
}

/// Dockerfiles: every `FROM` names `scratch`, an earlier stage, a build
/// argument without a default (its value comes from a pinned caller), or an
/// image pinned by tag and digest.
fn check_dockerfile_pins(file: &str, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut required_args = BTreeSet::new();
    let mut stages = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words
            .first()
            .map(|word| word.to_ascii_uppercase())
            .as_deref()
        {
            Some("ARG") => {
                for arg in &words[1..] {
                    if !arg.contains('=') {
                        required_args.insert((*arg).to_owned());
                    }
                }
            }
            Some("FROM") => {
                let mut rest = words[1..].iter().filter(|word| !word.starts_with("--"));
                let Some(image) = rest.next() else {
                    continue;
                };
                let variable = image
                    .strip_prefix("${")
                    .and_then(|name| name.strip_suffix('}'))
                    .or_else(|| image.strip_prefix('$'));
                let allowed = *image == "scratch"
                    || stages.contains(*image)
                    || variable.is_some_and(|name| required_args.contains(name))
                    || is_pinned_image(image);
                if !allowed {
                    problems.push(format!(
                        "{file}:{}: `FROM {image}` is not pinned by tag and digest",
                        index + 1
                    ));
                }
                if let (Some(keyword), Some(stage)) = (rest.next(), rest.next())
                    && keyword.eq_ignore_ascii_case("as")
                {
                    stages.insert((*stage).to_owned());
                }
            }
            _ => {}
        }
    }
    problems
}

/// Images the scripts build themselves (`scripts/ci-image.sh`, Compose
/// `build:` services) are named with this prefix and have no registry
/// digest to pin.
const LOCAL_IMAGE_PREFIX: &str = "tabellarius-";

/// Docker options of `run` and `pull` that take a separate value.
const DOCKER_OPTIONS_WITH_VALUE: &[&str] = &[
    "-e",
    "-l",
    "-p",
    "-u",
    "-v",
    "-w",
    "--add-host",
    "--cap-add",
    "--cap-drop",
    "--entrypoint",
    "--env",
    "--env-file",
    "--hostname",
    "--label",
    "--log-driver",
    "--mount",
    "--name",
    "--network",
    "--platform",
    "--publish",
    "--security-opt",
    "--tmpfs",
    "--user",
    "--volume",
    "--workdir",
];

/// Shell scripts: every image assigned to a variable or given to
/// `docker run` or `docker pull` is pinned by tag and digest. Images built
/// locally (`tabellarius-*`) and variable operands (checked where they are
/// assigned) are exempt. Continued lines (`\`) are read as one command,
/// reported at its first line.
fn check_script_pins(file: &str, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut report = |line: usize, image: &str| {
        let local = image.starts_with(LOCAL_IMAGE_PREFIX);
        if !local && !is_pinned_image(image) {
            problems.push(format!(
                "{file}:{line}: image `{image}` is not pinned by tag and digest"
            ));
        }
    };
    let mut command = String::new();
    let mut first_line = 0;
    for (index, line) in text.lines().enumerate() {
        if command.is_empty() {
            first_line = index + 1;
        }
        let trimmed = line.trim();
        if command.is_empty() && trimmed.starts_with('#') {
            continue;
        }
        if let Some(continued) = trimmed.strip_suffix('\\') {
            command.push_str(continued);
            command.push(' ');
            continue;
        }
        command.push_str(trimmed);
        let words: Vec<&str> = command
            .split_whitespace()
            .map(|word| word.trim_matches(['"', '\'']))
            .collect();
        let assignment = match words.as_slice() {
            ["export", word] | [word] => word.split_once('='),
            _ => None,
        };
        if let Some((name, value)) = assignment
            && !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && is_image_word(value)
        {
            report(first_line, value);
        }
        for (position, pair) in words.windows(2).enumerate() {
            if pair[0] != "docker" || !["run", "pull"].contains(&pair[1]) {
                continue;
            }
            let mut operands = words[position + 2..].iter();
            while let Some(word) = operands.next() {
                if DOCKER_OPTIONS_WITH_VALUE.contains(word) {
                    operands.next();
                } else if !word.starts_with('-') {
                    if !word.starts_with('$') {
                        report(first_line, word);
                    }
                    break;
                }
            }
        }
        command.clear();
    }
    problems
}

/// A value naming a registry image rather than a number, path, URL or
/// expansion: it has a tag or digest separator and none of those marks.
fn is_image_word(value: &str) -> bool {
    !value.is_empty()
        && (value.contains(':') || value.contains('@'))
        && !value.contains(['$', '(', '`', '='])
        && !value.contains("://")
        && !value.starts_with(['/', '.'])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PinnedKind {
    Workflow,
    Compose,
    Dockerfile,
    Script,
}

fn pinned_kind(relative_path: &str) -> Option<PinnedKind> {
    let name = relative_path.rsplit('/').next().unwrap_or("");
    let yaml = name.ends_with(".yml") || name.ends_with(".yaml");
    let script = name.ends_with(".sh")
        && (relative_path.starts_with("scripts/") || relative_path.starts_with("tests/e2e/"));
    if script {
        Some(PinnedKind::Script)
    } else if yaml && relative_path.starts_with(".github/workflows/") {
        Some(PinnedKind::Workflow)
    } else if yaml && (name.starts_with("compose") || name.starts_with("docker-compose")) {
        Some(PinnedKind::Compose)
    } else if name == "Dockerfile"
        || name.ends_with(".Dockerfile")
        || (name.starts_with("Dockerfile.") && !name.ends_with(".dockerignore"))
    {
        Some(PinnedKind::Dockerfile)
    } else {
        None
    }
}

#[test]
fn every_action_and_image_in_the_repository_is_pinned() {
    let root = workspace_root();
    let mut seen = BTreeSet::new();
    let mut problems = Vec::new();
    for path in walk(&root) {
        let file = relative(&root, &path);
        let Some(kind) = pinned_kind(&file) else {
            continue;
        };
        seen.insert(kind);
        let text = read(&path);
        problems.extend(match kind {
            PinnedKind::Workflow | PinnedKind::Compose => check_yaml_pins(&file, &text),
            PinnedKind::Dockerfile => check_dockerfile_pins(&file, &text),
            PinnedKind::Script => check_script_pins(&file, &text),
        });
    }
    assert_eq!(
        seen,
        BTreeSet::from([
            PinnedKind::Workflow,
            PinnedKind::Compose,
            PinnedKind::Dockerfile,
            PinnedKind::Script,
        ]),
        "the walk must find workflows, Compose files, Dockerfiles and scripts"
    );
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The 1-based line of the first line of `fixture_text` holding `needle`.
fn line_of(fixture_text: &str, needle: &str) -> usize {
    fixture_text
        .lines()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("the fixture has no line with `{needle}`"))
        + 1
}

#[test]
fn unpinned_actions_and_workflow_images_fail() {
    let file = "pins-workflow.txt";
    let text = fixture(file);
    let problems = check_yaml_pins(file, &text);
    for (line_end, target) in [
        ("actions/checkout@v7", "actions/checkout@v7"),
        (
            "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        ),
        (
            "actions/setup-node@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v7",
            "actions/setup-node@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        ),
        ("docker://alpine:3", "docker://alpine:3"),
    ] {
        assert_names(
            &problems,
            &format!(
                "{file}:{}: `uses: {target}` is not pinned",
                line_of(&text, line_end)
            ),
        );
    }
    assert_names(
        &problems,
        &format!(
            "{file}:{}: image `rust:1-bookworm` is not pinned",
            line_of(&text, "rust:1-bookworm")
        ),
    );
    assert_eq!(problems.len(), 5, "pinned lines pass: {problems:#?}");
}

#[test]
fn unpinned_compose_images_fail() {
    let file = "pins-compose.txt";
    let text = fixture(file);
    let problems = check_yaml_pins(file, &text);
    for needle in ["postgres:16", "alpine@sha256"] {
        assert_names(
            &problems,
            &format!("{file}:{}: image `", line_of(&text, needle)),
        );
    }
    assert_eq!(problems.len(), 2, "pinned lines pass: {problems:#?}");
}

#[test]
fn unpinned_dockerfile_bases_fail() {
    let file = "pins-dockerfile.txt";
    let text = fixture(file);
    let problems = check_dockerfile_pins(file, &text);
    for needle in ["FROM ${BASE}", "FROM debian:bookworm-slim"] {
        assert_names(
            &problems,
            &format!("{file}:{}: `{needle}`", line_of(&text, needle)),
        );
    }
    assert_eq!(problems.len(), 2, "pinned bases pass: {problems:#?}");
}

#[test]
fn unpinned_script_images_fail() {
    let file = "pins-script.txt";
    let text = fixture(file);
    let problems = check_script_pins(file, &text);
    for (needle, image) in [
        ("UNPINNED=", "rhysd/actionlint:1.7.12"),
        ("docker run --rm --platform", "alpine:3"),
        ("docker pull debian:bookworm-slim", "debian:bookworm-slim"),
    ] {
        assert_names(
            &problems,
            &format!(
                "{file}:{}: image `{image}` is not pinned",
                line_of(&text, needle)
            ),
        );
    }
    assert_eq!(
        problems.len(),
        3,
        "pinned and local images pass: {problems:#?}"
    );
}

#[cfg(unix)]
#[test]
fn the_walk_does_not_follow_symbolic_links() {
    let root = scratch_dir("walk-symlinks");
    write(&root.join("real/file.txt"), "text\n");
    std::os::unix::fs::symlink(&root, root.join("real/loop")).expect("a symlink is creatable");
    std::os::unix::fs::symlink(root.join("real/file.txt"), root.join("link.txt"))
        .expect("a symlink is creatable");
    assert_eq!(walk(&root), [root.join("real/file.txt")]);
}

// ---------------------------------------------------------------------------
// The CI image

/// Tools the owner approved whose spine Stack row is not written yet: the
/// CI image may install them at any version until the row exists. Each
/// name leaves this list in the change that adds its row, which
/// `pending_stack_rows_are_still_missing_from_the_spine` enforces.
const STACK_ROWS_PENDING: &[&str] = &[];

/// The CI image starts from the official image of the rust-toolchain.toml
/// channel, and every `ARG <TOOL>_VERSION` is the version of `<tool>` in the
/// spine Stack table (any version while its row is pending), with an
/// `ARG <TOOL>_SHA256` of 64 hex digits that a `sha256sum -c` line checks.
fn check_ci_image(
    dockerfile: &str,
    channel: &str,
    stack: &BTreeMap<String, String>,
    pending: &[&str],
) -> Vec<String> {
    let mut problems = Vec::new();
    let base = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("FROM "))
        .and_then(|rest| rest.split_whitespace().find(|word| !word.starts_with("--")))
        .unwrap_or("");
    if !base.starts_with(&format!("rust:{channel}-")) {
        problems.push(format!(
            "{CI_DOCKERFILE} starts FROM `{base}`, not the rust-toolchain.toml channel {channel}"
        ));
    }
    let declared: Vec<(&str, &str)> = dockerfile
        .lines()
        .filter_map(|line| line.strip_prefix("ARG ")?.trim().split_once('='))
        .collect();
    let mut args: BTreeMap<&str, &str> = BTreeMap::new();
    for &(name, value) in &declared {
        if let Some(earlier) = args.insert(name, value)
            && earlier != value
        {
            problems.push(format!(
                "{CI_DOCKERFILE} declares `ARG {name}` twice, as {earlier} and as {value}"
            ));
        }
    }
    let mut tools = 0;
    for (name, version) in &declared {
        let Some(prefix) = name.strip_suffix("_VERSION") else {
            continue;
        };
        tools += 1;
        let tool = prefix.to_ascii_lowercase().replace('_', "-");
        match stack.get(&tool) {
            Some(stack_version) if stack_version == version => {}
            Some(stack_version) => problems.push(format!(
                "{CI_DOCKERFILE} installs `{tool}` {version}; the spine Stack table says {stack_version}"
            )),
            None if pending.contains(&tool.as_str()) => {}
            None => problems.push(format!(
                "{CI_DOCKERFILE} installs `{tool}`, which the spine Stack table does not list"
            )),
        }
        let digest_arg = format!("{prefix}_SHA256");
        if !args
            .get(digest_arg.as_str())
            .is_some_and(|digest| is_hex(digest, 64))
        {
            problems.push(format!(
                "{CI_DOCKERFILE} installs `{tool}` without an `ARG {digest_arg}` of 64 hex digits"
            ));
        }
        let checked = format!("${{{digest_arg}}}");
        if !dockerfile
            .lines()
            .any(|line| line.contains(&checked) && line.contains("sha256sum -c"))
        {
            problems.push(format!(
                "{CI_DOCKERFILE} never checks `{tool}` against {checked} with `sha256sum -c`"
            ));
        }
    }
    if tools == 0 {
        problems.push(format!("{CI_DOCKERFILE} declares no `ARG <TOOL>_VERSION`"));
    }
    problems
}

fn toolchain_channel() -> String {
    toml_at(
        &parse_toml("rust-toolchain.toml", &root_file("rust-toolchain.toml")),
        &["toolchain", "channel"],
    )
    .and_then(toml::Value::as_str)
    .expect("rust-toolchain.toml sets a channel")
    .to_owned()
}

#[test]
fn the_ci_image_carries_the_pinned_toolchain_and_tools() {
    let problems = check_ci_image(
        &root_file(CI_DOCKERFILE),
        &toolchain_channel(),
        &spine_stack(&spine_text()),
        STACK_ROWS_PENDING,
    );
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn pending_stack_rows_are_still_missing_from_the_spine() {
    let stack = spine_stack(&spine_text());
    let listed: Vec<&&str> = STACK_ROWS_PENDING
        .iter()
        .filter(|tool| stack.contains_key(**tool))
        .collect();
    assert!(
        listed.is_empty(),
        "the spine Stack table now lists {listed:?}; remove them from STACK_ROWS_PENDING"
    );
}

#[test]
fn a_ci_image_tool_without_a_checked_digest_fails() {
    let stack = BTreeMap::from([
        ("cargo-deny".to_owned(), "0.22.3".to_owned()),
        ("cargo-audit".to_owned(), "0.23.0".to_owned()),
    ]);
    let digest = "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c";
    let dockerfile = format!(
        "FROM rust:1.2.3-bookworm@sha256:00\n\
         ARG CARGO_DENY_VERSION=0.22.3\n\
         ARG CARGO_DENY_SHA256={digest}\n\
         ARG CARGO_AUDIT_VERSION=0.23.0\n\
         ARG CARGO_AUDIT_SHA256=f035\n\
         ARG TYPOS_VERSION=1.0.0\n\
         ARG TYPOS_SHA256={digest}\n\
         RUN echo \"${{CARGO_DENY_SHA256}}  deny.tar.gz\" | sha256sum -c -; \\\n\
             echo \"${{CARGO_AUDIT_SHA256}}  audit.tgz\" | sha256sum -c -\n"
    );
    let problems = check_ci_image(&dockerfile, "1.2.3", &stack, &["typos"]);
    assert_names(
        &problems,
        "installs `cargo-audit` without an `ARG CARGO_AUDIT_SHA256` of 64 hex digits",
    );
    assert_names(
        &problems,
        "never checks `typos` against ${TYPOS_SHA256} with `sha256sum -c`",
    );
    assert_eq!(problems.len(), 2, "a checked digest passes: {problems:#?}");
    assert_names(
        &check_ci_image(&dockerfile, "1.2.3", &stack, &[]),
        "installs `typos`, which the spine Stack table does not list",
    );
}

#[test]
fn a_ci_image_tool_declared_twice_fails() {
    let stack = BTreeMap::from([("cargo-deny".to_owned(), "0.22.3".to_owned())]);
    let dockerfile = "FROM rust:1.2.3-bookworm@sha256:00\n\
                      ARG CARGO_DENY_VERSION=0.22.3\n\
                      ARG CARGO_DENY_SHA256=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c\n\
                      RUN echo \"${CARGO_DENY_SHA256}  deny.tar.gz\" | sha256sum -c -\n";
    assert!(check_ci_image(dockerfile, "1.2.3", &stack, &[]).is_empty());
    let twice = format!("{dockerfile}ARG CARGO_DENY_VERSION=0.9.9\n");
    let problems = check_ci_image(&twice, "1.2.3", &stack, &[]);
    assert_names(
        &problems,
        "declares `ARG CARGO_DENY_VERSION` twice, as 0.22.3 and as 0.9.9",
    );
    assert_names(&problems, "installs `cargo-deny` 0.9.9");
}

#[test]
fn a_ci_image_base_behind_a_flag_is_read() {
    let stack = BTreeMap::from([("cargo-deny".to_owned(), "0.22.3".to_owned())]);
    let dockerfile = "FROM --platform=linux/amd64 rust:1.2.3-bookworm@sha256:00\n\
                      ARG CARGO_DENY_VERSION=0.22.3\n\
                      ARG CARGO_DENY_SHA256=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c\n\
                      RUN echo \"${CARGO_DENY_SHA256}  deny.tar.gz\" | sha256sum -c -\n";
    assert!(check_ci_image(dockerfile, "1.2.3", &stack, &[]).is_empty());
    assert_names(
        &check_ci_image(dockerfile, "1.2.4", &stack, &[]),
        "starts FROM `rust:1.2.3-bookworm@sha256:00`",
    );
}

#[test]
fn a_ci_image_drifting_from_the_toolchain_or_the_stack_fails() {
    let mut stack = spine_stack(&spine_text());
    let dockerfile = root_file(CI_DOCKERFILE);
    let tool = dockerfile
        .lines()
        .find_map(|line| {
            line.strip_prefix("ARG ")?
                .split_once("_VERSION=")
                .map(|(name, _)| name.to_ascii_lowercase().replace('_', "-"))
        })
        .expect("the CI image declares a tool version");
    stack.insert(tool.clone(), "0.0.0".to_owned());

    let problems = check_ci_image(&dockerfile, "0.0.0", &stack, STACK_ROWS_PENDING);
    assert_names(&problems, "not the rust-toolchain.toml channel 0.0.0");
    assert_names(&problems, &format!("installs `{tool}`"));
    assert_names(&problems, "the spine Stack table says 0.0.0");
}

// ---------------------------------------------------------------------------
// Advisory ignores

/// `deny.toml` and `.cargo/audit.toml` ignore the same advisories, and each
/// deny.toml entry carries a non-blank reason.
fn check_advisory_ignores(deny: &toml::Table, audit: &toml::Table) -> Vec<String> {
    let mut problems = Vec::new();
    let mut denied = BTreeSet::new();
    let entries = toml_at(deny, &["advisories", "ignore"])
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    for entry in entries {
        match (
            entry.as_str(),
            entry.get("id").and_then(toml::Value::as_str),
            entry
                .get("reason")
                .and_then(toml::Value::as_str)
                .filter(|reason| !reason.trim().is_empty()),
        ) {
            (Some(id), _, _) | (None, Some(id), None) => {
                problems.push(format!("deny.toml ignores `{id}` without a reason"));
                denied.insert(id.to_owned());
            }
            (None, Some(id), Some(_)) => {
                denied.insert(id.to_owned());
            }
            (None, None, _) => problems.push(format!("deny.toml ignore entry {entry} has no id")),
        }
    }
    let audited: BTreeSet<String> = strings_at(audit, &["advisories", "ignore"])
        .into_iter()
        .collect();
    for id in denied.difference(&audited) {
        problems.push(format!("`{id}` is ignored in deny.toml only"));
    }
    for id in audited.difference(&denied) {
        problems.push(format!("`{id}` is ignored in .cargo/audit.toml only"));
    }
    problems
}

#[test]
fn advisory_ignores_agree() {
    let audit = parse_toml(".cargo/audit.toml", &root_file(".cargo/audit.toml"));
    let problems = check_advisory_ignores(&deny_toml(), &audit);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn advisory_ignores_that_disagree_fail() {
    let deny = parse_toml(
        "deny",
        "[advisories]\nignore = [{ id = \"RUSTSEC-0000-0001\", reason = \"r\" }, \"RUSTSEC-0000-0002\", { id = \"RUSTSEC-0000-0004\", reason = \"  \" }]\n",
    );
    let audit = parse_toml(
        "audit",
        "[advisories]\nignore = [\"RUSTSEC-0000-0002\", \"RUSTSEC-0000-0003\", \"RUSTSEC-0000-0004\"]\n",
    );
    let problems = check_advisory_ignores(&deny, &audit);
    assert_names(
        &problems,
        "`RUSTSEC-0000-0001` is ignored in deny.toml only",
    );
    assert_names(
        &problems,
        "`RUSTSEC-0000-0003` is ignored in .cargo/audit.toml only",
    );
    assert_names(
        &problems,
        "deny.toml ignores `RUSTSEC-0000-0002` without a reason",
    );
    assert_names(
        &problems,
        "deny.toml ignores `RUSTSEC-0000-0004` without a reason",
    );
}

// ---------------------------------------------------------------------------
// Licenses

/// Whether an SPDX expression is satisfied by the allow list: `OR` needs
/// one allowed side, `AND` both, and `X WITH exception` needs `X`.
fn license_allowed(expression: &str, allowed: &BTreeSet<String>) -> bool {
    let spaced = expression.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut position = 0;
    let result = parse_or(&tokens, &mut position, allowed);
    result == Some(true) && position == tokens.len()
}

fn parse_or(tokens: &[&str], position: &mut usize, allowed: &BTreeSet<String>) -> Option<bool> {
    let mut value = parse_and(tokens, position, allowed)?;
    while tokens.get(*position) == Some(&"OR") {
        *position += 1;
        let right = parse_and(tokens, position, allowed)?;
        value = value || right;
    }
    Some(value)
}

fn parse_and(tokens: &[&str], position: &mut usize, allowed: &BTreeSet<String>) -> Option<bool> {
    let mut value = parse_atom(tokens, position, allowed)?;
    while tokens.get(*position) == Some(&"AND") {
        *position += 1;
        let right = parse_atom(tokens, position, allowed)?;
        value = value && right;
    }
    Some(value)
}

fn parse_atom(tokens: &[&str], position: &mut usize, allowed: &BTreeSet<String>) -> Option<bool> {
    let token = *tokens.get(*position)?;
    *position += 1;
    if token == "(" {
        let value = parse_or(tokens, position, allowed)?;
        (tokens.get(*position) == Some(&")")).then(|| *position += 1)?;
        return Some(value);
    }
    if ["AND", "OR", "WITH", ")"].contains(&token) {
        return None;
    }
    if tokens.get(*position) == Some(&"WITH") {
        tokens.get(*position + 1)?;
        *position += 2;
    }
    Some(allowed.contains(token))
}

#[test]
fn license_expressions_follow_the_allow_list() {
    let allowed = BTreeSet::from(["MIT".to_owned(), "ISC".to_owned(), "Apache-2.0".to_owned()]);
    for yes in [
        "MIT",
        "Apache-2.0 OR MIT",
        "GPL-3.0-only OR MIT",
        "ISC AND (Apache-2.0 OR GPL-2.0-only)",
        "Apache-2.0 WITH LLVM-exception",
    ] {
        assert!(license_allowed(yes, &allowed), "{yes}");
    }
    for no in [
        "MPL-2.0",
        "MIT AND GPL-3.0-only",
        "",
        "MIT OR",
        "(MIT",
        "none",
    ] {
        assert!(!license_allowed(no, &allowed), "{no}");
    }
}

// ---------------------------------------------------------------------------
// THIRD_PARTY.md

type Row = BTreeMap<String, String>;

/// A cell wrapped in one pair of backticks is read without them.
fn cell_value(cell: &str) -> String {
    let cell = cell.trim();
    match cell
        .strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
    {
        Some(inner) if !inner.contains('`') => inner.to_owned(),
        _ => cell.to_owned(),
    }
}

/// The first table of the `## <heading>` section, one map per row from the
/// header cells to the row cells; `columns` must all be present.
fn section_table(text: &str, heading: &str, columns: &[&str]) -> Result<Vec<Row>, String> {
    let marker = format!("## {heading}");
    if !text.lines().any(|line| line.trim_end() == marker) {
        return Err(format!("{THIRD_PARTY} has no `{marker}` section"));
    }
    let lines: Vec<&str> = text
        .lines()
        .skip_while(|line| line.trim_end() != marker)
        .skip(1)
        .take_while(|line| !line.starts_with("## "))
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .collect();
    let split = |line: &str| -> Vec<String> {
        line.trim()
            .trim_matches('|')
            .split('|')
            .map(cell_value)
            .collect()
    };
    let Some(header) = lines.first().map(|line| split(line)) else {
        return Err(format!(
            "the `{marker}` section of {THIRD_PARTY} has no table"
        ));
    };
    for column in columns {
        if !header.iter().any(|cell| cell == column) {
            return Err(format!(
                "the `{marker}` table of {THIRD_PARTY} has no `{column}` column"
            ));
        }
    }
    let mut rows = Vec::new();
    for line in lines.iter().skip(2) {
        let cells = split(line);
        if cells.len() != header.len() {
            return Err(format!(
                "a `{marker}` row of {THIRD_PARTY} has {} cells, not {}: {line}",
                cells.len(),
                header.len()
            ));
        }
        rows.push(header.iter().cloned().zip(cells).collect());
    }
    Ok(rows)
}

fn cell<'a>(row: &'a Row, column: &str) -> &'a str {
    row.get(column).map_or("", String::as_str)
}

const FORK_COLUMNS: &[&str] = &["Fork", "Upstream", "Version", "License", "Status"];
const COPY_COLUMNS: &[&str] = &[
    "File",
    "Copied from",
    "Path",
    "Commit",
    "Copyright",
    "License",
];
const DATA_COLUMNS: &[&str] = &[
    "Data set",
    "File",
    "Source",
    "Version",
    "SHA-256",
    "License",
    "Statement",
];
const PAGES_COLUMNS: &[&str] = &["Package", "Version", "License"];
/// The notices of the packages in the pages, as Vite writes them.
const PAGES_NOTICES: &str = "dist/pages-licenses.md";
/// Licenses a copied file may carry beside the deny.toml allow list, for
/// documentation only (a Markdown file): third-party prose such as the
/// Contributor Covenant, never code.
const DOCUMENTATION_LICENSES: &[&str] = &["CC-BY-4.0"];
const DOCUMENTATION_EXTENSION: &str = ".md";
const FORK_PENDING: &str = "pending";
const FORK_VENDORED: &str = "vendored";
const FORK_README: &str = "README.md";
const LICENSE_NONE: &str = "none";

struct TreeFacts<'a> {
    root: &'a Path,
    layers_forks: &'a BTreeSet<String>,
    allowed: &'a BTreeSet<String>,
    spine: &'a str,
}

fn is_license_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ["LICENSE", "LICENCE", "COPYING"]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// The license files of a fork: at its top, or in a directory named as one
/// (`LICENSES/`), whose name alone proves nothing.
fn license_files(fork: &Path) -> Vec<PathBuf> {
    let files_of = |directory: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(directory)
            .expect("a fork directory is listable")
            .map(|entry| entry.expect("a directory entry").path())
            .collect()
    };
    files_of(fork)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_license_file)
        })
        .flat_map(|path| {
            if path.is_dir() {
                files_of(&path)
            } else {
                vec![path]
            }
        })
        .filter(|path| std::fs::metadata(path).is_ok_and(|file| file.is_file() && file.len() > 0))
        .collect()
}

/// The provenance header of a vendored fork, at the top of its README: the
/// upstream and version of its row, the digest of the archive it was taken
/// from, its license and what was changed.
fn fork_header_problems(row: &Row, fork: &Path) -> Vec<String> {
    let name = cell(row, "Fork");
    let Ok(readme) = std::fs::read_to_string(fork.join(FORK_README)) else {
        return vec![format!("fork `{name}` has no {FORK_README}")];
    };
    let header = header_lines(&readme);
    let value_of = |key: &str| {
        header
            .iter()
            .find_map(|line| line.strip_prefix(key))
            .map_or("", str::trim)
    };
    let source = format!("{} {}", cell(row, "Upstream"), cell(row, "Version"));
    let digest = value_of("SHA-256:");
    [
        (
            PROVENANCE_MARKER,
            value_of(PROVENANCE_MARKER)
                .replace('`', "")
                .ends_with(&source),
        ),
        (
            "SHA-256:",
            digest.len() == 64 && digest.bytes().all(|ch| ch.is_ascii_hexdigit()),
        ),
        ("License:", value_of("License:") == cell(row, "License")),
        (PROVENANCE_CHANGED, !value_of(PROVENANCE_CHANGED).is_empty()),
    ]
    .into_iter()
    .filter(|(_, holds)| !holds)
    .map(|(key, _)| {
        format!("fork `{name}`: the header of its {FORK_README} has no `{key}` line that matches its row")
    })
    .collect()
}

/// The version AD-24 gives a fork: the first word starting with a digit in
/// the parenthesis after its backticked name, so a prefix such as `0.13` of
/// `0.13.3`, or a later version the sentence mentions, never matches.
fn ad24_fork_version<'a>(forks_bullet: &'a str, fork: &str) -> Option<&'a str> {
    let (_, after) = forks_bullet.split_once(&format!("`{fork}` ("))?;
    let parenthesis = after.split(')').next()?;
    parenthesis
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')))
        .find(|word| word.starts_with(|c: char| c.is_ascii_digit()))
        .map(|word| word.trim_end_matches('.'))
}

/// Forks: rows against layers.toml, `third_party/` and AD-24, and the
/// license files and provenance header of each vendored one.
fn check_forks(rows: &[Row], facts: &TreeFacts) -> Vec<String> {
    let mut problems = Vec::new();
    let forks_bullet = ad24_bullet(facts.spine, "Forks").unwrap_or_else(|problem| {
        problems.push(problem);
        String::new()
    });
    let third_party = facts.root.join("third_party");
    let mut recorded = BTreeSet::new();
    for row in rows {
        let name = cell(row, "Fork");
        recorded.insert(name.to_owned());
        if !facts.layers_forks.contains(name) {
            problems.push(format!(
                "{THIRD_PARTY} fork `{name}` is not a fork of layers.toml"
            ));
        }
        let has_directory = third_party.join(name).is_dir();
        match cell(row, "Status") {
            FORK_PENDING if has_directory => problems.push(format!(
                "fork `{name}` has a directory under third_party/ but is marked `{FORK_PENDING}`"
            )),
            FORK_VENDORED if !has_directory => problems.push(format!(
                "fork `{name}` is marked `{FORK_VENDORED}` but third_party/{name} does not exist"
            )),
            FORK_VENDORED => {
                problems.extend(fork_header_problems(row, &third_party.join(name)));
            }
            FORK_PENDING => {}
            other => problems.push(format!(
                "fork `{name}` has status `{other}`, neither `{FORK_PENDING}` nor `{FORK_VENDORED}`"
            )),
        }
        let license = cell(row, "License");
        if !license_allowed(license, facts.allowed) {
            problems.push(format!(
                "fork `{name}`: license `{license}` is not allowed by deny.toml"
            ));
        }
        let version = cell(row, "Version");
        if ad24_fork_version(&forks_bullet, name) != Some(version) {
            problems.push(format!(
                "fork `{name}`: version `{version}` is not the one AD-24 records"
            ));
        }
    }
    for fork in facts.layers_forks.difference(&recorded) {
        problems.push(format!(
            "fork `{fork}` of layers.toml has no {THIRD_PARTY} row"
        ));
    }
    if third_party.is_dir() {
        let entries = std::fs::read_dir(&third_party).expect("third_party/ is listable");
        let mut directories: Vec<PathBuf> = entries
            .map(|entry| entry.expect("a directory entry").path())
            .filter(|path| path.is_dir())
            .collect();
        directories.sort();
        for directory in directories {
            let name = directory
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if !recorded.contains(name) {
                problems.push(format!("`third_party/{name}` has no {THIRD_PARTY} row"));
            }
            if license_files(&directory).is_empty() {
                problems.push(format!("`third_party/{name}` has no license file"));
            }
        }
    }
    problems
}

/// The header lines of a file, comment markers stripped.
fn header_lines(text: &str) -> Vec<String> {
    text.lines()
        .take(PROVENANCE_HEADER_LINES)
        .map(|line| {
            line.trim()
                .trim_start_matches(['#', '/', '!', '*', '<', '-', ' ', '\t'])
                .trim_end()
                .to_owned()
        })
        .collect()
}

/// The header line a copied file carries for one column of its row:
/// `<column>: <value>`, or the value alone when it already starts with the
/// column name (`Copyright 2026 Romain G.`).
fn provenance_line(column: &str, value: &str) -> String {
    if value.starts_with(column) {
        value.to_owned()
    } else {
        format!("{column}: {value}")
    }
}

/// Copied code: each row's license is allowed by deny.toml, or is one of
/// [`DOCUMENTATION_LICENSES`] on a Markdown file; its file carries exactly
/// the provenance line of every column and a non-empty
/// `Changed for Tabellarius:` line, and every
/// file outside `third_party/` (forks have their own rows) whose header has
/// a `Copied from:` line has a row.
fn check_copies(rows: &[Row], facts: &TreeFacts) -> Vec<String> {
    let mut problems = Vec::new();
    let mut recorded = BTreeSet::new();
    for row in rows {
        let file = cell(row, "File");
        recorded.insert(file.to_owned());
        let license = cell(row, "License");
        let documentation =
            file.ends_with(DOCUMENTATION_EXTENSION) && DOCUMENTATION_LICENSES.contains(&license);
        if !documentation && !license_allowed(license, facts.allowed) {
            problems.push(format!(
                "copied file `{file}`: license `{license}` is not allowed by deny.toml \
                 (documentation may also carry {DOCUMENTATION_LICENSES:?})"
            ));
        }
        let path = facts.root.join(file);
        let Ok(text) = std::fs::read_to_string(&path) else {
            problems.push(format!("copied file `{file}` does not exist"));
            continue;
        };
        let header = header_lines(&text);
        for (column, value) in row.iter().filter(|(column, _)| *column != "File") {
            let expected = provenance_line(column, value);
            if value.is_empty() || !header.contains(&expected) {
                problems.push(format!(
                    "copied file `{file}` has no provenance header line `{expected}`"
                ));
            }
        }
        let changed = header.iter().any(|line| {
            line.strip_prefix(PROVENANCE_CHANGED)
                .is_some_and(|change| !change.trim().is_empty())
        });
        if !changed {
            problems.push(format!(
                "copied file `{file}` has no non-empty `{PROVENANCE_CHANGED}` header line"
            ));
        }
    }
    for path in walk(facts.root) {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let file = relative(facts.root, &path);
        if file != THIRD_PARTY
            && !file.starts_with("third_party/")
            && !recorded.contains(&file)
            && header_lines(&text)
                .iter()
                .any(|line| line.starts_with(PROVENANCE_MARKER))
        {
            problems.push(format!(
                "`{file}` has a `{PROVENANCE_MARKER}` header but no {THIRD_PARTY} row"
            ));
        }
    }
    problems
}

fn sha256(path: &Path) -> Option<String> {
    let output = Command::new("sha256sum").arg(path).output().ok()?;
    output.status.success().then(|| {
        String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_owned()
    })
}

/// Embedded data: the file exists with the recorded digest, and its license
/// is allowed, or `none` with a statement.
fn check_embedded_data(rows: &[Row], facts: &TreeFacts) -> Vec<String> {
    let mut problems = Vec::new();
    for row in rows {
        let name = cell(row, "Data set");
        let file = cell(row, "File");
        let path = facts.root.join(file);
        if !path.is_file() {
            problems.push(format!("embedded data `{name}`: `{file}` does not exist"));
        } else {
            let actual = sha256(&path).expect("sha256sum runs (Linux; the CI image)");
            let recorded = cell(row, "SHA-256");
            if actual != recorded {
                problems.push(format!(
                    "embedded data `{name}`: `{file}` has SHA-256 {actual}, not the recorded {recorded}"
                ));
            }
        }
        let license = cell(row, "License");
        let stated = license == LICENSE_NONE && !cell(row, "Statement").is_empty();
        if !stated && !license_allowed(license, facts.allowed) {
            problems.push(format!(
                "embedded data `{name}`: license `{license}` is neither allowed by deny.toml nor `{LICENSE_NONE}` with a statement"
            ));
        }
    }
    problems
}

/// The package, the version and the license of each notice of `text`, where a
/// `## name - version (license)` line stands above its text.
fn page_notices(text: &str) -> BTreeMap<String, (String, String)> {
    let mut notices = BTreeMap::new();
    for notice in text.split("\n## ").skip(1) {
        let (title, body) = notice.split_once('\n').unwrap_or((notice, ""));
        let Some((name, rest)) = title.split_once(" - ") else {
            continue;
        };
        let Some((version, license)) = rest.split_once(" (") else {
            continue;
        };
        if body.contains("Copyright") {
            let license = license.trim_end_matches(')').to_owned();
            notices.insert(name.to_owned(), (version.to_owned(), license));
        }
    }
    notices
}

fn check_pages(rows: &[Row], facts: &TreeFacts) -> Vec<String> {
    let mut problems = Vec::new();
    let text = std::fs::read_to_string(facts.root.join(PAGES_NOTICES)).unwrap_or_default();
    let mut notices = page_notices(&text);
    for row in rows {
        let name = cell(row, "Package");
        let license = cell(row, "License");
        let recorded = (cell(row, "Version").to_owned(), license.to_owned());
        if notices.remove(name) != Some(recorded) {
            problems.push(format!(
                "package `{name}`: {PAGES_NOTICES} has no notice of that version and license"
            ));
        }
        if !license_allowed(license, facts.allowed) {
            problems.push(format!(
                "package `{name}`: license `{license}` is not allowed by deny.toml"
            ));
        }
    }
    for name in notices.keys() {
        problems.push(format!("package `{name}` has no {THIRD_PARTY} row"));
    }
    problems
}

fn check_third_party(text: &str, facts: &TreeFacts) -> Vec<String> {
    let mut problems = Vec::new();
    for (heading, columns, check) in [
        (
            "Forks",
            FORK_COLUMNS,
            check_forks as fn(&[Row], &TreeFacts) -> Vec<String>,
        ),
        ("Copied code", COPY_COLUMNS, check_copies),
        ("Embedded data", DATA_COLUMNS, check_embedded_data),
        ("Code in the pages", PAGES_COLUMNS, check_pages),
    ] {
        match section_table(text, heading, columns) {
            Ok(rows) => {
                let key = columns[0];
                let mut seen = BTreeSet::new();
                for row in &rows {
                    let value = cell(row, key);
                    if !seen.insert(value) {
                        problems.push(format!(
                            "the `## {heading}` table of {THIRD_PARTY} lists {key} `{value}` twice"
                        ));
                    }
                }
                problems.extend(check(&rows, facts));
            }
            Err(problem) => problems.push(problem),
        }
    }
    problems
}

#[test]
fn third_party_md_matches_the_tree() {
    let root = workspace_root();
    let layers_forks = layers_forks();
    let allowed = allowed_licenses();
    let spine = spine_text();
    let facts = TreeFacts {
        root: &root,
        layers_forks: &layers_forks,
        allowed: &allowed,
        spine: &spine,
    };
    let text = root_file(THIRD_PARTY);
    let problems = check_third_party(&text, &facts);
    assert!(problems.is_empty(), "{problems:#?}");
    let copies = section_table(&text, "Copied code", COPY_COLUMNS).expect("the table parses");
    assert!(!copies.is_empty(), "{THIRD_PARTY} records no copied file");
}

/// The top of the README of the fork the fixture tree holds.
const FIXTURE_FORK_README: &str = "<!--
Copied from: crates.io, `smtp-proto` 0.2.5
SHA-256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
License: Apache-2.0 OR MIT
Changed for Tabellarius: strict framing.
-->
";

/// The fixture tree of `tests/policy/third-party.md`: a vendored fork with
/// its license and provenance header, a fork directory with no row and
/// nothing in its license directory, copied files with a full, a loose, an
/// incomplete or no header, an unrecorded copy, and one data file.
fn third_party_fixture_tree(name: &str) -> Scratch {
    let root = scratch_dir(name);
    write(
        &root.join("third_party/smtp-proto-tab/LICENSES/MIT.txt"),
        "MIT\n",
    );
    write(
        &root.join("third_party/smtp-proto-tab/README.md"),
        FIXTURE_FORK_README,
    );
    write(
        &root.join("third_party/smtp-proto-tab/src/lib.rs"),
        "// Copied from: github.com/example/upstream\n",
    );
    write(&root.join("third_party/x/LICENSES/MIT.txt"), "");
    let header = |path: &str, path_line: &str, license_line: &str, changed: &str| {
        format!(
            "# Copied from: github.com/Rwx-G/Lorica\n# {path_line}\n\
             # Commit: 79da8e635ba2158754f5a50fcee103d7f0818bc3\n\
             # Copyright 2026 Romain G.\n# {license_line}\n{changed}\nbody of {path}\n"
        )
    };
    write(
        &root.join("good.txt"),
        &header(
            "good.txt",
            "Path: good.txt",
            "License: Apache-2.0",
            "# Changed for Tabellarius: nothing yet.",
        ),
    );
    write(
        &root.join("loose.txt"),
        &header(
            "loose.txt",
            "Path: elsewhere/loose.txt",
            "License: MIT OR Apache-2.0",
            "# Changed for Tabellarius: nothing yet.",
        ),
    );
    write(
        &root.join("unchanged.txt"),
        &header(
            "unchanged.txt",
            "Path: unchanged.txt",
            "License: Apache-2.0",
            "# Changed for Tabellarius:",
        ),
    );
    let cc_header = |path: &str| {
        format!(
            "<!--\nCopied from: github.com/example/docs\nPath: {path}\n\
             Commit: 0123456789abcdef0123456789abcdef01234567\n\
             Copyright Example contributors\nLicense: CC-BY-4.0\n\
             Changed for Tabellarius: shortened.\n-->\nbody of {path}\n"
        )
    };
    write(&root.join("guide.md"), &cc_header("guide.md"));
    write(&root.join("code-cc.txt"), &cc_header("code-cc.txt"));
    write(&root.join("bare.txt"), "body\n");
    write(
        &root.join("orphan.txt"),
        "// Copied from: github.com/example/elsewhere\nbody\n",
    );
    write(
        &root.join("data/good.bin"),
        "tabellarius embedded data fixture\n",
    );
    write(
        &root.join(PAGES_NOTICES),
        "# Licenses\n\n## kept - 1.0.0 (MIT)\n\nCopyright Example\n\n\
         ## moved - 2.0.0 (MIT)\n\nCopyright Example\n\n\
         ## bare - 1.0.0 (MIT)\n\n\
         ## copyleft - 1.0.0 (GPL-3.0-only)\n\nCopyright Example\n\n\
         ## unlisted - 1.0.0 (MIT)\n\nCopyright Example\n",
    );
    root
}

/// The forks the fixture spine's AD-24 Forks bullet names, so the failure
/// tests depend on neither the real layers.toml nor the real spine.
fn fixture_spine_forks(spine: &str) -> BTreeSet<String> {
    let bullet = ad24_bullet(spine, "Forks").expect("the fixture spine has a Forks bullet");
    bullet
        .split('`')
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|pair| pair[1].starts_with(" ("))
        .map(|pair| pair[0].to_owned())
        .collect()
}

fn fixture_problems(tree: &str) -> Vec<String> {
    fixture_problems_with(tree, &fixture("third-party.md"))
}

/// `third_party_text` checked against the fixture tree and fixture spine.
fn fixture_problems_with(tree: &str, third_party_text: &str) -> Vec<String> {
    let root = third_party_fixture_tree(tree);
    let spine = fixture("third-party-spine.md");
    let layers_forks = fixture_spine_forks(&spine);
    assert!(!layers_forks.is_empty(), "the fixture spine names no fork");
    let allowed = allowed_licenses();
    let facts = TreeFacts {
        root: &root,
        layers_forks: &layers_forks,
        allowed: &allowed,
        spine: &spine,
    };
    check_third_party(third_party_text, &facts)
}

#[test]
fn an_unrecorded_fork_directory_fails() {
    let problems = fixture_problems("third-party-forks");
    assert_names(&problems, "`third_party/x` has no THIRD_PARTY.md row");
    assert_names(&problems, "`third_party/x` has no license file");
    assert!(
        !problems
            .iter()
            .any(|p| p.contains("third_party/smtp-proto-tab")),
        "a vendored fork with a license file passes: {problems:#?}"
    );
}

#[test]
fn a_vendored_fork_without_its_provenance_fails() {
    let text = fixture("third-party.md");
    let rows = section_table(&text, "Forks", FORK_COLUMNS).expect("the table parses");
    let row = rows
        .iter()
        .find(|row| cell(row, "Fork") == "smtp-proto-tab")
        .expect("the fixture records smtp-proto-tab");
    let root = scratch_dir("third-party-fork-header");
    let problems_with = |readme: &str| {
        write(&root.join(FORK_README), readme);
        fork_header_problems(row, &root)
    };
    assert_eq!(problems_with(FIXTURE_FORK_README), Vec::<String>::new());
    for (from, to, line) in [
        ("0.2.5", "0.2.4", PROVENANCE_MARKER),
        ("`smtp-proto`", "`other`", PROVENANCE_MARKER),
        ("cdef\n", "\n", "SHA-256:"),
        ("SHA-256: 0", "SHA-256: x", "SHA-256:"),
        ("Apache-2.0 OR MIT", "MIT", "License:"),
        (" strict framing.", "", PROVENANCE_CHANGED),
    ] {
        let readme = FIXTURE_FORK_README.replacen(from, to, 1);
        assert_ne!(readme, FIXTURE_FORK_README, "{from:?} is in the fixture");
        let problems = problems_with(&readme);
        assert_eq!(problems.len(), 1, "{to:?}: {problems:#?}");
        assert_names(&problems, &format!("has no `{line}` line"));
    }
    let missing = fork_header_problems(row, &root.join("elsewhere"));
    assert_names(&missing, "fork `smtp-proto-tab` has no README.md");
}

#[test]
fn fork_rows_that_drift_fail() {
    let problems = fixture_problems("third-party-fork-rows");
    assert_names(&problems, "fork `calcard-tab`: license `GPL-3.0-only`");
    assert_names(&problems, "fork `calcard-tab`: version `9.9.9`");
    assert_names(&problems, "fork `jmap-tools-tab`: version `0.1` is not");
    assert_names(
        &problems,
        "fork `jmap-tools-tab` is marked `vendored` but third_party/jmap-tools-tab does not exist",
    );
    assert_names(
        &problems,
        "fork `mail-auth-reports-tab` of layers.toml has no THIRD_PARTY.md row",
    );
    assert_names(
        &problems,
        "THIRD_PARTY.md fork `ghost-tab` is not a fork of layers.toml",
    );
    assert!(
        !problems.iter().any(|p| p.contains("fork `smtp-proto-tab`")),
        "a correct fork row passes: {problems:#?}"
    );
}

#[test]
fn copied_files_without_their_header_or_row_fail() {
    let problems = fixture_problems("third-party-copies");
    assert_names(
        &problems,
        "copied file `bare.txt` has no provenance header line `Commit: ",
    );
    assert_names(&problems, "copied file `missing.txt` does not exist");
    assert_names(
        &problems,
        "copied file `loose.txt` has no provenance header line `Path: loose.txt`",
    );
    assert_names(
        &problems,
        "copied file `loose.txt` has no provenance header line `License: Apache-2.0`",
    );
    assert_names(
        &problems,
        "copied file `unchanged.txt` has no non-empty `Changed for Tabellarius:` header line",
    );
    assert_names(
        &problems,
        "`orphan.txt` has a `Copied from:` header but no THIRD_PARTY.md row",
    );
    assert_names(
        &problems,
        "copied file `code-cc.txt`: license `CC-BY-4.0` is not allowed by deny.toml",
    );
    for passing in [
        "`good.txt`",
        "`guide.md`",
        "third_party/smtp-proto-tab/src/lib.rs",
    ] {
        assert!(
            !problems.iter().any(|p| p.contains(passing)),
            "{passing} passes: {problems:#?}"
        );
    }
    assert_eq!(
        problems
            .iter()
            .filter(|p| p.contains("`unchanged.txt`"))
            .count(),
        1,
        "only the change line of unchanged.txt is missing: {problems:#?}"
    );
}

#[test]
fn a_third_party_row_listed_twice_fails() {
    let text = fixture("third-party.md");
    let row = text
        .lines()
        .find(|line| line.starts_with("| `good.txt`"))
        .expect("the fixture records good.txt");
    let doubled = text.replace(row, &format!("{row}\n{row}"));
    assert_names(
        &fixture_problems_with("third-party-duplicates", &doubled),
        "the `## Copied code` table of THIRD_PARTY.md lists File `good.txt` twice",
    );
}

#[test]
fn embedded_data_rows_that_disagree_with_the_tree_fail() {
    let problems = fixture_problems("third-party-data");
    assert_names(
        &problems,
        "embedded data `wrong-digest`: `data/good.bin` has SHA-256",
    );
    assert_names(
        &problems,
        "embedded data `missing`: `data/missing.bin` does not exist",
    );
    assert_names(
        &problems,
        "embedded data `unstated`: license `none` is neither allowed",
    );
    assert_names(
        &problems,
        "embedded data `copyleft`: license `GPL-3.0-only` is neither allowed",
    );
    for passing in ["`good`", "`stated`"] {
        assert!(
            !problems
                .iter()
                .any(|p| p.contains(&format!("embedded data {passing}"))),
            "{passing} passes: {problems:#?}"
        );
    }
}

#[test]
fn packages_of_the_pages_that_disagree_with_their_notices_fail() {
    let problems = fixture_problems("third-party-pages");
    for expected in [
        "package `moved`: dist/pages-licenses.md has no notice",
        "package `bare`: dist/pages-licenses.md has no notice",
        "package `copyleft`: license `GPL-3.0-only` is not allowed",
        "package `unlisted` has no THIRD_PARTY.md row",
    ] {
        assert_names(&problems, expected);
    }
    assert!(!problems.iter().any(|problem| problem.contains("`kept`")));
}

#[test]
fn a_missing_third_party_section_fails() {
    let problems = section_table("# Third party\n", "Forks", FORK_COLUMNS);
    assert!(problems.is_err_and(|p| p.contains("has no `## Forks` section")));
    let problems = section_table(
        "## Forks\n\n| Fork | Version |\n| --- | --- |\n",
        "Forks",
        FORK_COLUMNS,
    );
    assert!(problems.is_err_and(|p| p.contains("has no `Upstream` column")));
}

// ---------------------------------------------------------------------------
// rust-version

/// Every workspace package declares the rust-toolchain.toml channel as its
/// `rust-version` (set once in `[workspace.package]` and inherited).
fn check_rust_versions(metadata: &Metadata, channel: &str) -> Vec<String> {
    metadata
        .packages
        .iter()
        .filter(|package| package.source.is_none())
        .filter(|package| package.rust_version.as_deref() != Some(channel))
        .map(|package| {
            format!(
                "`{}` declares rust-version {:?}, not the rust-toolchain.toml channel {channel}",
                package.name, package.rust_version
            )
        })
        .collect()
}

#[test]
fn every_crate_declares_the_pinned_toolchain_as_its_rust_version() {
    let problems = check_rust_versions(&real_metadata(), &toolchain_channel());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_crate_without_the_pinned_rust_version_fails() {
    let mut metadata = real_metadata();
    let local = metadata
        .packages
        .iter_mut()
        .find(|package| package.source.is_none())
        .expect("the workspace has a package");
    local.rust_version = None;
    let name = local.name.clone();
    let problems = check_rust_versions(&metadata, &toolchain_channel());
    assert_eq!(
        problems,
        [format!(
            "`{name}` declares rust-version None, not the rust-toolchain.toml channel {}",
            toolchain_channel()
        )]
    );
}

// ---------------------------------------------------------------------------
// Fork guards

/// `owner/name` of this repository, from `[workspace.package] repository`.
fn repository_slug() -> String {
    let url = toml_at(&cargo_toml(), &["workspace", "package", "repository"])
        .and_then(toml::Value::as_str)
        .expect("Cargo.toml names the repository")
        .to_owned();
    url.strip_prefix("https://github.com/")
        .expect("the repository is on GitHub")
        .trim_end_matches('/')
        .to_owned()
}

/// The condition every job of a scheduled workflow carries, exactly.
fn fork_guard(slug: &str) -> String {
    format!("github.repository == '{slug}'")
}

/// `line` without its YAML comment: from a `#` that starts the line or
/// follows whitespace, outside quotes.
fn strip_yaml_comment(line: &str) -> &str {
    let mut quote = None;
    let mut previous = ' ';
    for (at, c) in line.char_indices() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' && previous.is_whitespace() => return line[..at].trim_end(),
            None => {}
        }
        previous = c;
    }
    line.trim_end()
}

/// `line` with each quoted string replaced by its content when that is a
/// plain word (a quoted key) and by `_` otherwise, so a value that merely
/// mentions a key does not read as one.
fn unquoted(line: &str) -> String {
    let mut out = String::new();
    let mut quoted: Option<(char, String)> = None;
    for c in line.chars() {
        match &mut quoted {
            Some((open, content)) if c == *open => {
                let word = content
                    .chars()
                    .all(|c| c.is_alphanumeric() || "_-".contains(c));
                out.push_str(if word && !content.is_empty() {
                    content
                } else {
                    "_"
                });
                quoted = None;
            }
            Some((_, content)) => content.push(c),
            None if c == '"' || c == '\'' => quoted = Some((c, String::new())),
            None => out.push(c),
        }
    }
    out
}

/// Whether a workflow runs on a schedule: a `schedule` key or list entry,
/// in block or flow style, quoted or not, whatever comment follows.
fn is_scheduled(text: &str) -> bool {
    const KEY: &str = "schedule";
    text.lines()
        .map(|line| unquoted(strip_yaml_comment(line)))
        .any(|line| {
            line.match_indices(KEY).any(|(at, _)| {
                let before = line[..at].chars().next_back();
                let after = line[at + KEY.len()..].trim_start();
                let word_starts = !before.is_some_and(|c| c.is_alphanumeric() || "_-.".contains(c));
                word_starts
                    && (after.starts_with(':') || after.starts_with(',') || after.starts_with(']'))
            })
        })
}

/// Every job of a scheduled workflow carries exactly `if: <guard>`, so it
/// runs in this repository only: a fork's schedule would spend its owner's
/// minutes on our long jobs, and a condition that merely contains the guard
/// (`guard || always()`) would not stop it.
fn check_fork_guards(file: &str, text: &str, guard: &str) -> Vec<String> {
    if !is_scheduled(text) {
        return Vec::new();
    }
    let mut jobs: Vec<(String, usize, bool)> = Vec::new();
    let mut in_jobs = false;
    for (index, raw) in text.lines().enumerate() {
        let line = strip_yaml_comment(raw);
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        let job = line
            .strip_prefix("  ")
            .and_then(|rest| rest.strip_suffix(':'))
            .filter(|id| {
                !id.is_empty()
                    && id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            });
        if let Some(id) = job {
            jobs.push((id.to_owned(), index + 1, false));
        } else if let Some(condition) = line.strip_prefix("    if:")
            && let Some(current) = jobs.last_mut()
        {
            current.2 = condition.trim() == guard;
        }
    }
    jobs.into_iter()
        .filter(|(_, _, guarded)| !guarded)
        .map(|(id, line, _)| {
            format!("{file}:{line}: job `{id}` of a scheduled workflow lacks exactly `if: {guard}`")
        })
        .collect()
}

#[test]
fn scheduled_workflows_run_every_job_in_this_repository_only() {
    let root = workspace_root();
    let guard = fork_guard(&repository_slug());
    let mut scheduled = 0;
    let mut problems = Vec::new();
    for path in walk(&root.join(".github/workflows")) {
        let file = relative(&root, &path);
        let text = read(&path);
        if is_scheduled(&text) {
            scheduled += 1;
        }
        problems.extend(check_fork_guards(&file, &text, &guard));
    }
    assert!(scheduled > 0, "no workflow runs on a schedule");
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The tiers scripts/check.sh accepts, from the pattern that checks its
/// argument.
fn tiers(script: &str) -> Vec<&str> {
    let accepted = script
        .lines()
        .map(str::trim)
        .find_map(|line| {
            line.strip_suffix(") ;;")
                .filter(|line| line.starts_with("pr|"))
        })
        .expect("scripts/check.sh checks its argument");
    accepted.split('|').collect()
}

#[test]
fn every_tier_is_documented_and_run_by_a_workflow() {
    let root = workspace_root();
    let script = read(&root.join("scripts/check.sh"));
    let workflows: Vec<String> = walk(&root.join(".github/workflows"))
        .iter()
        .map(|path| read(path))
        .collect();
    let table = read(&root.join("docs/testing.md"));
    let guide = read(&root.join("CONTRIBUTING.md"));
    for tier in tiers(&script) {
        // The PR tier is the one without an argument.
        let command = match tier {
            "pr" => "sh scripts/check.sh".to_owned(),
            other => format!("sh scripts/check.sh {other}"),
        };
        assert!(
            table.contains(&format!("| {tier} | `{command}` |")),
            "docs/testing.md has no row for the tier {tier}"
        );
        assert!(
            guide.lines().any(|line| line
                .split_once('#')
                .is_some_and(|(start, _)| start.trim() == command)),
            "CONTRIBUTING.md does not list the tier {tier}"
        );
        assert!(
            workflows
                .iter()
                .flat_map(|workflow| workflow.lines())
                .any(|line| line.trim() == format!("run: sh scripts/check.sh {tier}")),
            "no workflow runs the tier {tier}"
        );
    }
}

#[test]
fn a_scheduled_job_without_the_exact_guard_fails() {
    let guard = fork_guard("example/repo");
    let workflow = format!(
        "on:\n  schedule: # nightly\n    - cron: \"0 0 * * *\"\njobs:\n  guarded:\n    if: {guard} # here only\n    \
         runs-on: ubuntu-24.04\n  open:\n    runs-on: ubuntu-24.04\n    steps:\n      - if: {guard}\n  \
         widened:\n    if: {guard} || always()\n"
    );
    assert_eq!(
        check_fork_guards("nightly.yml", &workflow, &guard),
        [
            format!(
                "nightly.yml:8: job `open` of a scheduled workflow lacks exactly `if: {guard}`"
            ),
            format!(
                "nightly.yml:12: job `widened` of a scheduled workflow lacks exactly `if: {guard}`"
            ),
        ]
    );
    let on_push = workflow.replace("schedule:", "push:");
    assert!(check_fork_guards("pr.yml", &on_push, &guard).is_empty());
}

#[test]
fn a_schedule_is_found_in_every_yaml_style() {
    for scheduled in [
        "on:\n  schedule:\n    - cron: '0 0 * * *'\n",
        "on:\n  schedule:   # nightly\n    - cron: '0 0 * * *'\n",
        "on: { schedule: [{ cron: '0 0 * * *' }] }\n",
        "on:\n  \"schedule\":\n    - cron: '0 0 * * *'\n",
        "on: [push, schedule]\n",
    ] {
        assert!(is_scheduled(scheduled), "not found in {scheduled:?}");
    }
    for unscheduled in [
        "on:\n  push:\n# schedule:\n",
        "on:\n  push: # no schedule: here\n",
        "jobs:\n  a:\n    name: rescheduled\n",
        "env:\n  NOTE: 'schedule: later'\n",
    ] {
        assert!(!is_scheduled(unscheduled), "found in {unscheduled:?}");
    }
}

// ---------------------------------------------------------------------------
// Dependabot

const DEPENDABOT: &str = ".github/dependabot.yml";

/// One `updates` entry of dependabot.yml.
#[derive(Debug, Default)]
struct UpdateBlock {
    ecosystem: String,
    directories: BTreeSet<String>,
    ignored: BTreeSet<String>,
    interval: String,
}

/// The `updates` entries, read from the flat layout dependabot.yml keeps:
/// `directory:` or a `directories:` list, `interval:`, and the items of
/// `ignore:`. An ignored `- dependency-name:` counts only when nothing
/// narrows it (`versions:` or `update-types:` under the same item), since a
/// narrowed ignore still lets some updates through.
fn dependabot_updates(text: &str) -> Vec<UpdateBlock> {
    const NARROWING: [&str; 2] = ["versions:", "update-types:"];
    let unquote = |value: &str| value.trim().trim_matches(['"', '\'']).to_owned();
    let indent = |line: &str| line.len() - line.trim_start().len();
    let mut blocks: Vec<UpdateBlock> = Vec::new();
    let mut in_directories = false;
    let mut ignore_indent: Option<usize> = None;
    // The ignore item being read: its name, the indent of its dash, and
    // whether a qualifier narrows it.
    let mut item: Option<(String, usize, bool)> = None;
    for raw in text.lines() {
        let line = strip_yaml_comment(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let depth = indent(line);
        if let Some((name, dash, narrowed)) = item.take() {
            if depth > dash {
                let narrows = NARROWING.iter().any(|key| trimmed.starts_with(key));
                item = Some((name, dash, narrowed || narrows));
                continue;
            }
            if !narrowed && let Some(block) = blocks.last_mut() {
                block.ignored.insert(name);
            }
        }
        if ignore_indent.is_some_and(|ignore| depth <= ignore) {
            ignore_indent = None;
        }
        if let Some(ecosystem) = trimmed.strip_prefix("- package-ecosystem:") {
            blocks.push(UpdateBlock {
                ecosystem: unquote(ecosystem),
                ..UpdateBlock::default()
            });
            in_directories = false;
            continue;
        }
        let Some(block) = blocks.last_mut() else {
            continue;
        };
        if in_directories {
            if let Some(entry) = trimmed
                .strip_prefix("- ")
                .filter(|entry| !entry.contains(':'))
            {
                block.directories.insert(unquote(entry));
                continue;
            }
            in_directories = false;
        }
        if trimmed == "directories:" {
            in_directories = true;
        } else if trimmed == "ignore:" {
            ignore_indent = Some(depth);
        } else if let Some(directory) = trimmed.strip_prefix("directory:") {
            block.directories.insert(unquote(directory));
        } else if let Some(interval) = trimmed.strip_prefix("interval:") {
            block.interval = unquote(interval);
        } else if ignore_indent.is_some()
            && let Some(name) = trimmed.strip_prefix("- dependency-name:")
        {
            item = Some((unquote(name), depth, false));
        }
    }
    if let Some((name, _, false)) = item
        && let Some(block) = blocks.last_mut()
    {
        block.ignored.insert(name);
    }
    blocks
}

/// What dependabot.yml must cover, read from the tree.
struct DependabotFacts {
    /// Directories holding a committed Cargo.lock: spikes and fixtures
    /// aside, and not [`FUZZ_LOCK`], which scripts/check.sh derives from the
    /// root lock and Dependabot must not resolve on its own.
    lock_dirs: BTreeSet<String>,
    /// Directories holding a Dockerfile with a registry base image.
    dockerfile_dirs: BTreeSet<String>,
    /// Directories holding a Compose file.
    compose_dirs: BTreeSet<String>,
    /// Directories holding a lock file of npm or pnpm.
    npm_dirs: BTreeSet<String>,
    /// The packages of the catalog of `frontend/`, which the spine pins.
    npm_pins: BTreeSet<String>,
    /// Crates pinned with `=`: the exact-pins list and the `=`
    /// requirements of `[workspace.dependencies]`.
    exact_pins: BTreeSet<String>,
    /// The base image of the CI image, which moves with rust-toolchain.toml.
    toolchain_image: String,
}

/// `/` for the root, `/<dir>` otherwise, as dependabot.yml writes them.
fn dependabot_dir(relative_file: &str) -> String {
    match relative_file.rsplit_once('/') {
        Some((dir, _)) => format!("/{dir}"),
        None => "/".to_owned(),
    }
}

fn dependabot_facts() -> DependabotFacts {
    let root = workspace_root();
    let mut facts = DependabotFacts {
        lock_dirs: BTreeSet::new(),
        dockerfile_dirs: BTreeSet::new(),
        compose_dirs: BTreeSet::new(),
        npm_dirs: BTreeSet::new(),
        npm_pins: frontend_catalog().into_keys().collect(),
        exact_pins: exact_pins().into_iter().collect(),
        toolchain_image: String::new(),
    };
    for (name, spec) in real_workspace_dependencies() {
        let version = spec
            .as_str()
            .or_else(|| spec.get("version").and_then(toml::Value::as_str))
            .unwrap_or("");
        if is_exact(version) {
            facts.exact_pins.insert(name);
        }
    }
    for path in walk(&root) {
        let file = relative(&root, &path);
        if file.starts_with("spikes/") || file.starts_with("tests/fixtures/") {
            continue;
        }
        if (file.ends_with("/Cargo.lock") || file == "Cargo.lock") && file != FUZZ_LOCK {
            facts.lock_dirs.insert(dependabot_dir(&file));
        }
        if file.ends_with("/package-lock.json") || file.ends_with("/pnpm-lock.yaml") {
            facts.npm_dirs.insert(dependabot_dir(&file));
        }
        match pinned_kind(&file) {
            Some(PinnedKind::Compose) => {
                facts.compose_dirs.insert(dependabot_dir(&file));
            }
            Some(PinnedKind::Dockerfile) => {
                let registry_base = read(&path).lines().any(|line| {
                    line.split_whitespace()
                        .next()
                        .is_some_and(|word| word.eq_ignore_ascii_case("FROM"))
                        && line.split_whitespace().any(is_pinned_image)
                });
                if registry_base {
                    facts.dockerfile_dirs.insert(dependabot_dir(&file));
                }
            }
            _ => {}
        }
    }
    let ci_image = root_file(CI_DOCKERFILE);
    facts.toolchain_image = ci_image
        .lines()
        .find_map(|line| line.strip_prefix("FROM "))
        .and_then(|rest| rest.split_whitespace().find(|word| !word.starts_with("--")))
        .and_then(|image| image.split([':', '@']).next())
        .unwrap_or("")
        .to_owned();
    facts
}

fn check_dependabot(text: &str, facts: &DependabotFacts) -> Vec<String> {
    let blocks = dependabot_updates(text);
    let mut problems = Vec::new();
    let block = |ecosystem: &str| blocks.iter().find(|block| block.ecosystem == ecosystem);
    let mut covers = |ecosystem: &str, wanted: &BTreeSet<String>| match block(ecosystem) {
        Some(found) => {
            for dir in wanted.difference(&found.directories) {
                problems.push(format!(
                    "{DEPENDABOT}: the {ecosystem} updates miss `{dir}`"
                ));
            }
            for dir in found.directories.difference(wanted) {
                problems.push(format!(
                    "{DEPENDABOT}: the {ecosystem} updates name `{dir}`, which holds nothing to update"
                ));
            }
        }
        None => problems.push(format!("{DEPENDABOT} has no {ecosystem} updates")),
    };
    covers("cargo", &facts.lock_dirs);
    covers("docker", &facts.dockerfile_dirs);
    covers("docker-compose", &facts.compose_dirs);
    covers("npm", &facts.npm_dirs);
    if block("github-actions").is_none() {
        problems.push(format!("{DEPENDABOT} has no github-actions updates"));
    }
    if let Some(cargo) = block("cargo") {
        for pin in facts.exact_pins.difference(&cargo.ignored) {
            problems.push(format!(
                "{DEPENDABOT}: the cargo updates do not ignore the exact pin `{pin}`"
            ));
        }
        for name in cargo.ignored.difference(&facts.exact_pins) {
            problems.push(format!(
                "{DEPENDABOT}: the cargo updates ignore `{name}`, which is not an exact pin"
            ));
        }
    }
    if let Some(npm) = block("npm") {
        for name in facts.npm_pins.symmetric_difference(&npm.ignored) {
            problems.push(format!(
                "{DEPENDABOT}: the npm updates and the catalog of frontend/ disagree on `{name}`"
            ));
        }
    }
    if let Some(docker) = block("docker")
        && !docker.ignored.contains(&facts.toolchain_image)
    {
        problems.push(format!(
            "{DEPENDABOT}: the docker updates do not ignore `{}`, which moves with rust-toolchain.toml",
            facts.toolchain_image
        ));
    }
    for found in &blocks {
        if found.interval != "weekly" {
            problems.push(format!(
                "{DEPENDABOT}: the {} updates run `{}`, not weekly",
                found.ecosystem, found.interval
            ));
        }
    }
    problems
}

#[test]
fn dependabot_covers_every_manifest_and_ignores_the_exact_pins() {
    let facts = dependabot_facts();
    assert!(
        facts.lock_dirs.contains("/"),
        "the walk must find the root lock file: {:?}",
        facts.lock_dirs
    );
    let problems = check_dependabot(&root_file(DEPENDABOT), &facts);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn dependabot_drifting_from_the_tree_fails() {
    let facts = dependabot_facts();
    let pin = facts
        .exact_pins
        .iter()
        .next()
        .expect("Cargo.toml pins a crate")
        .clone();
    // The cargo updates moved from the root to the fuzz crate, whose lock
    // file is derived from the root's and never resolved by Dependabot.
    let text = root_file(DEPENDABOT)
        .replace(&format!("      - dependency-name: \"{pin}\"\n"), "")
        .replace(
            "  - package-ecosystem: cargo\n    directory: \"/\"\n",
            "  - package-ecosystem: cargo\n    directories:\n      - \"/fuzz\"\n",
        )
        .replace("interval: weekly", "interval: daily");
    let problems = check_dependabot(&text, &facts);
    assert_names(
        &problems,
        &format!("the cargo updates do not ignore the exact pin `{pin}`"),
    );
    assert_names(&problems, "the cargo updates miss `/`");
    assert_names(
        &problems,
        "the cargo updates name `/fuzz`, which holds nothing to update",
    );
    assert_names(
        &problems,
        "the github-actions updates run `daily`, not weekly",
    );
    let without_npm =
        root_file(DEPENDABOT).replace("package-ecosystem: npm", "package-ecosystem: x");
    assert_names(
        &check_dependabot(&without_npm, &facts),
        &format!("{DEPENDABOT} has no npm updates"),
    );
    let svelte = "      - dependency-name: \"svelte\"\n";
    let without_svelte = root_file(DEPENDABOT).replace(svelte, "");
    assert_names(
        &check_dependabot(&without_svelte, &facts),
        "the npm updates and the catalog of frontend/ disagree on `svelte`",
    );
    let without_rust = root_file(DEPENDABOT).replace(
        &format!("      - dependency-name: \"{}\"\n", facts.toolchain_image),
        "",
    );
    assert_names(
        &check_dependabot(&without_rust, &facts),
        &format!(
            "the docker updates do not ignore `{}`",
            facts.toolchain_image
        ),
    );
}

/// The packages that `frontend/pnpm-workspace.yaml` names, with their versions.
fn frontend_catalog() -> BTreeMap<String, String> {
    let workspace = root_file("frontend/pnpm-workspace.yaml");
    let unquoted = |text: &str| text.trim().trim_matches('"').to_owned();
    workspace
        .lines()
        .skip_while(|line| *line != "catalog:")
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .map(|line| line.rsplit_once(": ").expect("a package and its version"))
        .map(|(name, version)| (unquoted(name), unquoted(version)))
        .collect()
}

/// The web interface is built with what the spine names, and each package comes
/// from the catalog, so that no other version of one gets in beside it.
#[test]
fn the_frontend_is_built_with_the_versions_of_the_spine() {
    let stack: BTreeMap<String, String> = spine_stack(&spine_text())
        .into_iter()
        .map(|(name, version)| {
            let name = name.split(" (").next().unwrap_or(&name).to_owned();
            (name, version)
        })
        .collect();
    let catalog = frontend_catalog();
    assert!(!catalog.is_empty());
    for (name, version) in &catalog {
        assert_eq!(stack.get(name), Some(version), "{name}");
    }
    let json =
        |name: &str| -> serde_json::Value { serde_json::from_str(&root_file(name)).expect("JSON") };
    let root = json("frontend/package.json");
    let node = root_file("frontend/.nvmrc");
    assert_eq!(stack["node"], node.trim());
    assert_eq!(root["engines"]["node"], node.trim());
    let pnpm = format!("pnpm@{}", stack["pnpm"]);
    assert_eq!(root["packageManager"], pnpm.as_str());
    let packages = ["frontend/admin/package.json", "frontend/ui/package.json"].map(json);
    for package in packages.iter().chain([&root]) {
        for kind in ["dependencies", "devDependencies"] {
            for (name, version) in package[kind].as_object().into_iter().flatten() {
                let is_ours = version == "workspace:*";
                assert!(is_ours || version == "catalog:", "{name} {version}");
            }
        }
    }
}

/// The browsers of the image are those of one version of the library, which
/// finds no other. They come from two registries, so an update of one alone has
/// to wait for the other. axe-core is the one package beside it, under a license that
/// the owner accepted for a tool.
#[test]
fn the_browsers_of_the_e2e_image_are_those_of_the_library() {
    let lock = root_file("tests/e2e/browser/package-lock.json");
    let lock: serde_json::Value = serde_json::from_str(&lock).expect("JSON");
    let packages = lock["packages"].as_object().expect("the packages");
    let library = &packages["node_modules/playwright"]["version"];
    let library = library.as_str().expect("a version");
    let dockerfile = root_file("tests/e2e/browser/Dockerfile");
    let image = format!("FROM mcr.microsoft.com/playwright:v{library}-noble@sha256:");
    assert!(
        dockerfile.lines().any(|line| line.starts_with(&image)),
        "the image is not the one of Playwright {library}"
    );
    for (name, package) in packages.iter().filter(|(name, _)| !name.is_empty()) {
        let integrity = package["integrity"].as_str();
        assert!(
            integrity.is_some_and(|digest| digest.starts_with("sha512-")),
            "{name} is not pinned by its digest"
        );
        let license = match name.as_str() {
            "node_modules/axe-core" => "MPL-2.0",
            _ => "Apache-2.0",
        };
        assert_eq!(package["license"], license, "{name}");
    }
}

#[test]
fn only_an_unqualified_ignore_counts() {
    let text = "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: \"/\"\n    \
                schedule:\n      interval: weekly\n    allow:\n      - dependency-name: \"allowed\"\n    \
                groups:\n      crates:\n        patterns: [\"*\"]\n    ignore:\n      \
                - dependency-name: \"whole\" # every update\n      - dependency-name: \"some\"\n        \
                versions: [\">= 2\"]\n      - dependency-name: \"minor\"\n        \
                update-types: [\"version-update:semver-minor\"]\n      - dependency-name: \"last\"\n";
    let blocks = dependabot_updates(text);
    assert_eq!(blocks.len(), 1);
    assert_eq!(
        blocks[0].ignored,
        BTreeSet::from(["whole".to_owned(), "last".to_owned()])
    );
}

// ---------------------------------------------------------------------------
// Lock files shared with the fuzz crate

/// The versions of each registry package of a Cargo.lock, by name.
fn lock_versions(name: &str, text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let lock = parse_toml(name, text);
    let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in lock
        .get("package")
        .and_then(toml::Value::as_array)
        .unwrap_or_else(|| panic!("{name} lists packages"))
    {
        if package.get("source").is_none() {
            continue;
        }
        let field = |key: &str| {
            package
                .get(key)
                .and_then(toml::Value::as_str)
                .unwrap_or_else(|| panic!("a package of {name} has a {key}"))
                .to_owned()
        };
        versions
            .entry(field("name"))
            .or_default()
            .insert(field("version"));
    }
    versions
}

/// A crate both lock files hold resolves to the same versions in each, so
/// the fuzz targets exercise the code the server ships. The derivation of
/// [`FUZZ_LOCK`] by scripts/check.sh is what keeps this true; the check
/// catches a derivation that stops doing so.
fn check_shared_lock_versions(root_lock: &str, fuzz_lock: &str) -> Vec<String> {
    let root = lock_versions("Cargo.lock", root_lock);
    let fuzz = lock_versions(FUZZ_LOCK, fuzz_lock);
    root.iter()
        .filter_map(|(name, versions)| {
            let other = fuzz.get(name)?;
            (other != versions).then(|| {
                format!("`{name}` is {versions:?} in Cargo.lock but {other:?} in {FUZZ_LOCK}")
            })
        })
        .collect()
}

const FUZZ_LOCK: &str = "fuzz/Cargo.lock";

/// The fuzz crate's lock file, which is not committed: scripts/check.sh
/// derives it from Cargo.lock before the workspace tests run.
fn read_fuzz_lock() -> String {
    std::fs::read_to_string(workspace_root().join(FUZZ_LOCK)).unwrap_or_else(|error| {
        panic!(
            "cannot read {FUZZ_LOCK} ({error}): scripts/check.sh derives it from \
             Cargo.lock, so run the tests through `sh scripts/check.sh`"
        )
    })
}

#[test]
fn crates_shared_with_the_fuzz_crate_have_the_same_versions() {
    let root_lock = root_file("Cargo.lock");
    let fuzz_lock = read_fuzz_lock();
    let shared = lock_versions("Cargo.lock", &root_lock)
        .keys()
        .filter(|name| lock_versions(FUZZ_LOCK, &fuzz_lock).contains_key(*name))
        .count();
    assert!(shared > 0, "the lock files share no crate");
    let problems = check_shared_lock_versions(&root_lock, &fuzz_lock);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_crate_at_another_version_in_the_fuzz_lock_fails() {
    let root_lock = root_file("Cargo.lock");
    let (name, version) = {
        let versions = lock_versions("Cargo.lock", &root_lock);
        let fuzz = lock_versions(FUZZ_LOCK, &read_fuzz_lock());
        let (name, versions) = versions
            .into_iter()
            .find(|(name, versions)| versions.len() == 1 && fuzz.contains_key(name))
            .expect("a shared crate with one version");
        (name, versions.into_iter().next().expect("one version"))
    };
    let fuzz_lock = read_fuzz_lock().replace(
        &format!("name = \"{name}\"\nversion = \"{version}\""),
        &format!("name = \"{name}\"\nversion = \"0.0.0-moved\""),
    );
    assert_names(
        &check_shared_lock_versions(&root_lock, &fuzz_lock),
        &format!("`{name}` is {{\"{version}\"}} in Cargo.lock but {{\"0.0.0-moved\"}}"),
    );
}

// ---------------------------------------------------------------------------
// The fuzz crate's deny policy

const FUZZ_DENY: &str = "fuzz/deny.toml";

/// The package name of the fuzz crate, from its manifest.
fn fuzz_package() -> String {
    toml_at(
        &parse_toml("fuzz/Cargo.toml", &root_file("fuzz/Cargo.toml")),
        &["package", "name"],
    )
    .and_then(toml::Value::as_str)
    .expect("the fuzz crate names its package")
    .to_owned()
}

/// `fuzz/deny.toml` is the root policy with two kinds of difference, both
/// for crates the binary never builds: license exceptions, each for a
/// crate only the fuzz crate's lock file holds, and the fuzz crate itself
/// added as a wrapper of a banned crate. Nothing the server ships gains an
/// exception.
fn check_fuzz_deny(
    root_deny: &toml::Table,
    fuzz_deny: &toml::Table,
    root_lock: &str,
    fuzz_lock: &str,
    fuzz_package: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut comparable = fuzz_deny.clone();
    let exceptions = comparable
        .get_mut("licenses")
        .and_then(toml::Value::as_table_mut)
        .and_then(|licenses| licenses.remove("exceptions"));
    let bans = comparable
        .get_mut("bans")
        .and_then(|bans| bans.get_mut("deny"))
        .and_then(toml::Value::as_array_mut);
    for ban in bans.into_iter().flatten() {
        if let Some(wrappers) = ban.get_mut("wrappers").and_then(toml::Value::as_array_mut) {
            wrappers.retain(|wrapper| wrapper.as_str() != Some(fuzz_package));
        }
    }
    if &comparable != root_deny {
        problems.push(format!(
            "{FUZZ_DENY} differs from deny.toml beyond its license exceptions and `{fuzz_package}` wrappers"
        ));
    }
    let root_crates = lock_versions("Cargo.lock", root_lock);
    let fuzz_crates = lock_versions(FUZZ_LOCK, fuzz_lock);
    let exceptions = exceptions
        .as_ref()
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    for exception in exceptions {
        let name = exception
            .get("crate")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        if root_crates.contains_key(name) || !fuzz_crates.contains_key(name) {
            problems.push(format!(
                "{FUZZ_DENY} excepts `{name}`, which is not a crate of the fuzz crate alone"
            ));
        }
    }
    problems
}

#[test]
fn the_fuzz_deny_policy_is_the_root_policy_plus_fuzz_only_exceptions() {
    let problems = check_fuzz_deny(
        &deny_toml(),
        &parse_toml(FUZZ_DENY, &root_file(FUZZ_DENY)),
        &root_file("Cargo.lock"),
        &read_fuzz_lock(),
        &fuzz_package(),
    );
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_fuzz_deny_policy_drifting_from_the_root_fails() {
    let fuzz_text = root_file(FUZZ_DENY);
    let mut fuzz_deny = parse_toml(FUZZ_DENY, &fuzz_text);
    fuzz_deny
        .get_mut("licenses")
        .and_then(toml::Value::as_table_mut)
        .expect("a licenses table")
        .insert(
            "exceptions".to_owned(),
            toml::Value::Array(vec![toml::Value::Table(toml::Table::from_iter([
                ("crate".to_owned(), toml::Value::String("serde".to_owned())),
                (
                    "allow".to_owned(),
                    toml::Value::Array(vec![toml::Value::String("NCSA".to_owned())]),
                ),
            ]))]),
        );
    let mut widened = fuzz_deny.clone();
    widened
        .get_mut("bans")
        .and_then(|bans| bans.get_mut("deny"))
        .and_then(toml::Value::as_array_mut)
        .and_then(|bans| bans.first_mut())
        .and_then(toml::Value::as_table_mut)
        .expect("a ban")
        .insert(
            "wrappers".to_owned(),
            toml::Value::Array(vec![toml::Value::String("another-crate".to_owned())]),
        );
    fuzz_deny.insert("extra".to_owned(), toml::Value::Boolean(true));
    for drifted in [&fuzz_deny, &widened] {
        assert_names(
            &check_fuzz_deny(
                &deny_toml(),
                drifted,
                &root_file("Cargo.lock"),
                &read_fuzz_lock(),
                &fuzz_package(),
            ),
            "differs from deny.toml beyond its license exceptions",
        );
    }
    let problems = check_fuzz_deny(
        &deny_toml(),
        &fuzz_deny,
        &root_file("Cargo.lock"),
        &read_fuzz_lock(),
        &fuzz_package(),
    );
    assert_names(
        &problems,
        "excepts `serde`, which is not a crate of the fuzz crate alone",
    );
}

/// The root policy alone refuses the fuzz crate's graph on its NCSA
/// license, so the exception lives only in the fuzz crate's policy.
#[test]
fn the_root_policy_refuses_ncsa() {
    // `cargo deny --locked` needs the derived lock file: without it, fail
    // with the message that names its source rather than a deny error.
    read_fuzz_lock();
    let (passed, diagnostics) = cargo_deny(&workspace_root().join("fuzz/Cargo.toml"), "licenses");
    assert!(
        !passed,
        "deny.toml accepted the fuzz crate's licenses:\n{diagnostics}"
    );
    assert!(
        diagnostics.contains("NCSA") && diagnostics.contains("rejected"),
        "deny.toml did not refuse NCSA:\n{diagnostics}"
    );
}

// ---------------------------------------------------------------------------
// DCO

const DEPENDABOT_AUTHOR: &str =
    "--author=dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>";
const ANN: &str = "--author=Ann Example <ann@example.com>";

/// A scratch repository: an unsigned base commit, then commits signed off
/// by their author, not signed off, signed off by someone else, and one
/// from Dependabot without a sign-off. Returns it, the base commit, the
/// signed commit and the commit before Dependabot's.
fn dco_fixture() -> (Scratch, String, String, String) {
    let repo = scratch_dir("dco");
    git(&repo, &["init", "-q"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "base"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    git(
        &repo,
        &[
            "commit",
            "-q",
            "--allow-empty",
            ANN,
            "-m",
            "signed by its author",
            "-m",
            "Signed-off-by: Ann Example <ann@example.com>",
        ],
    );
    let signed = git(&repo, &["rev-parse", "HEAD"]);
    git(
        &repo,
        &["commit", "-q", "--allow-empty", ANN, "-m", "not signed"],
    );
    git(
        &repo,
        &[
            "commit",
            "-q",
            "--allow-empty",
            ANN,
            "-m",
            "signed by another",
            "-m",
            "Signed-off-by: Bob Example <bob@example.com>",
        ],
    );
    let before_dependabot = git(&repo, &["rev-parse", "HEAD"]);
    git(
        &repo,
        &[
            "commit",
            "-q",
            "--allow-empty",
            DEPENDABOT_AUTHOR,
            "-m",
            "chore(deps): bump a crate",
        ],
    );
    (repo, base, signed, before_dependabot)
}

/// The DCO environment the workflow sets.
const DCO_VARIABLES: [&str; 4] = [
    "DCO_EVENT",
    "DCO_PR_AUTHOR",
    "DCO_HEAD_REPOSITORY",
    "DCO_REPOSITORY",
];

fn run_dco(repo: &Path, base: &str, head: &str, env: &[(&str, &str)]) -> (bool, String) {
    let mut command = Command::new("sh");
    command
        .arg(workspace_root().join("scripts/dco.sh"))
        .args([base, head])
        .current_dir(repo);
    for variable in DCO_VARIABLES {
        command.env_remove(variable);
    }
    command.envs(env.iter().copied());
    let output = command.output().expect("sh runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn a_commit_without_its_authors_sign_off_fails_the_dco_check() {
    let (repo, base, signed, _) = dco_fixture();
    let (passed, report) = run_dco(&repo, &base, "HEAD", &[]);
    assert!(
        !passed,
        "the DCO check accepted unsigned commits:\n{report}"
    );
    for unsigned in ["not signed", "signed by another"] {
        assert!(
            report.contains(&format!(
                " {unsigned}: no Signed-off-by: Ann Example <ann@example.com>"
            )),
            "the report does not name `{unsigned}`:\n{report}"
        );
    }
    assert!(
        report.contains(" chore(deps): bump a crate: no Signed-off-by: dependabot[bot]"),
        "a Dependabot commit nothing vouches for passes:\n{report}"
    );
    assert!(!report.contains("signed by its author"), "{report}");
    let (passed, report) = run_dco(&repo, &base, &signed, &[]);
    assert!(passed, "a signed-off commit fails:\n{report}");
}

#[test]
fn dependabot_is_exempt_only_when_the_workflow_vouches_for_it() {
    let (repo, base, _, before) = dco_fixture();
    let repository = "example/repo";
    let pull_request = [
        ("DCO_EVENT", "pull_request"),
        ("DCO_PR_AUTHOR", "dependabot[bot]"),
        ("DCO_HEAD_REPOSITORY", repository),
        ("DCO_REPOSITORY", repository),
    ];
    let (passed, report) = run_dco(&repo, &before, "HEAD", &pull_request);
    assert!(passed, "Dependabot's own pull request fails:\n{report}");
    let (passed, report) = run_dco(&repo, &before, "HEAD", &[("DCO_EVENT", "push")]);
    assert!(passed, "a push of a Dependabot commit fails:\n{report}");

    let from_a_fork = [
        ("DCO_EVENT", "pull_request"),
        ("DCO_PR_AUTHOR", "dependabot[bot]"),
        ("DCO_HEAD_REPOSITORY", "someone/fork"),
        ("DCO_REPOSITORY", repository),
    ];
    let by_someone_else = [
        ("DCO_EVENT", "pull_request"),
        ("DCO_PR_AUTHOR", "someone"),
        ("DCO_HEAD_REPOSITORY", repository),
        ("DCO_REPOSITORY", repository),
    ];
    for env in [&from_a_fork[..], &by_someone_else[..], &[]] {
        let (passed, report) = run_dco(&repo, &before, "HEAD", env);
        assert!(
            !passed,
            "a forged Dependabot commit passes with {env:?}:\n{report}"
        );
    }
    let (passed, report) = run_dco(&repo, &base, "HEAD", &pull_request);
    assert!(
        !passed && report.contains(" not signed: ") && !report.contains("bump a crate"),
        "the exemption reaches another author, or misses Dependabot:\n{report}"
    );
}

#[test]
fn a_merge_commit_is_checked_like_any_other() {
    let repo = scratch_dir("dco-merge");
    let signed = |message: &str| {
        git(
            &repo,
            &[
                "commit",
                "-q",
                "--allow-empty",
                ANN,
                "-m",
                message,
                "-m",
                "Signed-off-by: Ann Example <ann@example.com>",
            ],
        );
    };
    git(&repo, &["init", "-q"]);
    signed("base");
    let base = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["switch", "-q", "-c", "side"]);
    signed("on the side");
    git(&repo, &["switch", "-q", "main"]);
    signed("on main");
    git(
        &repo,
        &["merge", "-q", "--no-ff", "side", "-m", "merge side"],
    );
    let (passed, report) = run_dco(&repo, &base, "HEAD", &[]);
    assert!(!passed, "an unsigned merge passes:\n{report}");
    assert!(
        report.contains(" merge side: no Signed-off-by: Fixture <fixture@example.com>"),
        "the report does not name the merge:\n{report}"
    );
    assert!(
        !report.contains("on the side") && !report.contains("on main"),
        "{report}"
    );
}

#[test]
fn a_range_without_commits_fails_the_dco_check() {
    let (repo, base, _, _) = dco_fixture();
    let (passed, report) = run_dco(&repo, "HEAD", "HEAD", &[]);
    assert!(
        !passed && report.contains("no commit in"),
        "an empty range passes:\n{report}"
    );
    let unknown = "0123456789abcdef0123456789abcdef01234567";
    let (passed, report) = run_dco(&repo, unknown, "HEAD", &[]);
    assert!(!passed, "an unknown base passes:\n{report}");
    let (passed, report) = run_dco(&repo, &base, unknown, &[]);
    assert!(!passed, "an unknown head passes:\n{report}");
}

#[test]
fn a_new_branch_checks_every_commit_it_reaches() {
    let (repo, _, _, _) = dco_fixture();
    let zeros = "0".repeat(40);
    let (passed, report) = run_dco(&repo, &zeros, "HEAD", &[("DCO_EVENT", "push")]);
    assert!(!passed, "{report}");
    assert!(
        report.contains(" base: no Signed-off-by: Fixture <fixture@example.com>"),
        "the first commit was not checked:\n{report}"
    );
}

/// A Docker that only writes down what it is asked, and whose container goes on
/// until it is killed by its name.
const FAKE_DOCKER: &str = r#"#!/bin/sh
case "$1" in
kill) printf '%s' "$2" >"$FAKE/killed" ;;
run)
  case "$*" in
  *score_mail\ /mail*)
    trap '' HUP INT TERM
    printf '%s\n' "$@" >"$FAKE/asked.part"
    mv "$FAKE/asked.part" "$FAKE/asked"
    while [ ! -e "$FAKE/killed" ]; do sleep 0.05; done
    exit 137
    ;;
  esac
  ;;
esac
"#;

/// The container has somebody's mail, so it goes with who asked for it.
#[test]
fn a_signal_ends_the_container_that_measures_the_mail() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;
    for signal in ["INT", "TERM", "HUP"] {
        let scratch = scratch_dir(&format!("score-mail-{signal}"));
        let (spam, ham) = (scratch.join("spam, \"old\""), scratch.join("ham"));
        for directory in [&spam, &ham] {
            std::fs::create_dir_all(directory).expect("created");
        }
        let docker = scratch.join("docker");
        std::fs::write(&docker, FAKE_DOCKER).expect("written");
        let executable = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&docker, executable).expect("set");
        let path = std::env::var("PATH").expect("a path");
        let mut script = Command::new("sh")
            .arg(workspace_root().join("scripts/score-mail.sh"))
            .args([&spam, &ham])
            .env("FAKE", &*scratch)
            .env("PATH", format!("{}:{path}", scratch.display()))
            .spawn()
            .expect("sh runs");
        let mut waits = 0;
        let mut wait = || {
            waits += 1;
            assert!(waits < 3_000, "nothing came of {signal}");
            std::thread::sleep(Duration::from_millis(20));
        };
        while !scratch.join("asked").exists() {
            wait();
        }
        let sent = Command::new("kill")
            .args(["-s", signal, &script.id().to_string()])
            .status();
        assert!(sent.expect("kill runs").success());
        let status = loop {
            if let Some(status) = script.try_wait().expect("its status") {
                break status;
            }
            wait();
        };
        assert_eq!(status.code(), Some(130), "{signal}");
        let asked = read(&scratch.join("asked"));
        let asked: Vec<_> = asked.lines().collect();
        let name = asked.iter().position(|argument| *argument == "--name");
        let killed = read(&scratch.join("killed"));
        assert_eq!(name.map(|at| asked[at + 1]), Some(&*killed), "{asked:?}");
        assert!(asked.contains(&"--init"), "{asked:?}");
        // Neither a comma nor a quote in the name of a folder ends the field.
        let source = spam.display().to_string().replace('"', "\"\"");
        let mount = format!("type=bind,\"source={source}\",target=/mail/spam,readonly");
        assert!(asked.contains(&&*mount), "{asked:?}");
    }
}

/// Which letters look alike and which script each is of come from the same version of
/// Unicode: else a letter the table does not have would count as one that is safe.
#[test]
fn the_table_of_what_looks_alike_is_of_the_unicode_of_the_workspace() {
    let metadata = real_metadata();
    let mut data = metadata.packages.iter();
    let data = data.find(|package| package.name == "icu_properties_data");
    let manifest = data.and_then(|package| package.manifest_path.as_deref());
    let source = manifest.expect("in the graph").with_file_name("src/lib.rs");
    let source = std::fs::read_to_string(source).expect("the crate is there");
    let [major, minor, update] = tabellarius_types::lookalike::UNICODE_VERSION;
    let version = format!("{major}.{minor}.{update}");
    let stated = format!("Unicode version {version}");
    assert!(
        source.contains(&stated),
        "icu_properties_data is not of {version}"
    );
}
