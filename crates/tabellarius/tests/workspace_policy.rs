//! Workspace policy: the crate layer allow-list (AD-2), the unsafe policy
//! (AD-15), the overflow checks of the parsers, the clock gate, the build
//! context of the end-to-end harness and the tests it runs, and the commit
//! scopes, checked against
//! `layers.toml`, `cargo metadata`, the crate roots, `CONTRIBUTING.md` and
//! the spine's AD-2 and commit scope tables; and the text hygiene of every
//! file git tracks or would track (no em dash, emoji or carriage return),
//! with the typos configuration that runs beside it.
//!
//! Every expectation comes from `layers.toml`, `cargo metadata`, git or
//! `.gitattributes`; the fixtures under `tests/policy/` and the scratch
//! trees the tests build only exercise the failure paths.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;
use tabellarius_types::egress::Egress;
use tabellarius_types::limits::GLIBC_MALLOC_ARENAS;

mod common;
#[path = "common/emoji_data.rs"]
mod emoji_data;
use common::{
    SPINE, Scratch, assert_names, backticked, read, scratch_dir, spine_text, workspace_root,
};

const SPINE_AD2_HEADING: &str = "### AD-2:";
const BINARY_PACKAGE: &str = "tabellarius";
const CRATE_PACKAGE_PREFIX: &str = "tabellarius-";

// ---------------------------------------------------------------------------
// layers.toml

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layers {
    rules: Rules,
    crates: BTreeMap<String, CrateRow>,
    #[serde(default)]
    forks: BTreeMap<String, ForkRow>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    implicit: Vec<String>,
    no_same_layer_edges: Vec<u8>,
    pure_layers: Vec<u8>,
    impure_packages: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CrateRow {
    layer: u8,
    #[serde(default)]
    may_depend_on: Vec<String>,
    #[serde(default)]
    may_depend_on_every_crate: bool,
    #[serde(default)]
    unsafe_code: UnsafeLevel,
    #[serde(default)]
    #[expect(
        dead_code,
        reason = "a documented mark of layers.toml that no check reads yet"
    )]
    table_owner: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForkRow {
    layer: u8,
    used_by: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum UnsafeLevel {
    #[default]
    Forbid,
    Deny,
}

impl UnsafeLevel {
    fn attribute(self) -> &'static str {
        match self {
            Self::Forbid => "#![forbid(unsafe_code)]",
            Self::Deny => "#![deny(unsafe_code)]",
        }
    }
}

impl Layers {
    fn parse(text: &str) -> Self {
        toml::from_str(text).unwrap_or_else(|error| panic!("layers.toml does not parse: {error}"))
    }

    fn layer_of(&self, row: &str) -> Option<u8> {
        self.crates
            .get(row)
            .map(|crate_row| crate_row.layer)
            .or_else(|| self.forks.get(row).map(|fork| fork.layer))
    }

    /// The row of a local package: `tabellarius` for the binary,
    /// `<name>` for `tabellarius-<name>`, the package name for a fork.
    fn row_of_package(&self, package: &str) -> String {
        if self.forks.contains_key(package) || package == BINARY_PACKAGE {
            return package.to_owned();
        }
        package
            .strip_prefix(CRATE_PACKAGE_PREFIX)
            .unwrap_or(package)
            .to_owned()
    }

    /// Every edge the table allows, with `may_depend_on_every_crate`
    /// expanded and fork `used_by` turned into edges.
    fn listed_edges(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (name, row) in &self.crates {
            let targets = graph.entry(name.clone()).or_default();
            if row.may_depend_on_every_crate {
                targets.extend(self.crates.keys().filter(|other| *other != name).cloned());
            }
            targets.extend(row.may_depend_on.iter().cloned());
        }
        for (fork, row) in &self.forks {
            for user in &row.used_by {
                graph.entry(user.clone()).or_default().insert(fork.clone());
            }
        }
        graph
    }
}

/// Every reason the edge `from -> to` breaks the table. Both ends must have
/// a row; a missing row is reported by the caller.
fn edge_problems(layers: &Layers, from: &str, to: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let (Some(from_layer), Some(to_layer)) = (layers.layer_of(from), layers.layer_of(to)) else {
        return problems;
    };
    if let Some(fork) = layers.forks.get(to) {
        if !fork.used_by.iter().any(|user| user == from) {
            problems.push(format!(
                "fork `{to}` is used by `{from}`, which its `used_by` in layers.toml does not list"
            ));
        }
    } else if !layers.rules.implicit.iter().any(|implicit| implicit == to) {
        let listed = layers.crates.get(from).is_some_and(|row| {
            row.may_depend_on_every_crate || row.may_depend_on.iter().any(|edge| edge == to)
        });
        if !listed {
            problems.push(format!(
                "edge `{from} -> {to}` is not listed in the `{from}` row of layers.toml"
            ));
        }
    }
    if to_layer > from_layer {
        problems.push(format!(
            "edge `{from} -> {to}` points upward: L{from_layer} -> L{to_layer}"
        ));
    }
    if to_layer == from_layer && layers.rules.no_same_layer_edges.contains(&from_layer) {
        problems.push(format!(
            "edge `{from} -> {to}` joins two L{from_layer} crates"
        ));
    }
    problems
}

/// Every cycle found by a depth-first walk, written `a -> b -> a`.
fn cycles(graph: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        OnStack,
        Done,
    }

    fn visit(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        marks: &mut BTreeMap<String, Mark>,
        stack: &mut Vec<String>,
        found: &mut Vec<String>,
    ) {
        marks.insert(node.to_owned(), Mark::OnStack);
        stack.push(node.to_owned());
        for next in graph.get(node).into_iter().flatten() {
            match marks.get(next.as_str()) {
                Some(Mark::OnStack) => {
                    let start = stack.iter().position(|entry| entry == next).unwrap_or(0);
                    let mut path = stack[start..].to_vec();
                    path.push(next.clone());
                    found.push(format!("dependency cycle: {}", path.join(" -> ")));
                }
                Some(Mark::Done) => {}
                None => visit(next, graph, marks, stack, found),
            }
        }
        stack.pop();
        marks.insert(node.to_owned(), Mark::Done);
    }

    let mut marks = BTreeMap::new();
    let mut found = Vec::new();
    for node in graph.keys() {
        if !marks.contains_key(node.as_str()) {
            visit(node, graph, &mut marks, &mut Vec::new(), &mut found);
        }
    }
    found
}

/// The table on its own: names resolve, listed edges keep the layer rules
/// and form no cycle.
fn check_layers(layers: &Layers) -> Vec<String> {
    let mut problems = Vec::new();
    for name in layers.forks.keys() {
        if layers.crates.contains_key(name) {
            problems.push(format!(
                "`{name}` is both a crate row and a fork in layers.toml"
            ));
        }
    }
    for implicit in &layers.rules.implicit {
        if !layers.crates.contains_key(implicit) {
            problems.push(format!(
                "implicit crate `{implicit}` has no row in layers.toml"
            ));
        }
    }
    for (name, row) in &layers.crates {
        for edge in &row.may_depend_on {
            if !layers.crates.contains_key(edge) {
                problems.push(format!(
                    "row `{name}` lists `{edge}`, which is not a crate row of layers.toml"
                ));
            }
        }
    }
    for (fork, row) in &layers.forks {
        for user in &row.used_by {
            if !layers.crates.contains_key(user) {
                problems.push(format!(
                    "fork `{fork}` is used by `{user}`, which is not a crate row of layers.toml"
                ));
            }
        }
    }
    let graph = layers.listed_edges();
    for (from, targets) in &graph {
        for to in targets {
            problems.extend(edge_problems(layers, from, to));
        }
    }
    problems.extend(cycles(&graph));
    problems
}

// ---------------------------------------------------------------------------
// cargo metadata

#[derive(Debug, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    workspace_root: PathBuf,
    resolve: Resolve,
}

#[derive(Debug, Deserialize)]
struct Package {
    id: String,
    name: String,
    #[serde(default)]
    version: String,
    source: Option<String>,
    manifest_path: PathBuf,
    #[serde(default)]
    targets: Vec<Target>,
    /// The features the package declares.
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct Target {
    src_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
struct Node {
    id: String,
    deps: Vec<NodeDep>,
    /// The features enabled on the package in this graph.
    #[serde(default)]
    features: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct NodeDep {
    pkg: String,
    dep_kinds: Vec<DepKind>,
}

#[derive(Debug, Deserialize)]
struct DepKind {
    kind: Option<String>,
}

impl NodeDep {
    fn is_normal(&self) -> bool {
        self.dep_kinds.iter().any(|kind| kind.kind.is_none())
    }
}

impl Metadata {
    fn parse(text: &str) -> Self {
        serde_json::from_str(text)
            .unwrap_or_else(|error| panic!("metadata does not parse: {error}"))
    }

    fn package(&self, id: &str) -> &Package {
        self.packages
            .iter()
            .find(|package| package.id == id)
            .unwrap_or_else(|| panic!("resolve names `{id}`, which is not a package"))
    }
}

/// The dependency graph against the table: every local package has a row
/// and its conventional name and directory, every local edge is allowed,
/// there is no cycle, and pure layers reach no impure package.
///
/// A package is local when it comes from a path, or when its name is a fork
/// of layers.toml wherever it comes from, so a fork pulled from a registry
/// or git still follows the fork rules.
fn check_graph(layers: &Layers, metadata: &Metadata) -> Vec<String> {
    let mut problems = Vec::new();
    let local_packages: Vec<&Package> = metadata
        .packages
        .iter()
        .filter(|package| package.source.is_none() || layers.forks.contains_key(&package.name))
        .collect();
    let local_rows: BTreeMap<&str, String> = local_packages
        .iter()
        .map(|package| (package.id.as_str(), layers.row_of_package(&package.name)))
        .collect();

    for package in &local_packages {
        let row = &local_rows[package.id.as_str()];
        if layers.layer_of(row).is_none() {
            problems.push(format!(
                "package `{}` has no row `{row}` in layers.toml",
                package.name
            ));
            continue;
        }
        problems.extend(naming_problems(
            layers,
            &metadata.workspace_root,
            package,
            row,
        ));
    }

    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &metadata.resolve.nodes {
        let Some(from) = local_rows.get(node.id.as_str()) else {
            continue;
        };
        let targets = graph.entry(from.clone()).or_default();
        for dep in &node.deps {
            if let Some(to) = local_rows.get(dep.pkg.as_str()) {
                targets.insert(to.clone());
            }
        }
    }
    for (from, targets) in &graph {
        for to in targets {
            problems.extend(edge_problems(layers, from, to));
        }
    }
    problems.extend(cycles(&graph));
    problems.extend(impurities(layers, metadata, &local_rows));
    problems
}

/// A crate row is the package `tabellarius-<row>` (the binary:
/// `tabellarius`) in `crates/<row>`; a fork is the package `<fork>` in
/// `third_party/<fork>`.
fn naming_problems(
    layers: &Layers,
    workspace_root: &Path,
    package: &Package,
    row: &str,
) -> Vec<String> {
    let (expected_name, expected_dir) = if layers.forks.contains_key(row) {
        (row.to_owned(), workspace_root.join("third_party").join(row))
    } else if row == BINARY_PACKAGE {
        (row.to_owned(), workspace_root.join("crates").join(row))
    } else {
        (
            format!("{CRATE_PACKAGE_PREFIX}{row}"),
            workspace_root.join("crates").join(row),
        )
    };
    let mut problems = Vec::new();
    if package.name != expected_name {
        problems.push(format!(
            "package `{}` must be named `{expected_name}`",
            package.name
        ));
    }
    let manifest_dir = package.manifest_path.parent().unwrap_or(Path::new(""));
    if manifest_dir != expected_dir {
        problems.push(format!(
            "package `{}` must live in {}, not {}",
            package.name,
            expected_dir.display(),
            manifest_dir.display()
        ));
    }
    problems
}

/// Each impure package a pure-layer crate reaches through normal
/// dependencies, with the first path found.
fn impurities(
    layers: &Layers,
    metadata: &Metadata,
    local_rows: &BTreeMap<&str, String>,
) -> Vec<String> {
    let normal_deps: BTreeMap<&str, Vec<&str>> = metadata
        .resolve
        .nodes
        .iter()
        .map(|node| {
            let deps = node
                .deps
                .iter()
                .filter(|dep| dep.is_normal())
                .map(|dep| dep.pkg.as_str())
                .collect();
            (node.id.as_str(), deps)
        })
        .collect();

    let mut problems = Vec::new();
    for (&start, row) in local_rows {
        let Some(layer) = layers.layer_of(row) else {
            continue;
        };
        if !layers.rules.pure_layers.contains(&layer) {
            continue;
        }
        let mut parent: BTreeMap<&str, &str> = BTreeMap::new();
        let mut queue = VecDeque::from([start]);
        while let Some(current) = queue.pop_front() {
            for &next in normal_deps.get(current).into_iter().flatten() {
                if next == start || parent.contains_key(next) {
                    continue;
                }
                parent.insert(next, current);
                let name = &metadata.package(next).name;
                if layers.rules.impure_packages.contains(name) {
                    let mut path = vec![name.as_str()];
                    let mut step = current;
                    while step != start {
                        path.push(metadata.package(step).name.as_str());
                        step = parent[step];
                    }
                    path.push(metadata.package(start).name.as_str());
                    path.reverse();
                    problems.push(format!(
                        "L{layer} crate `{row}` reaches `{name}`: {}",
                        path.join(" -> ")
                    ));
                } else {
                    queue.push_back(next);
                }
            }
        }
    }
    problems
}

/// The crate root must set the `unsafe_code` level of its row, and only
/// that one.
fn check_unsafe_root(layers: &Layers, row: &str, root: &str, text: &str) -> Option<String> {
    let expected = layers
        .crates
        .get(row)
        .map_or(UnsafeLevel::Forbid, |r| r.unsafe_code);
    let has = |level: UnsafeLevel| {
        text.lines().any(|line| {
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            compact == level.attribute()
        })
    };
    let other = match expected {
        UnsafeLevel::Forbid => UnsafeLevel::Deny,
        UnsafeLevel::Deny => UnsafeLevel::Forbid,
    };
    if has(other) {
        return Some(format!(
            "crate `{row}` sets `{}` in {root}; its row in layers.toml requires `{}`",
            other.attribute(),
            expected.attribute()
        ));
    }
    if !has(expected) {
        return Some(format!(
            "crate `{row}` root {root} lacks `{}`",
            expected.attribute()
        ));
    }
    None
}

// ---------------------------------------------------------------------------
// The spine's AD-2 table

#[derive(Debug, Default)]
struct SpineRow {
    layer: u8,
    every_crate: bool,
    depends_on: BTreeSet<String>,
}

/// The AD-2 table: the first table of the AD-2 section, which ends at the
/// next heading. A row may name several crates; a `;` in its dependency
/// cell pairs groups with crates in order, otherwise every crate of the row
/// gets the whole cell.
fn parse_spine_table(spine: &str) -> Result<BTreeMap<String, SpineRow>, String> {
    let table: Vec<&str> = spine
        .lines()
        .skip_while(|line| !line.starts_with(SPINE_AD2_HEADING))
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .collect();
    if table.is_empty() {
        return Err(format!("no table in the `{SPINE_AD2_HEADING}` section"));
    }
    let mut rows = BTreeMap::new();
    for line in table {
        let cells: Vec<&str> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        let [names, layer, depends_on] = cells[..] else {
            return Err(format!("spine AD-2 row is not three cells: {line}"));
        };
        let names = backticked(names);
        let layer: u8 = layer
            .strip_prefix('L')
            .and_then(|digits| digits.parse().ok())
            .ok_or_else(|| format!("spine AD-2 row has no layer: {line}"))?;
        let every_crate = depends_on == "every crate";
        let groups: Vec<Vec<String>> = depends_on.split(';').map(backticked).collect();
        if groups.len() > 1 && groups.len() != names.len() {
            return Err(format!(
                "spine AD-2 row pairs {} groups with {} crates: {line}",
                groups.len(),
                names.len()
            ));
        }
        for (index, name) in names.into_iter().enumerate() {
            let group = if groups.len() > 1 {
                &groups[index]
            } else {
                &groups[0]
            };
            let row = SpineRow {
                layer,
                every_crate,
                depends_on: group.iter().cloned().collect(),
            };
            if rows.insert(name.clone(), row).is_some() {
                return Err(format!("spine AD-2 table names `{name}` twice"));
            }
        }
    }
    Ok(rows)
}

/// `layers.toml` and the spine table say the same thing: rows, layers,
/// edges and fork users. The implicit crates are no spine row.
fn check_spine(layers: &Layers, spine: &str) -> Vec<String> {
    let spine_rows = match parse_spine_table(spine) {
        Ok(rows) => rows,
        Err(problem) => return vec![problem],
    };
    let is_implicit = |name: &str| {
        layers
            .rules
            .implicit
            .iter()
            .any(|implicit| implicit == name)
    };
    let mut problems = Vec::new();

    for name in layers.crates.keys().filter(|name| !is_implicit(name)) {
        if !spine_rows.contains_key(name) {
            problems.push(format!(
                "layers.toml row `{name}` is not in the spine AD-2 table"
            ));
        }
    }
    for fork in layers.forks.keys() {
        if !spine_rows.values().any(|row| row.depends_on.contains(fork)) {
            problems.push(format!(
                "fork `{fork}` of layers.toml is not named in the spine AD-2 table"
            ));
        }
    }
    for (name, spine_row) in &spine_rows {
        let Some(row) = layers.crates.get(name) else {
            problems.push(format!("spine AD-2 row `{name}` has no row in layers.toml"));
            continue;
        };
        if row.layer != spine_row.layer {
            problems.push(format!(
                "`{name}` is L{} in layers.toml and L{} in the spine",
                row.layer, spine_row.layer
            ));
        }
        if row.may_depend_on_every_crate != spine_row.every_crate {
            problems.push(format!(
                "`{name}` may depend on every crate in one of layers.toml and the spine only"
            ));
        }

        let mut spine_crates = BTreeSet::new();
        let mut spine_forks = BTreeSet::new();
        for edge in spine_row
            .depends_on
            .iter()
            .filter(|edge| !is_implicit(edge))
        {
            if layers.crates.contains_key(edge) {
                spine_crates.insert(edge.clone());
            } else if layers.forks.contains_key(edge) {
                spine_forks.insert(edge.clone());
            } else {
                problems.push(format!(
                    "spine row `{name}` lists `{edge}`, which is neither a crate nor a fork of layers.toml"
                ));
            }
        }
        let toml_crates: BTreeSet<String> = row.may_depend_on.iter().cloned().collect();
        let toml_forks: BTreeSet<String> = layers
            .forks
            .iter()
            .filter(|(_, fork)| fork.used_by.contains(name))
            .map(|(fork, _)| fork.clone())
            .collect();
        for (side, only) in [
            ("the spine", spine_crates.difference(&toml_crates)),
            ("layers.toml", toml_crates.difference(&spine_crates)),
            ("the spine", spine_forks.difference(&toml_forks)),
            ("layers.toml", toml_forks.difference(&spine_forks)),
        ] {
            for edge in only {
                problems.push(format!("edge `{name} -> {edge}` is only in {side}"));
            }
        }
    }
    problems
}

// ---------------------------------------------------------------------------
// clippy.toml

#[derive(Debug, Deserialize)]
struct ClippyConf {
    #[serde(rename = "disallowed-methods")]
    disallowed_methods: Vec<DisallowedMethod>,
}

#[derive(Debug, Deserialize)]
struct DisallowedMethod {
    path: String,
    #[serde(rename = "allow-invalid", default)]
    allow_invalid: bool,
}

/// The banned functions behind a feature the path does not name, as it does for
/// a module, with that feature.
const GATED_FUNCTIONS: [(&str, &str); 4] = [
    (
        "hyper_util::client::legacy::Client::builder",
        "client-legacy",
    ),
    ("hyper_util::client::legacy::Builder::new", "client-legacy"),
    ("hickory_resolver::Resolver::builder", "system-config"),
    ("hickory_resolver::Resolver::builder_tokio", "system-config"),
];

impl DisallowedMethod {
    /// The first path segment, spelled as a package name with `-`.
    fn package(&self) -> String {
        self.path
            .split("::")
            .next()
            .unwrap_or_default()
            .replace('_', "-")
    }

    /// The feature that may gate the path: the one of [`GATED_FUNCTIONS`],
    /// or the second path segment, the module for a path into a crate.
    fn gate(&self) -> Option<&str> {
        GATED_FUNCTIONS
            .iter()
            .find(|(path, _)| *path == self.path)
            .map(|(_, feature)| *feature)
            .or_else(|| self.path.split("::").nth(1))
    }

    /// Whether clippy can resolve the path in `metadata`'s graph: its crate
    /// is there and, when the crate gates the path's module behind a
    /// feature of the same name (`tokio::time` behind `time`) or the
    /// function behind one of [`GATED_FUNCTIONS`], that feature is enabled.
    fn resolvable_in(&self, metadata: &Metadata) -> bool {
        let package = self.package();
        metadata
            .packages
            .iter()
            .filter(|p| p.name.replace('_', "-") == package)
            .any(|p| match self.gate() {
                Some(feature) if p.features.contains_key(feature) => metadata
                    .resolve
                    .nodes
                    .iter()
                    .any(|node| node.id == p.id && node.features.iter().any(|f| f == feature)),
                _ => true,
            })
    }
}

/// `allow-invalid` is for a path clippy cannot resolve yet, because its
/// crate, or the feature gating it, is not in the graph; once it
/// is, the flag would hide a mistyped, inert path.
fn check_allow_invalid(conf: &ClippyConf, metadata: &Metadata) -> Vec<String> {
    conf.disallowed_methods
        .iter()
        .filter(|entry| entry.allow_invalid)
        .filter(|entry| entry.resolvable_in(metadata))
        .map(|entry| {
            format!(
                "clippy.toml entry `{}` keeps `allow-invalid` although `{}` is in the dependency graph with what gates it",
                entry.path,
                entry.package()
            )
        })
        .collect()
}

/// The other side: clippy only warns of a path that it cannot resolve, and the
/// entry looks like a ban that holds. The standard library is in no graph.
fn check_resolvable(conf: &ClippyConf, metadata: &Metadata) -> Vec<String> {
    conf.disallowed_methods
        .iter()
        .filter(|entry| !entry.allow_invalid && entry.package() != "std")
        .filter(|entry| !entry.resolvable_in(metadata))
        .map(|entry| {
            format!(
                "clippy.toml entry `{}` bans nothing: no crate enables what gates it, and it lacks `allow-invalid`",
                entry.path
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Inputs

fn real_clippy_conf() -> ClippyConf {
    toml::from_str(&read(&workspace_root().join("clippy.toml")))
        .unwrap_or_else(|error| panic!("clippy.toml does not parse: {error}"))
}

fn real_layers() -> Layers {
    Layers::parse(&read(&workspace_root().join("layers.toml")))
}

fn fixture(name: &str) -> String {
    read(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/policy")
            .join(name),
    )
}

fn fixture_metadata(name: &str) -> Metadata {
    Metadata::parse(&fixture(name))
}

fn real_metadata() -> Metadata {
    metadata_of(&workspace_root().join("Cargo.toml"))
}

/// What cargo says of the workspace of `manifest`, with the features it builds.
///
/// `cargo metadata` also has those that a dependency asks for only if another,
/// which nobody asks for, is there (`hyper-rustls?/aws-lc-rs`). `cargo tree`
/// has what is built.
fn metadata_of(manifest: &Path) -> Metadata {
    let mut metadata = Metadata::parse(&cargo(manifest, &["metadata", "--format-version", "1"]));
    let tree = cargo(
        manifest,
        &[
            "tree",
            "--workspace",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ],
    );
    let mut built: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for line in tree.lines() {
        let Some((package, features)) = line.split_once('|') else {
            continue;
        };
        let mut words = package.split(' ');
        let (Some(name), Some(version)) = (words.next(), words.next()) else {
            panic!("cargo tree prints a name and a version: {line}");
        };
        let features = features.trim_end_matches(" (*)").split(',');
        built
            .entry((name, version.trim_start_matches('v')))
            .or_default()
            .extend(features);
    }
    let packages = &metadata.packages;
    for node in &mut metadata.resolve.nodes {
        let package = packages.iter().find(|package| package.id == node.id);
        let package = package.expect("a node is a package");
        let features = built.get(&(package.name.as_str(), package.version.as_str()));
        node.features = features
            .into_iter()
            .flatten()
            .map(|feature| (*feature).to_owned())
            .collect();
    }
    metadata
}

fn cargo(manifest: &Path, arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO"))
        .current_dir(workspace_root())
        .args(arguments)
        .args(["--locked", "--manifest-path"])
        .arg(manifest)
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "cargo {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo prints UTF-8")
}

// ---------------------------------------------------------------------------
// The real workspace

#[test]
fn layers_toml_is_consistent() {
    let problems = check_layers(&real_layers());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn workspace_graph_follows_layers_toml() {
    let problems = check_graph(&real_layers(), &real_metadata());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn every_workspace_crate_root_sets_its_unsafe_level() {
    let layers = real_layers();
    let metadata = real_metadata();
    let mut checked = 0;
    let mut problems = Vec::new();
    for member in &metadata.workspace_members {
        let package = metadata.package(member);
        let row = layers.row_of_package(&package.name);
        for target in &package.targets {
            let root = target.src_path.display().to_string();
            problems.extend(check_unsafe_root(
                &layers,
                &row,
                &root,
                &read(&target.src_path),
            ));
            checked += 1;
        }
    }
    assert!(checked > 0, "no crate root found in the workspace");
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn layers_toml_matches_the_spine_ad2_table() {
    let spine = read(&workspace_root().join(SPINE));
    let problems = check_spine(&real_layers(), &spine);
    assert!(problems.is_empty(), "{problems:#?}");
}

// ---------------------------------------------------------------------------
// Drift between layers.toml and the spine turns the check red

#[test]
fn an_edge_added_only_to_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let crate_names: Vec<String> = layers.crates.keys().cloned().collect();
    let (from, to) = crate_names
        .iter()
        .find_map(|from| {
            let row = &layers.crates[from];
            if row.may_depend_on_every_crate {
                return None;
            }
            crate_names
                .iter()
                .find(|to| {
                    *to != from
                        && !row.may_depend_on.contains(*to)
                        && !layers.rules.implicit.contains(*to)
                })
                .map(|to| (from.clone(), to.clone()))
        })
        .expect("some row does not list every crate");
    layers
        .crates
        .get_mut(&from)
        .unwrap()
        .may_depend_on
        .push(to.clone());

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        &format!("edge `{from} -> {to}` is only in layers.toml"),
    );
}

#[test]
fn an_edge_missing_from_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let (from, row) = layers
        .crates
        .iter_mut()
        .find(|(_, row)| !row.may_depend_on.is_empty())
        .expect("some row lists an edge");
    let from = from.clone();
    let to = row.may_depend_on.remove(0);

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        &format!("edge `{from} -> {to}` is only in the spine"),
    );
}

#[test]
fn a_fork_user_missing_from_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let (fork, row) = layers
        .forks
        .iter_mut()
        .find(|(_, row)| !row.used_by.is_empty())
        .expect("some fork has a user");
    let fork = fork.clone();
    let user = row.used_by.remove(0);

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        &format!("edge `{user} -> {fork}` is only in the spine"),
    );
}

/// The first row of layers.toml that is a spine row, not an implicit one.
fn first_spine_row(layers: &Layers) -> String {
    layers
        .crates
        .keys()
        .find(|name| !layers.rules.implicit.contains(*name))
        .expect("layers.toml has a row beyond the implicit ones")
        .clone()
}

#[test]
fn a_layer_changed_only_in_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let name = first_spine_row(&layers);
    let row = layers.crates.get_mut(&name).unwrap();
    let spine_layer = row.layer;
    row.layer = spine_layer.wrapping_add(1);
    let toml_layer = row.layer;

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        &format!("`{name}` is L{toml_layer} in layers.toml and L{spine_layer} in the spine"),
    );
}

#[test]
fn every_crate_toggled_only_in_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let name = first_spine_row(&layers);
    let row = layers.crates.get_mut(&name).unwrap();
    row.may_depend_on_every_crate = !row.may_depend_on_every_crate;

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        &format!("`{name}` may depend on every crate in one of layers.toml and the spine only"),
    );
}

#[test]
fn a_row_added_only_to_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let template = layers.crates[&first_spine_row(&layers)].clone();
    layers.crates.insert("ghost".to_owned(), template);

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        "layers.toml row `ghost` is not in the spine AD-2 table",
    );
}

#[test]
fn a_row_removed_only_from_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let name = first_spine_row(&layers);
    layers.crates.remove(&name);

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        &format!("spine AD-2 row `{name}` has no row in layers.toml"),
    );
}

#[test]
fn a_fork_user_added_only_to_layers_toml_fails_against_the_spine() {
    let mut layers = real_layers();
    let crate_names: Vec<String> = layers.crates.keys().cloned().collect();
    let implicit = layers.rules.implicit.clone();
    let (fork, row) = layers
        .forks
        .iter_mut()
        .next()
        .expect("layers.toml has a fork");
    let fork = fork.clone();
    let user = crate_names
        .into_iter()
        .find(|name| !row.used_by.contains(name) && !implicit.contains(name))
        .expect("some crate does not use the fork");
    row.used_by.push(user.clone());

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        &format!("edge `{user} -> {fork}` is only in layers.toml"),
    );
}

#[test]
fn a_fork_the_spine_never_names_fails() {
    let mut layers = real_layers();
    layers.forks.insert(
        "unnamed-tab".to_owned(),
        ForkRow {
            layer: 1,
            used_by: Vec::new(),
        },
    );

    let problems = check_spine(&layers, &spine_text());
    assert_names(
        &problems,
        "fork `unnamed-tab` of layers.toml is not named in the spine AD-2 table",
    );
}

// ---------------------------------------------------------------------------
// layers.toml on its own

#[test]
fn an_implicit_crate_without_a_row_fails() {
    let mut layers = real_layers();
    layers.rules.implicit.push("ghost".to_owned());
    assert_names(
        &check_layers(&layers),
        "implicit crate `ghost` has no row in layers.toml",
    );
}

#[test]
fn a_name_that_is_both_crate_and_fork_fails() {
    let mut layers = real_layers();
    let name = first_spine_row(&layers);
    layers.forks.insert(
        name.clone(),
        ForkRow {
            layer: 1,
            used_by: Vec::new(),
        },
    );
    assert_names(
        &check_layers(&layers),
        &format!("`{name}` is both a crate row and a fork in layers.toml"),
    );
}

#[test]
fn a_fork_used_by_a_name_without_a_crate_row_fails() {
    let mut layers = real_layers();
    let (fork, row) = layers
        .forks
        .iter_mut()
        .next()
        .expect("layers.toml has a fork");
    let fork = fork.clone();
    row.used_by.push("ghost".to_owned());
    assert_names(
        &check_layers(&layers),
        &format!("fork `{fork}` is used by `ghost`, which is not a crate row of layers.toml"),
    );
}

// ---------------------------------------------------------------------------
// Spine parsing

fn spine_snippet(rows: &str) -> String {
    format!(
        "{SPINE_AD2_HEADING} t\n\n| Crate | Layer | May depend on |\n| --- | --- | --- |\n{rows}"
    )
}

#[track_caller]
fn assert_parse_error(spine: &str, expected: &str) {
    match parse_spine_table(spine) {
        Ok(rows) => panic!("parsed {rows:?}, expected an error naming `{expected}`"),
        Err(problem) => assert!(problem.contains(expected), "{problem}"),
    }
}

#[test]
fn a_spine_row_without_three_cells_fails() {
    assert_parse_error(
        &spine_snippet("| `a` | L2 |\n"),
        "spine AD-2 row is not three cells",
    );
}

#[test]
fn a_crate_named_twice_in_the_spine_fails() {
    assert_parse_error(
        &spine_snippet("| `a` | L2 | `b` |\n| `a` | L2 | `c` |\n"),
        "spine AD-2 table names `a` twice",
    );
}

#[test]
fn a_spine_row_pairing_groups_and_crates_unevenly_fails() {
    assert_parse_error(
        &spine_snippet("| `a`, `b` | L1 | `x`; `y`; `z` |\n"),
        "spine AD-2 row pairs 3 groups with 2 crates",
    );
}

#[test]
fn the_spine_table_is_read_only_inside_the_ad2_section() {
    let spine = format!(
        "{SPINE_AD2_HEADING} t\n\nNo table here.\n\n### AD-3: next\n\n| Crate | Layer | May depend on |\n| --- | --- | --- |\n| `a` | L2 | `b` |\n"
    );
    assert_parse_error(&spine, "no table in the");
}

// ---------------------------------------------------------------------------
// Matrix fixtures

#[test]
fn an_unlisted_edge_fails() {
    let problems = check_graph(&real_layers(), &fixture_metadata("unlisted-edge.json"));
    assert_names(
        &problems,
        "edge `imap -> smtp` is not listed in the `imap` row",
    );
}

#[test]
fn an_upward_edge_fails() {
    let problems = check_graph(&real_layers(), &fixture_metadata("upward-edge.json"));
    assert_names(&problems, "edge `types -> store` points upward: L0 -> L2");
}

#[test]
fn edges_the_spine_rejected_fail() {
    let problems = check_graph(
        &real_layers(),
        &fixture_metadata("rejected-spine-edges.json"),
    );
    for edge in ["content -> sandbox", "imap -> queue", "admin -> fetch"] {
        assert_names(&problems, &format!("edge `{edge}` is not listed"));
    }
}

#[test]
fn an_l3_to_l3_edge_fails_even_when_listed() {
    let mut layers = real_layers();
    layers
        .crates
        .get_mut("jmap")
        .unwrap()
        .may_depend_on
        .push("smtp".to_owned());

    let problems = check_graph(&layers, &fixture_metadata("l3-to-l3.json"));
    assert_names(&problems, "edge `jmap -> smtp` joins two L3 crates");
    assert!(
        !problems
            .iter()
            .any(|problem| problem.contains("not listed")),
        "the edge is listed: {problems:#?}"
    );
    assert_names(
        &check_layers(&layers),
        "edge `jmap -> smtp` joins two L3 crates",
    );
}

#[test]
fn a_cycle_fails() {
    let layers = Layers::parse(&fixture("cycle-layers.toml"));
    let problems = check_graph(&layers, &fixture_metadata("cycle.json"));
    assert_names(&problems, "dependency cycle: a -> b -> a");
}

#[test]
fn a_crate_without_a_row_fails() {
    let problems = check_graph(&real_layers(), &fixture_metadata("missing-row.json"));
    assert_names(
        &problems,
        "package `tabellarius-ghost` has no row `ghost` in layers.toml",
    );
}

#[test]
fn a_fork_used_by_an_unlisted_row_fails() {
    let problems = check_graph(&real_layers(), &fixture_metadata("fork-misuse.json"));
    assert_names(&problems, "fork `smtp-proto-tab` is used by `imap`");
}

#[test]
fn a_fork_pulled_from_a_registry_still_follows_the_fork_rules() {
    let problems = check_graph(&real_layers(), &fixture_metadata("registry-fork.json"));
    assert_names(&problems, "fork `smtp-proto-tab` is used by `imap`");
    assert_names(
        &problems,
        "package `smtp-proto-tab` must live in /ws/third_party/smtp-proto-tab",
    );
}

#[test]
fn a_crate_off_the_naming_convention_fails() {
    let problems = check_graph(&real_layers(), &fixture_metadata("naming.json"));
    assert_names(
        &problems,
        "package `store` must be named `tabellarius-store`",
    );
    assert_names(
        &problems,
        "package `tabellarius-imap` must live in /ws/crates/imap, not /ws/crates/foo",
    );
}

#[test]
fn a_pure_crate_reaching_an_impure_package_fails() {
    let problems = check_graph(&real_layers(), &fixture_metadata("impurity.json"));
    assert_names(
        &problems,
        "L1 crate `mime` reaches `tokio`: tabellarius-mime -> codec-helper -> tokio",
    );
    assert!(
        !problems.iter().any(|problem| problem.contains("`rand`")),
        "a dev-dependency does not make a crate impure: {problems:#?}"
    );
}

#[test]
fn a_crate_root_without_forbid_fails() {
    let problem = check_unsafe_root(&real_layers(), "imap", "lib.rs", "//! IMAP.\n");
    assert!(
        problem
            .is_some_and(|p| p.contains("`imap`") && p.contains("lacks `#![forbid(unsafe_code)]`"))
    );
}

#[test]
fn only_the_row_marked_deny_may_deny_unsafe_code() {
    let layers = real_layers();
    let deny_rows: Vec<&String> = layers
        .crates
        .iter()
        .filter(|(_, row)| row.unsafe_code == UnsafeLevel::Deny)
        .map(|(name, _)| name)
        .collect();
    assert!(!deny_rows.is_empty(), "layers.toml marks no row `deny`");
    let deny = "#![deny(unsafe_code)]\n";
    let forbid = "#![forbid(unsafe_code)]\n";

    let problem = check_unsafe_root(&layers, "imap", "lib.rs", deny);
    assert!(
        problem.is_some_and(|p| p.contains("`imap`") && p.contains("sets `#![deny(unsafe_code)]`"))
    );
    assert_eq!(check_unsafe_root(&layers, "imap", "lib.rs", forbid), None);
    for row in deny_rows {
        assert_eq!(check_unsafe_root(&layers, row, "lib.rs", deny), None);
        assert!(check_unsafe_root(&layers, row, "lib.rs", forbid).is_some());
    }
}

// ---------------------------------------------------------------------------
// Overflow checks (AD-15)

/// The members of a pure layer, which parse hostile input, whose release
/// build does not keep its overflow checks.
fn members_without_overflow_checks(
    layers: &Layers,
    metadata: &Metadata,
    manifest: &str,
) -> Vec<String> {
    let manifest: toml::Table = manifest
        .parse()
        .unwrap_or_else(|error| panic!("the root manifest does not parse: {error}"));
    let release_packages = manifest
        .get("profile")
        .and_then(|profile| profile.get("release")?.get("package"));
    metadata
        .workspace_members
        .iter()
        .map(|member| &metadata.package(member).name)
        .filter(|name| {
            layers
                .layer_of(&layers.row_of_package(name))
                .is_some_and(|layer| layers.rules.pure_layers.contains(&layer))
        })
        .filter(|name| {
            release_packages
                .and_then(|packages| packages.get(name.as_str())?.get("overflow-checks"))
                .and_then(toml::Value::as_bool)
                != Some(true)
        })
        .cloned()
        .collect()
}

#[test]
fn parser_crates_keep_overflow_checks_in_release() {
    let manifest = read(&workspace_root().join("Cargo.toml"));
    let layers = real_layers();
    let metadata = real_metadata();
    assert_eq!(
        members_without_overflow_checks(&layers, &metadata, &manifest),
        Vec::<String>::new()
    );
    let unchecked = manifest.replace("overflow-checks = true", "overflow-checks = false");
    assert_names(
        &members_without_overflow_checks(&layers, &metadata, &unchecked),
        "smtp-proto-tab",
    );
    assert_names(
        &members_without_overflow_checks(&layers, &metadata, "[workspace]\n"),
        "smtp-proto-tab",
    );
}

// ---------------------------------------------------------------------------
// The build context of the end-to-end harness

/// The members of the workspace whose directory the build context of the
/// server under test leaves out: cargo loads every member, so the image
/// would not build.
fn members_outside_the_build_context(metadata: &Metadata, ignore: &str) -> Vec<String> {
    metadata
        .workspace_members
        .iter()
        .map(|member| metadata.package(member))
        .filter(|package| {
            let path = package.manifest_path.strip_prefix(&metadata.workspace_root);
            let root = path.expect("inside the workspace").iter().next();
            let root = root.expect("a directory").to_string_lossy();
            !ignore.lines().any(|line| line == format!("!{root}/"))
        })
        .map(|package| package.name.clone())
        .collect()
}

#[test]
fn the_image_of_the_server_under_test_gets_every_member() {
    let ignore = read(&workspace_root().join("tests/e2e/sut/Dockerfile.dockerignore"));
    let metadata = real_metadata();
    assert_eq!(
        members_outside_the_build_context(&metadata, &ignore),
        Vec::<String>::new()
    );
    let without = ignore.replace("!third_party/\n", "");
    assert_names(
        &members_outside_the_build_context(&metadata, &without),
        "smtp-proto-tab",
    );
}

/// What the source `text` in the file `file` compiles in with `include_str!` or
/// `include_bytes!`, by its path from the same root.
fn compiled_in(file: &Path, text: &str) -> Vec<PathBuf> {
    let calls = text.split("include_").skip(1);
    let named = calls.filter_map(|call| {
        let named = ["str!(", "bytes!("]
            .iter()
            .find_map(|call_of| call.strip_prefix(call_of))?;
        let (path, _) = named.trim_start().strip_prefix('"')?.split_once('"')?;
        let mut from_root = file.parent()?.to_path_buf();
        for part in Path::new(path) {
            if part == ".." {
                assert!(from_root.pop(), "{}: {path}", file.display());
            } else {
                from_root.push(part);
            }
        }
        Some(from_root)
    });
    named.collect()
}

/// The files among `compiled_in` that the build context leaves out: an image that
/// builds what names one would not build.
fn files_outside_the_build_context(compiled_in: &BTreeSet<PathBuf>, ignore: &str) -> Vec<String> {
    let let_in: Vec<&Path> = ignore
        .lines()
        .filter_map(|line| line.strip_prefix('!'))
        .map(Path::new)
        .collect();
    compiled_in
        .iter()
        .filter(|file| !let_in.iter().any(|path| file.starts_with(path)))
        .map(|file| file.to_string_lossy().replace('\\', "/"))
        .collect()
}

#[test]
fn the_image_of_the_server_under_test_gets_every_file_that_is_compiled_in() {
    let root = workspace_root();
    let Some(files) = real_files(&root) else {
        return;
    };
    let metadata = real_metadata();
    let members: Vec<&Path> = metadata
        .workspace_members
        .iter()
        .filter_map(|member| metadata.package(member).manifest_path.parent())
        .map(|member| {
            let member = member.strip_prefix(&metadata.workspace_root);
            member.expect("inside the workspace")
        })
        .collect();
    let compiled_in: BTreeSet<PathBuf> = files
        .iter()
        .map(|(file, _)| file)
        .filter(|file| file.extension().is_some_and(|extension| extension == "rs"))
        .filter(|file| members.iter().any(|member| file.starts_with(member)))
        // One that is gone from the work tree has none.
        .filter_map(|file| Some((file, std::fs::read_to_string(root.join(file)).ok()?)))
        .flat_map(|(file, text)| compiled_in(file, &text))
        .collect();
    let ignore = read(&root.join("tests/e2e/sut/Dockerfile.dockerignore"));
    assert_eq!(
        files_outside_the_build_context(&compiled_in, &ignore),
        [""; 0]
    );
    let table = "tests/e2e/tls-ways.tsv";
    let without = ignore.replace(&format!("!{table}\n"), "");
    assert_eq!(
        files_outside_the_build_context(&compiled_in, &without),
        [table]
    );
}

/// What it holds is then what the server holds under the unit of `dist/`.
#[test]
fn the_image_of_the_server_under_test_caps_the_arenas_of_the_allocator() {
    let stages = read(&workspace_root().join("tests/e2e/sut/Dockerfile"));
    let (_, last) = stages.rsplit_once("\nFROM ").expect("a stage");
    let told: Vec<&str> = last
        .lines()
        .filter_map(|line| line.strip_prefix("ENV "))
        .filter(|setting| setting.starts_with("MALLOC_"))
        .collect();
    assert_eq!(told, [format!("MALLOC_ARENA_MAX={GLIBC_MALLOC_ARENAS}")]);
}

// ---------------------------------------------------------------------------
// The tests the end-to-end harness runs

/// The files the harness is made of, by their path under `tests/e2e`.
struct Harness(BTreeMap<String, String>);

/// One start of a binary of tests, of those that are ignored.
#[derive(Debug, PartialEq, Eq)]
struct TestRun {
    program: String,
    filters: Vec<String>,
    is_exact: bool,
}

/// A test whose `#[ignore]` names a tier of `tests/e2e/run.sh`.
#[derive(Debug)]
struct TierTest {
    tier: String,
    /// The binary it is in, as the images of the harness name it.
    program: String,
    name: String,
}

impl TestRun {
    /// As the test harness of Rust chooses.
    fn selects(&self, test: &TierTest) -> bool {
        let is_chosen = |filter: &String| match self.is_exact {
            true => test.name == *filter,
            false => test.name.contains(filter),
        };
        self.program == test.program
            && (self.filters.is_empty() || self.filters.iter().any(is_chosen))
    }
}

impl Harness {
    fn of(root: &Path, files: &[(PathBuf, bool)]) -> Self {
        let files = files.iter().filter_map(|(file, _)| {
            let under = file.strip_prefix("tests/e2e").ok()?;
            let under = under.to_str()?.replace('\\', "/");
            Some((under, std::fs::read_to_string(root.join(file)).ok()?))
        });
        Self(files.collect())
    }

    /// The lines of `run.sh` that run for `tier`, and for no other.
    fn commands(&self, tier: &str) -> String {
        let script = &self.0["run.sh"];
        let alone = script.split_once(&format!("\nif [ \"$COMMAND\" = {tier} ]; then\n"));
        if let Some((_, body)) = alone {
            return body
                .split("\nfi\n")
                .next()
                .expect("a first part")
                .to_owned();
        }
        let (_, arms) = script
            .rsplit_once("\ncase $COMMAND in\n")
            .expect("the tiers");
        let arm = format!("  {tier})\n");
        let found = arms
            .split("\n    ;;\n")
            .find_map(|one| one.strip_prefix(&arm));
        found.unwrap_or_default().to_owned()
    }

    /// The service `name` of `compose.yaml`, each list of it on one line.
    fn service(&self, name: &str) -> Option<String> {
        let (_, services) = self.0["compose.yaml"].split_once("\nservices:\n")?;
        let services = format!("\n{services}");
        let (_, block) = services.split_once(&format!("\n  {name}:\n"))?;
        let lines = block
            .lines()
            .take_while(|line| line.is_empty() || line.starts_with("   "));
        let block: Vec<&str> = lines.collect();
        Some(block.join("\n").replace("\n      - ", " "))
    }

    /// The stage `name` of the image of the server under test.
    fn stage(&self, name: &str) -> Option<&str> {
        let mut stages = self.0["sut/Dockerfile"].split("\nFROM ").skip(1);
        stages.find(|stage| {
            let first = stage.lines().next().expect("a line");
            first.ends_with(&format!(" AS {name}"))
        })
    }

    /// The scripts `text` names: that of the directory it gives, or else any of
    /// this name.
    fn scripts<'a>(&'a self, text: &str) -> Vec<&'a str> {
        let is_in_path = |character: char| {
            character.is_ascii_alphanumeric() || matches!(character, '/' | '.' | '-' | '_')
        };
        let words = text.split(|character| !is_in_path(character));
        let named = words.filter(|word| word.ends_with(".sh")).flat_map(|word| {
            let mut parts = word.rsplit('/');
            let base = parts.next().expect("a last part");
            let given = format!("{}/{base}", parts.next().unwrap_or_default());
            let others = self.0.keys().filter(move |file| {
                file.as_str() != "run.sh" && file.rsplit('/').next() == Some(base)
            });
            match self.0.get_key_value(&given) {
                Some((file, _)) => vec![file.as_str()],
                None => others.map(String::as_str).collect(),
            }
        });
        named.collect()
    }

    /// Every start of ignored tests in what `tier` runs: its commands, its
    /// services with the default command of their image, and the scripts these name.
    fn runs(&self, tier: &str) -> Vec<TestRun> {
        let commands = self.commands(tier);
        let mut texts = vec![commands.clone()];
        let started = commands.lines().map(str::trim).filter(|line| {
            ["compose run ", "compose up ", "compose exec "]
                .iter()
                .any(|start| line.starts_with(start))
        });
        for word in started.flat_map(str::split_whitespace) {
            let Some(service) = self.service(word) else {
                continue;
            };
            let target = service.lines().find_map(|line| {
                let target = line.trim().strip_prefix("target: ");
                target.and_then(|target| self.stage(target))
            });
            if !service.contains("\n    command:") {
                texts.extend(target.map(str::to_owned));
            }
            texts.push(service);
        }
        let mut known = BTreeSet::new();
        let mut at = 0;
        while let Some(text) = texts.get(at).map(|text| without_comments(text)) {
            for script in self.scripts(&text) {
                if known.insert(script) {
                    texts.push(self.0[script].clone());
                }
            }
            at += 1;
        }
        texts.iter().flat_map(|text| runs_in(text)).collect()
    }
}

fn without_comments(text: &str) -> String {
    let lines = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'));
    lines.collect::<Vec<_>>().join("\n")
}

/// The starts of ignored tests in `text`: a script, a stage or a service.
fn runs_in(text: &str) -> Vec<TestRun> {
    let text = without_comments(text).replace("\\\n", " ");
    let commands = text
        .split(['\n', ';', '|'])
        .flat_map(|line| line.split("&&"));
    let runs = commands.filter_map(|command| {
        let words = command.split_whitespace().map(|word| {
            let word = word.trim_matches(['"', '\'', ',', '[', ']']);
            word.rsplit('/').next().expect("a last part")
        });
        let words: Vec<&str> = words.collect();
        words.iter().find(|word| **word == "--ignored")?;
        let is_program = |word: &&str| word.ends_with("-tests") || word.starts_with("signed-zone-");
        let at = words.iter().position(is_program)?;
        let (flags, filters): (Vec<&str>, Vec<&str>) = words[at + 1..]
            .iter()
            .partition(|word| word.starts_with("--"));
        Some(TestRun {
            program: words[at].to_owned(),
            filters: filters.into_iter().map(str::to_owned).collect(),
            is_exact: flags.contains(&"--exact"),
        })
    });
    runs.collect()
}

/// The tests of `text`, the file `file` of a crate, that a tier of the harness is
/// said to run.
fn tier_tests(file: &str, text: &str) -> Vec<TierTest> {
    let Some((package, place)) = file
        .strip_prefix("crates/")
        .and_then(|file| file.strip_suffix(".rs")?.split_once('/'))
    else {
        return Vec::new();
    };
    let (program, module) = match place.split_once('/') {
        Some(("src", module)) => {
            let module = module.strip_suffix("/mod").unwrap_or(module);
            let package = match package {
                BINARY_PACKAGE => package.to_owned(),
                other => format!("{CRATE_PACKAGE_PREFIX}{other}"),
            };
            (format!("{package}-tests"), module.replace('/', "::") + "::")
        }
        Some(("tests", test)) => (
            format!("{}-{package}", test.replace('_', "-")),
            String::new(),
        ),
        _ => return Vec::new(),
    };
    let attributes = text.split("#[ignore").skip(1);
    let tests = attributes.filter_map(|after| {
        let (reason, rest) = after.split_once(']')?;
        let (_, tier) = reason.split_once("tests/e2e/run.sh")?;
        let tier = tier.split_whitespace().next()?.trim_end_matches('"');
        let (_, rest) = rest.split_once("fn ")?;
        let name = rest.split('(').next().expect("a first part");
        Some(TierTest {
            tier: tier.to_owned(),
            program: program.clone(),
            name: format!("{module}{name}"),
        })
    });
    tests.collect()
}

/// The tests among `tests` that the tier they name does not run.
fn forgotten<'t>(harness: &Harness, tests: &'t [TierTest]) -> Vec<&'t str> {
    let is_forgotten = |test: &&TierTest| {
        let runs = harness.runs(&test.tier);
        !runs.iter().any(|run| run.selects(test))
    };
    let tests = tests.iter().filter(is_forgotten);
    tests.map(|test| test.name.as_str()).collect()
}

/// A test that is ignored but for a tier of the harness runs nowhere else, so one
/// its filters leave out would never fail.
#[test]
fn every_test_of_a_tier_of_the_harness_is_run_by_it() {
    let root = workspace_root();
    let Some(files) = real_files(&root) else {
        return;
    };
    let mut harness = Harness::of(&root, &files);
    let sources = files.iter().filter_map(|(file, _)| {
        let name = file.to_str()?.replace('\\', "/");
        name.ends_with(".rs").then_some(())?;
        // One that is gone from the work tree has none.
        Some((std::fs::read_to_string(root.join(file)).ok()?, name))
    });
    let tests: Vec<TierTest> = sources
        // This one makes some up.
        .filter(|(_, name)| !name.ends_with("/workspace_policy.rs"))
        .flat_map(|(text, name)| tier_tests(&name, &text))
        .collect();
    assert!(!tests.is_empty(), "no test names a tier");
    assert_eq!(forgotten(&harness, &tests), [""; 0]);

    // Without what chooses the tests of a module, those are told.
    const MODULE: &str = "process_tests::outbound::bounced::";
    let image = harness.0.get_mut("sut/Dockerfile").expect("there");
    *image = image.replace(&format!(", \\\n    \"{MODULE}\""), "");
    let of_it: Vec<&str> = tests
        .iter()
        .map(|test| test.name.as_str())
        .filter(|name| name.starts_with(MODULE))
        .collect();
    assert!(!of_it.is_empty());
    assert_eq!(forgotten(&harness, &tests), of_it);
}

#[test]
fn a_test_is_run_by_the_tier_it_names_or_it_is_told() {
    let files = [
        (
            "run.sh",
            "if [ \"$COMMAND\" = site ]; then\n  compose run --rm site\n  exit 0\nfi\n\
             case $COMMAND in\n  mail)\n    compose run --rm mail | tee log\n    ;;\n\
             \x20 host)\n    compose exec host bash /host/check.sh\n    ;;\n\
             \x20 other)\n    compose build mail\n    ;;\nesac\n",
        ),
        (
            "compose.yaml",
            "services:\n  mail:\n    build:\n      target: mail\n  site:\n    build:\n\
             \x20     target: mail\n    command:\n      - tabellarius-tests\n      - --ignored\n\
             \x20     - --exact\n      - site::open\n  host:\n    image: host\n",
        ),
        (
            "sut/Dockerfile",
            "ARG A\nFROM a AS mail\nCMD [\"tabellarius-tests\", \"--ignored\", \\\n  \"mail::\"]\n",
        ),
        ("shadow/check.sh", "tabellarius-tests --ignored shadow::\n"),
        (
            "host/check.sh",
            "# tabellarius-tests --ignored said::\nsh \"$AT/read.sh\"\n\
             signed-zone-dns --ignored --nocapture && true\n",
        ),
        (
            "host/read.sh",
            "exec \"$AT/tabellarius-tests\" --ignored --exact \\\n  host::reads || exit 1\n",
        ),
    ];
    let files = files.map(|(name, text)| (name.to_owned(), format!("\n{text}")));
    let harness = Harness(files.into());
    let test = |tier: &str, program: &str, name: &str| TierTest {
        tier: tier.to_owned(),
        program: program.to_owned(),
        name: name.to_owned(),
    };
    let lib = "tabellarius-tests";
    for (tier, program, name, is_run) in [
        ("mail", lib, "mail::a", true),
        ("mail", lib, "mail_too::a", false),
        ("mail", "signed-zone-smtp", "mail::a", false),
        // It has the image of the other one, and another command.
        ("site", lib, "site::open", true),
        ("site", lib, "site::opens", false),
        ("site", lib, "mail::a", false),
        ("host", lib, "host::reads", true),
        ("host", lib, "host::reads_more", false),
        ("host", lib, "said::a", false),
        ("host", lib, "shadow::a", false),
        ("host", "signed-zone-dns", "any", true),
        ("host", "signed-zone-smtp", "any", false),
        // It builds the image and starts nothing.
        ("other", lib, "mail::a", false),
        ("gone", lib, "mail::a", false),
    ] {
        let tests = [test(tier, program, name)];
        let expected: &[&str] = if is_run { &[] } else { &[name] };
        assert_eq!(forgotten(&harness, &tests), expected, "{tier} {program}");
    }

    let text = "#[test]\n#[ignore = \"sh tests/e2e/run.sh mail\"]\nasync fn first() {}\n\
                #[ignore =\n  \"tests/e2e/run.sh site opens it\"]\nfn second() {}\n\
                #[ignore = \"slow\"]\nfn third() {}\n";
    for (file, expected) in [
        (
            "crates/tabellarius/src/a/b.rs",
            [(lib, "a::b::first"), (lib, "a::b::second")],
        ),
        (
            "crates/dns/src/a/mod.rs",
            [
                ("tabellarius-dns-tests", "a::first"),
                ("tabellarius-dns-tests", "a::second"),
            ],
        ),
        (
            "crates/dns/tests/signed_zone.rs",
            [("signed-zone-dns", "first"), ("signed-zone-dns", "second")],
        ),
    ] {
        let found = tier_tests(file, text);
        let named: Vec<_> = found
            .iter()
            .map(|test| (test.program.as_str(), test.name.as_str()))
            .collect();
        assert_eq!(named, expected, "{file}");
        let tiers: Vec<&str> = found.iter().map(|test| test.tier.as_str()).collect();
        assert_eq!(tiers, ["mail", "site"]);
    }
}

// ---------------------------------------------------------------------------
// Clock gate

#[test]
fn no_landed_crate_keeps_allow_invalid() {
    let problems = check_allow_invalid(&real_clippy_conf(), &real_metadata());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn every_ban_without_the_flag_holds() {
    let problems = check_resolvable(&real_clippy_conf(), &real_metadata());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn allow_invalid_on_a_landed_crate_fails() {
    let conf = real_clippy_conf();
    let waiting: Vec<&DisallowedMethod> = conf
        .disallowed_methods
        .iter()
        .filter(|entry| entry.allow_invalid)
        .collect();
    assert!(!waiting.is_empty(), "no clippy.toml entry waits");
    let packages: Vec<serde_json::Value> = waiting
        .iter()
        .map(|entry| entry.package())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|name| {
            serde_json::json!({
                "id": name, "name": name, "source": null,
                "manifest_path": format!("/registry/{name}/Cargo.toml"),
                "features": {}
            })
        })
        .collect();
    let metadata = Metadata::parse(
        &serde_json::json!({
            "workspace_root": "/ws",
            "workspace_members": [],
            "packages": packages,
            "resolve": { "nodes": [] }
        })
        .to_string(),
    );

    let problems = check_allow_invalid(&conf, &metadata);
    for entry in waiting {
        assert_names(
            &problems,
            &format!("clippy.toml entry `{}` keeps `allow-invalid`", entry.path),
        );
    }
}

/// A crate that gates a module behind a feature of the module's name keeps
/// the flag on paths into that module until the feature is enabled.
#[test]
fn allow_invalid_follows_the_feature_gating_a_module() {
    let conf: ClippyConf = toml::from_str(
        r#"disallowed-methods = [
            { path = "gated::time::now", allow-invalid = true },
            { path = "gated::open::call", allow-invalid = true },
        ]"#,
    )
    .expect("clippy configuration parses");
    let metadata = |enabled: &str| {
        Metadata::parse(&format!(
            r#"{{
                "workspace_root": "/ws",
                "workspace_members": [],
                "packages": [{{
                    "id": "gated", "name": "gated", "source": null,
                    "manifest_path": "/registry/gated/Cargo.toml",
                    "features": {{ "time": [], "sync": [] }}
                }}],
                "resolve": {{ "nodes": [{{ "id": "gated", "deps": [], "features": [{enabled}] }}] }}
            }}"#
        ))
    };

    let problems = check_allow_invalid(&conf, &metadata(r#""sync""#));
    assert!(
        !problems.iter().any(|p| p.contains("`gated::time::now`")),
        "{problems:#?}"
    );
    assert_names(
        &problems,
        "clippy.toml entry `gated::open::call` keeps `allow-invalid`",
    );

    let problems = check_allow_invalid(&conf, &metadata(r#""sync", "time""#));
    assert_names(
        &problems,
        "clippy.toml entry `gated::time::now` keeps `allow-invalid`",
    );
}

/// So does a function gated by itself: enabling its feature makes the flag
/// fail, and the ban has to be proven by the fixture again.
#[test]
fn allow_invalid_follows_the_feature_gating_a_function() {
    for (path, feature) in GATED_FUNCTIONS {
        follows_the_feature(path, feature);
    }
}

fn follows_the_feature(path: &str, feature: &str) {
    let conf: ClippyConf = toml::from_str(&format!(
        r#"disallowed-methods = [{{ path = "{path}", allow-invalid = true }}]"#
    ))
    .expect("clippy configuration parses");
    let metadata = |enabled: &[&str]| {
        Metadata::parse(
            &serde_json::json!({
                "workspace_root": "/ws",
                "workspace_members": [],
                "packages": [{
                    "id": "gated", "name": conf.disallowed_methods[0].package(), "source": null,
                    "manifest_path": "/registry/gated/Cargo.toml",
                    "features": { feature: [] }
                }],
                "resolve": { "nodes": [{ "id": "gated", "deps": [], "features": enabled }] }
            })
            .to_string(),
        )
    };
    let problems = check_allow_invalid(&conf, &metadata(&[]));
    assert!(problems.is_empty(), "{problems:#?}");
    assert_names(
        &check_allow_invalid(&conf, &metadata(&[feature])),
        &format!("clippy.toml entry `{path}` keeps `allow-invalid`"),
    );
    let without_the_flag = ClippyConf {
        disallowed_methods: vec![DisallowedMethod {
            path: path.to_owned(),
            allow_invalid: false,
        }],
    };
    assert_names(
        &check_resolvable(&without_the_flag, &metadata(&[])),
        &format!("clippy.toml entry `{path}` bans nothing"),
    );
    let problems = check_resolvable(&without_the_flag, &metadata(&[feature]));
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The fixture calls every path clippy can resolve today, which is every
/// entry without `allow-invalid`, and those it enables the feature of itself,
/// once per `pub fn`: deleting, breaking or leaving an entry uncalled turns
/// this red.
#[test]
fn clippy_refuses_every_resolvable_banned_method() {
    let root = workspace_root();
    let of_fixture = metadata_of(&root.join("tests/fixtures/clock-gate/Cargo.toml"));
    let resolvable: Vec<String> = real_clippy_conf()
        .disallowed_methods
        .into_iter()
        .filter(|entry| !entry.allow_invalid || entry.resolvable_in(&of_fixture))
        .map(|entry| entry.path)
        .collect();
    assert!(
        !resolvable.is_empty(),
        "clippy.toml bans nothing resolvable"
    );

    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .env("CLIPPY_CONF_DIR", &root)
        .args(["clippy", "--locked", "--manifest-path"])
        .arg(root.join("tests/fixtures/clock-gate/Cargo.toml"))
        .arg("--target-dir")
        .arg(Path::new(env!("CARGO_TARGET_TMPDIR")).join("clock-gate"))
        .args(["--", "-D", "warnings"])
        .output()
        .expect("cargo clippy runs");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "clippy accepted the fixture:\n{stderr}"
    );
    assert!(
        stderr.contains("clippy::disallowed-methods"),
        "clippy failed for another reason:\n{stderr}"
    );
    for path in &resolvable {
        assert!(
            stderr.contains(&format!("use of a disallowed method `{path}`")),
            "clippy did not refuse `{path}`:\n{stderr}"
        );
    }

    // The fixture is the second side: each `pub fn` makes one banned call,
    // so an entry deleted from clippy.toml leaves a call without a
    // diagnostic.
    let fixture_calls = read(&root.join("tests/fixtures/clock-gate/src/lib.rs"))
        .lines()
        .filter(|line| line.trim_start().starts_with("pub fn "))
        .count();
    let diagnostics = stderr.matches("use of a disallowed method `").count();
    assert_eq!(
        diagnostics, fixture_calls,
        "every banned call of the fixture must draw a diagnostic:\n{stderr}"
    );
    assert_eq!(
        diagnostics,
        resolvable.len(),
        "every resolvable clippy.toml entry must draw exactly one diagnostic:\n{stderr}"
    );
}

// ---------------------------------------------------------------------------
// Commit scopes: the crate-to-scope table of CONTRIBUTING.md

const CONTRIBUTING: &str = "CONTRIBUTING.md";
const SCOPE_TABLE_HEADER: &str = "| Commit scope | Crates |";
const SCOPE_LIST_MARKER: &str = "**Scopes:**";
const ONE_CRATE_EACH: &str = "one crate each";

/// The first table of `text` under the scope table header: each scope with
/// what it covers. A row may name several scopes; a `;` in its second cell
/// pairs groups with scopes in order, and `one crate each` gives each scope
/// the crate of its own name.
fn parse_scope_table(text: &str) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let rows = scope_table_lines(text);
    if rows.is_empty() {
        return Err(format!("no `{SCOPE_TABLE_HEADER}` table"));
    }
    let mut table = BTreeMap::new();
    for line in rows {
        let cells: Vec<&str> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        let [scopes, covered] = cells[..] else {
            return Err(format!("scope table row is not two cells: {line}"));
        };
        let scopes = backticked(scopes);
        let groups: Vec<BTreeSet<String>> = if covered == ONE_CRATE_EACH {
            scopes
                .iter()
                .map(|scope| BTreeSet::from([scope.clone()]))
                .collect()
        } else {
            covered
                .split(';')
                .map(|group| backticked(group).into_iter().collect())
                .collect()
        };
        if groups.len() != scopes.len() {
            return Err(format!(
                "scope table row pairs {} groups with {} scopes: {line}",
                groups.len(),
                scopes.len()
            ));
        }
        for (scope, group) in scopes.into_iter().zip(groups) {
            if table.insert(scope.clone(), group).is_some() {
                return Err(format!("scope table names `{scope}` twice"));
            }
        }
    }
    Ok(table)
}

/// The body rows of the first table under the scope table header.
fn scope_table_lines(text: &str) -> Vec<&str> {
    text.lines()
        .skip_while(|line| !line.starts_with(SCOPE_TABLE_HEADER))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .collect()
}

/// Each scope table row as text, scope cell to covered cell, whitespace
/// collapsed: the words outside backticks (`workflows`, `lockfiles`) count
/// too.
fn raw_scope_rows(text: &str) -> BTreeMap<String, String> {
    scope_table_lines(text)
        .into_iter()
        .filter_map(|line| {
            let cells: Vec<String> = line
                .trim()
                .trim_matches('|')
                .split('|')
                .map(|cell| cell.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect();
            match &cells[..] {
                [scopes, covered] => Some((scopes.clone(), covered.clone())),
                _ => None,
            }
        })
        .collect()
}

/// A covered entry is a crate when it is a bare name: paths (`dist/`,
/// `frontend/ui`) and files (`layers.toml`) are not.
fn is_crate_name(entry: &str) -> bool {
    !entry.contains('/') && !entry.contains('.')
}

/// The scope table of CONTRIBUTING.md equals the spine's, names only crates
/// of layers.toml, gives every crate of layers.toml exactly one scope, and
/// uses only scopes of the CONTRIBUTING.md scope list.
fn check_scopes(layers: &Layers, spine: &str, contributing: &str) -> Vec<String> {
    let parsed = |side: &str, text: &str| {
        parse_scope_table(text).map_err(|problem| format!("{side}: {problem}"))
    };
    let (spine_table, table) = match (
        parsed("the spine", spine),
        parsed(CONTRIBUTING, contributing),
    ) {
        (Ok(spine_table), Ok(table)) => (spine_table, table),
        (spine_result, table_result) => {
            return [spine_result.err(), table_result.err()]
                .into_iter()
                .flatten()
                .collect();
        }
    };
    let mut problems = Vec::new();

    let spine_rows = raw_scope_rows(spine);
    for (scopes, covered) in raw_scope_rows(contributing) {
        if let Some(spine_covered) = spine_rows.get(&scopes)
            && *spine_covered != covered
        {
            problems.push(format!(
                "scope row `{scopes}` reads `{spine_covered}` in the spine and `{covered}` in {CONTRIBUTING}"
            ));
        }
    }

    let empty = BTreeSet::new();
    let scopes: BTreeSet<&String> = spine_table.keys().chain(table.keys()).collect();
    for scope in scopes {
        for (side, missing_from) in [("the spine", &table), (CONTRIBUTING, &spine_table)] {
            if !missing_from.contains_key(scope) {
                problems.push(format!("scope `{scope}` is only in {side}"));
            }
        }
        let in_spine = spine_table.get(scope).unwrap_or(&empty);
        let in_table = table.get(scope).unwrap_or(&empty);
        for (side, only) in [
            ("the spine", in_spine.difference(in_table)),
            (CONTRIBUTING, in_table.difference(in_spine)),
        ] {
            for entry in only {
                problems.push(format!("scope `{scope}` covers `{entry}` only in {side}"));
            }
        }
    }

    let mut scopes_of: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (scope, covered) in &table {
        for entry in covered.iter().filter(|entry| is_crate_name(entry)) {
            if !layers.crates.contains_key(entry) {
                problems.push(format!(
                    "scope `{scope}` covers `{entry}`, which is not a crate of layers.toml"
                ));
            }
            scopes_of.entry(entry).or_default().push(scope);
        }
    }
    for name in layers.crates.keys() {
        match scopes_of.get(name.as_str()).map(Vec::as_slice) {
            None | Some([]) => problems.push(format!(
                "crate `{name}` of layers.toml has no commit scope in {CONTRIBUTING}"
            )),
            Some([_]) => {}
            Some(several) => problems.push(format!(
                "crate `{name}` has several commit scopes: {}",
                several.join(", ")
            )),
        }
    }

    let listed = contributing
        .lines()
        .find(|line| line.starts_with(SCOPE_LIST_MARKER))
        .map(backticked)
        .unwrap_or_default();
    for scope in table.keys() {
        if !listed.contains(scope) {
            problems.push(format!(
                "scope `{scope}` of the table is missing from the {CONTRIBUTING} scope list"
            ));
        }
    }
    problems
}

fn contributing_text() -> String {
    read(&workspace_root().join(CONTRIBUTING))
}

/// `text` with the backticked `from` replaced by `to` in the covered cells
/// of the scope table only, never in its scope cells.
fn with_scope_entry_replaced(text: &str, from: &str, to: &str) -> String {
    let mut in_table = false;
    let mut out = String::new();
    for line in text.lines() {
        in_table = line.starts_with(SCOPE_TABLE_HEADER) || (in_table && line.starts_with('|'));
        let second_bar = line.char_indices().filter(|(_, c)| *c == '|').nth(1);
        if let (true, Some((at, _))) = (in_table, second_bar) {
            let (scopes, covered) = line.split_at(at);
            out.push_str(scopes);
            out.push_str(&covered.replace(&format!("`{from}`"), &format!("`{to}`")));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// The first crate the CONTRIBUTING.md table covers, with its scope.
fn first_scoped_crate() -> (String, String) {
    parse_scope_table(&contributing_text())
        .expect("the CONTRIBUTING.md scope table parses")
        .into_iter()
        .find_map(|(scope, covered)| {
            covered
                .into_iter()
                .find(|entry| is_crate_name(entry))
                .map(|entry| (scope, entry))
        })
        .expect("the scope table covers a crate")
}

#[test]
fn contributing_scope_table_matches_the_spine_and_layers_toml() {
    let problems = check_scopes(&real_layers(), &spine_text(), &contributing_text());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_scope_table_edited_only_in_contributing_fails() {
    let (scope, name) = first_scoped_crate();
    let contributing = with_scope_entry_replaced(&contributing_text(), &name, "ghost");

    let problems = check_scopes(&real_layers(), &spine_text(), &contributing);
    assert_names(
        &problems,
        &format!("scope `{scope}` covers `{name}` only in the spine"),
    );
    assert_names(
        &problems,
        &format!("scope `{scope}` covers `ghost` only in CONTRIBUTING.md"),
    );
    assert_names(
        &problems,
        &format!("crate `{name}` of layers.toml has no commit scope"),
    );
    assert_names(
        &problems,
        &format!("scope `{scope}` covers `ghost`, which is not a crate of layers.toml"),
    );
}

#[test]
fn a_scope_table_edited_only_in_the_spine_fails() {
    let (scope, name) = first_scoped_crate();
    let spine = with_scope_entry_replaced(&spine_text(), &name, "ghost");

    let problems = check_scopes(&real_layers(), &spine, &contributing_text());
    assert_names(
        &problems,
        &format!("scope `{scope}` covers `{name}` only in CONTRIBUTING.md"),
    );
}

#[test]
fn a_crate_without_a_commit_scope_fails() {
    let mut layers = real_layers();
    let template = layers.crates[&first_spine_row(&layers)].clone();
    layers.crates.insert("ghost".to_owned(), template);

    let problems = check_scopes(&layers, &spine_text(), &contributing_text());
    assert_names(
        &problems,
        "crate `ghost` of layers.toml has no commit scope in CONTRIBUTING.md",
    );
}

#[test]
fn a_crate_under_two_scopes_fails() {
    let (scope, name) = first_scoped_crate();
    let table = parse_scope_table(&contributing_text()).expect("the table parses");
    let (other_scope, other_crate) = table
        .iter()
        .filter(|(other, _)| **other != scope)
        .find_map(|(other, covered)| {
            covered
                .iter()
                .find(|entry| is_crate_name(entry) && **entry != name)
                .map(|entry| (other.clone(), entry.clone()))
        })
        .expect("a second scope covers a crate");
    let both = |text: &str| with_scope_entry_replaced(text, &other_crate, &name);

    let problems = check_scopes(
        &real_layers(),
        &both(&spine_text()),
        &both(&contributing_text()),
    );
    let mut expected = [scope, other_scope];
    expected.sort();
    assert_names(
        &problems,
        &format!(
            "crate `{name}` has several commit scopes: {}",
            expected.join(", ")
        ),
    );
}

#[test]
fn a_table_scope_missing_from_the_scope_list_fails() {
    let (scope, _) = first_scoped_crate();
    let contributing: String = contributing_text()
        .lines()
        .map(|line| {
            if line.starts_with(SCOPE_LIST_MARKER) {
                line.replace(&format!("`{scope}`"), "`elsewhere`")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");

    let problems = check_scopes(&real_layers(), &spine_text(), &contributing);
    assert_names(
        &problems,
        &format!("scope `{scope}` of the table is missing from the CONTRIBUTING.md scope list"),
    );
}

#[test]
fn unbackticked_words_edited_only_in_contributing_fail() {
    let contributing = contributing_text();
    let bare_word = |covered: &str| -> Option<String> {
        covered
            .split('`')
            .step_by(2)
            .flat_map(str::split_whitespace)
            .map(|word| word.trim_matches([',', ';']))
            .find(|word| word.chars().any(char::is_alphabetic))
            .map(str::to_owned)
    };
    // A row that also names crates, so the edit leaves its parse intact and
    // only the raw text comparison can see it.
    let (scopes, covered, word) = raw_scope_rows(&contributing)
        .into_iter()
        .filter(|(_, covered)| covered.contains('`'))
        .find_map(|(scopes, covered)| {
            bare_word(&covered).map(|word| (scopes, covered.clone(), word))
        })
        .expect("a scope row has words outside backticks");
    let edited_cell = covered
        .split('`')
        .enumerate()
        .map(|(index, part)| {
            if index % 2 == 0
                && part
                    .split_whitespace()
                    .any(|w| w.trim_matches([',', ';']) == word)
            {
                part.replacen(word.as_str(), "edited", 1)
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("`");
    let edited = contributing.replacen(&covered, &edited_cell, 1);
    assert_ne!(edited, contributing, "the covered cell is found verbatim");

    let problems = check_scopes(&real_layers(), &spine_text(), &edited);
    assert_names(
        &problems,
        &format!(
            "scope row `{scopes}` reads `{covered}` in the spine and `{edited_cell}` in CONTRIBUTING.md"
        ),
    );
}

#[test]
fn a_scope_row_pairing_groups_and_scopes_unevenly_fails() {
    let table = format!("{SCOPE_TABLE_HEADER}\n| --- | --- |\n| `a`, `b` | `x`; `y`; `z` |\n");
    match parse_scope_table(&table) {
        Ok(rows) => panic!("parsed {rows:?}"),
        Err(problem) => assert!(
            problem.contains("scope table row pairs 3 groups with 2 scopes"),
            "{problem}"
        ),
    }
}

// ---------------------------------------------------------------------------
// Test-only features stay out of the binary

/// What a crate that contacts the outside names in its sources: the socket
/// of a client, since the other ways to connect are banned, or the library
/// of the resolver.
const OUTSIDE_CONTACTS: &[&str] = &["TcpSocket", "hickory_resolver::"];

/// Whether a source file under `directory` holds one of `texts`.
fn sources_name(directory: &Path, texts: &[&str]) -> bool {
    std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", directory.display()))
        .any(|entry| {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                return sources_name(&path, texts);
            }
            let text = read(&path);
            texts.iter().any(|name| text.contains(name))
        })
}

/// The closed list of outside contacts (AD-14) names the crates that make
/// one, and no other.
#[test]
fn every_crate_that_contacts_the_outside_is_in_the_egress_registry() {
    let crates = workspace_root().join("crates");
    let contacting: BTreeSet<String> = std::fs::read_dir(&crates)
        .expect("the crates are listable")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| sources_name(&path.join("src"), OUTSIDE_CONTACTS))
        .filter_map(|path| Some(path.file_name()?.to_str()?.to_owned()))
        .collect();
    let declared: BTreeSet<String> = Egress::all().map(|class| class.owner.to_owned()).collect();
    assert_eq!(contacting, declared);
}

/// The constructors of the ops that put a message in an account. The store
/// must let another crate call them, so the compiler cannot keep them to one.
const MESSAGE_CONSTRUCTORS: &[&str] = &["deliver_message", "append_message"];

/// The one local delivery pipeline (AD-28) is the only builder of those ops.
#[test]
fn only_the_delivery_crate_builds_the_ops_that_add_a_message() {
    let crates = workspace_root().join("crates");
    let builders: Vec<String> = std::fs::read_dir(&crates)
        .expect("the crates are listable")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| sources_name(&path.join("src"), MESSAGE_CONSTRUCTORS))
        .filter_map(|path| Some(path.file_name()?.to_str()?.to_owned()))
        // It defines the constructor, and its tests call it.
        .filter(|name| name != "store")
        .collect();
    assert_eq!(builders, ["delivery"]);
}

/// Features that exist for tests or for the fuzz targets only: the binary's
/// graph never enables them, whoever declares them.
const TEST_ONLY_FEATURES: &[&str] = &[
    "fault-injection",
    "fuzzing",
    "test-addresses",
    "test-families",
    "test-verifier",
];

/// The test-only features `tree` enables, from `cargo tree` lines
/// formatted `{p}|{f}`, as `<package line>: <feature>`.
fn test_only_features_in(tree: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in tree.lines() {
        let Some((package, features)) = line.split_once('|') else {
            continue;
        };
        for feature in features.trim_end_matches(" (*)").split(',') {
            if TEST_ONLY_FEATURES.contains(&feature.trim()) {
                found.push(format!("{package}: {}", feature.trim()));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

#[test]
fn the_binary_graph_enables_no_test_only_feature() {
    let metadata = real_metadata();
    for feature in TEST_ONLY_FEATURES {
        assert!(
            metadata
                .packages
                .iter()
                .any(|package| package.source.is_none() && package.features.contains_key(*feature)),
            "no workspace crate declares `{feature}`; drop it from TEST_ONLY_FEATURES"
        );
    }
    let output = Command::new(env!("CARGO"))
        .current_dir(workspace_root())
        .args([
            "tree",
            "--locked",
            "-p",
            BINARY_PACKAGE,
            "-e",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
            "-f",
            "{p}|{f}",
        ])
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8_lossy(&output.stdout);
    assert!(
        tree.lines()
            .any(|line| line.starts_with(&format!("{BINARY_PACKAGE} v"))),
        "cargo tree did not list the binary:\n{tree}"
    );
    let enabled = test_only_features_in(&tree);
    assert!(
        enabled.is_empty(),
        "the binary's graph enables {enabled:#?}"
    );
}

#[test]
fn a_test_only_feature_in_the_binary_graph_fails() {
    let tree = "tabellarius v0.1.0 (/work/crates/tabellarius)|\n\
                tabellarius-store v0.1.0 (/work/crates/store)|default,fuzzing\n\
                tabellarius-types v0.1.0 (/work/crates/types)|test-families (*)\n\
                tokio v1.54.1|rt,sync\n";
    assert_eq!(
        test_only_features_in(tree),
        [
            "tabellarius-store v0.1.0 (/work/crates/store): fuzzing",
            "tabellarius-types v0.1.0 (/work/crates/types): test-families",
        ]
    );
}

/// `html5ever` writes what it reads to the `log` crate, at its lowest levels.
/// Nothing in the binary listens to that crate: what a message says would be
/// in our logs with it.
#[test]
fn nothing_takes_the_lines_of_the_log_crate() {
    let packages = |more: &[&str]| -> BTreeSet<String> {
        let output = Command::new(env!("CARGO"))
            .current_dir(workspace_root())
            .args(["tree", "--locked", "-p", BINARY_PACKAGE, "-e", "normal"])
            .args(["--target", "all", "--prefix", "none", "-f", "{p}"])
            .args(more)
            .output()
            .expect("cargo tree runs");
        assert!(output.status.success(), "cargo tree failed");
        let tree = String::from_utf8_lossy(&output.stdout);
        let names = tree.lines().filter_map(|line| line.split(' ').next());
        names.map(str::to_owned).collect()
    };
    let all = packages(&[]);
    assert!(all.contains("html5ever") && !all.contains("tracing-log"));
    // A logger is set through the crate itself, which none of ours names.
    let users = packages(&["--invert", "log", "--depth", "1"]);
    assert!(users.contains("html5ever"));
    let ours: Vec<_> = users
        .iter()
        .filter(|it| it.starts_with(BINARY_PACKAGE))
        .collect();
    assert!(ours.is_empty(), "{ours:?} depend on `log`");
}

// ---------------------------------------------------------------------------
// Text hygiene: no em dash, no emoji and no carriage return in any text file
// git tracks or would track

/// U+2014, which the house rules refuse everywhere.
const EM_DASH: char = '\u{2014}';

/// The emoji presentation selector (VS16): a pictograph followed by it is
/// shown as emoji.
const EMOJI_SELECTOR: char = '\u{FE0F}';
/// The combining keycap of keycap emoji (`1` VS16 keycap).
const KEYCAP: char = '\u{20E3}';
/// The zero width joiner of emoji sequences.
const ZERO_WIDTH_JOINER: char = '\u{200D}';
/// The tag characters of flag sequences.
const TAGS: (char, char) = ('\u{E0020}', '\u{E007F}');

/// Bytes git reads to tell a binary file, looking for a NUL.
const BINARY_SNIFF_LEN: usize = 8000;

/// Extensions of files that are always text: they are scanned whatever
/// they hold, and a NUL in one is itself refused. Other files are scanned
/// unless git would call them binary.
const TEXT_EXTENSIONS: &[&str] = &[
    "Dockerfile",
    "conf",
    "css",
    "hex",
    "html",
    "js",
    "json",
    "lock",
    "md",
    "py",
    "rs",
    "sh",
    "svg",
    "toml",
    "ts",
    "txt",
    "xml",
    "yaml",
    "yml",
];
/// Names of files without a text extension that are always text.
const TEXT_FILE_NAMES: &[&str] = &[
    ".editorconfig",
    ".gitattributes",
    ".gitignore",
    "CODEOWNERS",
    "Dockerfile",
    "LICENSE",
    "NOTICE",
];

/// The names of devices on Windows, and those a digit from 1 to 9 follows.
const WINDOWS_DEVICES: &[&str] = &["CON", "PRN", "AUX", "NUL"];
const WINDOWS_NUMBERED_DEVICES: &[&str] = &["COM", "LPT"];

fn in_ranges(ranges: &[(char, char)], character: char) -> bool {
    ranges
        .iter()
        .any(|&(first, last)| (first..=last).contains(&character))
}

/// The first character of `line` that makes it show an emoji: one with
/// `Emoji_Presentation`, an `Extended_Pictographic` one followed by VS16,
/// a keycap, a zero width joiner or a tag. A text-presentation symbol
/// without VS16 (a check mark, (c), (R)) is not one.
fn first_emoji(line: &str) -> Option<char> {
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        let selected = characters.peek() == Some(&EMOJI_SELECTOR);
        if in_ranges(emoji_data::EMOJI_PRESENTATION, character)
            || (selected && in_ranges(emoji_data::EXTENDED_PICTOGRAPHIC, character))
            || character == KEYCAP
            || character == ZERO_WIDTH_JOINER
            || (TAGS.0..=TAGS.1).contains(&character)
        {
            return Some(character);
        }
    }
    None
}

/// A path git printed, byte for byte: a name need not be UTF-8.
fn path_from_git(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// The files of the work tree at `root` that git tracks or would track
/// (`.gitignore` honoured), with the `text` attribute git gives each:
/// `-text` for a file `.gitattributes` keeps byte-exact. Git finds its
/// directory by itself unless `git_directory` names it. An error says why
/// git could not list them (git missing, or not a work tree).
fn git_files(root: &Path, git_directory: Option<&Path>) -> Result<Vec<(PathBuf, bool)>, String> {
    let mut git = Command::new("git");
    git.arg("-C").arg(root);
    if let Some(directory) = git_directory {
        git.arg("--git-dir").arg(directory);
        git.arg("--work-tree").arg(root);
    }
    // The work tree is often a bind mount owned by another user; the
    // command-line setting is the one git honours for that check.
    let output = git
        .args(["-c", "safe.directory=*"])
        .args([
            "ls-files",
            "-z",
            "--eol",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .map_err(|error| format!("git does not run: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut files: Vec<(PathBuf, bool)> = output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|record| !record.is_empty())
        .map(|record| {
            let tab = record
                .iter()
                .position(|&byte| byte == b'\t')
                .expect("an --eol record is `<info>\\t<path>`");
            let info = String::from_utf8_lossy(&record[..tab]);
            let attribute = info.split_once("attr/").map_or("", |(_, attr)| attr);
            let byte_exact = attribute.split_whitespace().any(|word| word == "-text");
            (path_from_git(&record[tab + 1..]), byte_exact)
        })
        .collect();
    files.sort();
    files.dedup();
    Ok(files)
}

/// The files to scan, or `None` to skip the check with a message when git
/// cannot list them; where it has to (`has_to_run`), in CI or when
/// scripts/check.sh says where git keeps the files of the work tree, that is
/// a failure instead.
fn listed_or_skipped(
    listed: Result<Vec<(PathBuf, bool)>, String>,
    has_to_run: bool,
) -> Option<Vec<(PathBuf, bool)>> {
    match listed {
        Ok(files) => Some(files),
        Err(reason) if has_to_run => panic!("the hygiene check cannot list the files: {reason}"),
        Err(reason) => {
            eprintln!("skipping the hygiene check outside a git work tree: {reason}");
            None
        }
    }
}

/// [`listed_or_skipped`] of this repository.
fn real_files(root: &Path) -> Option<Vec<(PathBuf, bool)>> {
    // Named by scripts/check.sh for a linked work tree.
    let git_directory = std::env::var_os("TABELLARIUS_GIT_DIR").map(PathBuf::from);
    let listed = git_files(root, git_directory.as_deref());
    listed_or_skipped(listed, running_in_ci() || git_directory.is_some())
}

fn running_in_ci() -> bool {
    std::env::var("CI").is_ok_and(|value| value == "true")
}

fn is_text_by_name(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    let extension = path.extension().and_then(|extension| extension.to_str());
    name.is_some_and(|name| TEXT_FILE_NAMES.contains(&name))
        || extension.is_some_and(|extension| TEXT_EXTENSIONS.contains(&extension))
}

/// Whether Windows cannot hold a file of this name, so that git fails to
/// check the repository out there, where it is developed. A device name
/// stays one with an extension.
fn is_refused_by_windows(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let is_device = WINDOWS_DEVICES
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
        || WINDOWS_NUMBERED_DEVICES.iter().any(|device| {
            stem.split_at_checked(device.len())
                .is_some_and(|(start, number)| {
                    start.eq_ignore_ascii_case(device) && matches!(number.as_bytes(), [b'1'..=b'9'])
                })
        });
    is_device
        || name.ends_with(['.', ' '])
        || name.contains(|character: char| {
            character.is_ascii_control() || r#"<>:"\|?*"#.contains(character)
        })
}

/// Every problem of `files` under `root`, as `<file>:<line>: <what>` for an
/// em dash, an emoji or a carriage return, `<file>: ...` for an unreadable
/// file, a NUL in a text file or a name Windows refuses. The contents of
/// byte-exact files, symbolic links (their target is scanned where it lives)
/// and files gone from the work tree are skipped, and so are those of binary
/// files (a NUL in the first bytes, git's own test) unless their name says
/// text.
fn check_files(root: &Path, files: &[(PathBuf, bool)]) -> Vec<String> {
    let mut problems = Vec::new();
    for (file, byte_exact) in files {
        let shown = file.display();
        if file
            .iter()
            .any(|name| is_refused_by_windows(&name.to_string_lossy()))
        {
            problems.push(format!("{shown}: a name Windows refuses"));
        }
        if *byte_exact {
            continue;
        }
        let path = root.join(file);
        if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_symlink()) {
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                problems.push(format!("{shown}: unreadable ({error})"));
                continue;
            }
        };
        if is_text_by_name(file) {
            if bytes.contains(&0) {
                problems.push(format!("{shown}: NUL byte in a text file"));
            }
        } else if bytes[..bytes.len().min(BINARY_SNIFF_LEN)].contains(&0) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for (index, line) in text.split('\n').enumerate() {
            let at = format!("{shown}:{}", index + 1);
            if line.contains('\r') {
                problems.push(format!("{at}: carriage return (CRLF line ending)"));
            }
            if line.contains(EM_DASH) {
                problems.push(format!("{at}: em dash (U+2014)"));
            }
            if let Some(emoji) = first_emoji(line) {
                problems.push(format!("{at}: emoji U+{:04X}", u32::from(emoji)));
            }
        }
    }
    problems
}

#[test]
fn tracked_files_have_a_portable_name_and_no_em_dash_emoji_or_carriage_return() {
    let root = workspace_root();
    let Some(files) = real_files(&root) else {
        return;
    };
    let problems = check_files(&root, &files);
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The names of environment variables of the project in `text`, each with where it
/// begins.
fn variables(text: &str) -> Vec<(usize, &str)> {
    const PREFIX: &str = "TABELLARIUS_";
    let is_in_name = |character: char| {
        character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
    };
    let names = text.match_indices(PREFIX).filter_map(|(at, _)| {
        let end = text[at..].find(|character: char| !is_in_name(character));
        let name = &text[at..end.map_or(text.len(), |end| at + end)];
        let is_whole = !text[..at].ends_with(is_in_name);
        (is_whole && name != PREFIX).then_some((at, name))
    });
    names.collect()
}

fn names_of(text: &str) -> BTreeSet<&str> {
    variables(text).into_iter().map(|(_, name)| name).collect()
}

/// The variables that `text`, a file with the extension `extension`, reads: not
/// those it sets for a process it starts, or names in a comment.
fn variables_read<'t>(extension: Option<&str>, text: &'t str) -> BTreeSet<&'t str> {
    let is_read = |at: usize| {
        let before = &text[..at];
        match extension {
            Some("rs") => before.ends_with('"') && !before.ends_with(".env(\""),
            Some("js" | "mjs" | "ts") => before.ends_with("env."),
            _ => before.ends_with('$') || before.ends_with("${"),
        }
    };
    let found = variables(text).into_iter();
    found
        .filter(|(at, _)| is_read(*at))
        .map(|(_, name)| name)
        .collect()
}

/// The tiers of `scripts/check.sh`, each with the variables that it names itself or
/// by one of the constants above it; and those that every container gets.
fn variables_of_tiers(script: &str) -> (BTreeMap<&str, BTreeSet<&str>>, BTreeSet<&str>) {
    let constants = script.lines().filter_map(|line| {
        let (name, value) = line.split_once('=')?;
        let is_name = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte == b'_');
        is_name.then(|| (format!("${name}"), names_of(value)))
    });
    let constants: Vec<_> = constants.filter(|(_, names)| !names.is_empty()).collect();
    let (_, arms) = script.rsplit_once("\ncase $TIER in\n").expect("the tiers");
    let mut tiers = BTreeMap::new();
    for arm in arms.split("\n    ;;\n") {
        let Some((tier, body)) = arm.trim_start().split_once(")\n") else {
            continue;
        };
        let mut names = names_of(body);
        for (_, more) in constants.iter().filter(|(name, _)| body.contains(name)) {
            names.extend(more);
        }
        tiers.insert(tier, names);
    }
    let (_, container) = script
        .split_once("\nin_ci_image() {\n")
        .expect("a function");
    let (container, _) = container.split_once("\n}\n").expect("its end");
    (tiers, names_of(container))
}

/// What `section`, which has a table of the variables and a list of those that nobody
/// sets by hand, says that is not so: the tree reads the variables `read`, and `script`
/// gives them to the containers of its tiers.
fn problems_of_variables(section: &str, read: &BTreeSet<&str>, script: &str) -> Vec<String> {
    let (tiers, every) = variables_of_tiers(script);
    let mut problems = Vec::new();
    let mut documented = BTreeSet::new();
    for row in section.lines().filter(|line| line.starts_with("| `")) {
        let cells: Vec<&str> = row.trim_matches('|').split(" | ").collect();
        let [variables, _, of, _] = cells[..] else {
            problems.push(format!("no four cells: {row}"));
            continue;
        };
        let of: BTreeSet<&str> = of.split(", ").filter(|tier| *tier != "-").collect();
        for name in names_of(variables) {
            documented.insert(name);
            let mut given: BTreeSet<&str> = tiers
                .iter()
                .filter(|(_, names)| names.contains(name))
                .map(|(tier, _)| *tier)
                .collect();
            if every.contains(name) {
                given = BTreeSet::from(["every"]);
            }
            if of != given {
                problems.push(format!("{name}: said to be of {of:?}, given to {given:?}"));
            }
        }
    }
    let lists = section.lines().filter(|line| line.starts_with("Set by `"));
    documented.extend(lists.flat_map(names_of));
    for name in documented.difference(read) {
        problems.push(format!("{name}: nobody reads it"));
    }
    for name in read.difference(&documented) {
        problems.push(format!("{name}: it is read, and not documented"));
    }
    problems
}

/// The section of `docs/testing.md` about the variables has every one the tree reads,
/// and no other, each with the tiers it is given to.
#[test]
fn every_variable_of_the_tests_is_documented() {
    let root = workspace_root();
    let Some(files) = real_files(&root) else {
        return;
    };
    let files = files
        .into_iter()
        .filter(|(file, is_byte_exact)| !is_byte_exact && !file.starts_with("docs"));
    // One that is gone from the work tree, or is no text, reads none.
    let texts: Vec<_> = files
        .filter_map(|(file, _)| Some((std::fs::read_to_string(root.join(&file)).ok()?, file)))
        .collect();
    let mut used = BTreeSet::new();
    for (text, file) in &texts {
        let extension = file.extension().and_then(|extension| extension.to_str());
        // The test below makes names up.
        let own = text
            .split("\nfn a_variable_is_read_documented_and_given")
            .next();
        used.extend(variables_read(extension, own.expect("a first part")));
    }
    let testing = read(&root.join("docs/testing.md"));
    let (_, section) = testing
        .split_once("\n## Environment variables\n")
        .expect("the section");
    let section = section.split("\n## ").next().expect("a text");
    let problems = problems_of_variables(section, &used, &read(&root.join("scripts/check.sh")));
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The nightly job that fuzzes ends before its timeout, however many targets there are:
/// two run at once, after a build.
#[test]
fn the_nightly_fuzzing_has_the_time_for_every_target() {
    const BUILD_MINUTES: usize = 45;
    let root = workspace_root();
    let workflow = read(&root.join(".github/workflows/nightly.yml"));
    let (_, job) = workflow.split_once("\n  fuzz:\n").expect("the job");
    let number_after = |key: &str| -> usize {
        let (_, value) = job.split_once(key).expect("the job has it");
        let value = value.lines().next().expect("a value").trim();
        value.trim_matches('"').parse().expect("a number")
    };
    let targets = std::fs::read_dir(root.join("fuzz/fuzz_targets"))
        .expect("the targets")
        .count();
    let minutes = targets.div_ceil(2) * number_after("TABELLARIUS_FUZZ_SECONDS:").div_ceil(60);
    let most = number_after("timeout-minutes:");
    assert!(
        minutes + BUILD_MINUTES <= most,
        "{targets} targets take {minutes} minutes and the build, of {most}"
    );
}

#[test]
fn a_variable_is_read_documented_and_given_or_it_is_told() {
    const SCRIPT: &str = "SEEDS=${TABELLARIUS_SEEDS:-4}\nBUILD='env TABELLARIUS_AT=1 cargo'\n\
        in_ci_image() {\n  docker run -e TABELLARIUS_SMALL \\\n}\n\
        case $TIER in\n  pr|kills) ;;\nesac\n\
        case $TIER in\n  pr)\n    pr_tier\n    ;;\n\
        \x20 kills)\n    in_ci_image '$BUILD' -e TABELLARIUS_KILLS\n    ;;\nesac\n";
    let page = |kills: &str, small: &str, at: &str, more: &str| {
        format!(
            "| Variable | Read by | Tiers | Effect |\n| --- | --- | --- | --- |\n\
             | `TABELLARIUS_KILLS` | a loop | {kills} | As `TABELLARIUS_ELSEWHERE` |\n\
             | `TABELLARIUS_SMALL` | a test | {small} | Its room |\n\
             | `TABELLARIUS_AT` | the build | {at} | Where |\n{more}\n\
             Set by `a test`: `TABELLARIUS_CHILD`.\n\nSee `TABELLARIUS_NAMED`.\n"
        )
    };
    let known = BTreeSet::from([
        "TABELLARIUS_AT",
        "TABELLARIUS_CHILD",
        "TABELLARIUS_KILLS",
        "TABELLARIUS_SMALL",
    ]);
    let right = page("kills", "every", "kills", "");
    assert_eq!(problems_of_variables(&right, &known, SCRIPT), [""; 0]);

    // Named in passing, in a row or below, it is not documented.
    for name in ["TABELLARIUS_ELSEWHERE", "TABELLARIUS_NAMED"] {
        let mut more = known.clone();
        more.insert(name);
        let told = problems_of_variables(&right, &more, SCRIPT);
        assert_eq!(told, [format!("{name}: it is read, and not documented")]);
    }
    let row = "| `TABELLARIUS_OLD` | nothing | - | None |";
    let told = problems_of_variables(&page("kills", "every", "kills", row), &known, SCRIPT);
    assert_eq!(told, ["TABELLARIUS_OLD: nobody reads it"]);
    for wrong in [
        page("cost", "every", "kills", ""),
        page("-", "every", "kills", ""),
        page("kills, pr", "every", "kills", ""),
        page("kills", "-", "kills", ""),
        page("kills", "every", "-", ""),
    ] {
        let told = problems_of_variables(&wrong, &known, SCRIPT);
        assert!(
            matches!(&told[..], [one] if one.contains("given to")),
            "{told:?}"
        );
    }

    let rust = "// TABELLARIUS_A\nvar(\"TABELLARIUS_B\"); .env(\"TABELLARIUS_C\", 1)";
    assert_eq!(variables_read(Some("rs"), rust), ["TABELLARIUS_B"].into());
    let shell =
        "# TABELLARIUS_A\nTABELLARIUS_B=1 -e TABELLARIUS_C ${TABELLARIUS_D:-} $TABELLARIUS_E";
    let expected = BTreeSet::from(["TABELLARIUS_D", "TABELLARIUS_E"]);
    assert_eq!(variables_read(Some("sh"), shell), expected);
    let script = "process.env.TABELLARIUS_A, TABELLARIUS_B, MY_TABELLARIUS_C";
    assert_eq!(variables_read(Some("ts"), script), ["TABELLARIUS_A"].into());
}

#[test]
fn outside_a_work_tree_the_hygiene_check_skips_except_in_ci() {
    let outside = scratch_dir("not-a-work-tree");
    let listed = git_files(&outside, None);
    assert!(listed.is_err(), "a plain directory is listed: {listed:?}");
    assert!(listed_or_skipped(listed.clone(), false).is_none());
    let in_ci = std::panic::catch_unwind(|| listed_or_skipped(listed, true));
    assert!(in_ci.is_err(), "CI accepts a hygiene check that cannot run");
}

/// A scratch git work tree with this repository's `.gitattributes` and
/// `.gitignore`, a file for each refusal, and the files the check must pass
/// over, among them fuzzing output (corpus and crash inputs are arbitrary
/// bytes, often with a carriage return and no NUL).
fn hygiene_fixture() -> Scratch {
    let root = scratch_dir("hygiene");
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(&*root)
            .args(args)
            .status()
            .expect("git runs (the CI image ships it)");
        assert!(status.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    let write = |name: &str, bytes: &[u8]| {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("a file has a parent"))
            .expect("the parent directory is creatable");
        std::fs::write(path, bytes).expect("a fixture file is writable");
    };
    write(
        ".gitattributes",
        read(&workspace_root().join(".gitattributes")).as_bytes(),
    );
    let ignore = read(&workspace_root().join(".gitignore"));
    write(".gitignore", format!("{ignore}ignored.md\n").as_bytes());
    write("fuzz/corpus/blob_open/input", b"\x01\r\n\xe2\x80\x94");
    write(
        "fuzz/artifacts/blob_open/crash-input",
        b"\x01\r\n\xe2\x80\x94",
    );
    write(
        "clean.rs",
        "fn main() {}\n// a hyphen - and \u{2192} pass\n".as_bytes(),
    );
    write("dash.md", format!("# Title\n\nA{EM_DASH}B\n").as_bytes());
    write("emoji.txt", "one\ntwo\nthree \u{1F600}\n".as_bytes());
    write("selector.md", "warning \u{26A0}\u{FE0F}\n".as_bytes());
    write("crlf.sh", b"#!/bin/sh\r\necho ok\r\n");
    write("ignored.md", format!("{EM_DASH}\r\n").as_bytes());
    write(
        "message.eml",
        format!("Subject: {EM_DASH}\r\n\r\nbody\r\n").as_bytes(),
    );
    write("blob.bin", b"\0\r\n\xe2\x80\x94");
    write("null.rs", b"fn main() {}\0\r\n");
    // A path the index holds as a file but the work tree as a directory:
    // reading it fails whoever runs the test.
    write("was-a-file", b"text\n");
    git(&["add", "was-a-file"]);
    std::fs::remove_file(root.join("was-a-file")).expect("the file is removable");
    write("was-a-file/inner.txt", b"text\n");
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::OsStr::from_bytes(b"latin1-\xe9.txt");
        std::fs::write(root.join(name), b"latin1 \xe9\r\n").expect("a non-UTF-8 name is writable");
    }
    root
}

#[test]
fn an_em_dash_an_emoji_or_a_carriage_return_fails_naming_file_and_line() {
    let root = hygiene_fixture();
    let files = git_files(&root, None).expect("the fixture is a work tree");
    let problems = check_files(&root, &files);
    let mut expected = vec![
        "crlf.sh:1: carriage return (CRLF line ending)".to_owned(),
        "crlf.sh:2: carriage return (CRLF line ending)".to_owned(),
        "dash.md:3: em dash (U+2014)".to_owned(),
        "emoji.txt:3: emoji U+1F600".to_owned(),
    ];
    #[cfg(unix)]
    expected.push("latin1-\u{FFFD}.txt:1: carriage return (CRLF line ending)".to_owned());
    expected.extend([
        "null.rs: NUL byte in a text file".to_owned(),
        "null.rs:1: carriage return (CRLF line ending)".to_owned(),
        "selector.md:1: emoji U+26A0".to_owned(),
    ]);
    let unreadable: Vec<&String> = problems
        .iter()
        .filter(|problem| problem.starts_with("was-a-file: unreadable ("))
        .collect();
    assert_eq!(unreadable.len(), 1, "{problems:#?}");
    let rest: Vec<String> = problems
        .iter()
        .filter(|problem| !problem.starts_with("was-a-file: "))
        .cloned()
        .collect();
    assert_eq!(
        rest, expected,
        "byte-exact (-text), binary, ignored and fuzzing output files pass, and so does clean text"
    );
}

#[test]
fn a_name_windows_refuses_fails_whatever_the_file_holds() {
    let numbered = WINDOWS_NUMBERED_DEVICES
        .iter()
        .flat_map(|device| [format!("{device}1"), format!("{device}9")]);
    for device in WINDOWS_DEVICES
        .iter()
        .map(|&device| device.to_owned())
        .chain(numbered)
    {
        for name in [
            device.clone(),
            device.to_lowercase(),
            format!("{device}.tar.gz"),
            format!("{device} .txt"),
        ] {
            assert!(is_refused_by_windows(&name), "{name:?} passes");
        }
        for name in [
            format!("{device}-byte"),
            format!("a{device}"),
            format!("a.{device}"),
        ] {
            assert!(!is_refused_by_windows(&name), "{name:?} is refused");
        }
    }
    for name in ["a:b", "a?", "a\\b", "a\tb", "a.", "a "] {
        assert!(is_refused_by_windows(name), "{name:?} passes");
    }
    for name in [".gitignore", "COM", "com0", "lpt10", "a b.c", "\u{e9}.txt"] {
        assert!(!is_refused_by_windows(name), "{name:?} is refused");
    }

    let byte_exact = [
        (PathBuf::from("seeds/nul"), true),
        (PathBuf::from("aux/seed"), true),
        (PathBuf::from("seeds/nul-byte"), true),
    ];
    assert_eq!(
        check_files(&workspace_root(), &byte_exact),
        [
            "seeds/nul: a name Windows refuses",
            "aux/seed: a name Windows refuses"
        ]
    );
}

#[test]
fn emoji_are_told_from_text_symbols() {
    for (text, emoji) in [
        ("\u{1F600}", '\u{1F600}'),
        ("\u{231A}", '\u{231A}'),
        ("\u{2705}", '\u{2705}'),
        ("\u{1F1EB}\u{1F1F7}", '\u{1F1EB}'),
        ("\u{26A0}\u{FE0F}", '\u{26A0}'),
        ("\u{00A9}\u{FE0F}", '\u{00A9}'),
        ("1\u{FE0F}\u{20E3}", '\u{20E3}'),
        ("a\u{200D}b", '\u{200D}'),
        ("\u{1F3F4}\u{E0067}", '\u{1F3F4}'),
        ("x\u{E0067}", '\u{E0067}'),
    ] {
        assert_eq!(first_emoji(text), Some(emoji), "{text:?}");
    }
    for text in [
        "\u{2713} done",
        "\u{2714} done",
        "\u{00A9} 2026 Romain G.",
        "Tabellarius\u{00AE}",
        "\u{26A0} careful",
        "\u{2192} next",
        "\u{2022} item",
        "# 1 * 2",
        "\u{E9}t\u{E9}",
    ] {
        assert_eq!(first_emoji(text), None, "{text:?}");
    }
}

/// The PR tier runs typos with the repository's `_typos.toml`; its
/// exclusions must leave a plain misspelling in code and in prose refused.
#[test]
fn a_misspelling_in_code_or_prose_fails_typos() {
    let dir = scratch_dir("typos");
    // Spelled in two halves, so typos does not refuse this file itself.
    let receive = ["Rec", "ieve"].concat();
    let limit = ["li", "mt"].concat();
    std::fs::write(
        dir.join("code.rs"),
        format!("// {receive} the message.\nfn main() {{}}\n"),
    )
    .expect("a fixture file is writable");
    std::fs::write(
        dir.join("notes.md"),
        format!("# Notes\n\nThe {limit} is one.\n"),
    )
    .expect("a fixture file is writable");
    let output = Command::new("typos")
        .arg("--config")
        .arg(workspace_root().join("_typos.toml"))
        .args(["--format", "brief"])
        .arg(&*dir)
        .output()
        .expect("typos runs (the CI image ships it)");
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success(),
        "typos accepted misspellings:\n{report}"
    );
    for at in ["code.rs:1:", "notes.md:3:"] {
        assert!(report.contains(at), "typos did not name {at}:\n{report}");
    }
}
