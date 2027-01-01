//! Makes the table of [`lookalike`](src/lookalike.rs) from the data file of UTS #39,
//! and the sentences of [`catalog`](src/catalog.rs) from the catalog.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::PathBuf;
use std::{env, fs};

const DATA: &str = "data/confusables.txt";
const CATALOG: &str = "catalog/en.json";

/// The character `code` is in hexadecimal.
fn character(code: &str) -> char {
    let number = u32::from_str_radix(code, 16).expect("a code point");
    char::from_u32(number).expect("a character")
}

/// A Rust array of `items` with its name and the type of each.
fn array(name: &str, of: &str, items: &[String]) -> String {
    let count = items.len();
    format!("static {name}: [{of}; {count}] = [{}];\n", items.join(","))
}

/// The parts of a sentence, as Rust has them: its text, and the names in braces.
fn parts(key: &str, sentence: &str) -> String {
    let mut parts = Vec::new();
    let mut rest = sentence;
    while let Some((text, after)) = rest.split_once('{') {
        let (name, after) = after.split_once('}').expect("a place ends");
        let is_name = |it: char| it.is_ascii_alphanumeric() || it == '_';
        assert!(!name.is_empty() && name.chars().all(is_name), "{key}");
        parts.push(format!("Part::Text({text:?})"));
        parts.push(format!("Part::Place({name:?})"));
        rest = after;
    }
    parts.push(format!("Part::Text({rest:?})"));
    parts.retain(|part| part != "Part::Text(\"\")");
    parts.join(",")
}

/// The sentences of the catalog in the order of their keys.
fn sentences() -> String {
    let text = fs::read_to_string(CATALOG).expect("the catalog");
    let entries: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&text).expect("an object");
    let entries = entries.iter().map(|(key, entry)| {
        let sentence = entry.as_str();
        let sentence = sentence.unwrap_or_else(|| panic!("`{key}`: only a text is read"));
        format!("({key:?}, &[{}])", parts(key, sentence))
    });
    let entries: Vec<_> = entries.collect();
    array("SENTENCES", "(&str, &[Part])", &entries)
}

fn main() {
    println!("cargo::rerun-if-changed={DATA}");
    println!("cargo::rerun-if-changed={CATALOG}");
    println!("cargo::rerun-if-changed=build.rs");
    let text = fs::read_to_string(DATA).expect("the data file");
    let version = text
        .lines()
        .find_map(|line| line.strip_prefix("# Version: "));
    let version: Vec<u32> = version
        .expect("a version")
        .split('.')
        .map(|number| number.trim().parse().expect("a number"))
        .collect();
    let [major, minor, update] = version[..] else {
        panic!("a version has three numbers");
    };

    let mut prototypes = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}');
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(';').map(str::trim);
        let source = character(fields.next().expect("a source"));
        let target = fields.next().expect("a prototype").split_whitespace();
        let target: String = target.map(character).collect();
        assert!(!target.is_empty() && !target.contains('\n'));
        assert!(prototypes.insert(source, target).is_none(), "{line}");
    }

    // Each prototype once, on a line of its own.
    let mut places = BTreeMap::new();
    let mut pool = String::new();
    for target in prototypes.values() {
        if !places.contains_key(target.as_str()) {
            places.insert(target.as_str(), pool.len());
            pool.push_str(target);
            pool.push('\n');
        }
    }
    let sources = prototypes.keys().map(|source| format!("{source:?}"));
    let targets = prototypes.values().map(|target| {
        let place = u16::try_from(places[target.as_str()]).expect("a small table");
        place.to_string()
    });
    let mut table = format!(
        "/// The version of Unicode the table is of.\n\
         pub const UNICODE_VERSION: [u32; 3] = [{major}, {minor}, {update}];\n"
    );
    table += &array("SOURCES", "char", &sources.collect::<Vec<_>>());
    table += &array("TARGETS", "u16", &targets.collect::<Vec<_>>());
    writeln!(table, "static PROTOTYPES: &str = {pool:?};").expect("written");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo"));
    fs::write(out.join("confusables.rs"), table).expect("written");
    fs::write(out.join("catalog.rs"), sentences()).expect("written");
}
