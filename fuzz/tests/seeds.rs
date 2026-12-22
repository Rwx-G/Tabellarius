//! The committed seeds and fixtures still mean what the targets expect:
//! every target has seeds, sealed seeds open under the fixture keys, and
//! seeds derived from the code (golden envelopes, op samples, ids, the
//! credential) are byte for byte what the code gives today.
//!
//! `TABELLARIUS_WRITE_SEEDS=derived cargo test --manifest-path fuzz/Cargo.toml`
//! rewrites the derived seeds, after a new op variant or golden envelope;
//! `TABELLARIUS_WRITE_SEEDS=all` also rewrites the fixture keys and the
//! sealed seeds, after a format change that leaves them unreadable. The
//! test then checks what it wrote.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arbitrary::{Arbitrary, Unstructured};
use tabellarius::bootstrap::{Bootstrap, BootstrapProblem};
use tabellarius_alert::AlertFamily;
use tabellarius_audit::AuditFamily;
use tabellarius_config::{Kind, SettingsFamily, Value};
use tabellarius_crypto::{
    BlobId, CHUNK_LEN, KeyGeneration, Keyring, open_blob, open_item, open_queue_blob, seal_blob,
    seal_item, seal_queue_blob,
};
use tabellarius_directory::DirectoryFamily;
use tabellarius_fuzz::vfs::{DatabaseFiles, NOTES_ROWS, checkpointed, notes_database, sealed_page};
use tabellarius_fuzz::{
    BLOB_PLAINTEXT, CREDENTIAL, ITEM_CONTEXT, Keys, MAX_EXTRA_CHUNKS, PageInput, PayloadFamily,
    PayloadInput, QUEUE_BLOB_ID, SealInput, SealedKind, SettingInput, WAL_BASE_DATABASE,
    WRAPPED_KEYS, fixture, fixtures_dir, master_keys, runtime, scratch_dir, seeds_dir, write_file,
};
use tabellarius_store::fuzzing::{decode_envelope, decode_server_keys};
use tabellarius_store::{IntentId, KeyringFamily, OpFamily, Registry, SequenceFamily, Store};
use tabellarius_types::SystemClock;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{AccountId, AllocatedId};

const WRITE_SEEDS: &str = "TABELLARIUS_WRITE_SEEDS";
const WRITE_DERIVED: &str = "derived";
const WRITE_ALL: &str = "all";
const GOLDEN_ENVELOPES: &str = "../crates/store/tests/fixtures/ops";

/// Whether the run rewrites the seeds of `kind` ([`WRITE_DERIVED`] or
/// [`WRITE_ALL`]); writing all includes the derived ones.
fn writing(kind: &str) -> bool {
    let value = std::env::var(WRITE_SEEDS).unwrap_or_default();
    value == WRITE_ALL || value == kind
}

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The seeds of `target`, by file name.
fn seeds(target: &str) -> BTreeMap<String, Vec<u8>> {
    let dir = seeds_dir(target);
    let entries =
        fs::read_dir(&dir).unwrap_or_else(|error| panic!("cannot list {}: {error}", dir.display()));
    entries
        .map(|entry| {
            let path = entry.expect("a directory entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a seed has a UTF-8 name")
                .to_owned();
            let bytes = fs::read(&path).expect("a seed is readable");
            (name, bytes)
        })
        .collect()
}

/// Replaces the seeds of `target` with `wanted`.
fn write_seeds(target: &str, wanted: &BTreeMap<String, Vec<u8>>) {
    let dir = seeds_dir(target);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("the seed directory is removable");
    }
    fs::create_dir_all(&dir).expect("the seed directory is creatable");
    for (name, bytes) in wanted {
        write_file(&dir.join(name), bytes);
    }
}

/// Seeds the code determines: written when asked, else compared.
fn derived_seeds(target: &str, wanted: &BTreeMap<String, Vec<u8>>) {
    if writing(WRITE_DERIVED) {
        write_seeds(target, wanted);
    }
    assert_eq!(
        &seeds(target),
        wanted,
        "the seeds of {target} are stale; rerun with {WRITE_SEEDS}={WRITE_DERIVED}"
    );
}

fn named(
    entries: impl IntoIterator<Item = (impl Into<String>, Vec<u8>)>,
) -> BTreeMap<String, Vec<u8>> {
    entries
        .into_iter()
        .map(|(name, bytes)| (name.into(), bytes))
        .collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    assert!(text.len().is_multiple_of(2), "hex has an even length");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("a hex byte"))
        .collect()
}

// ---------------------------------------------------------------------------
// Fixtures and sealed seeds

fn write_fixture_keys() {
    let master = master_keys();
    fs::create_dir_all(fixtures_dir()).expect("the fixture directory is creatable");
    for &(name, kind, context) in WRAPPED_KEYS {
        let generation = KeyGeneration::new(u32::from(kind.is_dek())).expect("a small generation");
        let wrapped = master
            .create_key(kind, generation, context)
            .expect("a key is created");
        write_file(&fixtures_dir().join(name), &wrapped.to_bytes());
    }
}

fn sealed_blob(keyring: &Keyring, plaintext: &[u8]) -> Vec<u8> {
    let mut sealed = Vec::new();
    seal_blob(keyring, &Keys::get().blob_id, plaintext, &mut sealed).expect("a blob seals");
    sealed
}

fn write_blob_seeds() {
    let keys = Keys::get();
    let mut queue_blob = Vec::new();
    seal_queue_blob(&keys.server, QUEUE_BLOB_ID, BLOB_PLAINTEXT, &mut queue_blob)
        .expect("a queue blob seals");
    let two_chunks = vec![b'x'; CHUNK_LEN + 1];
    write_seeds(
        "blob_open",
        &named([
            ("blob", sealed_blob(&keys.account, BLOB_PLAINTEXT)),
            ("empty-blob", sealed_blob(&keys.account, b"")),
            ("two-chunk-blob", sealed_blob(&keys.account, &two_chunks)),
            (
                "item",
                seal_item(&keys.account, ITEM_CONTEXT, BLOB_PLAINTEXT).expect("an item seals"),
            ),
            ("queue-blob", queue_blob),
        ]),
    );
}

fn check_blob_seeds() {
    let keys = Keys::get();
    let seeds = seeds("blob_open");
    let expected_id =
        BlobId::compute(&keys.blob_id, BLOB_PLAINTEXT).expect("the seed blob id computes");
    let mut opened = Vec::new();
    open_blob(&keys.account, &expected_id, &seeds["blob"][..], &mut opened)
        .expect("the blob seed opens");
    assert_eq!(opened, BLOB_PLAINTEXT);
    for name in ["empty-blob", "two-chunk-blob"] {
        let plaintext_id = |plaintext: &[u8]| {
            BlobId::compute(&keys.blob_id, plaintext).expect("a blob id computes")
        };
        let plaintext = if name == "empty-blob" {
            Vec::new()
        } else {
            vec![b'x'; CHUNK_LEN + 1]
        };
        open_blob(
            &keys.account,
            &plaintext_id(&plaintext),
            &seeds[name][..],
            std::io::sink(),
        )
        .unwrap_or_else(|error| panic!("the {name} seed does not open: {error}"));
    }
    assert_eq!(
        open_item(&keys.account, ITEM_CONTEXT, &seeds["item"]).expect("the item seed opens"),
        BLOB_PLAINTEXT
    );
    let mut opened = Vec::new();
    open_queue_blob(
        &keys.server,
        &QUEUE_BLOB_ID,
        &seeds["queue-blob"][..],
        &mut opened,
    )
    .expect("the queue blob seed opens");
    assert_eq!(opened, BLOB_PLAINTEXT);
}

fn write_vfs_seeds() {
    let (base, wal) = notes_database();
    write_file(&fixtures_dir().join(WAL_BASE_DATABASE), &base);
    write_seeds("vfs_wal", &named([("notes.wal", wal.clone())]));
    let notes = checkpointed(&base, &wal);
    write_seeds(
        "vfs_database",
        &named([("notes.db", notes.clone()), ("empty.db", base)]),
    );
    let files = DatabaseFiles::write(&notes, None);
    let database = files.open();
    let connection = database.inspect().expect("a read-only connection");
    let mut pages = connection
        .prepare("SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
        .expect("sqlite_dbpage reads");
    let pages: Vec<(i64, Vec<u8>)> = pages
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("the pages read")
        .collect::<Result<_, _>>()
        .expect("every page reads");
    let mut seeds = BTreeMap::new();
    for (number, plaintext) in pages {
        for in_wal in [false, true] {
            let input = PageInput {
                in_wal,
                page: u8::try_from(number - 1).expect("a small database"),
                bytes: &plaintext,
            };
            let place = if in_wal { "wal" } else { "database" };
            seeds.insert(format!("page-{number}-{place}"), input.to_seed());
        }
    }
    write_seeds("vfs_pages", &seeds);
}

fn notes_rows(files: &DatabaseFiles) -> i64 {
    let database = files.open();
    let connection = database.inspect().expect("a read-only connection");
    connection
        .query_row("SELECT count(*) FROM notes", [], |row| row.get::<_, i64>(0))
        .expect("the notes table reads")
}

fn check_vfs_seeds() {
    let base = fixture(WAL_BASE_DATABASE);
    let databases = seeds("vfs_database");
    assert_eq!(
        notes_rows(&DatabaseFiles::write(&databases["notes.db"], None)),
        NOTES_ROWS
    );
    let empty = DatabaseFiles::write(&databases["empty.db"], None);
    let database = empty.open();
    let tables: i64 = database
        .inspect()
        .expect("a read-only connection")
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
        .expect("the schema reads");
    assert_eq!(tables, 0, "the WAL base database has no table of its own");
    for (name, wal) in seeds("vfs_wal") {
        let files = DatabaseFiles::write(&base, Some(&wal));
        assert_eq!(notes_rows(&files), NOTES_ROWS, "{name}");
    }
    let notes = &databases["notes.db"];
    let pages = seeds("vfs_pages");
    assert!(!pages.is_empty(), "vfs_pages has seeds");
    for (name, seed) in pages {
        let input = PageInput::arbitrary_take_rest(Unstructured::new(&seed))
            .expect("arbitrary reads a seed");
        assert_eq!(
            input.to_seed(),
            seed,
            "PageInput::to_seed is the inverse of arbitrary"
        );
        let files = sealed_page(notes, &input)
            .unwrap_or_else(|error| panic!("the vfs_pages seed {name} is not written: {error}"));
        assert_eq!(
            notes_rows(&files),
            NOTES_ROWS,
            "the vfs_pages seed {name} writes a page of the notes database back unchanged"
        );
    }
}

fn store_registry() -> Arc<Registry> {
    Arc::new(
        Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .build()
            .expect("the store's own families register"),
    )
}

/// A fresh data directory, set up by a store that is then closed.
fn fresh_data_directory(name: &str) -> PathBuf {
    let runtime = runtime();
    let data_directory = scratch_dir(name);
    let store = runtime
        .block_on(Store::open(
            &data_directory,
            Arc::new(master_keys()),
            store_registry(),
            Arc::new(SystemClock),
        ))
        .expect("a fresh data directory is set up");
    runtime.block_on(store.close()).expect("the store closes");
    data_directory
}

/// `unknown-key.toml` is refused for its key; the others parse, one of them
/// with every key set.
fn check_bootstrap_seeds() {
    for (name, bytes) in seeds("bootstrap") {
        let text = String::from_utf8(bytes).expect("a bootstrap seed is text");
        match (name.as_str(), Bootstrap::parse(&text)) {
            ("unknown-key.toml", Err(BootstrapProblem::UnknownKey { key })) => {
                assert_eq!(key, "listeners[0].port");
            }
            ("every-key.toml", Ok(bootstrap)) => assert!(!bootstrap.listeners.is_empty()),
            ("minimal.toml", Ok(bootstrap)) => assert!(bootstrap.listeners.is_empty()),
            (name, result) => panic!("{name}: {result:?}"),
        }
    }
}

fn write_server_keys_seeds() {
    let server_keys = fs::read(fresh_data_directory("seed-server-keys").join("server.keys"))
        .expect("server.keys is readable");
    write_seeds("server_keys", &named([("fresh.keys", server_keys)]));
}

/// Each seed decodes under the fixture Master keys, as the store reads
/// `server.keys` when it opens.
fn check_server_keys_seeds() {
    let master_keys = master_keys();
    let seeds = seeds("server_keys");
    assert!(!seeds.is_empty(), "server_keys has seeds");
    for (name, bytes) in seeds {
        decode_server_keys(&bytes, &master_keys)
            .unwrap_or_else(|error| panic!("the server_keys seed {name} does not decode: {error}"));
    }
}

// ---------------------------------------------------------------------------
// Derived seeds

fn envelope_seeds() -> BTreeMap<String, Vec<u8>> {
    let root = manifest_dir().join(GOLDEN_ENVELOPES);
    let mut wanted = BTreeMap::new();
    for family in fs::read_dir(&root).expect("the golden fixtures are listable") {
        let family = family.expect("a directory entry").path();
        if !family.is_dir() {
            continue;
        }
        for fixture in fs::read_dir(&family).expect("a family directory is listable") {
            let fixture = fixture.expect("a directory entry").path();
            let name = format!(
                "{}-{}",
                family
                    .file_name()
                    .and_then(|n| n.to_str())
                    .expect("a UTF-8 name"),
                fixture
                    .file_stem()
                    .and_then(|n| n.to_str())
                    .expect("a UTF-8 name"),
            );
            let text = fs::read_to_string(&fixture).expect("a golden fixture is readable");
            let envelope = from_hex(&text);
            assert_eq!(
                decode_envelope(&envelope).ok().as_ref(),
                Some(&envelope),
                "the golden envelope {name} decodes and is canonical"
            );
            wanted.insert(name, envelope);
        }
    }
    assert!(
        !wanted.is_empty(),
        "no golden envelope under {}",
        root.display()
    );
    wanted
}

fn payload_seeds_of<F: OpFamily>(family: PayloadFamily, wanted: &mut BTreeMap<String, Vec<u8>>) {
    for op in F::golden_samples() {
        let number = F::variant(&op);
        let variant = F::VARIANTS
            .iter()
            .find(|variant| variant.number == number)
            .expect("a golden sample is of a registered variant");
        let payload = F::encode(&op).expect("a golden sample encodes");
        let input = PayloadInput {
            family,
            variant: number,
            version: variant.version,
            payload: &payload,
        };
        let seed = input.to_seed();
        let read_back = PayloadInput::arbitrary_take_rest(Unstructured::new(&seed))
            .expect("arbitrary reads a seed");
        assert_eq!(
            read_back, input,
            "PayloadInput::to_seed is the inverse of arbitrary"
        );
        F::decode(input.variant, input.version, input.payload).expect("the seed payload decodes");
        wanted.insert(format!("{family:?}-{}", variant.name), seed);
    }
}

fn payload_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    payload_seeds_of::<KeyringFamily>(PayloadFamily::Keyring, &mut wanted);
    payload_seeds_of::<SequenceFamily>(PayloadFamily::Sequence, &mut wanted);
    payload_seeds_of::<AuditFamily>(PayloadFamily::Audit, &mut wanted);
    payload_seeds_of::<SettingsFamily>(PayloadFamily::Settings, &mut wanted);
    payload_seeds_of::<AlertFamily>(PayloadFamily::Alert, &mut wanted);
    payload_seeds_of::<DirectoryFamily>(PayloadFamily::Directory, &mut wanted);
    wanted
}

fn id_seeds() -> BTreeMap<String, Vec<u8>> {
    let keys = Keys::get();
    let account = AccountId::from_allocated(NonZeroU64::new(42).expect("not zero"));
    let blob_id = BlobId::compute(&keys.blob_id, BLOB_PLAINTEXT).expect("a blob id computes");
    let intent = IntentId::new("move account 42").expect("an intent id");
    named([
        ("account-id", account.to_string().into_bytes()),
        ("blob-id", blob_id.to_string().into_bytes()),
        ("queue-blob-id", QUEUE_BLOB_ID.to_string().into_bytes()),
        ("intent-id", intent.as_str().as_bytes().to_vec()),
    ])
}

/// One seed per kind of sealed value and per chunk layout: a short
/// plaintext, an empty one, and one with every extra chunk count.
fn seal_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for kind in [SealedKind::Blob, SealedKind::Item, SealedKind::QueueBlob] {
        for extra_chunks in 0..=MAX_EXTRA_CHUNKS {
            for (label, plaintext) in [("text", BLOB_PLAINTEXT), ("empty", &b""[..])] {
                let input = SealInput {
                    kind,
                    extra_chunks,
                    plaintext,
                };
                let seed = input.to_seed();
                let read_back = SealInput::arbitrary_take_rest(Unstructured::new(&seed))
                    .expect("arbitrary reads a seed");
                assert_eq!(
                    read_back, input,
                    "SealInput::to_seed is the inverse of arbitrary"
                );
                wanted.insert(format!("{kind:?}-{label}-{extra_chunks}"), seed);
            }
        }
    }
    wanted
}

/// Names in each form a person types, and one refused by each step that
/// reads them.
fn domain_name_seeds() -> BTreeMap<String, Vec<u8>> {
    let accepted = [
        ("ascii", "Example.org."),
        ("unicode", "b\u{fc}cher.example"),
        ("a-label", "xn--bcher-kva.example"),
        ("right-to-left", "\u{5d0}\u{5d1}.example"),
        ("full-stop", "\u{4f8b}\u{3002}example"),
        ("hyphens", "b\u{fc}cher.ab--cd.example"),
        ("decomposed", "bu\u{308}cher.example"),
    ];
    let refused = [
        ("address", "192.0.2.1"),
        ("one-label", "localhost"),
        ("bad-a-label", "xn--a.example"),
        ("double-a-label", "xn--xn---3ra.example"),
    ];
    let accepted = accepted.map(|(name, text)| (name, text, true));
    let refused = refused.map(|(name, text)| (name, text, false));
    named(
        accepted
            .into_iter()
            .chain(refused)
            .map(|(name, text, reads)| {
                assert_eq!(DomainName::parse_typed(text).is_ok(), reads, "{text}");
                let outcome = if reads { "name" } else { "refused" };
                (format!("{outcome}-{name}"), text.as_bytes().to_vec())
            }),
    )
}

/// For each type of setting, texts that parse and one that does not.
fn setting_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (index, kind) in Kind::ALL.into_iter().enumerate() {
        let (accepted, refused): (&[&str], &str) = match kind {
            Kind::Boolean => (&["true", "false"], "yes"),
            Kind::Integer => (&["0", "-42", "9223372036854775807"], "1.5"),
            Kind::Duration => (&["1500ms", "30s", "5m", "24h"], "soon"),
            Kind::Text => (&["", "Mail of Example"], "two\nlines"),
        };
        let texts = accepted.iter().map(|text| (*text, true));
        for (number, (text, parses)) in texts.chain([(refused, false)]).enumerate() {
            let input = SettingInput {
                kind: u8::try_from(index).expect("few types"),
                text,
            };
            assert_eq!(input.kind(), kind);
            assert_eq!(Value::parse(kind, text).is_ok(), parses, "{text:?}");
            let seed = input.to_seed();
            let read_back = SettingInput::arbitrary_take_rest(Unstructured::new(&seed))
                .expect("arbitrary reads a seed");
            assert_eq!(
                read_back, input,
                "SettingInput::to_seed is the inverse of arbitrary"
            );
            let outcome = if parses { "value" } else { "refused" };
            wanted.insert(format!("{kind}-{outcome}-{number}"), seed);
        }
    }
    wanted
}

fn wrapped_key_seeds() -> BTreeMap<String, Vec<u8>> {
    named(
        WRAPPED_KEYS
            .iter()
            .map(|&(name, _, _)| (name, fixture(name))),
    )
}

// ---------------------------------------------------------------------------

/// The names of the entries in `dir`, file stems for files.
fn entry_names(dir: &Path, stem: bool) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", dir.display()))
        .map(|entry| {
            let path = entry.expect("a directory entry").path();
            let name = if stem {
                path.file_stem()
            } else {
                path.file_name()
            };
            name.and_then(|n| n.to_str())
                .expect("a UTF-8 name")
                .to_owned()
        })
        .collect()
}

/// The `name` of every `[[bin]]` table of the fuzz crate's manifest.
fn manifest_bins() -> BTreeSet<String> {
    let manifest =
        fs::read_to_string(manifest_dir().join("Cargo.toml")).expect("the manifest is readable");
    let mut bins = BTreeSet::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin
            && let Some(value) = line.strip_prefix("name")
            && let Some(value) = value.trim_start().strip_prefix('=')
        {
            bins.insert(value.trim().trim_matches('"').to_owned());
        }
    }
    bins
}

/// The targets cargo-fuzz builds (`[[bin]]`), their sources
/// (`fuzz_targets/`) and their seed directories (`seeds/`) are one set,
/// and every target has a seed.
fn check_targets_sources_and_seeds_agree() {
    let bins = manifest_bins();
    assert!(!bins.is_empty(), "the manifest declares no fuzz target");
    assert_eq!(
        entry_names(&manifest_dir().join("fuzz_targets"), true),
        bins,
        "fuzz_targets/ and the [[bin]] tables differ"
    );
    assert_eq!(
        entry_names(&manifest_dir().join("seeds"), false),
        bins,
        "seeds/ and the [[bin]] tables differ"
    );
    for target in &bins {
        assert!(!seeds(target).is_empty(), "the target {target} has no seed");
    }
}

#[test]
fn seeds_and_fixtures_mean_what_the_targets_expect() {
    if writing(WRITE_ALL) {
        write_fixture_keys();
        write_blob_seeds();
        write_vfs_seeds();
        write_server_keys_seeds();
    }
    derived_seeds("op_envelope", &envelope_seeds());
    derived_seeds("op_payload", &payload_seeds());
    derived_seeds("ids", &id_seeds());
    derived_seeds("setting_value", &setting_seeds());
    derived_seeds("domain_name", &domain_name_seeds());
    derived_seeds("wrapped_key", &wrapped_key_seeds());
    derived_seeds("blob_seal", &seal_seeds());
    derived_seeds(
        "master_key_credential",
        &named([("two-generations", CREDENTIAL.as_bytes().to_vec())]),
    );
    check_blob_seeds();
    check_vfs_seeds();
    check_server_keys_seeds();
    check_bootstrap_seeds();
    check_targets_sources_and_seeds_agree();
}
