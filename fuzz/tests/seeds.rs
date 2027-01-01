//! The committed seeds and fixtures still mean what the targets expect:
//! every target has seeds, sealed seeds open under the fixture keys, and those
//! derived from the code or from fixtures (each call of `derived_seeds`) are
//! byte for byte what they give today.
//!
//! `TABELLARIUS_WRITE_SEEDS=derived cargo test --manifest-path fuzz/Cargo.toml`
//! rewrites the derived seeds, after a new op variant or golden envelope;
//! `TABELLARIUS_WRITE_SEEDS=all` also rewrites the fixture keys and the
//! sealed seeds, after a format change that leaves them unreadable. The
//! test then checks what it wrote.

#![forbid(unsafe_code)]

/// The pages in which several features meet.
#[expect(dead_code, reason = "their number is all that is asked for")]
#[path = "../../crates/spam/tests/support/crossed.rs"]
mod crossed;
/// The hostile messages the tests of `mime` read.
#[path = "../../crates/mime/tests/support/files.rs"]
mod mime_files;
#[path = "../../crates/mime/tests/support/shapes.rs"]
mod mime_shapes;
/// The headers those tests have sent.
#[path = "../../crates/mime/tests/support/outgoing.rs"]
mod outgoing;
/// What the tests of `query` compare its searches with.
#[path = "../../crates/query/tests/support/model.rs"]
mod query_model;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arbitrary::{Arbitrary, Unstructured};
use rcgen::{CertificateParams, PublicKeyData, SignatureAlgorithm};
use smtp_proto_tab::response::parser::ResponseReceiver;
use smtp_proto_tab::{Error, Request};
use tabellarius::bootstrap::{Bootstrap, BootstrapProblem};
use tabellarius_acme::{AcmeFamily, retry_after};
use tabellarius_alert::AlertFamily;
use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_config::{Kind, SettingsFamily, Value};
use tabellarius_crypto::{
    BlobId, CHUNK_LEN, DkimKey, KeyGeneration, KeyKind, Keyring, MacKey, SigningKey,
    SigningKeyType, open_blob, open_item, open_queue_blob, seal_blob, seal_item, seal_queue_blob,
};
use tabellarius_directory::{DirectoryFamily, RESERVED_LOCAL_PARTS, Step};
use tabellarius_fetch::{InvalidPolicy, Policy, PolicyId};
use tabellarius_fuzz::recipients::{Answer, expected, resolved};
use tabellarius_fuzz::sent;
use tabellarius_fuzz::signed;
use tabellarius_fuzz::strict_reader::{Event, assert_read_strictly};
use tabellarius_fuzz::vfs::{DatabaseFiles, NOTES_ROWS, checkpointed, notes_database, sealed_page};
use tabellarius_fuzz::{
    BLOB_PLAINTEXT, CERTIFICATE_NAME, CREDENTIAL, ITEM_CONTEXT, ImapEnd, Keys, MAIL,
    MAX_EXTRA_CHUNKS, PageInput, PayloadFamily, PayloadInput, QUEUE_BLOB_ID, RECEIVED_AT_UNIX_MS,
    SERVER_DEK_CONTEXT, SIGNING_KEY, SIGNING_KEY_CONTEXT, SMTP_LIMITS, SealInput, SealedKind,
    SettingInput, StreamInput, WAL_BASE_DATABASE, WRAPPED_KEYS, fixture, fixtures_dir,
    has_signed_in, imap_commands, imap_stage, is_like, master_keys, read_imap, runtime,
    scratch_dir, seeds_dir, smtp_stage, submitting, wrapped, write_file,
};
use tabellarius_identity::IdentityFamily;
use tabellarius_mime::PictureHeader;
use tabellarius_pim::PimFamily;
use tabellarius_query::LimitPassed;
use tabellarius_queue::QueueFamily;
use tabellarius_sandbox::Seen;
use tabellarius_sandbox::fuzzing::{Reply, look_at};
use tabellarius_spam::SpamFamily;
use tabellarius_store::fuzzing::{decode_envelope, decode_server_keys};
use tabellarius_store::{
    IntentId, KeyringFamily, MailboxFamily, OpFamily, Registry, SequenceFamily, Store,
};
use tabellarius_tls::Certificate;
use tabellarius_types::SystemClock;
use tabellarius_types::address::Address;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::{
    AccountId, AllocatedId, DeliveryId, MessageId, SendingIdentityId, SendingRecipientId,
};
use tabellarius_types::limits::{
    IMAP_BAD_COMMANDS_MAX, IMAP_COMMAND_MAX_BYTES, MIME_DEPTH_MAX, MIME_ENCODED_NESTING_MAX,
    MIME_PARTS_MAX, PIM_ADDRESS_MAX_BYTES, QUERY_DEPTH_MAX, QUERY_KEYS_MAX, QUERY_TEXT_KEYS_MAX,
};
use tabellarius_types::lookalike::{DomainKey, NameKey, ShownDomain, addresses_in, names_before};
use tabellarius_types::mta_sts::{MtaStsMode, VERSION};
use tabellarius_types::unsubscribe::{IdHolder, UnsubscribeToken, Unsubscriber};

const WRITE_SEEDS: &str = "TABELLARIUS_WRITE_SEEDS";
const WRITE_DERIVED: &str = "derived";
const WRITE_ALL: &str = "all";
const GOLDEN_ENVELOPES: &str = "../crates/store/tests/fixtures/ops";
const MAIL_FIXTURES: &str = "../crates/mime/tests/fixtures";
const ARCHIVES: &str = "../crates/mime/tests/files";
const MARKUP: &str = "../crates/mime/tests/markup";
const PICTURES: &str = "../crates/sandbox/tests/pictures/small";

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

/// Pages of every feature, some of each in one: of each half, three written often and
/// one a few times. And one the fuzzing found, whose stretch without a look is long.
fn crossed_seeds() -> BTreeMap<String, Vec<u8>> {
    const LONG_STRETCH: &[u8] = b"$\x96\0\0\0\0\x17\x06\x04<(\x96\0\0\0\0/";
    let features = u8::try_from(crossed::FEATURES).expect("a byte names each");
    let mut seeds = named((0..features).step_by(4).map(|first| {
        let runs = (first..first + 4).zip([10, 3, 10, 6]);
        // The first bit says that it is of the sheet.
        let halves = runs.flat_map(|(feature, times)| [feature, 0x80 | times, feature, times]);
        (
            format!("features-{first:02}"),
            std::iter::once(4).chain(halves).collect(),
        )
    }));
    seeds.insert("long-stretch".to_owned(), LONG_STRETCH.to_vec());
    seeds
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

/// Before anything reads [`Keys`], which opens it.
fn write_signing_key() {
    let mut server = Keyring::new(KeyKind::ServerDek).expect("a server keyring");
    let dek = master_keys()
        .unwrap_dek(&wrapped("server-dek.key"), SERVER_DEK_CONTEXT)
        .expect("the server DEK unwraps");
    server
        .insert(dek)
        .expect("the server DEK joins its keyring");
    let sealed = SigningKey::generate(SigningKeyType::EcdsaP256)
        .expect("a key is generated")
        .seal(&server, SIGNING_KEY_CONTEXT)
        .expect("the signing key seals");
    write_file(&fixtures_dir().join(SIGNING_KEY), &sealed);
}

/// The signing key of the fixtures as rcgen takes it.
struct Signer(Arc<SigningKey>);

impl PublicKeyData for Signer {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// `der` as the text an authority sends.
fn certificate_pem(der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in der.chunks(48) {
        for part in line.chunks(3) {
            let bits = part
                .iter()
                .chain([0; 2].iter())
                .take(3)
                .fold(0, |bits, byte| bits << 8 | usize::from(*byte));
            for digit in 0..4 {
                text.push(if digit <= part.len() {
                    char::from(DIGITS[bits >> (18 - 6 * digit) & 63])
                } else {
                    '='
                });
            }
        }
        text.push('\n');
    }
    text + "-----END CERTIFICATE-----\n"
}

fn write_ca_reply_seeds() {
    let certificate = CertificateParams::new([CERTIFICATE_NAME.to_owned()])
        .expect("a name")
        .self_signed(&Signer(Arc::clone(&Keys::get().signing)))
        .expect("a certificate is signed");
    let pem = certificate_pem(certificate.der());
    write_seeds(
        "ca_reply",
        &named([
            ("chain.pem", pem.repeat(2).into_bytes()),
            ("retry-after-seconds", b"3600".to_vec()),
            (
                "retry-after-date",
                b"Sun, 06 Dec 2026 01:00:00 GMT".to_vec(),
            ),
        ]),
    );
}

/// The chain is one the server would use, and both forms of the header ask
/// for the same hour.
fn check_ca_reply_seeds() {
    let name = DomainName::parse(CERTIFICATE_NAME).expect("a name");
    for (seed, reply) in seeds("ca_reply") {
        if seed == "chain.pem" {
            Certificate::from_chain(
                &reply,
                Arc::clone(&Keys::get().signing),
                std::slice::from_ref(&name),
            )
            .unwrap_or_else(|error| panic!("the chain is refused: {error}"));
        } else {
            let value = String::from_utf8(reply).expect("a header is text");
            let asked = retry_after(&value, RECEIVED_AT_UNIX_MS);
            assert_eq!(asked, Some(Duration::from_secs(3600)), "{seed}");
        }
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
    payload_seeds_of::<AcmeFamily>(PayloadFamily::Acme, &mut wanted);
    payload_seeds_of::<MailboxFamily>(PayloadFamily::Mailbox, &mut wanted);
    payload_seeds_of::<QueueFamily>(PayloadFamily::Queue, &mut wanted);
    payload_seeds_of::<AuthFamily>(PayloadFamily::Auth, &mut wanted);
    payload_seeds_of::<PimFamily>(PayloadFamily::Pim, &mut wanted);
    payload_seeds_of::<SpamFamily>(PayloadFamily::Spam, &mut wanted);
    payload_seeds_of::<IdentityFamily>(PayloadFamily::Identity, &mut wanted);
    wanted
}

/// The first bytes ever written of each kind of record.
fn spam_record_seeds() -> BTreeMap<String, Vec<u8>> {
    let fixtures = manifest_dir().join("../crates/spam/tests/fixtures");
    named(["findings", "verdict"].map(|kind| {
        let file = fixtures.join(format!("{kind}.v1.hex"));
        let text = std::fs::read_to_string(file).expect("a fixture");
        (kind, from_hex(&text))
    }))
}

/// The name of a seed, what its target puts before the message, the DNS, the
/// message, and what must be found: a method and its result.
type SentSeed<'x> = (&'x str, &'x str, String, String, (&'x str, &'x str));

/// The seeds of the check of a sender for one target, each of which does what
/// it is there for.
fn sent_seeds(target: &str) -> BTreeMap<String, Vec<u8>> {
    let fixtures = manifest_dir().join("../crates/spam/tests/fixtures");
    let read = |name: &str| fs::read_to_string(fixtures.join(name)).expect("a fixture");
    let key = read("signed.key");
    let key = key.trim_end();
    let message = "Subject: hello\r\n\r\nThe body.\r\n";
    let from = "From: ann@example.org\r\n\r\n";
    let bad = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=example.org; s=s;\r\n\
               \th=from:subject; l=3; x=1; q=dns/txt; i=@example.org; bh=AAAA; b=AAAA\r\n";
    let rsa = "s._domainkey.example.org TXT v=DKIM1; k=rsa; h=sha256; t=s:y; p=AAAA\n";
    let policy = |name: &str, text: &str| format!("{name} TXT v=DMARC1; {text}\n");
    let suffix = policy("_dmarc.org", "p=none; psd=y");
    let absent = policy("_dmarc.example.org", "p=none; sp=quarantine; np=reject");
    let present = format!("{absent}a.b.example.org A 192.0.2.1\n");
    let signed = format!("s._domainkey.example.net TXT {key}\n");
    let sealed = format!("{signed}s._domainkey.example.com TXT {key}\n");
    let rejects = policy("_dmarc.example.com", "p=reject");
    let all: Vec<SentSeed> = match target {
        "spf_record" => {
            let spf = |text: &str| format!("example.org TXT v=spf1 {text}\n");
            let hosts = "a.example.org A 192.0.2.25\nexample.org MX a.example.org\n\
                         25.2.0.192.in-addr.arpa PTR a.example.org\n";
            [
                (
                    "address",
                    spf("ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"),
                    "pass",
                ),
                ("mx", spf("mx/28//64 ~all") + hosts, "pass"),
                ("name", spf("ptr -all") + hosts, "pass"),
                (
                    "macro",
                    spf("exists:%{ir}.%{l1r+-}._%{d2}.%{v} ?all") + "* A 127.0.0.2\n",
                    "pass",
                ),
                ("redirect", spf("redirect=_spf.example.net"), "permerror"),
                ("loop", spf("include:example.org -all"), "permerror"),
                ("two", spf("+all") + &spf("-all"), "permerror"),
                (
                    "fail",
                    spf("a:nobody.example.org exp=why.%{d} -all"),
                    "fail",
                ),
            ]
            .map(|(name, dns, found)| (name, "", dns, from.to_owned(), ("spf", found)))
            .into()
        }
        "dkim_signature" => vec![
            (
                "bad",
                "From: ann@example.org\r\n",
                rsa.to_owned(),
                format!("{bad}{message}"),
                ("dkim", "neutral"),
            ),
            (
                "good",
                "",
                signed.clone(),
                read("signed.eml"),
                ("dkim", "pass"),
            ),
        ],
        "dmarc_record" => [
            ("absent", absent, "fail"),
            ("present", present, "fail"),
            ("suffix", suffix, "fail"),
            (
                "strict",
                policy(
                    "_dmarc.a.b.example.org",
                    "p=reject; adkim=s; aspf=s; t=y; pct=0; fo=1:d:s; rua=mailto:a@example.net!10m",
                ),
                "fail",
            ),
        ]
        .map(|(name, dns, found)| {
            let author = "From: ann@a.b.example.org\r\n";
            (name, author, dns, message.to_owned(), ("dmarc", found))
        })
        .into(),
        "arc_chain" => vec![
            (
                "sealed",
                "",
                format!("{sealed}{rejects}"),
                read("sealed.eml"),
                ("arc", "pass"),
            ),
            ("no-key", "", rejects, read("sealed.eml"), ("arc", "fail")),
        ],
        other => panic!("no seeds for {other}"),
    };
    named(
        all.into_iter()
            .map(|(name, start, dns, message, (method, found))| {
                let seed = sent::input(&dns, &message);
                let verdict = sent::judged(start.as_bytes(), &seed);
                assert_eq!(
                    sent::result(&verdict, method),
                    Some(found),
                    "{target}: {name}"
                );
                (name, seed)
            }),
    )
}

/// Values of `Authentication-Results`, those of other servers included.
fn results_seeds() -> BTreeMap<String, Vec<u8>> {
    named(
        [
            ("none", &b" mail.example.com 1; none"[..]),
            (
                "results",
                b" mx.example.net;\r\n\tspf=pass (sender) smtp.mailfrom=a@example.org;\r\n\
              \tdkim/1=fail reason=\"no \\\" key\" header.d=example.org header.s=s",
            ),
            (
                "quoted",
                b" (a (b)) \"mail.example.com\" ; arc = pass header . oldest-pass = 0",
            ),
            ("cut", b" mail.example.com; dkim=pass header.b=\"abc"),
        ]
        .map(|(name, value)| (name, value.to_vec())),
    )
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
        ("app-password", b"2345-6789-ABCD efgh jkmnpqrstuvw".to_vec()),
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

/// A name beside an address with a domain and one it may be taken for, each of
/// which does what it is there for.
fn lookalike_seeds() -> BTreeMap<String, Vec<u8>> {
    let domain = |name| DomainName::parse_typed(name).expect("a name");
    let trusted = domain("example.org");
    let name = NameKey::of("Marie Martin").expect("a key");
    let mut seeds = Vec::new();
    for (seed, shown) in [
        ("order", "MARTIN, M\u{e1}rie (Sales)"),
        ("cyrillic", "\u{41c}\u{430}r\u{456}\u{435} M\u{430}rtin"),
        ("hidden", "Mar\u{200b}ie Martin"),
        ("reversed", "\u{202e}nitraM eiraM"),
        ("brackets", "(Dr. Marie Martin)"),
        ("accented-letter", "Marie Martin i\u{307}"),
    ] {
        assert_eq!(NameKey::of(shown).as_ref(), Some(&name), "{seed}");
        seeds.push((seed, format!("{shown}\nexample.org")));
    }
    for (seed, one) in [
        ("letters", "exarnple.org"),
        ("digit", "mail.examp1e.org"),
        ("script", "ex\u{430}mple.org"),
    ] {
        assert_eq!(
            DomainKey::of(&domain(one)),
            DomainKey::of(&trusted),
            "{seed}"
        );
        seeds.push((seed, format!("Bob\n{one}\nexample.org")));
    }
    for (seed, one) in [("swap", "exmaple.org"), ("accent", "ex\u{e1}mple.org")] {
        let shown = [&domain(one), &trusted].map(ShownDomain::of);
        assert!(shown[0].is_close_to(&shown[1]), "{seed}");
        seeds.push((seed, format!("Bob\n{one}\nexample.org")));
    }
    let ligature = ["\u{153}uvre.example", "oeuvre.example"].map(domain);
    assert_ne!(DomainKey::of(&ligature[0]), DomainKey::of(&ligature[1]));
    seeds.push((
        "ligature",
        "Bob\n\u{153}uvre.example\noeuvre.example".to_owned(),
    ));
    let addresses = "a@example.org b\u{ff20}example.net";
    assert_eq!(addresses_in(addresses).count(), 2);
    seeds.push(("addresses", format!("{addresses}\nexample.org")));
    let long = "example.org.shop.example";
    assert_eq!(names_before(&domain(long)).next(), Some(trusted));
    seeds.push((
        "before",
        format!("Ann (ann@example.org)\n{long}\nexample.org"),
    ));
    // One name whose last labels are not the first of the domain.
    let middle = "one.two.three.example.org";
    let found = names_before(&domain(middle)).last();
    assert_eq!(found, Some(domain("three.example")));
    seeds.push(("middle", format!("Ann\n{middle}\nexample.org")));
    let radicals = "\u{2eae}\u{2eae}j\u{2eae}j\u{2eae}";
    assert_eq!(NameKey::of(radicals), None);
    seeds.push(("radicals", radicals.to_owned()));
    // An address that is too long once its domain is in the form the DNS has.
    let short = "@b\u{fc}cher.example";
    let long = "a".repeat(PIM_ADDRESS_MAX_BYTES - short.len()) + short;
    assert_eq!(addresses_in(&long).count(), 0);
    seeds.push(("long-address", long));
    named(
        seeds
            .iter()
            .map(|(seed, text)| (*seed, text.clone().into_bytes())),
    )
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
    typed_seeds("name", &accepted, &refused, |text| {
        DomainName::parse_typed(text).is_ok()
    })
}

/// Records, a policy of each mode as it is written, and one refused for each
/// reason but the bytes that are no text.
fn mta_sts_seeds() -> BTreeMap<String, Vec<u8>> {
    let record = |id: &str| format!("v={VERSION}; id={id};");
    let mut seeds = BTreeMap::new();
    for (name, records, is_one) in [
        ("record", record("20261231T000000"), true),
        (
            "record-beside",
            format!("v=spf1 -all\n{}", record("1")),
            true,
        ),
        ("record-extended", format!("v={VERSION};a=b ;\tid=1"), true),
        (
            "record-longest",
            record(&"a".repeat(PolicyId::MAX_LEN)),
            true,
        ),
        ("record-twice", format!("{0}\n{0}", record("1")), false),
        (
            "record-too-long",
            record(&"a".repeat(PolicyId::MAX_LEN + 1)),
            false,
        ),
    ] {
        let id = PolicyId::of_records(records.as_bytes().split(|&byte| byte == b'\n'));
        assert_eq!(id.is_some(), is_one, "{name}");
        seeds.insert(name.to_owned(), records.into_bytes());
    }
    let document = |mode: MtaStsMode| {
        let mx = "mx: mx.example.org\nmx: *.example.net";
        format!("version: {VERSION}\nmode: {mode}\n{mx}\nmax_age: 604800\n")
    };
    for mode in MtaStsMode::ALL {
        let policy = Policy::parse(document(mode).as_bytes()).expect("a policy");
        seeds.insert(format!("policy-{mode}"), policy.to_string().into_bytes());
    }
    let enforce = document(MtaStsMode::Enforce);
    for (name, from, to, reason) in [
        ("line", "mode", "mode\nmode", InvalidPolicy::NotAField),
        ("version", VERSION, "STSv2", InvalidPolicy::Version),
        ("mode", "enforce", "Enforce", InvalidPolicy::Mode),
        ("max-age", "604800", "7d", InvalidPolicy::MaxAge),
        ("mx", "*.example.net", "*.net", InvalidPolicy::Mx),
        (
            "no-mx",
            "mx: mx.example.org\nmx: *.example.net\n",
            "",
            InvalidPolicy::NoMx,
        ),
    ] {
        let refused = enforce.replacen(from, to, 1).into_bytes();
        assert_eq!(Policy::parse(&refused), Err(reason), "{name}");
        seeds.insert(format!("refused-{name}"), refused);
    }
    seeds
}

/// The texts of `accepted`, which `reads` reads and whose seeds are named
/// after `outcome`, and those of `refused`, which it does not.
fn typed_seeds(
    outcome: &str,
    accepted: &[(&str, &str)],
    refused: &[(&str, &str)],
    reads: impl Fn(&str) -> bool,
) -> BTreeMap<String, Vec<u8>> {
    let accepted = accepted.iter().map(|seed| (outcome, seed, true));
    let refused = refused.iter().map(|seed| ("refused", seed, false));
    named(
        accepted
            .chain(refused)
            .map(|(outcome, (name, text), expected)| {
                assert_eq!(reads(text), expected, "{text}");
                (format!("{outcome}-{name}"), text.as_bytes().to_vec())
            }),
    )
}

/// Addresses in each form a person types, and one refused by each step that
/// reads them.
fn address_seeds() -> BTreeMap<String, Vec<u8>> {
    let accepted = [
        ("ascii", "User01@Example.org."),
        ("dots", "first.last@example.org"),
        ("marks", "!#$%&'*-/=?^_`{|}~@example.org"),
        ("unicode-domain", "user01@b\u{fc}cher.example"),
    ];
    let refused = [
        ("no-domain", "user01"),
        ("no-local-part", "@example.org"),
        ("tag", "user01+tag@example.org"),
        ("quoted", "\"user 01\"@example.org"),
        ("dots", "user..01@example.org"),
        ("unicode-local-part", "andr\u{e9}@example.org"),
        ("literal", "user01@[192.0.2.1]"),
    ];
    typed_seeds("address", &accepted, &refused, |text| {
        Address::parse_typed(text).is_ok()
    })
}

/// Recipients in each form a peer writes one: some for each step that finds
/// accounts, with and without a tag, and one for each other answer.
fn recipient_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut answers = BTreeSet::new();
    let mut wanted = BTreeMap::new();
    let reserved = RESERVED_LOCAL_PARTS[0];
    let mut texts: Vec<(String, String)> = [
        ("reserved", "@example.org"),
        ("reserved-tag", "+x@example.org"),
        ("reserved-tag-unicode", "+\u{e9}@example.org"),
        ("reserved-closed", "@example.net"),
        ("no-domain", ""),
    ]
    .map(|(name, rest)| (name.to_owned(), format!("{reserved}{rest}")))
    .into();
    // Each in the other case, where an account of another domain has them.
    texts.extend(RESERVED_LOCAL_PARTS.iter().map(|local_part| {
        let text = format!("{}@xn--bcher-kva.example", local_part.to_uppercase());
        (format!("reserved-{local_part}"), text)
    }));
    texts.extend(
        [
            ("account", "ALICE@Example.ORG"),
            ("account-closed", "carol@example.org"),
            ("account-tag", "alice+a+B@example.org"),
            ("quoted", "\"al\\ice\"@example.org"),
            ("quoted-tag", "\"alice+a b\"@example.org"),
            ("unicode-domain", "alice@b\u{fc}cher.example"),
            ("a-label-domain", "alice@xn--bcher-kva.example"),
            ("alias", "team@example.org"),
            ("alias-closed", "old+x@example.org"),
            ("alias-two", "all@example.net"),
            ("catch-all", "nobody@example.org"),
            ("catch-all-tag", "+x@example.org"),
            ("catch-all-unicode", "alic\u{e9}+x@example.org"),
            ("account-tag-unicode", "alice+\u{e9}@example.org"),
            ("catch-all-closed", "nobody@example.net"),
            ("unknown", "\"a b\"@xn--bcher-kva.example"),
            ("literal", "alice@[192.0.2.1]"),
            ("other-domain", "alice@example.com"),
            ("final-dot", "alice@example.org."),
            ("final-dot-mapped", "alice@example.org.\u{ad}"),
        ]
        .map(|(name, text)| (name.to_owned(), text.to_owned())),
    );
    for (name, text) in texts {
        let answer = resolved(&text);
        assert_eq!(answer, expected(&text), "{text}");
        if name.starts_with("final-dot") {
            assert_eq!(answer, Answer::NotLocal, "{text}");
        }
        answers.insert(match answer {
            Answer::Found { step, .. } => format!("{step:?}"),
            other => format!("{other:?}"),
        });
        wanted.insert(name, text.into_bytes());
    }
    // A plus-address is found by the step that knows its base, and there is
    // no Masked alias yet.
    let steps = Step::ORDER
        .iter()
        .filter(|step| !matches!(step, Step::PlusAddress | Step::MaskedAlias))
        .map(|step| format!("{step:?}"));
    let others = [Answer::NotLocal, Answer::Unknown, Answer::NoPostmaster];
    let others = others.iter().map(|answer| format!("{answer:?}"));
    assert_eq!(answers, steps.chain(others).collect());
    wanted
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

/// The seed of `stream`, cut into reads byte by byte.
fn stream_seed(stream: &[u8]) -> Vec<u8> {
    let input = StreamInput {
        division: 0,
        stream,
    };
    let seed = input.to_seed();
    let read_back =
        StreamInput::arbitrary_take_rest(Unstructured::new(&seed)).expect("arbitrary reads a seed");
    assert_eq!(
        read_back, input,
        "StreamInput::to_seed is the inverse of arbitrary"
    );
    seed
}

/// Command lines, each seed of a kind the parser reads apart, with the
/// number of lines that are an error.
fn smtp_command_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (name, stream, refused) in [
        (
            "session",
            &b"EHLO mail.example.com\r\nMAIL FROM:<a@example.com> SIZE=10 BODY=8BITMIME\r\n\
               RCPT TO:<b@example.com>\r\nDATA\r\n..a\r\n.\r\nQUIT\r\n"[..],
            0,
        ),
        (
            "chunks",
            b"BDAT 3\r\na\r\nBDAT 0\r\nBDAT 1 LAST\r\nbBDAT 1\r\n\rRSET\r\nBDAT 3 LAST\r\na\r\n\
              BDAT 18446744073709551616\r\n",
            1,
        ),
        // The session ends at the first line: what follows may be its chunk.
        ("refused-chunk", b"BDAT 14 x\r\nMAIL FROM:<>\r\n", 1),
        (
            "long-chunk-line",
            b"BDAT 14 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
              aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nMAIL FROM:<>\r\n",
            1,
        ),
        (
            "addresses",
            b"MAIL FROM:<>\r\nMAIL FROM:<\"a\\\"b\"@example.com>\r\nRCPT TO:<@a,@b:c@[192.0.2.1]>\r\n\
              RCPT TO:<c@[IPv6:2001:db8::1]>\r\nRCPT TO:<postmaster>\r\n\
              MAIL FROM:<\xc3\xa9@example.com> SMTPUTF8\r\nMAIL FROM:<\xe9@example.com>\r\n",
            1,
        ),
        (
            "separators",
            b"RCPT TO:<a\xe2\x80\xa8b@example.com>\r\nEHLO a\xe2\x80\xaeb\r\n",
            2,
        ),
        (
            "delivery-status",
            b"MAIL FROM:<> RET=HDRS ENVID=a+2Bb AUTH=<>\r\n\
              RCPT TO:<a@b> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;a+40b\r\n\
              RCPT TO:<a@b> NOTIFY=NEVER ORCPT=utf-8;\\x{E9}@b\r\n\
              RCPT TO:<a@b> ORCPT=x400;a\r\nRCPT TO:<a@b> ORCPT=rfc822;+E9\r\n",
            1,
        ),
        (
            "other-parameters",
            b"MAIL FROM:<> BY=10;RT HOLDFOR=5 MT-PRIORITY=3\r\n\
              MAIL FROM:<> HOLDUNTIL=2026-08-10T03:00:00Z TRANSID=<a> MTRK=a:5\r\n\
              MAIL FROM:<> SOLICIT=a REQUIRETLS CONPERM\r\n\
              RCPT TO:<a@b> RRVS=2026-08-10T03:00:00+02:00;C CONNEG\r\n",
            0,
        ),
        (
            "other-commands",
            b"HELO a\r\nLHLO a\r\nAUTH PLAIN AGEAYg==\r\nVRFY \"a b\"\r\nEXPN a SMTPUTF8\r\nHELP\r\nRSET\r\n\
              ETRN a\r\nATRN a,b\r\nBURL imap://a LAST\r\nSTARTTLS\r\n",
            0,
        ),
        (
            "relay",
            b"XCLIENT NAME=[TEMPUNAVAIL] ADDR=IPV6:2001:db8::1 PORT=25 PROTO=SMTP HELO=a+2Bb\r\n\
              XFORWARD NAME=a.example ADDR=192.0.2.1 PORT=52100\r\n\
              XFORWARD PROTO=ESMTP HELO=[IPv6:2001:db8::1] IDENT=3CF6B2AAE8 SOURCE=REMOTE\r\n\
              XFORWARD ADDR=[UNAVAILABLE] HELO=[UNAVAILABLE]\r\nXCLIENT ADDR=a LOGIN=b\r\n\
              XFORWARD HELO=a HELO=b\r\nXFORWARD HELO=a+0Db\r\nXFORWARD NAME=a=b HELO=a+0\r\nXCLIENT\r\n",
            4,
        ),
        // Each ends its session, so there is one in each.
        ("line-ends", b"NOOP\r\nNOOP\nQUIT\r\nQUIT\r\n", 1),
        ("bare-cr", b"NOOP\rQUIT\r\nQUIT\r\n", 1),
        ("cr-crlf", b"NOOP\r\r\nQUIT\r\n", 1),
        ("nul-byte", b"NO\0OP\r\nQUIT\r\n", 1),
    ] {
        let events = assert_read_strictly(SMTP_LIMITS, stream, &[stream]);
        let errors = events
            .iter()
            .filter(|event| match event {
                Event::Command(Request::Xclient { client } | Request::Xforward { client }) => {
                    client.is_err()
                }
                event => matches!(event, Event::Refused(_)),
            });
        assert_eq!(errors.count(), refused, "{name}: {events:?}");
        wanted.insert(name.to_owned(), stream_seed(stream));
    }
    wanted
}

/// Message data: a whole message, then the false ends of one.
fn smtp_data_seeds() -> BTreeMap<String, Vec<u8>> {
    named([
        ("message", stream_seed(b"Subject: a\r\n\r\n..b\r\n.\r\n")),
        ("empty", stream_seed(b".\r\n")),
        ("lf-dot-lf", stream_seed(b"a\n.\nMAIL FROM:<>\r\n.\r\n")),
        ("cr-dot-cr", stream_seed(b"a\r.\rMAIL FROM:<>\r\n.\r\n")),
        ("lf-dot-crlf", stream_seed(b"a\n.\r\nMAIL FROM:<>\r\n.\r\n")),
        ("crlf-dot-lf", stream_seed(b"a\r\n.\nMAIL FROM:<>\r\n.\r\n")),
        ("crlf-dot-cr", stream_seed(b"a\r\n.\rMAIL FROM:<>\r\n.\r\n")),
        ("nul-dot", stream_seed(b"a\r\n\0.\r\nMAIL FROM:<>\r\n.\r\n")),
        (
            "crcrlf-dot-crlf",
            stream_seed(b"a\r\r\n.\r\nMAIL FROM:<>\r\n.\r\n"),
        ),
        (
            "long-line",
            stream_seed(b"aaaaaaaaaaaaaaaaaaaaaaaa\r\n.\r\n"),
        ),
    ])
}

/// What a mail server says to who delivers to it, each way a message goes.
fn smtp_client_seeds() -> BTreeMap<String, Vec<u8>> {
    const OFFER: &str = "220 mx.example.net ESMTP\r\n250-mx.example.net\r\n250-PIPELINING\r\n\
                         250-SIZE 50000\r\n250-DSN\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n";
    let seeds = [
        (
            "delivered",
            format!(
                "{OFFER}250 ok\r\n250 ok\r\n250 ok\r\n250 ok\r\n354 go on\r\n\
                 250 2.0.0 ok queued as A1b2\r\n250 ok\r\n250 ok\r\n450 4.2.1 later\r\n\
                 550-5.1.1 nobody\r\n550 5.1.1 here\r\n354 go on\r\n421 4.3.2 closing\r\n"
            ),
        ),
        (
            "no-room",
            format!(
                "{OFFER}250 ok\r\n250 ok\r\n452 4.5.3 too many\r\n552 too many\r\n354 go on\r\n\
                 250 ok id=1a\r\n451 4.3.0 later\r\n503 no\r\n503 no\r\n503 no\r\n"
            ),
        ),
        (
            "helo",
            "220 mx\r\n502 what\r\n250 mx\r\n250 ok\r\n250 ok\r\n550 no\r\n554 no\r\n".to_owned(),
        ),
        (
            "starttls",
            "220 mx\r\n250-mx\r\n250 STARTTLS\r\n220 go on\r\n\x15\x03\x01\x00\x02\x02\x46"
                .to_owned(),
        ),
        ("ourselves", "220 mail.example.org ESMTP\r\n".to_owned()),
        ("refused", "554 5.7.1 go away\r\n".to_owned()),
    ];
    let seeds = seeds.map(|(name, said)| (name.to_owned(), stream_seed(said.as_bytes())));
    seeds.into()
}

/// Whole sessions: those the tests of `tabellarius-smtp` cut everywhere.
fn smtp_session_seeds() -> BTreeMap<String, Vec<u8>> {
    let seeds = smtp_stage::DIALOGUES
        .iter()
        .map(|(name, stream)| ((*name).to_owned(), stream_seed(stream.as_bytes())));
    seeds.collect()
}

/// Whole sessions of a client that has signed in, and what they come to.
fn smtp_submission_seeds() -> BTreeMap<String, Vec<u8>> {
    let seeds = submitting::SUBMISSIONS
        .iter()
        .map(|(name, stream)| ((*name).to_owned(), stream_seed(stream.as_bytes())));
    seeds.collect()
}

/// Headers of messages to send, some of which are refused.
fn outgoing_header_seeds() -> BTreeMap<String, Vec<u8>> {
    let headers = outgoing::HEADERS.iter();
    let (sent, refused): (Vec<_>, Vec<_>) =
        headers.partition(|(_, header)| outgoing::check(header.as_bytes()).is_ok());
    assert!(!sent.is_empty() && !refused.is_empty());
    let seeds = sent.into_iter().chain(refused);
    named(seeds.map(|(name, header)| (name, header.as_bytes().to_vec())))
}

/// Streams of IMAP, with the commands each holds.
fn imap_command_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (name, stream, commands, end) in [
        (
            "session",
            &b"a1 CAPABILITY\r\na2 ID (\"name\" \"x\" \"version\" NIL)\r\na3 LOGIN user01 \"p\\\"w\"\r\n\
               a4 ENABLE CONDSTORE X\r\na5 namespace\r\na6 LOGOUT\r\n"[..],
            6,
            ImapEnd::OfStream,
        ),
        (
            "literals",
            b"a LOGIN {6}\r\nuser01 {4+}\r\n\r\nb \r\nb ID ({1+}\r\nx {0}\r\n)\r\n",
            2,
            ImapEnd::OfStream,
        ),
        (
            "authenticate",
            b"a AUTHENTICATE PLAIN\r\nAHgAeA==\r\nb AUTHENTICATE PLAIN AHgAeA==\r\n\
              c AUTHENTICATE PLAIN =\r\nd AUTHENTICATE LOGIN\r\n",
            5,
            ImapEnd::OfStream,
        ),
        (
            "not-served",
            b"a SELECT \"INBOX\"\r\nb UID FETCH 1:* (FLAGS)\r\nc STARTTLS\r\n",
            3,
            ImapEnd::OfStream,
        ),
        (
            "mailboxes",
            b"a LIST \"\" %\r\nb LSUB a/ {1}\r\n*\r\nc STATUS inbox (MESSAGES SIZE)\r\n\
              d EXAMINE \"a b\"\r\ne UNSELECT\r\nf CREATE a\r\ng RENAME a b\r\n\
              h UNSUBSCRIBE b\r\ni DELETE b\r\nj CLOSE\r\nk CHECK\r\nl SUBSCRIBE INBOX\r\n",
            12,
            ImapEnd::OfStream,
        ),
        (
            "messages",
            b"a FETCH 1:*,4 FULL\r\nb UID FETCH *:2 (FLAGS BODY[1.2.MIME]<0.9> BODY.PEEK[])\r\n\
              c FETCH 1 (RFC822 BODY[1.HEADER.FIELDS (To {1}\r\nx)] BINARY.SIZE[1])\r\n\
              d UID SEARCH ALL\r\ne GETQUOTAROOT inbox\r\nf GETQUOTA \"\"\r\n\
              g SETQUOTA \"\" (STORAGE 9)\r\n",
            7,
            ImapEnd::OfStream,
        ),
        (
            "changes",
            b"a STORE 1,3:* +FLAGS.SILENT (\\Seen \\Deleted work)\r\nb UID STORE 1 FLAGS \\Recent x\r\n\
              c COPY 1 inbox\r\nd UID MOVE *:2 {1}\r\na\r\ne EXPUNGE\r\nf UID EXPUNGE 1:9\r\n\
              g STORE 1 -FLAGS ()\r\nh APPEND a (\\Seen) \"06-Dec-2026 09:08:07 +0000\" {3+}\r\nx:y\r\n",
            8,
            ImapEnd::OfStream,
        ),
        (
            "resync",
            b"a SELECT a (CONDSTORE QRESYNC (7 9 1:5,8 (1,3 2,4)))\r\nb EXAMINE a (QRESYNC (7 9 1:*))\r\n\
              c UID FETCH 1:* (FLAGS MODSEQ) (VANISHED CHANGEDSINCE 5)\r\nd FETCH 1 UID (VANISHED)\r\n\
              e STORE 1 (UNCHANGEDSINCE 0) FLAGS ()\r\nf STATUS a (HIGHESTMODSEQ)\r\ng IDLE\r\nDONE\r\n",
            8,
            ImapEnd::OfStream,
        ),
        (
            "searches",
            b"a SEARCH CHARSET UTF-8 OR (FROM x NOT SUBJECT {2+}\r\n\xc3\xa9) UID 1:*,3 UNSEEN\r\n\
              b UID SEARCH 2:4 KEYWORD x SINCE \"1-Feb-2026\" LARGER 9 HEADER List-Id \"\"\r\n\
              c SEARCH RETURN (MIN COUNT SAVE) SENTON 06-dec-2026 TEXT {1}\r\ny\r\n\
              d UID SEARCH RETURN () 1,$ NOT NOT RECENT\r\ne SEARCH CHARSET x TEXT {1+}\r\n\xe9\r\n\
              f SEARCH OR MODSEQ 0 (MODSEQ \"/flags/\\\\Seen\" all 7 NOT MODSEQ \"/flags/x\" priv 9)\r\n",
            6,
            ImapEnd::OfStream,
        ),
        (
            "orders",
            b"a SORT (DATE REVERSE from size DATE) UTF-8 OR SEEN SUBJECT {2+}\r\n\xc3\xa9\r\n\
              b UID SORT (reverse ARRIVAL Cc) \"us-ascii\" 1:*,$\r\nc THREAD REFERENCES x TO y\r\n\
              d UID THREAD references UTF-8 (ALL UNSEEN) NOT 3\r\ne SORT (DISPLAYTO SUBJECT) UTF-8 ALL\r\n\
              f THREAD ORDEREDSUBJECT UTF-8 ALL\r\ng SORT (TO) UTF-8 TEXT {1+}\r\n\xe9\r\n\
              h SORT (CC) UTF-8 MODSEQ 5\r\ni THREAD REFERENCES UTF-8 NOT MODSEQ \"/flags/x\" priv 9\r\n",
            9,
            ImapEnd::OfStream,
        ),
        (
            "brace-in-quotes",
            b"a LOGIN \"x {3+}\r\nabc\" y\r\n",
            1,
            ImapEnd::OfStream,
        ),
        ("bare-lf", b"a NOOP\r\nb NOOP\nc NOOP\r\n", 1, ImapEnd::InvalidFraming),
        ("bare-cr", b"a NOOP\r\r\n", 0, ImapEnd::InvalidFraming),
        (
            "large-literal",
            b"a ID ({200}\r\n",
            0,
            ImapEnd::TooLong {
                needed: 215,
                waits: true,
            },
        ),
        (
            "huge-literal",
            b"a ID ({99999999999999999999+}\r\n",
            0,
            ImapEnd::TooLong {
                needed: usize::MAX,
                waits: false,
            },
        ),
    ] {
        let read = imap_commands(&[stream]);
        assert_eq!((read.0.len(), read.1), (commands, end), "{name}");
        wanted.insert(name.to_owned(), stream_seed(stream));
    }
    wanted
}

/// What follows `LIST` or `CREATE`, with whether each reads.
fn imap_list_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (name, arguments, is_list, is_create) in [
        ("plain", &b"\"\" *"[..], true, false),
        (
            "every-option",
            b"(SUBSCRIBED SPECIAL-USE REMOTE RECURSIVEMATCH) a (%b \"c d\" {1+}\r\ne) \
              RETURN (SUBSCRIBED CHILDREN SPECIAL-USE STATUS (MESSAGES UNSEEN SIZE))",
            true,
            false,
        ),
        ("no-option", b"() {0+}\r\n (*) return ()", true, false),
        ("create", b"Sent (USE (\\Sent))", false, true),
        ("create-several", b"a (USE (\\Sent \\Junk))", false, true),
        ("alone", b"(RECURSIVEMATCH) \"\" *", false, false),
    ] {
        let read = |command| read_imap(command, arguments).is_some();
        assert_eq!(
            (read(b"LIST"), read(b"CREATE")),
            (is_list, is_create),
            "{name}"
        );
        wanted.insert(name.to_owned(), arguments.to_vec());
    }
    wanted
}

/// A pattern and a name, with whether it finds it.
fn imap_pattern_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (name, input, expected) in [
        ("any", "*\na/b", true),
        ("level", "a/%\na/b/c", false),
        (
            "pathological",
            "*%*%*%*%*%*%*%*%*a\nbbbbbbbbbbbbbbbbbbbbbbb",
            false,
        ),
        ("inbox", "iNb*\nInbox/a", true),
        ("modified-utf7", "&U,BTFw-/&ZeVnLIqe-\n&APw-&-", false),
        ("utf8", "*\u{fc}%\nEntw\u{fc}rfe", true),
    ] {
        let (pattern, of) = input.split_once('\n').expect("two lines");
        assert_eq!(is_like(pattern, of), expected, "{name}");
        wanted.insert(name.to_owned(), input.as_bytes().to_vec());
    }
    wanted
}

/// What a peer may say before TLS, with how often the server answers `BYE`.
fn imap_session_seeds() -> BTreeMap<String, Vec<u8>> {
    let bad = "a X\r\n".repeat(IMAP_BAD_COMMANDS_MAX);
    let large = format!("a ID ({{{IMAP_COMMAND_MAX_BYTES}}}\r\nb NOOP\r\n");
    let mut wanted = BTreeMap::new();
    for (name, stream, ends) in [
        (
            "any-state",
            "a CAPABILITY\r\nb NOOP\r\nc ID (\"name\" \"x\")\r\nd LOGOUT\r\n",
            1,
        ),
        (
            "credentials",
            "a LOGIN user01 {4}\r\nb LOGIN user01 {4+}\r\npass\r\nc AUTHENTICATE PLAIN\r\n\
             AHgAeA==\r\nd AUTHENTICATE PLAIN AHgAeA==\r\n",
            0,
        ),
        ("after-starttls", "a STARTTLS\r\nb NOOP\r\n", 1),
        ("starttls", "a STARTTLS\r\n", 0),
        (
            "signed-in-only",
            "a ENABLE X\r\nb NAMESPACE\r\nc SELECT INBOX\r\n",
            0,
        ),
        ("bad-commands", bad.as_str(), 1),
        ("large-literal", large.as_str(), 0),
        ("bare-lf", "a NOOP\n", 1),
    ] {
        let heard = imap_stage::Stage::default();
        let reads = [stream.as_bytes()];
        let heard = runtime().block_on(heard.hear(imap_stage::Over::Plaintext, &reads, false));
        let byes = heard.lines.iter().filter(|line| line.starts_with("* BYE "));
        assert_eq!(byes.count(), ends, "{name}: {:?}", heard.lines);
        wanted.insert(name.to_owned(), stream_seed(stream.as_bytes()));
    }
    wanted
}

/// A message, and what is asked of it: see the input of the target.
fn imap_fetch_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    let nested = "Content-Type: message/rfc822\r\n\r\n".repeat(9);
    let deep = format!("{nested}Subject: x\r\n\r\ny");
    for (name, message, write, path, form) in [
        ("parts", MAIL, 40_u16, [1, 0, 0], 1),
        ("inner-message", MAIL, 7, [2, 0, 0], 2),
        ("fields", MAIL, 1_000, [0, 0, 0], 6),
        ("file", MAIL, 2, [3, 0, 0], 1),
        ("deep", deep.as_str(), 90, [1, 1, 1], 8),
        ("empty", "", 0, [0, 0, 0], 0),
        ("no-first-field", " x\r\nTo: y\r\n\r\n", 3, [0, 0, 0], 6),
    ] {
        let [low, high] = write.to_le_bytes();
        let [first, second, third] = path;
        let mut seed = vec![low, high, first, second, third, form, 2, 9];
        seed.extend_from_slice(message.as_bytes());
        wanted.insert(name.to_owned(), seed);
    }
    wanted
}

/// What a client says once it signed in, with how many answers it gets after
/// that one.
fn imap_signed_in_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (name, stream, answers) in [
        (
            "read",
            "a EXAMINE INBOX\r\nb FETCH 1:2 (FULL BODY[])\r\nc UID FETCH 1 (BODYSTRUCTURE \
             BINARY[1]<1.3> BODY[2.HEADER.FIELDS.NOT (x)])\r\nd LOGOUT\r\n",
            14,
        ),
        (
            "lists",
            "a LIST \"\" Junk RETURN (STATUS (SIZE))\r\nb STATUS INBOX (UNSEEN)\r\n\
             c GETQUOTA \"\"\r\nd NAMESPACE\r\n",
            9,
        ),
        (
            "changes",
            "a CREATE x\r\nb APPEND x (\\Deleted) {4+}\r\na:b\n\r\nc SELECT x\r\n\
             d STORE 1:* FLAGS (y \\Deleted)\r\ne UID COPY 1:* Junk\r\nf EXPUNGE\r\ng CLOSE\r\n\
             h DELETE x\r\n",
            20,
        ),
        (
            "resync",
            "a ENABLE QRESYNC\r\nb SELECT INBOX (QRESYNC (1 1 1:9 (1 1)))\r\n\
             c UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1 VANISHED)\r\n\
             d UID STORE 1 (UNCHANGEDSINCE 1) +FLAGS.SILENT (x)\r\ne IDLE\r\ndone\r\n\
             f STATUS INBOX (HIGHESTMODSEQ)\r\n",
            22,
        ),
        (
            "searches",
            "a SELECT INBOX\r\nb SEARCH TEXT x\r\nc UID SEARCH RETURN (SAVE COUNT) OR SEEN 1:*\r\n\
             d UID FETCH $ FLAGS (CHANGEDSINCE 1)\r\ne SEARCH RETURN () NOT $ BODY {1+}\r\ny\r\nf SEARCH CHARSET x 1\r\n\
             g SEARCH RETURN (MIN ALL) MODSEQ 1\r\nh SEARCH NOT MODSEQ \"/flags/x\" all 9\r\n",
            24,
        ),
        (
            "revision",
            "a ENABLE IMAP4rev2\r\nb SELECT inbox\r\nc SEARCH ALL\r\nd CREATE \"u\u{308}\"\r\n\
             e RENAME \"u\u{308}\" \"\\\"\"\r\nf APPEND inbox {1+}\r\nx\r\ng DELETE \"\\\"\"\r\n",
            20,
        ),
        (
            "orders",
            "a SELECT INBOX\r\nb SORT (REVERSE DATE SUBJECT) UTF-8 ALL\r\n\
             c UID SORT (ARRIVAL TO) UTF-8 TEXT x\r\nd THREAD REFERENCES UTF-8 1:*\r\n\
             e UID SEARCH RETURN (SAVE) ALL\r\nf UID THREAD REFERENCES US-ASCII $\r\n\
             g SORT (SIZE) x ALL\r\nh THREAD REFERENCES UTF-8 5\r\n\
             i UID SORT (DATE) UTF-8 MODSEQ 1\r\nj THREAD REFERENCES UTF-8 MODSEQ 1\r\n",
            26,
        ),
        (
            "refused",
            "a FETCH 1 UID\r\nb SELECT x\r\nc UID NEVER\r\n",
            3,
        ),
    ] {
        let heard = runtime().block_on(has_signed_in(&[stream.as_bytes()]));
        // The greeting and the answer to the sign-in come first.
        assert_eq!(heard, (2 + answers, Vec::new()), "{name}");
        wanted.insert(name.to_owned(), stream_seed(stream.as_bytes()));
    }
    wanted
}

/// Replies, with whether the first is whole.
fn smtp_reply_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (name, stream, expected) in [
        (
            "ehlo",
            &b"250-mail.example.com\r\n250-SIZE 1000\r\n250-AUTH PLAIN SCRAM-SHA-256-PLUS\r\n\
               250-DELIVERBY 240\r\n250-FUTURERELEASE 5 2026-08-10T03:00:00Z\r\n250-MT-PRIORITY NSEP\r\n\
               250-NO-SOLICITING a\r\n250-XFORWARD NAME ADDR\r\n250-ENHANCEDSTATUSCODES\r\n250 STARTTLS\r\n"[..],
            Ok(()),
        ),
        (
            "enhanced-code",
            b"550-5.7.606 a\r\n550 5.7.606 b\r\n250 2.0.0\r\n250 5.0.0 a\r\n",
            Ok(()),
        ),
        ("bare-lf", b"220 a\n250-\n250\n", Ok(())),
        ("controls", b"250 2.0.0\ta\0b\rc\xe2\x80\xa8d\r\n", Ok(())),
        (
            "two-codes",
            b"250-a\r\n550 b\r\n",
            Err(Error::SyntaxError {
                syntax: "One code on every line of a response",
            }),
        ),
    ] {
        let first = ResponseReceiver::default().parse(&mut stream.iter());
        assert_eq!(first.map(|_| ()), expected, "{name}");
        wanted.insert(name.to_owned(), stream_seed(stream));
    }
    wanted
}

/// The small pictures the tests of `sandbox` read, one of each kind of file.
/// The pictures of the tests, and one a fuzzer found.
fn picture_seeds() -> BTreeMap<String, Vec<u8>> {
    let files = fs::read_dir(manifest_dir().join(PICTURES)).expect("the pictures");
    let files = files.map(|file| file.expect("a picture").path());
    let found = manifest_dir().join("fixtures/blended.webp");
    named(files.chain([found]).map(|path| {
        let name = path.file_name().and_then(|name| name.to_str());
        let name = name.expect("a UTF-8 name").to_owned();
        (name, fs::read(&path).expect("a picture is readable"))
    }))
}

/// Each reply there is, that with the hash of a picture among them.
fn answer_seeds() -> BTreeMap<String, Vec<u8>> {
    let (_, picture) = picture_seeds().pop_first().expect("a picture");
    let hash = look_at(&picture);
    assert!(matches!(hash, Seen::Hash(_)), "{hash:?}");
    named(
        [
            ("ready", Reply::Ready),
            ("hash", Reply::Seen(hash)),
            ("plain", Reply::Seen(Seen::Plain)),
            ("faint", Reply::Seen(Seen::Faint)),
            ("undecodable", Reply::Seen(Seen::Undecodable)),
            ("too-large", Reply::Seen(Seen::TooLarge)),
        ]
        .map(|(name, reply)| (name, reply.to_bytes().to_vec())),
    )
}

/// A name, the end of a line and the start of a file.
fn file_kind_seeds() -> BTreeMap<String, Vec<u8>> {
    let office = mime_files::office(&["word/vbaProject.bin"]);
    let document = mime_files::compound(mime_files::OLD_DOCUMENT, [0; 16]);
    named(
        [
            ("program", "invoice.pdf .exe ", mime_files::program()),
            (
                "two-ends",
                "report.xml.gz",
                b"\x1f\x8b\x08\0\0\0\0\0\0\x03".to_vec(),
            ),
            ("macros", "a.docm", office),
            ("old-document", "a.doc", document),
            (
                "drawing",
                "a.svg",
                b"<svg onload='x'><script/></svg>".to_vec(),
            ),
            (
                "rich-text",
                "a.rtf",
                b"{\\rtf1{\\object{\\*\\objdata 01}}}".to_vec(),
            ),
            ("pdf", "a.pdf", b"%PDF-1.7\n".to_vec()),
            ("text", "\u{e9}t\u{e9}\u{202e}txt.js", b"a text".to_vec()),
        ]
        .map(|(seed, name, bytes)| (seed, [name.as_bytes(), b"\n", &bytes].concat())),
    )
}

/// What the tools write, and what no tool here does.
fn archive_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = named([
        (
            "rar4.rar",
            mime_files::rar4(&[
                mime_files::rar4_file(b"a.exe", 0, b"content"),
                mime_files::rar4_file(b"?.exe\0\x04\x40\x10.tx\0t", 0x200, b""),
            ]),
        ),
        (
            "winmail.dat",
            mime_files::tnef("INVOIC~1.DOC", "invoice of may.docm", b"content"),
        ),
        ("empty.zip", mime_files::zip(&[])),
        (
            // Each entry names the one file, whose name is many.
            "one-header.zip",
            mime_files::zip_of_one_header(b"a\0".repeat(8_000), 100),
        ),
        (
            "two-names.zip",
            mime_files::zip(&[mime_files::Zipped {
                local_name: b"setup.exe".to_vec(),
                ..mime_files::zipped("notes.txt")
            }]),
        ),
    ]);
    let dir = manifest_dir().join(ARCHIVES);
    for name in entry_names(&dir, false) {
        let bytes = fs::read(dir.join(&name)).expect("the archive is readable");
        wanted.insert(name, bytes);
    }
    wanted
}

fn mail_fixtures() -> BTreeMap<String, Vec<u8>> {
    let dir = manifest_dir().join(MAIL_FIXTURES);
    let mail = |name: String| {
        let path = dir.join(format!("{name}.eml"));
        let mail = fs::read(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        (name, mail)
    };
    entry_names(&dir, true).into_iter().map(mail).collect()
}

/// The fixtures of `mime` that are reports.
fn report_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = mail_fixtures();
    wanted.retain(|_, mail| tabellarius_mime::delivery_report(mail).is_some());
    assert!(!wanted.is_empty());
    wanted
}

fn bounce_token_seeds() -> BTreeMap<String, Vec<u8>> {
    let delivery = DeliveryId::from_allocated(NonZeroU64::MIN);
    let mac = [0xa5; BounceToken::MAC_BYTES];
    let token = BounceToken::signed(1, delivery, |_| mac).to_string();
    let quoted = format!("\"{token}\"");
    let upper = token.to_uppercase();
    for text in [&token, &quoted, &upper] {
        assert!(BounceToken::read(text).is_some(), "{text}");
    }
    named([
        ("token", token.into_bytes()),
        ("quoted", quoted.into_bytes()),
        ("upper-case", upper.into_bytes()),
        ("ordinary", b"b+news".to_vec()),
    ])
}

fn unsubscribe_token_seeds() -> BTreeMap<String, Vec<u8>> {
    let of = Unsubscriber {
        recipient: SendingRecipientId::from_allocated(NonZeroU64::MIN),
        delivery: DeliveryId::from_allocated(NonZeroU64::MIN),
    };
    let address = AddressKey::of("user01@example.net").expect("an address");
    let holder = IdHolder {
        identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
        address: &address,
    };
    let mac = [0xa5; UnsubscribeToken::MAC_BYTES];
    let token = UnsubscribeToken::signed(1, of, holder, |_| mac);
    let (link, address) = (token.to_string(), token.local_part().to_string());
    let quoted = format!("\"{address}\"");
    let upper = [&link, &address].map(|text| text.to_uppercase());
    for text in [&link, &upper[0]] {
        assert!(UnsubscribeToken::read(text).is_some(), "{text}");
    }
    for text in [&address, &quoted, &upper[1]] {
        assert!(UnsubscribeToken::read_local_part(text).is_some(), "{text}");
    }
    let [upper_link, upper_address] = upper;
    named([
        ("link", link.into_bytes()),
        ("link-upper-case", upper_link.into_bytes()),
        ("address", address.into_bytes()),
        ("address-quoted", quoted.into_bytes()),
        ("address-upper-case", upper_address.into_bytes()),
        ("ordinary", b"u+news".to_vec()),
    ])
}

/// Every private key the tests of `crypto` read, those that are refused too.
fn dkim_key_seeds() -> BTreeMap<String, Vec<u8>> {
    let keys = include_str!("../../crates/crypto/tests/fixtures/dkim-keys.txt");
    let wanted = keys.split("== ").skip(1).map(|key| {
        let (name, file) = key.split_once('\n').expect("a name, then a key");
        (name, file.as_bytes().to_vec())
    });
    let wanted = named(wanted);
    let taken = wanted
        .values()
        .filter(|file| DkimKey::from_pem(file).is_ok());
    assert!((1..wanted.len()).contains(&taken.count()));
    wanted
}

/// What a header and a body may look like that a signature covers.
fn dkim_signed_seeds() -> BTreeMap<String, Vec<u8>> {
    let seeds = [
        (
            "plain",
            "From: ann@example.org\r\nSubject: a\r\n\r\nHello\r\n",
        ),
        ("no-body", "From: ann@example.org\r\n"),
        ("no-line-end", "From: ann@example.org"),
        ("empty-body", "From: ann@example.org\r\n\r\n"),
        (
            "blank-lines-at-the-end",
            "From: ann@example.org\r\n\r\na \t b \r\n\r\n \r\n",
        ),
        (
            "no-last-line-end",
            "From: ann@example.org\r\n\r\na\r\n..\r\nb",
        ),
        (
            "folded",
            "From: Ann\r\n\t <ann@example.org>\r\nSubject:\r\n a \t b \r\n\t\r\nTo:\r\n\r\na\r\n",
        ),
        (
            "repeated",
            "From: a\r\nTo: b\r\nFROM: c\r\nList-Id: d\r\nlist-id: e\r\nX: f\r\n\r\ng\r\n",
        ),
        (
            "blanks-before-the-colon",
            "From \t: ann@example.org\r\nSubject : a\r\nFr om: b\r\n\r\nc\r\n",
        ),
        (
            "eight-bit",
            "From: \u{e9}@example.org\r\nSubject: \u{1f4ee}\u{a0}\u{c}a\u{b}\0\r\n\r\n\u{c}\u{e9}\u{b} \r\n",
        ),
        (
            "signed-by-another-badly",
            "DKIM-Signature: v=2; d=example.net\r\nFrom: a\r\n\r\nb\r\n",
        ),
        (
            "signed-by-another",
            "DKIM-Signature: v=1; a=rsa-sha256; d=example.net; s=a; h=from; bh=; b=\r\nFrom: a\r\n\r\nb\r\n",
        ),
    ];
    let wanted = named(seeds.map(|(name, message)| (name, message.into())));
    for (name, message) in &wanted {
        assert_eq!(signed::as_lines(message), *message, "{name}");
        assert!(signed::is_header_of_fields(message), "{name}");
    }
    wanted
}

/// The mail fixtures of `mime`, and its hostile messages just past the
/// limits, where a small change goes either way.
fn mime_seeds() -> BTreeMap<String, Vec<u8>> {
    let encoded = |encoding, encode| {
        mime_shapes::encoded_chain(MIME_ENCODED_NESTING_MAX + 1, encoding, encode)
    };
    let mut wanted = named([
        ("shape-nested", mime_shapes::nested(MIME_DEPTH_MAX)),
        ("shape-wide", mime_shapes::wide(MIME_PARTS_MAX)),
        (
            "shape-message-chain",
            mime_shapes::message_chain(MIME_DEPTH_MAX),
        ),
        (
            "shape-multipart-chain",
            mime_shapes::multipart_chain(MIME_DEPTH_MAX / 2),
        ),
        ("shape-base64", encoded("base64", mime_shapes::base64)),
        (
            "shape-quoted-printable",
            encoded("quoted-printable", mime_shapes::quoted_printable),
        ),
    ]);
    wanted.extend(mail_fixtures());
    wanted
}

/// Addresses that lead elsewhere, one for each way they say where.
fn link_seeds() -> BTreeMap<String, Vec<u8>> {
    let seeds = [
        (
            "plain",
            "https://www.example.org/a?u=https%3A%2F%2Fexample.net%2F",
        ),
        (
            "parameter",
            "https://www.google.com/url?sa=t&q=https://example.org/a%3Fb",
        ),
        ("path", "https://www.google.com/amp/s/example.org/a"),
        (
            "proofpoint-v2",
            "https://urldefense.proofpoint.com/v2/url?u=https-3A__example.org_a-5Fb&d=Dw",
        ),
        (
            "proofpoint-v3",
            "https://urldefense.com/v3/__https:/example.org/a__;!!AAA!bbb$",
        ),
        (
            "bing",
            "https://www.bing.com/ck/a?p=1&u=a1aHR0cHM6Ly9leGFtcGxlLm9yZy8",
        ),
        (
            "nested",
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fvk.com%2Faway.php%3Fto%3D%2F%2Fexample.org",
        ),
        ("odd-host", "http://user@0x7f.1:8080/#a"),
    ];
    named(seeds.map(|(name, address)| (name, address.as_bytes().to_vec())))
}

/// Messages with links, pictures and hidden texts.
fn content_seeds() -> BTreeMap<String, Vec<u8>> {
    let newsletter = manifest_dir().join(MARKUP).join("mail/newsletter.html");
    let page = fs::read(newsletter).expect("a page is readable");
    let typed = |start: &str, text: &[u8]| [start.as_bytes(), text].concat();
    named([
        (
            "newsletter",
            typed("Content-Type: text/html; charset=utf-8\r\n\r\n", &page),
        ),
        (
            "addresses",
            b"\r\nSee (https://a.example/x?y=http://b.example), www.c.example.\r\n".to_vec(),
        ),
        (
            "alternative",
            b"Content-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\n\r\nplain\r\n\
              --b\r\nContent-Type: text/html\r\n\r\n<style>.a{display:none}@media print\
              {.a{display:block}}</style><a href=//u@%61.example:8/><img src=cid:a width=600>\
              shown</a><p class=a>hidden<p style=color:#fff>white\r\n--b--\r\n"
                .to_vec(),
        ),
    ])
}

/// The hostile pages of `mime` and its ordinary ones.
fn html_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for directory in ["attacks", "mail"] {
        let dir = manifest_dir().join(MARKUP).join(directory);
        for name in entry_names(&dir, true) {
            let page = fs::read(dir.join(format!("{name}.html"))).expect("a page is readable");
            wanted.insert(name, page);
        }
    }
    wanted
}

/// The sheets of these pages, up to where the element ends.
fn css_seeds() -> BTreeMap<String, Vec<u8>> {
    let mut wanted = BTreeMap::new();
    for (name, page) in html_seeds() {
        let page = String::from_utf8(page).expect("the pages are UTF-8");
        let sheets = page.split("<style").skip(1).filter_map(|rest| {
            let (_, sheet) = rest.split_once('>')?;
            sheet.split("</style").next()
        });
        for (at, sheet) in sheets.enumerate() {
            wanted.insert(format!("{name}-{at}"), sheet.as_bytes().to_vec());
        }
        let values = page.split("style=\"").skip(1);
        for (at, value) in values.filter_map(|rest| rest.split('"').next()).enumerate() {
            if name.starts_with("css-") {
                wanted.insert(format!("{name}-value-{at}"), value.as_bytes().to_vec());
            }
        }
    }
    wanted
}

/// The start of a picture of each type, one of them with what makes it move, and
/// the pictures the decoders are tested with.
fn picture_header_seeds() -> BTreeMap<String, Vec<u8>> {
    let png = |chunk: &[u8]| {
        let start = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x02\0\0\0\x03\x08\x02\0\0\0crc.";
        [&start[..], chunk, b"\0\0\0\0IDATcrc."].concat()
    };
    let webp = |chunk: &[u8]| [&b"RIFF\0\0\0\0WEBP"[..], chunk].concat();
    let frame = b"\xff\xc0\0\x0b\x08\0\x03\0\x02\x01\x01\x11\0";
    let seeds = named([
        ("png", png(b"")),
        ("png-animated", png(b"\0\0\0\x08acTL\0\0\0\x02\0\0\0\0crc.")),
        ("jpeg", [&b"\xff\xd8\xff\xe0\0\x04ab"[..], frame].concat()),
        (
            "gif",
            b"GIF89a\x02\0\x03\0\0\0\0,\0\0\0\0\x02\0\x03\0\0\x02\x01\0\0;".to_vec(),
        ),
        ("gif-cut", b"GIF89a\x02\0\x03\0\0".to_vec()),
        (
            "webp-extended",
            webp(b"VP8X\x0a\0\0\0\x02\0\0\0\x01\0\0\x02\0\0"),
        ),
        ("webp-lossless", webp(b"VP8L\x05\0\0\0\x2f\x01\x80\0\0")),
        (
            "webp-lossy",
            webp(b"VP8 \x0a\0\0\0\0\0\0\x9d\x01\x2a\x02\0\x03\0"),
        ),
    ]);
    for (name, bytes) in &seeds {
        let header = PictureHeader::read(bytes).unwrap_or_else(|| panic!("{name} has no type"));
        let is_known = name != "gif-cut";
        assert_eq!(header.size, is_known.then_some((2, 3)), "{name}");
        let moves = ["png-animated", "webp-extended"].contains(&name.as_str());
        assert_eq!(header.is_animated, is_known.then_some(moves), "{name}");
    }
    seeds.into_iter().chain(picture_seeds()).collect()
}

/// Names of files, and what is signed of a URL under a MAC of nobody.
fn content_url_seeds() -> BTreeMap<String, Vec<u8>> {
    use tabellarius_content::fuzzing::{Object, Principal, Purpose, open, write};
    /// The characters that have nothing of the MAC, for a time whose last two
    /// bits are zero.
    const SIGNED_CHARACTERS: usize = 45;
    const NOW: i64 = 1_798_156_800_000;
    let id = NonZeroU64::new(7).expect("not zero");
    let mut seeds = named([
        ("name-path", b"../../etc/a b.pdf".to_vec()),
        ("name-header", b"a\"\r\nX: y; filename=b.exe".to_vec()),
        ("name-turned", "photo\u{202e}gpj.exe".as_bytes().to_vec()),
        ("name-long", "\u{e9}.".repeat(200).into_bytes()),
        // Found by the fuzzer: once its end is cut, a device is left.
        (
            "name-device-cut",
            [
                "LPT\u{b2}".as_bytes(),
                &[0xff; 91],
                b"\xf3\0a\"\xf4\xba\xba\xfez\xba\xc2\x17\"\n\0",
            ]
            .concat(),
        ),
    ]);
    for (at, purpose) in Purpose::ALL.into_iter().enumerate() {
        let object = Object {
            purpose,
            principal: Principal::Account(AccountId::from_allocated(id)),
            message: MessageId::from_allocated(id),
            part: (at > 0).then_some(3),
        };
        let generation = KeyGeneration::new(1).expect("small");
        let key = MacKey::ephemeral().expect("drawn");
        let written = write(&object, NOW + 1_000, generation, &key);
        // The key is another one each time.
        let mac = "A".repeat(written.len() - SIGNED_CHARACTERS);
        let token = written[..SIGNED_CHARACTERS].to_owned() + &mac;
        assert_eq!(
            open(&token, NOW, |_, _, _| true),
            Some((object, NOW + 1_000))
        );
        seeds.insert(format!("token-{at}"), token.into_bytes());
    }
    seeds
}

/// Searches as programs of the model: one with every step, one at each limit
/// and one past it.
fn query_seeds() -> BTreeMap<String, Vec<u8>> {
    use query_model::{AND, FLAG, NOT, OR, TEXT, TEXTS, check};
    let flags = |count: usize| [FLAG, 0].repeat(count);
    let texts = |count: usize| [TEXT, 0, 3].repeat(count);
    // Each level is another list than the one below, so none goes away.
    let nested = |depth: usize| {
        let mut program = flags(1);
        for level in 1..depth {
            program.extend([FLAG, 1, [AND, OR][level % 2], 2]);
        }
        program
    };
    let every_step: Vec<u8> = (0..=NOT).flat_map(|step| [step, 1, 2, 3, 4]).collect();
    let every_text: Vec<u8> = (0..TEXTS.len())
        .flat_map(|text| [TEXT, 1, u8::try_from(text).expect("few texts"), OR, 2])
        .collect();
    let programs = [
        ("every-step", every_step, None),
        ("every-text", every_text, None),
        (
            "denied",
            [flags(3), vec![AND, 3, NOT, NOT, NOT]].concat(),
            None,
        ),
        ("keys", flags(QUERY_KEYS_MAX), None),
        (
            "keys-over",
            flags(QUERY_KEYS_MAX + 1),
            Some(LimitPassed::Keys),
        ),
        ("texts", texts(QUERY_TEXT_KEYS_MAX), None),
        (
            "texts-over",
            texts(QUERY_TEXT_KEYS_MAX + 1),
            Some(LimitPassed::TextKeys),
        ),
        ("deep", nested(QUERY_DEPTH_MAX), None),
        (
            "deep-over",
            nested(QUERY_DEPTH_MAX + 1),
            Some(LimitPassed::Depth),
        ),
    ];
    named(programs.map(|(name, program, limit)| {
        assert_eq!(check(&program).err(), limit, "{name}");
        (name, program)
    }))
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
        write_signing_key();
        write_blob_seeds();
        write_vfs_seeds();
        write_server_keys_seeds();
        write_ca_reply_seeds();
    }
    derived_seeds("op_envelope", &envelope_seeds());
    derived_seeds("op_payload", &payload_seeds());
    derived_seeds("ids", &id_seeds());
    derived_seeds("setting_value", &setting_seeds());
    derived_seeds("domain_name", &domain_name_seeds());
    derived_seeds("address", &address_seeds());
    derived_seeds("recipient", &recipient_seeds());
    derived_seeds("smtp_commands", &smtp_command_seeds());
    derived_seeds("smtp_data", &smtp_data_seeds());
    derived_seeds("smtp_replies", &smtp_reply_seeds());
    derived_seeds("smtp_client", &smtp_client_seeds());
    derived_seeds("smtp_session", &smtp_session_seeds());
    derived_seeds("smtp_submission", &smtp_submission_seeds());
    derived_seeds("outgoing_header", &outgoing_header_seeds());
    derived_seeds("imap_commands", &imap_command_seeds());
    derived_seeds("imap_session", &imap_session_seeds());
    derived_seeds("imap_list", &imap_list_seeds());
    derived_seeds("imap_pattern", &imap_pattern_seeds());
    derived_seeds("imap_fetch", &imap_fetch_seeds());
    derived_seeds("imap_signed_in", &imap_signed_in_seeds());
    derived_seeds("mime_message", &mime_seeds());
    derived_seeds("delivery_report", &report_seeds());
    derived_seeds("bounce_token", &bounce_token_seeds());
    derived_seeds("unsubscribe_token", &unsubscribe_token_seeds());
    derived_seeds("dkim_key", &dkim_key_seeds());
    derived_seeds("dkim_signed", &dkim_signed_seeds());
    derived_seeds("file_kind", &file_kind_seeds());
    derived_seeds("archive", &archive_seeds());
    derived_seeds("html", &html_seeds());
    derived_seeds("message_content", &content_seeds());
    derived_seeds("links", &link_seeds());
    derived_seeds("crossed_pages", &crossed_seeds());
    derived_seeds("spam_tokens", &content_seeds());
    derived_seeds("lookalike", &lookalike_seeds());
    derived_seeds("css", &css_seeds());
    derived_seeds("picture_header", &picture_header_seeds());
    derived_seeds("content_url", &content_url_seeds());
    derived_seeds("query", &query_seeds());
    derived_seeds("sandbox_picture", &picture_seeds());
    derived_seeds("sandbox_answer", &answer_seeds());
    derived_seeds("wrapped_key", &wrapped_key_seeds());
    derived_seeds("spam_record", &spam_record_seeds());
    for target in ["spf_record", "dkim_signature", "dmarc_record", "arc_chain"] {
        derived_seeds(target, &sent_seeds(target));
    }
    derived_seeds("mta_sts", &mta_sts_seeds());
    derived_seeds("authentication_results", &results_seeds());
    derived_seeds("blob_seal", &seal_seeds());
    derived_seeds(
        "master_key_credential",
        &named([("two-generations", CREDENTIAL.as_bytes().to_vec())]),
    );
    check_blob_seeds();
    check_vfs_seeds();
    check_server_keys_seeds();
    check_bootstrap_seeds();
    check_ca_reply_seeds();
    check_targets_sources_and_seeds_agree();
}
