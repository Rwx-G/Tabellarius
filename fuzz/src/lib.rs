//! Set-up shared by the fuzz targets and by `tests/seeds.rs`.
//!
//! Every key comes from fixed material under `fixtures/`: the Master key
//! credential below and keys wrapped under it once, so a sealed seed opens
//! on every run and a crash input replays exactly. Targets that reach a
//! parser through the file system work in a scratch directory of their
//! own process.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use strict_reader::Limits;
use tabellarius_config::Kind;
use tabellarius_crypto::{
    CREDENTIAL_NAME, CredentialName, KeyKind, Keyring, MacKey, MasterKeys, SigningKey, WrappedKey,
};
use tabellarius_imap::Stage;
use tabellarius_imap::wire::{
    Asked, Command, CommandBytes, CommandReceiver, List, MailCommand, Received, STATUS_ITEMS,
    UsedFor,
};
use tabellarius_types::id::QueueBlobId;

/// The reader the receivers of `smtp-proto-tab` are compared with, which its
/// own tests use too.
#[path = "../../third_party/smtp-proto-tab/tests/strict_reader/mod.rs"]
pub mod strict_reader;

pub mod sent;
pub mod signed;

/// The peer and the server the tests of `tabellarius-smtp` use.
#[path = "../../crates/smtp/tests/support/mod.rs"]
pub mod smtp_stage;

#[path = "../../crates/smtp/tests/client/mod.rs"]
mod client;
/// The client and the server its tests of submission use.
#[path = "../../crates/smtp/tests/submitting/mod.rs"]
pub mod submitting;
/// What those two know the peer and the server of the tests by.
use smtp_stage as support;

/// The peer and the server the tests of `tabellarius-imap` use.
#[path = "../../crates/imap/tests/support/mod.rs"]
pub mod imap_stage;

/// The grammar those tests read an answer with.
#[path = "../../crates/imap/tests/grammar/mod.rs"]
pub mod imap_grammar;

/// The stores those tests put mail in.
#[path = "../../crates/imap/tests/mail_store/mod.rs"]
mod imap_mail;

/// The one assertion of a decoder that is let pass, by its file and its words: a
/// debug assertion of `image-webp`, on the blending of an animated picture. The
/// server is built without it, and there a pixel gets another color.
const KNOWN_ASSERTION: KnownAssertion = KnownAssertion {
    package: "/image-webp-",
    file: "/src/alpha_blending.rs",
    words: "assertion failed: u64::from(blend_unscaled) < (1u64 << 32) / u64::from(scale)",
};

struct KnownAssertion {
    package: &'static str,
    file: &'static str,
    words: &'static str,
}

impl KnownAssertion {
    fn is(&self, path: &str, words: Option<&str>) -> bool {
        path.contains(self.package) && path.ends_with(self.file) && words == Some(self.words)
    }
}

/// Lets [`seen`] go on after [`KNOWN_ASSERTION`]. Any other panic still ends the
/// fuzzer: this is for the `init` of a target, after that of `libfuzzer-sys`.
pub fn pass_the_known_assertion() {
    let ends = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let words = panic.payload_as_str();
        let at = panic.location().map(std::panic::Location::file);
        if !at.is_some_and(|path| KNOWN_ASSERTION.is(path, words)) {
            ends(panic);
        }
    }));
}

/// What a child makes of `picture`, or `None` where [`KNOWN_ASSERTION`] fails.
pub fn seen(picture: &[u8]) -> Option<tabellarius_sandbox::Seen> {
    std::panic::catch_unwind(|| tabellarius_sandbox::fuzzing::look_at(picture)).ok()
}

/// A message with parts of each kind, one of them a message.
pub const MAIL: &str = "From: \"A B\" <a@example.org>\r\nTo: g: b@example.org;\r\n\
    Subject: =?utf-8?q?=C3=A9?=\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
    --b\r\nContent-Type: text/plain; charset=utf-8\r\n\
    Content-Transfer-Encoding: quoted-printable\r\n\r\n=C3=A9 =\r\nx \r\n\
    --b\r\nContent-Type: message/rfc822\r\n\r\nSubject: in\r\n\r\ntext\r\n\
    --b\r\nContent-Disposition: attachment; filename=\"a b\"\r\n\
    Content-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--b--\r\n";

/// Has a session over TLS sign in to an account whose Inbox has [`MAIL`]
/// twice, then say `reads`. Gives how many answers it got, each of which a
/// client can read, and what was counted.
pub async fn has_signed_in(reads: &[&[u8]]) -> (usize, Vec<tabellarius_imap::Event>) {
    use tokio::sync::OnceCell;

    const USER: u64 = 7;
    static SITE: OnceCell<imap_mail::MailStore> = OnceCell::const_new();
    let site = SITE.get_or_init(async || {
        let site = imap_mail::MailStore::open(&[USER]).await;
        for _ in 0..2 {
            let user = imap_mail::account(USER);
            site.deliver(user, "INBOX", MAIL.as_bytes(), |_| {}).await;
        }
        site
    });
    let stage = imap_stage::Stage::over(site.await.kept());
    *stage.site.quota.lock().expect("no panic") = Some(1 << 20);
    let login = format!("a LOGIN {USER} \"{}\"\r\n", imap_stage::PASSWORD);
    let reads: Vec<&[u8]> = [login.as_bytes()]
        .into_iter()
        .chain(reads.iter().copied())
        .collect();
    let script = imap_stage::Script::new(&reads, false);
    let writes = Arc::clone(&script.writes);
    stage.serve(imap_stage::Over::Tls, script).await;
    let written = writes.lock().expect("no panic").concat();
    let (mut rest, mut answers) = (&written[..], 0);
    while !rest.is_empty() {
        let end = imap_grammar::end_of_response(rest);
        let end = end.unwrap_or_else(|| panic!("an answer is cut: {}", rest.escape_ascii()));
        let (answer, after) = rest.split_at(end);
        rest = after;
        answers += 1;
        if let Some(items) = answer.windows(8).position(|word| word == b" FETCH (")
            && answer.starts_with(b"* ")
        {
            // The list ends where the answer does.
            assert!(
                answer[items + 8..].ends_with(b")\r\n"),
                "{}",
                answer.escape_ascii()
            );
        }
    }
    let events = stage.site.events.lock().expect("no panic").clone();
    (answers, events)
}

/// What `imap_stage` needs beside it.
mod mail_store {
    pub use super::imap_mail::{Kept, empty_store};
}

/// The Master key credential of every target: two KEK generations, so a
/// wrapped key naming the older one still has a key to open under. Test
/// material, never a key of a real server.
pub const CREDENTIAL: &str = "1 5e1f0e3d2c4b6a79881726354453627180a9b8c7d6e5f4031225364758697a8b\n\
                              2 a17b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0\n";

/// The context the account DEK of `fixtures/account-dek.key` is wrapped in.
pub const ACCOUNT_DEK_CONTEXT: &[u8] = b"fuzz account DEK";
/// The context the blob-id key of `fixtures/blob-id.key` is wrapped in.
pub const BLOB_ID_KEY_CONTEXT: &[u8] = b"fuzz blob-id key";
/// The context the server DEK of `fixtures/server-dek.key` is wrapped in.
pub const SERVER_DEK_CONTEXT: &[u8] = b"fuzz server DEK";
/// The context the lookup key of `fixtures/lookup.key` is wrapped in.
pub const LOOKUP_KEY_CONTEXT: &[u8] = b"fuzz lookup key";
/// The signing key of the certificate in the `ca_reply` seed, sealed under
/// the server DEK, and the context it is sealed in.
pub const SIGNING_KEY: &str = "signing.key";
pub const SIGNING_KEY_CONTEXT: &[u8] = b"fuzz signing key";
/// The name of that certificate.
pub const CERTIFICATE_NAME: &str = "mail.example.com";
/// When a `ca_reply` input is received: 2026-12-06.
pub const RECEIVED_AT_UNIX_MS: i64 = 1_796_515_200_000;
/// The context items are sealed in.
pub const ITEM_CONTEXT: &[u8] = b"fuzz item";
/// The id queue blobs are sealed under.
pub const QUEUE_BLOB_ID: QueueBlobId = QueueBlobId::from_bytes([0x5a; 32]);
/// The plaintext of the sealed blob seeds; the blob id `blob_open` expects
/// is computed from it.
pub const BLOB_PLAINTEXT: &[u8] = b"Subject: fuzz\r\n\r\nA sealed blob seed.\r\n";
/// The database scope of the `vfs` targets.
pub const DATABASE_SCOPE: &str = "account/fuzz";

/// The wrapped key files of `fixtures/`, with the kind and context each
/// was wrapped for.
pub const WRAPPED_KEYS: &[(&str, KeyKind, &[u8])] = &[
    ("account-dek.key", KeyKind::AccountDek, ACCOUNT_DEK_CONTEXT),
    ("blob-id.key", KeyKind::BlobIdKey, BLOB_ID_KEY_CONTEXT),
    ("server-dek.key", KeyKind::ServerDek, SERVER_DEK_CONTEXT),
    ("lookup.key", KeyKind::ServerLookupKey, LOOKUP_KEY_CONTEXT),
];

/// The database the `vfs_wal` seeds are the WAL of.
pub const WAL_BASE_DATABASE: &str = "wal-base.db";

/// `fuzz/fixtures`.
pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// `fuzz/seeds/<target>`.
pub fn seeds_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(target)
}

/// The bytes of `fixtures/<name>`.
pub fn fixture(name: &str) -> Vec<u8> {
    let path = fixtures_dir().join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

/// A directory of this process under the system temporary directory,
/// emptied on first use.
pub fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join(format!("tabellarius-fuzz-{}", std::process::id()))
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("the scratch directory is removable");
    }
    fs::create_dir_all(&dir).expect("the scratch directory is creatable");
    dir
}

/// Writes `bytes` to `path`, replacing it.
pub fn write_file(path: &Path, bytes: &[u8]) {
    let mut file = fs::File::create(path)
        .unwrap_or_else(|error| panic!("cannot create {}: {error}", path.display()));
    file.write_all(bytes)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
}

/// The Master keys of [`CREDENTIAL`], loaded through the credential
/// directory the service reads.
pub fn master_keys() -> MasterKeys {
    let dir = scratch_dir("credential");
    write_file(&dir.join(CREDENTIAL_NAME), CREDENTIAL.as_bytes());
    MasterKeys::load(Some(&dir), &CredentialName::default()).expect("the fixed credential loads")
}

/// The keys the sealed seeds were made with.
pub struct Keys {
    pub master: MasterKeys,
    pub account: Keyring,
    pub server: Keyring,
    pub blob_id: MacKey,
    pub signing: Arc<SigningKey>,
}

/// The wrapped key `fixtures/<name>`.
pub fn wrapped(name: &str) -> WrappedKey {
    WrappedKey::from_bytes(&fixture(name)).expect("a fixture wrapped key decodes")
}

impl Keys {
    /// Unwraps the keys of `fixtures/`.
    pub fn load() -> Self {
        let master = master_keys();
        let mut account = Keyring::new(KeyKind::AccountDek).expect("an account keyring");
        account
            .insert(
                master
                    .unwrap_dek(&wrapped("account-dek.key"), ACCOUNT_DEK_CONTEXT)
                    .expect("the account DEK unwraps"),
            )
            .expect("the account DEK joins its keyring");
        let mut server = Keyring::new(KeyKind::ServerDek).expect("a server keyring");
        server
            .insert(
                master
                    .unwrap_dek(&wrapped("server-dek.key"), SERVER_DEK_CONTEXT)
                    .expect("the server DEK unwraps"),
            )
            .expect("the server DEK joins its keyring");
        let blob_id = master
            .unwrap_blob_id_key(&wrapped("blob-id.key"), BLOB_ID_KEY_CONTEXT)
            .expect("the blob-id key unwraps");
        let signing = SigningKey::open(&server, SIGNING_KEY_CONTEXT, &fixture(SIGNING_KEY))
            .expect("the signing key opens");
        Self {
            master,
            account,
            server,
            blob_id,
            signing: Arc::new(signing),
        }
    }

    /// The keys of this process, loaded once.
    pub fn get() -> &'static Self {
        static KEYS: OnceLock<Keys> = OnceLock::new();
        KEYS.get_or_init(Self::load)
    }
}

/// The op family an `op_payload` input is decoded by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, arbitrary::Arbitrary)]
pub enum PayloadFamily {
    Keyring,
    Sequence,
    Audit,
    Settings,
    Alert,
    Directory,
    Acme,
    Mailbox,
    Queue,
    Auth,
    Pim,
    Spam,
    Identity,
}

impl PayloadFamily {
    const ALL: [Self; 13] = [
        Self::Keyring,
        Self::Sequence,
        Self::Audit,
        Self::Settings,
        Self::Alert,
        Self::Directory,
        Self::Acme,
        Self::Mailbox,
        Self::Queue,
        Self::Auth,
        Self::Pim,
        Self::Spam,
        Self::Identity,
    ];
}

/// One `op_payload` input: a family, the variant and version its decoder
/// is asked for, and the payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, arbitrary::Arbitrary)]
pub struct PayloadInput<'a> {
    pub family: PayloadFamily,
    pub variant: u16,
    pub version: u16,
    pub payload: &'a [u8],
}

/// The little-endian `u32` that makes `arbitrary` choose the variant at
/// `index` of an enum of `count` variants: it picks in proportion to the
/// value, `(value * count) >> 32`, so the smallest such value is used.
fn enum_seed(index: usize, count: usize) -> [u8; 4] {
    let wanted = (index as u64) << 32;
    let value = wanted.div_ceil(count as u64);
    u32::try_from(value)
        .expect("a variant index below the count")
        .to_le_bytes()
}

impl PayloadInput<'_> {
    /// The fuzz input `arbitrary` reads back as `self`: the enum variant
    /// ([`enum_seed`]), the two little-endian `u16`, then the payload as the
    /// rest of the input. `tests/seeds.rs` checks the inverse.
    pub fn to_seed(&self) -> Vec<u8> {
        let family = PayloadFamily::ALL
            .iter()
            .position(|family| *family == self.family)
            .expect("every family is listed");
        let mut seed = enum_seed(family, PayloadFamily::ALL.len()).to_vec();
        seed.extend_from_slice(&self.variant.to_le_bytes());
        seed.extend_from_slice(&self.version.to_le_bytes());
        seed.extend_from_slice(self.payload);
        seed
    }
}

/// One `setting_value` input: the type of the setting, as an index in
/// [`Kind::ALL`] (modulo its length), and the text to parse.
#[derive(Debug, Clone, PartialEq, Eq, arbitrary::Arbitrary)]
pub struct SettingInput<'a> {
    pub kind: u8,
    pub text: &'a str,
}

impl SettingInput<'_> {
    /// The type of the setting.
    pub fn kind(&self) -> Kind {
        Kind::ALL[usize::from(self.kind) % Kind::ALL.len()]
    }

    /// The fuzz input `arbitrary` reads back as `self`: the index, then the
    /// text as the rest of the input. `tests/seeds.rs` checks the inverse.
    pub fn to_seed(&self) -> Vec<u8> {
        let mut seed = vec![self.kind];
        seed.extend_from_slice(self.text.as_bytes());
        seed
    }
}

/// The longest lines of the `smtp_commands` and `smtp_data` targets, short
/// enough that the fuzzer often reaches them.
pub const SMTP_LIMITS: Limits = Limits {
    command_line: 128,
    text_line: 24,
};

/// The longest command of the `imap_commands` target, short enough that the
/// fuzzer often reaches it.
pub const IMAP_COMMAND_LIMIT: usize = 200;

/// What ends the reading of a stream of IMAP.
#[derive(Debug, PartialEq, Eq)]
pub enum ImapEnd {
    /// The stream did, maybe within a command.
    OfStream,
    TooLong {
        needed: usize,
        waits: bool,
    },
    InvalidFraming,
}

/// The commands `reads` hold for a server that has every literal sent, and
/// what ends them.
pub fn imap_commands(reads: &[&[u8]]) -> (Vec<CommandBytes>, ImapEnd) {
    let mut receiver = CommandReceiver::new(IMAP_COMMAND_LIMIT);
    let mut commands = Vec::new();
    for mut read in reads.iter().copied() {
        loop {
            match receiver.receive(&mut read) {
                Received::More => break,
                Received::Command(command) => commands.push(command),
                Received::Literal => receiver.accept_literal(),
                Received::Message { .. } => unreachable!("nobody signed in"),
                Received::Full { needed, waits } => {
                    return (commands, ImapEnd::TooLong { needed, waits });
                }
                Received::InvalidFraming => return (commands, ImapEnd::InvalidFraming),
            }
        }
        assert_eq!(read, b"", "bytes are left behind");
    }
    (commands, ImapEnd::OfStream)
}

/// The command `name` with `arguments`, if it reads.
pub fn read_imap(name: &[u8], arguments: &[u8]) -> Option<MailCommand> {
    let command = [b"a ", name, b" ", arguments, b"\r\n"].concat();
    match Command::read(&command, Stage::SignedIn)?.asked {
        Asked::Mail(command) => command.map(|command| *command),
        other => panic!("{other:?}"),
    }
}

fn literal(content: &[u8]) -> Vec<u8> {
    [format!("{{{}+}}\r\n", content.len()).as_bytes(), content].concat()
}

/// The arguments of the `LIST` that asks for `list`, whose patterns are not
/// too many.
pub fn write_imap_list(list: &List) -> Vec<u8> {
    let chosen = |words: &[(bool, &str)]| {
        let words = words.iter().filter(|(is_chosen, _)| *is_chosen);
        words.map(|(_, word)| *word).collect::<Vec<_>>().join(" ")
    };
    let selection = chosen(&[
        (list.only_subscribed, "SUBSCRIBED"),
        (list.only_special_use, "SPECIAL-USE"),
        (list.with_parents, "RECURSIVEMATCH"),
    ]);
    let items: Vec<_> = list
        .status
        .iter()
        .filter_map(|item| STATUS_ITEMS.iter().find(|(_, known)| known == item))
        .map(|(name, _)| *name)
        .collect();
    let status = format!("STATUS ({})", items.join(" "));
    let returned = chosen(&[
        (list.tells_subscribed, "SUBSCRIBED"),
        (!items.is_empty(), &status),
    ]);
    let patterns = list.patterns.as_deref().unwrap_or_default();
    let patterns: Vec<_> = patterns.iter().map(|pattern| literal(pattern)).collect();
    [
        format!("({selection}) ").as_bytes(),
        &literal(&list.reference),
        b" (",
        &patterns.join(&b' '),
        format!(") RETURN ({returned})").as_bytes(),
    ]
    .concat()
}

/// The arguments of the `CREATE` of `name` for one use at most.
pub fn write_imap_create(name: &[u8], used_for: &UsedFor) -> Vec<u8> {
    let uses = match used_for {
        UsedFor::One(attribute) => format!("\\{attribute}"),
        UsedFor::Anything | UsedFor::Several => String::new(),
    };
    [&literal(name)[..], format!(" (USE ({uses}))").as_bytes()].concat()
}

/// The pattern and the name of an input of `imap_pattern`.
pub fn split_imap_pattern(input: &[u8]) -> (&[u8], &[u8]) {
    let end = input.iter().position(|&byte| byte == b'\n');
    end.map_or((input, &[]), |end| (&input[..end], &input[end + 1..]))
}

/// Whether `pattern` stands for `name`, tried from every place a wildcard may
/// end at, as RFC 3501 (section 6.3.8) says it. The names of both are in
/// their normal form for this.
pub fn is_like(pattern: &str, name: &str) -> bool {
    let normal = tabellarius_store::MailboxName::normal_form(pattern);
    let first_level = name.split('/').next().unwrap_or_default();
    let inbox = if first_level == "Inbox" {
        first_level.len()
    } else {
        0
    };
    let name: Vec<char> = name.chars().collect();
    // The places of the name that what was read of the pattern may end at.
    let mut ends = vec![0];
    for wanted in normal.chars() {
        let mut next = Vec::new();
        for start in ends {
            match wanted {
                '*' => next.extend(start..=name.len()),
                '%' => {
                    let level = name[start..].iter().take_while(|&&read| read != '/');
                    next.extend(start..=start + level.count());
                }
                wanted => {
                    let is_same = |read: &char| {
                        *read == wanted || start < inbox && read.eq_ignore_ascii_case(&wanted)
                    };
                    next.extend(
                        name.get(start)
                            .filter(|read| is_same(read))
                            .map(|_| start + 1),
                    );
                }
            }
        }
        next.sort_unstable();
        next.dedup();
        ends = next;
    }
    ends.contains(&name.len())
}

/// One input of a target of a protocol: what the peer sends, and the way it is cut
/// into reads, a seed of [`strict_reader::divide`].
#[derive(Debug, Clone, PartialEq, Eq, arbitrary::Arbitrary)]
pub struct StreamInput<'a> {
    pub division: u16,
    pub stream: &'a [u8],
}

impl StreamInput<'_> {
    /// The reads the stream comes in.
    pub fn reads(&self) -> Vec<&[u8]> {
        strict_reader::divide(self.stream, self.division)
    }

    /// The fuzz input `arbitrary` reads back as `self`: the division, then
    /// the stream as the rest of the input. `tests/seeds.rs` checks the
    /// inverse.
    pub fn to_seed(&self) -> Vec<u8> {
        let mut seed = self.division.to_le_bytes().to_vec();
        seed.extend_from_slice(self.stream);
        seed
    }
}

/// What a `blob_seal` input seals and opens again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, arbitrary::Arbitrary)]
pub enum SealedKind {
    /// A blob under the account keyring, opened under its blob id.
    Blob,
    /// An item under the account keyring and [`ITEM_CONTEXT`].
    Item,
    /// A queue blob under the server keyring and [`QUEUE_BLOB_ID`].
    QueueBlob,
}

impl SealedKind {
    const ALL: [Self; 3] = [Self::Blob, Self::Item, Self::QueueBlob];
}

/// The most chunks a `blob_seal` input adds to its plaintext: enough to
/// cross a chunk boundary twice, small enough that an input stays fast.
pub const MAX_EXTRA_CHUNKS: u8 = 2;

/// One `blob_seal` input: what to seal, how many whole chunks of filler to
/// add after the plaintext (modulo [`MAX_EXTRA_CHUNKS`] plus one), and the
/// plaintext.
#[derive(Debug, Clone, PartialEq, Eq, arbitrary::Arbitrary)]
pub struct SealInput<'a> {
    pub kind: SealedKind,
    pub extra_chunks: u8,
    pub plaintext: &'a [u8],
}

impl SealInput<'_> {
    /// The plaintext sealed: the input's bytes, then the extra chunks of
    /// filler, the input's bytes repeated (zeros when it has none).
    pub fn sealed_plaintext(&self) -> Vec<u8> {
        let extra =
            usize::from(self.extra_chunks % (MAX_EXTRA_CHUNKS + 1)) * tabellarius_crypto::CHUNK_LEN;
        let mut plaintext = self.plaintext.to_vec();
        if self.plaintext.is_empty() {
            plaintext.resize(extra, 0);
        } else {
            plaintext.extend(self.plaintext.iter().cycle().take(extra));
        }
        plaintext
    }

    /// The fuzz input `arbitrary` reads back as `self`: the enum variant
    /// ([`enum_seed`]), the extra chunk count, then the plaintext as the
    /// rest of the input. `tests/seeds.rs` checks the inverse.
    pub fn to_seed(&self) -> Vec<u8> {
        let kind = SealedKind::ALL
            .iter()
            .position(|kind| *kind == self.kind)
            .expect("every kind is listed");
        let mut seed = enum_seed(kind, SealedKind::ALL.len()).to_vec();
        seed.push(self.extra_chunks);
        seed.extend_from_slice(self.plaintext);
        seed
    }
}

/// One `vfs_pages` input: whether the page is left in the WAL or
/// checkpointed into the database file, which page of the base database
/// it replaces (modulo its page count), and the page's plaintext (cut or
/// padded with zeros to the page size).
#[derive(Debug, Clone, PartialEq, Eq, arbitrary::Arbitrary)]
pub struct PageInput<'a> {
    pub in_wal: bool,
    pub page: u8,
    pub bytes: &'a [u8],
}

impl PageInput<'_> {
    /// The fuzz input `arbitrary` reads back as `self`: one byte whose
    /// lowest bit is the flag, the page byte, then the plaintext as the
    /// rest of the input. `tests/seeds.rs` checks the inverse.
    pub fn to_seed(&self) -> Vec<u8> {
        let mut seed = vec![u8::from(self.in_wal), self.page];
        seed.extend_from_slice(self.bytes);
        seed
    }
}

/// Database files for the `vfs` targets.
pub mod vfs {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::config::DbConfig;
    use tabellarius_vfs::{EncryptedDatabase, OpenOptions, take_page_failure};

    use crate::{DATABASE_SCOPE, Keys, PageInput, scratch_dir, write_file};

    /// The rows of the `notes` table of [`notes_database`].
    pub const NOTES_ROWS: i64 = 3;

    /// A database file and its optional WAL, under a name no earlier input
    /// used (the VFS keeps a WAL's index in memory per file), removed on
    /// drop.
    pub struct DatabaseFiles {
        database: PathBuf,
        wal: PathBuf,
    }

    impl DatabaseFiles {
        /// Writes `database`, and `wal` beside it as its WAL.
        pub fn write(database: &[u8], wal: Option<&[u8]>) -> Self {
            static DIR: OnceLock<PathBuf> = OnceLock::new();
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = DIR.get_or_init(|| scratch_dir("vfs"));
            let path = dir.join(format!("{}.db", NEXT.fetch_add(1, Ordering::Relaxed)));
            let mut wal_path = path.clone().into_os_string();
            wal_path.push("-wal");
            let files = Self {
                database: path,
                wal: PathBuf::from(wal_path),
            };
            write_file(&files.database, database);
            if let Some(wal) = wal {
                write_file(&files.wal, wal);
            }
            files
        }

        /// The database under the account keyring of the fixtures.
        pub fn open(&self) -> EncryptedDatabase {
            EncryptedDatabase::open(
                &self.database,
                DATABASE_SCOPE,
                &Keys::get().account,
                &OpenOptions::new(),
            )
            .expect("a database path that is not a URI opens")
        }
    }

    impl Drop for DatabaseFiles {
        fn drop(&mut self) {
            for path in [&self.database, &self.wal] {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// A database of the fixture keys holding a `notes` table of
    /// [`NOTES_ROWS`] rows, its files read while the connection that wrote
    /// them is still open: the database file as the first checkpoint left
    /// it and the WAL of the writes after it.
    pub fn notes_database() -> (Vec<u8>, Vec<u8>) {
        let dir = scratch_dir("notes-database");
        let path = dir.join("notes.db");
        let database = EncryptedDatabase::open(
            &path,
            DATABASE_SCOPE,
            &Keys::get().account,
            &OpenOptions::new(),
        )
        .expect("the database opens");
        let connection = database.connect().expect("a connection");
        connection
            .execute_batch("PRAGMA wal_autocheckpoint = 0;")
            .expect("automatic checkpoints are off");
        connection
            .execute_batch("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT NOT NULL);")
            .expect("the notes table is created");
        for row in 1..=NOTES_ROWS {
            connection
                .execute(
                    "INSERT INTO notes(body) VALUES (?1)",
                    [format!("note {row}")],
                )
                .expect("a note is written");
        }
        let base = fs::read(&path).expect("the database file is readable");
        let wal = fs::read(dir.join("notes.db-wal")).expect("the WAL is readable");
        drop(connection);
        (base, wal)
    }

    /// The database after a full checkpoint: every page in the database
    /// file.
    pub fn checkpointed(base: &[u8], wal: &[u8]) -> Vec<u8> {
        let files = DatabaseFiles::write(base, Some(wal));
        let database = files.open();
        let connection = database.connect().expect("a connection");
        connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("the WAL checkpoints");
        drop(connection);
        fs::read(database.path()).expect("the database file is readable")
    }

    /// Writes the plaintext page of `input` over a page of `base` through
    /// `sqlite_dbpage`, so the VFS seals it under the fixture keys, and
    /// returns the files holding it: the database file alone after a
    /// checkpoint, or the database file and the WAL the page was written
    /// to. An error is SQLite refusing the write.
    pub fn sealed_page(base: &[u8], input: &PageInput<'_>) -> rusqlite::Result<DatabaseFiles> {
        let files = DatabaseFiles::write(base, None);
        let database = files.open();
        let connection = database.connect().expect("the base database connects");
        connection.execute_batch("PRAGMA wal_autocheckpoint = 0;")?;
        // The VFS's own sweep writes sqlite_dbpage the same way.
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, false)?;
        let page_size: i64 = connection.query_row("PRAGMA page_size", [], |row| row.get(0))?;
        let page_count: i64 = connection.query_row("PRAGMA page_count", [], |row| row.get(0))?;
        let page_number = 1 + i64::from(input.page) % page_count;
        let mut page = input.bytes.to_vec();
        page.resize(usize::try_from(page_size).expect("a page size fits"), 0);
        connection.execute(
            "UPDATE sqlite_dbpage SET data = ?2 WHERE pgno = ?1",
            rusqlite::params![page_number, page],
        )?;
        if input.in_wal {
            let wal = fs::read(&files.wal).expect("the WAL is readable");
            let database_file = fs::read(&files.database).expect("the database is readable");
            drop(connection);
            return Ok(DatabaseFiles::write(&database_file, Some(&wal)));
        }
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            row.get::<_, i64>(0)
        })?;
        drop(connection);
        let database_file = fs::read(&files.database).expect("the database is readable");
        Ok(DatabaseFiles::write(&database_file, None))
    }

    /// Reads the schema and every page of `database` through a read-only
    /// connection; any failure is a refusal the VFS reports, not a crash.
    pub fn read_everything(database: &EncryptedDatabase) {
        if let Ok(connection) = database.inspect() {
            let _ = connection.query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
                row.get::<_, i64>(0)
            });
            if let Ok(mut statement) = connection.prepare("PRAGMA integrity_check") {
                let _ = statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .map(|rows| rows.count());
            }
        }
        let _ = take_page_failure();
    }
}

/// The small directory of the `recipient` target, and what each address
/// leads to there by a second implementation.
pub mod recipients {
    use std::sync::{Arc, OnceLock};

    use tabellarius_audit::AuditFamily;
    use tabellarius_directory::{
        AccountChange, AccountState, CreateAccountStore, Directory, DirectoryFamily,
        RESERVED_LOCAL_PARTS, Resolution, Snapshot, Step,
    };
    use tabellarius_store::{
        IntentRegistry, KeyringFamily, MailboxFamily, Registry, SequenceFamily, Store,
    };
    use tabellarius_types::SystemClock;
    use tabellarius_types::actor::{Actor, Principal};
    use tabellarius_types::address::Address;
    use tabellarius_types::host::{DomainName, HostSet};

    use crate::{RECEIVED_AT_UNIX_MS, master_keys, runtime, scratch_dir};

    /// A Hosted domain.
    struct Domain {
        name: &'static str,
        /// Its accounts.
        accounts: &'static [(&'static str, AccountState)],
        /// The postmaster account chosen for it, which is its first account
        /// otherwise.
        postmaster: Option<&'static str>,
        /// Its Aliases, with the addresses of the accounts they lead to.
        aliases: &'static [(&'static str, &'static [&'static str])],
        catch_all: Option<&'static str>,
    }

    const DOMAINS: &[Domain] = &[
        Domain {
            name: "example.org",
            accounts: &[
                ("alice", AccountState::Active),
                ("bob", AccountState::Suspended),
                ("carol", AccountState::Closed),
            ],
            postmaster: None,
            aliases: &[
                ("team", &["alice@example.org", "carol@example.org"]),
                ("old", &["carol@example.org", "dave@example.net"]),
            ],
            catch_all: Some("bob@example.org"),
        },
        // Its postmaster account and its Catch-all are closed.
        Domain {
            name: "example.net",
            accounts: &[("dave", AccountState::Closed)],
            postmaster: None,
            // Neither their order here nor that of their addresses is the
            // one they were created in.
            aliases: &[("all", &["alice@xn--bcher-kva.example", "bob@example.org"])],
            catch_all: Some("dave@example.net"),
        },
        Domain {
            name: "xn--bcher-kva.example",
            accounts: &[("alice", AccountState::Active)],
            postmaster: Some("bob@example.org"),
            aliases: &[],
            catch_all: None,
        },
    ];

    /// What an address leads to.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Answer {
        NotLocal,
        Unknown,
        NoPostmaster,
        Found {
            step: Step,
            tag: Option<String>,
            /// By their addresses, in the order they were created in.
            accounts: Vec<(String, AccountState)>,
        },
    }

    /// The directory of [`DOMAINS`], made by the changes an Administrator
    /// asks for.
    async fn directory() -> Arc<Snapshot> {
        let registry = Registry::builder()
            .family::<KeyringFamily>()
            .family::<SequenceFamily>()
            .family::<AuditFamily>()
            .family::<DirectoryFamily>()
            .family::<MailboxFamily>()
            .build()
            .expect("the families register");
        let intents = IntentRegistry::builder()
            .handler(CreateAccountStore)
            .build()
            .expect("the handler registers");
        let store = Store::open_with_intents(
            scratch_dir("recipient"),
            Arc::new(master_keys()),
            Arc::new(registry),
            Arc::new(intents),
            Arc::new(SystemClock),
        )
        .await
        .expect("a fresh data directory is set up");
        let store = Arc::new(store);
        let mail_host = DomainName::parse("mail.example.com").expect("a name");
        let server = HostSet::new(mail_host).expect("short enough");
        let directory = Directory::load(server, Vec::new(), &store)
            .await
            .expect("an empty directory loads");
        let at = RECEIVED_AT_UNIX_MS;
        let actor = || Actor::new(Principal::System);
        let address = |text: &str| Address::parse_typed(text).expect("an address");
        let name = |domain: &Domain| DomainName::parse(domain.name).expect("a name");
        for domain in DOMAINS {
            directory
                .create_domain(&store, actor(), at, name(domain), None)
                .await
                .expect("a domain is added");
            for (local_part, _) in domain.accounts {
                let address = address(&format!("{local_part}@{}", domain.name));
                directory
                    .create_account(&store, actor(), at, address, |_, _| Ok(()))
                    .await
                    .expect("an account is created");
            }
        }
        for domain in DOMAINS {
            if let Some(account) = domain.postmaster {
                directory
                    .set_postmaster(&store, actor(), at, name(domain), address(account))
                    .await
                    .expect("a postmaster account is chosen");
            }
            for (local_part, targets) in domain.aliases {
                let alias = address(&format!("{local_part}@{}", domain.name));
                let targets = targets.iter().map(|target| address(target)).collect();
                directory
                    .create_alias(&store, actor(), at, alias, targets)
                    .await
                    .expect("an Alias is created");
            }
            if let Some(account) = domain.catch_all {
                directory
                    .set_catch_all(&store, actor(), at, name(domain), address(account))
                    .await
                    .expect("a Catch-all is chosen");
            }
        }
        for domain in DOMAINS {
            for (local_part, state) in domain.accounts {
                let change = match state {
                    AccountState::Active => continue,
                    AccountState::Suspended => AccountChange::Suspend,
                    AccountState::Closed => AccountChange::Delete,
                };
                let address = address(&format!("{local_part}@{}", domain.name));
                directory
                    .change_account(&store, actor(), at, address, change)
                    .await
                    .expect("an account changes its state");
            }
        }
        directory.finish().await;
        let snapshot = directory.snapshot();
        drop(directory);
        let store = Arc::into_inner(store).expect("the last holder");
        store.close().await.expect("the store closes");
        snapshot
    }

    fn split(recipient: &str) -> (&str, &str) {
        recipient.rsplit_once('@').unwrap_or((recipient, ""))
    }

    /// What the directory says `recipient` leads to.
    pub fn resolved(recipient: &str) -> Answer {
        static DIRECTORY: OnceLock<Arc<Snapshot>> = OnceLock::new();
        let directory = DIRECTORY.get_or_init(|| runtime().block_on(directory()));
        let (local_part, domain) = split(recipient);
        match directory.resolve(local_part, domain) {
            Resolution::NotLocal => Answer::NotLocal,
            Resolution::Unknown => Answer::Unknown,
            Resolution::NoPostmaster => Answer::NoPostmaster,
            Resolution::Found(found) => {
                let accounts = found.accounts.iter().map(|recipient| {
                    let account = directory.account(recipient.id).expect("an account");
                    assert_eq!(account.state(), recipient.state);
                    (account.address.to_string(), recipient.state)
                });
                Answer::Found {
                    step: found.step,
                    tag: found.tag,
                    accounts: accounts.collect(),
                }
            }
        }
    }

    /// The accounts at `addresses`, without the closed ones unless all are.
    fn accounts_at(addresses: &[&str]) -> Vec<(String, AccountState)> {
        let mut found = Vec::new();
        for domain in DOMAINS {
            for (local_part, state) in domain.accounts {
                let address = format!("{local_part}@{}", domain.name);
                if addresses.contains(&address.as_str()) {
                    found.push((address, *state));
                }
            }
        }
        if found
            .iter()
            .any(|account| account.1 != AccountState::Closed)
        {
            found.retain(|account| account.1 != AccountState::Closed);
        }
        found
    }

    /// What `recipient` leads to, read from [`DOMAINS`]. No address there has
    /// a `+`, so what is before the first one is looked up once, and the
    /// Catch-all takes what is left. The forms of a domain are read by the
    /// parser that the target `domain_name` runs, which takes the final dot
    /// an envelope has not: a domain that ends with none takes one more.
    pub fn expected(recipient: &str) -> Answer {
        let (local_part, domain) = split(recipient);
        let parsed = DomainName::parse_typed(domain)
            .and_then(|_| DomainName::parse_typed(&format!("{domain}.")))
            .map(|name| name.to_string());
        let hosted = DOMAINS
            .iter()
            .find(|domain| parsed.as_ref().is_ok_and(|parsed| parsed == domain.name));
        let Some(domain) = hosted else {
            return Answer::NotLocal;
        };

        let mut local_part: Vec<char> = local_part.chars().collect();
        if local_part.len() >= 2 && local_part[0] == '"' && local_part.last() == Some(&'"') {
            let quoted: Vec<char> = local_part[1..local_part.len() - 1].to_vec();
            local_part.clear();
            let mut index = 0;
            while index < quoted.len() {
                if quoted[index] == '\\' && index + 1 < quoted.len() {
                    index += 1;
                }
                local_part.push(quoted[index]);
                index += 1;
            }
        }
        let plus = local_part.iter().position(|character| *character == '+');
        let (base, tag) = match plus {
            Some(at) if at > 0 => (&local_part[..at], Some(local_part[at + 1..].iter())),
            _ => (&local_part[..], None),
        };
        let base: String = base.iter().map(char::to_ascii_lowercase).collect();
        let tag: Option<String> = tag.map(Iterator::collect);

        if base.is_ascii() {
            if RESERVED_LOCAL_PARTS.contains(&base.as_str()) {
                let first = format!("{}@{}", domain.accounts[0].0, domain.name);
                let accounts = accounts_at(&[domain.postmaster.unwrap_or(&first)]);
                if accounts[0].1 == AccountState::Closed {
                    return Answer::NoPostmaster;
                }
                return Answer::Found {
                    step: Step::Reserved,
                    tag,
                    accounts,
                };
            }
            if domain.accounts.iter().any(|account| account.0 == base) {
                return Answer::Found {
                    step: Step::Account,
                    tag,
                    accounts: accounts_at(&[&format!("{base}@{}", domain.name)]),
                };
            }
            if let Some((_, targets)) = domain.aliases.iter().find(|alias| alias.0 == base) {
                return Answer::Found {
                    step: Step::Alias,
                    tag,
                    accounts: accounts_at(targets),
                };
            }
        }
        match domain.catch_all.map(|account| accounts_at(&[account])) {
            Some(accounts) if accounts[0].1 != AccountState::Closed => Answer::Found {
                step: Step::CatchAll,
                tag: None,
                accounts,
            },
            _ => Answer::Unknown,
        }
    }
}

/// A current-thread runtime for the store's async API and the timers of a
/// session.
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a current-thread runtime")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another assertion of that file is still a finding.
    #[test]
    fn one_assertion_alone_is_let_pass() {
        let path = "/registry/image-webp-0.2.5/src/alpha_blending.rs";
        let words = KNOWN_ASSERTION.words;
        assert!(KNOWN_ASSERTION.is(path, Some(words)));
        let other = "assertion failed: u32::from(src_a) + dst_factor_a < 256";
        assert!(!KNOWN_ASSERTION.is(path, Some(other)));
        assert!(!KNOWN_ASSERTION.is(path, None));
        assert!(!KNOWN_ASSERTION.is("/registry/image-webp-0.2.5/src/vp8.rs", Some(words)));
        assert!(!KNOWN_ASSERTION.is("/work/src/alpha_blending.rs", Some(words)));
    }
}
