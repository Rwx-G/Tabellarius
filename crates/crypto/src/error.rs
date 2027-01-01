//! Errors of the crate. No message carries key material or plaintext: the
//! credential errors name the credential and a line number, never the line
//! itself, and the blob errors name header fields and chunk indexes only.

use std::io;
use std::path::PathBuf;

use aws_lc_rs::error::Unspecified;

use crate::handle::TAG_LEN;
use crate::master_key::{CredentialName, KekGeneration, MAX_CREDENTIAL_LEN};
use crate::wrapped::{KeyGeneration, KeyKind, WRAPPED_KEY_LEN};

/// Why the Master key credential could not be loaded. Startup stops on any
/// of them: there is no fallback key.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// `$CREDENTIALS_DIRECTORY` is not set, so systemd passed no credential.
    #[error(
        "$CREDENTIALS_DIRECTORY is not set: the credential `{name}` is required and there is no fallback key"
    )]
    DirectoryNotSet {
        /// The credential's name.
        name: CredentialName,
    },

    /// `$CREDENTIALS_DIRECTORY` is empty or relative; systemd always sets
    /// an absolute path, and a relative one would read from the working
    /// directory.
    #[error(
        "$CREDENTIALS_DIRECTORY is not an absolute path ({directory}): cannot read the credential `{name}`"
    )]
    DirectoryNotAbsolute {
        /// The credential's name.
        name: CredentialName,
        /// The value of the variable.
        directory: PathBuf,
    },

    /// The credential file is missing or cannot be read.
    #[error("cannot read the credential `{name}` at {path}")]
    Unreadable {
        /// The credential's name.
        name: CredentialName,
        /// The path that was read.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },

    /// The credential is not a regular file (a directory, a FIFO, a
    /// device), so it is not read at all.
    #[error("the credential `{name}` at {path} is not a regular file")]
    NotAFile {
        /// The credential's name.
        name: CredentialName,
        /// The path that was checked.
        path: PathBuf,
    },

    /// The credential is larger than [`MAX_CREDENTIAL_LEN`].
    #[error("the credential `{name}` at {path} is larger than {MAX_CREDENTIAL_LEN} bytes", MAX_CREDENTIAL_LEN = MAX_CREDENTIAL_LEN)]
    TooLarge {
        /// The credential's name.
        name: CredentialName,
        /// The path that was checked.
        path: PathBuf,
    },

    /// A line of the credential breaks the format.
    #[error("credential `{name}`, line {line}: {reason}")]
    Malformed {
        /// The credential's name.
        name: CredentialName,
        /// One-based line number.
        line: usize,
        /// What is wrong with the line.
        reason: MalformedLine,
    },

    /// The cryptographic provider refused to derive a wrapping key.
    #[error("the cryptographic provider failed while loading the credential `{name}`")]
    Provider {
        /// The credential's name.
        name: CredentialName,
        /// The provider's error.
        #[source]
        source: Unspecified,
    },
}

/// A credential name that is not one systemd could pass: it must be a
/// single path component, so it never names a file outside the credential
/// directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "a credential name is a file name of 1 to {MAX_CREDENTIAL_NAME_LEN} printable ASCII characters, without `/` or `:`, and neither `.` nor `..`",
    MAX_CREDENTIAL_NAME_LEN = crate::master_key::MAX_CREDENTIAL_NAME_LEN
)]
pub struct InvalidCredentialName;

/// What is wrong with one line of the Master key credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MalformedLine {
    /// The credential holds no line at all.
    #[error("no KEK generation; at least one line `<generation> <key>` is required")]
    NoGeneration,
    /// A line is empty.
    #[error("empty line")]
    EmptyLine,
    /// A line ends with CR: lines end with LF only.
    #[error("line ends with CR; lines end with LF only")]
    CarriageReturn,
    /// The line has no space between generation and key.
    #[error("expected `<generation> <key>`")]
    MissingKey,
    /// More than one space separates the generation from the key.
    #[error("generation and key must be separated by exactly one space")]
    Separator,
    /// The generation is not a `u32` in decimal without leading zeros.
    #[error("the generation is not a decimal u32 without leading zeros")]
    Generation,
    /// Something follows the key after a space.
    #[error("unexpected field after the key")]
    TrailingField,
    /// The key does not have 64 digits.
    #[error("the key is not 64 hex digits")]
    KeyLength,
    /// The key has a character outside `0-9a-f`.
    #[error("the key is not lowercase hex")]
    KeyNotLowercaseHex,
    /// The key is all zeros.
    #[error("the key is all zeros")]
    ZeroKey,
    /// The key is the same as an earlier generation's.
    #[error("the key repeats an earlier generation's key")]
    RepeatedKey,
    /// The generation is not above the previous line's.
    #[error("the generation is not greater than the previous line's")]
    GenerationNotIncreasing,
}

/// Errors of key wrapping, derivation and the handles.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// No loaded KEK generation has this id.
    #[error("KEK generation {0} is not loaded")]
    UnknownKekGeneration(KekGeneration),

    /// A wrapped key, a sealed value or a MAC did not authenticate: wrong
    /// key, wrong context or associated data, or damaged bytes.
    #[error("authentication failed")]
    Authentication,

    /// A wrapped key of the wrong length.
    #[error("a wrapped key is {WRAPPED_KEY_LEN} bytes, not {0}", WRAPPED_KEY_LEN = WRAPPED_KEY_LEN)]
    WrappedKeyLength(usize),

    /// A wrapped key in a format version this build does not know.
    #[error("unknown wrapped key format version {0}")]
    UnknownVersion(u8),

    /// A wrapped key sealed with an algorithm this build does not know.
    #[error("unknown wrapped key algorithm {0}")]
    UnknownAlgorithm(u8),

    /// A wrapped key of a kind this build does not know.
    #[error("unknown key kind {0}")]
    UnknownKind(u8),

    /// A key generation wider than 24 bits.
    #[error("key generation {0} does not fit in 24 bits")]
    GenerationTooLarge(u32),

    /// A key of a kind that never rotates (the blob-id key, the server
    /// lookup key; AD-9) with a generation other than 0.
    #[error("a {kind} never rotates: its generation is 0, not {generation}")]
    NeverRotatedKeyGeneration {
        /// The kind of the key.
        kind: KeyKind,
        /// The generation given or found.
        generation: KeyGeneration,
    },

    /// A working-key label asked of a DEK kind it does not belong to.
    #[error("the working key `{label}` is not derived from a {kind}")]
    LabelNotForKind {
        /// The label's HKDF info.
        label: &'static str,
        /// The kind of the DEK it was asked of.
        kind: KeyKind,
    },

    /// A working-key label that needs a scope was asked for without one.
    #[error("the working key `{label}` needs a non-empty scope")]
    ScopeRequired {
        /// The label's HKDF info.
        label: &'static str,
    },

    /// A sealed value shorter than its tag.
    #[error("a sealed value is at least {TAG_LEN} bytes, not {0}", TAG_LEN = TAG_LEN)]
    SealedTooShort(usize),

    /// A wrapped key that is not a DEK was given where a DEK is expected.
    #[error("a {0} is not a DEK")]
    NotADek(KeyKind),

    /// A wrapped key that is not a blob-id key was given where one is
    /// expected.
    #[error("a {0} is not a blob-id key")]
    NotABlobIdKey(KeyKind),

    /// A wrapped key that is not the server lookup key was given where it
    /// is expected.
    #[error("a {0} is not the server lookup key")]
    NotALookupKey(KeyKind),

    /// A DEK of another kind than the keyring's: a keyring holds the
    /// generations of one kind of DEK only.
    #[error("a {found} does not belong in a keyring of {keyring}s")]
    KeyringKind {
        /// The kind the keyring holds.
        keyring: KeyKind,
        /// The kind that was given or named.
        found: KeyKind,
    },

    /// A DEK generation the keyring already holds.
    #[error("the keyring already holds {kind} generation {generation}")]
    GenerationAlreadyInKeyring {
        /// The kind the keyring holds.
        kind: KeyKind,
        /// The generation given twice.
        generation: KeyGeneration,
    },

    /// A DEK generation the keyring does not hold: never inserted, or
    /// retired.
    #[error("the keyring holds no {kind} generation {generation}")]
    GenerationNotInKeyring {
        /// The kind the keyring holds.
        kind: KeyKind,
        /// The generation asked for.
        generation: KeyGeneration,
    },

    /// A keyring without any generation was asked to seal.
    #[error("the keyring of {0}s holds no generation")]
    EmptyKeyring(KeyKind),

    /// Retiring the newest generation would make sealing fall back to an
    /// older one, undoing a rotation.
    #[error("{kind} generation {generation} is the newest in the keyring and cannot be retired")]
    RetiringNewestGeneration {
        /// The kind the keyring holds.
        kind: KeyKind,
        /// The newest generation.
        generation: KeyGeneration,
    },

    /// A sealed item opened, and what it holds is not a signing key this
    /// build knows.
    #[error("the sealed item holds no signing key of a known type")]
    NotASigningKey,

    /// A sealed item opened, and what it holds does not have the length of a
    /// MAC key.
    #[error("the sealed item holds no MAC key")]
    NotAMacKey,

    /// A sealed item opened, and what it holds is not a DKIM key this build
    /// knows.
    #[error("the sealed item holds no DKIM key of a known type")]
    NotADkimKey,

    /// A seal ceiling of 0, or above the 2^32 seal budget of a page key.
    #[error("a seal ceiling is between 1 and {MAX} seals, not {0}", MAX = crate::page_key::SealCeiling::MAX)]
    SealCeilingOutOfRange(u64),

    /// A page key has made as many seals as its ceiling allows: it seals
    /// nothing more, and the caller starts a new DEK generation.
    #[error(
        "the page key reached its ceiling of {ceiling} seals; a new DEK generation is required"
    )]
    SealCeilingReached {
        /// The ceiling of the key.
        ceiling: u64,
    },

    /// The cryptographic provider failed (random generator, key setup).
    #[error("the cryptographic provider failed")]
    Provider(#[from] Unspecified),
}

/// Errors of the blob format: sealing, opening and re-sealing blobs and
/// in-memory items.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// A blob in a format version this build does not know.
    #[error("unknown blob format version {0}")]
    UnknownVersion(u8),

    /// A blob sealed with an algorithm this format version does not use.
    #[error("unknown blob algorithm {0}")]
    UnknownAlgorithm(u8),

    /// A blob header naming a key kind code this build does not know.
    #[error("unknown key kind {0} in a blob header")]
    UnknownKind(u8),

    /// The blob is damaged or was tampered with: the whole blob is
    /// invalid, including any plaintext already handed out from earlier
    /// chunks.
    #[error(transparent)]
    Integrity(#[from] IntegrityError),

    /// The keyring cannot serve the blob (wrong kind, missing generation,
    /// empty keyring) or the cryptographic provider failed.
    #[error(transparent)]
    Key(#[from] CryptoError),

    /// Reading the input or writing the output failed.
    #[error("blob input or output failed")]
    Io(#[from] io::Error),

    /// An earlier error left this blob sealer unusable: it refuses every
    /// call, so a retry never seals a chunk twice under one nonce, and its
    /// output must be discarded.
    #[error("an earlier error left the blob sealer unusable; discard its output")]
    SealerPoisoned,
}

/// How a blob failed its integrity check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntegrityError {
    /// The input ends before the end of the header.
    #[error("the blob ends inside its header: the blob is invalid")]
    TruncatedHeader,

    /// Nothing follows the header: every blob has at least one chunk.
    #[error("the blob has no chunk after its header: the blob is invalid")]
    NoChunk,

    /// A chunk does not authenticate at its place: damaged, truncated,
    /// moved, repeated, taken from another blob, not final where the
    /// stream ends or final where it goes on, under a damaged header, or,
    /// for the final chunk, a blob stored under another blob's id or an
    /// item opened with another context.
    #[error("chunk {index} of the blob does not authenticate: the blob is invalid")]
    Chunk {
        /// The zero-based index of the chunk.
        index: u64,
    },

    /// The blob does not have the length it is known to have.
    #[error("the blob holds {found} bytes, not {len}: the blob is invalid")]
    Length {
        /// The length it is known to have.
        len: u64,
        /// The length its size gives.
        found: u64,
    },
}

/// Why a text is not a blob id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlobIdError {
    /// The text does not have the length of a blob id.
    #[error("a blob id is {expected} characters, not {found}")]
    Length {
        /// The length of a blob id.
        expected: usize,
        /// The length found.
        found: usize,
    },

    /// A character outside the lowercase base32 alphabet `a-z2-7`.
    #[error("character {position} of a blob id is not lowercase base32")]
    Character {
        /// The zero-based byte position of the character.
        position: usize,
    },

    /// The last character carries bits beyond the 256 of the MAC, so the
    /// text is not the one rendering of any blob id.
    #[error("the last character of a blob id has non-zero padding bits")]
    Padding,
}
