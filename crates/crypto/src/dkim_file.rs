//! The file an Administrator hands a private key for DKIM in: one block of PEM
//! (RFC 7468), or of the older form with a header (RFC 1421).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_types::limits::{
    DKIM_KEY_FILE_MAX_BYTES, DKIM_RSA_BITS_GMAIL_MIN, DKIM_RSA_BITS_MAX, DKIM_RSA_BITS_MIN,
};
use zeroize::Zeroizing;

/// Why the server does not sign with the private key of a file, in words for an
/// Administrator. None has a byte of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DkimKeyRefused {
    /// The file is too long for a key.
    #[error("the file has more than {DKIM_KEY_FILE_MAX_BYTES} bytes, which no private key takes")]
    TooLong,
    /// Nothing in the file is PEM.
    #[error("the file has no private key in PEM: no line begins with `-----BEGIN`")]
    NoPem,
    /// The file is text, but not in the encoding of PEM.
    #[error("the file is in UTF-16: save it as ASCII or UTF-8")]
    Utf16,
    /// The file has several blocks.
    #[error("the file has more than one PEM block: keep that of the private key alone")]
    SeveralBlocks,
    /// The block is of something else.
    #[error("the PEM block is neither a `PRIVATE KEY` nor an `RSA PRIVATE KEY`")]
    OtherBlock,
    /// The key is encrypted.
    #[error("the key is encrypted: decrypt it first")]
    Encrypted,
    /// The key is neither an RSA nor an Ed25519 one.
    #[error("the key is of another algorithm: DKIM signs with RSA and Ed25519 keys")]
    OtherAlgorithm,
    /// The block has no end.
    #[error("the PEM block is cut: it has no `-----END` line")]
    Cut,
    /// What the block holds cannot be read.
    #[error("the PEM block is damaged: it holds no private key that can be read")]
    Malformed,
    /// The numbers of the key do not belong together, or are none a key may have.
    #[error("the key is damaged: its parts do not make a private key")]
    Inconsistent,
    /// An RSA key the server cannot sign with (FR-40): new keys have to be
    /// published.
    #[error(
        "the RSA key has {bits} bits, and the server signs with {DKIM_RSA_BITS_MIN} at least: create new keys and publish their records{gmail}",
        gmail = if *bits < DKIM_RSA_BITS_GMAIL_MIN { "; Gmail rejects the signatures of this one" } else { "" }
    )]
    ShortRsa {
        /// The size of its modulus.
        bits: u32,
    },
    /// An RSA key verifiers need not read.
    #[error(
        "the RSA key has {bits} bits: receivers need not verify more than {DKIM_RSA_BITS_MAX} (RFC 8301)"
    )]
    LongRsa {
        /// The size of its modulus.
        bits: u32,
    },
}

/// How a block has a private key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    /// `RSAPrivateKey` (RFC 8017).
    Pkcs1,
    /// `PrivateKeyInfo` (RFC 5208).
    Pkcs8,
}

/// What stands between `word` and the end of `line`, a boundary of a block.
fn label<'a>(line: &'a [u8], word: &[u8]) -> Option<&'a [u8]> {
    let inside = line.strip_prefix(b"-----")?.strip_suffix(b"-----")?;
    inside.strip_prefix(word)
}

/// The document in the one block of `file`, in buffers that are wiped.
pub(crate) fn read(file: &[u8]) -> Result<(Form, Zeroizing<Vec<u8>>), DkimKeyRefused> {
    if file.len() > DKIM_KEY_FILE_MAX_BYTES {
        return Err(DkimKeyRefused::TooLong);
    }
    // The dashes of a boundary, in either order of the bytes.
    if file.windows(5).any(|bytes| bytes == b"-\0-\0-") {
        return Err(DkimKeyRefused::Utf16);
    }
    // Some editors begin a file with a mark of its encoding.
    let file = file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(file);
    let mut lines = file
        .split(|&byte| byte == b'\n' || byte == b'\r')
        .map(<[u8]>::trim_ascii);
    let begins = |line| label(line, b"BEGIN ");
    let mut labels = lines.clone().filter_map(begins);
    let begun = labels.next().ok_or(DkimKeyRefused::NoPem)?;
    if labels.next().is_some() {
        return Err(DkimKeyRefused::SeveralBlocks);
    }
    let form = match begun {
        b"PRIVATE KEY" => Form::Pkcs8,
        b"RSA PRIVATE KEY" => Form::Pkcs1,
        b"ENCRYPTED PRIVATE KEY" => return Err(DkimKeyRefused::Encrypted),
        b"EC PRIVATE KEY" | b"DSA PRIVATE KEY" => return Err(DkimKeyRefused::OtherAlgorithm),
        _ => return Err(DkimKeyRefused::OtherBlock),
    };
    lines.find(|line| begins(line).is_some());
    // Never grown, so no copy is left behind.
    let mut text = Zeroizing::new(Vec::with_capacity(file.len()));
    loop {
        let line = lines.next().ok_or(DkimKeyRefused::Cut)?;
        if let Some(ended) = label(line, b"END ") {
            if ended != begun {
                return Err(DkimKeyRefused::Malformed);
            }
            break;
        }
        if line.starts_with(b"Proc-Type:") && line.ends_with(b"ENCRYPTED") {
            return Err(DkimKeyRefused::Encrypted);
        }
        text.extend_from_slice(line);
    }
    let mut document = Zeroizing::new(vec![0; base64::decoded_len_estimate(text.len())]);
    let length = STANDARD
        .decode_slice(&text[..], &mut document)
        .map_err(|_| DkimKeyRefused::Malformed)?;
    document.truncate(length);
    Ok((form, document))
}
