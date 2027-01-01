//! The signatures this server puts on a message, and what a receiver makes of
//! them: the verifier of `mail-auth-tab`, which shares no code with the signer.

use std::sync::{Arc, OnceLock};

use mail_auth_tab::dns::{Answer, Record, RecordType, Resolver, ResolverFuture, ResponseCode};
use mail_auth_tab::stream::MessageStream;
use mail_auth_tab::{DkimResult, Limits, MessageAuthenticator};
use tabellarius_crypto::DkimKey;
use tabellarius_identity::DkimSigner;
use tabellarius_smtp::outbound::signatures_of;
use tabellarius_types::dkim::Selector;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{DKIM_SIGNATURES_MAX, SIGNED_HEADER_BYTES_MAX};

use crate::{RECEIVED_AT_UNIX_MS, runtime};

/// The domain of the author.
const DOMAIN: &str = "example.org";
/// The keys of it, by the names they have in the fixtures, which are their
/// selectors.
const KEYS: &[&str] = &["ed25519-pkcs8", "rsa-2048-pkcs8"];

/// The keys that sign.
pub fn signers() -> &'static [DkimSigner] {
    static SIGNERS: OnceLock<Vec<DkimSigner>> = OnceLock::new();
    SIGNERS.get_or_init(|| {
        let keys = include_str!("../../crates/crypto/tests/fixtures/dkim-keys.txt");
        let keys = keys.split("== ").filter_map(|key| key.split_once('\n'));
        let signers = keys.filter(|(name, _)| KEYS.contains(name));
        let signers = signers.map(|(name, file)| DkimSigner {
            selector: Selector::parse(name).expect("a selector"),
            key: DkimKey::from_pem(file.as_bytes()).expect("a key"),
        });
        signers.collect()
    })
}

/// The DNS of the domain: the records of its keys, as it is told to publish them.
struct Published;

impl Resolver for Published {
    fn resolve<'x>(&'x self, name: &'x str, _: RecordType) -> ResolverFuture<'x> {
        let name = name.trim_end_matches('.').to_owned();
        let of_name =
            |signer: &&DkimSigner| name == format!("{}._domainkey.{DOMAIN}", signer.selector);
        let answer = match signers().iter().find(of_name) {
            Some(signer) => Answer::Records {
                records: vec![Record::Txt(signer.key.public_key().record_text().into())],
                expires: None,
            },
            None => Answer::Absent {
                code: ResponseCode::NXDomain,
                negative_ttl: None,
            },
        };
        Box::pin(async { answer })
    }
}

/// `bytes` with CR LF at the end of each line and no other CR or LF, as the
/// queue lets mail leave. Its last line has an end when that of `bytes` has.
pub fn as_lines(bytes: &[u8]) -> Vec<u8> {
    let mut lines = Vec::with_capacity(bytes.len());
    for byte in bytes {
        match byte {
            b'\r' => {}
            b'\n' => lines.extend_from_slice(b"\r\n"),
            _ => lines.push(*byte),
        }
    }
    lines
}

/// Whether each line of the header of `message` belongs to a field. Another one
/// ends the header for some who read it, and the server takes no such mail from
/// who sends through it.
pub fn is_header_of_fields(message: &[u8]) -> bool {
    let lines = message.split(|byte| *byte == b'\n');
    let mut lines = lines.map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let mut header = lines.by_ref().take_while(|line| !line.is_empty());
    let is_field = |line: &[u8]| line.contains(&b':') && !line.starts_with(b":");
    header
        .next()
        .is_some_and(|first| !is_blank(first) && is_field(first))
        && header.all(|line| is_blank(line) || is_field(line))
}

fn is_blank(line: &[u8]) -> bool {
    line.starts_with(b" ") || line.starts_with(b"\t")
}

/// The signatures of `message`, which comes in pieces of `piece` bytes.
pub fn signatures(message: &[u8], piece: usize) -> Vec<String> {
    let domain = DomainName::parse(DOMAIN).expect("a name");
    let signatures = signatures_of(
        message.chunks(piece),
        &domain,
        signers(),
        RECEIVED_AT_UNIX_MS,
    );
    signatures.expect("they sign")
}

/// `message` under its signatures.
pub fn signed(message: &[u8]) -> Vec<u8> {
    [
        signatures(message, message.len().max(1))
            .concat()
            .as_bytes(),
        message,
    ]
    .concat()
}

/// Whether each of the signatures of `message`, from the top, passes; those that
/// cannot be read come before the others.
pub fn passes(message: &[u8]) -> Vec<bool> {
    let limits = Limits {
        spf_lookups: 0,
        spf_void_lookups: 0,
        spf_mx_names: 0,
        spf_ptr_names: 0,
        arc_sets: 0,
        signed_header_bytes: SIGNED_HEADER_BYTES_MAX,
    };
    let now = RECEIVED_AT_UNIX_MS.unsigned_abs() / 1_000;
    let verifier = MessageAuthenticator::new(Arc::new(Published), now, limits);
    let mut stream = MessageStream::new()
        .strict(false)
        .whole_body()
        .max_dkim_signatures(DKIM_SIGNATURES_MAX);
    stream.write(message);
    let read = stream.finish().expect("a header");
    let message = read.message();
    let outputs = runtime().block_on(verifier.verify_dkim(&message));
    let passed = outputs
        .iter()
        .map(|output| output.result() == &DkimResult::Pass);
    passed.collect()
}

/// Signs the message whose lines `bytes` have: a receiver passes the signature of
/// each key, which are the same however the message is cut into pieces. `None` for
/// one the server does not take.
pub fn verified(bytes: &[u8]) -> Option<()> {
    let message = as_lines(bytes);
    if !is_header_of_fields(&message) {
        return None;
    }
    let signed = signatures(&message, message.len());
    assert_eq!(signatures(&message, 1 + bytes.len() % 61), signed);
    // libFuzzer gives no input as long as what is too long to be signed.
    assert_eq!(signed.len(), signers().len());
    let mut sent = [signed.concat().as_bytes(), &message].concat();
    if !sent.ends_with(b"\r\n") {
        // What is sent ends with a line end and the dot.
        sent.extend_from_slice(b"\r\n");
    }
    // That of another may be among them.
    let passed = passes(&sent).into_iter().filter(|passes| *passes).count();
    assert!(passed >= signers().len(), "{passed}");
    Some(())
}
