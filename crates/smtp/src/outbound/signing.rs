//! The last step before a message leaves: its DKIM signatures (RFC 6376 and
//! RFC 8463).

use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_crypto::{CryptoError, Sha256Hasher};
use tabellarius_delivery::OutgoingOrigin;
use tabellarius_identity::{DkimKeys, DkimSigner, DkimSigning};
use tabellarius_mime::{RelaxedBody, SignedFields, SignedFieldsReader, relaxed_field};
use tabellarius_queue::Source;
use tabellarius_store::{Blocking, Spooled, Store};
use tabellarius_types::alert::{Alert, AlertKey, AlertSink, UnsignedEffect};
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    DKIM_SIGNATURE_MAX_BYTES, DKIM_TOLD_DOMAINS_MAX, OUTBOUND_PIECE_BYTES, OUTBOUND_SIGNINGS_MAX,
    SIGNED_FIELDS_BYTES_MAX,
};
use tokio::sync::Semaphore;

use super::release::{ReleaseError, Seen, Unsigned};

#[cfg(test)]
mod tests;

const SIGNATURE: &str = "DKIM-Signature";

/// The longest line of a signature (RFC 5322, section 2.1.1). A domain or a
/// selector alone may be longer, and cannot be folded.
const LINE_MAX: usize = 78;

/// Whether the server vouches for the `From` of a message of `origin`, and so
/// signs it: what it wrote itself, or checked. What it passes on for others has
/// the `From` a stranger chose, which a signature would prove.
///
/// ```
/// use tabellarius_delivery::OutgoingOrigin;
/// use tabellarius_smtp::outbound::vouches_for_author;
///
/// assert!(vouches_for_author(OutgoingOrigin::IdentitySubmission));
/// assert!(!vouches_for_author(OutgoingOrigin::AliasForward));
/// ```
pub const fn vouches_for_author(origin: OutgoingOrigin) -> bool {
    match origin {
        OutgoingOrigin::UserSubmission
        | OutgoingOrigin::IdentitySubmission
        | OutgoingOrigin::VacationReply
        | OutgoingOrigin::SystemMail
        | OutgoingOrigin::UnsubscribeRequest => true,
        OutgoingOrigin::SieveRedirect
        | OutgoingOrigin::UserForwarding
        | OutgoingOrigin::AliasForward => false,
    }
}

/// The origin of the messages of `source`.
pub(super) const fn origin_of(source: &Source) -> OutgoingOrigin {
    match source {
        Source::Identity(_) => OutgoingOrigin::IdentitySubmission,
    }
}

/// How many signatures a message leaves with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signatures {
    /// One of a key of each type.
    Both,
    /// One.
    One,
    /// None.
    None,
}

impl Signatures {
    /// Every one of them.
    pub const ALL: &[Self] = &[Self::Both, Self::One, Self::None];

    fn of(count: usize) -> Self {
        match count {
            0 => Self::None,
            _ if count < DkimKeyType::ALL.len() => Self::One,
            _ => Self::Both,
        }
    }
}

/// A message as it leaves, its signatures on top. Nothing changes it any more,
/// for nothing but the signing makes one.
#[derive(Clone, Debug)]
pub struct Outgoing<'a>(Unsigned<'a>);

/// To read it, never to change it.
impl<'a> Deref for Outgoing<'a> {
    type Target = Unsigned<'a>;

    fn deref(&self) -> &Unsigned<'a> {
        &self.0
    }
}

impl<'a> Outgoing<'a> {
    /// `message` as it is: one nobody here vouches for, or that cannot be signed.
    pub fn unsigned(message: Unsigned<'a>) -> Self {
        Self(message)
    }

    fn signed(mut message: Unsigned<'a>, signatures: &str) -> Self {
        message.head.splice(..0, signatures.bytes());
        Self(message)
    }
}

/// What the signatures cover of a text, which was read once for all of them, and
/// for all the messages that have it.
struct Covered {
    /// `None` when they are too many bytes.
    fields: Option<SignedFields>,
    body_digest: [u8; 32],
}

/// A text that is read: looked at, and what a signature covers taken from it.
struct Reading {
    seen: Seen,
    covered: Option<CoveredSoFar>,
}

struct CoveredSoFar {
    fields: SignedFieldsReader,
    body: RelaxedBody,
    digest: Sha256Hasher,
}

impl Default for CoveredSoFar {
    fn default() -> Self {
        Self {
            fields: SignedFieldsReader::new(SIGNED_FIELDS_BYTES_MAX),
            body: RelaxedBody::default(),
            digest: Sha256Hasher::default(),
        }
    }
}

impl CoveredSoFar {
    fn push(&mut self, piece: &[u8]) {
        let of_body = self.fields.push(piece);
        let digest = &mut self.digest;
        self.body.push(of_body, |bytes| digest.update(bytes));
    }

    fn end(mut self) -> Covered {
        self.digest.update(self.body.end());
        Covered {
            fields: self.fields.finish(),
            body_digest: self.digest.finish(),
        }
    }
}

/// Reads `text` whole on `pool`: each of its lines ends with CR LF. Returns
/// whether a header of it has a byte past ASCII, and what signatures cover of it
/// when `is_signed`.
async fn read_text(
    pool: &Blocking,
    text: &Spooled,
    is_signed: bool,
) -> Result<(bool, Option<Covered>), ReleaseError> {
    let mut reading = Reading {
        seen: Seen::default(),
        covered: is_signed.then(CoveredSoFar::default),
    };
    let mut reader = text.reader();
    loop {
        let (rest, piece, ()) = reader.piece(OUTBOUND_PIECE_BYTES, ()).await?;
        if piece.is_empty() {
            break;
        }
        reader = rest;
        let read = move || {
            reading.seen.push(&piece)?;
            if let Some(covered) = &mut reading.covered {
                covered.push(&piece);
            }
            Ok::<_, ReleaseError>(reading)
        };
        reading = pool.run(read).await??;
    }
    let has_utf8_header = reading.seen.end()?;
    Ok((has_utf8_header, reading.covered.map(CoveredSoFar::end)))
}

/// How the mail of a domain stands, as the Administrator was last told.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Told {
    /// Nothing is wrong: it is signed, or the domain is not hosted.
    Well,
    Unsigned {
        effect: UnsignedEffect,
        has_waiting: bool,
    },
}

/// Signs the mail that leaves with the DKIM keys of its author's domain, and
/// tells the Administrator of the domains no key signs for.
pub struct Signer {
    keys: Arc<DkimKeys>,
    alerts: Arc<dyn AlertSink>,
    told: Mutex<BTreeMap<DomainName, Told>>,
    turns: Semaphore,
}

impl Signer {
    /// Signs with `keys`, and tells `alerts`.
    pub fn new(keys: Arc<DkimKeys>, alerts: Arc<dyn AlertSink>) -> Self {
        Self {
            keys,
            alerts,
            told: Mutex::default(),
            turns: Semaphore::new(OUTBOUND_SIGNINGS_MAX),
        }
    }

    /// The last step of the release of `message` from `origin`: reads its text
    /// whole, which no line may end but with CR LF, and signs it when the server
    /// vouches for its author. How many signatures it has is told then alone.
    pub(super) async fn finish<'a>(
        &self,
        store: &Arc<Store>,
        mut message: Unsigned<'a>,
        origin: OutgoingOrigin,
        now_unix_ms: i64,
    ) -> Result<(Outgoing<'a>, Option<Signatures>), ReleaseError> {
        let is_signed = vouches_for_author(origin);
        let _turn = match is_signed {
            // It is never closed.
            true => self.turns.acquire().await.ok(),
            false => None,
        };
        let pool = store.blocking();
        let (has_utf8_header, covered) = read_text(&pool, &message.text, is_signed).await?;
        message.has_utf8_header |= has_utf8_header;
        let Some(covered) = covered else {
            return Ok((Outgoing::unsigned(message), None));
        };
        let covered = Arc::new(covered);
        let signed = self.sign(store, message, &covered, now_unix_ms);
        let (outgoing, signatures) = signed.await?;
        Ok((outgoing, Some(signatures)))
    }

    /// Looks again at the domains of `open`, the alerts that are: after a change
    /// of the keys or of the Hosted domains, and now and then. An alert that
    /// holds is raised again, the others are cleared.
    pub async fn look_again(&self, store: &Arc<Store>, open: &[AlertKey]) {
        self.told().clear();
        for domain in open.iter().filter_map(AlertKey::unsigned_domain) {
            match self.keys.signing(store, &domain).await {
                Ok(signing) => self.tell(&domain, &signing),
                Err(error) => {
                    tracing::error!("cannot look at the DKIM keys of a domain again: {error}");
                }
            }
        }
    }

    fn told(&self) -> std::sync::MutexGuard<'_, BTreeMap<DomainName, Told>> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells how the mail of `domain` stands, unless that was told.
    fn tell(&self, domain: &DomainName, signing: &DkimSigning) {
        let unsigned = |effect, &has_waiting: &bool| Told::Unsigned {
            effect,
            has_waiting,
        };
        let now = match signing {
            DkimSigning::NotHosted | DkimSigning::With(_) => Told::Well,
            DkimSigning::NoKey { has_waiting } => unsigned(UnsignedEffect::Leaves, has_waiting),
            DkimSigning::NoneOpens { has_waiting } => unsigned(UnsignedEffect::Waits, has_waiting),
        };
        let mut told = self.told();
        if told.get(domain) == Some(&now) {
            return;
        }
        if told.len() >= DKIM_TOLD_DOMAINS_MAX {
            told.clear();
        }
        told.insert(domain.clone(), now);
        // While nobody else tells another thing of it: neither call blocks.
        match now {
            Told::Well => self.alerts.clear(&AlertKey::domain_unsigned(domain)),
            Told::Unsigned {
                effect,
                has_waiting,
            } => self.alerts.raise(Alert::DomainUnsigned {
                domain: domain.clone(),
                effect,
                has_waiting,
            }),
        }
    }

    /// Signs `message`, whose text has `covered`, at `now_unix_ms` with the keys
    /// the domain of its author has now.
    async fn sign<'a>(
        &self,
        store: &Arc<Store>,
        message: Unsigned<'a>,
        covered: &Arc<Covered>,
        now_unix_ms: i64,
    ) -> Result<(Outgoing<'a>, Signatures), ReleaseError> {
        let mut above = SignedFieldsReader::new(SIGNED_FIELDS_BYTES_MAX);
        above.push(&message.head);
        let (Some(above), Some(fields)) = (above.finish(), &covered.fields) else {
            return Ok((Outgoing::unsigned(message), Signatures::None));
        };
        let Some(domain) = SignedFields::author_domain(&[&above, fields]) else {
            return Ok((Outgoing::unsigned(message), Signatures::None));
        };
        let signing = self.keys.signing(store, &domain).await?;
        self.tell(&domain, &signing);
        let signers = match signing {
            DkimSigning::NotHosted | DkimSigning::NoKey { .. } => {
                return Ok((Outgoing::unsigned(message), Signatures::None));
            }
            DkimSigning::NoneOpens { .. } => return Err(ReleaseError::DkimKeysUnusable),
            DkimSigning::With(signers) => signers,
        };
        let covered = Arc::clone(covered);
        let sign = move || {
            let fields: Vec<&SignedFields> = [&above].into_iter().chain(&covered.fields).collect();
            signatures(
                &fields,
                &covered.body_digest,
                &domain,
                &signers,
                now_unix_ms,
            )
        };
        let signatures = store.blocking().run(sign).await??;
        let outgoing = Outgoing::signed(message, &signatures.concat());
        Ok((outgoing, Signatures::of(signatures.len())))
    }
}

/// The signatures of `signers` for `domain` on a message that comes in `pieces`,
/// whose lines end with CR LF: what [`Delivery`](super::Delivery) puts on top of
/// one that leaves at `now_unix_ms`. None when it is too large to be signed.
pub fn signatures_of<'p>(
    pieces: impl IntoIterator<Item = &'p [u8]>,
    domain: &DomainName,
    signers: &[DkimSigner],
    now_unix_ms: i64,
) -> Result<Vec<String>, CryptoError> {
    let mut covered = CoveredSoFar::default();
    for piece in pieces {
        covered.push(piece);
    }
    let covered = covered.end();
    let Some(fields) = &covered.fields else {
        return Ok(Vec::new());
    };
    signatures(
        &[fields],
        &covered.body_digest,
        domain,
        signers,
        now_unix_ms,
    )
}

/// The signature of each of `signers` for `domain`, as a header field with its
/// end, the RSA one first: some servers look at the first one alone. Without
/// those that are too long. None covers another one.
fn signatures(
    fields: &[&SignedFields],
    body_digest: &[u8; 32],
    domain: &DomainName,
    signers: &[DkimSigner],
    now_unix_ms: i64,
) -> Result<Vec<String>, CryptoError> {
    let mut names = Vec::new();
    let mut digest = Sha256Hasher::default();
    SignedFields::each(fields, |name, field| {
        names.push(name);
        digest.update(field);
    });
    let written: usize = fields.iter().map(|part| part.written_bytes()).sum();
    let body_digest = STANDARD.encode(body_digest);
    let mut signers: Vec<&DkimSigner> = signers.iter().collect();
    signers.sort_by_key(|signer| signer.key.key_type() != DkimKeyType::Rsa);
    let mut signatures = Vec::new();
    for signer in signers {
        let mut header = Folded::new();
        header.word("v=1;");
        header.word(&format!("a={};", algorithm(signer.key.key_type())));
        header.word("c=relaxed/relaxed;");
        header.word(&format!("d={domain};"));
        header.word(&format!("s={};", signer.selector));
        header.word(&format!("t={};", now_unix_ms.div_euclid(1_000)));
        for (at, name) in names.iter().enumerate() {
            let end = if at + 1 == names.len() { ';' } else { ':' };
            match at {
                0 => header.word(&format!("h={name}{end}")),
                _ => header.more(&format!("{name}{end}")),
            }
        }
        header.word(&format!("bh={body_digest};"));
        header.word("b=");
        let mut digest = digest.clone();
        digest.update(&relaxed_field(SIGNATURE, header.value()));
        header.text(&STANDARD.encode(signer.key.sign_digest(&digest.finish())?));
        let header = header.end();
        if header.len() <= DKIM_SIGNATURE_MAX_BYTES
            && written + header.len() <= SIGNED_FIELDS_BYTES_MAX
        {
            signatures.push(header);
        }
    }
    Ok(signatures)
}

/// The name of the algorithm `key_type` signs with, for the tag `a=`.
const fn algorithm(key_type: DkimKeyType) -> &'static str {
    match key_type {
        DkimKeyType::Ed25519 => "ed25519-sha256",
        DkimKeyType::Rsa => "rsa-sha256",
    }
}

/// A signature that is written, folded where a tag allows it.
struct Folded {
    header: String,
    line: usize,
}

impl Folded {
    fn new() -> Self {
        let header = format!("{SIGNATURE}:");
        let line = header.len();
        Self { header, line }
    }

    fn push(&mut self, text: &str) {
        self.header.push_str(text);
        self.line += text.len();
    }

    fn fold(&mut self) {
        self.header.push_str("\r\n\t");
        self.line = 1;
    }

    /// Adds `word` behind a space or a fold.
    fn word(&mut self, word: &str) {
        if self.line + 1 + word.len() > LINE_MAX {
            self.fold();
        } else {
            self.push(" ");
        }
        self.push(word);
    }

    /// Adds `more` to the last word, behind a fold if need be.
    fn more(&mut self, more: &str) {
        if self.line + more.len() > LINE_MAX {
            self.fold();
        }
        self.push(more);
    }

    /// Adds `text`, in base64, which may be folded anywhere.
    fn text(&mut self, mut text: &str) {
        while !text.is_empty() {
            if self.line >= LINE_MAX {
                self.fold();
            }
            let (now, rest) = text.split_at(text.len().min(LINE_MAX - self.line));
            self.push(now);
            text = rest;
        }
    }

    /// What stands behind the name of the field.
    fn value(&self) -> &[u8] {
        &self.header.as_bytes()[SIGNATURE.len() + b":".len()..]
    }

    fn end(mut self) -> String {
        self.header.push_str("\r\n");
        self.header
    }
}
