//! The last step before a message leaves: its DKIM signatures (RFC 6376 and
//! RFC 8463).

use std::collections::{BTreeMap, BTreeSet};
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
use tabellarius_types::clock::milliseconds;
use tabellarius_types::dkim::DkimKeyType;
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    DKIM_ALERTS_MAX, DKIM_SIGNATURE_MAX_BYTES, DKIM_TOLD_AGAIN, DKIM_TOLD_DOMAINS_MAX,
    OUTBOUND_PIECE_BYTES, OUTBOUND_SIGNINGS_MAX, SIGNED_FIELDS_BYTES_MAX,
};
use tokio::sync::{Semaphore, SemaphorePermit};

use super::list::Field;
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
/// for nothing but this module makes one: [`Signer::finish`], and for List mail what
/// takes its place.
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

/// The keys one copy is signed with.
struct KeysInTurn<'s> {
    signers: Arc<[DkimSigner]>,
    /// Held as long as they are.
    _turn: Option<SemaphorePermit<'s>>,
}

/// A text that was read, for every message that has it: its copies are signed
/// without it being read again.
pub struct ReadText<'s> {
    text: Spooled,
    has_utf8_header: bool,
    /// `None` when nobody here vouches for the author.
    covered: Option<Arc<Covered>>,
    /// Held as long as `covered` is.
    _turn: Option<SemaphorePermit<'s>>,
}

impl ReadText<'_> {
    /// The domain of the one mailbox in the one `From` of the text; `None` when
    /// there is not exactly one of each, or nobody here vouches for it. No message
    /// that was submitted has so many fields that it cannot be told.
    pub(super) fn author(&self) -> Option<DomainName> {
        let fields = self.covered.as_ref()?.fields.as_ref()?;
        SignedFields::author_domain(&[fields])
    }
}

/// How the mail of a domain stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Nothing is wrong: every key signs it, or the domain is not hosted.
    Well,
    Lacking {
        effect: UnsignedEffect,
        has_waiting: bool,
    },
}

impl Standing {
    fn of(signing: &DkimSigning) -> Self {
        let (effect, has_waiting) = match signing {
            DkimSigning::NotHosted | DkimSigning::With(_) => return Self::Well,
            DkimSigning::NoKey { has_waiting } => (UnsignedEffect::Leaves, *has_waiting),
            DkimSigning::Partly { has_waiting, .. } => (UnsignedEffect::LacksOne, *has_waiting),
            DkimSigning::NoneOpens { has_waiting } => (UnsignedEffect::Waits, *has_waiting),
        };
        Self::Lacking {
            effect,
            has_waiting,
        }
    }
}

/// What the Administrator was told.
#[derive(Default)]
struct Told {
    /// How each domain stood, and when that was told, UTC Unix milliseconds:
    /// [`DKIM_TOLD_DOMAINS_MAX`] of them at most.
    domains: BTreeMap<DomainName, (Standing, i64)>,
    /// Those with an alert of their own, [`DKIM_ALERTS_MAX`] at most.
    named: BTreeSet<DomainName>,
    /// Whether the others were counted in one more.
    are_others_told: bool,
}

impl Told {
    fn is_recent(&self, domain: &DomainName, standing: Standing, now_unix_ms: i64) -> bool {
        // The clock may have been set back.
        let is_recent = |at: i64| now_unix_ms.abs_diff(at) < again_ms().unsigned_abs();
        let last = self.domains.get(domain);
        last.is_some_and(|(last, at)| *last == standing && is_recent(*at))
    }

    /// Remembers how `domain` stands, if there is room: those that lack
    /// something are kept before the others.
    fn note(&mut self, domain: &DomainName, standing: Standing, now_unix_ms: i64) {
        let is_known = self.domains.contains_key(domain);
        if !is_known && self.domains.len() >= DKIM_TOLD_DOMAINS_MAX {
            self.domains
                .retain(|_, (standing, _)| *standing != Standing::Well);
        }
        if is_known || self.domains.len() < DKIM_TOLD_DOMAINS_MAX {
            self.domains.insert(domain.clone(), (standing, now_unix_ms));
        }
    }

    /// The domains known to lack something.
    fn lacking(&self) -> impl Iterator<Item = &DomainName> {
        let domains = self.domains.iter();
        let lacking = domains.filter(|(_, (standing, _))| *standing != Standing::Well);
        lacking.map(|(domain, _)| domain)
    }

    /// How many of them have no alert of their own.
    fn others(&self) -> usize {
        let others = self.lacking();
        others
            .filter(|domain| !self.named.contains(*domain))
            .count()
    }
}

fn again_ms() -> i64 {
    milliseconds(DKIM_TOLD_AGAIN)
}

/// Signs the mail that leaves with the DKIM keys of its author's domain, and
/// tells the Administrator of the domains that lack a signature.
pub struct Signer {
    keys: Arc<DkimKeys>,
    alerts: Arc<dyn AlertSink>,
    told: Mutex<Told>,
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

    /// The keys `domain` has now, for the signatures of one copy, in a turn of their
    /// own: those that find no place among the open ones stay open as long as they
    /// are used, and no more of them than there are turns. `None` when its mail
    /// leaves without a signature.
    async fn keys_in_turn(
        &self,
        store: &Arc<Store>,
        domain: &DomainName,
    ) -> Result<Option<KeysInTurn<'_>>, ReleaseError> {
        // It is never closed.
        let turn = self.turns.acquire().await.ok();
        let signers = signers_of(self.keys.signing(store, domain).await?)?;
        Ok(signers.map(|signers| KeysInTurn {
            signers,
            _turn: turn,
        }))
    }

    /// Reads `text` of a message from `origin` whole, which no line may end but
    /// with CR LF, once for all the messages of a release that have it.
    pub async fn read(
        &self,
        store: &Arc<Store>,
        text: Spooled,
        origin: OutgoingOrigin,
    ) -> Result<ReadText<'_>, ReleaseError> {
        let is_signed = vouches_for_author(origin);
        let turn = match is_signed {
            // It is never closed.
            true => self.turns.acquire().await.ok(),
            false => None,
        };
        let pool = store.blocking();
        let (has_utf8_header, covered) = read_text(&pool, &text, is_signed).await?;
        Ok(ReadText {
            text,
            has_utf8_header,
            covered: covered.map(Arc::new),
            _turn: turn,
        })
    }

    /// The last step of the release of `message`, whose text becomes `read`:
    /// signs it when the server vouches for its author. How many signatures it
    /// has is told then alone.
    pub async fn finish<'a>(
        &self,
        store: &Arc<Store>,
        mut message: Unsigned<'a>,
        read: &ReadText<'_>,
        now_unix_ms: i64,
    ) -> Result<(Outgoing<'a>, Option<Signatures>), ReleaseError> {
        message.text = read.text.clone();
        message.has_utf8_header |= read.has_utf8_header;
        let Some(covered) = &read.covered else {
            return Ok((Outgoing(message), None));
        };
        let signed = self.sign(store, message, covered, now_unix_ms);
        let (outgoing, signatures) = signed.await?;
        Ok((outgoing, Some(signatures)))
    }

    /// Looks again at `now_unix_ms` at the domains that lacked something, those of
    /// `open`, the alerts that are, among them: after a change of the keys or of
    /// the Hosted domains, and now and then. An alert that holds is raised again,
    /// the others are cleared.
    pub async fn look_again(&self, store: &Arc<Store>, open: &[AlertKey], now_unix_ms: i64) {
        let mut domains: BTreeSet<DomainName> = self.told().lacking().cloned().collect();
        domains.extend(open.iter().filter_map(AlertKey::unsigned_domain));
        let mut found = Vec::new();
        for domain in domains {
            match self.keys.signing(store, &domain).await {
                Ok(signing) => found.push((domain, Standing::of(&signing))),
                Err(error) => {
                    tracing::error!("cannot look at the DKIM keys of a domain again: {error}");
                }
            }
        }
        // Those that are well leave their alerts to others.
        found.sort_by_key(|(_, standing)| *standing != Standing::Well);
        let mut told = self.told();
        for (domain, standing) in found {
            self.say(&mut told, &domain, standing, now_unix_ms);
        }
        let others = AlertKey::domains_unsigned();
        if told.others() == 0 && open.contains(&others) {
            self.alerts.clear(&others);
        }
    }

    fn told(&self) -> std::sync::MutexGuard<'_, Told> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells how the mail of `domain` stands, unless that was told not long ago.
    fn tell(&self, domain: &DomainName, standing: Standing, now_unix_ms: i64) {
        let mut told = self.told();
        if !told.is_recent(domain, standing, now_unix_ms) {
            // While nobody else tells another thing of it: no call blocks.
            self.say(&mut told, domain, standing, now_unix_ms);
        }
    }

    fn say(&self, told: &mut Told, domain: &DomainName, standing: Standing, now_unix_ms: i64) {
        told.note(domain, standing, now_unix_ms);
        let own = AlertKey::domain_unsigned(domain);
        let mut is_unnamed = false;
        match standing {
            Standing::Well => {
                told.named.remove(domain);
                self.alerts.clear(&own);
            }
            Standing::Lacking {
                effect,
                has_waiting,
            } => {
                if told.named.len() < DKIM_ALERTS_MAX {
                    told.named.insert(domain.clone());
                }
                is_unnamed = !told.named.contains(domain);
                if is_unnamed {
                    // An earlier run may have named it.
                    self.alerts.clear(&own);
                } else {
                    self.alerts.raise(Alert::DomainUnsigned {
                        domain: domain.clone(),
                        effect,
                        has_waiting,
                    });
                }
            }
        }
        // This one may not be remembered.
        let others = told.others().max(usize::from(is_unnamed));
        if others > 0 {
            self.alerts
                .raise(Alert::DomainsUnsigned { unnamed: others });
        } else if told.are_others_told {
            self.alerts.clear(&AlertKey::domains_unsigned());
        }
        told.are_others_told = others > 0;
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
        let prepared = self.prepare(store, &message.head, covered, now_unix_ms);
        let Some((to_sign, signers)) = prepared.await? else {
            return Ok((Outgoing(message), Signatures::None));
        };
        let sign = move || to_sign.signatures(&signers, &[]);
        let signatures = store.blocking().run(sign).await??;
        let outgoing = Outgoing::signed(message, &signatures.concat());
        Ok((outgoing, Signatures::of(signatures.len())))
    }

    /// What the signatures cover of a message with `head` above the text that has
    /// `covered`, and the keys the domain of its author has now. `None` when it
    /// leaves without any.
    async fn prepare(
        &self,
        store: &Arc<Store>,
        head: &[u8],
        covered: &Covered,
        now_unix_ms: i64,
    ) -> Result<Option<(ToSign, Arc<[DkimSigner]>)>, ReleaseError> {
        let mut above = SignedFieldsReader::new(SIGNED_FIELDS_BYTES_MAX);
        above.push(head);
        let (Some(above), Some(fields)) = (above.finish(), &covered.fields) else {
            return Ok(None);
        };
        let fields = [&above, fields];
        let Some(domain) = SignedFields::author_domain(&fields) else {
            return Ok(None);
        };
        let signing = self.keys.signing(store, &domain).await?;
        self.tell(&domain, Standing::of(&signing), now_unix_ms);
        let Some(signers) = signers_of(signing)? else {
            return Ok(None);
        };
        let to_sign = ToSign::new(&fields, &covered.body_digest, domain, now_unix_ms);
        Ok(to_sign.map(|to_sign| (to_sign, signers)))
    }

    /// [`Signer::finish`] for a message of which each recipient gets a copy of
    /// their own, with fields above the text that no other copy has:
    /// [`Copies::with`] makes them one at a time.
    pub(super) async fn finish_copies<'a>(
        &self,
        store: &Arc<Store>,
        mut message: Unsigned<'a>,
        read: &ReadText<'_>,
        now_unix_ms: i64,
    ) -> Result<Copies<'a>, ReleaseError> {
        message.text = read.text.clone();
        message.has_utf8_header |= read.has_utf8_header;
        let to_sign = match &read.covered {
            Some(covered) => {
                let prepared = self.prepare(store, &message.head, covered, now_unix_ms);
                prepared.await?.map(|(to_sign, _)| Arc::new(to_sign))
            }
            None => None,
        };
        Ok(Copies { message, to_sign })
    }
}

/// The keys of `signing`, or none when the mail of the domain is not signed.
fn signers_of(signing: DkimSigning) -> Result<Option<Arc<[DkimSigner]>>, ReleaseError> {
    match signing {
        DkimSigning::NotHosted | DkimSigning::NoKey { .. } => Ok(None),
        DkimSigning::NoneOpens { .. } => Err(ReleaseError::DkimKeysUnusable),
        DkimSigning::With(signers) | DkimSigning::Partly { signers, .. } => Ok(Some(signers)),
    }
}

/// A message of which each recipient gets a copy of their own. It was read and
/// hashed once. What is kept for the signatures is as long as the names of the
/// fields they cover, and no copy is.
pub(super) struct Copies<'a> {
    /// As every copy has it.
    message: Unsigned<'a>,
    /// `None` when they leave without a signature.
    to_sign: Option<Arc<ToSign>>,
}

impl<'a> Copies<'a> {
    /// As every copy has it.
    pub(super) fn message(&self) -> &Unsigned<'a> {
        &self.message
    }

    /// The copy with `fields` right above its text, which nothing in the message
    /// has the names of, under each signature. `signer` has the keys of this
    /// moment.
    pub(super) async fn with(
        &self,
        store: &Arc<Store>,
        signer: &Signer,
        fields: [Field; 2],
    ) -> Result<(Outgoing<'a>, Signatures), ReleaseError> {
        let keys = match &self.to_sign {
            Some(to_sign) => signer.keys_in_turn(store, &to_sign.domain).await?,
            None => None,
        };
        let (signatures, fields) = match (&self.to_sign, &keys) {
            (Some(to_sign), Some(keys)) => {
                let (to_sign, signers) = (Arc::clone(to_sign), Arc::clone(&keys.signers));
                let sign = move || Ok((to_sign.signatures(&signers, &fields)?, fields));
                store.blocking().run(sign).await?
            }
            _ => Ok::<_, CryptoError>((Vec::new(), fields)),
        }?;
        drop(keys);
        let common = &self.message;
        let length = |texts: &[String]| texts.iter().map(String::len).sum::<usize>();
        let own: usize = fields
            .iter()
            .map(|(name, value)| name.len() + b":".len() + value.len())
            .sum();
        let mut head = Vec::with_capacity(length(&signatures) + common.head.len() + own);
        for signature in &signatures {
            head.extend_from_slice(signature.as_bytes());
        }
        head.extend_from_slice(&common.head);
        for (name, value) in &fields {
            for part in [name, ":", value] {
                head.extend_from_slice(part.as_bytes());
            }
        }
        let copy = Unsigned {
            recipients: Arc::clone(&common.recipients),
            head,
            text: common.text.clone(),
            ..*common
        };
        Ok((Outgoing(copy), Signatures::of(signatures.len())))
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
    match ToSign::new(&[fields], &covered.body_digest, domain.clone(), now_unix_ms) {
        Some(to_sign) => to_sign.signatures(signers, &[]),
        None => Ok(Vec::new()),
    }
}

/// What every signature of a message covers, but for itself and the fields one
/// copy alone has.
struct ToSign {
    domain: DomainName,
    now_unix_ms: i64,
    /// For the tag `h=`, each with a colon.
    names: String,
    /// The fields, in that order.
    fields: Sha256Hasher,
    /// How many bytes they have in the header.
    written: usize,
    body_digest: [u8; 32],
}

impl ToSign {
    /// `None` when there are too many fields for a signature.
    fn new(
        fields: &[&SignedFields],
        body_digest: &[u8; 32],
        domain: DomainName,
        now_unix_ms: i64,
    ) -> Option<Self> {
        // A header of a few bytes a field has thousands: they are left alone once
        // their names alone are too long.
        let mut names = String::new();
        let mut digest = Sha256Hasher::default();
        SignedFields::each(fields, |name, field| {
            if names.len() <= DKIM_SIGNATURE_MAX_BYTES {
                names.push_str(name);
                names.push(':');
                digest.update(field);
            }
        });
        names.shrink_to_fit();
        (names.len() <= DKIM_SIGNATURE_MAX_BYTES).then(|| Self {
            domain,
            now_unix_ms,
            names,
            fields: digest,
            written: fields.iter().map(|part| part.written_bytes()).sum(),
            body_digest: *body_digest,
        })
    }

    /// The signature of each of `signers`, as a header field with its end, the RSA
    /// one first: some servers look at the first one alone. They cover `own` too,
    /// fields whose names no other field of the message has. Without those that
    /// are too long. None covers another one.
    fn signatures(
        &self,
        signers: &[DkimSigner],
        own: &[Field],
    ) -> Result<Vec<String>, CryptoError> {
        let mut digest = self.fields.clone();
        let mut written = self.written;
        for (name, value) in own {
            digest.update(&relaxed_field(name, value.as_bytes()));
            digest.update(b"\r\n");
            written += name.len() + b":".len() + value.len();
        }
        let names = || {
            let common = self.names.split_terminator(':');
            common.chain(own.iter().map(|(name, _)| *name))
        };
        let body_digest = STANDARD.encode(self.body_digest);
        let mut signers: Vec<&DkimSigner> = signers.iter().collect();
        signers.sort_by_key(|signer| signer.key.key_type() != DkimKeyType::Rsa);
        let mut signatures = Vec::new();
        for signer in signers {
            let mut header = Folded::new();
            header.word("v=1;");
            header.word(&format!("a={};", algorithm(signer.key.key_type())));
            header.word("c=relaxed/relaxed;");
            header.word(&format!("d={};", self.domain));
            header.word(&format!("s={};", signer.selector));
            header.word(&format!("t={};", self.now_unix_ms.div_euclid(1_000)));
            let mut names = names().peekable();
            let mut lead = Some("h=");
            while let Some(name) = names.next() {
                let end = if names.peek().is_none() { ";" } else { ":" };
                match lead.take() {
                    Some(lead) => header.word(&format!("{lead}{name}{end}")),
                    None => header.more(&format!("{name}{end}")),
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
