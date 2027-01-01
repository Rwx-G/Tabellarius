//! The one DNS resolver of the server (layer L2, AD-29): every name is
//! looked up through [`Dns`], which asks the nameservers of the host and
//! validates DNSSEC in process.
//!
//! An [`Answer`] says whether it was authenticated. `Secure` rests on the
//! signatures from the trust anchor down to the records, on the clock of the
//! host, which decides whether a signature is current, and on nothing the
//! nameservers say about validation: their `AD` bit is not read.
//!
//! An answer reached through aliases is as authenticated as its weakest step
//! (`inquiry`), and so is an absence. A proof of absence that rests on an
//! NSEC3 record with opt-out leaves room for an unsigned name, so it is
//! `Insecure`. So is the answer of a wildcard with such a proof; without any
//! proof that no closer name exists it is `Bogus`.
//!
//! # Before an answer is `Bogus`
//!
//! A signature that does not hold and a key that did not arrive look the same
//! to `hickory-resolver`. So the zones between the name and the trust anchor
//! are asked for their keys one by one: when one gives no answer, the lookup
//! is `Unavailable`. When all do, the question is asked once more with empty
//! caches, and only then is the answer `Bogus`. One lookup asks a bounded
//! number of questions for this
//! ([`DNS_QUESTIONS_PER_LOOKUP_MAX`](tabellarius_types::limits::DNS_QUESTIONS_PER_LOOKUP_MAX)),
//! past which it is `Unavailable`, and the verdict is remembered for
//! [`DNS_BOGUS_REMEMBERED`](tabellarius_types::limits::DNS_BOGUS_REMEMBERED).
//!
//! # Whether validation works
//!
//! A host whose nameservers drop DNSSEC records validates nothing.
//! [`Dns::watch`] finds out: it asks about the apex of the zone of the trust
//! anchor, the root zone in production, and needs one record and one absence
//! there, both `Secure`. Until it got them, and once a later check and the one
//! made right after it do not, validation is unavailable: names are resolved
//! without it, no answer is `Secure`, and one alert says that DANE is
//! disabled. Mail still flows to a domain whose signatures the nameservers
//! hide, as it would without DNSSEC.
//!
//! Each check reads the `resolv.conf` of the host again, so a host that
//! gets its nameservers after the server started needs no restart. Its
//! `search` and `domain` lines are not used, since only complete names are
//! looked up, and a line that cannot be used is logged and left out.
//!
//! # The memory of the caches
//!
//! `hickory-resolver` does not say what its caches hold, so it is counted
//! from what was asked: every question, answered or not, for a flat charge
//! taken before it is asked, then its records, and the keys of the zones that
//! signed them. Once the count passes
//! [`DNS_CACHE_BYTES`](tabellarius_types::limits::DNS_CACHE_BYTES), a
//! resolver with empty caches takes over. `tests/memory.rs` compares the
//! count with the memory of the process. It leaves out:
//!
//! - a replaced resolver, until the lookups that still use it end;
//! - the resolvers with empty caches that a check, or an answer about to be
//!   `Bogus`, uses and drops;
//! - those of [`OwnCaches`] and of a self-test, which have a budget of their own;
//! - the connections to the nameservers and what is being received on them;
//! - the proofs that a zone is unsigned, and the keys that did not come again
//!   within
//!   [`DNS_KEY_COUNT_DEADLINE`](tabellarius_types::limits::DNS_KEY_COUNT_DEADLINE),
//!   beyond the flat charge of the question.
//!
//! One answer has a bound too, for its owner chooses what it says (`short`): past
//! [`DNS_ANSWER_MAX_BYTES`](tabellarius_types::limits::DNS_ANSWER_MAX_BYTES) or
//! [`DNS_ANSWER_RECORDS_MAX`](tabellarius_types::limits::DNS_ANSWER_RECORDS_MAX),
//! the lookup is `Unavailable`.
//!
//! What blocklists answer has caches and a budget of its own
//! ([`DNS_LISTS_CACHE_BYTES`](tabellarius_types::limits::DNS_LISTS_CACHE_BYTES)):
//! the author of a message chooses the domains that are asked about. A name a list
//! does not hold is remembered apart, for the time its zone gives, within a bound
//! for each list. A self-test begins with empty caches and drops them.
//!
//! # SPF, DKIM, DMARC and ARC
//!
//! `mail-auth` asks through [`Dns`] as well, which is its `Resolver`. What is
//! `Bogus` or `Unavailable` is an answer it did not have, and gives a
//! `temperror`.
//!
//! # DANE
//!
//! [`Dns::dane`] says whether a host has TLSA records that count, and which
//! (`dane`). They count from a `Secure` answer alone, so while validation is
//! unavailable DANE applies to no host. A lookup that fails is neither: it is
//! an error, or whoever blocks an answer would turn DANE off.
//!
//! # The nameservers of a zone
//!
//! [`Dns::published_text`] asks each authoritative nameserver of a zone by
//! itself, through resolvers without a cache that last one question. It tells
//! what a server has, and nothing about whether that is true.
//! [`Dns::published_dkim_record`] asks them whether they have the record of a
//! DKIM key, which a signature made with it shows, and not the text.
//!
//! # The reputation services
//!
//! [`Dns::reputation`] asks one of the catalog, and [`Dns::test_reputation`]
//! finds out whether it answers this host. A service that has a key takes it
//! in the name of the lookup, so the key reaches the nameservers of the host,
//! the caches here, which are in memory alone, and the events of
//! `hickory-resolver`, which whoever writes them out has to scrub. It reaches
//! nothing this crate returns, raises or logs: what a list answers has no
//! room for a name.
//!
//! # Limits
//!
//! - Behind nameservers that validate themselves, a name whose signatures
//!   are broken is `Unavailable` rather than `Bogus`: they answer SERVFAIL,
//!   which says no more. Neither is ever used.
//! - An absence proven by NSEC3 records with more iterations than
//!   `hickory-resolver` accepts is `Insecure`, and one in a signed zone below
//!   a parent with such records as well.
//! - The target of a DNAME record written with uppercase letters does not
//!   pass the check of its signature: the names under it are `Bogus`.
//! - So is a name whose alias comes from a wildcard one label above it, in a zone
//!   with NSEC records, when its target is unsigned or absent.

#![forbid(unsafe_code)]

mod addresses;
mod answer;
mod authoritative;
mod blocklist;
mod cache;
mod dane;
mod inquiry;
mod mail_auth;
mod reputation;
mod resolver;
mod service;
mod short;

pub use addresses::{HostAddresses, LookupError};
pub use answer::{Absence, Answer, Found};
pub use authoritative::{DkimRecordFound, PublishedText, ServerSays, ServerText};
pub use blocklist::{Blocklist, BlocklistAnswer, TestResult, Unusable, self_test};
pub use dane::{Dane, TlsaRecords, Undecided};
pub use hickory_resolver::proto::rr::{RData, RecordType, rdata};
pub use reputation::{Question, reversed};
pub use resolver::{TrustAnchor, TrustAnchorError};
pub use service::{Dns, OwnCaches, Settings, Status, Validation};
/// What the record of a DKIM key is recognized by ([`Dns::published_dkim_record`]).
pub use tabellarius_crypto::DkimProbe;
/// What a file is asked about by ([`Question::File`]).
pub use tabellarius_crypto::{FileDigest, FileHasher};
