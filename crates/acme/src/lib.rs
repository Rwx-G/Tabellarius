//! Certificates for the names of the server (layer L2, AD-16): one per
//! group of the host set, from a certification authority that speaks ACME
//! (RFC 8555), kept in `global.db` and put in use through `tls`.
//!
//! # Groups
//!
//! The names of the server share a certificate, and so do those of each
//! Hosted domain; a group with more names than
//! [`CERTIFICATE_NAMES_MAX`](tabellarius_types::limits::CERTIFICATE_NAMES_MAX)
//! is split. A name without an address in the DNS is left out of the
//! certificate, and so is one the certification authority refuses: the
//! others, the mail host first among them, never wait for it. It is tried
//! again later, and the certificate replaced once it is ready.
//!
//! A certification authority does not always say which name it refuses. The
//! names its answer holds are then the ones left out; when it holds none, an
//! attempt looks for them by halves, in no more than
//! [`ACME_SEARCH_ORDERS_MAX`](tabellarius_types::limits::ACME_SEARCH_ORDERS_MAX)
//! orders, among those it may go without.
//!
//! A replacement is for a name more, for another certification authority
//! than the one the certificate in use came from, or for a certificate that
//! is due for renewal. One that would lose a name the server still has is
//! held back, unless it brings the mail host. A name is given up early only
//! when the DNS says that it has no address, when it is not the mail host,
//! and when the certificate in use is
//! [`ACME_NAME_LOSS_INTERVAL`](tabellarius_types::limits::ACME_NAME_LOSS_INTERVAL)
//! old: names that come and go would otherwise order certificates without
//! end.
//!
//! # Renewal
//!
//! A certificate is due when a third of its own lifetime is left. A name that
//! the certification authority refuses, or that the DNS does not answer
//! about, does not keep the others from being renewed: once half of the time
//! from then to the expiry is over, the renewal goes without it, and once
//! three quarters are, without the mail host if that is the name. The
//! certificate that had the name is then kept beside the new one, in a table
//! of its own, and serves it until it expires. An authority that refuses
//! every order, or cannot be reached, lets them all expire, with an alert.
//!
//! The dates are those of the certificate, on the clock of the server, and
//! each handshake looks at them: an expired certificate is not served, but
//! that of the mail host on SMTP, and its group has none. One that comes expired is refused. One that begins
//! more than
//! [`CERTIFICATE_CLOCK_TOLERANCE`](tabellarius_types::limits::CERTIFICATE_CLOCK_TOLERANCE)
//! later is stored and used from then on, the one before it until then.
//!
//! A clock that is ahead does not order certificates without end. One that
//! comes due already is renewed halfway to its expiry, and one that was valid
//! long before it came spreads the others that look due, over a restart too.
//! No date alone deletes a certificate: it goes, with its key, once others
//! have its names or the server has them no more.
//!
//! An alert is open for the names that a certificate alone serves when it
//! expires within
//! [`CERTIFICATE_EXPIRY_ALERT`](tabellarius_types::limits::CERTIFICATE_EXPIRY_ALERT)
//! and an attempt to renew it failed, or none can be made. It stays open
//! after the expiry, until another certificate has them, and its text is that
//! of the last attempt. What is open is compared with what should be at each
//! pass, so an alert outlives a restart and goes with its names.
//!
//! # DNS-01
//!
//! The names of the setting `acme.dns_names` are verified through a TXT
//! record that a person publishes, and no other name ever is. Such an order
//! is committed with its records before they are shown, and waits beside the
//! job, which makes the other orders meanwhile: every authoritative
//! nameserver is asked by itself, and the certification authority is told
//! once each of them has the record. They are asked less often as the order
//! ages. When the order ends before that, another one is made, with another
//! value. So it is, unless the authority uses its authorizations again, when
//! a name is added to the group meanwhile or when the server stops between
//! the request for the certificate and its answer. The renewal of such a
//! certificate begins
//! [`ACME_DNS_RENEWAL_LEAD`](tabellarius_types::limits::ACME_DNS_RENEWAL_LEAD)
//! before its expiry at the latest, unless that is more than two thirds of
//! its lifetime, with an alert that names the record. Should another name of
//! the group not be ready then, the order is held back for half of that time,
//! as any renewal is: the person who publishes has the other half.
//!
//! # The job
//!
//! [`Issuance::run`] makes one order at a time. What failed is tried again
//! after a wait that doubles, kept for each group and for each name, and no
//! shorter than a `Retry-After`, which no date shortens. An answer about none
//! of them in particular makes them all wait. A change of the contact or of
//! the certification authority tries at once.
//!
//! An attempt is committed before it is made, then with its outcome. After a
//! start, a group whose last one did not end well waits
//! [`ACME_RETRY_MIN`](tabellarius_types::limits::ACME_RETRY_MIN) from it at
//! least, so a server that stops again and again does not order each time;
//! the doubling starts over.
//!
//! A certificate is put in use as soon as it is issued, then committed with
//! its chain and its key in one op; when the store refuses that op, it alone
//! is tried again. An order whose certificate was requested is asked for its
//! certificate again rather than made again, for as long as the process
//! lives; one cut by a stop is made again from its start.
//!
//! # The certification authority
//!
//! None is contacted while the setting of the contact is empty. The key of
//! the account is committed before the account is made with it, and the
//! account is then found by its key, so a certification authority sees one
//! account however often the server stops. Its URLs must be of HTTPS, its
//! host is resolved by the lookup the binary injects, through `dns`, and its
//! redirections are refused. What it sends is bounded in size and in time,
//! as is the whole of an attempt, and a panic in an attempt is a failed one.
//!
//! A message of the certification authority is shown and logged without the
//! contact and without the answer to a challenge, both of which it may
//! repeat.

#![forbid(unsafe_code)]

mod client;
mod dns01;
mod groups;
mod http01;
mod job;
mod ops;
mod order;
mod renewal;
mod retry;
mod settings;
mod status;
mod stored;

#[cfg(test)]
mod tests;

pub use client::{Lookup, LookupError, addresses_through};
pub use dns01::{Published, published_through};
pub use groups::{InvalidPosition, Position};
pub use http01::{HttpAnswer, HttpChallenges};
pub use job::{Environment, Issuance, OpenAlerts};
pub use ops::{
    AcmeError, AcmeFamily, AcmeOp, AttemptOutcome, DnsRecord, RemoveAccount, RemoveAttempt,
    RemoveCertificate, RemoveKeptCertificate, RemoveOrder, StoreAccount, StoreAttempt,
    StoreCertificate, StoreOrder,
};
pub use order::Challenge;
pub use retry::retry_after;
pub use settings::{
    DEFAULT_DIRECTORY, DEFAULT_KEY_TYPE, Settings, SettingsSource, allows_contact,
    allows_directory, allows_dns_names, allows_key_type, describe_contact, describe_directory,
    describe_dns_names, describe_key_type,
};
pub use status::{Attempt, AwaitedRecord, CertificateStatus, GroupStatus, LeftOut, State, Status};
