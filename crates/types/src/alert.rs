//! Alerts raised by crates that have no edge to `alert` (AD-2, AD-32): the
//! binary injects an [`AlertSink`], which records each [`Alert`] as an op of
//! the `alert` crate. A crate raises through the sink and never learns how
//! the alert travels.
//!
//! An alert says that a condition holds. Its [`AlertKey`] names the
//! condition: raising an alert whose key is open already opens no other, so
//! a crate raises at every check that finds the condition and clears the key
//! at every check that does not. At most the text of the open one follows
//! ([`Alert::text_follows`]).
//!
//! ```
//! use tabellarius_types::alert::{Alert, AlertKey, AlertSink, RecordingAlerts};
//!
//! let sink = RecordingAlerts::default();
//! let growth = Alert::OpLogGrowthWithoutSnapshot {
//!     database: "global.db".to_owned(),
//!     entries: 12,
//!     threshold: 10,
//! };
//! assert_eq!(growth.key(), AlertKey::op_log_growth("global.db"));
//! sink.raise(growth);
//! sink.clear(&AlertKey::op_log_growth("queue.db"));
//! assert_eq!(sink.raised().len(), 1);
//! assert_eq!(sink.cleared(), [AlertKey::op_log_growth("queue.db")]);
//! ```

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::{Mutex, PoisonError};

use crate::egress::reputation::Asked;
use crate::host::DomainName;
use crate::id::SendingIdentityId;
use crate::intent::IntentKind;
use crate::limits::{INBOUND_OPEN_RECORDS_MAX, POLICY_FAILURE_ALERT_SPAN};
use crate::utc::Utc;

/// An event a crate reports to the Administrator. Later stories add the
/// events of their crates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    /// A database's op log holds more entries than the threshold above its
    /// latest verified backup snapshot (all of them when no snapshot was
    /// verified), so retention cannot truncate it (AD-5 Retention).
    OpLogGrowthWithoutSnapshot {
        /// The database, as its path relative to the data directory.
        database: String,
        /// The entries above the snapshot position.
        entries: u64,
        /// The threshold they passed.
        threshold: u64,
    },
    /// A durable consumer is more entries behind a source database's op log
    /// than the threshold, in one of the databases it writes to (AD-11).
    ConsumerLagging {
        /// The consumer's registered id.
        consumer: String,
        /// The database whose op log it reads.
        source: String,
        /// The database holding the watermark that lags.
        target: String,
        /// The entries of the source's op log above that watermark.
        entries_behind: u64,
        /// The threshold they passed.
        threshold: u64,
    },
    /// A cross-store flow that could not be completed yet (AD-27), at the
    /// start or since.
    IntentLeftOpen {
        /// The kind of the intent.
        kind: IntentKind,
        /// Its id.
        id: String,
        /// Why it stays open, at the last run.
        reason: String,
    },
    /// The start or the maintenance left more flows open than it names one by
    /// one.
    IntentsLeftOpen {
        /// How many it did not name.
        unnamed: u64,
    },
    /// More messages for several accounts wait for longer than they should than
    /// are named one by one, each with an [`Alert::IntentLeftOpen`].
    InboundRecordsWait {
        /// How many are not named.
        unnamed: u64,
    },
    /// The messages for several accounts that wait cannot be read, so no
    /// account gets its copy but of those that just came.
    InboundRecordsUnread {
        /// Since when, UTC Unix milliseconds.
        since_unix_ms: i64,
    },
    /// As many messages for several accounts wait for one of them as may
    /// ([`INBOUND_OPEN_RECORDS_MAX`]), so whoever sends another one is told to
    /// come back later. Mail for one account is taken as ever.
    InboundRecordsFull,
    /// DNSSEC validation is not proven to work, so no DNS answer counts as
    /// authenticated and DANE is disabled (AD-29).
    DnsValidationUnavailable {
        /// What the self-check found when it raised the alert; the condition
        /// may last for another reason.
        reason: String,
    },
    /// A blocklist answered with a code that is no listing, so its answer says
    /// nothing about what was looked up (AD-29).
    UnusableBlocklistCode {
        /// The name of the list, never that of a zone that holds a key.
        list: String,
        /// The code.
        code: Ipv4Addr,
        /// What the code means, when the list documents it as a refusal.
        refusal: Option<&'static str>,
    },
    /// A reputation service failed its self-test about one kind of thing, so
    /// it is not asked about that (AD-29).
    ReputationTestFailed {
        /// Its name.
        service: &'static str,
        /// What it was tested about.
        asked: Asked,
        /// What the test found.
        reason: String,
    },
    /// A certificate expires soon, and its renewal does not succeed (AD-16).
    CertificateExpiring {
        /// Its group, by its name in the list of certificates.
        group: String,
        /// Its names.
        names: Vec<String>,
        /// When it expires, UTC Unix milliseconds.
        not_after_unix_ms: i64,
        /// Whether it expired already.
        expired: bool,
        /// What the last attempt at another one, or the wait before it, says.
        /// Whoever raises it leaves out what is not to be shown.
        reason: String,
    },
    /// The renewal of a certificate waits for DNS records only a person can
    /// publish (AD-16).
    DnsRecordAwaited {
        /// Its group, by its name in the list of certificates.
        group: String,
        /// The records, each as the line of a zone file. None once the
        /// certification authority ended their order: they are of no use, and
        /// another order asks for others.
        records: Vec<String>,
        /// When the certificate in use expires, UTC Unix milliseconds.
        not_after_unix_ms: i64,
        /// Whether it expired already.
        expired: bool,
        /// When the certification authority gave the records, UTC Unix
        /// milliseconds: another time is another alert, for the records are
        /// others.
        since_unix_ms: i64,
    },
    /// The Shadow mode is on and no copy comes.
    ShadowCopiesMissing {
        /// When the last one came, UTC Unix milliseconds; none when none did.
        last_at_unix_ms: Option<i64>,
    },
    /// The Shadow mode ends soon by itself, with its sample.
    ShadowEndsSoon {
        /// When, UTC Unix milliseconds.
        at_unix_ms: i64,
    },
    /// Work of a spam layer goes on that does not stop when it is told, or no thread is
    /// left for a layer because of such work.
    SpamLayerHeld {
        /// The name of the layer.
        layer: &'static str,
        /// What becomes of the messages that need the layer.
        effect: HeldEffect,
    },
    /// The code of a spam layer fails on messages, again and again.
    SpamLayerPanics {
        /// The name of the layer.
        layer: &'static str,
        /// What becomes of these messages.
        effect: PanicEffect,
    },
    /// The server stops for its service manager to start it again, since no thread was
    /// left for a spam layer mail may not go without.
    SpamRestart {
        /// When, UTC Unix milliseconds.
        at_unix_ms: i64,
    },
    /// The spam filter learns nothing any more from what is done in some accounts.
    SpamNotLearning {
        /// How many.
        accounts: usize,
        /// When the oldest thing was done that it did not read, UTC Unix milliseconds.
        since_unix_ms: i64,
    },
    /// The mail of a Hosted domain lacks the signature of one of its DKIM keys, or
    /// every one.
    DomainUnsigned {
        /// The domain.
        domain: DomainName,
        /// What becomes of its mail.
        effect: UnsignedEffect,
        /// Whether keys of it wait for their records.
        has_waiting: bool,
    },
    /// More domains are in that state than have an alert each.
    DomainsUnsigned {
        /// How many more.
        unnamed: usize,
    },
    /// Receivers refused mail of a Sending identity for their policy, in the last
    /// [`POLICY_FAILURE_ALERT_SPAN`].
    SendingRefusedForPolicy {
        /// The identity.
        identity: SendingIdentityId,
        /// Its name.
        name: String,
        /// How many recipients.
        recipients: u64,
        /// The code of the last refusal.
        last_code: String,
        /// The domains of the last ones, never an address.
        domains: Vec<String>,
    },
}

/// What becomes of the mail of a domain whose DKIM keys do not all sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsignedEffect {
    /// It leaves without a signature: the domain has no key that signs.
    Leaves,
    /// It leaves with the signature of the other key: one cannot be used.
    LacksOne,
    /// It waits: none of the keys that sign can be used.
    Waits,
}

/// What becomes of the messages that need a spam layer whose threads are lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldEffect {
    /// Nothing: other threads took the place of those.
    None,
    /// They are judged without the layer.
    JudgedWithout,
    /// Their senders are told to come again later.
    PutOff,
    /// They are judged as before: no message is read any more to learn from it.
    NothingLearned,
}

/// What becomes of the messages the code of a spam layer fails on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanicEffect {
    /// They are judged without the layer, or by what it found all the same.
    JudgedWithout,
    /// The senders of those it cannot judge are told to come again later.
    PutOff,
    /// They are judged as before: nothing is learned from them.
    NotLearned,
}

/// The names of a certificate an alert gives one by one: the text of an
/// alert is cut, and what comes after them must stay.
const NAMES_TOLD_MAX: usize = 3;

impl Alert {
    /// The condition the alert is about.
    pub fn key(&self) -> AlertKey {
        match self {
            Alert::OpLogGrowthWithoutSnapshot { database, .. } => AlertKey::op_log_growth(database),
            Alert::ConsumerLagging {
                consumer,
                source,
                target,
                ..
            } => AlertKey::consumer_lag(consumer, source, target),
            Alert::IntentLeftOpen { kind, id, .. } => AlertKey::intent_open(*kind, id),
            Alert::IntentsLeftOpen { .. } => AlertKey::intents_open(),
            Alert::InboundRecordsWait { .. } => AlertKey::inbound_records(),
            Alert::InboundRecordsUnread { .. } => AlertKey::inbound_records_unread(),
            Alert::InboundRecordsFull => AlertKey::inbound_records_full(),
            Alert::DnsValidationUnavailable { .. } => AlertKey::dns_validation(),
            Alert::UnusableBlocklistCode { list, .. } => AlertKey::blocklist_code(list),
            Alert::ReputationTestFailed { service, asked, .. } => {
                AlertKey::reputation_test(service, *asked)
            }
            Alert::CertificateExpiring {
                group,
                not_after_unix_ms,
                ..
            } => AlertKey::certificate_expiry(group, *not_after_unix_ms),
            Alert::DnsRecordAwaited {
                group,
                since_unix_ms,
                ..
            } => AlertKey::dns_record(group, *since_unix_ms),
            Alert::ShadowCopiesMissing { .. } => AlertKey::shadow_copies(),
            Alert::ShadowEndsSoon { .. } => AlertKey::shadow_end(),
            Alert::SpamLayerHeld { layer, .. } => AlertKey::spam_layer(layer),
            Alert::SpamLayerPanics { layer, .. } => AlertKey::spam_layer_panics(layer),
            Alert::SpamRestart { at_unix_ms } => AlertKey::spam_restart(*at_unix_ms),
            Alert::SpamNotLearning { .. } => AlertKey::spam_learning(),
            Alert::DomainUnsigned { domain, .. } => AlertKey::domain_unsigned(domain),
            Alert::DomainsUnsigned { .. } => AlertKey::domains_unsigned(),
            Alert::SendingRefusedForPolicy { identity, .. } => AlertKey::sending_policy(*identity),
        }
    }

    /// Whether the text of an open alert becomes that of the last one raised
    /// for its condition. Not when it holds a figure that moves at each
    /// check, each of which would be stored, nor when it says where the
    /// current state is shown.
    pub const fn text_follows(&self) -> bool {
        match self {
            Alert::IntentLeftOpen { .. }
            | Alert::CertificateExpiring { .. }
            | Alert::DnsRecordAwaited { .. }
            | Alert::ReputationTestFailed { .. }
            | Alert::SpamLayerHeld { .. }
            | Alert::DomainUnsigned { .. }
            // Its check has it worded again a few times an hour at most.
            | Alert::SendingRefusedForPolicy { .. } => true,
            Alert::OpLogGrowthWithoutSnapshot { .. }
            | Alert::ConsumerLagging { .. }
            | Alert::IntentsLeftOpen { .. }
            | Alert::InboundRecordsWait { .. }
            | Alert::InboundRecordsUnread { .. }
            | Alert::InboundRecordsFull
            | Alert::DnsValidationUnavailable { .. }
            | Alert::UnusableBlocklistCode { .. }
            | Alert::ShadowCopiesMissing { .. }
            | Alert::ShadowEndsSoon { .. }
            | Alert::SpamLayerPanics { .. }
            | Alert::SpamRestart { .. }
            | Alert::SpamNotLearning { .. }
            | Alert::DomainsUnsigned { .. } => false,
        }
    }
}

/// What the Administrator reads.
impl fmt::Display for Alert {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Alert::OpLogGrowthWithoutSnapshot {
                database,
                entries,
                threshold,
            } => write!(
                formatter,
                "the op log of {database} holds {entries} entries that no verified backup covers, more than {threshold}"
            ),
            Alert::ConsumerLagging {
                consumer,
                source,
                target,
                entries_behind,
                threshold,
            } => write!(
                formatter,
                "consumer {consumer} is {entries_behind} entries behind {source} in {target}, more than {threshold}"
            ),
            Alert::IntentLeftOpen { kind, id, reason } => {
                write!(formatter, "intent {kind} {id} is not completed: {reason}")
            }
            Alert::IntentsLeftOpen { unnamed } => {
                write!(formatter, "{unnamed} more intents are not completed")
            }
            Alert::InboundRecordsWait { unnamed } => write!(
                formatter,
                "{unnamed} more messages for several accounts are not in all of them yet"
            ),
            Alert::InboundRecordsUnread { since_unix_ms } => write!(
                formatter,
                "the messages for several accounts that wait cannot be read from queue.db since {}",
                Utc(*since_unix_ms)
            ),
            Alert::InboundRecordsFull => write!(
                formatter,
                "{INBOUND_OPEN_RECORDS_MAX} messages for several accounts are not in all of them yet, so other servers are told to send more of them later"
            ),
            Alert::DnsValidationUnavailable { reason } => write!(
                formatter,
                "DNSSEC validation is unavailable and DANE is disabled (`tabellarius admin dns status` gives the current reason): {reason}"
            ),
            Alert::UnusableBlocklistCode {
                list,
                code,
                refusal: None,
            } => write!(
                formatter,
                "blocklist {list} answered {code}, a code it does not document, so such answers are not used"
            ),
            Alert::UnusableBlocklistCode {
                list,
                code,
                refusal: Some(why),
            } => write!(
                formatter,
                "blocklist {list} answered {code}, which refuses to answer this host ({why}), so such answers are not used"
            ),
            Alert::ReputationTestFailed {
                service,
                asked,
                reason,
            } => write!(
                formatter,
                "the reputation service {service} is not asked about any {asked}, for its self-test failed: {reason}"
            ),
            Alert::CertificateExpiring {
                group,
                names,
                not_after_unix_ms,
                expired,
                reason,
            } => {
                let told: Vec<&str> = names
                    .iter()
                    .take(NAMES_TOLD_MAX)
                    .map(String::as_str)
                    .collect();
                let more = match names.len().saturating_sub(told.len()) {
                    0 => String::new(),
                    more => format!(" and {more} more"),
                };
                write!(
                    formatter,
                    "the certificate {group} of {}{more} {} {} and is not renewed: {reason}",
                    told.join(", "),
                    expires(*expired),
                    Utc(*not_after_unix_ms)
                )
            }
            Alert::DnsRecordAwaited {
                group,
                records,
                not_after_unix_ms,
                expired,
                since_unix_ms: _,
            } => {
                let (expires, at) = (expires(*expired), Utc(*not_after_unix_ms));
                write!(formatter, "the certificate {group} {expires} {at} and ")?;
                if records.is_empty() {
                    return formatter.write_str(
                        "the certification authority ended the order whose DNS records its renewal waited for: they are of no use any more, and another order follows, which asks for others",
                    );
                }
                write!(
                    formatter,
                    "its renewal waits for these DNS records, which `tabellarius admin certificates list` shows whole: {}",
                    records.join("; ")
                )
            }
            Alert::ShadowCopiesMissing { last_at_unix_ms } => {
                formatter.write_str("Shadow mode is on and ")?;
                match last_at_unix_ms {
                    None => formatter.write_str("no copy came yet")?,
                    Some(at) => write!(formatter, "no copy came since {}", Utc(*at))?,
                }
                formatter.write_str(
                    ": look at the configuration of the live server, or empty the setting `spam.shadow.source`",
                )
            }
            Alert::ShadowEndsSoon { at_unix_ms } => write!(
                formatter,
                "Shadow mode ends on {} and its sample is destroyed then, with its labels: label what is left before, or end it now with `tabellarius admin shadow end`",
                Utc(*at_unix_ms)
            ),
            Alert::SpamLayerHeld { layer, effect } => {
                let effect = match effect {
                    HeldEffect::None => {
                        "work of the spam layer {} on a message does not end. It keeps a thread and a processor busy, and mail is judged as before. Restart the server when it suits"
                    }
                    HeldEffect::JudgedWithout => {
                        "no thread is left for the spam layer {}, for work on some messages does not end: mail is judged without it. Restart the server now"
                    }
                    HeldEffect::PutOff => {
                        "no thread is left for the spam layer {}, for work on some messages does not end: mail is put off, and its senders try again. Restart the server now, if its service manager does not"
                    }
                    HeldEffect::NothingLearned => {
                        "no thread is left for the {} of the spam filter, for work on some messages does not end: mail is judged as before, and what is moved waits to be learned until the server starts again. Restart it when it suits"
                    }
                };
                let told = effect.replace("{}", layer);
                write!(formatter, "{told}, and report it: it is a defect")
            }
            Alert::SpamLayerPanics { layer, effect } => {
                let effect = match effect {
                    PanicEffect::PutOff => {
                        "those it cannot judge are put off, and their senders give them up after some days, but for mail to postmaster and abuse, which is taken unjudged"
                    }
                    PanicEffect::JudgedWithout => {
                        "they are judged without it, or by what it found all the same"
                    }
                    PanicEffect::NotLearned => "they are judged as before, and teach nothing",
                };
                write!(
                    formatter,
                    "the spam layer {layer} fails on some messages: {effect}. Other mail is judged as before. It is a defect: report it, with the place the log gives for the panic"
                )
            }
            Alert::SpamRestart { at_unix_ms } => write!(
                formatter,
                "the server stopped at {} to be started again, for no thread was left for a spam layer mail may not go without. Mail that came meanwhile comes again. That work on a message does not end is a defect: report it. If this comes back, mail is late until it is corrected",
                Utc(*at_unix_ms)
            ),
            Alert::SpamNotLearning {
                accounts,
                since_unix_ms,
            } => write!(
                formatter,
                "the spam filter learns nothing any more from some accounts, {accounts} when this was found, of what is done there since {} at the latest: the log of the server says why, every few minutes",
                Utc(*since_unix_ms)
            ),
            Alert::DomainUnsigned {
                domain,
                effect,
                has_waiting,
            } => {
                let (told, command) = match effect {
                    UnsignedEffect::Leaves => (
                        "leaves without a DKIM signature, for the domain has no key that signs",
                        "`tabellarius admin dkim create` makes its keys",
                    ),
                    UnsignedEffect::LacksOne => (
                        "lacks a DKIM signature, for one of its keys cannot be used: the log of the server says why",
                        "`tabellarius admin dkim rotate` makes others",
                    ),
                    UnsignedEffect::Waits => (
                        "waits in the queue, for none of the DKIM keys that sign it can be used: the log of the server says why",
                        "`tabellarius admin dkim rotate` makes others",
                    ),
                };
                let to_do = if *has_waiting {
                    "Keys wait for their records: publish what `tabellarius admin dkim show` says, then run `tabellarius admin dkim confirm`"
                } else {
                    command
                };
                write!(formatter, "the mail of {domain} {told}. {to_do}")
            }
            Alert::DomainsUnsigned { unnamed } => write!(
                formatter,
                "the mail of other domains lacks a DKIM signature too, {unnamed} when this was found: each has an alert of its own once there is room. `tabellarius admin dkim show` lists the keys of every domain"
            ),
            Alert::SendingRefusedForPolicy {
                identity: _,
                name,
                recipients,
                last_code,
                domains,
            } => write!(
                formatter,
                "receivers refused mail of the Sending identity {name} for their policy in the last {} hours (recipients: {recipients}, last code: {last_code}), lately at {}",
                POLICY_FAILURE_ALERT_SPAN.as_secs() / 3600,
                domains.join(", ")
            ),
        }
    }
}

const fn expires(expired: bool) -> &'static str {
    if expired { "expired on" } else { "expires on" }
}

/// The kinds of condition alerts are about, each with the name stored with
/// its alerts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlertKind {
    /// [`Alert::OpLogGrowthWithoutSnapshot`].
    OpLogGrowth,
    /// [`Alert::ConsumerLagging`].
    ConsumerLag,
    /// [`Alert::IntentLeftOpen`].
    IntentOpen,
    /// [`Alert::IntentsLeftOpen`].
    IntentsOpen,
    /// [`Alert::InboundRecordsWait`].
    InboundRecords,
    /// [`Alert::InboundRecordsUnread`].
    InboundRecordsUnread,
    /// [`Alert::InboundRecordsFull`].
    InboundRecordsFull,
    /// [`Alert::DnsValidationUnavailable`].
    DnsValidation,
    /// [`Alert::UnusableBlocklistCode`].
    BlocklistCode,
    /// [`Alert::ReputationTestFailed`].
    ReputationTest,
    /// [`Alert::CertificateExpiring`].
    CertificateExpiry,
    /// [`Alert::DnsRecordAwaited`].
    DnsRecord,
    /// [`Alert::ShadowCopiesMissing`].
    ShadowCopies,
    /// [`Alert::ShadowEndsSoon`].
    ShadowEnd,
    /// [`Alert::SpamLayerHeld`].
    SpamLayer,
    /// [`Alert::SpamLayerPanics`].
    SpamLayerPanics,
    /// [`Alert::SpamRestart`].
    SpamRestart,
    /// [`Alert::SpamNotLearning`].
    SpamLearning,
    /// [`Alert::DomainUnsigned`].
    DomainUnsigned,
    /// [`Alert::DomainsUnsigned`].
    DomainsUnsigned,
    /// [`Alert::SendingRefusedForPolicy`].
    SendingPolicy,
}

impl AlertKind {
    /// Every kind.
    pub const ALL: [AlertKind; 21] = [
        AlertKind::OpLogGrowth,
        AlertKind::ConsumerLag,
        AlertKind::IntentOpen,
        AlertKind::IntentsOpen,
        AlertKind::InboundRecords,
        AlertKind::InboundRecordsUnread,
        AlertKind::InboundRecordsFull,
        AlertKind::DnsValidation,
        AlertKind::BlocklistCode,
        AlertKind::ReputationTest,
        AlertKind::CertificateExpiry,
        AlertKind::DnsRecord,
        AlertKind::ShadowCopies,
        AlertKind::ShadowEnd,
        AlertKind::SpamLayer,
        AlertKind::SpamLayerPanics,
        AlertKind::SpamRestart,
        AlertKind::SpamLearning,
        AlertKind::DomainUnsigned,
        AlertKind::DomainsUnsigned,
        AlertKind::SendingPolicy,
    ];

    /// The stored name, never changed once an alert may carry it.
    pub const fn as_str(self) -> &'static str {
        match self {
            AlertKind::OpLogGrowth => "op-log-growth",
            AlertKind::ConsumerLag => "consumer-lag",
            AlertKind::IntentOpen => "intent-open",
            AlertKind::IntentsOpen => "intents-open",
            AlertKind::InboundRecords => "inbound-records",
            AlertKind::InboundRecordsUnread => "inbound-records-unread",
            AlertKind::InboundRecordsFull => "inbound-records-full",
            AlertKind::DnsValidation => "dns-validation",
            AlertKind::BlocklistCode => "blocklist-code",
            AlertKind::ReputationTest => "reputation-test",
            AlertKind::CertificateExpiry => "certificate-expiry",
            AlertKind::DnsRecord => "dns-record",
            AlertKind::ShadowCopies => "shadow-copies",
            AlertKind::ShadowEnd => "shadow-end",
            AlertKind::SpamLayer => "spam-layer",
            AlertKind::SpamLayerPanics => "spam-layer-panics",
            AlertKind::SpamRestart => "spam-restart",
            AlertKind::SpamLearning => "spam-learning",
            AlertKind::DomainUnsigned => "domain-unsigned",
            AlertKind::DomainsUnsigned => "domains-unsigned",
            AlertKind::SendingPolicy => "sending-policy",
        }
    }

    /// The kind whose stored name is `name`, if this build knows it.
    pub fn from_name(name: &str) -> Option<AlertKind> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

impl fmt::Display for AlertKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Names one condition: at most one alert per key is open at a time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlertKey {
    kind: AlertKind,
    subject: String,
}

impl AlertKey {
    /// The key of `kind` about `subject`, as an open alert stores it.
    pub fn new(kind: AlertKind, subject: impl Into<String>) -> Self {
        Self {
            kind,
            subject: subject.into(),
        }
    }

    /// The growth of the op log of `database`.
    pub fn op_log_growth(database: &str) -> Self {
        Self::new(AlertKind::OpLogGrowth, database)
    }

    /// The lag of `consumer` behind `source` in `target`.
    pub fn consumer_lag(consumer: &str, source: &str, target: &str) -> Self {
        Self::new(
            AlertKind::ConsumerLag,
            format!("{consumer} {source} {target}"),
        )
    }

    /// The intent `id` of `kind` left open; [`AlertKey::intent`] reads it
    /// back.
    pub fn intent_open(kind: IntentKind, id: &str) -> Self {
        Self::new(AlertKind::IntentOpen, format!("{} {id}", kind.code()))
    }

    /// The kind and id of the intent an [`AlertKind::IntentOpen`] key names;
    /// `None` for any other key, and for a kind this build does not know.
    pub fn intent(&self) -> Option<(IntentKind, &str)> {
        if self.kind != AlertKind::IntentOpen {
            return None;
        }
        let (code, id) = self.subject.split_once(' ')?;
        Some((IntentKind::from_code(code.parse().ok()?)?, id))
    }

    /// The id of the consumer an [`AlertKind::ConsumerLag`] key names;
    /// `None` for any other key.
    pub fn consumer(&self) -> Option<&str> {
        if self.kind != AlertKind::ConsumerLag {
            return None;
        }
        // An id has no space.
        self.subject.split(' ').next()
    }

    /// The intents left open past those named.
    pub fn intents_open() -> Self {
        Self::new(AlertKind::IntentsOpen, "")
    }

    /// The messages for several accounts that wait, past those named.
    pub fn inbound_records() -> Self {
        Self::new(AlertKind::InboundRecords, "")
    }

    /// The reading of the messages for several accounts that wait.
    pub fn inbound_records_unread() -> Self {
        Self::new(AlertKind::InboundRecordsUnread, "")
    }

    /// The number of messages for several accounts that wait.
    pub fn inbound_records_full() -> Self {
        Self::new(AlertKind::InboundRecordsFull, "")
    }

    /// The state of DNSSEC validation.
    pub fn dns_validation() -> Self {
        Self::new(AlertKind::DnsValidation, "")
    }

    /// The codes of the blocklist named `list`.
    pub fn blocklist_code(list: &str) -> Self {
        Self::new(AlertKind::BlocklistCode, list)
    }

    /// The self-test of the reputation service `service` about `asked`.
    pub fn reputation_test(service: &str, asked: Asked) -> Self {
        Self::new(AlertKind::ReputationTest, format!("{service} {asked}"))
    }

    /// The certificate of `group` that expires at `not_after_unix_ms`: the
    /// one that takes its place is another condition.
    pub fn certificate_expiry(group: &str, not_after_unix_ms: i64) -> Self {
        Self::new(
            AlertKind::CertificateExpiry,
            format!("{group} until {}", Utc(not_after_unix_ms)),
        )
    }

    /// The DNS records the certificate of `group` waits for since
    /// `since_unix_ms`.
    pub fn dns_record(group: &str, since_unix_ms: i64) -> Self {
        Self::new(
            AlertKind::DnsRecord,
            format!("{group} since {}", Utc(since_unix_ms)),
        )
    }

    /// The copies of the Shadow mode.
    pub fn shadow_copies() -> Self {
        Self::new(AlertKind::ShadowCopies, "")
    }

    /// The end of the Shadow mode.
    pub fn shadow_end() -> Self {
        Self::new(AlertKind::ShadowEnd, "")
    }

    /// The key of [`Alert::SpamLayerHeld`] for `layer`.
    pub fn spam_layer(layer: &str) -> Self {
        Self::new(AlertKind::SpamLayer, layer)
    }

    /// The key of [`Alert::SpamNotLearning`].
    pub fn spam_learning() -> Self {
        Self::new(AlertKind::SpamLearning, "")
    }

    /// The signatures of the mail of `domain`; [`AlertKey::unsigned_domain`]
    /// reads it back.
    pub fn domain_unsigned(domain: &DomainName) -> Self {
        Self::new(AlertKind::DomainUnsigned, domain.as_str())
    }

    /// The domain an [`AlertKind::DomainUnsigned`] key names; `None` for any
    /// other key.
    ///
    /// ```
    /// use tabellarius_types::alert::AlertKey;
    /// use tabellarius_types::host::DomainName;
    ///
    /// let domain = DomainName::parse("example.org").expect("a name");
    /// assert_eq!(AlertKey::domain_unsigned(&domain).unsigned_domain(), Some(domain));
    /// assert_eq!(AlertKey::spam_layer("files").unsigned_domain(), None);
    /// ```
    pub fn unsigned_domain(&self) -> Option<DomainName> {
        let is_one = self.kind == AlertKind::DomainUnsigned;
        is_one.then(|| DomainName::parse(&self.subject).ok())?
    }

    /// The domains that lack a signature, past those named.
    pub fn domains_unsigned() -> Self {
        Self::new(AlertKind::DomainsUnsigned, "")
    }

    /// The key of [`Alert::SendingRefusedForPolicy`] for `identity`.
    pub fn sending_policy(identity: SendingIdentityId) -> Self {
        Self::new(AlertKind::SendingPolicy, identity.to_string())
    }

    /// The key of [`Alert::SpamLayerPanics`] for `layer`.
    pub fn spam_layer_panics(layer: &str) -> Self {
        Self::new(AlertKind::SpamLayerPanics, layer)
    }

    /// The key of [`Alert::SpamRestart`] at `at_unix_ms`; [`AlertKey::restarted_at`]
    /// reads it back.
    pub fn spam_restart(at_unix_ms: i64) -> Self {
        Self::new(AlertKind::SpamRestart, Utc(at_unix_ms).to_string())
    }

    /// When the server stopped that an [`AlertKind::SpamRestart`] key names, UTC Unix
    /// milliseconds, to the second; `None` for any other key.
    ///
    /// ```
    /// use tabellarius_types::alert::AlertKey;
    ///
    /// assert_eq!(AlertKey::spam_restart(1_798_156_800_000).restarted_at(), Some(1_798_156_800_000));
    /// assert_eq!(AlertKey::spam_layer("files").restarted_at(), None);
    /// ```
    pub fn restarted_at(&self) -> Option<i64> {
        let is_restart = self.kind == AlertKind::SpamRestart;
        let at = is_restart.then(|| Utc::parse(&self.subject)).flatten()?;
        Some(at.0)
    }

    /// The kind of condition.
    pub fn kind(&self) -> AlertKind {
        self.kind
    }

    /// What it is about, among the conditions of its kind.
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

impl fmt::Display for AlertKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(formatter)?;
        if !self.subject.is_empty() {
            write!(formatter, " {}", self.subject)?;
        }
        Ok(())
    }
}

/// Where a crate raises its alerts; injected by the binary (AD-2). Neither
/// call blocks or fails its caller: a sink handles its own failures. Both
/// are made at every check of a condition, not only when it changes, so what
/// a sink could not take is offered to it again.
pub trait AlertSink: Send + Sync {
    /// The condition of `alert` holds.
    fn raise(&self, alert: Alert);

    /// The condition `key` names does not hold, or no longer.
    fn clear(&self, key: &AlertKey);
}

/// A sink that drops every alert, for callers that have nowhere to send
/// them.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAlerts;

impl AlertSink for NoAlerts {
    fn raise(&self, _alert: Alert) {}

    fn clear(&self, _key: &AlertKey) {}
}

/// A sink that keeps every call it receives, in order, for a caller that
/// reads them once the call it gave the sink to returned.
#[derive(Debug, Default)]
pub struct RecordingAlerts {
    raised: Mutex<Vec<Alert>>,
    cleared: Mutex<Vec<AlertKey>>,
}

impl RecordingAlerts {
    /// Every alert raised so far, oldest first.
    pub fn raised(&self) -> Vec<Alert> {
        self.raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every key cleared so far, oldest first.
    pub fn cleared(&self) -> Vec<AlertKey> {
        self.cleared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl AlertSink for RecordingAlerts {
    fn raise(&self, alert: Alert) {
        self.raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(alert);
    }

    fn clear(&self, key: &AlertKey) {
        self.cleared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(key.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroU64;

    use super::*;
    use crate::id::AllocatedId;
    use crate::limits::{ALERT_TEXT_MAX_BYTES, CERTIFICATE_NAMES_MAX};

    #[test]
    fn every_kind_is_found_by_a_name_of_its_own() {
        let names: BTreeSet<&str> = AlertKind::ALL.iter().map(|kind| kind.as_str()).collect();
        assert_eq!(names.len(), AlertKind::ALL.len());
        for kind in AlertKind::ALL {
            assert_eq!(AlertKind::from_name(kind.as_str()), Some(kind));
        }
        assert_eq!(AlertKind::from_name("nothing"), None);
    }

    #[test]
    fn a_key_leaves_the_figures_out_and_the_text_shows_them() {
        let growth = |entries| Alert::OpLogGrowthWithoutSnapshot {
            database: "global.db".to_owned(),
            entries,
            threshold: 10,
        };
        assert_eq!(growth(11).key(), growth(12).key());
        assert!(growth(12).to_string().contains("12"));
        assert_ne!(
            AlertKey::op_log_growth("global.db"),
            AlertKey::op_log_growth("queue.db")
        );
    }

    #[test]
    fn the_alert_about_dns_says_where_the_current_reason_is() {
        let text = Alert::DnsValidationUnavailable {
            reason: "no answer".to_owned(),
        }
        .to_string();
        assert!(text.contains("`tabellarius admin dns status`"), "{text}");
        assert!(text.ends_with("no answer"), "{text}");
    }

    #[test]
    fn the_alert_about_a_certificate_keeps_its_reason_however_many_names_it_has() {
        let alert = |names: usize| Alert::CertificateExpiring {
            group: "example.org".to_owned(),
            names: (0..names)
                .map(|name| format!("{}{name}.example.org", "a".repeat(40)))
                .collect(),
            not_after_unix_ms: 0,
            expired: false,
            reason: "the authority is down".to_owned(),
        };
        for names in [1, NAMES_TOLD_MAX, CERTIFICATE_NAMES_MAX] {
            let text = alert(names).to_string();
            let end = text.floor_char_boundary(ALERT_TEXT_MAX_BYTES);
            assert!(text[..end].ends_with("not renewed: the authority is down"));
            let more = names - names.min(NAMES_TOLD_MAX);
            assert_eq!(text.contains(&format!(" and {more} more")), more > 0);
        }
    }

    #[test]
    fn what_is_over_is_not_told_as_if_it_were_to_come() {
        let expiry = |expired| Alert::CertificateExpiring {
            group: "example.org".to_owned(),
            names: vec!["imap.example.org".to_owned()],
            not_after_unix_ms: 0,
            expired,
            reason: "the authority is down".to_owned(),
        };
        assert!(expiry(false).to_string().contains(" expires on 1970"));
        assert!(expiry(true).to_string().contains(" expired on 1970"));
        assert_eq!(expiry(false).key(), expiry(true).key());
        let records = |records: &[&str]| Alert::DnsRecordAwaited {
            group: "example.org".to_owned(),
            records: records.iter().map(|line| (*line).to_owned()).collect(),
            not_after_unix_ms: 0,
            expired: true,
            since_unix_ms: 0,
        };
        assert!(records(&["a line"]).to_string().ends_with(": a line"));
        let ended = records(&[]).to_string();
        assert!(ended.contains("another order follows"), "{ended}");
        assert_eq!(records(&["a line"]).key(), records(&[]).key());
    }

    #[test]
    fn another_certificate_and_other_records_are_other_conditions() {
        let expiry = |at| AlertKey::certificate_expiry("example.org", at);
        assert_eq!(
            expiry(0).subject(),
            "example.org until 1970-01-01 00:00:00 UTC"
        );
        assert_ne!(expiry(0), expiry(1000));
        let record = |at| AlertKey::dns_record("example.org", at);
        assert_ne!(record(0), record(1000));
        assert_ne!(record(0).kind(), expiry(0).kind());
    }

    #[test]
    fn the_alert_about_a_code_tells_a_refusal_from_an_unknown_code() {
        let alert = |refusal| Alert::UnusableBlocklistCode {
            list: "spamhaus-zen".to_owned(),
            code: Ipv4Addr::new(127, 255, 255, 254),
            refusal,
        };
        assert_eq!(alert(None).key(), alert(Some("too many queries")).key());
        let unknown = alert(None).to_string();
        assert!(unknown.contains("does not document"), "{unknown}");
        let refused = alert(Some("too many queries")).to_string();
        assert!(refused.contains("refuses to answer this host (too many queries)"));
        assert!(!refused.contains("does not document"), "{refused}");
    }

    /// Only what is put off has an exception, and the text says it.
    #[test]
    fn the_alert_about_a_layer_that_fails_says_what_becomes_of_the_mail() {
        let alert = |effect| {
            let layer = "files";
            Alert::SpamLayerPanics { layer, effect }.to_string()
        };
        let put_off = alert(PanicEffect::PutOff);
        let exception = "but for mail to postmaster and abuse, which is taken unjudged";
        assert!(
            put_off.contains("those it cannot judge are put off"),
            "{put_off}"
        );
        assert!(put_off.contains(exception), "{put_off}");
        // It is stored whole.
        assert!(put_off.len() <= crate::limits::ALERT_TEXT_MAX_BYTES);
        for effect in [PanicEffect::JudgedWithout, PanicEffect::NotLearned] {
            let judged = alert(effect);
            assert!(judged.contains("they are judged"), "{judged}");
            assert!(!judged.contains("put off"), "{judged}");
        }
    }

    /// A text that is too long is cut at its end, where the domains are.
    #[test]
    fn the_alert_about_a_policy_keeps_its_code_however_long_the_domains_are() {
        let alert = |identity, name: &str, recipients| Alert::SendingRefusedForPolicy {
            identity: SendingIdentityId::from_allocated(identity),
            name: name.to_owned(),
            recipients,
            last_code: "5.7.26".to_owned(),
            domains: vec!["d".repeat(253); crate::limits::POLICY_FAILURE_DOMAINS_TOLD],
        };
        let (one, other) = (NonZeroU64::MIN, NonZeroU64::MAX);
        let name = "n".repeat(crate::limits::SENDING_IDENTITY_NAME_MAX_LEN);
        let text = alert(one, &name, u64::MAX).to_string();
        let kept = &text[..text.floor_char_boundary(ALERT_TEXT_MAX_BYTES)];
        for told in [&name, "24 hours", "last code: 5.7.26", "lately at d"] {
            assert!(kept.contains(told), "{told}: {kept}");
        }
        // The name may change, and the next identity may have the same.
        assert_eq!(alert(one, "a", 1).key(), alert(one, "b", 2).key());
        assert_ne!(alert(one, "a", 1).key(), alert(other, "a", 1).key());
    }

    #[test]
    fn the_alert_about_signatures_names_the_command_whatever_the_domain() {
        let domain = format!("{}example", format!("{}.", "a".repeat(60)).repeat(4));
        let domain = DomainName::parse(&domain).expect("a name");
        assert!(domain.as_str().len() > DomainName::MAX_LEN - 64);
        let alert = |effect, has_waiting| Alert::DomainUnsigned {
            domain: domain.clone(),
            effect,
            has_waiting,
        };
        let (leaves, waits) = (UnsignedEffect::Leaves, UnsignedEffect::Waits);
        let lacks_one = UnsignedEffect::LacksOne;
        for (effect, has_waiting, command) in [
            (leaves, false, "create"),
            (leaves, true, "confirm"),
            (lacks_one, false, "rotate"),
            (lacks_one, true, "confirm"),
            (waits, false, "rotate"),
            (waits, true, "confirm"),
        ] {
            let alert = alert(effect, has_waiting);
            let text = alert.to_string();
            assert!(text.len() <= ALERT_TEXT_MAX_BYTES, "{text}");
            let command = format!("`tabellarius admin dkim {command}`");
            assert!(text.contains(&command), "{text}");
            assert_eq!(text.contains("waits in the queue"), effect == waits);
            assert_eq!(alert.key(), AlertKey::domain_unsigned(&domain));
            assert!(alert.text_follows());
        }
    }

    #[test]
    fn a_service_has_one_alert_for_each_kind_of_thing_it_is_tested_about() {
        let alert = |asked, reason: &str| Alert::ReputationTestFailed {
            service: "spamhaus-zen",
            asked,
            reason: reason.to_owned(),
        };
        assert_eq!(
            alert(Asked::Ipv4, "no answer").key(),
            alert(Asked::Ipv4, "refused").key()
        );
        assert_ne!(
            alert(Asked::Ipv4, "refused").key(),
            alert(Asked::Ipv6, "refused").key()
        );
        assert!(alert(Asked::Ipv4, "refused").text_follows());
        let text = alert(Asked::Ipv6, "no answer").to_string();
        assert!(
            text.contains("spamhaus-zen") && text.contains("IPv6"),
            "{text}"
        );
        assert!(text.ends_with("no answer"), "{text}");
    }

    #[test]
    fn the_key_of_a_lag_gives_the_consumer_back() {
        let lag = AlertKey::consumer_lag("search", "global.db", "queue.db");
        assert_eq!(lag.consumer(), Some("search"));
        assert_eq!(AlertKey::op_log_growth("global.db").consumer(), None);
    }

    #[cfg(feature = "test-families")]
    #[test]
    fn the_key_of_an_intent_reads_back_whatever_its_id_holds() {
        let kind = IntentKind::TEST_GLOBAL_NOTES;
        for id in ["flow-1", "a flow with spaces"] {
            assert_eq!(AlertKey::intent_open(kind, id).intent(), Some((kind, id)));
        }
        assert_eq!(AlertKey::new(AlertKind::IntentOpen, "0 x").intent(), None);
        assert_eq!(AlertKey::blocklist_code("1 x").intent(), None);
    }
}
