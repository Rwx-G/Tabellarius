//! The one metrics registry of the process. No route serves it yet: the
//! admin listener will.

use std::fmt;
use std::sync::{Arc, OnceLock};

use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::{ConstGauge, Gauge};
use prometheus_client::registry::Registry;
use tabellarius_auth::{LimitedBy, Protocol};
use tabellarius_delivery::Reception;
use tabellarius_imap::Event as ImapEvent;
use tabellarius_queue::UnsubscribeWay;
use tabellarius_queue::{
    Answer as DeliveryAnswer, AppliedPolicy, AttemptDetail, AttemptResult, Downgrade,
    FallbackCause, OwnCause, PolicyMode, Protection, TlsWay,
};
use tabellarius_sandbox::Answer;
use tabellarius_smtp::BounceOutcome;
use tabellarius_smtp::outbound::{Event as OutboundEvent, Signatures};
use tabellarius_smtp::{Event, Guesses, SubmissionEvent};
use tabellarius_spam::learning;
use tabellarius_spam::reputation::Counted;
use tabellarius_spam::shadow::{Kept, Outcome};
use tabellarius_spam::{Decision, LayerFailure, Patience, PictureWithoutHash};
use tabellarius_store::Spool;
use tabellarius_types::egress::reputation::Service;
use tabellarius_types::unsubscribe::UnsubscribeOutcome;

/// The name of `event` in the metrics.
const fn event_name(event: Event) -> &'static str {
    match event {
        Event::MessageStored => "message_stored",
        Event::MessageRefused => "message_refused",
        Event::MessageDeferred => "message_deferred",
        Event::RecipientRefused => "recipient_refused",
        Event::ListedClientRefused => "listed_client_refused",
        Event::RecipientDeferred => "recipient_deferred",
        Event::SessionPanicked => "session_panicked",
        Event::TimedOut => "timed_out",
        Event::TooManyCommands => "too_many_commands",
        Event::TooManyRefusedRecipients => "too_many_refused_recipients",
        Event::TooManyUnknownRecipients => "too_many_unknown_recipients",
        Event::WaitLeftOut => "wait_left_out",
        Event::TooManyBytes => "too_many_bytes",
        Event::InvalidFraming => "invalid_framing",
        Event::BytesBeforeTls => "bytes_before_tls",
        Event::HandshakeFailed => "handshake_failed",
        Event::RelayCommandRefused => "relay_command_refused",
        Event::CopyRefused => "copy_refused",
        Event::CopyNotJudged => "copy_not_judged",
    }
}

/// The name of `event`, of a session of submission, in the metrics.
const fn submission_event_name(event: SubmissionEvent) -> &'static str {
    match event {
        SubmissionEvent::MessageStored => "message_stored",
        SubmissionEvent::MessageRefused => "message_refused",
        SubmissionEvent::MessageDeferred => "message_deferred",
        SubmissionEvent::SenderRefused => "sender_refused",
        SubmissionEvent::FromRefused => "from_refused",
        SubmissionEvent::HeaderRefused => "header_refused",
        SubmissionEvent::MinuteLimit => "minute_limit",
        SubmissionEvent::HourLimit => "hour_limit",
        SubmissionEvent::DayLimit => "day_limit",
        SubmissionEvent::RecipientRefused => "recipient_refused",
        SubmissionEvent::RecipientSuppressed => "recipient_suppressed",
        SubmissionEvent::RecipientDeferred => "recipient_deferred",
        SubmissionEvent::MessageLimit => "message_limit",
        SubmissionEvent::SendingOff => "sending_off",
        SubmissionEvent::SignedIn => "signed_in",
        SubmissionEvent::SignInRefused => "sign_in_refused",
        SubmissionEvent::SignInLimited => "sign_in_limited",
        SubmissionEvent::SignInUnavailable => "sign_in_unavailable",
        SubmissionEvent::TooManySessions => "too_many_sessions",
        SubmissionEvent::TooManyFailedSignIns => "too_many_failed_sign_ins",
        SubmissionEvent::SignInTimedOut => "sign_in_timed_out",
        SubmissionEvent::AccessEnded => "access_ended",
        SubmissionEvent::SessionPanicked => "session_panicked",
        SubmissionEvent::TimedOut => "timed_out",
        SubmissionEvent::TooManyCommands => "too_many_commands",
        SubmissionEvent::TooManyUnknownRecipients => "too_many_unknown_recipients",
        SubmissionEvent::TooManyBytes => "too_many_bytes",
        SubmissionEvent::InvalidFraming => "invalid_framing",
        SubmissionEvent::BytesBeforeTls => "bytes_before_tls",
        SubmissionEvent::HandshakeFailed => "handshake_failed",
    }
}

/// The name of `event`, of a session of IMAP, in the metrics.
const fn imap_event_name(event: ImapEvent) -> &'static str {
    match event {
        ImapEvent::SignInRefused => "sign_in_refused",
        ImapEvent::SignInUnavailable => "sign_in_unavailable",
        ImapEvent::SignInLimited => "sign_in_limited",
        ImapEvent::TooManyFailedSignIns => "too_many_failed_sign_ins",
        ImapEvent::TooManyBadCommands => "too_many_bad_commands",
        ImapEvent::TooManySessions => "too_many_sessions",
        ImapEvent::LiteralTooLarge => "literal_too_large",
        ImapEvent::CommandTooLong => "command_too_long",
        ImapEvent::InvalidFraming => "invalid_framing",
        ImapEvent::BytesBeforeTls => "bytes_before_tls",
        ImapEvent::IdleBroken => "idle_broken",
        ImapEvent::TimedOut => "timed_out",
        ImapEvent::SignedOut => "signed_out",
        ImapEvent::MailUnavailable => "mail_unavailable",
        ImapEvent::MessageLost => "message_lost",
        ImapEvent::TooManySelected => "too_many_selected",
        ImapEvent::TooManyAppends => "too_many_appends",
        ImapEvent::ListTooCostly => "list_too_costly",
        ImapEvent::SearchTooCostly => "search_too_costly",
        ImapEvent::SessionPanicked => "session_panicked",
    }
}

/// The name of `answer`, what is known of a picture or why nothing is, in the
/// metrics.
fn picture_name(answer: Answer) -> &'static str {
    match answer {
        Answer::Hash(_) => "hash",
        Answer::Plain => PictureWithoutHash::Plain.code(),
        Answer::Faint => PictureWithoutHash::Faint.code(),
        Answer::Unknown(cause) => PictureWithoutHash::from(cause).code(),
    }
}

/// The name of `counted`, what came of a lookup in a reputation service, in the
/// metrics.
const fn lookup_name(counted: Counted) -> &'static str {
    match counted {
        Counted::Listed => "listed",
        Counted::Noted => "noted",
        Counted::NotListed => "not_listed",
        Counted::Refused => "refused",
        Counted::Undocumented => "undocumented",
        Counted::NoAnswer => "no_answer",
        Counted::NoTurn => "no_turn",
    }
}

/// The name of `cause`, why an attempt to deliver ended without the reply of a
/// server, in the metrics.
const fn own_cause_name(cause: OwnCause) -> &'static str {
    match cause {
        OwnCause::NotReached => "not_reached",
        OwnCause::NoMx => "no_mx",
        OwnCause::OnlyOurselves => "only_ourselves",
        OwnCause::MessageTooLarge => "message_too_large",
        OwnCause::ExtensionMissing => "extension_missing",
        OwnCause::DomainAbsent => "domain_absent",
        OwnCause::NoAddress => "no_address",
        OwnCause::NoDnsAnswer => "no_dns_answer",
        OwnCause::ConnectionLost => "connection_lost",
        OwnCause::TlsFailed => "tls_failed",
        OwnCause::Utf8Missing => "utf8_missing",
        OwnCause::Internal => "internal",
        OwnCause::LineEnds => "line_ends",
        OwnCause::MtaStsUnmet => "mta_sts_unmet",
        OwnCause::MtaStsUnknown => "mta_sts_unknown",
        OwnCause::DkimKeysUnusable => "dkim_keys_unusable",
        OwnCause::DaneUnmet => "dane_unmet",
        OwnCause::DaneUnknown => "dane_unknown",
        OwnCause::NoTurn => "no_turn",
    }
}

/// The name of `signatures`, how many a message left with.
const fn signatures_name(signatures: Signatures) -> &'static str {
    match signatures {
        Signatures::Both => "both",
        Signatures::One => "one",
        Signatures::None => "none",
    }
}

/// The name of `protection`, how the connection to a mail server was protected,
/// in the metrics.
const fn protection_name(protection: &Protection) -> &'static str {
    match protection {
        Protection::Undecided => "undecided",
        Protection::Plaintext(Downgrade::NotOffered) => "plaintext_not_offered",
        Protection::Plaintext(Downgrade::NoExtensions) => "plaintext_no_extensions",
        Protection::Plaintext(Downgrade::Fallback) => "plaintext_fallback",
        Protection::Tls { .. } => "tls",
        Protection::Failed { .. } => "tls_failed",
    }
}

/// The names of `way`, what a connection to a mail server was made with and why,
/// in the metrics. None for what is offered first.
const fn fallback_names(way: TlsWay) -> Option<(&'static str, &'static str)> {
    let (way, cause) = match way {
        TlsWay::Offered => return None,
        TlsWay::Classical(cause) => ("classical", cause),
        TlsWay::Plaintext(cause) => ("plaintext", cause),
    };
    let cause = match cause {
        FallbackCause::Failure => "failure",
        FallbackCause::Memory => "memory",
    };
    Some((way, cause))
}

/// The name of `policy`, which held for a mail server, in the metrics.
const fn policy_name(policy: &AppliedPolicy) -> &'static str {
    match policy {
        AppliedPolicy::None => "none",
        AppliedPolicy::MtaSts { mode, .. } => match mode {
            PolicyMode::Testing => "mta_sts_testing",
            PolicyMode::Enforce => "mta_sts_enforce",
        },
        AppliedPolicy::Dane { .. } => "dane",
    }
}

/// The name of what of TLS failed at a mail server, in the metrics: that of the
/// reports of RFC 8460 where there is one.
fn tls_result_name(detail: &AttemptDetail) -> &'static str {
    match &detail.failure {
        None => "no-failure",
        Some(failure) => failure.kind.report_name().unwrap_or("local"),
    }
}

/// The name of `patience`, what the greylist knew of a client, in the metrics.
const fn patience_name(patience: Patience) -> &'static str {
    match patience {
        Patience::Known => "known",
        Patience::Waited => "waited",
        Patience::HasToWait => "has_to_wait",
        Patience::NoRoom => "no_room",
    }
}

/// What the mail on its way in holds, asked for at each reading.
pub(crate) struct Inbound {
    pub(crate) spool: Spool,
    pub(crate) reception: Arc<Reception>,
    pub(crate) guesses: Arc<Guesses>,
}

/// [`Inbound`], once the server receives mail. None of its parts leads to the
/// store, which could not be closed during a reading otherwise.
#[derive(Clone, Default)]
struct InboundUsage(Arc<OnceLock<Inbound>>);

impl fmt::Debug for InboundUsage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InboundUsage")
            .finish_non_exhaustive()
    }
}

impl Collector for InboundUsage {
    fn encode(&self, mut encoder: DescriptorEncoder) -> Result<(), fmt::Error> {
        let Some(inbound) = self.0.get() else {
            return Ok(());
        };
        let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        for (name, help, in_use) in [
            (
                "smtp_spool_memory_bytes",
                "Bytes of memory the messages being received hold",
                count(inbound.spool.memory_in_use()),
            ),
            (
                "smtp_spool_disk_bytes",
                "Bytes of disk the messages being received hold",
                count(inbound.spool.disk_in_use()),
            ),
            (
                "delivery_memory_bytes",
                "Bytes of memory counted for the messages being delivered",
                inbound.reception.memory_in_use(),
            ),
            (
                "inbound_records_open",
                "Messages for several accounts one of which waits for its copy",
                inbound.reception.open_records(),
            ),
            (
                "inbound_copies_in_hand",
                "Copies of such messages being made, those of a disk that hangs included",
                count(inbound.reception.copies_in_hand()),
            ),
            (
                "smtp_guessers",
                "Addresses whose unknown recipients are counted",
                count(inbound.guesses.counted()),
            ),
        ] {
            let gauge = ConstGauge::new(i64::try_from(in_use).unwrap_or(i64::MAX));
            gauge.encode(encoder.encode_descriptor(name, help, None, gauge.metric_type())?)?;
        }
        Ok(())
    }
}

/// The metrics of the process, registered in its registry.
pub(crate) struct Metrics {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the metrics route of the admin listener encodes it"
        )
    )]
    registry: Registry,
    /// The panics, wherever they were caught (NFR-14); the panic hook counts
    /// them.
    pub(crate) internal_failures: Counter,
    /// The connections to the admin socket from another user than root or
    /// the service user.
    pub(crate) refused_admin_peers: Counter,
    /// What the caches of the resolver hold.
    dns_cache_bytes: Gauge,
    /// The connections to a web listener closed for the number of those open.
    pub(crate) refused_web_connections: Counter,
    /// The TLS handshakes that failed or were refused.
    pub(crate) failed_tls_handshakes: Counter,
    acme_certificates: Counter,
    acme_failures: Counter,
    /// The connections to port 25 turned away for the number of those open.
    pub(crate) refused_smtp_connections: Counter,
    /// What happened in the sessions of port 25, by kind, never by peer nor
    /// account.
    smtp_events: Family<[(&'static str, &'static str); 1], Counter>,
    /// The connections to a listener of submission turned away for the number of
    /// those open, or of those whose client has not signed in.
    pub(crate) refused_submission_connections: Counter,
    /// What happened in the sessions of submission, by kind, never by peer nor
    /// identity.
    submission_events: Family<[(&'static str, &'static str); 1], Counter>,
    /// The sign-ins that failed, by protocol, never by peer nor account
    /// (NFR-26).
    failed_sign_ins: Family<[(&'static str, &'static str); 1], Counter>,
    /// Those of them that were not looked at, by protocol and by what limited
    /// them, never by peer nor account.
    limited_sign_ins: Family<[(&'static str, &'static str); 2], Counter>,
    /// The connections to a listener of IMAP turned away for the number of
    /// those open, or of those whose peer has not signed in.
    pub(crate) refused_imap_connections: Counter,
    /// What happened in the sessions of IMAP, by kind, never by peer nor
    /// account.
    imap_events: Family<[(&'static str, &'static str); 1], Counter>,
    /// The pictures of messages nothing is known of, by cause.
    pictures: Family<[(&'static str, &'static str); 1], Counter>,
    /// What the spam filter decided, never of whom.
    spam_verdicts: Family<[(&'static str, &'static str); 1], Counter>,
    /// The layers of the filter that were not evaluated, by cause.
    spam_layer_failures: Family<[(&'static str, &'static str); 2], Counter>,
    /// What the greylist said of the messages of suspicious clients.
    greylist: Family<[(&'static str, &'static str); 1], Counter>,
    /// The messages the spam filter learned, never whose.
    spam_learned: Family<[(&'static str, &'static str); 2], Counter>,
    /// Those that were moved and that it did not learn, by cause.
    spam_not_learned: Family<[(&'static str, &'static str); 1], Counter>,
    /// The keywords about spam that clients set, by what they say.
    spam_keywords: Family<[(&'static str, &'static str); 1], Counter>,
    /// What came of the lookups in the reputation services, by service, never
    /// what they were about.
    reputation_answers: Family<[(&'static str, &'static str); 2], Counter>,
    /// The copies the Shadow mode judged, by what became of their message: they
    /// are in none of the metrics of the mail that is delivered.
    shadow_copies: Family<[(&'static str, &'static str); 1], Counter>,
    /// What would have become of them, by verdict.
    shadow_verdicts: Family<[(&'static str, &'static str); 1], Counter>,
    inbound_usage: InboundUsage,
    /// What came to the addresses of the bounces, by outcome: never of whom.
    bounces: Family<[(&'static str, &'static str); 1], Counter>,
    /// What came of the requests and the mail to unsubscribe, by way in and by
    /// outcome: never of whom.
    unsubscribes: Family<[(&'static str, &'static str); 2], Counter>,
    /// What the attempts to deliver gave, by recipient, never by domain.
    outbound_recipients: Family<[(&'static str, &'static str); 1], Counter>,
    /// Why those that did not deliver did not.
    outbound_failures: Family<[(&'static str, &'static str); 1], Counter>,
    /// The connections of the attempts, by how each was protected: up to three to
    /// one address, and one that is used again counts for each message.
    outbound_attempts: Family<[(&'static str, &'static str); 1], Counter>,
    /// Those of them that were connected to with less than what is offered first,
    /// never by server.
    outbound_fallbacks: Family<[(&'static str, &'static str); 2], Counter>,
    /// The messages that left, by how many DKIM signatures they had.
    outbound_signatures: Family<[(&'static str, &'static str); 1], Counter>,
    /// The servers, by the policy that held for them and what failed of TLS in the
    /// last connection to an address.
    outbound_tls_results: Family<[(&'static str, &'static str); 2], Counter>,
    /// The policies that are applied and not kept.
    outbound_policies_not_kept: Counter,
    /// The attempts that panicked.
    outbound_panics: Counter,
    /// The connections to mail servers that are open.
    outbound_connections: Gauge,
    /// The external recipients that wait, and those of them that are due.
    outbound_waiting: Gauge,
    outbound_due: Gauge,
}

impl Metrics {
    pub(crate) fn new() -> Self {
        let mut registry = Registry::with_prefix("tabellarius");
        let internal_failures = Counter::default();
        registry.register(
            "process_internal_failures",
            "Panics, wherever they were caught",
            internal_failures.clone(),
        );
        let refused_admin_peers = Counter::default();
        registry.register(
            "admin_refused_peers",
            "Connections to the admin socket refused for their user",
            refused_admin_peers.clone(),
        );
        let dns_cache_bytes = Gauge::default();
        registry.register(
            "dns_cache_bytes",
            "Bytes the caches of the DNS resolver hold, an upper estimate",
            dns_cache_bytes.clone(),
        );
        let refused_web_connections = Counter::default();
        registry.register(
            "web_refused_connections",
            "Connections to the web listeners refused because too many were open",
            refused_web_connections.clone(),
        );
        let failed_tls_handshakes = Counter::default();
        registry.register(
            "tls_failed_handshakes",
            "TLS handshakes that failed or were refused",
            failed_tls_handshakes.clone(),
        );
        let acme_certificates = Counter::default();
        registry.register(
            "acme_certificates",
            "Certificates obtained from a certification authority",
            acme_certificates.clone(),
        );
        let acme_failures = Counter::default();
        registry.register(
            "acme_failures",
            "Attempts at a certificate that failed",
            acme_failures.clone(),
        );
        let refused_smtp_connections = Counter::default();
        registry.register(
            "smtp_refused_connections",
            "Connections to port 25 refused because too many were open",
            refused_smtp_connections.clone(),
        );
        let smtp_events = Family::default();
        registry.register(
            "smtp_events",
            "What happened in the sessions of port 25",
            smtp_events.clone(),
        );
        let refused_submission_connections = Counter::default();
        registry.register(
            "submission_refused_connections",
            "Connections to the listeners of submission refused because too many were open",
            refused_submission_connections.clone(),
        );
        let submission_events = Family::default();
        registry.register(
            "submission_events",
            "What happened in the sessions of submission",
            submission_events.clone(),
        );
        let failed_sign_ins = Family::default();
        registry.register(
            "auth_failed_sign_ins",
            "Sign-ins that were refused, for too many before them too",
            failed_sign_ins.clone(),
        );
        let limited_sign_ins = Family::default();
        registry.register(
            "auth_limited_sign_ins",
            "Sign-ins that were refused for too many before them",
            limited_sign_ins.clone(),
        );
        let refused_imap_connections = Counter::default();
        registry.register(
            "imap_refused_connections",
            "Connections to the listeners of IMAP refused because too many were open",
            refused_imap_connections.clone(),
        );
        let imap_events = Family::default();
        registry.register(
            "imap_events",
            "What happened in the sessions of IMAP",
            imap_events.clone(),
        );
        let pictures = Family::default();
        registry.register(
            "sandbox_pictures",
            "Pictures of messages, by what is known of them",
            pictures.clone(),
        );
        let spam_verdicts = Family::default();
        registry.register(
            "spam_verdicts",
            "Copies the spam filter filed in the Inbox or in Junk, and messages it refused",
            spam_verdicts.clone(),
        );
        let spam_layer_failures = Family::default();
        registry.register(
            "spam_layer_failures",
            "Layers of the spam filter that were not evaluated for a message or a copy",
            spam_layer_failures.clone(),
        );
        let greylist = Family::default();
        registry.register(
            "greylist",
            "Messages of suspicious clients stored or put off, by what the greylist knew of them",
            greylist.clone(),
        );
        let spam_learned = Family::default();
        registry.register(
            "spam_learned",
            "Messages the spam filter learned, by what they are and by what said so",
            spam_learned.clone(),
        );
        let spam_not_learned = Family::default();
        registry.register(
            "spam_not_learned",
            "Messages moved into or out of Junk that the spam filter did not learn",
            spam_not_learned.clone(),
        );
        let spam_keywords = Family::default();
        registry.register(
            "spam_keywords",
            "Changes by mail clients of the keywords that say what is spam, which teach nothing",
            spam_keywords.clone(),
        );
        let reputation_answers = Family::default();
        registry.register(
            "reputation_answers",
            "Lookups in the reputation services, by what came of them",
            reputation_answers.clone(),
        );
        let shadow_copies = Family::default();
        registry.register(
            "shadow_copies",
            "Copies of the mail of another server that were judged, by what became of them",
            shadow_copies.clone(),
        );
        let shadow_verdicts = Family::default();
        registry.register(
            "shadow_verdicts",
            "What would have become of these copies, for each account they are for",
            shadow_verdicts.clone(),
        );
        let inbound_usage = InboundUsage::default();
        registry.register_collector(Box::new(inbound_usage.clone()));
        let bounces = Family::default();
        registry.register(
            "bounces",
            "Recipients refused and messages received at the addresses bounces come back to, by outcome",
            bounces.clone(),
        );
        let unsubscribes = Family::default();
        registry.register(
            "unsubscribes",
            "Requests and messages to unsubscribe from List mail, and links that did not open, by way in and by outcome",
            unsubscribes.clone(),
        );
        let outbound_recipients = Family::default();
        registry.register(
            "outbound_recipients",
            "Results of the mail for other servers, one for each recipient and attempt",
            outbound_recipients.clone(),
        );
        let outbound_failures = Family::default();
        registry.register(
            "outbound_failures",
            "Results that are no delivery, by what decided",
            outbound_failures.clone(),
        );
        let outbound_attempts = Family::default();
        registry.register(
            "outbound_attempts",
            "Connections the attempts made to mail servers or used again, by how each was protected: after a handshake that failed there are up to three to one address",
            outbound_attempts.clone(),
        );
        let outbound_fallbacks = Family::default();
        registry.register(
            "outbound_fallbacks",
            "Connections to mail servers made with classical groups alone or without TLS, because a handshake failed in the same attempt or is remembered: up to two for one address",
            outbound_fallbacks.clone(),
        );
        let outbound_signatures = Family::default();
        registry.register(
            "outbound_signatures",
            "Messages made ready for an attempt to deliver, by how many DKIM signatures they have, without those passed on for others",
            outbound_signatures.clone(),
        );
        let outbound_tls_results = Family::default();
        registry.register(
            "outbound_tls_results",
            "Mail servers the attempts went to or were kept from, by the policy of the domain and what of TLS failed in the last connection to each address",
            outbound_tls_results.clone(),
        );
        let outbound_policies_not_kept = Counter::default();
        registry.register(
            "outbound_policies_not_kept",
            "MTA-STS policies that were applied and may be forgotten at the next start",
            outbound_policies_not_kept.clone(),
        );
        let outbound_panics = Counter::default();
        registry.register(
            "outbound_panics",
            "Attempts to deliver that panicked",
            outbound_panics.clone(),
        );
        let outbound_connections = Gauge::default();
        registry.register(
            "outbound_connections",
            "Connections to mail servers that are open",
            outbound_connections.clone(),
        );
        let outbound_waiting = Gauge::default();
        registry.register(
            "outbound_waiting_recipients",
            "Recipients on other servers that wait in the queue",
            outbound_waiting.clone(),
        );
        let outbound_due = Gauge::default();
        registry.register(
            "outbound_due_recipients",
            "Recipients on other servers whose next attempt is due or under way",
            outbound_due.clone(),
        );
        Self {
            registry,
            internal_failures,
            refused_admin_peers,
            dns_cache_bytes,
            refused_web_connections,
            failed_tls_handshakes,
            acme_certificates,
            acme_failures,
            refused_smtp_connections,
            smtp_events,
            refused_submission_connections,
            submission_events,
            failed_sign_ins,
            limited_sign_ins,
            refused_imap_connections,
            imap_events,
            pictures,
            spam_verdicts,
            spam_layer_failures,
            greylist,
            spam_learned,
            spam_not_learned,
            spam_keywords,
            reputation_answers,
            shadow_copies,
            shadow_verdicts,
            inbound_usage,
            bounces,
            unsubscribes,
            outbound_recipients,
            outbound_failures,
            outbound_attempts,
            outbound_fallbacks,
            outbound_signatures,
            outbound_tls_results,
            outbound_policies_not_kept,
            outbound_panics,
            outbound_connections,
            outbound_waiting,
            outbound_due,
        }
    }

    /// Counts what happened in a session of port 25.
    pub(crate) fn count_smtp(&self, event: Event) {
        self.smtp_events
            .get_or_create(&[("event", event_name(event))])
            .inc();
    }

    /// Counts what happened in a session of submission.
    pub(crate) fn count_submission(&self, event: SubmissionEvent) {
        self.submission_events
            .get_or_create(&[("event", submission_event_name(event))])
            .inc();
    }

    /// Counts a sign-in that failed, told its protocol and what limited it.
    pub(crate) fn failed_sign_ins(
        &self,
    ) -> impl Fn(Protocol, Option<LimitedBy>) + Send + Sync + 'static {
        let (failed, limited) = (self.failed_sign_ins.clone(), self.limited_sign_ins.clone());
        move |protocol, by| {
            let protocol = ("protocol", protocol.name());
            failed.get_or_create(&[protocol]).inc();
            if let Some(by) = by {
                limited.get_or_create(&[protocol, ("by", by.name())]).inc();
            }
        }
    }

    /// Counts what happened in a session of IMAP.
    pub(crate) fn count_imap(&self, event: ImapEvent) {
        self.imap_events
            .get_or_create(&[("event", imap_event_name(event))])
            .inc();
    }

    /// Counts a picture by the answer for it.
    pub(crate) fn pictures(&self) -> impl Fn(Answer) + Send + Sync + 'static {
        let pictures = self.pictures.clone();
        move |answer| {
            pictures
                .get_or_create(&[("answer", picture_name(answer))])
                .inc();
        }
    }

    /// Counts where the spam filter filed a copy, or that it refused a message
    /// when there is no `decision`.
    pub(crate) fn count_verdict(&self, decision: Option<Decision>) {
        self.count_decision(decision.map_or("refused", Decision::name));
    }

    /// Counts a message whose sender the spam filter has try again later.
    pub(crate) fn count_deferral(&self) {
        self.count_decision("deferred");
    }

    fn count_decision(&self, decision: &'static str) {
        self.spam_verdicts
            .get_or_create(&[("decision", decision)])
            .inc();
    }

    /// Counts a layer of the spam filter that was not evaluated.
    pub(crate) fn count_layer_failure(&self, LayerFailure { layer, cause }: LayerFailure) {
        self.spam_layer_failures
            .get_or_create(&[("layer", layer), ("cause", cause.name())])
            .inc();
    }

    /// Counts a message by what the greylist knew of its client.
    pub(crate) fn count_patience(&self, patience: Patience) {
        self.greylist
            .get_or_create(&[("client", patience_name(patience))])
            .inc();
    }

    /// Counts a copy the Shadow mode judged: `kept` says where its message is,
    /// none when it could not even be counted in the sample.
    pub(crate) fn count_copy(&self, kept: Option<Kept>) {
        let kept = match kept {
            Some(Kept::InTheSample(_)) => "in-the-sample",
            Some(Kept::Not(why)) => why.name(),
            None => "not-counted",
        };
        self.shadow_copies.get_or_create(&[("message", kept)]).inc();
    }

    /// Counts what would have become of a copy for some of its recipients.
    pub(crate) fn count_shadow_verdict(&self, outcome: Outcome) {
        self.shadow_verdicts
            .get_or_create(&[("outcome", outcome.name())])
            .inc();
    }

    /// Counts what the learner of the spam filter does.
    pub(crate) fn spam_learning(&self) -> impl Fn(learning::Counted, u64) + Send + Sync + 'static {
        let learned = self.spam_learned.clone();
        let (not_learned, keywords) = (self.spam_not_learned.clone(), self.spam_keywords.clone());
        move |what, count| {
            let because = |cause| {
                let of_the_cause = not_learned.get_or_create(&[("cause", cause)]);
                of_the_cause.inc_by(count);
            };
            match what {
                learning::Counted::Learned(label, source) => {
                    let labels = [("label", label.as_str()), ("source", source.as_str())];
                    learned.get_or_create(&labels).inc_by(count);
                }
                learning::Counted::GoneBefore => because("gone_before"),
                learning::Counted::OverTheBound => because("over_the_bound"),
                learning::Counted::Unreadable => because("unreadable"),
                learning::Counted::Keyword(label) => {
                    let label = ("label", label.as_str());
                    keywords.get_or_create(&[label]).inc_by(count);
                }
            }
        }
    }

    /// Counts a lookup in a reputation service by what came of it.
    pub(crate) fn reputation_answers(
        &self,
    ) -> impl Fn(&'static Service, Counted) + Send + Sync + 'static {
        let answers = self.reputation_answers.clone();
        move |service, counted| {
            let answer = ("answer", lookup_name(counted));
            answers
                .get_or_create(&[("service", service.name()), answer])
                .inc();
        }
    }

    /// Counts what came to an address that bounces come back to.
    pub(crate) fn count_bounce(&self, outcome: BounceOutcome) {
        self.bounces
            .get_or_create(&[("outcome", outcome.name())])
            .inc();
    }

    /// Counts what came of an unsubscribe that came in by `way`.
    pub(crate) fn count_unsubscribe(&self, way: UnsubscribeWay, outcome: UnsubscribeOutcome) {
        let way = match way {
            UnsubscribeWay::Link => "link",
            UnsubscribeWay::Mail => "mail",
        };
        self.unsubscribes
            .get_or_create(&[("way", way), ("outcome", outcome.name())])
            .inc();
    }

    /// Counts what happens to the mail that leaves.
    pub(crate) fn count_outbound(&self, event: OutboundEvent<'_>) {
        let shown = |count: u64| i64::try_from(count).unwrap_or(i64::MAX);
        match event {
            OutboundEvent::Recipient { result, is_expired } => {
                self.count_result(result, is_expired);
            }
            OutboundEvent::Suppressed => {
                let outcome = ("outcome", "suppressed");
                self.outbound_recipients.get_or_create(&[outcome]).inc();
            }
            OutboundEvent::Connected(protection, way) => {
                let protection = ("protection", protection_name(protection));
                self.outbound_attempts.get_or_create(&[protection]).inc();
                if let Some((way, cause)) = fallback_names(way) {
                    self.outbound_fallbacks
                        .get_or_create(&[("way", way), ("cause", cause)])
                        .inc();
                }
            }
            OutboundEvent::Signed(signatures) => {
                let outcome = ("outcome", signatures_name(signatures));
                self.outbound_signatures.get_or_create(&[outcome]).inc();
            }
            OutboundEvent::Judged(detail) => {
                let policy = ("policy", policy_name(&detail.policy));
                let result = ("result", tls_result_name(detail));
                self.outbound_tls_results
                    .get_or_create(&[policy, result])
                    .inc();
            }
            OutboundEvent::PolicyNotKept => {
                self.outbound_policies_not_kept.inc();
            }
            OutboundEvent::Panicked => {
                self.outbound_panics.inc();
            }
            OutboundEvent::Open(open) => {
                let open = i64::try_from(open).unwrap_or(i64::MAX);
                self.outbound_connections.set(open);
            }
            OutboundEvent::Waiting(recipients) => {
                self.outbound_waiting.set(shown(recipients.waiting));
                self.outbound_due.set(shown(recipients.due));
            }
        }
    }

    /// Counts `ended` copies that waited for a recipient who unsubscribed.
    pub(crate) fn count_suppressed(&self, ended: usize) {
        self.outbound_recipients
            .get_or_create(&[("outcome", "suppressed")])
            .inc_by(ended as u64);
    }

    /// Counts `ended` recipients whose time was over while nobody tried.
    pub(crate) fn count_expired(&self, ended: u64) {
        self.outbound_recipients
            .get_or_create(&[("outcome", "expired")])
            .inc_by(ended);
    }

    fn count_result(&self, result: &AttemptResult, is_expired: bool) {
        let outcome = match result {
            _ if is_expired => "expired",
            AttemptResult::Delivered(_) => "delivered",
            AttemptResult::Deferred(_) => "deferred",
            AttemptResult::Refused(_) => "refused",
        };
        self.outbound_recipients
            .get_or_create(&[("outcome", outcome)])
            .inc();
        let cause = match result {
            AttemptResult::Delivered(_) => return,
            AttemptResult::Deferred(answer) | AttemptResult::Refused(answer) => match answer {
                DeliveryAnswer::Reply(_) => "reply",
                DeliveryAnswer::Own(cause) => own_cause_name(*cause),
            },
        };
        self.outbound_failures
            .get_or_create(&[("cause", cause)])
            .inc();
    }

    /// Shows from now on what `inbound` holds.
    pub(crate) fn watch_inbound(&self, inbound: Inbound) {
        // A process has one server, and each of its tests a registry.
        let _ = self.inbound_usage.0.set(inbound);
    }

    /// Counts an attempt at a certificate, told whether it gave one.
    pub(crate) fn acme_attempts(&self) -> Box<dyn Fn(bool) + Send + Sync> {
        let (certificates, failures) = (self.acme_certificates.clone(), self.acme_failures.clone());
        Box::new(move |obtained| {
            if obtained { &certificates } else { &failures }.inc();
        })
    }

    /// Sets the gauge of the resolver's caches to the bytes it is given.
    pub(crate) fn dns_cache_usage(&self) -> Box<dyn Fn(u64) + Send + Sync> {
        let gauge = self.dns_cache_bytes.clone();
        Box::new(move |bytes| {
            gauge.set(i64::try_from(bytes).unwrap_or(i64::MAX));
        })
    }

    /// Every metric in the exposition format.
    #[cfg(test)]
    pub(crate) fn exposed(&self) -> String {
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &self.registry).expect("encodes");
        text
    }
}

#[cfg(test)]
mod tests {
    use tabellarius_queue::{TlsFailure, TlsFailureKind};
    use tabellarius_sandbox::Unknown;

    use super::*;
    use tabellarius_spam::statistics::{Label, Source};

    #[test]
    fn the_metrics_are_exposed_by_the_registry() {
        let metrics = Metrics::new();
        metrics.internal_failures.inc();
        metrics.refused_web_connections.inc_by(3);
        metrics.failed_tls_handshakes.inc_by(4);
        let dns_cache_usage = metrics.dns_cache_usage();
        dns_cache_usage(7);
        dns_cache_usage(42);
        let acme_attempts = metrics.acme_attempts();
        for obtained in [false, true, false] {
            acme_attempts(obtained);
        }
        let failed_sign_ins = metrics.failed_sign_ins();
        for (protocol, by) in [
            (Protocol::Imap, None),
            (Protocol::Dav, None),
            (Protocol::Imap, Some(LimitedBy::Source)),
        ] {
            failed_sign_ins(protocol, by);
        }
        for decision in [Some(Decision::Inbox), Some(Decision::Junk), None, None] {
            metrics.count_verdict(decision);
        }
        let (layer, cause) = ("some-layer", tabellarius_spam::Cause::Late);
        metrics.count_layer_failure(LayerFailure { layer, cause });
        let learning = metrics.spam_learning();
        for (what, count) in [
            (learning::Counted::Learned(Label::Spam, Source::User), 2),
            (learning::Counted::GoneBefore, 3),
            (learning::Counted::OverTheBound, 4),
            (learning::Counted::Unreadable, 6),
            (learning::Counted::Keyword(Label::Wanted), 5),
        ] {
            learning(what, count);
        }
        let text = metrics.exposed();
        assert!(
            text.contains("tabellarius_process_internal_failures_total 1"),
            "{text}"
        );
        assert!(
            text.contains("tabellarius_admin_refused_peers_total 0"),
            "{text}"
        );
        assert!(text.contains("tabellarius_dns_cache_bytes 42"), "{text}");
        for line in [
            "tabellarius_web_refused_connections_total 3",
            "tabellarius_tls_failed_handshakes_total 4",
            "tabellarius_acme_certificates_total 1",
            "tabellarius_acme_failures_total 2",
            "tabellarius_auth_failed_sign_ins_total{protocol=\"imap\"} 2",
            "tabellarius_auth_failed_sign_ins_total{protocol=\"dav\"} 1",
            "tabellarius_auth_limited_sign_ins_total{protocol=\"imap\",by=\"source\"} 1",
            "tabellarius_spam_verdicts_total{decision=\"inbox\"} 1",
            "tabellarius_spam_verdicts_total{decision=\"junk\"} 1",
            "tabellarius_spam_verdicts_total{decision=\"refused\"} 2",
            "tabellarius_spam_layer_failures_total{layer=\"some-layer\",cause=\"late\"} 1",
            "tabellarius_spam_learned_total{label=\"spam\",source=\"user\"} 2",
            "tabellarius_spam_not_learned_total{cause=\"gone_before\"} 3",
            "tabellarius_spam_not_learned_total{cause=\"over_the_bound\"} 4",
            "tabellarius_spam_not_learned_total{cause=\"unreadable\"} 6",
            "tabellarius_spam_keywords_total{label=\"wanted\"} 5",
        ] {
            assert!(text.lines().any(|shown| shown == line), "{line}: {text}");
        }
    }

    /// `TimedOut` is `timed_out`: a name that is not the event's own, or that
    /// two of them share, counts one thing as another.
    fn assert_counted_under_their_names<E: Copy + fmt::Debug>(
        metric: &str,
        label: &str,
        events: &[E],
        count: impl Fn(&Metrics, E),
    ) {
        let metrics = Metrics::new();
        let mut expected = Vec::new();
        for (times, &event) in (1..).zip(events) {
            for _ in 0..times {
                count(&metrics, event);
            }
            let mut name = String::new();
            for letter in format!("{event:?}").chars() {
                if letter.is_ascii_uppercase() && !name.is_empty() {
                    name.push('_');
                }
                name.push(letter.to_ascii_lowercase());
            }
            expected.push(format!(
                "tabellarius_{metric}_total{{{label}=\"{name}\"}} {times}"
            ));
        }
        let text = metrics.exposed();
        let counted = text
            .lines()
            .filter(|line| line.contains(&format!("{metric}_total{{")));
        let mut counted: Vec<_> = counted.collect();
        counted.sort_unstable();
        expected.sort_unstable();
        assert_eq!(counted, expected);
    }

    #[test]
    fn each_event_of_a_session_is_counted_under_its_own_name() {
        assert_counted_under_their_names("smtp_events", "event", Event::ALL, Metrics::count_smtp);
        assert_counted_under_their_names(
            "imap_events",
            "event",
            ImapEvent::ALL,
            Metrics::count_imap,
        );
        assert_counted_under_their_names(
            "submission_events",
            "event",
            SubmissionEvent::ALL,
            Metrics::count_submission,
        );
        let count = |metrics: &Metrics, cause| metrics.pictures()(Answer::Unknown(cause));
        assert_counted_under_their_names("sandbox_pictures", "answer", Unknown::ALL, count);
        let service = &Service::CATALOG[0];
        let label = format!("service=\"{}\",answer", service.name());
        let count = |metrics: &Metrics, counted| metrics.reputation_answers()(service, counted);
        assert_counted_under_their_names("reputation_answers", &label, Counted::ALL, count);
        let count = Metrics::count_patience;
        assert_counted_under_their_names("greylist", "client", Patience::ALL, count);
        let count = Metrics::count_bounce;
        assert_counted_under_their_names("bounces", "outcome", BounceOutcome::ALL, count);
        for (way, name) in [
            (UnsubscribeWay::Link, "link"),
            (UnsubscribeWay::Mail, "mail"),
        ] {
            let label = format!("way=\"{name}\",outcome");
            let count = |metrics: &Metrics, outcome| metrics.count_unsubscribe(way, outcome);
            assert_counted_under_their_names(
                "unsubscribes",
                &label,
                UnsubscribeOutcome::ALL,
                count,
            );
        }
        let known = [Answer::Plain, Answer::Faint];
        let count = |metrics: &Metrics, answer| metrics.pictures()(answer);
        assert_counted_under_their_names("sandbox_pictures", "answer", &known, count);
        let count = |metrics: &Metrics, cause| {
            let result = AttemptResult::Deferred(DeliveryAnswer::Own(cause));
            metrics.count_outbound(OutboundEvent::Recipient {
                result: &result,
                is_expired: false,
            });
        };
        assert_counted_under_their_names("outbound_failures", "cause", OwnCause::ALL, count);
    }

    #[test]
    fn what_leaves_is_counted_by_its_signatures() {
        let count = |metrics: &Metrics, signatures| {
            metrics.count_outbound(OutboundEvent::Signed(signatures));
        };
        assert_counted_under_their_names("outbound_signatures", "outcome", Signatures::ALL, count);
    }

    #[test]
    fn each_server_is_counted_by_its_policy_and_what_of_tls_failed() {
        let metrics = Metrics::new();
        let of_mode = |&mode: &PolicyMode| AppliedPolicy::MtaSts {
            domain: "example.net".to_owned(),
            id: "1".to_owned(),
            mode,
        };
        let policies: Vec<_> = PolicyMode::ALL
            .iter()
            .map(of_mode)
            .chain([
                AppliedPolicy::None,
                AppliedPolicy::dane("mx.example.net", std::iter::empty()),
            ])
            .collect();
        let failures: Vec<_> = TlsFailureKind::ALL
            .iter()
            .map(|&kind| Some(TlsFailure::new(kind, "of mx.example.net")))
            .chain([None])
            .collect();
        for policy in &policies {
            for failure in &failures {
                let detail = AttemptDetail {
                    mx: "mx.example.net".to_owned(),
                    address: None,
                    source: None,
                    way: TlsWay::Offered,
                    protection: Protection::Undecided,
                    policy: policy.clone(),
                    failure: failure.clone(),
                    policy_failure: None,
                    answer: None,
                };
                metrics.count_outbound(OutboundEvent::Judged(&detail));
            }
        }
        metrics.count_outbound(OutboundEvent::PolicyNotKept);
        let text = metrics.exposed();
        let of = |name: &str| text.lines().filter(|line| line.starts_with(name)).count();
        // No two of them share a name.
        let results = of("tabellarius_outbound_tls_results_total{");
        assert_eq!(results, policies.len() * failures.len(), "{text}");
        assert_eq!(of("tabellarius_outbound_policies_not_kept_total 1"), 1);
        assert!(!text.contains("example.net"));
    }

    #[test]
    fn what_leaves_is_counted_by_outcome_and_by_protection() {
        let metrics = Metrics::new();
        let reply = || {
            DeliveryAnswer::from(tabellarius_queue::Reply {
                host: "mx.example.net".into(),
                command: tabellarius_queue::AnsweredCommand::RcptTo,
                code: 550,
                enhanced: None,
                text: "nobody".to_owned(),
                remote_id: None,
            })
        };
        for result in [
            AttemptResult::Delivered(reply()),
            AttemptResult::Deferred(reply()),
            AttemptResult::Refused(reply()),
        ] {
            metrics.count_outbound(OutboundEvent::Recipient {
                result: &result,
                is_expired: false,
            });
        }
        metrics.count_outbound(OutboundEvent::Recipient {
            result: &AttemptResult::Deferred(reply()),
            is_expired: true,
        });
        metrics.count_expired(2);
        metrics.count_outbound(OutboundEvent::Suppressed);
        let tls = Protection::Tls {
            version: "TLSv1.3".to_owned(),
            group: None,
        };
        let failed = Protection::Failed {
            offered: Vec::new(),
        };
        let plaintext = Downgrade::ALL.iter().copied().map(Protection::Plaintext);
        let mut protections: Vec<_> = plaintext.collect();
        protections.extend([tls, failed, Protection::Undecided]);
        for protection in &protections {
            metrics.count_outbound(OutboundEvent::Connected(protection, TlsWay::Offered));
        }
        for &cause in FallbackCause::ALL {
            for way in [TlsWay::Classical(cause), TlsWay::Plaintext(cause)] {
                metrics.count_outbound(OutboundEvent::Connected(&Protection::Undecided, way));
            }
        }
        metrics.count_outbound(OutboundEvent::Panicked);
        metrics.count_outbound(OutboundEvent::Open(3));
        let waiting = tabellarius_queue::WaitingRecipients { waiting: 5, due: 4 };
        metrics.count_outbound(OutboundEvent::Waiting(waiting));
        let text = metrics.exposed();
        for line in [
            "tabellarius_outbound_recipients_total{outcome=\"delivered\"} 1",
            "tabellarius_outbound_recipients_total{outcome=\"deferred\"} 1",
            "tabellarius_outbound_recipients_total{outcome=\"refused\"} 1",
            "tabellarius_outbound_recipients_total{outcome=\"expired\"} 3",
            "tabellarius_outbound_recipients_total{outcome=\"suppressed\"} 1",
            "tabellarius_outbound_failures_total{cause=\"reply\"} 3",
            "tabellarius_outbound_fallbacks_total{way=\"classical\",cause=\"failure\"} 1",
            "tabellarius_outbound_fallbacks_total{way=\"classical\",cause=\"memory\"} 1",
            "tabellarius_outbound_fallbacks_total{way=\"plaintext\",cause=\"failure\"} 1",
            "tabellarius_outbound_fallbacks_total{way=\"plaintext\",cause=\"memory\"} 1",
            "tabellarius_outbound_panics_total 1",
            "tabellarius_outbound_connections 3",
            "tabellarius_outbound_waiting_recipients 5",
            "tabellarius_outbound_due_recipients 4",
        ] {
            assert!(text.lines().any(|shown| shown == line), "{line}: {text}");
        }
        // No two of them share a name.
        let counted = text.lines();
        let counted = counted.filter(|line| line.contains("outbound_attempts_total{"));
        let counted: Vec<_> = counted.collect();
        assert_eq!(counted.len(), protections.len(), "{text}");
        assert!(!text.contains("example.net"));
    }
}
