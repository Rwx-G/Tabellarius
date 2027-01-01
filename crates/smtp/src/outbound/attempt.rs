//! One attempt to deliver a claim: which servers it goes to, in what order, and
//! what it means for each recipient.

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_dns::{Dane, Undecided};
use tabellarius_fetch::{FailureKind, Found as Policy, KeptPolicy};
use tabellarius_queue::{
    Answer, AnsweredCommand, AppliedPolicy, Attempt as AttemptRow, AttemptDetail, AttemptResult,
    Claim, FallbackCause, OwnCause, PolicyMode, Protection, QueueError, Reply, TlsFailure,
    TlsFailureKind, TlsFallback, TlsWay, record_attempts,
};
use tabellarius_store::{JOURNAL_COMMIT_INTERVAL, StoreError};
use tabellarius_tls::{Groups, TrustAnchors, UsableRecords};
use tabellarius_types::host::DomainName;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{
    OUTBOUND_ADDRESSES_PER_TRY_MAX, OUTBOUND_ATTEMPT_ROWS_BYTES, OUTBOUND_ATTEMPT_ROWS_PATIENCE,
    OUTBOUND_COMMIT_RETRY_FIRST, OUTBOUND_COMMIT_RETRY_MAX, OUTBOUND_CONNECT_TIMEOUT,
    OUTBOUND_MESSAGES_PER_CONNECTION_MAX, OUTBOUND_POLICY_PATIENCE, OUTBOUND_QUIT_TIMEOUT,
    OUTBOUND_SERVERS_LEFT_PER_TRY_MAX, OUTBOUND_SESSIONS_PER_TRY_MAX, OUTBOUND_TRANSACTION_TIMEOUT,
};
use tabellarius_types::mta_sts::MtaStsMode;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout};

use super::connections::{Connection, Found, Place, Way};
use super::order::{Fault, Order, groups_of};
use super::release::{ReleaseError, Released, release};
use super::route::{Group, Network, Nowhere, Route, Server};
use super::session::{ClientSession, Deadline, Failure, NotOpened, Opening, Transaction, Verdict};
use super::signing::Outgoing;
use super::transport::{Asked, Basis, Choice, Demands, Known, Tlsa, Unmet, decide};
use super::{Event, Shared, look_up};

/// Why an attempt stops before its recipients have a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leave {
    /// A server of the domain takes no other connection, and nothing was tried.
    Full,
    /// The policy of the domain takes its time, as those of too many others.
    Crowded,
    /// The message does not leave now, or the store closes.
    NotNow,
}

/// What the worker learns of an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ended {
    /// A server took a connection.
    Reached,
    /// The same, and it ended before each recipient had its turn: the claim is to
    /// be given back for the others.
    Unfinished,
    /// None of those it went to did, or the DNS left it waiting for what it asked
    /// about them and it went to none: the domain is left alone for a while.
    Unreached,
    /// It went to none, which says nothing of the servers.
    NotDialed,
    /// The claim is to be given back: a server is full, and the domain waits for
    /// a place.
    Full,
    /// The same, but too many domains wait, for a place or for their policy: this
    /// one is left alone for a while.
    Crowded,
}

/// Where a recipient stands.
#[derive(Default)]
struct Standing {
    /// Why it was not delivered so far, for a reason that may pass.
    later: Option<Answer>,
    /// The extension a server lacked.
    lacks: Option<OwnCause>,
    /// What the attempt gave.
    ended: Option<AttemptResult>,
    /// Whether it waits for another transaction, over this connection or the
    /// next one.
    waits_for_turn: bool,
    is_committed: bool,
    /// Whether it gets nothing now, and no result: a Suppression list had it when
    /// its turn came, or its entry could not be read.
    is_out: bool,
}

impl Standing {
    /// Whether a server may still be tried for it.
    fn is_left(&self) -> bool {
        self.ended.is_none() && !self.is_out
    }

    /// Whether it has a result that no later attempt changes.
    fn is_final(&self) -> bool {
        use AttemptResult::{Delivered, Refused};
        self.is_committed && matches!(self.ended, Some(Delivered(_) | Refused(_)))
    }

    /// Notes `answer`. What a server said is not forgotten for a reason of our
    /// own, and no reason is for one that took no connection, which tells less.
    fn put_off(&mut self, answer: Answer) {
        if matches!(
            (&self.later, &answer),
            (Some(Answer::Reply(_)), Answer::Own(_)) | (Some(_), Answer::Own(OwnCause::NotReached))
        ) {
            return;
        }
        self.later = Some(answer);
    }
}

/// An address the attempt went to, or a server that was left, with what came of
/// it. The rows of the recipients are made when they are written.
struct Dialed {
    detail: AttemptDetail,
    recipients: Concerned,
}

/// The recipients that were left when an address was tried, by index.
enum Concerned {
    /// Each has the answer for the address. The addresses that failed one after
    /// the other share their list, for there can be many.
    Alike(Arc<[usize]>),
    /// One without an answer of its own has that for the address, or else the one
    /// that decided.
    Each(Vec<(usize, Option<Answer>)>),
}

/// How a server was used.
enum Used<S> {
    /// As a new connection would.
    Well,
    /// The connection had ended while it waited.
    WasGone(Box<Connection<S>>),
}

/// What was looked up of the TLSA records of a server.
struct Records {
    tlsa: Tlsa,
    /// What is recorded of them.
    policy: AppliedPolicy,
}

/// How the message goes to a server, and what is recorded of why.
struct Terms {
    demands: Demands,
    policy: AppliedPolicy,
    way: TlsWay,
    /// Since when the server is remembered by this way once the way worked, if it
    /// is to be: the time of the handshake that failed.
    learned_at_unix_ms: Option<i64>,
}

/// A connection that gave no session.
struct Missed<S> {
    tried: Tried,
    /// Why the recipients wait, if nothing else reaches the address.
    reason: Answer,
    place: Place<S>,
    /// Why not. None when there was no connection.
    failure: Option<Failure>,
    fault: Option<Fault>,
}

impl<S> Missed<S> {
    /// Whether `way` failed, by which the server is remembered: nothing says so
    /// that would have come whatever the way.
    fn speaks_against(&self, way: TlsWay) -> bool {
        match (way, &self.failure) {
            (TlsWay::Classical(FallbackCause::Memory), _) => self.fault.is_some(),
            (TlsWay::Plaintext(FallbackCause::Memory), Some(Failure::Refused(reply))) => {
                reply.command != AnsweredCommand::Connect
            }
            (TlsWay::Plaintext(FallbackCause::Memory), failure) => failure.is_some(),
            (
                TlsWay::Offered
                | TlsWay::Classical(FallbackCause::Failure)
                | TlsWay::Plaintext(FallbackCause::Failure),
                _,
            ) => false,
        }
    }
}

/// What the first thing said in a session without TLS, after TLS failed, shows of
/// its server.
#[derive(Clone, Copy)]
enum Lesson {
    /// It can be had so.
    Works,
    /// It cannot, though it is remembered by that.
    Fails,
}

impl Lesson {
    /// That of `sent` over a connection made by `way`, if there is one: the first
    /// transaction of the session, or one after none whose sender was taken.
    fn of(sent: &Transaction, way: TlsWay) -> Option<Self> {
        match way {
            TlsWay::Plaintext(_) if sent.took_sender => Some(Self::Works),
            TlsWay::Plaintext(FallbackCause::Memory)
                if sent.broken.is_some() || sent.verdicts.iter().any(is_of_sender) =>
            {
                Some(Self::Fails)
            }
            TlsWay::Offered | TlsWay::Classical(_) | TlsWay::Plaintext(_) => None,
        }
    }
}

/// What a server was to the attempt.
enum Tried {
    Server,
    /// This one.
    Ourselves,
}

pub(super) struct Attempt<'a, N: Network> {
    shared: &'a Arc<Shared<N>>,
    claim: &'a Claim,
    /// Whether DNSSEC proves which servers the domain has.
    is_secure: bool,
    /// The names of the domain a certificate may have under DANE.
    names: Arc<[String]>,
    /// The servers that may be tried.
    servers: Vec<DomainName>,
    /// What the policy of the domain asks of each of them, once it was asked
    /// for.
    asked: Option<BTreeMap<DomainName, Asked>>,
    /// The policy of the domain that is in force, if it asks for anything.
    policy: AppliedPolicy,
    /// Whether that policy or the TLSA records of a server are to be met, or
    /// cannot be told. What the DNS says without a proof is not final then.
    is_bound: bool,
    /// Why the one the domain has now was not had.
    policy_failure: Option<TlsFailure>,
    /// What the certificates are checked by, once a policy asks for that.
    authorities: Option<TrustAnchors>,
    is_hosted: bool,
    deadline: Deadline,
    message: Option<Released<'a>>,
    standings: Vec<Standing>,
    dialed: Vec<Dialed>,
    /// How many addresses were connected to, and how many servers took a
    /// session.
    addresses: usize,
    sessions: usize,
    is_connected: bool,
    /// Whether a server had no room for a connection.
    is_full: bool,
    /// Whether the domain waits for a place there.
    waits: bool,
    /// Whether the DNS did not say where the domain or a server is.
    is_unresolved: bool,
    /// Whether the DNS gave no answer about a server, which takes the longest
    /// of all.
    is_unanswered: bool,
    /// Whether the domain has a server that was not asked for another reason.
    is_unasked: bool,
    /// Whether a server has addresses of a family alone that no mail leaves over
    /// now.
    has_unused: bool,
    /// Whether a server had addresses of no use alone.
    has_unreachable: bool,
    is_ourselves: bool,
    /// Whether DNSSEC proves that.
    is_ourselves_proven: bool,
    /// How many servers were left without a connection.
    left: usize,
    /// Whether a server could not be asked, for what the DNS says of it.
    is_passed_over: bool,
    is_implicit: bool,
}

impl<'a, N: Network> Attempt<'a, N> {
    pub(super) fn new(shared: &'a Arc<Shared<N>>, claim: &'a Claim) -> Self {
        Self {
            shared,
            claim,
            is_secure: false,
            names: Arc::default(),
            servers: Vec::new(),
            asked: None,
            policy: AppliedPolicy::None,
            is_bound: false,
            policy_failure: None,
            authorities: None,
            is_hosted: (shared.site.is_hosted)(&claim.domain),
            deadline: Deadline::start(),
            message: None,
            standings: claim
                .recipients
                .iter()
                .map(|_| Standing::default())
                .collect(),
            dialed: Vec::new(),
            addresses: 0,
            sessions: 0,
            is_connected: false,
            is_full: false,
            waits: false,
            is_unresolved: false,
            is_unanswered: false,
            is_unasked: false,
            has_unused: false,
            has_unreachable: false,
            is_ourselves: false,
            is_ourselves_proven: false,
            left: 0,
            is_passed_over: false,
            is_implicit: false,
        }
    }

    /// Makes the attempt.
    pub(super) async fn run(&mut self) -> Ended {
        let is_unfinished = match self.deliver().await {
            Err(Leave::Full) if self.waits => return Ended::Full,
            Err(Leave::Full | Leave::Crowded) => return Ended::Crowded,
            Err(Leave::NotNow) => false,
            Ok(()) => self.standings.iter().any(Standing::is_left),
        };
        self.shared.connections.stop_waiting(&self.claim.domain);
        self.write_rows().await;
        match (self.is_connected, self.addresses) {
            _ if is_unfinished => Ended::Unfinished,
            (true, _) => Ended::Reached,
            (false, 0) if !self.is_unanswered => Ended::NotDialed,
            (false, _) => Ended::Unreached,
        }
    }

    /// Ends the attempt after it panicked: what the servers said before holds,
    /// and the others are deferred.
    pub(super) async fn give_up(&mut self) {
        self.shared.connections.stop_waiting(&self.claim.domain);
        for standing in &mut self.standings {
            standing.put_off(Answer::Own(OwnCause::Internal));
        }
        self.end_turns();
        // The worker leaves nothing else undone when the store closes.
        let _ = self.settle(false, &mut None).await;
    }

    async fn deliver(&mut self) -> Result<(), Leave> {
        let (network, site) = (&self.shared.network, &self.shared.site);
        let mut route = match Route::find(network, &self.claim.domain).await {
            Ok(route) => route,
            Err(Nowhere {
                cause: OwnCause::NoDnsAnswer,
                ..
            }) => {
                self.is_unresolved = true;
                return self.settle(false, &mut None).await;
            }
            Err(Nowhere { cause, is_secure }) => {
                if !is_secure {
                    self.find_policy().await?;
                }
                let ended = match self.is_bound {
                    true => AttemptResult::Deferred(Answer::Own(cause)),
                    false => AttemptResult::Refused(Answer::Own(cause)),
                };
                for standing in &mut self.standings {
                    standing.ended = Some(ended.clone());
                }
                return self.settle(false, &mut None).await;
            }
        };
        self.is_secure = route.is_secure;
        if route.is_secure {
            self.names = std::mem::take(&mut route.names).into();
            route.keep(&site.mail_host, |_| false);
            self.servers = route.servers().cloned().collect();
        } else {
            // Most servers need it then, and it says which ones to look at.
            let policy = self.find_policy().await?;
            route.keep(&site.mail_host, |server| {
                asked(policy.as_deref(), server).rules_out().is_some()
            });
            self.servers = route.servers().cloned().collect();
            self.note_asked(policy.as_deref());
        }
        self.is_implicit = route.is_implicit;
        self.is_unasked = route.has_others;
        'route: while let Some(group) = route.next_group(network).await {
            self.is_unresolved |= group.is_unresolved;
            // One that hosts the domain by now takes its mail as any other.
            if !self.is_hosted && self.finds_ourselves(&group).await? {
                break;
            }
            let mut servers = group.servers.into_iter();
            while let Some(server) = servers.next() {
                let has_next = servers.len() > 0 || route.has_next();
                match self.try_server(&server, has_next).await? {
                    Tried::Server if self.may_go_on() && !self.leaves_some_for_later() => {}
                    Tried::Server => {
                        self.is_unasked |= has_next;
                        break 'route;
                    }
                    Tried::Ourselves => {
                        self.is_ourselves = true;
                        self.look_for_what_binds().await?;
                        break 'route;
                    }
                }
            }
        }
        let has_none_ended = self.standings.iter().all(|one| one.ended.is_none());
        let is_any_left = self.standings.iter().any(Standing::is_left);
        if self.is_full && self.addresses == 0 && has_none_ended && is_any_left {
            return Err(Leave::Full);
        }
        self.end_turns();
        self.settle(false, &mut None).await
    }

    /// Whether this server is in `group`, which ends the attempt. Notes then
    /// what may keep that from being final.
    async fn finds_ourselves(&mut self, group: &Group) -> Result<bool, Leave> {
        let mail_host = &self.shared.site.mail_host;
        let is_named = group.servers.iter().any(|one| one.name == *mail_host);
        if !is_named && !group.servers.iter().any(|one| one.is_own) {
            return Ok(false);
        }
        self.is_ourselves = true;
        self.is_ourselves_proven = is_named && self.is_secure;
        if !is_named {
            self.look_for_what_binds().await?;
        }
        Ok(true)
    }

    /// Looks for what has the mail wait where this server was found by an address
    /// or a greeting, as far as the first thing. Either may be forged, to have
    /// the mail bounce that another server of the domain would take under DANE.
    async fn look_for_what_binds(&mut self) -> Result<(), Leave> {
        let mail_host = &self.shared.site.mail_host;
        for server in self.servers.clone() {
            if self.is_bound {
                return Ok(());
            }
            if server != *mail_host {
                self.look_up_records(&server).await;
            }
        }
        if !self.is_bound && self.asked.is_none() {
            self.find_policy().await?;
        }
        Ok(())
    }

    /// Looks up the TLSA records of `server`.
    async fn look_up_records(&mut self, server: &DomainName) -> Records {
        let looking = self.shared.network.dane(server);
        let deadline = &mut self.deadline;
        let found = deadline.within(OUTBOUND_TRANSACTION_TIMEOUT, looking).await;
        let (tlsa, policy) = match found {
            Some(Ok(Dane::DoesNotApply)) => (Tlsa::None, AppliedPolicy::None),
            Some(Ok(Dane::Applies(found))) => {
                let as_text = found.records.iter().map(ToString::to_string);
                let policy = AppliedPolicy::dane(&found.base, as_text);
                let tlsa = match UsableRecords::of(&found) {
                    None => Tlsa::Unusable,
                    // What DNSSEC proves of the domain (RFC 7672, section 3.2.2).
                    Some(records) if records.need_a_name() => Tlsa::Usable {
                        names: std::iter::once(found.base)
                            .chain(self.names.iter().cloned())
                            .collect(),
                        records: Arc::new(records),
                    },
                    Some(records) => Tlsa::Usable {
                        names: Arc::default(),
                        records: Arc::new(records),
                    },
                };
                (tlsa, policy)
            }
            undecided @ (Some(Err(_)) | None) => {
                let is_bogus = matches!(undecided, Some(Err(Undecided::Bogus)));
                self.is_unanswered |= !is_bogus;
                let none = std::iter::empty();
                (
                    Tlsa::Undecided { is_bogus },
                    AppliedPolicy::dane(server.as_str(), none),
                )
            }
        };
        self.is_bound |= tlsa != Tlsa::None;
        Records { tlsa, policy }
    }

    /// Notes what `policy`, that of the domain, asks of each server.
    fn note_asked(&mut self, policy: Option<&Policy>) {
        let of_each = self
            .servers
            .iter()
            .map(|server| (server.clone(), asked(policy, server)));
        self.asked = Some(of_each.collect());
    }

    /// Finds the policy of the domain, and notes what it asks of the attempt.
    /// None when it cannot be told.
    async fn find_policy(&mut self) -> Result<Option<Arc<Policy>>, Leave> {
        let Shared { network, site, .. } = &**self.shared;
        let message = self.claim.message;
        let mut asking = pin!(network.policy_of(&self.claim.domain));
        let deadline = &mut self.deadline;
        let soon = deadline.within(OUTBOUND_POLICY_PATIENCE, &mut asking).await;
        let found = match soon {
            Some(found) => Some(found),
            None => {
                match self.shared.policy_waits.try_acquire() {
                    Ok(_place) => deadline.within(OUTBOUND_TRANSACTION_TIMEOUT, asking).await,
                    Err(_) if self.dialed.is_empty() => return Err(Leave::Crowded),
                    // A server was tried or left, which counts as a try.
                    Err(_) => None,
                }
            }
        };
        let found = match found {
            Some(Ok(found)) => Some(found),
            Some(Err(error)) => {
                tracing::error!(%message, %error, "the kept policy of a domain cannot be read");
                None
            }
            None => None,
        };
        if let Some(found) = &found {
            if let Some(error) = &found.unread {
                tracing::error!(%message, %error, "a kept policy cannot be read and is replaced");
            }
            if let Some(error) = &found.not_kept {
                tracing::error!(%message, %error, "the policy of a domain is not kept");
                (site.happened)(Event::PolicyNotKept);
            }
            if let Some(failure) = &found.failure {
                let kind = match failure.kind {
                    FailureKind::Fetch => TlsFailureKind::StsPolicyFetch,
                    FailureKind::Certificate => TlsFailureKind::StsWebpkiInvalid,
                    FailureKind::InvalidPolicy => TlsFailureKind::StsPolicyInvalid,
                    FailureKind::Local => {
                        // The reason may name the domain.
                        tracing::error!(
                            %message,
                            "the policy of a domain cannot be fetched, for a fault of this server"
                        );
                        TlsFailureKind::Local
                    }
                };
                self.policy_failure = Some(TlsFailure::new(kind, &failure.reason));
            }
            let in_force = found.policy.as_ref();
            self.policy = in_force.map_or(AppliedPolicy::None, |kept| self.applied(kept));
        }
        if self.policy != AppliedPolicy::None {
            self.authorities = match network.authorities().await {
                Ok(authorities) => Some(authorities),
                Err(error) => {
                    tracing::error!(%message, %error, "no certificate of a mail server can be checked");
                    None
                }
            };
        }
        // The mode is the same for every server.
        self.is_bound |= asked(found.as_deref(), &self.claim.domain).is_binding();
        Ok(found)
    }

    fn applied(&self, kept: &KeptPolicy) -> AppliedPolicy {
        let mode = match kept.policy.mode() {
            MtaStsMode::None => return AppliedPolicy::None,
            MtaStsMode::Testing => PolicyMode::Testing,
            MtaStsMode::Enforce => PolicyMode::Enforce,
        };
        AppliedPolicy::MtaSts {
            domain: self.claim.domain.to_string(),
            id: kept.id.as_str().to_owned(),
            mode,
        }
    }

    /// Whether the message may go now to `server`, which has these `records`, and
    /// how.
    fn choose(&self, server: &DomainName, records: &Records) -> Choice {
        decide(Known {
            requirement: self.claim.tls,
            is_secure: self.is_secure,
            tlsa: &records.tlsa,
            asked: self.asked_of(server),
            authorities: self.authorities.as_ref(),
        })
    }

    fn asked_of(&self, server: &DomainName) -> Option<Asked> {
        self.asked.as_ref()?.get(server).copied()
    }

    /// How the message goes to a server with these `records`, by `demands`.
    fn terms(&self, demands: Demands, records: &Records) -> Terms {
        Terms {
            policy: match demands.basis {
                Basis::Nothing => AppliedPolicy::None,
                Basis::Dane => records.policy.clone(),
                Basis::MtaSts(_) => self.policy.clone(),
            },
            demands,
            way: TlsWay::Offered,
            learned_at_unix_ms: None,
        }
    }

    /// Notes that `server`, which has these `records`, is not connected to. It
    /// counts as none that was tried. Each row takes memory for every recipient,
    /// so the first ones alone have theirs.
    fn leave(&mut self, server: &Server, records: &Records, unmet: Unmet) {
        let answer = Answer::Own(unmet.cause());
        let recipients = self.put_off_all(&answer);
        self.left += 1;
        if self.left > OUTBOUND_SERVERS_LEFT_PER_TRY_MAX {
            return;
        }
        let detail = AttemptDetail {
            mx: server.name.to_string(),
            address: None,
            source: None,
            way: TlsWay::Offered,
            protection: Protection::Undecided,
            policy: match unmet.is_of_records() {
                true => records.policy.clone(),
                false => self.policy.clone(),
            },
            failure: Some(unmet.failure()),
            policy_failure: self.policy_failure.clone(),
            answer: Some(answer),
        };
        self.push(detail, recipients);
    }

    /// Notes `answer` for the recipients that are left, and returns them.
    fn put_off_all(&mut self, answer: &Answer) -> Concerned {
        let left = self.left();
        for &index in left.iter() {
            self.standings[index].put_off(answer.clone());
        }
        Concerned::Alike(left)
    }

    /// The recipients that are left.
    fn left(&self) -> Arc<[usize]> {
        let left = self.standings.iter().enumerate();
        let left = left.filter(|(_, standing)| standing.is_left());
        let left: Vec<usize> = left.map(|(index, _)| index).collect();
        match self.dialed.last().map(|last| &last.recipients) {
            Some(Concerned::Alike(last)) if **last == *left => Arc::clone(last),
            _ => left.into(),
        }
    }

    fn push(&mut self, detail: AttemptDetail, recipients: Concerned) {
        self.dialed.push(Dialed { detail, recipients });
    }

    /// Whether a server decided over some recipients for good, and others still
    /// wait for their turn there: they come back to it without a try, and there are
    /// fewer each time. Another server of the domain is for when it takes no mail:
    /// what that one says of them could end them.
    fn leaves_some_for_later(&self) -> bool {
        let waits = self.standings.iter().any(|one| one.waits_for_turn);
        waits && self.standings.iter().any(Standing::is_final)
    }

    /// Ends the wait of those that had no turn, unless they are left for later:
    /// they are put off as any other.
    fn end_turns(&mut self) {
        if self.leaves_some_for_later() {
            return;
        }
        for standing in &mut self.standings {
            if std::mem::take(&mut standing.waits_for_turn) && standing.later.is_none() {
                standing.put_off(Answer::Own(OwnCause::NoTurn));
            }
        }
    }

    /// Whether another server may be tried, if there is one.
    fn may_go_on(&self) -> bool {
        self.addresses < OUTBOUND_ADDRESSES_PER_TRY_MAX
            && self.sessions < OUTBOUND_SESSIONS_PER_TRY_MAX
            && !self.deadline.is_over()
            && self.standings.iter().any(Standing::is_left)
    }

    async fn try_server(&mut self, server: &Server, has_next: bool) -> Result<Tried, Leave> {
        if server.is_unresolved {
            // There is nowhere to go, whatever its records say, and to ask for
            // them takes the same questions again.
            self.is_unanswered = true;
            return Ok(Tried::Server);
        }
        let asked = self.asked_of(&server.name);
        let records = match asked.and_then(Asked::rules_out) {
            // Nothing they say would change that.
            Some(_) if !self.is_secure => Records {
                tlsa: Tlsa::None,
                policy: AppliedPolicy::None,
            },
            _ => self.look_up_records(&server.name).await,
        };
        let mut choice = self.choose(&server.name, &records);
        if choice == Choice::Ask {
            let policy = self.find_policy().await?;
            self.note_asked(policy.as_deref());
            drop(policy);
            choice = self.choose(&server.name, &records);
        }
        let mut terms = match choice {
            Choice::Go(demands) => self.terms(demands, &records),
            Choice::Leave(unmet) => {
                self.leave(server, &records, unmet);
                return Ok(Tried::Server);
            }
            // It was asked for.
            Choice::Ask => return Ok(Tried::Server),
        };
        self.has_unreachable |= server.has_unreachable;
        let (mut order, first) = self.begin_order(&server.name, &terms).await;
        terms.way = first;
        let addresses = server.ways((self.shared.site.sources)());
        let mut ways: Vec<Way> = addresses
            .into_iter()
            .map(|(address, source)| Way {
                server: server.name.clone(),
                address,
                source,
                transport: terms.demands.transport.clone(),
                groups: groups_of(first),
                may_be_ourselves: self.is_hosted,
            })
            .collect();
        if ways.is_empty() {
            self.has_unused |= !server.addresses.is_empty();
            self.is_passed_over = true;
            return Ok(Tried::Server);
        }
        let connections = &self.shared.connections;
        let mut place = match connections.find(&server.name, &ways, &self.claim.domain) {
            Found::Full { waits } => {
                self.is_full = true;
                self.waits |= waits;
                return Ok(Tried::Server);
            }
            Found::Room(place) => place,
            Found::Instead(connection) => connection.end().await,
            Found::Idle(connection) => {
                let way = connection.way.clone();
                match self.hand_over(*connection, &terms, has_next).await? {
                    Used::Well => return Ok(Tried::Server),
                    Used::WasGone(connection) => {
                        // The same address first: it was there a moment ago.
                        ways.sort_by_key(|other| *other != way);
                        connection.place
                    }
                }
            }
        };
        if self.message().await?.is_none() {
            return Ok(Tried::Server);
        }
        for (at, way) in ways.into_iter().enumerate() {
            if !self.may_go_on() || !self.is_still_awaited().await? {
                break;
            }
            if at > 0 {
                (order, terms.way) = self.begin_order(&server.name, &terms).await;
                terms.learned_at_unix_ms = None;
            }
            self.addresses += 1;
            // Why each way failed, which is of no account once one does not.
            let mut reasons = Vec::new();
            loop {
                let way = Way {
                    groups: groups_of(terms.way),
                    ..way.clone()
                };
                let missed = match self.open(way, &terms, place).await {
                    Ok(connection) => {
                        let protection = connection.session.protection();
                        if matches!(protection, Protection::Tls { .. }) {
                            let way = TlsFallback::Classical;
                            self.learn(&server.name, way, &terms).await;
                            if terms.way == TlsWay::Offered && order.is_known_without_tls() {
                                self.forget(&server.name).await;
                            }
                        }
                        self.hand_over(connection, &terms, has_next).await?;
                        return Ok(Tried::Server);
                    }
                    Err(missed) => missed,
                };
                if missed.speaks_against(terms.way) {
                    self.forget(&server.name).await;
                }
                if matches!(missed.tried, Tried::Ourselves) {
                    // What failed before may be why it is taken for this one.
                    for reason in &reasons {
                        self.put_off_all(reason);
                    }
                    return Ok(Tried::Ourselves);
                }
                place = missed.place;
                reasons.push(missed.reason);
                let next = missed.fault.and_then(|fault| order.after(fault));
                let Some(next) = next.filter(|_| !self.deadline.is_over()) else {
                    break;
                };
                if !self.is_still_awaited().await? {
                    break;
                }
                terms.way = next;
                let is_kept = match next {
                    TlsWay::Offered => false,
                    TlsWay::Classical(_) => true,
                    TlsWay::Plaintext(_) => order.is_version_refused(),
                };
                let now = self.shared.clock.now_unix_ms();
                terms.learned_at_unix_ms = is_kept.then_some(now);
            }
            for reason in &reasons {
                self.put_off_all(reason);
            }
        }
        Ok(Tried::Server)
    }

    /// Whether anybody is left to make a connection for. Those before it took their
    /// time, and who unsubscribed meanwhile needs no other.
    async fn is_still_awaited(&mut self) -> Result<bool, Leave> {
        if !self.dialed.is_empty() {
            let left = self.left();
            self.look_again(&left).await?;
        }
        Ok(self.standings.iter().any(Standing::is_left))
    }

    /// Looks up the recipients at `chosen` once more, and notes who gets nothing
    /// now. Whether that is any of them.
    async fn look_again(&mut self, chosen: &[usize]) -> Result<bool, Leave> {
        let claimed = &self.claim.recipients;
        let is_chosen = |delivery| chosen.iter().any(|at| claimed[*at].delivery == delivery);
        let looked = look_up(self.shared, self.claim, is_chosen).await;
        let looked = looked.ok_or(Leave::NotNow)?;
        let mut is_any_out = false;
        for &index in chosen {
            let delivery = claimed[index].delivery;
            if looked.is_out(delivery) {
                let standing = &mut self.standings[index];
                standing.is_committed = looked.is_over(delivery);
                standing.is_out = true;
                standing.waits_for_turn = false;
                is_any_out = true;
            }
        }
        Ok(is_any_out)
    }

    /// The order of the connections to an address of `server`, for a message that
    /// goes there as `terms` ask, and what the first one is made with.
    async fn begin_order(&self, server: &DomainName, terms: &Terms) -> (Order, TlsWay) {
        let Shared {
            store,
            clock,
            tls,
            fallbacks,
            ..
        } = &**self.shared;
        let read = fallbacks.read(store, server, clock.now_unix_ms()).await;
        let remembered = read.unwrap_or_else(|error| {
            let message = self.claim.message;
            tracing::error!(%message, %error, "what a mail server is remembered by cannot be read");
            None
        });
        let allows_plaintext = terms.demands.transport.allows_plaintext;
        let offer = tls.offer(Groups::AsSet, allows_plaintext);
        let has_post_quantum = offer.is_ok_and(|offer| offer.has_post_quantum());
        Order::begin(remembered, allows_plaintext, has_post_quantum)
    }

    /// Learns `lesson` of `server`, from a session as `terms` ask.
    async fn learn_plaintext(&self, server: &DomainName, lesson: Lesson, terms: &Terms) {
        match lesson {
            Lesson::Works => self.learn(server, TlsFallback::Plaintext, terms).await,
            Lesson::Fails => self.forget(server).await,
        }
    }

    /// Remembers `server` by `way`, if `terms` have it learned.
    async fn learn(&self, server: &DomainName, way: TlsFallback, terms: &Terms) {
        let Some(since) = terms.learned_at_unix_ms else {
            return;
        };
        let Shared {
            store, fallbacks, ..
        } = &**self.shared;
        if let Err(error) = fallbacks.remember(store, server, way, since).await {
            let message = self.claim.message;
            tracing::error!(%message, %error, "a mail server may not be remembered by what reached it");
        }
    }

    async fn forget(&self, server: &DomainName) {
        let Shared {
            store, fallbacks, ..
        } = &**self.shared;
        if let Err(error) = fallbacks.forget(store, server).await {
            let message = self.claim.message;
            tracing::error!(%message, %error, "what a mail server is remembered by may not be forgotten");
        }
    }

    /// The message, which is read when a server has room for it. Without one
    /// its recipients have their result.
    async fn message(&mut self) -> Result<Option<Released<'a>>, Leave> {
        if self.message.is_none() {
            let Shared {
                store, site, clock, ..
            } = &**self.shared;
            match release(store, site, clock.now_unix_ms(), self.claim).await {
                Ok(message) => self.message = Some(message),
                Err(error) => self.cannot_leave(&error)?,
            }
        }
        Ok(self.message.clone())
    }

    /// What of `message` leaves for the recipient at `place`. Without it those
    /// that are left have their result.
    async fn copy_of(
        &mut self,
        message: &Released<'a>,
        place: usize,
    ) -> Result<Option<Arc<Outgoing<'a>>>, Leave> {
        let Shared { store, site, .. } = &**self.shared;
        match message.for_recipient(store, site, place).await {
            Ok(copy) => Ok(Some(copy)),
            Err(error) => self.cannot_leave(&error).map(|()| None),
        }
    }

    /// Gives the recipients that are left the result of `error`, unless it is of
    /// the moment.
    fn cannot_leave(&mut self, error: &ReleaseError) -> Result<(), Leave> {
        let message = self.claim.message;
        if error.is_of_the_moment() {
            tracing::info!(%message, %error, "an outbound message does not leave now");
            return Err(Leave::NotNow);
        }
        tracing::error!(%message, %error, "an outbound message cannot leave");
        let left = self.standings.iter_mut();
        for standing in left.filter(|standing| standing.is_left()) {
            standing.ended = Some(error.result());
        }
        Ok(())
    }

    /// Opens a session by `way`, which is as `terms` ask. What fails is recorded
    /// for the recipients that are left, and returned with what the server is.
    async fn open(
        &mut self,
        way: Way,
        terms: &Terms,
        place: Place<N::Stream>,
    ) -> Result<Connection<N::Stream>, Missed<N::Stream>> {
        let Shared {
            network, site, tls, ..
        } = &**self.shared;
        let connecting = network.connect(way.address, way.source);
        let connected = self
            .deadline
            .within(OUTBOUND_CONNECT_TIMEOUT, connecting)
            .await;
        let (answer, failure, protection, tls, fault) = match connected {
            Some(Ok(stream)) => {
                self.is_connected = true;
                let opening = Opening {
                    mail_host: &site.mail_host,
                    server: &way.server,
                    transport: &way.transport,
                    groups: way.groups,
                    tls,
                    may_be_ourselves: way.may_be_ourselves,
                };
                match ClientSession::open(stream, opening, &mut self.deadline).await {
                    Ok(session) => {
                        return Ok(Connection {
                            session,
                            way,
                            used: 0,
                            place,
                        });
                    }
                    Err(not_opened) => {
                        let NotOpened {
                            failure,
                            protection,
                            tls,
                            fault,
                        } = *not_opened;
                        let answer = match (&tls, terms.demands.basis.unmet()) {
                            // The policy has the message wait, whatever words
                            // the server found for it.
                            (Some(tls), Some(unmet)) if tls.kind != TlsFailureKind::Local => {
                                Answer::Own(unmet)
                            }
                            _ => failure.clone().into_answer(),
                        };
                        (answer, Some(failure), protection, tls, fault)
                    }
                }
            }
            Some(Err(_)) | None => (
                Answer::Own(OwnCause::NotReached),
                None,
                Protection::Undecided,
                None,
                None,
            ),
        };
        (site.happened)(Event::Connected(&protection, terms.way));
        // What a server calls itself may come from who stands between, and ends
        // no message that is not to be trusted to them.
        let tried = match failure == Some(Failure::Ourselves) && way.transport.allows_plaintext {
            true => Tried::Ourselves,
            false => Tried::Server,
        };
        let reason = match &failure {
            Some(Failure::Refused(reply)) if is_plaintext(terms.way) && is_early(reply) => {
                Answer::Own(OwnCause::TlsFailed)
            }
            _ => answer.clone(),
        };
        let detail = self.detail(&way, terms, protection, tls, Some(answer));
        self.push(detail, Concerned::Alike(self.left()));
        Err(Missed {
            tried,
            reason,
            place,
            failure,
            fault,
        })
    }

    /// What is known of an address that was connected to by `way`, as `terms`
    /// ask, and of `tls`, what failed there.
    fn detail(
        &self,
        way: &Way,
        terms: &Terms,
        protection: Protection,
        tls: Option<TlsFailure>,
        answer: Option<Answer>,
    ) -> AttemptDetail {
        let unmet = terms.demands.unmet;
        let before = unmet.map(Unmet::failure);
        let failure = match unmet {
            // The server may still have no TLS at all.
            Some(Unmet::NoAuthorities | Unmet::TlsaUnusable) => tls.or(before),
            _ => before.or(tls),
        };
        AttemptDetail {
            mx: way.server.to_string(),
            address: Some(way.address),
            source: way.source,
            way: terms.way,
            protection,
            policy: terms.policy.clone(),
            failure,
            policy_failure: self.policy_failure.clone(),
            answer,
        }
    }

    /// Sends the message over `connection`, which is as `terms` ask, to the
    /// recipients that are left, those with one return path in a transaction, or in
    /// as many as the server wants. Commits the results of each before the connection
    /// does anything else.
    async fn hand_over(
        &mut self,
        mut connection: Connection<N::Stream>,
        terms: &Terms,
        has_next: bool,
    ) -> Result<Used<N::Stream>, Leave> {
        let is_reused = connection.used > 0;
        let Some(message) = self.message().await? else {
            return Ok(Used::Well);
        };
        let (mut left, mut dialed) = (Vec::new(), None);
        for (index, standing) in self.standings.iter_mut().enumerate() {
            standing.waits_for_turn = standing.is_left();
            if standing.waits_for_turn {
                left.push(index);
            }
        }
        let mut connection = loop {
            let chosen = self.next_turn(&message, &mut left).await?;
            let Some(first) = chosen.first().copied() else {
                break connection;
            };
            let Some(copy) = self.copy_of(&message, first).await? else {
                return Ok(Used::Well);
            };
            let session = &mut connection.session;
            let may_want_tls = is_plaintext(terms.way) && !session.has_taken_sender();
            let sent = session.send(&copy, &chosen, &mut self.deadline).await;
            drop(copy);
            let lesson = Lesson::of(&sent, terms.way).filter(|_| may_want_tls);
            let took_sender = session.is_in_transaction() || sent.was_sent;
            let is_over = self.deadline.is_over();
            let is_put_off = |verdict: &Verdict| matches!(verdict, Verdict::Later(_));
            let was_cut = sent.broken.is_some() && sent.verdicts.iter().all(is_put_off);
            let row = match dialed {
                None if is_reused && !took_sender && sent.said_nothing() && !is_over => {
                    for standing in &mut self.standings {
                        standing.waits_for_turn = false;
                    }
                    return Ok(Used::WasGone(Box::new(connection)));
                }
                // It had enough after those before, and heard nothing of these.
                Some(_) if !took_sender && was_cut => return Ok(Used::Well),
                Some(row) => row,
                None => {
                    self.sessions += 1;
                    self.addresses += usize::from(is_reused);
                    self.is_connected = true;
                    let protection = connection.session.protection().clone();
                    (self.shared.site.happened)(Event::Connected(&protection, terms.way));
                    // Without a policy nobody asked for more.
                    let shortfall = connection.session.shortfall();
                    let shortfall = shortfall.filter(|_| terms.demands.basis != Basis::Nothing);
                    let shortfall = shortfall.cloned();
                    let way = &connection.way;
                    let detail = self.detail(way, terms, protection, shortfall, None);
                    self.push(detail, Concerned::Each(Vec::new()));
                    *dialed.insert(self.dialed.len() - 1)
                }
            };
            connection.used += 1;
            for (index, verdict) in chosen.into_iter().zip(sent.verdicts) {
                let answer = self.note(index, verdict, sent.was_sent, may_want_tls);
                if let Concerned::Each(each) = &mut self.dialed[row].recipients
                    && !self.standings[index].waits_for_turn
                {
                    each.push((index, answer));
                }
            }
            let server = connection.way.server.clone();
            let mut kept = Some(connection);
            let goes_on = has_next && self.may_go_on();
            self.is_unasked |= has_next && !goes_on;
            self.settle(goes_on, &mut kept).await?;
            // Not before: until the results are committed a restart sends the
            // message again.
            if let Some(lesson) = lesson {
                self.learn_plaintext(&server, lesson, terms).await;
            }
            // Gone when the results could not be committed at once.
            let Some(next) = kept else {
                return Ok(Used::Well);
            };
            if sent.broken.is_some() {
                return Ok(Used::Well);
            }
            connection = next;
            left.retain(|index| self.standings[*index].waits_for_turn);
            if left.is_empty()
                || connection.used >= OUTBOUND_MESSAGES_PER_CONNECTION_MAX
                || self.deadline.is_over()
            {
                break connection;
            }
            if !connection.session.reset(&mut self.deadline).await {
                return Ok(Used::Well);
            }
        };
        // Nobody waits for the message any more, but its place in the spool.
        drop(message);
        let resetting = connection.session.reset(&mut self.deadline);
        let is_clean = timeout(OUTBOUND_QUIT_TIMEOUT, resetting).await;
        let over = if is_clean.unwrap_or(false) {
            connection.session.rest();
            self.shared.connections.keep(connection)
        } else {
            Some(connection)
        };
        if let Some(connection) = over {
            drop(connection.end().await);
        }
        Ok(Used::Well)
    }

    /// Those of `left` whose turn it is, with one return path. Each is looked up once
    /// more: a server may have taken its time over those before, and who
    /// unsubscribed meanwhile gets nothing. They are out of `left` then. Empty when
    /// nobody is left.
    async fn next_turn(
        &mut self,
        message: &Released<'a>,
        left: &mut Vec<usize>,
    ) -> Result<Vec<usize>, Leave> {
        loop {
            let path_of = |index: &usize| &message.recipients()[*index].return_path;
            let path = left.first().map(path_of);
            let of_one_path = left.iter().filter(|index| Some(path_of(index)) == path);
            let chosen: Vec<usize> = of_one_path.copied().collect();
            if chosen.is_empty() {
                return Ok(chosen);
            }
            if !self.look_again(&chosen).await? {
                return Ok(chosen);
            }
            left.retain(|index| self.standings[*index].is_left());
        }
    }

    /// Notes what a transaction gave the recipient `index`, and returns it when
    /// that does not decide.
    fn note(
        &mut self,
        index: usize,
        verdict: Verdict,
        was_sent: bool,
        may_want_tls: bool,
    ) -> Option<Answer> {
        let standing = &mut self.standings[index];
        standing.waits_for_turn = false;
        match verdict {
            Verdict::Refused(Answer::Reply(reply)) | Verdict::Later(Failure::Refused(reply))
                if may_want_tls && is_early(&reply) =>
            {
                standing.put_off(Answer::Own(OwnCause::TlsFailed));
                Some(Answer::Reply(reply))
            }
            Verdict::Delivered(reply) => {
                standing.ended = Some(AttemptResult::Delivered(Answer::Reply(reply)));
                None
            }
            Verdict::Refused(answer) => {
                standing.ended = Some(AttemptResult::Refused(answer));
                None
            }
            Verdict::Later(failure) => {
                let is_of_rcpt = matches!(
                    &failure,
                    Failure::Refused(reply) if reply.command == AnsweredCommand::RcptTo
                );
                let answer = failure.into_answer();
                if was_sent && !is_of_rcpt {
                    // The server may have the message for it: no other one gets
                    // it now.
                    standing.ended = Some(AttemptResult::Deferred(answer));
                    return None;
                }
                standing.put_off(answer.clone());
                Some(answer)
            }
            Verdict::Lacks(cause) => {
                standing.lacks = Some(cause);
                Some(Answer::Own(cause))
            }
            Verdict::InAnother(reply) => {
                standing.waits_for_turn = true;
                standing.put_off(Answer::Reply(reply));
                None
            }
        }
    }

    /// What the attempt gave a recipient no server decided about. It is final
    /// only when each server of the domain is known, and was asked or cannot be.
    fn conclude(&self, standing: &Standing) -> AttemptResult {
        if let Some(answer) = &standing.later {
            return AttemptResult::Deferred(answer.clone());
        }
        let is_partial = self.is_unresolved || self.is_full || self.has_unused || self.is_unasked;
        // That one lacks an extension was said by a server as the policy asks.
        let is_forgeable = (self.is_ourselves && !self.is_ourselves_proven) || self.is_passed_over;
        let cause = Answer::Own(match standing.lacks {
            Some(cause) => cause,
            None if self.is_unresolved => OwnCause::NoDnsAnswer,
            None if self.has_unused || self.is_full => OwnCause::NotReached,
            None if self.is_ourselves => OwnCause::OnlyOurselves,
            None if self.is_implicit && !self.has_unreachable => OwnCause::DomainAbsent,
            None => OwnCause::NoAddress,
        });
        match is_partial || (self.is_bound && is_forgeable) {
            true => AttemptResult::Deferred(cause),
            false => AttemptResult::Refused(cause),
        }
    }

    /// Commits the results there are, and those of the recipients left too
    /// unless another server is tried for them. Until that is done nothing else
    /// is: a commit that fails ends `connection`, and is made again until it
    /// does not.
    async fn settle(
        &mut self,
        goes_on: bool,
        connection: &mut Option<Connection<N::Stream>>,
    ) -> Result<(), Leave> {
        for index in 0..self.standings.len() {
            let standing = &self.standings[index];
            if standing.is_left() && !goes_on && !standing.waits_for_turn {
                self.standings[index].ended = Some(self.conclude(standing));
            }
        }
        // What was said before the answer that decided goes first.
        for standing in &mut self.standings {
            if standing.ended.is_some() {
                standing.later = None;
            }
        }
        let recipients = self.claim.recipients.iter().zip(&self.standings);
        let results: Vec<_> = recipients
            .filter(|(_, standing)| !standing.is_committed)
            .filter_map(|(claimed, standing)| Some((claimed.delivery, standing.ended.clone()?)))
            .collect();
        if results.is_empty() {
            return Ok(());
        }
        let Shared {
            store,
            outbound,
            clock,
            site,
            ..
        } = &**self.shared;
        let at_unix_ms = clock.now_unix_ms();
        let mut pause = OUTBOUND_COMMIT_RETRY_FIRST;
        let is_expired = loop {
            let committed = outbound
                .finish(store, self.claim, at_unix_ms, results.clone())
                .await;
            let message = self.claim.message;
            match committed {
                Ok(is_expired) => break is_expired,
                Err(QueueError::Store(StoreError::Closed)) => return Err(Leave::NotNow),
                Err(QueueError::Store(error)) => {
                    tracing::error!(%message, %error, "the results of a delivery are not committed yet");
                }
                Err(error) => {
                    tracing::error!(%message, %error, "the results of a delivery are refused");
                    return Err(Leave::NotNow);
                }
            }
            drop(connection.take());
            sleep(pause).await;
            pause = next_pause(pause);
        };
        for (delivery, result) in &results {
            let is_expired = is_expired && matches!(result, AttemptResult::Deferred(_));
            log(self.claim, *delivery, result, is_expired);
            (site.happened)(Event::Recipient { result, is_expired });
        }
        for standing in &mut self.standings {
            if standing.ended.is_some() {
                standing.is_committed = true;
            }
        }
        Ok(())
    }

    /// Puts the addresses that were tried in the journal, for the recipients
    /// whose result is committed. The rows wait there for their turn, so they
    /// need room first, and the attempt keeps its place until they have it.
    async fn write_rows(&mut self) {
        let at_unix_ms = self.shared.clock.now_unix_ms();
        let dialed = std::mem::take(&mut self.dialed);
        let standings = std::mem::take(&mut self.standings);
        if dialed.is_empty() || !standings.iter().any(|standing| standing.is_committed) {
            return;
        }
        for (at, Dialed { detail, .. }) in dialed.iter().enumerate() {
            // The last connection to an address says how the server was had.
            let next = dialed.get(at + 1).map(|next| &next.detail);
            let is_followed = next.is_some_and(|next| {
                detail.address.is_some() && (&next.mx, next.address) == (&detail.mx, detail.address)
            });
            if !is_followed {
                (self.shared.site.happened)(Event::Judged(detail));
            }
        }
        let message = self.claim.message;
        let wanted = bytes_of(&standings, &dialed);
        let store = &self.shared.store;
        let write = || async move {
            if let Err(error) = store.commit_due_journals().await {
                tracing::error!(%error, "the journals are not committed");
            }
        };
        let Some(room) = take_room(&self.shared.rows, wanted, write).await else {
            tracing::error!(%message, "the addresses of a delivery find no room in the journal");
            return;
        };
        let claimed = self.claim.recipients.iter();
        let of: Vec<_> = claimed.map(|one| (one.delivery, one.number)).collect();
        let standings = Arc::new(standings);
        let rows = dialed
            .into_iter()
            .flat_map(move |Dialed { detail, recipients }| {
                // It is given back with the last row.
                let _held = &room;
                let (of, standings) = (of.clone(), Arc::clone(&standings));
                let recipients = match recipients {
                    Concerned::Alike(all) => all.iter().map(|&index| (index, None)).collect(),
                    Concerned::Each(each) => each,
                };
                recipients.into_iter().filter_map(move |(index, answer)| {
                    let standing = &standings[index];
                    let (delivery, tried) = of[index];
                    let of_all = || detail.answer.clone();
                    let decided = || Some(standing.ended.as_ref()?.answer().clone());
                    let answer = answer.or_else(of_all).or_else(decided);
                    standing.is_committed.then(|| AttemptRow {
                        delivery,
                        tried,
                        at_unix_ms,
                        detail: AttemptDetail {
                            answer,
                            ..detail.clone()
                        },
                    })
                })
            });
        if let Err(error) = record_attempts(&self.shared.store, rows).await {
            tracing::error!(%message, %error, "the addresses of a delivery are not in the journal");
        }
    }
}

/// Whether `way` is without TLS, which failed before.
fn is_plaintext(way: TlsWay) -> bool {
    matches!(way, TlsWay::Plaintext(_))
}

/// Whether `reply` is to what comes before the recipients. From a server that took
/// no mail yet over a connection made without TLS because TLS failed, a refusal
/// there may be for that alone, and ends no message.
fn is_early(reply: &Reply) -> bool {
    matches!(
        reply.command,
        AnsweredCommand::Hello | AnsweredCommand::MailFrom
    )
}

/// Whether `verdict` is what the server said of the sender.
fn is_of_sender(verdict: &Verdict) -> bool {
    matches!(
        verdict,
        Verdict::Refused(Answer::Reply(reply)) | Verdict::Later(Failure::Refused(reply))
            if reply.command == AnsweredCommand::MailFrom
    )
}

/// What `policy`, that of the domain, asks of `server`. Without one it could not
/// be told.
fn asked(policy: Option<&Policy>, server: &DomainName) -> Asked {
    policy.map_or(Asked::Unknown, |policy| Asked::of(policy, server))
}

/// About what the rows of an attempt hold until they are written.
fn bytes_of(standings: &[Standing], dialed: &[Dialed]) -> usize {
    let ended = standings.iter().filter_map(|standing| {
        let result = standing.ended.as_ref()?;
        Some(result.answer())
    });
    let said = dialed.iter().flat_map(|one| {
        let of_each = match &one.recipients {
            Concerned::Alike(_) => &[][..],
            Concerned::Each(each) => each,
        };
        let of_each = of_each.iter().filter_map(|(_, answer)| answer.as_ref());
        one.detail.answer.iter().chain(of_each)
    });
    let mut last: Option<&Arc<Reply>> = None;
    let mut bytes = size_of_val(standings);
    for answer in ended.chain(said) {
        let Answer::Reply(reply) = answer else {
            continue;
        };
        // One that holds for many is held once.
        if !last.is_some_and(|last| Arc::ptr_eq(last, reply)) {
            let id = reply.remote_id.as_deref().unwrap_or_default();
            bytes += size_of::<Reply>() + reply.text.len() + id.len();
        }
        last = Some(reply);
    }
    let of_dialed = dialed.iter().map(|one| {
        let detail = &one.detail;
        let of_policy = match &detail.policy {
            AppliedPolicy::None => 0,
            AppliedPolicy::MtaSts { domain, id, .. } => domain.len() + id.len(),
            AppliedPolicy::Dane { base, records } => {
                let of_each = records
                    .iter()
                    .map(|record| size_of::<String>() + record.len());
                base.len() + of_each.sum::<usize>()
            }
        };
        let failures = detail.failure.iter().chain(&detail.policy_failure);
        let reasons: usize = failures.map(|failure| failure.reason.len()).sum();
        size_of::<Dialed>()
            + detail.mx.len()
            + of_policy
            + reasons
            + match &one.recipients {
                Concerned::Alike(all) => size_of_val(&**all),
                Concerned::Each(each) => size_of_val(each.as_slice()),
            }
    });
    bytes + of_dialed.sum::<usize>()
}

/// Takes `bytes` of `rows`, or all there can be if they are more. Has the
/// journal written while there is no room, and gives up after
/// [`OUTBOUND_ATTEMPT_ROWS_PATIENCE`].
async fn take_room<W: Future<Output = ()>>(
    rows: &Arc<Semaphore>,
    bytes: usize,
    mut write: impl FnMut() -> W,
) -> Option<OwnedSemaphorePermit> {
    let bytes = u32::try_from(bytes.min(OUTBOUND_ATTEMPT_ROWS_BYTES)).ok()?;
    let mut taking = pin!(Arc::clone(rows).acquire_many_owned(bytes));
    let taken = timeout(OUTBOUND_ATTEMPT_ROWS_PATIENCE, async {
        loop {
            tokio::select! {
                biased;
                taken = &mut taking => return taken.ok(),
                () = sleep(JOURNAL_COMMIT_INTERVAL) => write().await,
            }
        }
    });
    taken.await.ok().flatten()
}

fn next_pause(pause: Duration) -> Duration {
    (pause * 2).min(OUTBOUND_COMMIT_RETRY_MAX)
}

/// A line with what identifies the recipient in the queue, and no more.
fn log(claim: &Claim, delivery: DeliveryId, result: &AttemptResult, is_expired: bool) {
    let (outcome, is_final) = match result {
        AttemptResult::Delivered(_) => ("delivered", true),
        AttemptResult::Deferred(_) if is_expired => ("expired", false),
        AttemptResult::Deferred(_) => ("deferred", false),
        AttemptResult::Refused(_) => ("refused", true),
    };
    let message = claim.message;
    let code = match result.answer() {
        Answer::Reply(reply) => reply.code.to_string(),
        Answer::Own(cause) => {
            let code = cause.enhanced(is_final);
            format!("{}.{}.{}", code.class, code.subject, code.detail)
        }
    };
    tracing::info!(%message, %delivery, outcome, code, "delivery tried");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn rows_wait_for_room_and_have_the_journal_written() {
        let rows = Arc::new(Semaphore::new(OUTBOUND_ATTEMPT_ROWS_BYTES));
        let nothing = || std::future::ready(());
        let held = take_room(&rows, usize::MAX, nothing).await;
        let mut held = Some(held.expect("room"));
        let mut writes = 0;
        let room = take_room(&rows, 1, || {
            writes += 1;
            held = None;
            std::future::ready(())
        });
        assert!(room.await.is_some());
        assert_eq!(writes, 1);

        let _all = take_room(&rows, usize::MAX, nothing).await;
        assert!(take_room(&rows, 1, nothing).await.is_none(), "for ever");
    }
}
