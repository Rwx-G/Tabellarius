//! Takes the mail of the queue to the servers of its recipients (FR-26, AD-13).
//!
//! [`Delivery::run`] claims what is due, one message with its recipients in one
//! domain at a time, and sends it: [`Route::find`] says which servers the domain
//! has, [`decide`] whether the message may go to one and what the connection has
//! to be, and [`ClientSession`] speaks to it. Nothing is claimed while
//! [`Site::is_on`] says no.
//!
//! # The policy of a domain
//!
//! Each attempt asks [`Network::policy_of`] for the MTA-STS policy of the domain
//! of the recipients (RFC 8461). Under `enforce` no message goes to a server the
//! policy does not name, in plaintext, or past a certificate that no authority
//! of the system vouches for; what finds no other server waits, and only the end
//! of its time makes that final. `testing` changes nothing in the delivery, and
//! has what would have failed recorded. Where it cannot be told whether there is
//! a policy, the message waits too.
//!
//! What the DNS says without proof ends no message of a domain under `enforce`,
//! nor of one whose policy cannot be told: whoever forges that it takes no mail,
//! or has no server but this one, would have the mail bounce.
//!
//! A domain whose policy takes its time holds up few of the others: the attempts
//! that wait for one are bounded ([`OUTBOUND_POLICY_WAITS_MAX`]).
//!
//! # The records of a server
//!
//! Before a server is connected to, [`Network::dane`] says whether it has TLSA
//! records (RFC 7672), and they come before the policy. With usable ones the
//! message goes only past a certificate one of them vouches for. A server whose
//! records cannot be told is left: whoever blocks the answer would otherwise
//! turn them off. With records none of which is usable the connection has to be
//! TLS, and the policy says what of its certificate. The policy is asked for
//! only when something depends on it: not for a server with usable records in a
//! domain whose MX answer is `Secure`. In another one, a policy under `enforce`
//! has to name the server first.
//!
//! Without DNSSEC validation no server has records: the crate `dns` raises the
//! alert, and [`Network::ready`] has the first attempt wait for its first check,
//! or the second one when that fails.
//!
//! # A handshake that fails
//!
//! The first message of the hybrid key exchange is longer than some servers and
//! some of what stands before them let through, and some servers know no TLS that
//! is still safe. After a handshake that failed a server is connected to again
//! with classical groups alone, and after that in plaintext, where [`decide`]
//! allowed it before the first connection: [`Fault`] says which failure has which
//! of them, and each comes once. What reached the server is remembered
//! ([`TlsFallbacks`]), plaintext only if the server itself refused the version:
//! whoever cuts a handshake has the mail of that attempt in plaintext, and not
//! that of a week.
//!
//! A server that wants no session or no sender without TLS, after TLS with it
//! failed, ends no message: this server has the fault as much. Once it took a
//! sender, what it says of the next one counts as it always does.
//!
//! # At least once
//!
//! What a server said is committed before its connection does anything else. A
//! stop between the two has the message sent again: SMTP has nothing against
//! that (RFC 1047). While the process lives a result that could not be committed
//! is kept and written again, and the message is not sent again for it. Once the
//! end of a message was sent, no other server gets it in the same attempt,
//! whatever became of the reply.
//!
//! # Where a bounce goes
//!
//! Each recipient has a return path of its own: a token of its Delivery record,
//! made at each attempt, at the domain of the author ([`Site::bounce_token`]). So
//! each has a transaction of its own as well, one after the other over the same
//! connection, and a receiver that offers `DSN` is asked to report a failure and
//! to name the recipient in it.
//!
//! A server that ends the connection part of the way has those that had no turn
//! come back at once, without a try being counted, as long as the attempt gave one
//! of the others a final result.
//!
//! # Who gets nothing
//!
//! Before each attempt the recipients are looked up in the Suppression list of
//! their identity, which may have them since they were queued. One that is there
//! ends without a connection. Each is looked up once more when its turn comes: a
//! server that takes its time over the others may keep it waiting for long, and
//! only a transaction that is under way goes on. Where this server hosts the
//! domain by now, who unsubscribed counts, and what another server said of an
//! address does not ([`Outbound::suppression`]).
//!
//! # What stays apart
//!
//! A domain has a part of the attempts under way
//! ([`OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX`]), and a server a part of the
//! connections, so one that is slow holds up its own mail alone. The mail of a
//! server that has all its connections waits without a try being counted. A
//! domain that could not be reached is left alone for [`OUTBOUND_DOMAIN_PAUSE`],
//! and so is one the DNS does not answer about the servers of, and one that finds
//! too many others waiting.
//!
//! # What is signed
//!
//! Each attempt signs the bytes it sends, with the keys of that moment
//! ([`Signer`]): the last step of a release, and the only one that makes an
//! [`Outgoing`]. Mail passed on for others is not signed
//! ([`vouches_for_author`]).
//!
//! # How to unsubscribe
//!
//! Each recipient of List mail gets a copy with a link and an address of their own
//! ([`Site::unsubscribes`]), in fields each signature covers (RFC 8058). The body
//! is read and hashed once for the whole release; the fields and the signatures of
//! a copy are made when its turn comes, and one copy is held at a time.
//!
//! # What the log says
//!
//! The id of a message and of its Delivery record, the outcome and its code. No
//! address, domain or reply.

mod attempt;
mod command;
mod connections;
mod internet;
mod kept;
mod list;
mod order;
mod release;
mod route;
mod session;
mod signing;
mod transport;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use tabellarius_queue::{
    AttemptDetail, AttemptResult, Claim, LookedUp, Outbound, Protection, TlsFallbacks, TlsWay,
    Unsubscribes, WaitingRecipients,
};
use tabellarius_store::{Store, StoreError};
use tabellarius_tls::ClientTls;
use tabellarius_types::Clock;
use tabellarius_types::bounce::BounceToken;
use tabellarius_types::host::DomainName;
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{
    OUTBOUND_ATTEMPT_ROWS_BYTES, OUTBOUND_DOMAIN_PAUSE, OUTBOUND_DOMAINS_PAUSED_MAX,
    OUTBOUND_LOOK_INTERVAL, OUTBOUND_POLICY_WAITS_MAX, OUTBOUND_TRANSACTIONS_MAX,
    OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::connection::unless_panic;

use attempt::{Attempt, Ended};
use connections::{Connection, Connections};

pub use internet::Internet;
pub use kept::KeptInQueue;
pub use order::Fault;
pub use release::{Receiver, ReleaseError, ReturnPath, Unsigned};
pub use route::{Network, Nowhere, Route, Sources};
pub use session::{ClientSession, Deadline, Failure, NotOpened, Opening, Transaction, Verdict};
pub use signing::{Outgoing, ReadText, Signatures, Signer, signatures_of, vouches_for_author};
pub use transport::{Asked, Basis, Choice, Demands, Known, Tlsa, Transport, Unmet, decide};

/// What happened, for the metrics.
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    /// A recipient has a result, and it is committed.
    Recipient {
        /// What the attempt gave.
        result: &'a AttemptResult,
        /// Whether its time was over: it was not delivered, and is not tried
        /// again.
        is_expired: bool,
    },
    /// A recipient ended without an attempt, since the Suppression list of its
    /// identity has it, and that is committed.
    Suppressed,
    /// An address was connected to, or a message went over a connection that
    /// was there, and this is how it was protected, and what it was made with.
    Connected(&'a Protection, TlsWay),
    /// A message whose author this server vouches for is about to leave with
    /// these: once for all its recipients, or for each copy of List mail.
    Signed(Signatures),
    /// The same, or a server was left without a connection, and this is what the
    /// Delivery history gets to know of it. Comes at the end of the attempt, and
    /// not when its message went back to the queue.
    Judged(&'a AttemptDetail),
    /// The policy of a domain is applied, and may be forgotten at the next start.
    PolicyNotKept,
    /// An attempt panicked.
    Panicked,
    /// How many connections are open.
    Open(usize),
    /// How many recipients wait.
    Waiting(WaitingRecipients),
}

/// Makes the bounce token of a delivery.
pub type BounceTokenOf =
    Box<dyn Fn(DeliveryId) -> Result<Option<BounceToken>, StoreError> + Send + Sync>;

/// What the delivery asks of the server it is in.
pub struct Site {
    /// The name this server gives itself.
    pub mail_host: DomainName,
    /// Whether mail may leave now.
    pub is_on: Box<dyn Fn() -> bool + Send + Sync>,
    /// The addresses it leaves from now.
    pub sources: Box<dyn Fn() -> Sources + Send + Sync>,
    /// Whether this server hosts a domain now.
    pub is_hosted: Box<dyn Fn(&DomainName) -> bool + Send + Sync>,
    /// Who signs the mail.
    pub signer: Arc<Signer>,
    /// The token a bounce of a delivery comes back to; none while no key signs,
    /// and then no message leaves.
    pub bounce_token: BounceTokenOf,
    /// Whose links the copies of List mail have.
    pub unsubscribes: Arc<Unsubscribes>,
    /// The host those links are on.
    pub web_host: DomainName,
    /// Told of each event.
    pub happened: Box<dyn Fn(Event<'_>) + Send + Sync>,
}

/// What every attempt uses.
struct Shared<N: Network> {
    store: Arc<Store>,
    outbound: Arc<Outbound>,
    clock: Arc<dyn Clock>,
    tls: ClientTls,
    network: N,
    site: Site,
    connections: Arc<Connections<N::Stream>>,
    /// What reached the servers that TLS did not.
    fallbacks: Arc<TlsFallbacks>,
    /// The room for the rows of the attempts that wait for the journal, in
    /// bytes.
    rows: Arc<Semaphore>,
    /// The places of the attempts that wait for a policy for long.
    policy_waits: Semaphore,
}

/// What an attempt says once it is over.
struct Done {
    domain: DomainName,
    ended: Ended,
}

/// Until when domains are left alone, by the monotonic clock.
#[derive(Default)]
struct Pauses(BTreeMap<DomainName, Duration>);

impl Pauses {
    /// Forgets those that are over by `now`, and returns how long until the
    /// next one is.
    fn elapse(&mut self, now: Duration) -> Option<Duration> {
        self.0.retain(|_, until| *until > now);
        let first = self.0.values().min();
        first.map(|until| until.saturating_sub(now))
    }

    /// Notes at `now` how an attempt for `domain` ended.
    fn note(&mut self, domain: DomainName, ended: Ended, now: Duration) {
        match ended {
            Ended::Unreached | Ended::Crowded => {}
            // Another attempt got through meanwhile.
            Ended::Reached | Ended::Unfinished => {
                self.0.remove(&domain);
                return;
            }
            Ended::NotDialed | Ended::Full => return,
        }
        self.0.insert(domain, now + OUTBOUND_DOMAIN_PAUSE);
        if self.0.len() > OUTBOUND_DOMAINS_PAUSED_MAX {
            let first = self.0.iter().min_by_key(|(_, until)| **until);
            if let Some(first) = first.map(|(domain, _)| domain.clone()) {
                self.0.remove(&first);
            }
        }
    }
}

/// The one worker that delivers the mail of a server to others.
pub struct Delivery<N: Network> {
    shared: Arc<Shared<N>>,
    attempts: JoinSet<Done>,
    /// The connections that say goodbye.
    goodbyes: JoinSet<()>,
    /// How many attempts each domain has under way.
    running: BTreeMap<DomainName, usize>,
    paused: Pauses,
    /// When the recipients that wait were last counted.
    counted_at: Option<Duration>,
}

impl<N: Network> Delivery<N> {
    /// Nothing leaves before [`Delivery::run`].
    pub fn new(
        store: Arc<Store>,
        outbound: Arc<Outbound>,
        fallbacks: Arc<TlsFallbacks>,
        clock: Arc<dyn Clock>,
        tls: ClientTls,
        network: N,
        site: Site,
    ) -> Self {
        let connections = Arc::new(Connections::new(Arc::clone(&clock)));
        Self {
            shared: Arc::new(Shared {
                store,
                outbound,
                clock,
                tls,
                network,
                site,
                connections,
                fallbacks,
                rows: Arc::new(Semaphore::new(OUTBOUND_ATTEMPT_ROWS_BYTES)),
                policy_waits: Semaphore::new(OUTBOUND_POLICY_WAITS_MAX),
            }),
            attempts: JoinSet::new(),
            goodbyes: JoinSet::new(),
            running: BTreeMap::new(),
            paused: Pauses::default(),
            counted_at: None,
        }
    }

    /// Delivers until `stop` is cancelled, once the network is ready. The attempts under way have
    /// `patience` then, asked at that moment. One it cuts ends without the end
    /// of its message, and no try is counted.
    pub async fn run(mut self, stop: CancellationToken, patience: impl FnOnce() -> Duration) {
        let shared = Arc::clone(&self.shared);
        tokio::select! {
            () = stop.cancelled() => {}
            () = shared.network.ready() => {}
        }
        while !stop.is_cancelled() {
            let wait = self.look().await;
            tokio::select! {
                () = stop.cancelled() => {}
                () = shared.outbound.wait_queued() => {}
                () = shared.connections.changed() => {}
                Some(done) = self.attempts.join_next() => self.note(done.ok()),
                Some(_) = self.goodbyes.join_next() => {}
                () = sleep(wait) => {}
            }
        }
        self.say_goodbye(shared.connections.close());
        let finished = timeout(patience(), async {
            while self.attempts.join_next().await.is_some() {}
            while self.goodbyes.join_next().await.is_some() {}
        });
        if finished.await.is_err() {
            tracing::info!(
                attempts = self.attempts.len(),
                "deliveries are cut, and made again after the next start"
            );
            self.attempts.shutdown().await;
            self.goodbyes.shutdown().await;
        }
        (shared.site.happened)(Event::Open(shared.connections.count()));
    }

    /// Begins every attempt there is room for, and returns how long there is
    /// nothing else to do unless something happens.
    async fn look(&mut self) -> Duration {
        let shared = Arc::clone(&self.shared);
        let now = shared.clock.monotonic();
        let (expired, until_next) = shared.connections.expired();
        self.say_goodbye(expired);
        let pause_left = self.paused.elapse(now);
        self.count(now).await;
        (shared.site.happened)(Event::Open(shared.connections.count()));
        let due = match (shared.site.is_on)() {
            true => self.claim_all().await,
            false => None,
        };
        let waits = [until_next, pause_left, due].into_iter().flatten();
        waits.fold(OUTBOUND_LOOK_INTERVAL, Duration::min)
    }

    /// Claims what is due, as far as there is room. Returns how long until
    /// something else is.
    async fn claim_all(&mut self) -> Option<Duration> {
        let shared = Arc::clone(&self.shared);
        while self.attempts.len() < OUTBOUND_TRANSACTIONS_MAX {
            let now = shared.clock.now_unix_ms();
            let skip = self.skipped();
            match shared.outbound.claim(&shared.store, now, &skip).await {
                Ok(Some(claim)) => self.begin(claim),
                Ok(None) => {
                    let next = shared.outbound.next_due(&shared.store, now, &skip).await;
                    let next = next.inspect_err(|error| {
                        tracing::error!(%error, "cannot read when outbound mail is due");
                    });
                    let wait = next.ok().flatten()?.saturating_sub(now);
                    // What is due by now is not claimed before the next round.
                    return Some(Duration::from_millis(wait.max(1).cast_unsigned()));
                }
                Err(error) => {
                    tracing::error!(%error, "cannot claim outbound mail");
                    return None;
                }
            }
        }
        None
    }

    /// The domains that take nothing more now.
    fn skipped(&self) -> BTreeSet<DomainName> {
        let busy = self.running.iter();
        let busy = busy.filter(|(_, count)| **count >= OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX);
        busy.map(|(domain, _)| domain.clone())
            .chain(self.paused.0.keys().cloned())
            .chain(self.shared.connections.waiting())
            .collect()
    }

    fn begin(&mut self, claim: Claim) {
        *self.running.entry(claim.domain.clone()).or_default() += 1;
        let shared = Arc::clone(&self.shared);
        self.attempts.spawn(async move {
            let domain = claim.domain.clone();
            let ended = attempt(&shared, claim).await;
            Done { domain, ended }
        });
    }

    /// `done` is `None` for an attempt that was cut, which a stop alone does.
    fn note(&mut self, done: Option<Done>) {
        let Some(Done { domain, ended }) = done else {
            return;
        };
        if let Some(count) = self.running.get_mut(&domain) {
            *count -= 1;
            if *count == 0 {
                self.running.remove(&domain);
            }
        }
        let now = self.shared.clock.monotonic();
        self.paused.note(domain, ended, now);
    }

    /// Tells how many recipients wait, once in [`OUTBOUND_LOOK_INTERVAL`].
    async fn count(&mut self, now: Duration) {
        let is_recent = |at: Duration| now.saturating_sub(at) < OUTBOUND_LOOK_INTERVAL;
        if self.counted_at.is_some_and(is_recent) {
            return;
        }
        self.counted_at = Some(now);
        let Shared {
            store,
            outbound,
            clock,
            site,
            ..
        } = &*self.shared;
        match outbound.count(store, clock.now_unix_ms()).await {
            Ok(waiting) => (site.happened)(Event::Waiting(waiting)),
            Err(error) => tracing::error!(%error, "cannot count the outbound mail"),
        }
    }

    fn say_goodbye(&mut self, connections: Vec<Connection<N::Stream>>) {
        for connection in connections {
            self.goodbyes
                .spawn(async move { drop(connection.end().await) });
        }
    }
}

/// Ends the recipients of `claim` that a Suppression list has by now. Whether
/// one is left to deliver to.
async fn is_anybody_left<N: Network>(shared: &Shared<N>, claim: &mut Claim) -> bool {
    let Some(looked) = look_up(shared, claim, |_| true).await else {
        return false;
    };
    let recipients = &mut claim.recipients;
    recipients.retain(|claimed| !looked.is_out(claimed.delivery));
    !claim.recipients.is_empty()
}

/// Looks up those recipients of `claim` that `are_next` in the Suppression list of
/// its identity ([`Outbound::look_up`]), and tells of those that end for it, or that
/// an unsubscribe ended since they were claimed. None when it cannot be told now.
async fn look_up<N: Network>(
    shared: &Shared<N>,
    claim: &Claim,
    are_next: impl Fn(DeliveryId) -> bool,
) -> Option<LookedUp> {
    let Shared {
        store,
        outbound,
        site,
        ..
    } = shared;
    let message = claim.message;
    let is_hosted = (site.is_hosted)(&claim.domain);
    match outbound.look_up(store, claim, are_next, is_hosted).await {
        Ok(looked) => {
            for delivery in looked.ended.iter().chain(&looked.had_ended) {
                tracing::info!(%message, %delivery, outcome = "suppressed", "not sent");
                (site.happened)(Event::Suppressed);
            }
            Some(looked)
        }
        Err(error) => {
            tracing::error!(%message, %error, "cannot look for the recipients of a message in the Suppression lists");
            None
        }
    }
}

/// Makes the attempt of `claim`, which ends alone if it panics.
async fn attempt<N: Network>(shared: &Arc<Shared<N>>, mut claim: Claim) -> Ended {
    let is_anybody_left = unless_panic(is_anybody_left(shared, &mut claim)).await;
    if is_anybody_left != Some(true) {
        if is_anybody_left.is_none() {
            let message = claim.message;
            tracing::error!(%message, "a look into the Suppression lists panicked");
            (shared.site.happened)(Event::Panicked);
        }
        shared.connections.stop_waiting(&claim.domain);
        return Ended::NotDialed;
    }
    let mut attempt = Attempt::new(shared, &claim);
    let Some(ended) = unless_panic(attempt.run()).await else {
        let message = claim.message;
        tracing::error!(%message, "an attempt to deliver panicked");
        (shared.site.happened)(Event::Panicked);
        // A second one leaves the claim without results.
        let _ = unless_panic(attempt.give_up()).await;
        return Ended::NotDialed;
    };
    drop(attempt);
    if matches!(ended, Ended::Full | Ended::Crowded | Ended::Unfinished) {
        claim.release();
    }
    ended
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_is_left_alone_by_how_an_attempt_ended() {
        let domain = DomainName::parse("example.net").expect("a name");
        let (begun, later) = (Duration::from_secs(1), Duration::from_secs(2));
        let (until, until_later) = (begun + OUTBOUND_DOMAIN_PAUSE, later + OUTBOUND_DOMAIN_PAUSE);
        for (ended, from_none, from_one) in [
            (Ended::Reached, None, None),
            (Ended::Unfinished, None, None),
            (Ended::Unreached, Some(until_later), Some(until_later)),
            (Ended::Crowded, Some(until_later), Some(until_later)),
            (Ended::NotDialed, None, Some(until)),
            (Ended::Full, None, Some(until)),
        ] {
            for (is_paused, expected) in [(false, from_none), (true, from_one)] {
                let mut pauses = Pauses::default();
                if is_paused {
                    pauses.note(domain.clone(), Ended::Unreached, begun);
                }
                pauses.note(domain.clone(), ended, later);
                assert_eq!(pauses.0.get(&domain).copied(), expected, "{ended:?}");
            }
        }
    }
}
