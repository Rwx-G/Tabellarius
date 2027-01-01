//! One attempt to deliver a claim: which servers it goes to, in what order, and
//! what it means for each recipient.

use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_queue::{
    Answer, AnsweredCommand, AppliedPolicy, Attempt as AttemptRow, AttemptDetail, AttemptResult,
    Claim, OwnCause, Protection, QueueError, Reply, record_attempts,
};
use tabellarius_store::{JOURNAL_COMMIT_INTERVAL, StoreError};
use tabellarius_types::id::DeliveryId;
use tabellarius_types::limits::{
    OUTBOUND_ADDRESSES_PER_TRY_MAX, OUTBOUND_ATTEMPT_ROWS_BYTES, OUTBOUND_ATTEMPT_ROWS_PATIENCE,
    OUTBOUND_COMMIT_RETRY_FIRST, OUTBOUND_COMMIT_RETRY_MAX, OUTBOUND_CONNECT_TIMEOUT,
    OUTBOUND_QUIT_TIMEOUT, OUTBOUND_SESSIONS_PER_TRY_MAX,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout};

use super::connections::{Connection, Found, Place, Way};
use super::release::release;
use super::route::{Network, Route, Server};
use super::session::{ClientSession, Deadline, Failure, NotOpened, Opening, Verdict};
use super::signing::Outgoing;
use super::transport::{Transport, decide};
use super::{Event, Shared};

/// Why an attempt stops before its recipients have a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leave {
    /// A server of the domain takes no other connection, and nothing was tried.
    Full,
    /// The message does not leave now, or the store closes.
    NotNow,
}

/// What the worker learns of an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ended {
    /// A server took a connection.
    Reached,
    /// None of those it went to did: the domain is left alone for a while.
    Unreached,
    /// It went to none, which says nothing of the servers.
    NotDialed,
    /// The claim is to be given back: a server is full, and the domain waits for
    /// a place.
    Full,
    /// The same, but too many domains wait: this one is left alone for a while.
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
    /// Whether the server has room for it in another transaction.
    is_in_another: bool,
    is_committed: bool,
}

impl Standing {
    /// Notes `answer`. What a server said is not forgotten for a reason of our
    /// own: that none of the others was reached tells less.
    fn put_off(&mut self, answer: Answer) {
        if matches!(
            (&self.later, &answer),
            (Some(Answer::Reply(_)), Answer::Own(_))
        ) {
            return;
        }
        self.later = Some(answer);
    }
}

/// An address the attempt went to, with what came of it. The rows of the
/// recipients are made when they are written.
struct Dialed {
    detail: AttemptDetail,
    /// The recipients that were left, by index. One without an answer of its own
    /// has that of `detail`, or else the one that decided.
    recipients: Vec<(usize, Option<Answer>)>,
}

/// How a server was used.
enum Used<S> {
    /// As a new connection would.
    Well,
    /// The connection had ended while it waited.
    WasGone(Box<Connection<S>>),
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
    transport: Transport,
    is_hosted: bool,
    deadline: Deadline,
    message: Option<Arc<Outgoing<'a>>>,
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
    /// Whether the domain has a server that was not asked for another reason.
    is_unasked: bool,
    /// Whether a server has addresses of a family alone that no mail leaves over
    /// now.
    has_unused: bool,
    /// Whether a server had addresses of no use alone.
    has_unreachable: bool,
    is_ourselves: bool,
    is_implicit: bool,
}

impl<'a, N: Network> Attempt<'a, N> {
    pub(super) fn new(shared: &'a Arc<Shared<N>>, claim: &'a Claim) -> Self {
        Self {
            shared,
            claim,
            transport: decide(claim.tls),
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
            is_unasked: false,
            has_unused: false,
            has_unreachable: false,
            is_ourselves: false,
            is_implicit: false,
        }
    }

    /// Makes the attempt.
    pub(super) async fn run(&mut self) -> Ended {
        match self.deliver().await {
            Err(Leave::Full) if self.waits => return Ended::Full,
            Err(Leave::Full) => return Ended::Crowded,
            Ok(()) | Err(Leave::NotNow) => {}
        }
        self.shared.connections.stop_waiting(&self.claim.domain);
        self.write_rows().await;
        match (self.is_connected, self.addresses) {
            (true, _) => Ended::Reached,
            (false, 0) => Ended::NotDialed,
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
        // The worker leaves nothing else undone when the store closes.
        let _ = self.settle(false, &mut None).await;
    }

    async fn deliver(&mut self) -> Result<(), Leave> {
        let (network, site) = (&self.shared.network, &self.shared.site);
        let mut route = match Route::find(network, &self.claim.domain).await {
            Ok(route) => route,
            Err(OwnCause::NoDnsAnswer) => {
                self.is_unresolved = true;
                return self.settle(false, &mut None).await;
            }
            Err(cause) => {
                for standing in &mut self.standings {
                    standing.ended = Some(AttemptResult::Refused(Answer::Own(cause)));
                }
                return self.settle(false, &mut None).await;
            }
        };
        self.is_implicit = route.is_implicit;
        self.is_unasked = route.has_others;
        'route: while let Some(group) = route.next_group(network, &site.mail_host).await {
            self.is_unresolved |= group.is_unresolved;
            // One that hosts the domain by now takes its mail as any other.
            if group.has_ourselves && !self.is_hosted {
                self.is_ourselves = true;
                break;
            }
            let mut servers = group.servers.into_iter();
            while let Some(server) = servers.next() {
                let has_next = servers.len() > 0 || route.has_next();
                match self.try_server(&server, has_next).await? {
                    Tried::Server if self.may_go_on() => {}
                    Tried::Server => {
                        self.is_unasked |= has_next;
                        break 'route;
                    }
                    Tried::Ourselves => {
                        self.is_ourselves = true;
                        break 'route;
                    }
                }
            }
        }
        if self.is_full && self.addresses == 0 && self.standings.iter().all(|s| s.ended.is_none()) {
            return Err(Leave::Full);
        }
        self.settle(false, &mut None).await
    }

    /// Whether another server may be tried, if there is one.
    fn may_go_on(&self) -> bool {
        self.addresses < OUTBOUND_ADDRESSES_PER_TRY_MAX
            && self.sessions < OUTBOUND_SESSIONS_PER_TRY_MAX
            && !self.deadline.is_over()
            && self
                .standings
                .iter()
                .any(|standing| standing.ended.is_none())
    }

    async fn try_server(&mut self, server: &Server, has_next: bool) -> Result<Tried, Leave> {
        self.has_unreachable |= server.has_unreachable;
        let addresses = server.ways((self.shared.site.sources)());
        let mut ways: Vec<Way> = addresses
            .into_iter()
            .map(|(address, source)| Way {
                server: server.name.clone(),
                address,
                source,
                transport: self.transport.clone(),
                may_be_ourselves: self.is_hosted,
            })
            .collect();
        if ways.is_empty() {
            self.has_unused |= !server.addresses.is_empty();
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
                match self.hand_over(*connection, has_next).await? {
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
        for way in ways {
            if !self.may_go_on() {
                break;
            }
            self.addresses += 1;
            // What came of the one before may have changed it.
            let transport = self.transport.clone();
            match self.open(Way { transport, ..way }, place).await {
                Ok(connection) => {
                    self.hand_over(connection, has_next).await?;
                    return Ok(Tried::Server);
                }
                Err((Tried::Ourselves, _)) => return Ok(Tried::Ourselves),
                Err((Tried::Server, given_back)) => place = given_back,
            }
        }
        Ok(Tried::Server)
    }

    /// The message, which is read when a server has room for it. Without one
    /// its recipients have their result.
    async fn message(&mut self) -> Result<Option<Arc<Outgoing<'a>>>, Leave> {
        if self.message.is_none() {
            let Shared {
                store, site, clock, ..
            } = &**self.shared;
            match release(store, site, clock.now_unix_ms(), self.claim).await {
                Ok(message) => self.message = Some(Arc::new(message)),
                Err(error) => {
                    let message = self.claim.message;
                    if error.is_of_the_moment() {
                        tracing::info!(%message, %error, "an outbound message does not leave now");
                        return Err(Leave::NotNow);
                    }
                    tracing::error!(%message, %error, "an outbound message cannot leave");
                    for standing in &mut self.standings {
                        standing.ended.get_or_insert_with(|| error.result());
                    }
                }
            }
        }
        Ok(self.message.clone())
    }

    /// Opens a session by `way`. What fails is noted for the recipients that
    /// are left, and returned with what the server is.
    async fn open(
        &mut self,
        way: Way,
        place: Place<N::Stream>,
    ) -> Result<Connection<N::Stream>, (Tried, Place<N::Stream>)> {
        let Shared {
            network, site, tls, ..
        } = &**self.shared;
        let connecting = network.connect(way.address, way.source);
        let connected = self
            .deadline
            .within(OUTBOUND_CONNECT_TIMEOUT, connecting)
            .await;
        let (answer, failure, protection) = match connected {
            Some(Ok(stream)) => {
                self.is_connected = true;
                let opening = Opening {
                    mail_host: &site.mail_host,
                    server: &way.server,
                    transport: &way.transport,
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
                        } = *not_opened;
                        (failure.clone().into_answer(), failure, protection)
                    }
                }
            }
            Some(Err(_)) | None => (
                Answer::Own(OwnCause::NotReached),
                Failure::Lost,
                Protection::Undecided,
            ),
        };
        (site.happened)(Event::Connected(&protection));
        // Whoever can make a handshake fail gains nothing by it: no other server
        // gets the message in plaintext either.
        self.transport.allows_plaintext &= !matches!(protection, Protection::Failed { .. });
        // What a server calls itself may come from who stands between, and ends
        // no message that is not to be trusted to them.
        let tried = match failure == Failure::Ourselves && way.transport.allows_plaintext {
            true => Tried::Ourselves,
            false => Tried::Server,
        };
        let mut recipients = Vec::new();
        for (index, standing) in self.standings.iter_mut().enumerate() {
            if standing.ended.is_none() {
                recipients.push((index, None));
                if matches!(tried, Tried::Server) {
                    standing.put_off(answer.clone());
                }
            }
        }
        self.dialed.push(Dialed {
            detail: detail(&way, protection, Some(answer)),
            recipients,
        });
        Err((tried, place))
    }

    /// Sends the message over `connection` to the recipients that are left, in
    /// as many transactions as the server wants, and commits the results of each
    /// before the connection does anything else.
    async fn hand_over(
        &mut self,
        mut connection: Connection<N::Stream>,
        has_next: bool,
    ) -> Result<Used<N::Stream>, Leave> {
        let (is_reused, mut is_first) = (connection.used > 0, true);
        let Some(message) = self.message().await? else {
            return Ok(Used::Well);
        };
        let left = self.standings.iter().enumerate();
        let left = left.filter(|(_, standing)| standing.ended.is_none());
        let mut chosen: Vec<usize> = left.map(|(index, _)| index).collect();
        let mut connection = loop {
            let session = &mut connection.session;
            let sent = session.send(&message, &chosen, &mut self.deadline).await;
            let is_gone = !session.is_in_transaction() && sent.said_nothing();
            if is_reused && is_gone && !self.deadline.is_over() {
                return Ok(Used::WasGone(Box::new(connection)));
            }
            if std::mem::take(&mut is_first) {
                self.sessions += 1;
                self.addresses += usize::from(is_reused);
            }
            self.is_connected = true;
            connection.used += 1;
            let protection = connection.session.protection().clone();
            (self.shared.site.happened)(Event::Connected(&protection));
            let of_each = chosen.iter().copied().zip(sent.verdicts);
            let (mut in_another, mut recipients) = (Vec::new(), Vec::new());
            for (index, verdict) in of_each {
                let is_in_another = matches!(verdict, Verdict::InAnother(_));
                let answer = self.note(index, verdict, sent.was_sent);
                match is_in_another {
                    true => in_another.push(index),
                    false => recipients.push((index, answer)),
                }
            }
            self.dialed.push(Dialed {
                detail: detail(&connection.way, protection, None),
                recipients,
            });
            let mut kept = Some(connection);
            let goes_on = has_next && self.may_go_on();
            self.is_unasked |= has_next && !goes_on;
            self.settle(goes_on, &mut kept).await?;
            for &index in &in_another {
                self.standings[index].is_in_another = false;
            }
            // Gone when the results could not be committed at once.
            let Some(next) = kept else {
                return Ok(Used::Well);
            };
            if sent.broken.is_some() {
                return Ok(Used::Well);
            }
            connection = next;
            if in_another.is_empty() {
                break connection;
            }
            if !connection.session.reset(&mut self.deadline).await {
                return Ok(Used::Well);
            }
            chosen = in_another;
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

    /// Notes what a transaction gave the recipient `index`, and returns it when
    /// that does not decide.
    fn note(&mut self, index: usize, verdict: Verdict, was_sent: bool) -> Option<Answer> {
        let standing = &mut self.standings[index];
        match verdict {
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
                standing.is_in_another = true;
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
        let cause = Answer::Own(match standing.lacks {
            Some(cause) => cause,
            None if self.is_unresolved => OwnCause::NoDnsAnswer,
            None if self.has_unused || self.is_full => OwnCause::NotReached,
            None if self.is_ourselves => OwnCause::OnlyOurselves,
            None if self.is_implicit && !self.has_unreachable => OwnCause::DomainAbsent,
            None => OwnCause::NoAddress,
        });
        match is_partial {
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
            if standing.ended.is_none() && !goes_on && !standing.is_in_another {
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

/// About what the rows of an attempt hold until they are written.
fn bytes_of(standings: &[Standing], dialed: &[Dialed]) -> usize {
    let ended = standings.iter().filter_map(|standing| {
        let result = standing.ended.as_ref()?;
        Some(result.answer())
    });
    let said = dialed.iter().flat_map(|one| {
        let of_each = one
            .recipients
            .iter()
            .filter_map(|(_, answer)| answer.as_ref());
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
        size_of::<Dialed>() + one.detail.mx.len() + size_of_val(one.recipients.as_slice())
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

fn detail(way: &Way, protection: Protection, answer: Option<Answer>) -> AttemptDetail {
    let address: IpAddr = way.address;
    AttemptDetail {
        mx: way.server.to_string(),
        address,
        source: way.source,
        protection,
        policy: AppliedPolicy::None,
        answer,
    }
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
