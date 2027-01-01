//! The spam filter of the server: the layers it has, the thresholds it reads
//! from the settings, what is counted of it, and the row of each refusal.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tabellarius_alert::Alerts;
use tabellarius_delivery::{Delivery, Judgements, Refused};
use tabellarius_directory::{AccountState, Directory};
use tabellarius_sandbox::Sandbox;
use tabellarius_smtp::RefusedRecipients;
use tabellarius_spam::learning::{Forget, Learner, LearningError, NotLearning, Reading, Votes};
use tabellarius_spam::relationship::ServedNames;
use tabellarius_spam::reputation::Reputation;
use tabellarius_spam::statistics::{AccountStatistics, forget_the_others, refresh_the_others};
use tabellarius_spam::{
    AccountRound, Connection, Decision, Files, Filter, Greylist, Greylisting, HardSignal,
    InvalidLayers, KnownCorrespondents, LayerFailure, LayerHealth, Layers, MessageContent,
    OrdinarySigns, Pictures, RefusalReason, Rejection, Relationship, SenderAuthentication,
    SenderChecks, ServerFindings, ServerLayer, ServerReport, ServerRound, Texts, log_rejection,
};
use tabellarius_store::Store;
use tabellarius_types::Clock;
use tabellarius_types::actor::Actor;
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::alert::{Alert, AlertKey, AlertKind, AlertSink, HeldEffect, PanicEffect};
use tabellarius_types::clock::DAY_MS;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    GREYLIST_NOTE_TIME_MAX, REJECTION_LOG_TIME_MAX, SPAM_HELD_CHECK_INTERVAL, SPAM_PANICS_TOLD,
    SPAM_PANICS_TOLD_FOR, SPAM_RESTART_INTERVAL, SPAM_RESTART_TOLD_FOR, SPAM_SERVER_REFRESH_DELAY,
    SPAM_SERVER_REFRESH_INTERVAL,
};
use tabellarius_types::peer::source_network;
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::{sleep, timeout};

use crate::logging::describe;
use crate::metrics::Metrics;
use crate::pseudonyms::{Kind, Pseudonyms};
use crate::settings::SpamSettings;

/// The layers of this server: who sent a message, found out with `senders`; which
/// client brought it, on the lists of `services` or not; what its files are, some of
/// which `services` know; whether its text is on the list in `store`; and what its
/// pictures are, which `sandbox` looks at. The pictures give no points: what an
/// account learned is compared with them below. Then, once the author is proved or not, what the
/// message says and where it leads, which `services` are asked about as well, while
/// the greylist in `store` has a suspicious client come again. What honest mail has as
/// well is bounded together. Each copy is then compared with what its account learned, in
/// `store`; its author with those the account hears from and with the names in
/// `directory`, and then with what the accounts said of them, when `voters_min` others
/// agree. The mail of those an account knows is protected by its books there.
pub(crate) fn server_layers(
    senders: SenderChecks,
    services: Arc<Reputation>,
    sandbox: Arc<Sandbox>,
    settings: &SpamSettings,
    voters_min: impl Fn() -> usize + Send + Sync + 'static,
    store: &Arc<Store>,
    directory: &Arc<Directory>,
) -> Layers {
    let authentication = SenderAuthentication::new(senders, settings.trusted_forwarders());
    let first = ServerRound::new()
        .with(authentication)
        .with(Connection::new(Arc::clone(&services)))
        .with(Files::new(settings.files(), Arc::clone(&services)))
        .with(Texts::new(store))
        .with(Pictures::new(sandbox));
    let second = ServerRound::new()
        .with(OrdinarySigns)
        .with(MessageContent::new(services))
        .with(Greylist::new(store));
    let learned = AccountStatistics::new(store, settings.server_statistics());
    let relationship = Relationship::new(store, names_of(directory));
    let votes = Votes::new(store, voters_min);
    Layers::none()
        .then_server(first)
        .then_server(second)
        .then_account(AccountRound::new().with(learned))
        // Each has what the ones before left of the bound.
        .then_account(AccountRound::new().with(relationship))
        .then_account(AccountRound::new().with(votes))
        .protected_by(KnownCorrespondents::new(store))
}

/// The names an author is compared with, those of `directory` as it is. They are made
/// once for each state of it.
fn names_of(directory: &Arc<Directory>) -> impl Fn() -> Arc<ServedNames> + Send + Sync + use<> {
    let directory = Arc::downgrade(directory);
    let made = Mutex::new((Weak::new(), Arc::default()));
    move || {
        let Some(directory) = directory.upgrade() else {
            // The server stops: the delivery that asks is given up.
            return Arc::default();
        };
        let snapshot = directory.snapshot();
        let mut made = made.lock().unwrap_or_else(PoisonError::into_inner);
        if !std::ptr::eq(made.0.as_ptr(), Arc::as_ptr(&snapshot)) {
            let domains = snapshot.domains().keys().cloned();
            let accounts = snapshot.accounts().iter();
            let accounts = accounts.filter_map(|(&id, account)| {
                let address = AddressKey::of(&account.address.to_string())?;
                Some((id, address))
            });
            let names = ServedNames::new(domains, accounts);
            // While it is held, no other state has its address.
            *made = (Arc::downgrade(&snapshot), Arc::new(names));
        }
        Arc::clone(&made.1)
    }
}

/// The deliveries judged by `layers`, at the thresholds of `settings`.
pub(crate) fn delivery(
    clock: Arc<dyn Clock>,
    layers: Layers,
    settings: &SpamSettings,
    metrics: &Arc<Metrics>,
) -> Result<Delivery, InvalidLayers> {
    let filter = Filter::new(layers, settings.thresholds())?;
    let judgements = Counted(Arc::clone(metrics));
    Ok(Delivery::with_filter(clock, filter, Arc::new(judgements)))
}

/// The accounts there are, each with whether it is open: one that is suspended or closed
/// nobody uses, perhaps since somebody else did.
pub(crate) fn accounts(directory: &Directory) -> Vec<(AccountId, bool)> {
    let snapshot = directory.snapshot();
    let accounts = snapshot.accounts().iter();
    let accounts = accounts.map(|(&id, account)| (id, account.state() == AccountState::Active));
    accounts.collect()
}

/// The accounts the others learn from: those that are open.
pub(crate) fn teachers(directory: &Directory) -> Vec<AccountId> {
    let accounts = accounts(directory).into_iter();
    let open = accounts.filter(|(_, is_open)| *is_open);
    open.map(|(id, _)| id).collect()
}

/// Has `learner` forget, whether or not anybody goes on waiting for it, and the averages
/// of the accounts made again after that, which `forgot` tells of.
pub(crate) async fn forget<R: Reading>(
    learner: Arc<Learner<R>>,
    forgot: Arc<Notify>,
    (account, what, actor): (AccountId, Forget, Actor),
) -> Result<u64, LearningError> {
    let (answer, answered) = oneshot::channel();
    tokio::spawn(async move {
        let done = learner.forget(account, what, &actor).await;
        // Some of it is gone even when not all is.
        forgot.notify_one();
        match answer.send(done) {
            Ok(()) => {}
            Err(Ok(messages)) => {
                tracing::info!(%account, messages, "an account forgot what it was to, after the request for it was over");
            }
            Err(Err(error)) => {
                tracing::error!(%account, "an account did not forget all it was to: {error}");
            }
        }
    });
    // It fails when the server stops.
    answered.await.unwrap_or(Err(LearningError::Stopped))
}

/// Tells the learner, and those who read what the accounts learned together, that an
/// account is closed or suspended: from then on it says nothing to the others.
pub(crate) fn silence_the_stopped<R: Reading>(
    directory: &Directory,
    learner: &Arc<Learner<R>>,
    forgot: &Arc<Notify>,
) {
    // The directory outlives neither.
    let (learner, forgot) = (Arc::downgrade(learner), Arc::clone(forgot));
    directory.on_stop(move |_| {
        if let Some(learner) = learner.upgrade() {
            learner.an_account_stopped();
        }
        forgot.notify_one();
    });
}

/// Makes what the accounts learned together again, once a day and when
/// `is_wanted` begins to say so, which `changes` tells of, and when an account
/// `forgot` what it learned or is no longer open; empties it when `is_wanted` says no. It never ends.
pub(crate) async fn learn_together(
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    accounts: impl Fn() -> Vec<AccountId>,
    is_wanted: impl Fn() -> bool,
    mut changes: watch::Receiver<u64>,
    forgot: Arc<Notify>,
) {
    let mut wanted = is_wanted();
    let mut wait = if wanted {
        SPAM_SERVER_REFRESH_DELAY
    } else {
        Duration::ZERO
    };
    loop {
        // One that came while it was made counts, too.
        let changed = async {
            while is_wanted() == wanted {
                if changes.changed().await.is_err() {
                    // No setting changes any more: the server stops.
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            () = changed => {}
            () = forgot.notified() => {}
            () = sleep(wait) => {}
        }
        wanted = is_wanted();
        let done = if wanted {
            let day = clock.now_unix_ms().div_euclid(DAY_MS);
            refresh_the_others(&store, accounts(), day).await
        } else {
            forget_the_others(&store).await
        };
        wait = match done {
            Ok(()) => SPAM_SERVER_REFRESH_INTERVAL,
            Err(error) => {
                let error = describe(&error);
                tracing::error!("what the accounts learned together is not up to date: {error}");
                SPAM_SERVER_REFRESH_DELAY
            }
        };
    }
}

/// Tells the operator of work on a message that never ends, and of a layer whose code
/// fails again and again. It returns when the server
/// has to start again, which gives it back its threads: once none is left for a layer
/// that mail may not go without.
pub(crate) async fn watch_layers<R: Reading>(
    delivery: Arc<Delivery>,
    learner: Arc<Learner<R>>,
    stops: Stops,
) {
    let mut panics = Panics::default();
    loop {
        let layers: Vec<_> = delivery.health_of_layers().collect();
        let of_layers = layers.iter().map(|of| (of.layer, effect(of)));
        let of_learner = learner.health();
        let told = effect(&of_learner).map(|effect| match effect {
            HeldEffect::None => effect,
            _ => HeldEffect::NothingLearned,
        });
        tell_of_threads(of_layers.chain([(of_learner.layer, told)]), &*stops.alerts);
        tell_of_learning(learner.not_learning(), &*stops.alerts);
        let runs_for = stops.clock.monotonic().saturating_sub(stops.started);
        let of_layers = layers.iter().map(|of| (of, on_panic(of)));
        let all = of_layers.chain([(&of_learner, PanicEffect::NotLearned)]);
        panics.tell(all, runs_for, &*stops.alerts);
        stops.forget_the_old();
        let puts_off = |of: &LayerHealth| of.are_held && of.defers;
        if let Some(of) = layers.iter().find(|of| puts_off(of))
            && stops.may_stop()
        {
            match stops.note_one().await {
                Ok(()) => {
                    tracing::error!(
                        layer = of.layer,
                        "the server stops to be started again: no thread is left for a spam layer mail may not go without"
                    );
                    return;
                }
                // Without its time nothing bounds how often it stops.
                Err(reason) => tracing::error!(
                    "the server does not stop to be started again, though no thread is left for a spam layer: {reason}"
                ),
            }
        }
        sleep(SPAM_HELD_CHECK_INTERVAL).await;
    }
}

/// What becomes of the messages the code of a layer fails on.
const fn on_panic(of: &LayerHealth) -> PanicEffect {
    match of.defers {
        true => PanicEffect::PutOff,
        false => PanicEffect::JudgedWithout,
    }
}

/// The failures of the code of each layer that are told of.
#[derive(Default)]
struct Panics(HashMap<&'static str, Panicked>);

#[derive(Default)]
struct Panicked {
    /// How often it did since the server started.
    count: u64,
    /// Those of them that count together.
    recent: u64,
    /// When the last one was seen, or the start: an alert of the server before this one
    /// stays open for as long.
    last: Duration,
}

impl Panics {
    /// `runs_for` is how long the server has run.
    fn tell<'a>(
        &mut self,
        layers: impl IntoIterator<Item = (&'a LayerHealth, PanicEffect)>,
        runs_for: Duration,
        alerts: &dyn AlertSink,
    ) {
        for (of, effect) in layers {
            let layer = of.layer;
            let known = self.0.entry(layer).or_default();
            if runs_for.saturating_sub(known.last) >= SPAM_PANICS_TOLD_FOR {
                known.recent = 0;
                alerts.clear(&AlertKey::spam_layer_panics(layer));
            }
            let more = of.panics - known.count;
            if more == 0 {
                continue;
            }
            known.count = of.panics;
            known.recent += more;
            known.last = runs_for;
            if known.recent >= SPAM_PANICS_TOLD {
                alerts.raise(Alert::SpamLayerPanics { layer, effect });
            }
        }
    }
}

/// When the server stops for its service manager to start it again. The alert that
/// tells of a stop keeps its time.
pub(crate) struct Stops {
    pub(crate) store: Arc<Store>,
    pub(crate) alerts: Arc<Alerts>,
    pub(crate) clock: Arc<dyn Clock>,
    /// When the server started, by that clock.
    pub(crate) started: Duration,
    /// Whether a service manager runs the server.
    pub(crate) is_managed: bool,
}

impl Stops {
    /// Those it is told of, with their time.
    fn known(&self) -> impl Iterator<Item = (AlertKey, i64)> {
        let known = self.alerts.open(AlertKind::SpamRestart).into_iter();
        known.filter_map(|key| {
            let at = key.restarted_at()?;
            Some((key, at))
        })
    }

    /// How long ago `at_unix_ms` was, at least: a clock that jumps ahead makes nothing
    /// older.
    fn since(&self, at_unix_ms: i64) -> Duration {
        let now = self.store.prune_time_unix_ms().unwrap_or(at_unix_ms);
        Duration::from_millis(u64::try_from(now.saturating_sub(at_unix_ms)).unwrap_or(0))
    }

    /// The alert of a stop is about the past: nothing ends it but time.
    fn forget_the_old(&self) {
        for (key, at) in self.known() {
            if self.since(at) >= SPAM_RESTART_TOLD_FOR {
                self.alerts.clear(&key);
            }
        }
    }

    /// Whether it may stop: not twice within [`SPAM_RESTART_INTERVAL`]. One that runs
    /// for as long did not stop meanwhile, whatever became of the clock.
    fn may_stop(&self) -> bool {
        let runs_for = self.clock.monotonic().saturating_sub(self.started);
        let is_long_ago = |(_, at)| self.since(at) >= SPAM_RESTART_INTERVAL;
        self.is_managed && (runs_for >= SPAM_RESTART_INTERVAL || self.known().all(is_long_ago))
    }

    /// Has the store hold the time of a stop.
    async fn note_one(&self) -> Result<(), String> {
        let at_unix_ms = self.store.wall_time_unix_ms();
        let at_unix_ms = at_unix_ms.map_err(|error| describe(&error))?;
        let alert = Alert::SpamRestart { at_unix_ms };
        let key = alert.key();
        self.alerts.raise(alert);
        let is_stored = async {
            while !self.is_stored(&key).await? {
                sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        };
        let stored = timeout(SPAM_HELD_CHECK_INTERVAL, is_stored).await;
        let stored = stored.unwrap_or_else(|_| Err("its time is not stored".to_owned()));
        if stored.is_err() {
            // There is no stop to tell of.
            self.alerts.clear(&key);
        }
        stored
    }

    /// Whether the store holds the alert of `key` for good. One that was given up a
    /// moment ago, at the same time of a clock that is behind, may be there until its
    /// end is stored too.
    async fn is_stored(&self, key: &AlertKey) -> Result<bool, String> {
        if self.alerts.has_waiting(key) {
            return Ok(false);
        }
        let listing = tabellarius_alert::list(&self.store).await;
        let listing = listing.map_err(|error| describe(&error))?;
        let (kind, subject) = (key.kind().as_str(), key.subject());
        Ok(listing.alerts.iter().any(|alert| {
            alert.cleared_at_unix_ms.is_none() && alert.kind == kind && alert.subject == subject
        }))
    }
}

/// What becomes of the mail for the threads of a layer; none when it has them all.
const fn effect(of: &LayerHealth) -> Option<HeldEffect> {
    match of {
        LayerHealth {
            are_held: true,
            defers: true,
            ..
        } => Some(HeldEffect::PutOff),
        LayerHealth { are_held: true, .. } => Some(HeldEffect::JudgedWithout),
        LayerHealth { are_lost: true, .. } => Some(HeldEffect::None),
        _ => None,
    }
}

fn tell_of_threads(
    threads: impl IntoIterator<Item = (&'static str, Option<HeldEffect>)>,
    alerts: &dyn AlertSink,
) {
    for (layer, effect) in threads {
        match effect {
            Some(effect) => alerts.raise(Alert::SpamLayerHeld { layer, effect }),
            // Also what a server before this one said, whose threads are gone.
            None => alerts.clear(&AlertKey::spam_layer(layer)),
        }
    }
}

/// Tells of the accounts that learn nothing, once that is known.
fn tell_of_learning(known: Option<NotLearning>, alerts: &dyn AlertSink) {
    match known {
        None => {}
        Some(NotLearning { accounts: 0, .. }) => alerts.clear(&AlertKey::spam_learning()),
        Some(NotLearning {
            accounts,
            since_unix_ms,
        }) => alerts.raise(Alert::SpamNotLearning {
            accounts,
            since_unix_ms,
        }),
    }
}

/// Counts what the filter decides.
struct Counted(Arc<Metrics>);

impl Judgements for Counted {
    fn filed(&self, decision: Decision) {
        self.0.count_verdict(Some(decision));
    }

    fn layer_failed(&self, failure: LayerFailure) {
        self.0.count_layer_failure(failure);
    }
}

/// Counts what the greylist says of a message, and has what is to be remembered of
/// it written: `is_stored` when it was stored, and otherwise its sender is told to
/// come again. The answer stands whatever comes of that.
pub(crate) async fn note_patience(
    store: &Store,
    metrics: &Metrics,
    greylisting: &Greylisting,
    is_stored: bool,
) {
    let Some(patience) = greylisting.patience() else {
        return;
    };
    metrics.count_patience(patience);
    let noted = async {
        match is_stored {
            true => greylisting.note_stored(store).await,
            false => greylisting.note_deferred(store).await,
        }
    };
    match timeout(GREYLIST_NOTE_TIME_MAX, noted).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::error!("the greylist cannot be written: {}", describe(&error));
        }
        Err(_) => tracing::error!("the greylist was perhaps not written"),
    }
}

/// Where the refusals of the filter are written and counted.
pub(crate) struct RejectionLog {
    pub(crate) pseudonyms: Arc<Pseudonyms>,
    pub(crate) metrics: Arc<Metrics>,
}

impl RejectionLog {
    /// Counts the refusal of the message `id` and has its row written. The
    /// message is refused whatever comes of the row.
    pub(crate) async fn note(&self, store: &Store, id: &str, refused: &Refused) {
        self.metrics.count_verdict(None);
        let envelope = &refused.envelope;
        let rejection = Rejection {
            at_unix_ms: envelope.received_at_unix_ms,
            reason: refused.reason,
            client: None,
            network: None,
            sender: envelope.sender.as_deref(),
            recipients: envelope.recipients.iter().map(String::as_str).collect(),
            findings: &refused.findings,
        };
        self.write(store, Some(id), envelope.client.address, rejection)
            .await;
    }

    /// Has the row written of the recipients a client was refused for a list, as
    /// that of a message refused for it. There was no message, and none is
    /// counted.
    pub(crate) async fn note_recipients(&self, store: &Store, refused: &RefusedRecipients) {
        const LISTED: HardSignal = HardSignal::HighConfidenceListing;
        let found = ServerReport::new().refuse(LISTED, Some(refused.list));
        let rejection = Rejection {
            at_unix_ms: refused.at_unix_ms,
            reason: RefusalReason::Hard(LISTED),
            client: None,
            network: None,
            sender: refused.sender.as_deref(),
            recipients: refused.recipients.iter().map(String::as_str).collect(),
            findings: &ServerFindings::of_one_layer(Connection::NAME, found),
        };
        self.write(store, None, Some(refused.peer.address()), rejection)
            .await;
    }

    /// Has `rejection` written, with the pseudonyms of `client`. `id` is that of
    /// the message, if there is one.
    async fn write(
        &self,
        store: &Store,
        id: Option<&str>,
        client: Option<IpAddr>,
        rejection: Rejection<'_>,
    ) {
        // Of the day of the row, which may be over: the hour before midnight has
        // one share for a network, whenever its refusals are decided.
        let at = rejection.at_unix_ms;
        let pseudonym = |address: String| self.pseudonyms.at(Kind::Peer, &address, at);
        let rejection = Rejection {
            client: client.map(|client| pseudonym(client.to_canonical().to_string())),
            network: client.map(|client| pseudonym(source_network(client).to_string())),
            ..rejection
        };
        let logged = log_rejection(store, rejection);
        match timeout(REJECTION_LOG_TIME_MAX, logged).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let error = describe(&error);
                tracing::error!(id, "a refusal is not in the rejection log: {error}");
            }
            Err(_) => {
                let waited: Duration = REJECTION_LOG_TIME_MAX;
                tracing::error!(id, ?waited, "a refusal is perhaps not in the rejection log");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tabellarius_spam::AuthorProof;
    use tabellarius_spam::content::Content;
    use tabellarius_spam::statistics::{
        Example, Label, Said, Source, Tokens, Training, is_outdated, sign_with, train, untrain,
    };
    use tabellarius_store::test_families::create_test_account;
    use tabellarius_store::{Batch, DatabaseName};
    use tabellarius_types::actor::{Origin, Principal};
    use tabellarius_types::alert::NoAlerts;
    use tabellarius_types::id::{AllocatedId, MessageId};
    use tabellarius_types::limits::{SPAM_SERVER_ACCOUNTS_MIN, SPAM_SERVER_EXAMPLES_MIN};

    use super::*;
    use crate::maintenance::tests::Site;

    fn number(number: u64) -> NonZeroU64 {
        NonZeroU64::new(number).expect("not zero")
    }

    /// Has a new account learn the same spam as often as makes it count.
    async fn learn(store: &Store, account: AccountId) {
        let created = create_test_account(store, account).await;
        created.expect("an account");
        let mail = b"Subject: cheap watches\n\nBuy one today";
        let message = tabellarius_mime::read(mail);
        let said = Said {
            message: &message,
            bytes: mail,
            content: &Content::of(&message, mail),
            facts: &tabellarius_spam::Facts::new(),
            proof: AuthorProof::Undetermined,
        };
        let tokens = Tokens::of(&said, &sign_with(store), &mut || true).expect("made");
        let examples = (1..=u64::from(SPAM_SERVER_EXAMPLES_MIN)).map(|id| {
            let id = MessageId::from_allocated(number(id));
            Example::new(id, Label::Spam, Source::User, 0, &tokens)
        });
        let training = train(store, account, examples.collect(), 0).await;
        write(store, account, training.expect("planned")).await;
    }

    /// Takes all of that back.
    async fn unlearn(store: &Store, account: AccountId) {
        let examples = 1..=u64::from(SPAM_SERVER_EXAMPLES_MIN);
        let examples = examples.map(|id| MessageId::from_allocated(number(id)));
        let training = untrain(store, account, examples.collect()).await;
        write(store, account, training.expect("planned")).await;
    }

    async fn write(store: &Store, account: AccountId, training: Training) {
        let mut batch = Batch::new(Actor::new(Principal::System), Origin::User, 0);
        training.add_to(&mut batch);
        let committed = store.submit(DatabaseName::Account(account), batch).await;
        assert!(!committed.as_ref().is_err_and(is_outdated));
        committed.expect("committed");
    }

    async fn is_there(store: &Store) -> bool {
        let count = store.read(DatabaseName::Global, |connection| {
            let count = "SELECT count(*) FROM spam_server_labels";
            connection.query_row(count, [], |row| row.get::<_, i64>(0))
        });
        count.await.expect("read") > 0
    }

    #[test]
    fn the_operator_is_told_of_each_layer_without_a_thread() {
        let alerts = tabellarius_types::alert::RecordingAlerts::default();
        let of = |layer, are_lost, are_held, defers| LayerHealth {
            layer,
            are_lost,
            are_held,
            panics: 0,
            defers,
        };
        let threads = [
            of("files", true, true, true),
            of("content", true, true, false),
            of("texts", true, false, false),
            of("pictures", false, false, false),
        ];
        tell_of_threads(threads.iter().map(|of| (of.layer, effect(of))), &alerts);
        let raised = [
            ("files", HeldEffect::PutOff),
            ("content", HeldEffect::JudgedWithout),
            ("texts", HeldEffect::None),
        ];
        let raised = raised.map(|(layer, effect)| Alert::SpamLayerHeld { layer, effect });
        assert_eq!(alerts.raised(), raised);
        for alert in raised {
            let (told, key) = (alert.to_string(), alert.key());
            assert!(told.contains(key.subject()) && told.contains("Restart the server"));
        }
        assert_eq!(alerts.cleared(), [AlertKey::spam_layer("pictures")]);
    }

    /// What is learned has an alert of its own, that stays while nothing is known.
    #[test]
    fn the_operator_is_told_that_accounts_learn_nothing() {
        let alerts = tabellarius_types::alert::RecordingAlerts::default();
        let known = |accounts| {
            Some(NotLearning {
                accounts,
                since_unix_ms: 1_798_156_800_000,
            })
        };
        tell_of_learning(None, &alerts);
        assert!(alerts.raised().is_empty() && alerts.cleared().is_empty());
        tell_of_learning(known(2), &alerts);
        let [alert] = &alerts.raised()[..] else {
            panic!("one alert");
        };
        assert_eq!(alert.key(), AlertKey::spam_learning());
        assert!(alert.to_string().contains("2 when this was found"));
        tell_of_learning(known(0), &alerts);
        assert_eq!(alerts.cleared(), [AlertKey::spam_learning()]);
    }

    /// The memory of no message.
    struct Unread;

    impl Reading for Unread {
        type Turn = ();

        async fn turn(&self, _: usize) -> Option<()> {
            None
        }

        fn lender(&self) -> Arc<dyn tabellarius_spam::Lender> {
            unreachable!("no message has its turn")
        }
    }

    /// Given a request that ends before the account forgot, then it forgets all the same
    /// and the averages of the accounts are made again.
    #[tokio::test]
    async fn an_account_forgets_though_nobody_waits_for_it() {
        let site = Site::open("forgets").await;
        let account = AccountId::from_allocated(number(1));
        learn(&site.store, account).await;
        let learner = Learner::new(Arc::clone(&site.store), Unread, || 1, |_, _| ());
        let (learner, forgot) = (Arc::new(learner), Arc::new(Notify::new()));
        let actor = Actor::new(Principal::System);
        let what = (account, Forget::Everything, actor);
        let mut asked = Box::pin(forget(learner, Arc::clone(&forgot), what));
        // The request is dropped as soon as it waits.
        std::future::poll_fn(|context| {
            assert!(asked.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(asked);
        let done = timeout(Duration::from_secs(60), forgot.notified()).await;
        done.expect("it goes on");
        let left = site
            .store
            .read(DatabaseName::Account(account), |connection| {
                let count = "SELECT count(*) FROM spam_examples";
                connection.query_row(count, [], |row| row.get::<_, i64>(0))
            });
        assert_eq!(left.await.expect("read"), 0);
    }

    /// One alert once it repeats, for as long as it does and a while after, also when
    /// the server started again meanwhile.
    #[test]
    fn the_operator_is_told_of_a_layer_that_fails_again() {
        const A_MOMENT: Duration = Duration::from_secs(1);
        let mut panics = Panics::default();
        let key = AlertKey::spam_layer_panics("files");
        // How often it failed, when, and whether that raises the alert or ends it.
        for (count, at, is_raised, is_cleared) in [
            (0, Duration::ZERO, false, false),
            (0, SPAM_PANICS_TOLD_FOR - A_MOMENT, false, false),
            (0, SPAM_PANICS_TOLD_FOR, false, true),
            (SPAM_PANICS_TOLD - 1, SPAM_PANICS_TOLD_FOR, false, true),
            // Too late to count with those before.
            (SPAM_PANICS_TOLD, 2 * SPAM_PANICS_TOLD_FOR, false, true),
            (
                2 * SPAM_PANICS_TOLD - 1,
                3 * SPAM_PANICS_TOLD_FOR - A_MOMENT,
                true,
                false,
            ),
            (
                2 * SPAM_PANICS_TOLD - 1,
                4 * SPAM_PANICS_TOLD_FOR - 2 * A_MOMENT,
                false,
                false,
            ),
            (
                2 * SPAM_PANICS_TOLD - 1,
                4 * SPAM_PANICS_TOLD_FOR - A_MOMENT,
                false,
                true,
            ),
        ] {
            let alerts = tabellarius_types::alert::RecordingAlerts::default();
            let of = LayerHealth {
                layer: "files",
                are_lost: false,
                are_held: false,
                panics: count,
                defers: true,
            };
            panics.tell([(&of, on_panic(&of))], at, &alerts);
            let raised = Alert::SpamLayerPanics {
                layer: "files",
                effect: PanicEffect::PutOff,
            };
            let raised = Vec::from_iter(is_raised.then_some(raised));
            assert_eq!(alerts.raised(), raised, "{count} at {at:?}");
            let cleared = Vec::from_iter(is_cleared.then(|| key.clone()));
            assert_eq!(alerts.cleared(), cleared, "{count} at {at:?}");
        }
    }

    /// Not twice within a while, whatever the clock does, and only when somebody starts
    /// the server again. The store keeps the time, and the operator sees it for a day.
    #[tokio::test]
    async fn a_server_stops_to_be_started_again_once_in_a_while() {
        const JUST_BEFORE: Duration = Duration::from_secs(1);
        let site = Site::open("stops").await;
        site.clock.set(1_798_156_800_000);
        // As the server does each second.
        let time_is_kept = async || {
            site.store.maintain(&NoAlerts).await.expect("maintained");
        };
        time_is_kept().await;
        let start = |is_managed| {
            let (store, clock) = (Arc::clone(&site.store), Arc::clone(&site.clock));
            async move {
                let alerts = Alerts::load(&store, Arc::clone(&clock) as _).await;
                Stops {
                    alerts: Arc::new(alerts.expect("loaded")),
                    started: clock.monotonic(),
                    store,
                    clock,
                    is_managed,
                }
            }
        };
        assert!(!start(false).await.may_stop());
        let first = start(true).await;
        assert!(first.may_stop());
        // Nobody stores the alert yet: there is no stop, and nothing says so.
        tokio::time::pause();
        assert!(first.note_one().await.is_err());
        tokio::time::resume();
        assert!(first.may_stop());
        let note_and_record = async |stops: &Stops| {
            let (recorder, store) = (Arc::clone(&stops.alerts), Arc::clone(&site.store));
            let recording = tokio::spawn(async move { recorder.record(store).await });
            stops.note_one().await.expect("noted");
            recording.abort();
        };
        // The alert is there, and its end still waits behind it.
        let other = start(true).await;
        note_and_record(&other).await;
        let (key, _) = other.known().next().expect("noted");
        assert!(other.is_stored(&key).await.expect("read"));
        assert!(!first.is_stored(&key).await.expect("read"));
        note_and_record(&first).await;

        // The next one knows of it.
        let next = start(true).await;
        assert_eq!(next.known().count(), 1);
        assert!(!next.may_stop());
        site.clock.elapse(SPAM_RESTART_INTERVAL - JUST_BEFORE);
        time_is_kept().await;
        assert!(!next.may_stop() && !start(true).await.may_stop());
        // A clock that jumps ahead does not free it, nor does one set back forbid it.
        let now = site.clock.now_unix_ms();
        site.clock.set(now + 1_000 * i64::from(u32::MAX));
        assert!(!start(true).await.may_stop());
        site.clock.set(now - 1_000 * i64::from(u32::MAX));
        assert!(!next.may_stop());
        site.clock.elapse(JUST_BEFORE);
        assert!(next.may_stop());
        // The store records a time only once it is more than a second later.
        site.clock.set(now + 2_000);
        time_is_kept().await;
        assert!(start(true).await.may_stop());

        // It is told of for longer than that.
        next.forget_the_old();
        assert_eq!(next.known().count(), 1);
        site.clock.elapse(SPAM_RESTART_TOLD_FOR);
        time_is_kept().await;
        next.forget_the_old();
        assert_eq!(next.known().count(), 0);
    }

    /// Given enough accounts that learned, then what they learned together is there
    /// once the server has started, gone when the setting says so, back with it, and
    /// gone again as soon as one of them forgets.
    #[tokio::test]
    async fn what_is_learned_together_follows_the_setting() {
        let site = Site::open("together").await;
        let accounts = 1..=SPAM_SERVER_ACCOUNTS_MIN as u64;
        let accounts: Vec<_> = accounts
            .map(|id| AccountId::from_allocated(number(id)))
            .collect();
        for &account in &accounts {
            learn(&site.store, account).await;
        }
        let (told, changes) = watch::channel(0);
        let is_wanted = Arc::new(AtomicBool::new(true));
        let wanted = Arc::clone(&is_wanted);
        let asked = AtomicUsize::new(0);
        let forgot = Arc::new(Notify::new());
        let learning = learn_together(
            Arc::clone(&site.store),
            Arc::clone(&site.clock) as _,
            || {
                asked.fetch_add(1, Ordering::Relaxed);
                accounts.clone()
            },
            move || wanted.load(Ordering::Relaxed),
            changes,
            Arc::clone(&forgot),
        );
        let set = |to| {
            is_wanted.store(to, Ordering::Relaxed);
            told.send_modify(|version| *version += 1);
        };
        let followed = async {
            tokio::time::pause();
            sleep(SPAM_SERVER_REFRESH_DELAY - Duration::from_secs(1)).await;
            assert_eq!(asked.load(Ordering::Relaxed), 0);
            while !is_there(&site.store).await {
                sleep(Duration::from_millis(100)).await;
            }
            // From here on the day never passes.
            tokio::time::resume();
            set(false);
            while is_there(&site.store).await {
                sleep(Duration::from_millis(1)).await;
            }
            let before = asked.load(Ordering::Relaxed);
            set(true);
            while asked.load(Ordering::Relaxed) == before || !is_there(&site.store).await {
                sleep(Duration::from_millis(1)).await;
            }
            unlearn(&site.store, accounts[0]).await;
            assert!(is_there(&site.store).await);
            forgot.notify_one();
            while is_there(&site.store).await {
                sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = learning => unreachable!("it never ends"),
            () = followed => {}
        }
    }
}
