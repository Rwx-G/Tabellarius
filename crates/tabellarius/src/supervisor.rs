//! `tabellarius serve`: the start, the supervision and the drain of the one
//! server process (AD-1, AD-30).
//!
//! The start goes from what costs nothing to refuse to what other processes
//! see: the bootstrap file, the user, the Master key, the store under its
//! lock, the settings and the Hosted domains it holds, the listeners and the
//! admin socket, and only then `READY=1`. Any failure ends the process with a
//! non-zero status; a signal while the store opens ends it like a kill, with
//! status 0.
//!
//! One cancellation token stops everything: the admin socket and the
//! listeners stop accepting and say goodbye, the background tasks end, the
//! changes whose caller left come to their end, and the store closes last,
//! within the setting `server.drain_deadline` as it is when the stop begins.
//! A signal, a dead writer and a background task that ends on its own all go
//! through that same drain; they differ by the exit status.

use std::io;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::Router;
use rustix::fs::Mode;
use tabellarius_acme::{Challenge, Environment, Issuance, addresses_through, published_through};
use tabellarius_admin::{Admin, Labeling, ShadowSource, ViewAddress};
use tabellarius_alert::Alerts;
use tabellarius_auth::{Auth, BreachedPasswords};
use tabellarius_config::{Ignored, Settings, SettingsRegistry};
use tabellarius_content::Content;
use tabellarius_crypto::MasterKeys;
use tabellarius_delivery::{Reception, Submissions};
use tabellarius_directory::{Directory, UsageHook};
use tabellarius_dns::{Dns, TrustAnchor};
use tabellarius_dnscheck::outbound::{Ipv6Site, Ipv6Watch};
use tabellarius_dnscheck::{Lookup, Verifier, published_dkim_through};
use tabellarius_fetch::{Fetcher, Policies};
use tabellarius_http::{SecureWeb, UnsubscribeLinks};
use tabellarius_identity::{BounceKeys, DkimKeys, Identities, UnsubscribeKeys};
use tabellarius_queue::{
    MtaStsPolicies, Outbound, SendingCounts, TlsFallbacks, UnsubscribeWay, Unsubscribes,
};
use tabellarius_sandbox::{Program, Role, Sandbox};
use tabellarius_smtp::outbound::{self as outbound_mail, Delivery, Internet, KeptInQueue};
use tabellarius_smtp::{Bounces, MailedUnsubscribes, SubmissionServer};
use tabellarius_spam::learning::Learner;
use tabellarius_spam::reputation::{self, Reputation};
use tabellarius_spam::{ClientChecks, SenderChecks};
use tabellarius_store::{IntentRegistry, Registry, Store, StoreError};
use tabellarius_tls::{Certificates, ClientTls, ServerTls, SharedAnchors};
use tabellarius_types::alert::AlertSink;
use tabellarius_types::egress;
use tabellarius_types::host::HostSet;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    DRAIN_DEADLINE_DEFAULT, DRAIN_EXIT_RESERVE, DRAIN_HOLDER_WAIT, DRAIN_STORE_RESERVE,
    MAINTENANCE_INTERVAL, RUNTIME_WORKER_THREADS_MAX,
};
use tabellarius_types::origin::WebOrigin;
use tabellarius_types::{Clock, SystemClock};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::admin_socket::{self, AdminSocket, Service};
use crate::bootstrap::{Bootstrap, LogLevel};
use crate::content::ContentSite;
use crate::imap::{Imap, Mail, SignInFaults, StoredCredentials};
use crate::inbound::{Deliveries, InboundSite, Smtp};
use crate::listeners::{Admission, Listeners, Protocol, Scheme, Web};
use crate::logging::{Scrubber, describe};
use crate::metrics::Metrics;
use crate::pseudonyms::Pseudonyms;
use crate::registry::Registries;
use crate::settings::{
    AcmeSettings, AuthLimitsSettings, ContentSettings, MtaStsSettings, OutboundSettings,
    ReputationSettings, Sections, ServerSettings, ShadowSettings, SmtpInboundSettings,
    SpamSettings, TlsSettings, content_host_refusal, shadow_source_refusal,
};
use crate::shadow::{Shadow, Turns, Writing};
use crate::spam::{self, RejectionLog};
use crate::submission::{StoredIdentities, SubmissionPorts};
use crate::unsubscribes::WebUnsubscribes;
use crate::web_pages;
use crate::{dns_status, exit_status, logging, maintenance, policy_refusals, secrets, watchdog};

/// What a caller of [`serve`] adds to the server: it receives the admin API,
/// the store and the alerts it acts on, the metrics and the background tasks of
/// the server, and returns the API served.
pub(crate) trait Extend:
    FnOnce(Router, &Arc<Store>, &Arc<Alerts>, &Arc<Metrics>, &mut JoinSet<()>) -> Router
{
}

impl<F> Extend for F where
    F: FnOnce(Router, &Arc<Store>, &Arc<Alerts>, &Arc<Metrics>, &mut JoinSet<()>) -> Router
{
}

/// Runs the server with the bootstrap file at `config`, asking the
/// nameservers `resolv_conf` names, until it is told to stop or fails, and
/// returns the exit status. The binary serves the API as it is, without an
/// `extend` that changes it.
pub(crate) fn serve(
    config: &Path,
    resolv_conf: &Path,
    registries: Registries,
    extend: impl Extend,
) -> u8 {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let started = clock.monotonic();
    let pseudonyms = Arc::new(Pseudonyms::new(Arc::clone(&clock)));
    let bootstrap = Bootstrap::load(config);
    let level = bootstrap
        .as_ref()
        .map_or(LogLevel::default(), |bootstrap| bootstrap.log_level);
    let metrics = Arc::new(Metrics::new());
    let scrubber = Scrubber::of_server(Arc::clone(&pseudonyms), &registries.settings.reputation);
    logging::start(level, scrubber.clone(), metrics.internal_failures.clone());
    let prepared = bootstrap
        .map_err(|error| error.to_string())
        .and_then(|bootstrap| {
            let uid = service_user(rustix::process::geteuid().as_raw())?;
            // Everything the process creates is its user's alone.
            rustix::process::umask(Mode::RWXG | Mode::RWXO);
            let master_keys = MasterKeys::load_from_environment(&bootstrap.master_key_credential)
                .map_err(|error| describe(&error))?;
            let runtime = runtime().map_err(|error| format!("cannot start: {error}"))?;
            Ok((bootstrap, uid, master_keys, runtime))
        });
    let (bootstrap, uid, master_keys, runtime) = match prepared {
        Ok(prepared) => prepared,
        Err(reason) => {
            tracing::error!("not started: {reason}");
            return exit_status::FAILURE;
        }
    };
    let Registries {
        ops,
        intents,
        settings:
            Sections {
                registry,
                server,
                tls,
                acme,
                mta_sts,
                smtp_inbound,
                spam,
                auth_limits,
                reputation,
                content,
                outbound,
            },
    } = registries;
    let server = Server {
        settings: server,
        tls,
        acme,
        mta_sts,
        smtp_inbound,
        spam,
        auth_limits,
        reputation,
        content,
        outbound,
        bootstrap,
        resolv_conf: resolv_conf.to_owned(),
        uid,
        clock,
        started,
        pseudonyms,
        scrubber,
        metrics,
    };
    let status = runtime.block_on(server.run(master_keys, ops, intents, registry, extend));
    // What the drain cut does not hold the exit back.
    runtime.shutdown_background();
    status
}

/// `uid`, refused when it is root: a store root wrote to would be closed to
/// the service user from then on.
fn service_user(uid: u32) -> Result<u32, String> {
    if uid == 0 {
        return Err(
            "the server does not run as root; run it as the service user, `tabellarius`".to_owned(),
        );
    }
    Ok(uid)
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cores.min(RUNTIME_WORKER_THREADS_MAX))
        // Blocking work runs on the store's own pool (AD-1).
        .max_blocking_threads(1)
        .thread_name("tabellarius")
        .enable_all()
        .build()
}

/// The signals that stop the server.
struct StopSignals {
    terminate: Signal,
    interrupt: Signal,
}

impl StopSignals {
    fn listen() -> io::Result<Self> {
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    async fn received(&mut self) -> &'static str {
        tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        }
    }
}

struct Server {
    settings: ServerSettings,
    tls: TlsSettings,
    acme: AcmeSettings,
    mta_sts: MtaStsSettings,
    smtp_inbound: SmtpInboundSettings,
    spam: SpamSettings,
    auth_limits: AuthLimitsSettings,
    reputation: ReputationSettings,
    content: ContentSettings,
    outbound: OutboundSettings,
    bootstrap: Bootstrap,
    resolv_conf: PathBuf,
    uid: u32,
    clock: Arc<dyn Clock>,
    started: Duration,
    pseudonyms: Arc<Pseudonyms>,
    scrubber: Scrubber,
    metrics: Arc<Metrics>,
}

/// What makes the addresses and links in mail that leaves by which others come
/// back to this server.
struct Returning {
    bounce_keys: Arc<BounceKeys>,
    unsubscribes: Arc<Unsubscribes>,
}

/// What a running server is made of, apart from the store.
struct Running {
    stop: CancellationToken,
    /// How long the stop may take, set before `stop` is cancelled.
    drain_deadline: Arc<OnceLock<Duration>>,
    settings: Arc<Settings>,
    directory: Arc<Directory>,
    identities: Arc<Identities>,
    bounce_keys: Arc<BounceKeys>,
    unsubscribe_keys: Arc<UnsubscribeKeys>,
    unsubscribes: Arc<Unsubscribes>,
    dkim: Arc<DkimKeys>,
    auth: Arc<Auth>,
    reception: Arc<Reception>,
    submissions: Arc<Submissions>,
    sandbox: Arc<Sandbox>,
    /// The admin socket and the network listeners.
    listeners: JoinSet<()>,
    background: JoinSet<()>,
    refused_listeners: usize,
}

impl Server {
    async fn run(
        self,
        master_keys: MasterKeys,
        ops: Registry,
        intents: IntentRegistry,
        settings: SettingsRegistry,
        extend: impl Extend,
    ) -> u8 {
        let mut signals = match StopSignals::listen() {
            Ok(signals) => signals,
            Err(error) => {
                tracing::error!("not started: cannot listen to signals: {error}");
                return exit_status::FAILURE;
            }
        };
        let opening = Store::open_with_intents(
            &self.bootstrap.data_directory,
            Arc::new(master_keys),
            Arc::new(ops),
            Arc::new(intents),
            Arc::clone(&self.clock),
        );
        let opened = tokio::select! {
            opened = opening => opened,
            name = signals.received() => {
                tracing::info!(signal = name, "stopping before the store was open");
                return exit_status::SUCCESS;
            }
        };
        let store = match opened {
            Ok(store) => Arc::new(store),
            Err(error) => {
                tracing::error!("not started: {}", describe(&error));
                return exit_status::for_store_error(&error);
            }
        };
        self.pseudonyms.use_store(&store);
        let loaded = async {
            let settings = load_settings(settings, &store).await?;
            let alerts = Alerts::load(&store, Arc::clone(&self.clock))
                .await
                .map_err(|error| format!("cannot read the alerts: {}", describe(&error)))?;
            let usage: Vec<UsageHook> = vec![tabellarius_identity::uses_of_domain];
            let hosts = self.bootstrap.hosts.clone();
            let content_host = |all: &HostSet| self.content.host_among(all);
            let directory = Directory::load_with_content_host(hosts, content_host, usage, &store)
                .await
                .map_err(|error| {
                    format!(
                        "cannot load the Hosted domains and the accounts: {}",
                        describe(&error)
                    )
                })?;
            Ok::<_, String>((settings, Arc::new(alerts), Arc::new(directory)))
        };
        let started = match loaded.await {
            Ok((settings, alerts, directory)) => {
                log_broken_audit_end(&store).await;
                self.start(&store, settings, &alerts, directory, extend)
                    .await
            }
            Err(reason) => Err(reason),
        };
        let (running, status) = match started {
            Ok(mut running) => {
                let status = match self.announce(&mut running, &store) {
                    Ok(()) => running.supervise(&store, &mut signals).await,
                    Err(reason) => {
                        tracing::error!("not started: {reason}");
                        exit_status::FAILURE
                    }
                };
                (Some(running), status)
            }
            Err(reason) => {
                tracing::error!("not started: {reason}");
                (None, exit_status::FAILURE)
            }
        };
        self.drain(running, store, status).await
    }

    /// Opens the listeners and the admin socket and starts the background
    /// tasks.
    async fn start(
        &self,
        store: &Arc<Store>,
        settings: Arc<Settings>,
        alerts: &Arc<Alerts>,
        directory: Arc<Directory>,
        extend: impl Extend,
    ) -> Result<Running, String> {
        let listeners = Listeners::open(&self.bootstrap.listeners)?;
        let refused_listeners = listeners.refused;
        let view = listeners.admin.as_ref().map(|admin| ViewAddress {
            port: admin.address.port(),
            behind: self.bootstrap.admin_origin.clone(),
            is_open: Arc::clone(&admin.is_open),
        });
        let admin_origins = view.as_ref().map(ViewAddress::origins);
        let dns = Arc::new(Dns::new(tabellarius_dns::Settings {
            resolv_conf: self.resolv_conf.clone(),
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::clone(alerts) as Arc<dyn AlertSink>,
            clock: Arc::clone(&self.clock),
            cache_usage: self.metrics.dns_cache_usage(),
        }));
        let certificates = Arc::new(Certificates::default());
        let tls = Arc::new(ServerTls::new(
            self.tls.source(),
            Arc::clone(&self.clock),
            Arc::clone(&certificates),
        ));
        let challenges = [
            (Protocol::Web(Scheme::Https), Challenge::TlsAlpn01),
            (Protocol::Web(Scheme::Http), Challenge::Http01),
        ];
        let environment = Environment {
            store: Arc::clone(store),
            lookup: addresses_through(Arc::clone(&dns)),
            server: Arc::clone(&tls),
            client: ClientTls::new(self.tls.source(), Arc::clone(&self.clock)),
            certificates,
            clock: Arc::clone(&self.clock),
            settings: self.acme.source(),
            challenges: challenges
                .into_iter()
                .filter(|(protocol, _)| listeners.serve(*protocol))
                .map(|(_, challenge)| challenge)
                .collect(),
            trust_anchors: None,
            attempted: self.metrics.acme_attempts(),
            published: published_through(Arc::clone(&dns)),
            alerts: Arc::clone(alerts) as Arc<dyn AlertSink>,
            open_alerts: {
                let alerts = Arc::clone(alerts);
                Box::new(move |kind| alerts.open(kind))
            },
        };
        let issuance = Issuance::load(environment, directory.hosts(), settings.changes())
            .await
            .map_err(|error| format!("cannot read the certificates: {}", describe(&error)))?;
        let [smtp_tls, submission_tls, imap_tls] = [(); 3].map(|()| Arc::clone(&tls));
        let stop = CancellationToken::new();
        let sandbox = Arc::new(Sandbox::new(
            Program::this_one(Role::Image),
            stop.child_token(),
            self.metrics.pictures(),
        ));
        let services = self.reputation_services(&dns, &settings, &directory, alerts);
        let clients = ClientChecks::new(Arc::clone(&services), Arc::clone(&dns) as Arc<_>);
        // The only ones of the server: their limits are those of all the mail.
        let senders = SenderChecks::new(Arc::clone(&dns) as Arc<_>, Arc::clone(&self.clock));
        let pictures = Arc::clone(&sandbox);
        let judged_by = Arc::clone(&services);
        let layers = spam::server_layers(
            senders.clone(),
            judged_by,
            pictures,
            &self.spam,
            self.reputation.voters_min(),
            store,
            &directory,
        );
        #[cfg(test)]
        let layers = crate::process_tests::with_endless_work(layers);
        let delivery =
            spam::delivery(Arc::clone(&self.clock), layers, &self.spam, &self.metrics)
                .map_err(|error| format!("cannot start the spam filter: {}", describe(&error)))?;
        let delivery = Arc::new(delivery);
        let forgot = Arc::new(Notify::new());
        let learner = Arc::new(Learner::new(
            Arc::clone(store),
            Arc::clone(&delivery),
            self.reputation.voters_min(),
            self.metrics.spam_learning(),
        ));
        spam::silence_the_stopped(&directory, &learner, &forgot);
        let content = Content::new(
            Arc::clone(store),
            Arc::clone(&self.clock),
            &directory.hosts().borrow().clone(),
            admin_origins.as_deref().unwrap_or_default(),
            Arc::new(ContentSite {
                directory: Arc::clone(&directory),
                delivery: Arc::clone(&delivery),
            }),
        );
        let labeling = Labeling::new(
            Arc::clone(store),
            Arc::clone(&self.clock),
            directory.hosts().borrow().content_host().clone(),
            view,
            web_pages::LABELING,
        );
        let labeling = Arc::new(labeling.map_err(|error| {
            format!(
                "cannot open the labeling of the sample: {}",
                describe(&error)
            )
        })?);
        let identities = Identities::load(store)
            .await
            .map_err(|error| format!("cannot load the Sending identities: {}", describe(&error)))?;
        let identities = Arc::new(identities);
        let outbound = Outbound::new(Arc::clone(&self.clock)).with_suppressions(
            Arc::clone(&identities),
            self.outbound.suppression_retention(),
        );
        let outbound = Arc::new(outbound);
        let unsubscribe_keys = UnsubscribeKeys::load(store, self.clock.now_unix_ms())
            .await
            .map_err(|error| {
                format!(
                    "cannot load the keys of the links to unsubscribe: {}",
                    describe(&error)
                )
            })?;
        let unsubscribe_keys = Arc::new(unsubscribe_keys);
        let unsubscribes = Unsubscribes::new(
            Arc::clone(&identities),
            Arc::clone(&unsubscribe_keys),
            Arc::clone(&outbound),
        );
        let metrics = Arc::clone(&self.metrics);
        let count_ended = move |ended| metrics.count_suppressed(ended);
        let unsubscribes = Arc::new(unsubscribes.with_ended(Box::new(count_ended)));
        let web_host = directory.hosts().borrow().web_host().clone();
        let links = UnsubscribeLinks::routes(WebOrigin::of(&web_host));
        let links = links.router(Arc::new(UnsubscribeLinks::new(
            Arc::new(WebUnsubscribes {
                store: Arc::clone(store),
                unsubscribes: Arc::clone(&unsubscribes),
                clock: Arc::clone(&self.clock),
                metrics: Arc::clone(&self.metrics),
            }),
            Arc::clone(&self.clock),
        )));
        let web = Web {
            secure: SecureWeb::new(
                directory.hosts(),
                self.mta_sts.policies(Arc::clone(&directory)),
            )
            .with_content(content)
            .with_unsubscribe(links),
            plain: tabellarius_http::plain_web(issuance.http_challenges(), directory.hosts()),
            admin: admin_origins
                .map(|origins| labeling.routes(origins).router(Arc::clone(&labeling))),
            tls,
            metrics: Arc::clone(&self.metrics),
            pseudonyms: Arc::clone(&self.pseudonyms),
            admission: Admission::of_the_web(),
            admin_admission: Admission::of_the_admin(),
        };
        let drain_deadline = Arc::new(OnceLock::new());
        let decided = Arc::clone(&drain_deadline);
        // What the connections left at a stop have.
        let patience =
            move || *decided.get().unwrap_or(&DRAIN_DEADLINE_DEFAULT) - DRAIN_STORE_RESERVE;
        let reception = Arc::new(Reception::new(
            Arc::clone(&self.clock),
            Arc::clone(&delivery),
            Arc::clone(&directory),
        ));
        let sending_counts = SendingCounts::load(store, Arc::clone(&self.clock))
            .await
            .map_err(|error| {
                format!("cannot read the counts of sent mail: {}", describe(&error))
            })?;
        let sending_counts = Arc::new(sending_counts);
        let submissions = reception.submissions(Arc::clone(&outbound), Arc::clone(&sending_counts));
        let submissions = Arc::new(submissions);
        let shadow = Arc::new(Shadow {
            store: Arc::clone(store),
            delivery: Arc::clone(&delivery),
            settings: Arc::clone(&settings),
            source: self.spam.shadow(&self.smtp_inbound),
            clock: Arc::clone(&self.clock),
            metrics: Arc::clone(&self.metrics),
            turns: Turns::default(),
            missed: Arc::default(),
            writing: Writing::default(),
        });
        let bounce_keys = BounceKeys::load(store, self.clock.now_unix_ms())
            .await
            .map_err(|error| {
                format!(
                    "cannot load the keys of the bounce tokens: {}",
                    describe(&error)
                )
            })?;
        let bounce_keys = Arc::new(bounce_keys);
        let metrics = Arc::clone(&self.metrics);
        let bounces = Bounces {
            store: Arc::clone(store),
            keys: Arc::clone(&bounce_keys),
            identities: Arc::clone(&identities),
            queue: Arc::clone(&outbound),
            delivery: Arc::clone(&delivery),
            clock: Arc::clone(&self.clock),
            happened: Box::new(move |outcome| metrics.count_bounce(outcome)),
        };
        let metrics = Arc::clone(&self.metrics);
        let mailed = MailedUnsubscribes {
            store: Arc::clone(store),
            unsubscribes: Arc::clone(&unsubscribes),
            happened: Arc::new(move |outcome| {
                metrics.count_unsubscribe(UnsubscribeWay::Mail, outcome);
            }),
        };
        let smtp = Smtp::new(
            InboundSite {
                directory: Arc::clone(&directory),
                settings: self.smtp_inbound.clone(),
                pseudonyms: Arc::clone(&self.pseudonyms),
                metrics: Arc::clone(&self.metrics),
                senders,
                clients,
                deliveries: Arc::new(Deliveries::new(
                    Arc::clone(store),
                    Arc::clone(&reception),
                    RejectionLog {
                        pseudonyms: Arc::clone(&self.pseudonyms),
                        metrics: Arc::clone(&self.metrics),
                    },
                    Arc::clone(&shadow),
                )),
            },
            Arc::new(bounces),
            Arc::new(mailed),
            smtp_tls,
            Arc::clone(&self.clock),
            patience.clone(),
        );
        let dkim = Arc::new(DkimKeys::default());
        let signer = {
            let alerts = Arc::clone(alerts) as Arc<dyn AlertSink>;
            Arc::new(outbound_mail::Signer::new(Arc::clone(&dkim), alerts))
        };
        let auth = Auth::new(
            Arc::clone(&directory) as Arc<dyn tabellarius_auth::Accounts>,
            Arc::clone(&identities) as Arc<dyn tabellarius_auth::SendingIdentities>,
            BreachedPasswords::EMBEDDED,
            Arc::clone(&self.clock),
            self.auth_limits.source(),
            self.metrics.failed_sign_ins(),
        )
        .map_err(|error| format!("cannot limit the sign-ins: {}", describe(&error)))?;
        auth.recall_known_sources(store)
            .await
            .map_err(|error| format!("cannot read the sign-ins: {}", describe(&error)))?;
        let auth = Arc::new(auth);
        let giving_up = CancellationToken::new();
        let site = StoredIdentities {
            store: Arc::clone(store),
            auth: Arc::clone(&auth),
            identities: Arc::clone(&identities),
            directory: Arc::clone(&directory),
            submissions: Arc::clone(&submissions),
            counts: Arc::clone(&sending_counts),
            queue: Arc::clone(&outbound),
            inbound: self.smtp_inbound.clone(),
            outbound: self.outbound.clone(),
            settings: Arc::clone(&settings),
            metrics: Arc::clone(&self.metrics),
            faults: SignInFaults::new(Arc::clone(&self.clock)),
            lookup_faults: SignInFaults::new(Arc::clone(&self.clock)),
            giving_up: giving_up.clone(),
        };
        let submission = SubmissionPorts::new(
            SubmissionServer::new(
                Arc::new(site),
                store.spool().clone(),
                Arc::clone(&self.clock),
                submission_tls,
                smtp.guesses(),
            ),
            giving_up,
            Arc::clone(&self.metrics),
            Arc::clone(&self.pseudonyms),
            patience.clone(),
        );
        let (imap_auth, imap_store) = (Arc::clone(&auth), Arc::clone(store));
        let faults = Arc::new(SignInFaults::new(Arc::clone(&self.clock)));
        let imap = Imap::new(
            Mail {
                store: Arc::clone(store),
                delivery: Arc::clone(&delivery),
                directory: Arc::clone(&directory),
                settings: self.smtp_inbound.clone(),
            },
            move |over_tls| {
                Box::new(StoredCredentials {
                    auth: Arc::clone(&imap_auth),
                    store: Arc::clone(&imap_store),
                    over_tls,
                    faults: Arc::clone(&faults),
                })
            },
            imap_tls,
            directory.hosts(),
            Arc::clone(&self.metrics),
            Arc::clone(&self.pseudonyms),
            patience.clone(),
        );
        let admin_socket =
            AdminSocket::bind(admin_socket::path()).map_err(|error| error.to_string())?;

        let metrics = Arc::clone(&self.metrics);
        let reputation = self.reputation.clone();
        let names = directory.hosts();
        let (relays, copies) = (self.smtp_inbound.clone(), shadow.source.clone());
        let ipv6 = Arc::new(self.ipv6_watch(&dns));
        let [sending, sources, gate] = [(); 3].map(|()| self.outbound.clone());
        let [of_sending, of_sources, of_gate] = [(); 3].map(|()| Arc::clone(&settings));
        let api = tabellarius_admin::router(Admin {
            store: Arc::clone(store),
            settings: Arc::clone(&settings),
            directory: Arc::clone(&directory),
            identities: Arc::clone(&identities),
            bounce_keys: Arc::clone(&bounce_keys),
            dkim: Arc::clone(&dkim),
            published_dkim: published_dkim_through(Arc::clone(&dns)),
            auth: Arc::clone(&auth),
            verifier: Verifier::of(Arc::clone(&dns)),
            clock: Arc::clone(&self.clock),
            started: self.started,
            version: env!("CARGO_PKG_VERSION"),
            certificates: issuance.status(),
            internal_failures: Box::new(move || metrics.internal_failures.get()),
            reputation_services: Box::new(move |provider| reputation.services_of(provider)),
            reputation: Arc::clone(&services),
            setting_refusal: Box::new(move |key, value| {
                content_host_refusal(key, value, &names.borrow())
                    .or_else(|| shadow_source_refusal(key, value, &relays.trusted_relays()))
                    .or_else(|| gate.refusal(&of_gate, key, value))
            }),
            outbound: tabellarius_admin::Outbound {
                key: OutboundSettings::KEY,
                sending: Box::new(move || sending.sending(&of_sending)),
                sources: Box::new(move || sources.sources()),
                source_trouble: Box::new(move || OutboundSettings::source_trouble(&of_sources)),
                ipv6: Arc::clone(&ipv6),
            },
            suppression_retention: self.outbound.suppression_retention(),
            shadow: ShadowSource {
                key: ShadowSettings::KEY,
                read: Box::new(move || {
                    let source = copies.source()?;
                    Some((source, copies.is_trusted(source)))
                }),
                missed: Arc::clone(&shadow.missed),
            },
            labeling,
            forget_learning: {
                let (learner, forgot) = (Arc::clone(&learner), Arc::clone(&forgot));
                Box::new(move |account, what, actor| {
                    let (learner, forgot) = (Arc::clone(&learner), Arc::clone(&forgot));
                    Box::pin(spam::forget(learner, forgot, (account, what, actor)))
                })
            },
        });
        let api = dns_status::add_to(api, Arc::clone(&dns));
        let mut background = JoinSet::new();
        let service = Service {
            api: extend(api, store, alerts, &self.metrics, &mut background),
            metrics: Arc::clone(&self.metrics),
            pseudonyms: Arc::clone(&self.pseudonyms),
            uid: self.uid,
        };
        let mut serving = JoinSet::new();
        serving.spawn(service.run(admin_socket, stop.child_token(), patience.clone()));
        listeners.start(web, smtp, submission, imap, &mut serving, &stop);
        let policies = Arc::new(MtaStsPolicies::default());
        let fallbacks = Arc::new(TlsFallbacks::default());
        let sent = Delivery::new(
            Arc::clone(store),
            Arc::clone(&outbound),
            Arc::clone(&fallbacks),
            Arc::clone(&self.clock),
            ClientTls::new(self.tls.source(), Arc::clone(&self.clock)),
            self.internet(store, &dns, &policies),
            self.outbound_site(
                store,
                &settings,
                &directory,
                &ipv6,
                Arc::clone(&signer),
                Returning {
                    bounce_keys: Arc::clone(&bounce_keys),
                    unsubscribes: Arc::clone(&unsubscribes),
                },
            ),
        );
        // Not a `job`, which a stop cuts: what a server took is committed.
        let span = tracing::error_span!("job", job = "outbound");
        background.spawn(sent.run(stop.child_token(), patience).instrument(span));
        background.spawn(job(
            "maintenance",
            stop.child_token(),
            maintenance::run(
                Arc::clone(store),
                Arc::clone(alerts),
                maintenance::Tended {
                    auth: Arc::clone(&auth),
                    outbound,
                    sending_counts: Arc::clone(&sending_counts),
                    policies,
                    fallbacks,
                    history_retention: self.outbound.history_retention(),
                    expired: {
                        let metrics = Arc::clone(&self.metrics);
                        Box::new(move |ended| metrics.count_expired(ended))
                    },
                    suppression_retention: self.outbound.suppression_retention(),
                },
                {
                    let directory = Arc::clone(&directory);
                    move |last| account_after(&directory, last)
                },
                self.scrubber.clone(),
                Arc::clone(&self.clock),
                MAINTENANCE_INTERVAL,
            ),
        ));
        background.spawn(job(
            "policy-refusals",
            stop.child_token(),
            policy_refusals::watch(
                Arc::clone(store),
                Arc::clone(&self.clock),
                Arc::clone(&identities),
                Arc::clone(alerts),
            ),
        ));
        let (recorder, recorded_in) = (Arc::clone(alerts), Arc::clone(store));
        background.spawn(job("alerts", stop.child_token(), async move {
            recorder.record(recorded_in).await;
        }));
        let (counting, counted_in) = (Arc::clone(&auth), Arc::clone(store));
        background.spawn(job("sign-ins", stop.child_token(), async move {
            counting.run(&counted_in).await;
        }));
        let counted_in = Arc::clone(store);
        background.spawn(job("sending-counts", stop.child_token(), async move {
            sending_counts.run(&counted_in).await;
        }));
        let (asked, changes) = (Arc::clone(&dns), settings.changes());
        background.spawn(job("outbound-ipv6", stop.child_token(), async move {
            asked.first_check().await;
            ipv6.run(changes).await;
        }));
        background.spawn(job("dns", stop.child_token(), async move {
            dns.watch().await;
        }));
        background.spawn(job("reputation", stop.child_token(), services.run()));
        let (fan_out, delivered_in) = (Arc::clone(&reception), Arc::clone(store));
        let raised_to = Arc::clone(alerts);
        background.spawn(job("fan-out", stop.child_token(), async move {
            fan_out
                .run(&delivered_in, &*raised_to, MAINTENANCE_INTERVAL)
                .await;
        }));
        let (indexed, reading) = (Arc::clone(store), Arc::clone(&delivery));
        let (users, clock) = (Arc::clone(&directory), Arc::clone(&self.clock));
        background.spawn(job("search-index", stop.child_token(), async move {
            let accounts = || users.snapshot().accounts().keys().copied().collect();
            tabellarius_search::run(&indexed, &*clock, &*reading, accounts).await;
        }));
        let (users, wanted) = (Arc::clone(&directory), self.spam.server_statistics());
        background.spawn(job(
            "spam-statistics",
            stop.child_token(),
            spam::learn_together(
                Arc::clone(store),
                Arc::clone(&self.clock),
                move || spam::teachers(&users),
                wanted,
                settings.changes(),
                forgot,
            ),
        ));
        background.spawn(job(
            "spam-layers",
            stop.child_token(),
            spam::watch_layers(
                Arc::clone(&delivery),
                Arc::clone(&learner),
                spam::Stops {
                    store: Arc::clone(store),
                    alerts: Arc::clone(alerts),
                    clock: Arc::clone(&self.clock),
                    started: self.started,
                    is_managed: std::env::var_os("NOTIFY_SOCKET").is_some(),
                },
            ),
        ));
        background.spawn(job("shadow", stop.child_token(), {
            let alerts = Arc::clone(alerts) as Arc<dyn AlertSink>;
            async move {
                shadow.announce().await;
                shadow.watch(alerts).await;
            }
        }));
        let users = Arc::clone(&directory);
        background.spawn(job("spam-learner", stop.child_token(), async move {
            learner.run(|| spam::accounts(&users)).await;
        }));
        background.spawn(job("acme", stop.child_token(), issuance.run()));
        background.spawn(job(
            "secrets",
            stop.child_token(),
            secrets::keep_sealed(
                Arc::clone(&settings),
                Arc::clone(store),
                Arc::clone(&self.clock),
                MAINTENANCE_INTERVAL,
            ),
        ));
        background.spawn(job(
            "bounce-keys",
            stop.child_token(),
            secrets::keep_bounce_keys(
                Arc::clone(&bounce_keys),
                Arc::clone(store),
                Arc::clone(&self.clock),
                MAINTENANCE_INTERVAL,
            ),
        ));
        background.spawn(job(
            "unsubscribe-keys",
            stop.child_token(),
            secrets::keep_unsubscribe_keys(
                Arc::clone(&unsubscribe_keys),
                Arc::clone(store),
                Arc::clone(&self.clock),
                MAINTENANCE_INTERVAL,
            ),
        ));
        background.spawn(job(
            "dkim-keys",
            stop.child_token(),
            secrets::keep_dkim_keys(
                Arc::clone(&dkim),
                signer,
                Arc::clone(alerts),
                Arc::clone(store),
                directory.hosts(),
                Arc::clone(&self.clock),
                MAINTENANCE_INTERVAL,
            ),
        ));
        Ok(Running {
            stop,
            drain_deadline,
            settings,
            directory,
            identities,
            bounce_keys,
            unsubscribe_keys,
            unsubscribes,
            dkim,
            auth,
            reception,
            submissions,
            sandbox,
            listeners: serving,
            background,
            refused_listeners,
        })
    }

    /// The other servers, whose policies `policies` keeps in `store`.
    fn internet(
        &self,
        store: &Arc<Store>,
        dns: &Arc<Dns>,
        policies: &Arc<MtaStsPolicies>,
    ) -> Internet {
        let clock = || Arc::clone(&self.clock);
        let fetcher = Fetcher::new(Arc::clone(dns), ClientTls::new(self.tls.source(), clock()));
        let kept = Arc::new(KeptInQueue::new(Arc::clone(store), Arc::clone(policies)));
        Internet::new(
            Arc::clone(dns),
            Policies::new(Arc::clone(dns), fetcher, kept, clock()),
            SharedAnchors::of_system(clock()),
        )
    }

    /// What the delivery of mail to other servers asks of this one.
    fn outbound_site(
        &self,
        store: &Arc<Store>,
        settings: &Arc<Settings>,
        directory: &Arc<Directory>,
        ipv6: &Arc<Ipv6Watch>,
        signer: Arc<outbound_mail::Signer>,
        returning: Returning,
    ) -> outbound_mail::Site {
        let store = Arc::clone(store);
        let Returning {
            bounce_keys,
            unsubscribes,
        } = returning;
        let [gate, sources] = [(); 2].map(|()| self.outbound.clone());
        let (settings, directory) = (Arc::clone(settings), Arc::clone(directory));
        let (ipv6, metrics) = (Arc::clone(ipv6), Arc::clone(&self.metrics));
        outbound_mail::Site {
            mail_host: self.bootstrap.hosts.mail_host().clone(),
            is_on: Box::new(move || gate.sending(&settings).is_on()),
            sources: Box::new(move || outbound_mail::Sources {
                ipv4: sources.sources().ipv4,
                ipv6: ipv6.allowed(),
            }),
            is_hosted: Box::new(move |domain| directory.snapshot().domains().contains_key(domain)),
            signer,
            bounce_token: Box::new(move |delivery| bounce_keys.token(&store, delivery)),
            unsubscribes,
            web_host: self.bootstrap.hosts.web_host().clone(),
            happened: Box::new(move |event| metrics.count_outbound(event)),
        }
    }

    /// Whether mail may leave over IPv6, found out through `dns`.
    fn ipv6_watch(&self, dns: &Arc<Dns>) -> Ipv6Watch {
        let (outbound, dns) = (self.outbound.clone(), Arc::clone(dns));
        Ipv6Watch::new(Ipv6Site {
            mail_host: self.bootstrap.hosts.mail_host().clone(),
            set: Box::new(move || outbound.source_ipv6()),
            route: Box::new(Ipv6Site::route_of_the_host),
            begin: Box::new(move || Arc::new(dns.with_own_caches()) as Arc<dyn Lookup>),
            clock: Arc::clone(&self.clock),
            changed: Box::new(|ipv6| match &ipv6.allowed {
                Ok(address) => tracing::info!(%address, "mail may leave over IPv6"),
                Err(why) => tracing::warn!("no mail leaves over IPv6: {why}"),
            }),
        })
    }

    /// The reputation services, asked through `dns` as `settings` say.
    fn reputation_services(
        &self,
        dns: &Arc<Dns>,
        settings: &Settings,
        directory: &Arc<Directory>,
        alerts: &Arc<Alerts>,
    ) -> Arc<Reputation> {
        let wanted = self.reputation.clone();
        let hosts = Arc::clone(directory);
        Arc::new(Reputation::new(reputation::Settings {
            catalog: egress::reputation::Service::CATALOG,
            asks: Arc::clone(dns) as Arc<dyn reputation::Ask>,
            wanted: Box::new(move |service| wanted.wanted(service)),
            changes: settings.changes(),
            alerts: Arc::clone(alerts) as Arc<dyn AlertSink>,
            clock: Arc::clone(&self.clock),
            is_hosted: Box::new(move |domain| hosts.snapshot().domains().contains_key(domain)),
            counted: Box::new(self.metrics.reputation_answers()),
        }))
    }

    /// Tells the service manager the server is ready, and from then on that
    /// it is alive.
    fn announce(&self, running: &mut Running, store: &Arc<Store>) -> Result<(), String> {
        sd_notify::notify(&[sd_notify::NotifyState::Ready]).map_err(|error| {
            format!("cannot tell the service manager that the server is ready: {error}")
        })?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            host_name = %self.bootstrap.hosts.mail_host(),
            refused_listeners = running.refused_listeners,
            "ready"
        );
        // A host that refuses the confinement has a server all the same.
        let sandbox = Arc::clone(&running.sandbox);
        let checked = async move {
            sandbox.check().await;
            // A job that ends stops the server.
            std::future::pending().await
        };
        let stop = running.stop.child_token();
        running.background.spawn(job("sandbox", stop, checked));
        if let Some(period) = sd_notify::watchdog_enabled() {
            running.background.spawn(job(
                "watchdog",
                running.stop.child_token(),
                watchdog::run(Arc::clone(store), period, || {
                    notify(sd_notify::NotifyState::Watchdog);
                }),
            ));
        }
        Ok(())
    }

    /// Stops accepting, says goodbye to the connections, ends the background
    /// tasks and closes the store, all within the drain deadline set when it
    /// begins; returns the exit status, `status` unless the store did not
    /// close cleanly.
    async fn drain(self, running: Option<Running>, store: Arc<Store>, status: u8) -> u8 {
        let deadline = self.settings.drain_deadline.get();
        let drained = timeout(deadline - DRAIN_EXIT_RESERVE, async {
            if let Some(mut running) = running {
                // A change of the setting from now on is for the next stop.
                running.drain_deadline.get_or_init(|| deadline);
                notify(sd_notify::NotifyState::Stopping);
                running.stop.cancel();
                // The sign-ins end with them, before their failures are written
                // below.
                while running.listeners.join_next().await.is_some() {}
                while running.background.join_next().await.is_some() {}
                running.sandbox.finish().await;
                running.submissions.finish().await;
                running.unsubscribes.finish().await;
                running.reception.finish().await;
                running.settings.finish().await;
                running.directory.finish().await;
                running.identities.finish().await;
                running.bounce_keys.finish().await;
                running.unsubscribe_keys.finish().await;
                running.dkim.finish().await;
                running.auth.finish().await;
                if let Err(error) = running.auth.flush(&store).await {
                    tracing::error!(
                        "the last failed sign-ins are not in the journal: {}",
                        describe(&error)
                    );
                }
            }
            self.pseudonyms.forget_store();
            match last_holder(store).await {
                Some(store) => store.close().await,
                None => Err(StoreError::Closed),
            }
        });
        match drained.await {
            Ok(Ok(())) => {
                tracing::info!("stopped");
                status
            }
            Ok(Err(error)) => {
                tracing::error!("the store did not close: {}", describe(&error));
                status.max(exit_status::for_store_error(&error))
            }
            Err(_) => {
                // Nothing cut here was acknowledged, and the store recovers
                // at its next open.
                tracing::warn!("stopped at the drain deadline, before the store closed");
                status
            }
        }
    }
}

impl Running {
    /// Waits for the reason to stop and returns the exit status it calls
    /// for.
    async fn supervise(&mut self, store: &Store, signals: &mut StopSignals) -> u8 {
        let mut stopped_writer = pin!(store.stopped_writer());
        tokio::select! {
            // A writer that died matters more than a signal that came with
            // it.
            biased;
            stopped = &mut stopped_writer => match stopped {
                Ok(stopped) => {
                    tracing::error!(
                        "the writer of {} stopped: {}",
                        stopped.database,
                        stopped.reason
                    );
                    exit_status::FAILURE
                }
                Err(error) => {
                    tracing::error!("the store is gone: {}", describe(&error));
                    exit_status::for_store_error(&error)
                }
            },
            name = signals.received() => {
                tracing::info!(signal = name, "stopping");
                exit_status::SUCCESS
            }
            _ = self.listeners.join_next() => ended_early("listener"),
            _ = self.background.join_next() => ended_early("background"),
        }
    }
}

/// The account created after `last`, or the first one.
pub(crate) fn account_after(directory: &Directory, last: Option<AccountId>) -> Option<AccountId> {
    let from = last.map_or(Bound::Unbounded, Bound::Excluded);
    let snapshot = directory.snapshot();
    let mut later = snapshot.accounts().range((from, Bound::Unbounded));
    later.next().map(|(&account, _)| account)
}

/// Puts the settings `store` holds in use and logs those it ignores.
async fn load_settings(registry: SettingsRegistry, store: &Store) -> Result<Arc<Settings>, String> {
    let (settings, ignored) = Settings::load(registry, store)
        .await
        .map_err(|error| format!("cannot read the settings: {}", describe(&error)))?;
    for ignored in ignored {
        match ignored {
            Ignored::SecretNotOpened { .. } => tracing::error!("{ignored}"),
            Ignored::UnknownKey { .. } | Ignored::Refused { .. } => tracing::warn!("{ignored}"),
        }
    }
    Ok(Arc::new(settings))
}

/// Says so when the end of the audit log was altered: every audited change
/// will be refused. The server starts all the same, since only a running
/// one can be asked what is wrong.
async fn log_broken_audit_end(store: &Store) {
    match tabellarius_audit::end_verifies(store).await {
        Ok(true) => {}
        Ok(false) => tracing::error!(
            "the end of the audit log does not verify, so the changes it must record are refused: run `tabellarius admin audit verify`"
        ),
        Err(error) => {
            tracing::error!(
                "the end of the audit log cannot be read: {}",
                describe(&error)
            );
        }
    }
}

fn ended_early(task: &str) -> u8 {
    tracing::error!(task, "a task the server needs ended");
    exit_status::FAILURE
}

/// `work` under the root span of the job `name`, dropped when `stop` is
/// cancelled.
async fn job(name: &'static str, stop: CancellationToken, work: impl Future<Output = ()>) {
    // At the level of an error, as the span of a connection.
    let span = tracing::error_span!("job", job = name);
    tokio::select! {
        () = stop.cancelled() => {}
        () = work.instrument(span) => {}
    }
}

/// What `shared` holds, once nobody else does. None when somebody still does after
/// [`DRAIN_HOLDER_WAIT`]. Work on a blocking thread goes on after its caller was
/// dropped, and holds the store for a moment now and then.
async fn last_holder<T>(mut shared: Arc<T>) -> Option<T> {
    const LOOK_AGAIN: Duration = Duration::from_millis(1);
    let alone = async {
        loop {
            match Arc::try_unwrap(shared) {
                Ok(alone) => break alone,
                Err(still) => shared = still,
            }
            sleep(LOOK_AGAIN).await;
        }
    };
    timeout(DRAIN_HOLDER_WAIT, alone).await.ok()
}

/// Tells the service manager `state`, when one listens.
fn notify(state: sd_notify::NotifyState<'_>) {
    if let Err(error) = sd_notify::notify(std::slice::from_ref(&state)) {
        tracing::error!(%error, "cannot tell the service manager {state}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_refused_and_pointed_to_the_service_user() {
        assert!(
            service_user(0)
                .expect_err("refused")
                .contains("service user")
        );
        assert_eq!(service_user(990), Ok(990));
    }

    #[tokio::test(start_paused = true)]
    async fn the_store_is_waited_for_a_moment_and_no_longer() {
        let shared = Arc::new(1);
        let held = Arc::clone(&shared);
        let lets_go = async move {
            sleep(DRAIN_HOLDER_WAIT / 2).await;
            drop(held);
        };
        let ((), alone) = tokio::join!(lets_go, last_holder(shared));
        assert_eq!(alone, Some(1));

        let shared = Arc::new(2);
        let _held = Arc::clone(&shared);
        assert_eq!(last_holder(shared).await, None);
    }
}
