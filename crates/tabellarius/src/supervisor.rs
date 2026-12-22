//! `tabellarius serve`: the start, the supervision and the drain of the one
//! server process (AD-1, AD-30).
//!
//! The start goes from what costs nothing to refuse to what other processes
//! see: the bootstrap file, the user, the Master key, the store under its
//! lock, the listeners and the admin socket, and only then `READY=1`. Any
//! failure ends the process with a non-zero status; a signal while the store
//! opens ends it like a kill, with status 0.
//!
//! One cancellation token stops everything: the admin socket stops
//! accepting and says goodbye, the background tasks end, and the store
//! closes last. A signal, a dead writer and a background task that ends on
//! its own all go through that same drain; they differ by the exit status.

use std::io;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use rustix::fs::Mode;
use tabellarius_admin::Admin;
use tabellarius_crypto::MasterKeys;
use tabellarius_store::{Store, StoreError};
use tabellarius_types::limits::{
    DRAIN_DEADLINE, DRAIN_EXIT_RESERVE, DRAIN_STORE_RESERVE, MAINTENANCE_INTERVAL,
    RUNTIME_WORKER_THREADS_MAX,
};
use tabellarius_types::{Clock, SystemClock};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::admin_socket::{self, AdminSocket, Service};
use crate::bootstrap::{Bootstrap, LogLevel};
use crate::logging::describe;
use crate::metrics::Metrics;
use crate::pseudonyms::Pseudonyms;
use crate::registry::Registries;
use crate::{exit_status, listeners, logging, maintenance, watchdog};

/// Runs the server with the bootstrap file at `config` until it is told to
/// stop or fails, and returns the exit status. `extend` receives the admin
/// API, the store it acts on and the background tasks of the server, and
/// returns the API served: the binary serves it as it is.
pub(crate) fn serve(
    config: &Path,
    registries: Registries,
    extend: impl FnOnce(Router, &Arc<Store>, &mut JoinSet<()>) -> Router,
) -> u8 {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let started = clock.monotonic();
    let pseudonyms = Arc::new(Pseudonyms::new(Arc::clone(&clock)));
    let bootstrap = Bootstrap::load(config);
    let level = bootstrap
        .as_ref()
        .map_or(LogLevel::default(), |bootstrap| bootstrap.log_level);
    let metrics = Arc::new(Metrics::new());
    logging::start(
        level,
        Arc::clone(&pseudonyms),
        metrics.internal_failures.clone(),
    );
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
    let server = Server {
        bootstrap,
        uid,
        clock,
        started,
        pseudonyms,
        metrics,
    };
    let status = runtime.block_on(server.run(master_keys, registries, extend));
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
    bootstrap: Bootstrap,
    uid: u32,
    clock: Arc<dyn Clock>,
    started: Duration,
    pseudonyms: Arc<Pseudonyms>,
    metrics: Arc<Metrics>,
}

/// What a running server is made of, apart from the store.
struct Running {
    stop: CancellationToken,
    socket: JoinSet<()>,
    background: JoinSet<()>,
    refused_listeners: usize,
}

impl Server {
    async fn run(
        self,
        master_keys: MasterKeys,
        registries: Registries,
        extend: impl FnOnce(Router, &Arc<Store>, &mut JoinSet<()>) -> Router,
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
            Arc::new(registries.ops),
            Arc::new(registries.intents),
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
        maintenance::log_sweep(store.intent_sweep());
        let (running, status) = match self.start(&store, extend) {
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
    fn start(
        &self,
        store: &Arc<Store>,
        extend: impl FnOnce(Router, &Arc<Store>, &mut JoinSet<()>) -> Router,
    ) -> Result<Running, String> {
        let refused_listeners = listeners::refuse_unserved(&self.bootstrap.listeners);
        let admin_socket =
            AdminSocket::bind(admin_socket::path()).map_err(|error| error.to_string())?;

        let metrics = Arc::clone(&self.metrics);
        let api = tabellarius_admin::router(Admin {
            store: Arc::clone(store),
            clock: Arc::clone(&self.clock),
            started: self.started,
            version: env!("CARGO_PKG_VERSION"),
            internal_failures: Box::new(move || metrics.internal_failures.get()),
        });
        let mut background = JoinSet::new();
        let service = Service {
            api: extend(api, store, &mut background),
            metrics: Arc::clone(&self.metrics),
            pseudonyms: Arc::clone(&self.pseudonyms),
            uid: self.uid,
        };
        let stop = CancellationToken::new();
        let mut socket = JoinSet::new();
        socket.spawn(service.run(
            admin_socket,
            stop.child_token(),
            DRAIN_DEADLINE - DRAIN_STORE_RESERVE,
        ));
        background.spawn(job(
            "maintenance",
            stop.child_token(),
            maintenance::run(Arc::clone(store), MAINTENANCE_INTERVAL),
        ));
        Ok(Running {
            stop,
            socket,
            background,
            refused_listeners,
        })
    }

    /// Tells the service manager the server is ready, and from then on that
    /// it is alive.
    fn announce(&self, running: &mut Running, store: &Arc<Store>) -> Result<(), String> {
        sd_notify::notify(&[sd_notify::NotifyState::Ready]).map_err(|error| {
            format!("cannot tell the service manager that the server is ready: {error}")
        })?;
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            host_name = %self.bootstrap.host_name,
            refused_listeners = running.refused_listeners,
            "ready"
        );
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
    /// tasks and closes the store, all within [`DRAIN_DEADLINE`]; returns
    /// the exit status, `status` unless the store did not close cleanly.
    async fn drain(self, running: Option<Running>, store: Arc<Store>, status: u8) -> u8 {
        let drained = timeout(DRAIN_DEADLINE - DRAIN_EXIT_RESERVE, async {
            if let Some(mut running) = running {
                notify(sd_notify::NotifyState::Stopping);
                running.stop.cancel();
                while running.socket.join_next().await.is_some() {}
                while running.background.join_next().await.is_some() {}
            }
            self.pseudonyms.forget_store();
            match Arc::into_inner(store) {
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
            _ = self.socket.join_next() => ended_early("admin socket"),
            _ = self.background.join_next() => ended_early("background"),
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
}
