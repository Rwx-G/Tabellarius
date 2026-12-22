//! The one metrics registry of the process. No route serves it yet: the
//! admin listener will.

use prometheus_client::metrics::counter::Counter;
use prometheus_client::registry::Registry;

/// The counters of the process, registered in its registry.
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
        Self {
            registry,
            internal_failures,
            refused_admin_peers,
        }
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
    use super::*;

    #[test]
    fn the_counters_are_exposed_by_the_registry() {
        let metrics = Metrics::new();
        metrics.internal_failures.inc();
        let text = metrics.exposed();
        assert!(
            text.contains("tabellarius_process_internal_failures_total 1"),
            "{text}"
        );
        assert!(
            text.contains("tabellarius_admin_refused_peers_total 0"),
            "{text}"
        );
    }
}
