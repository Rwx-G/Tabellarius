//! The one metrics registry of the process. No route serves it yet: the
//! admin listener will.

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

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
        Self {
            registry,
            internal_failures,
            refused_admin_peers,
            dns_cache_bytes,
            refused_web_connections,
            failed_tls_handshakes,
            acme_certificates,
            acme_failures,
        }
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
    use super::*;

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
        ] {
            assert!(text.lines().any(|shown| shown == line), "{line}: {text}");
        }
    }
}
