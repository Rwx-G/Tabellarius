//! What the links of List mail ask of the server.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tabellarius_http::UnsubscribeSite;
use tabellarius_queue::{UnsubscribeWay, Unsubscribes};
use tabellarius_store::Store;
use tabellarius_types::Clock;
use tabellarius_types::unsubscribe::{UnsubscribeOutcome, UnsubscribeToken, Unsubscriber};

use crate::metrics::Metrics;

/// The links of the web. Nothing of a request is in the log but the Delivery
/// record its token names, once that is verified.
pub(crate) struct WebUnsubscribes {
    pub(crate) store: Arc<Store>,
    pub(crate) unsubscribes: Arc<Unsubscribes>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metrics: Arc<Metrics>,
}

impl UnsubscribeSite for WebUnsubscribes {
    fn find(
        &self,
        token: UnsubscribeToken,
    ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, UnsubscribeOutcome>> + Send + '_>> {
        Box::pin(async move { self.unsubscribes.find(&self.store, &token).await })
    }

    fn unsubscribe(
        &self,
        of: Unsubscriber,
        over: Box<dyn FnOnce(UnsubscribeOutcome) + Send>,
    ) -> Pin<Box<dyn Future<Output = UnsubscribeOutcome> + Send + '_>> {
        let (now, way) = (self.clock.now_unix_ms(), UnsubscribeWay::Link);
        let unsubscribes = &self.unsubscribes;
        Box::pin(unsubscribes.unsubscribe(&self.store, of, way, now, over))
    }

    fn happened(&self, outcome: UnsubscribeOutcome) {
        self.metrics
            .count_unsubscribe(UnsubscribeWay::Link, outcome);
    }
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use tabellarius_crypto::sha256;
    use tabellarius_http::{SecureWeb, UnsubscribeLinks};
    use tabellarius_types::ManualClock;
    use tabellarius_types::address_key::AddressKey;
    use tabellarius_types::host::{DomainName, HostSet};
    use tabellarius_types::id::{AllocatedId, DeliveryId, SendingIdentityId, SendingRecipientId};
    use tabellarius_types::origin::WebOrigin;
    use tabellarius_types::unsubscribe::{IdHolder, UNSUBSCRIBE_PATH};
    use tower::ServiceExt;

    use super::*;

    /// Takes any token.
    struct AnyToken;

    fn anybody() -> Unsubscriber {
        let first = std::num::NonZeroU64::MIN;
        Unsubscriber {
            recipient: SendingRecipientId::from_allocated(first),
            delivery: DeliveryId::from_allocated(first),
        }
    }

    impl UnsubscribeSite for AnyToken {
        fn find(
            &self,
            _: UnsubscribeToken,
        ) -> Pin<Box<dyn Future<Output = Result<Unsubscriber, UnsubscribeOutcome>> + Send + '_>>
        {
            Box::pin(std::future::ready(Ok(anybody())))
        }

        fn unsubscribe(
            &self,
            _: Unsubscriber,
            _: Box<dyn FnOnce(UnsubscribeOutcome) + Send>,
        ) -> Pin<Box<dyn Future<Output = UnsubscribeOutcome> + Send + '_>> {
            Box::pin(std::future::ready(UnsubscribeOutcome::Unsubscribed))
        }

        fn happened(&self, _: UnsubscribeOutcome) {}
    }

    /// A browser applies the style only if the policy has its hash, which `http`
    /// writes as a constant: it has nothing to compute one with.
    #[tokio::test]
    async fn the_policy_of_the_page_lets_its_style_through() {
        let web_host = DomainName::parse("mail.example.com").expect("a name");
        let clock = Arc::new(ManualClock::new(0));
        let links = UnsubscribeLinks::new(Arc::new(AnyToken), clock);
        let routes = UnsubscribeLinks::routes(WebOrigin::of(&web_host));
        let hosts = HostSet::new(web_host.clone()).expect("short");
        let hosts = tokio::sync::watch::Sender::new(Arc::new(hosts)).subscribe();
        let web = SecureWeb::new(hosts, Arc::new(|_| None));
        let web = web.with_unsubscribe(routes.router(Arc::new(links)));
        let address = AddressKey::of("user@example.net").expect("an address");
        let holder = IdHolder {
            identity: SendingIdentityId::from_allocated(std::num::NonZeroU64::MIN),
            address: &address,
        };
        let mac = [0; UnsubscribeToken::MAC_BYTES];
        let token = UnsubscribeToken::signed(1, anybody(), holder, |_| mac);
        let request = Request::get(format!("{UNSUBSCRIBE_PATH}{token}"))
            .header(header::HOST, web_host.as_str())
            .body(Body::empty());
        let client = std::net::Ipv4Addr::new(192, 0, 2, 10).into();
        let router = web.after_handshake(Some(web_host.as_str()), client);
        let page = router.oneshot(request.expect("a request")).await;
        let (head, body) = page.expect("answered").into_parts();
        assert_eq!(head.status, 200);
        let body = to_bytes(body, 100_000).await.expect("read");
        let body = String::from_utf8(body.to_vec()).expect("text");
        let (_, style) = body.split_once("<style>").expect("a style");
        let (style, rest) = style.split_once("</style>").expect("its end");
        assert!(!rest.contains("<style"), "{body}");
        let hash = STANDARD.encode(sha256(style.as_bytes()));
        let policy = head.headers[header::CONTENT_SECURITY_POLICY].to_str();
        let policy = policy.expect("text");
        assert!(
            policy.contains(&format!("style-src 'sha256-{hash}';")),
            "{hash}: {policy}"
        );
    }
}
