//! The MTA-STS policy this server publishes is read by the reader it has for
//! those of others.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use hyper::header::{CONTENT_TYPE, HOST};
use hyper::{Request, StatusCode};
use tabellarius_fetch::{Decision, Policy};
use tabellarius_http::{MtaStsPolicy, SecureWeb};
use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::{FETCH_BODY_MAX_BYTES, MTA_STS_MAX_AGE_MAX};
use tabellarius_types::mta_sts::{MtaStsMode, POLICY_PATH, POLICY_TYPE, policy_host};
use tokio::sync::watch;
use tower::ServiceExt;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

#[tokio::test]
async fn the_policy_that_is_served_is_read_as_the_one_it_was_made_from() {
    let (mail_host, domain) = (name("mail.example.com"), name("example.org"));
    let mut hosts = HostSet::new(mail_host.clone()).expect("short");
    hosts.add_domain(&domain, &[].into()).expect("short");
    let hosts = watch::Sender::new(Arc::new(hosts));
    let policy_host = policy_host(&domain).expect("short");
    for mode in MtaStsMode::ALL {
        for max_age in [
            Duration::ZERO,
            Duration::from_secs(86_400),
            MTA_STS_MAX_AGE_MAX,
        ] {
            let served = MtaStsPolicy { mode, max_age };
            let web = SecureWeb::new(hosts.subscribe(), Arc::new(move |_| Some(served)));
            let request = Request::get(POLICY_PATH)
                .header(HOST, policy_host.as_str())
                .body(Body::empty())
                .expect("a request");
            let router = web.after_handshake(Some(policy_host.as_str()), CLIENT);
            let response = router.oneshot(request).await.expect("answered");
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CONTENT_TYPE], POLICY_TYPE);
            let document = to_bytes(response.into_body(), FETCH_BODY_MAX_BYTES).await;
            let document = document.expect("short enough");

            let read = Policy::parse(&document).expect("a policy");
            assert_eq!((read.mode(), read.max_age()), (mode, max_age));
            let mx: Vec<_> = read.mx().iter().map(ToString::to_string).collect();
            assert_eq!(mx, [mail_host.as_str()]);
            if mode != MtaStsMode::None {
                assert_eq!(read.decision(&mail_host), Decision::Matches);
            }
        }
    }
}
