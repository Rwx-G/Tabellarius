//! What the answers of a resolver give in an SPF evaluation.

#![forbid(unsafe_code)]

use mail_auth_tab::{
    Limits, MessageAuthenticator, SpfResult,
    dns::{Answer, Record, RecordType, Resolver, ResolverFuture, ResponseCode},
    spf::verify::SpfParameters,
};
use std::{net::IpAddr, sync::Arc};

const LIMITS: Limits = Limits {
    spf_lookups: 10,
    spf_void_lookups: 2,
    spf_mx_names: 10,
    spf_ptr_names: 10,
    arc_sets: 50,
    signed_header_bytes: usize::MAX,
};

/// Answers as `F` says, and that there is no name where it says nothing.
struct Answers<F>(F);

impl<F> Resolver for Answers<F>
where
    F: Fn(&str, RecordType) -> Option<Answer> + Send + Sync,
{
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        let answer = (self.0)(name, record_type).unwrap_or(Answer::Absent {
            code: ResponseCode::NXDomain,
            negative_ttl: None,
        });
        Box::pin(async { answer })
    }
}

fn records(records: Vec<Record>) -> Option<Answer> {
    Some(Answer::Records {
        records,
        expires: None,
    })
}

/// The SPF result of `example.com`, whose record is `spf`, for `client`.
async fn check_as(
    client: &str,
    now: u64,
    spf: &'static str,
    rest: impl Fn(&str, RecordType) -> Option<Answer> + Send + Sync + 'static,
) -> SpfResult {
    let resolver = Answers(move |name: &str, asked: RecordType| match (name, asked) {
        ("example.com.", RecordType::Txt) => records(vec![Record::Txt(spf.into())]),
        _ => rest(name, asked),
    });
    let client: IpAddr = client.parse().unwrap();
    MessageAuthenticator::new(Arc::new(resolver), now, LIMITS)
        .verify_spf(SpfParameters::mail_from(
            client,
            "client.example.net",
            "mx.example.org",
            "sender@example.com",
        ))
        .await
        .result()
}

async fn check(
    spf: &'static str,
    rest: impl Fn(&str, RecordType) -> Option<Answer> + Send + Sync + 'static,
) -> SpfResult {
    check_as("192.0.2.25", 0, spf, rest).await
}

#[tokio::test]
async fn an_exchange_without_an_address_is_a_void_lookup() {
    async fn with_exchanges(count: u16) -> SpfResult {
        check("v=spf1 mx ~all", move |_, asked| {
            let exchange = |preference| Record::Mx {
                preference,
                exchange: format!("mx{preference}.example.com."),
            };
            (asked == RecordType::Mx)
                .then(|| records((0..count).map(exchange).collect()))
                .flatten()
        })
        .await
    }
    assert_eq!(with_exchanges(2).await, SpfResult::SoftFail);
    assert_eq!(with_exchanges(3).await, SpfResult::PermError);
}

#[tokio::test]
async fn an_answer_that_was_not_had_is_a_temporary_error() {
    let unavailable = |_: &str, _| Some(Answer::Unavailable("bogus".to_owned()));
    let result = check("v=spf1 a:host.example.com +all", unavailable).await;
    assert_eq!(result, SpfResult::TempError);
}

/// A macro may put a local part the sender chose in a name. A temporary error
/// would then lift the DMARC policy of the domain it forges.
#[tokio::test]
async fn a_name_that_cannot_exist_is_a_permanent_error() {
    for spf in [
        "v=spf1 a:%{l}.example.com +all",
        "v=spf1 mx:%{l}.example.com +all",
        "v=spf1 exists:%{l}.example.com +all",
        "v=spf1 include:%{l}.example.com +all",
        "v=spf1 redirect=%{l}.example.com",
    ] {
        let result = check(spf, |_, _| Some(Answer::InvalidName)).await;
        assert_eq!(result, SpfResult::PermError, "{spf}");
    }
}

#[tokio::test]
async fn two_records_at_one_name_are_a_permanent_error() {
    let of = |texts: &'static [&str]| {
        move |name: &str, _| {
            let texts = texts.iter().map(|text| Record::Txt((*text).into()));
            (name == "spf.example.com.")
                .then(|| records(texts.collect()))
                .flatten()
        }
    };
    // Another text is no record of SPF.
    const ONE: &[&str] = &["v=spf10 -all", "v=spf1 +all", "a text"];
    const TWO: &[&str] = &["v=spf1 +all", "v=spf1 -all"];
    const ONE_BROKEN: &[&str] = &["v=spf1 +all", "v=spf1 what:"];
    for spf in [
        "v=spf1 include:spf.example.com -all",
        "v=spf1 redirect=spf.example.com",
    ] {
        assert_eq!(check(spf, of(ONE)).await, SpfResult::Pass, "{spf}");
        assert_eq!(check(spf, of(TWO)).await, SpfResult::PermError, "{spf}");
        let result = check(spf, of(ONE_BROKEN)).await;
        assert_eq!(result, SpfResult::PermError, "{spf}");
    }
}

#[tokio::test]
async fn exists_asks_for_an_ipv4_address_whatever_the_client() {
    let ipv4_only = |name: &str, asked| {
        (name == "here.example.com." && asked == RecordType::A)
            .then(|| records(vec![Record::A([127, 0, 0, 2].into())]))
            .flatten()
    };
    for client in ["192.0.2.25", "2001:db8::25"] {
        let result = check_as(client, 0, "v=spf1 exists:here.example.com -all", ipv4_only).await;
        assert_eq!(result, SpfResult::Pass, "{client}");
    }
}

/// `%{t}` is allowed in `exp` alone, so the time a caller gives shows in no
/// name.
#[tokio::test]
async fn the_time_is_not_a_macro_of_a_mechanism() {
    let result = check_as(
        "192.0.2.25",
        7,
        "v=spf1 exists:%{t}.example.com -all",
        |_, _| None,
    )
    .await;
    assert_eq!(result, SpfResult::PermError);
}

#[tokio::test]
async fn a_short_ipv6_prefix_matches_no_ipv4_client() {
    let spf = "v=spf1 ip6:::/0 -all";
    assert_eq!(check(spf, |_, _| None).await, SpfResult::Fail);
    let client = "2001:db8::25";
    assert_eq!(check_as(client, 0, spf, |_, _| None).await, SpfResult::Pass);
}
