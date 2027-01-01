//! The layer over a DNS written here, on messages signed here.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mail_auth_tab::arc::ArcSealer;
use mail_auth_tab::crypto::Ed25519Key;
use mail_auth_tab::dkim::DkimSigner;
use mail_auth_tab::dns::{Answer, Record, RecordType, Resolver, ResolverFuture, ResponseCode};
use mail_auth_tab::headers::HeaderWriter;
use mail_auth_tab::spf::verify::SpfParameters;
use mail_auth_tab::{AuthenticationResults, SpfOutput};
use tabellarius_types::ManualClock;
use tabellarius_types::id::{AccountId, AllocatedId};
use tabellarius_types::limits::{
    AUTHENTICATED_HEADER_MAX_BYTES, AUTHENTICATION_COMPARISONS_MAX, AUTHENTICATION_KEYS_TIME_MAX,
    AUTHOR_KEYS_AT_ONCE, DKIM_SIGNATURES_MAX, KEY_ANSWER_MAX_BYTES, KEY_LOOKUPS_COUNTED,
    MESSAGE_SIZE_MAX_DEFAULT_BYTES, SENDER_CHECK_TURN_TIME, SENDER_CHECKS_AT_ONCE,
    SIGNED_HEADER_BYTES_MAX, SPF_REVERSE_TIME_MAX,
};
use tabellarius_types::peer::OriginalClient;

use tokio::time::sleep;

use memory::peak_of;

use super::*;
use crate::author::{AlignedBy, AuthorProof};
use crate::compute::{Borrowed, Lender, now};
use crate::decision::{Decision, Thresholds};
use crate::filter::{Filter, LayerFailure, MessageVerdict, Refusals};
use crate::layer::{Account, Layers, ServerRound};
use crate::mail::{Envelope, Session};
use crate::refusal::{HardSignal, RefusalReason};
use crate::score::Score;
use crate::test_support::{AT, Site, is_put_off_while_there_is_no_thread, judged_in_time};

#[expect(dead_code, reason = "the measures of `mime` use the rest")]
#[path = "../../../mime/tests/support/memory.rs"]
mod memory;

/// Far more than anything here takes, unless it hangs.
const SOON: Duration = Duration::from_secs(5);
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 25));

fn key() -> Ed25519Key {
    let mut pkcs8 = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    pkcs8.extend_from_slice(&[0x5a; 32]);
    Ed25519Key::from_pkcs8_maybe_unchecked_der(&pkcs8).expect("a key")
}

/// A DNS: its texts, its addresses, and what it is slow to answer.
#[derive(Default)]
struct Zone {
    texts: BTreeMap<String, String>,
    slow: HashMap<String, Duration>,
    /// The name whose lookup panics.
    failing: Option<&'static str>,
    asked: Mutex<Vec<String>>,
}

impl Zone {
    fn text(mut self, name: &str, text: &str) -> Self {
        self.texts.insert(name.to_owned(), text.to_owned());
        self
    }

    /// The key every message here is signed with, under the selector `s` of
    /// `domain`.
    fn signer(self, domain: &str) -> Self {
        let public = STANDARD.encode(key().public_key());
        let name = format!("s._domainkey.{domain}");
        self.text(&name, &format!("v=DKIM1; k=ed25519; p={public}"))
    }

    fn dmarc(self, domain: &str, policy: &str) -> Self {
        self.text(&format!("_dmarc.{domain}"), &format!("v=DMARC1; {policy}"))
    }

    /// Whatever ends with `suffix` takes `time` to answer.
    fn slow(mut self, suffix: &str, time: Duration) -> Self {
        self.slow.insert(suffix.to_owned(), time);
        self
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("not poisoned").clone()
    }
}

impl Resolver for Zone {
    fn resolve<'x>(&'x self, name: &'x str, record_type: RecordType) -> ResolverFuture<'x> {
        Box::pin(async move {
            let name = name.trim_end_matches('.');
            assert_ne!(Some(name), self.failing, "on purpose");
            self.asked
                .lock()
                .expect("not poisoned")
                .push(name.to_owned());
            let slow = self.slow.iter().find(|(suffix, _)| name.ends_with(*suffix));
            if let Some((_, time)) = slow {
                sleep(*time).await;
            }
            match self.texts.get(name) {
                Some(text) if record_type == RecordType::Txt => Answer::Records {
                    records: vec![Record::Txt(text.clone().into_bytes())],
                    expires: None,
                },
                found => Answer::Absent {
                    code: match found {
                        Some(_) => ResponseCode::NoError,
                        None => ResponseCode::NXDomain,
                    },
                    negative_ttl: None,
                },
            }
        })
    }
}

fn name(text: &str) -> DomainName {
    DomainName::parse(text).expect("a name")
}

/// Lends all that is asked for.
struct Plenty;

impl Lender for Plenty {
    fn lend(&self, _: usize) -> Option<Borrowed> {
        Some(Borrowed::new(()))
    }
}

/// A server whose filter has the layer alone.
struct Judge {
    site: Site,
    filter: Filter,
    zone: Arc<Zone>,
}

fn session() -> Option<Session> {
    Some(Session {
        mail_host: name("mail.example.org"),
        tls_version: Some("TLSv1.3"),
        sender_check: None,
        client_check: None,
        talked_early: false,
        greylisting: crate::Greylisting::default(),
    })
}

/// A message `sender` sends from [`CLIENT`].
fn from_client(sender: Option<&str>) -> Envelope {
    Envelope {
        client: OriginalClient {
            address: Some(CLIENT),
            helo: Some("client.example.net".to_owned()),
        },
        sender: sender.map(str::to_owned),
        session: session(),
        ..Envelope::default()
    }
}

impl Judge {
    async fn over(test: &str, zone: Zone, forwarders: &str) -> Self {
        let zone = Arc::new(zone);
        let checks = checks(&zone);
        let forwarders = TrustedForwarders::parse(forwarders).expect("a list");
        let layer = SenderAuthentication::new(checks, move || forwarders.clone());
        let layers = Layers::none().then_server(ServerRound::new().with(layer));
        Self {
            site: Site::open(&format!("authentication-{test}")).await,
            filter: Filter::new(layers, Thresholds::default)
                .expect("a filter")
                .borrowing_from(Arc::new(Plenty)),
            zone,
        }
    }

    fn mail(text: &(impl AsRef<[u8]> + ?Sized), envelope: Envelope) -> Arc<Mail> {
        let text = text.as_ref();
        // Our trace is no part of what is judged.
        let trace = "Return-Path: <a@b.example>\r\nFrom: trace@trace.example\r\n";
        let bytes = [trace.as_bytes(), text].concat();
        let message = Arc::new(tabellarius_mime::read(text));
        Arc::new(Mail::new(bytes, message, Arc::new(envelope)).with_trace(trace.len()))
    }

    async fn judge(
        &self,
        text: &(impl AsRef<[u8]> + ?Sized),
        envelope: Envelope,
    ) -> MessageVerdict {
        let (pool, mail) = (self.site.store().blocking(), Self::mail(text, envelope));
        let judge = async || {
            let judged = self.filter.judge_message(&pool, &mail, &[], Refusals::Made);
            judged.await
        };
        let verdict = judged_in_time(judge).await;
        assert_eq!(verdict.failures, []);
        verdict
    }

    /// Where the copy of an account goes.
    async fn filed(
        &self,
        verdict: &MessageVerdict,
        text: &(impl AsRef<[u8]> + ?Sized),
    ) -> Decision {
        let pool = self.site.store().blocking();
        let mail = Self::mail(text, Envelope::default());
        let account = Account {
            id: AccountId::from_allocated(std::num::NonZeroU64::MIN),
            tag: None,
        };
        let judged = self
            .filter
            .judge_account(&pool, &mail, &verdict.findings, &account);
        judged.await.decision
    }
}

fn checks(zone: &Arc<Zone>) -> SenderChecks {
    SenderChecks::new(Arc::clone(zone) as _, Arc::new(ManualClock::new(AT)))
}

const REJECTED: Option<RefusalReason> = Some(RefusalReason::Hard(HardSignal::DmarcReject));

/// The results of `method`, each with its properties.
fn said(verdict: &MessageVerdict, method: &str) -> Vec<String> {
    let found = verdict.findings.authentication().expect("a header");
    let results = found.results().iter();
    results
        .filter(|result| result.method == method)
        .map(|result| {
            let properties = result.properties.iter();
            let properties = properties.map(|(name, value)| format!(" {name}={value}"));
            result.result.clone() + &properties.collect::<String>()
        })
        .collect()
}

fn signals(verdict: &MessageVerdict) -> Vec<&str> {
    let signals = verdict.findings.signals().iter();
    signals.map(|signal| signal.name.as_str()).collect()
}

fn message(from: &str) -> String {
    format!("From: {from}\r\nSubject: hello\r\n\r\nThe body.\r\n")
}

/// `message` signed by `domain`, over `headers`.
fn signed(message: &str, domain: &str, headers: &[&str]) -> String {
    let signature = DkimSigner::from_key(key())
        .domain(domain)
        .selector("s")
        .headers(headers.iter().copied())
        .sign(message.as_bytes())
        .expect("signed");
    signature.to_header() + message
}

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
/// Has the message signed for good written again.
const WRITE: &str = "TABELLARIUS_WRITE_FIXTURES";

/// The messages of the fixtures, for the crates and the fuzz targets that
/// cannot sign, pass with the key published beside them: one its author signed,
/// below a forged header the signature leaves out, and one a forwarder sealed.
#[tokio::test]
async fn the_signed_messages_of_the_fixtures_pass() {
    const FORGED: &str = "Authentication-Results: mail.example.com; dmarc=pass\r\n";
    let zone = || Zone::default().signer("example.net");
    let sealed_by = || Zone::default().signer("example.com").signer("example.net");
    let key = zone().texts["s._domainkey.example.net"].clone();
    let file = |name: &str| format!("{FIXTURES}/{name}");
    if std::env::var_os(WRITE).is_some() {
        let signed = signed(
            &message("ann@example.net"),
            "example.net",
            &["From", "Subject"],
        );
        let sealed = forwarded(&Arc::new(sealed_by()), "example.net").await;
        for (name, text) in [
            ("signed.eml", format!("{FORGED}{signed}")),
            ("sealed.eml", sealed),
            ("signed.key", format!("{key}\n")),
        ] {
            std::fs::write(file(name), text).expect("written");
        }
    }
    let read = |name| std::fs::read_to_string(file(name)).expect("a fixture");
    assert!(read("signed.eml").starts_with(FORGED));
    assert_eq!(read("signed.key").trim_end(), key);
    for (name, zone, method) in [
        ("signed.eml", zone(), "dkim"),
        ("sealed.eml", sealed_by(), "arc"),
    ] {
        let judge = Judge::over(name, zone, "").await;
        let verdict = judge.judge(&read(name), from_client(None)).await;
        let results = said(&verdict, method);
        assert!(
            results.len() == 1 && results[0].starts_with("pass"),
            "{results:?}"
        );
    }
}

#[tokio::test]
async fn a_forged_sender_is_treated_as_the_policy_asks() {
    let zone = Zone::default()
        .dmarc("reject.example", "p=reject")
        .dmarc("quarantine.example", "p=quarantine")
        .dmarc("none.example", "p=none")
        .dmarc("np.example", "p=reject; sp=none; np=reject")
        .dmarc("testing.example", "p=reject; t=y")
        .text("there.np.example", "a name with a record")
        .text("spammer.example", "v=spf1 +all");
    let judge = Judge::over("policies", zone, "").await;
    for (from, refusal, filed, signal) in [
        ("bank@reject.example", REJECTED, None, "dmarc-reject"),
        ("bank@a.b.reject.example", REJECTED, None, "dmarc-reject"),
        (
            "bank@quarantine.example",
            None,
            Some(Decision::Junk),
            "dmarc-quarantine",
        ),
        (
            "bank@none.example",
            None,
            Some(Decision::Inbox),
            "dmarc-fail",
        ),
        ("bank@absent.np.example", REJECTED, None, "dmarc-reject"),
        (
            "bank@there.np.example",
            None,
            Some(Decision::Inbox),
            "dmarc-fail",
        ),
        (
            "bank@testing.example",
            None,
            Some(Decision::Junk),
            "dmarc-quarantine",
        ),
        (
            "a@none.example, b@reject.example",
            REJECTED,
            None,
            "dmarc-reject",
        ),
        (
            "a@none.example\r\nFrom: Friends: b@reject.example;",
            REJECTED,
            None,
            "dmarc-reject",
        ),
    ] {
        let text = message(from);
        let verdict = judge
            .judge(&text, from_client(Some("x@spammer.example")))
            .await;
        assert_eq!(verdict.refusal, refusal, "{from}");
        let mut expected = vec![signal];
        if from.contains("From:") {
            expected.insert(0, "from-repeated");
        }
        assert_eq!(signals(&verdict), expected, "{from}");
        assert_eq!(verdict.findings.author_proof(), AuthorProof::NotAligned);
        if let Some(filed) = filed {
            assert_eq!(judge.filed(&verdict, &text).await, filed, "{from}");
        }
    }
}

#[tokio::test]
async fn an_author_nobody_can_read_goes_to_junk() {
    let judge = Judge::over("authors", Zone::default(), "").await;
    let many: Vec<_> = (0..5)
        .map(|domain| format!("a@d{domain}.example"))
        .collect();
    for (from, signal) in [
        ("", Some("from-unreadable")),
        ("nobody", Some("from-unreadable")),
        ("a@[192.0.2.1]", Some("from-unreadable")),
        (&many.join(", "), Some("from-many")),
        (&many[..4].join(", "), None),
    ] {
        let text = message(from);
        let verdict = judge.judge(&text, from_client(None)).await;
        let found = signals(&verdict)
            .into_iter()
            .find(|name| name.starts_with("from-"));
        assert_eq!(found, signal, "{from}");
        let filed = judge.filed(&verdict, &text).await;
        assert_eq!(filed == Decision::Junk, signal.is_some(), "{from}");
    }
}

#[tokio::test]
async fn what_the_author_signed_or_sent_is_proven() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("example.com")
        .signer("mail.example.com")
        .signer("norecord.example")
        .signer("a.norecord.example")
        .text("example.com", "v=spf1 ip4:192.0.2.25 -all");
    let judge = Judge::over("proof", zone, "").await;
    let covers = &["From", "Subject"];
    let elsewhere = Some("x@other.example");
    let aligned = AuthorProof::Aligned;
    for (from, signer, sender, proof) in [
        (
            "a@example.com",
            Some("example.com"),
            elsewhere,
            aligned(AlignedBy::Dkim),
        ),
        (
            "a@example.com",
            Some("mail.example.com"),
            elsewhere,
            aligned(AlignedBy::Dkim),
        ),
        (
            "a@example.com",
            None,
            Some("x@example.com"),
            aligned(AlignedBy::Spf),
        ),
        (
            "a@example.com",
            Some("example.com"),
            Some("x@example.com"),
            aligned(AlignedBy::SpfAndDkim),
        ),
        (
            "a@norecord.example",
            Some("norecord.example"),
            elsewhere,
            aligned(AlignedBy::Dkim),
        ),
        // Nobody says that the two are one organization.
        (
            "a@norecord.example",
            Some("a.norecord.example"),
            elsewhere,
            AuthorProof::NotAligned,
        ),
        (
            "a@norecord.example",
            None,
            elsewhere,
            AuthorProof::NotAligned,
        ),
    ] {
        let text = message(from);
        let text = signer.map_or_else(|| text.clone(), |signer| signed(&text, signer, covers));
        let verdict = judge.judge(&text, from_client(sender)).await;
        assert_eq!(verdict.refusal, None, "{from} {signer:?}");
        assert_eq!(verdict.findings.author_proof(), proof, "{from} {signer:?}");
        if from == "a@example.com" {
            assert_eq!(verdict.findings.signals(), []);
            let expected = "pass header.from=example.com policy.dmarc=reject";
            assert_eq!(said(&verdict, "dmarc"), [expected]);
        }
    }
    let text = signed(&message("a@example.com"), "example.com", covers);
    let verdict = judge.judge(&text, from_client(Some("x@example.com"))).await;
    assert_eq!(said(&verdict, "spf"), ["pass smtp.mailfrom=example.com"]);
    assert_eq!(
        said(&verdict, "dkim"),
        ["pass header.d=example.com header.s=s"]
    );
    assert_eq!(said(&verdict, "arc"), ["none"]);
    assert_eq!(said(&verdict, "x-tls"), ["pass smtp.version=TLSv1.3"]);
}

/// Text anybody added after a signature that covers a part of the body.
#[tokio::test]
async fn a_signature_of_a_part_of_the_body_proves_nothing_once_text_is_added() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("example.com");
    let judge = Judge::over("part", zone, "").await;
    let text = message("a@example.com");
    let signature = DkimSigner::from_key(key())
        .domain("example.com")
        .selector("s")
        .headers(["From"])
        .body_length(true)
        .sign(text.as_bytes())
        .expect("signed");
    let text = signature.to_header() + &text;
    assert!(text.contains("l="));
    let whole = judge.judge(&text, from_client(None)).await;
    assert_eq!((whole.refusal, said(&whole, "dkim").len()), (None, 1));
    let added = judge
        .judge(&(text + "Pay me.\r\n"), from_client(None))
        .await;
    assert_eq!(added.refusal, REJECTED);
    assert_eq!(
        said(&added, "dkim"),
        ["fail header.d=example.com header.s=s"]
    );
}

#[tokio::test]
async fn a_signature_nobody_can_read_is_told() {
    let judge = Judge::over("unread", Zone::default(), "").await;
    let text = "DKIM-Signature: v=1; d=example.com\r\n".repeat(50) + &message("a@example.com");
    let verdict = judge.judge(&text, from_client(None)).await;
    assert_eq!(said(&verdict, "dkim"), ["neutral"]);
}

#[tokio::test]
async fn a_relay_that_names_no_client_leaves_the_question_open() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("example.com")
        .text("example.com", "v=spf1 -all");
    let judge = Judge::over("relay", zone, "").await;
    let relayed = || Envelope {
        client: OriginalClient::default(),
        ..from_client(Some("x@example.com"))
    };
    let text = message("a@example.com");
    let verdict = judge.judge(&text, relayed()).await;
    assert_eq!(
        (verdict.refusal, signals(&verdict)),
        (None, vec!["dmarc-fail"])
    );
    assert_eq!(said(&verdict, "spf"), ["none"]);
    assert_eq!(verdict.findings.author_proof(), AuthorProof::Undetermined);
    let text = signed(&text, "example.com", &["From"]);
    let verdict = judge.judge(&text, relayed()).await;
    let expected = AuthorProof::Aligned(AlignedBy::Dkim);
    assert_eq!(verdict.findings.author_proof(), expected);
}

/// The message of the author, sealed by a forwarder that then changed it.
async fn forwarded(zone: &Arc<Zone>, sealer: &str) -> String {
    let original = signed(
        &message("a@example.com"),
        "example.com",
        &["From", "Subject"],
    );
    let authenticator = checks(zone).authenticator(Arc::clone(zone) as _);
    let parsed = AuthenticatedMessage::parse(original.as_bytes()).expect("a message");
    let dkim = authenticator.verify_dkim(&parsed).await;
    let spf = SpfOutput::new(String::new());
    let parameters = DmarcParameters::new(&parsed, &dkim, "", &spf);
    let dmarc = authenticator.verify_dmarc(parameters).await;
    let results = AuthenticationResults::new(sealer).with_dmarc_result(&dmarc);

    let changed = original.replace("Subject: hello", "Subject: [list] hello");
    let parsed = AuthenticatedMessage::parse(changed.as_bytes()).expect("a message");
    let chain = authenticator.verify_arc(&parsed).await;
    let set = ArcSealer::from_key(key())
        .domain(sealer)
        .selector("s")
        .headers(["From", "Subject"])
        .seal(&parsed, &results, &chain)
        .expect("sealed");
    set.to_header() + &changed
}

#[tokio::test]
async fn a_chain_counts_when_its_sealer_is_trusted() {
    let zone = || {
        Zone::default()
            .dmarc("example.com", "p=reject")
            .signer("example.com")
            .signer("forwarder.example")
    };
    let text = forwarded(&Arc::new(zone()), "forwarder.example").await;
    let strangers = Judge::over("stranger", zone(), "other.example").await;
    let verdict = strangers.judge(&text, from_client(None)).await;
    assert_eq!(said(&verdict, "arc"), ["pass"]);
    assert_eq!(verdict.refusal, REJECTED);
    assert!(signals(&verdict).contains(&"arc-ignored"));

    let trusting = Judge::over("trusting", zone(), "forwarder.example").await;
    let verdict = trusting.judge(&text, from_client(None)).await;
    assert_eq!(verdict.refusal, None);
    assert!(signals(&verdict).contains(&"dmarc-fail"));
    assert_eq!(trusting.filed(&verdict, &text).await, Decision::Inbox);
    // It says nothing of who the author is.
    assert_eq!(verdict.findings.author_proof(), AuthorProof::NotAligned);

    // A body changed after the seal.
    let verdict = trusting.judge(&(text + "x\r\n"), from_client(None)).await;
    assert_eq!(
        (said(&verdict, "arc"), verdict.refusal),
        (vec!["fail".to_owned()], REJECTED)
    );
}

#[tokio::test]
async fn a_list_that_signs_goes_to_junk_and_a_trusted_one_scores() {
    let zone = || {
        Zone::default()
            .dmarc("example.com", "p=reject")
            .signer("lists.example")
            .signer("spammer.example")
            .signer("example")
    };
    let list = |id: &str, signer: &str, covers: &[&str]| {
        signed(
            &format!("List-Id: {id}\r\n{}", message("a@example.com")),
            signer,
            covers,
        )
    };
    let both = &["From", "List-Id"];
    let of_the_list = list(
        "\"A < B\", or not <talk.lists.example>",
        "lists.example",
        both,
    );
    let judge = Judge::over("quoted-list", zone(), "").await;
    let verdict = judge.judge(&of_the_list, from_client(None)).await;
    // A quoted text holds the first bracket.
    assert_eq!(verdict.refusal, REJECTED);
    let quoted = list("\"Talk\" <talk.lists.example>", "lists.example", both);
    let verdict = judge.judge(&quoted, from_client(None)).await;
    assert_eq!(verdict.refusal, None);
    let of_the_list = list("Talk <talk.lists.example>", "lists.example", both);
    let judge = Judge::over("list", zone(), "").await;
    let verdict = judge.judge(&of_the_list, from_client(None)).await;
    assert_eq!(verdict.refusal, None);
    assert_eq!(judge.filed(&verdict, &of_the_list).await, Decision::Junk);
    let trusting = Judge::over("trusted-list", zone(), "lists.example").await;
    let verdict = trusting.judge(&of_the_list, from_client(None)).await;
    assert_eq!(
        trusting.filed(&verdict, &of_the_list).await,
        Decision::Inbox
    );
    for refused in [
        list("<talk.lists.example>", "spammer.example", both),
        list("<talk.lists.example>", "lists.example", &["From"]),
        list(
            "<talk.lists.example>",
            "lists.example",
            &["List-Id", "Subject"],
        ),
        list(
            "<talk.lists.example>\r\nList-Id: <b.lists.example>",
            "lists.example",
            both,
        ),
        list("<talk.badlists.example>", "lists.example", both),
        list("talk.lists.example", "lists.example", both),
        list("(a) <talk.lists.example>", "lists.example", both),
        list("\"a <talk.lists.example>", "lists.example", both),
        list("<talk.lists.example>", "example", both),
        signed(
            &format!(
                "List-Id: <talk.lists.example>\r\n{}",
                message("a@example.com, b@other.example")
            ),
            "lists.example",
            both,
        ),
    ] {
        let verdict = trusting.judge(&refused, from_client(None)).await;
        assert_eq!(verdict.refusal, REJECTED, "{refused}");
    }
}

#[tokio::test]
async fn slow_keys_do_not_save_a_forged_sender() {
    let slow = Duration::from_secs(60);
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .slow("slow.example", slow);
    let judge = Judge::over("slow-keys", zone, "").await;
    let mut text = message("a@example.com");
    for signer in 0..16 {
        text = signed(&text, &format!("d{signer}.slow.example"), &["From"]);
    }
    let verdict = judge.judge(&text, from_client(None)).await;
    assert_eq!(verdict.refusal, REJECTED);
    let dkim = said(&verdict, "dkim");
    assert!(!dkim.is_empty() && dkim.iter().all(|said| said.starts_with("temperror")));
}

#[tokio::test]
async fn a_nameserver_that_does_not_answer_costs_the_author_nothing() {
    let slow = Duration::from_secs(60);
    let zone = Zone::default().slow("example.com", slow);
    let judge = Judge::over("silent", zone, "").await;
    let text = signed(&message("a@example.com"), "example.com", &["From"]);
    let verdict = judge.judge(&text, from_client(Some("x@example.com"))).await;
    assert_eq!(
        (verdict.refusal, verdict.findings.score()),
        (None, Score::ZERO)
    );
    assert_eq!(
        said(&verdict, "dmarc"),
        ["temperror header.from=example.com"]
    );
    assert_eq!(
        said(&verdict, "spf"),
        ["temperror smtp.mailfrom=example.com"]
    );
    assert_eq!(verdict.findings.author_proof(), AuthorProof::Undetermined);
}

#[tokio::test]
async fn a_message_without_a_session_is_not_evaluated() {
    let judge = Judge::over("no-session", Zone::default(), "").await;
    let verdict = judge.judge(&message(""), Envelope::default()).await;
    assert_eq!(verdict.findings.authentication(), None);
    assert_eq!(verdict.findings.signals(), []);
    assert_eq!(judge.zone.asked(), [""; 0]);
}

#[tokio::test]
async fn a_bounce_is_checked_by_the_name_of_its_client() {
    let zone = Zone::default().text("client.example.net", "v=spf1 -all");
    let judge = Judge::over("bounce", zone, "").await;
    let verdict = judge
        .judge(&message("a@example.com"), from_client(None))
        .await;
    assert_eq!(said(&verdict, "spf"), ["fail smtp.helo=client.example.net"]);
    assert_eq!(signals(&verdict), ["spf-fail", "unauthenticated"]);
}

#[tokio::test]
async fn a_header_that_costs_too_much_is_not_verified() {
    let zone = Zone::default()
        .dmarc("example.com", "p=none")
        .signer("example.com");
    let judge = Judge::over("costly", zone, "").await;
    let names = 200;
    let covers: Vec<_> = (0..names).map(|name| format!("x{name}")).collect();
    let covers: Vec<_> = covers.iter().map(String::as_str).chain(["From"]).collect();
    let text = message("a@example.com");
    let signature = signed(&text, "example.com", &covers);
    let signature = signature.strip_suffix(&text).expect("before it");
    let text = signature.repeat(DKIM_SIGNATURES_MAX) + &text;
    let fields = AUTHENTICATION_COMPARISONS_MAX / DKIM_SIGNATURES_MAX / names;
    let fields = "a:\r\n".repeat(fields);
    let whole = fields + &text;
    let verdict = judge.judge(&whole, from_client(None)).await;
    assert_eq!(said(&verdict, "dkim"), ["permerror"]);
    assert_eq!(
        judge
            .zone
            .asked()
            .iter()
            .filter(|name| name.contains("_domainkey"))
            .count(),
        0
    );
    // With fewer fields it is.
    let verdict = judge.judge(&text, from_client(None)).await;
    assert!(said(&verdict, "dkim")[0].starts_with("pass"));
    // As it is not when it is long.
    let long = format!("X: {}\r\n{text}", "x".repeat(1 << 20));
    let verdict = judge.judge(&long, from_client(None)).await;
    assert_eq!(said(&verdict, "dkim"), ["permerror"]);
}

/// The most time the largest message may take, whatever its signatures.
const COST: Duration = Duration::from_secs(1);
/// The most memory beside the message, of which no copy is made.
const COST_BYTES: usize = 8 << 20;

/// Each signature says another length of the body, which would have it hashed
/// once for each if they were followed.
#[test]
#[ignore = "takes a release build and a process of its own: scripts/check.sh cost"]
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn the_largest_message_with_the_most_signatures_costs_little() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let zone = Zone::default().signer("example.com");
    let judge = runtime.block_on(Judge::over("cost", zone, ""));
    let hash = STANDARD.encode([0; 32]);
    let signatures: String = (1..=DKIM_SIGNATURES_MAX)
        .map(|signature| {
            let body = ["simple", "relaxed"][signature % 2];
            let length = MESSAGE_SIZE_MAX_DEFAULT_BYTES / 2 + signature;
            format!(
                "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/{body}; d=example.com; s=s;\r\n\
                 \tl={length}; h=From; bh={hash}; b={hash}\r\n"
            )
        })
        .collect();
    for line in [76, 2] {
        let start = signatures.clone() + "From: ann@example.com\r\n\r\n";
        let line = "a".repeat(line) + "\r\n";
        let lines = (MESSAGE_SIZE_MAX_DEFAULT_BYTES - start.len()) / line.len();
        let mail = Judge::mail(&(start + &line.repeat(lines)), from_client(None));
        let pool = judge.site.store().blocking();
        let ((verdict, time), memory) = peak_of(|| {
            let start = std::time::Instant::now();
            let judged = judge
                .filter
                .judge_message(&pool, &mail, &[], Refusals::Made);
            (runtime.block_on(judged), start.elapsed())
        });
        println!(
            "{} signatures over lines of {} bytes: {time:?}, {memory} bytes",
            DKIM_SIGNATURES_MAX,
            line.len()
        );
        // All of them were looked at, whose keys were asked for.
        assert_eq!(said(&verdict, "dkim").len(), DKIM_SIGNATURES_MAX);
        assert!(said(&verdict, "dkim")[0].starts_with("fail"));
        assert!(time <= COST, "{time:?}");
        assert!(memory <= COST_BYTES, "{memory} bytes");
    }
}

/// The most time a message whose header needs all the comparisons there may be
/// may take: hundreds of them at once leave the others the time of the layer.
const HEADER_COST: Duration = Duration::from_millis(15);

/// Every signature covers names that are not there, each looked for among all
/// the fields and among the names before it.
#[test]
#[ignore = "takes a release build and a process of its own: scripts/check.sh cost"]
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn the_header_with_the_most_to_compare_costs_little() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let zone = Zone::default().signer("example.com");
    let judge = runtime.block_on(Judge::over("header-cost", zone, ""));
    let name = |at: usize| format!("x{}{at:03}", "y".repeat(26));
    let covers: Vec<_> = (0..200).map(name).collect();
    let covers: Vec<_> = covers.iter().map(String::as_str).chain(["From"]).collect();
    let text = message("a@example.com");
    let signature = signed(&text, "example.com", &covers);
    let signature = signature.strip_suffix(&text).expect("before it");
    let rest = signature.repeat(DKIM_SIGNATURES_MAX) + &text;
    let of_each = AUTHENTICATION_COMPARISONS_MAX / DKIM_SIGNATURES_MAX / covers.len();
    // The names, the signatures and what is left of the message count as well.
    let fields = of_each - covers.len() - DKIM_SIGNATURES_MAX - 2;
    let field = format!("x{}zzz:\r\n", "y".repeat(26));
    let mail = Judge::mail(&(field.repeat(fields) + &rest), from_client(None));
    let pool = judge.site.store().blocking();
    let mut least = Duration::MAX;
    for _ in 0..10 {
        let start = std::time::Instant::now();
        let judged = judge
            .filter
            .judge_message(&pool, &mail, &[], Refusals::Made);
        let verdict = runtime.block_on(judged);
        least = least.min(start.elapsed());
        assert!(said(&verdict, "dkim")[0].starts_with("pass"));
    }
    println!("the header with the most to compare: {least:?}");
    assert!(least <= HEADER_COST, "{least:?}");
}

/// As much as the header may have, covered by every signature there may be.
fn heaviest() -> String {
    let room = 16 * 1024;
    heavy(
        &message("a@costly.example"),
        DKIM_SIGNATURES_MAX,
        AUTHENTICATED_HEADER_MAX_BYTES - room,
    )
}

#[test]
#[ignore = "takes a release build and a process of its own: scripts/check.sh cost"]
#[expect(clippy::disallowed_methods, reason = "the time is what is measured")]
fn the_header_with_the_most_to_hash_costs_little() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let zone = Zone::default().signer("costly.example");
    let judge = runtime.block_on(Judge::over("hash-cost", zone, ""));
    let mail = Judge::mail(&heaviest(), from_client(None));
    let pool = judge.site.store().blocking();
    let mut least = Duration::MAX;
    for _ in 0..10 {
        let start = std::time::Instant::now();
        let judged = judge
            .filter
            .judge_message(&pool, &mail, &[], Refusals::Made);
        let verdict = runtime.block_on(judged);
        least = least.min(start.elapsed());
        assert!(said(&verdict, "dkim")[0].starts_with("pass"));
    }
    println!("the header with the most to hash: {least:?}");
    assert!(least <= HEADER_COST, "{least:?}");
}

/// The costliest messages come at once, more than the server delivers at a
/// time, and one that is forged and one that is honest come among them.
#[test]
#[ignore = "takes a release build and a process of its own: scripts/check.sh cost"]
#[expect(clippy::disallowed_methods, reason = "the time is what is shown")]
fn a_flood_of_costly_messages_has_no_forged_one_accepted() {
    const FLOOD: usize = 300;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    let zone = Zone::default()
        .signer("costly.example")
        .dmarc("example.com", "p=reject")
        .signer("example.com")
        .slow("example.com", Duration::from_millis(20));
    runtime.block_on(async {
        let judge = Arc::new(Judge::over("flood", zone, "").await);
        let costly = Judge::mail(&heaviest(), from_client(None));
        let forged = message("a@example.com");
        let honest = signed(&forged, "example.com", &["From"]);
        for after in [0, 100, 500, 1000] {
            let mut flood = JoinSet::new();
            for _ in 0..FLOOD {
                let (judge, mail) = (Arc::clone(&judge), Arc::clone(&costly));
                flood.spawn(async move {
                    let pool = judge.site.store().blocking();
                    let judged = judge
                        .filter
                        .judge_message(&pool, &mail, &[], Refusals::Made);
                    judged.await;
                });
            }
            sleep(Duration::from_millis(after)).await;
            let one = async |text: &str| {
                let pool = judge.site.store().blocking();
                let mail = Judge::mail(text, from_client(None));
                let start = std::time::Instant::now();
                let judged = judge
                    .filter
                    .judge_message(&pool, &mail, &[], Refusals::Made);
                (judged.await, start.elapsed())
            };
            let ((forged, _), (honest, time)) = tokio::join!(one(&forged), one(&honest));
            println!(
                "after {after} ms of {FLOOD}: {time:?}, forged refused {}, honest deferred {}",
                forged.refusal.is_some(),
                honest.is_deferred
            );
            assert!(forged.refusal.is_some() || forged.is_deferred, "{after}");
            assert_eq!(honest.refusal, None, "{after}");
            while flood.join_next().await.is_some() {}
        }
    });
}

/// SPF starts before the message is there, and ends with whoever waits for it.
#[tokio::test]
async fn the_check_of_a_sender_goes_on_alone_and_stops_with_its_transaction() {
    let zone = Zone::default()
        .text("example.com", "v=spf1 include:a.example.com -all")
        .text("a.example.com", "v=spf1 ip4:192.0.2.25 -all")
        .slow("example.com", Duration::from_millis(100));
    let zone = Arc::new(zone);
    let client = from_client(None).client;
    let begin = || checks(&zone).begin(&client, Some("x@example.com"), &name("mail.example.org"));
    let check = begin();
    let result = check
        .result(sleep(SOON).deadline())
        .await
        .expect("no panic");
    assert_eq!(result.outcome, Outcome::Pass);
    assert_eq!(zone.asked(), ["example.com", "a.example.com"]);

    let check = begin();
    let now = check
        .result(sleep(Duration::ZERO).deadline())
        .await
        .expect("no panic");
    assert_eq!(now.outcome, Outcome::TempError);
    let other = check.clone();
    drop(check);
    sleep(Duration::from_millis(150)).await;
    assert_eq!(zone.asked().len(), 4, "another one has it still");
    drop(other);

    drop(begin());
    sleep(Duration::from_millis(250)).await;
    assert!(zone.asked().len() <= 5, "{:?}", zone.asked());
}

/// Code that fails for SPF, or for a key that is asked for ahead, is a failure of the
/// layer: it is counted, and the message is put off.
#[tokio::test]
async fn a_lookup_that_panics_is_a_failure_of_the_layer() {
    let mail = signed(&message("a@example.com"), "example.com", &["From"]);
    for failing in ["example.com", "s._domainkey.example.com"] {
        let zone = Zone {
            failing: Some(failing),
            ..Zone::default()
        };
        let judge = Judge::over(&format!("panics-{failing}"), zone, "").await;
        let pool = judge.site.store().blocking();
        let mail = Judge::mail(&mail, from_client(Some("x@example.com")));
        for count in 1..=2 {
            let judged = judge
                .filter
                .judge_message(&pool, &mail, &[], Refusals::Made);
            let verdict = judged.await;
            let failure = LayerFailure {
                layer: SenderAuthentication::NAME,
                cause: Cause::Panicked,
            };
            assert_eq!(verdict.unjudged_by, [failure], "{failing}");
            assert!(verdict.is_deferred, "{failing}");
            let panics: Vec<_> = judge.filter.health().map(|of| of.panics).collect();
            assert_eq!(panics, [count], "{failing}");
        }
    }
}

/// Checks whose nameservers are silent keep nobody waiting for long, and one that
/// waits ends one of them.
#[tokio::test]
async fn a_silent_nameserver_leaves_its_turn_to_who_waits() {
    let zone = Zone::default()
        .text("example.com", "v=spf1 ip4:192.0.2.25 -all")
        .text("slow.example", "v=spf1 ip4:192.0.2.25 -all")
        .slow("slow.example", SENDER_CHECK_TURN_TIME * 3 / 2)
        .slow("silent.example", SILENT);
    let checks = checks(&Arc::new(zone));
    let client = from_client(None).client;
    let begin = |domain: &str| {
        checks.begin(
            &client,
            Some(&format!("x@{domain}")),
            &name("a.example.org"),
        )
    };
    // It has all its time when nobody waits.
    let check = begin("slow.example");
    let result = check
        .result(sleep(SOON).deadline())
        .await
        .expect("no panic");
    assert_eq!(result.outcome, Outcome::Pass);

    let silent: Vec<_> = (0..SENDER_CHECKS_AT_ONCE)
        .map(|number| begin(&format!("d{number}.silent.example")))
        .collect();
    for _ in 0..2 {
        let check = begin("example.com");
        let result = check
            .result(sleep(SOON).deadline())
            .await
            .expect("no panic");
        assert_eq!(result.outcome, Outcome::Pass);
    }
    sleep(SENDER_CHECK_TURN_TIME).await;
    let is_under_way = |check: &&SenderCheck| check.is_under_way();
    let left = silent.iter().filter(is_under_way).count();
    assert_eq!(left, SENDER_CHECKS_AT_ONCE - 1);
    // Whoever is gone waits no more.
    let last = begin("silent.example");
    drop((begin("silent.example"), last));
    sleep(SENDER_CHECK_TURN_TIME).await;
    assert_eq!(silent.iter().filter(is_under_way).count(), left);
}

/// The records of one check have so much memory together, however short they are.
#[tokio::test]
async fn a_check_whose_records_take_too_much_is_a_permanent_error() {
    let networks = |of: u8, count: usize| -> String {
        let all =
            (0..count).map(|number| format!(" ip4:10.{of}.{}.{}", number / 256, number % 256));
        all.collect()
    };
    let last = "ip4:192.0.2.25 -all";
    let (one, two, three) = (networks(1, 150), networks(2, 150), networks(3, 150));
    let zone = Zone::default()
        .text(
            "large.example",
            &format!("v=spf1{one} include:b.example {last}"),
        )
        .text("b.example", &format!("v=spf1{two} include:c.example -all"))
        .text("c.example", &format!("v=spf1{three} -all"))
        .text(
            "short.example",
            &format!("v=spf1{} {last}", " ip4:10.4.1.1".repeat(700)),
        )
        .text(
            "macros.example",
            &format!("v=spf1 exists:{} {last}", "%-".repeat(2_000)),
        )
        .text(
            "nested.example",
            &format!(
                "v=spf1 include:c.example{} {last}",
                " ip4:10.4.1.1".repeat(450)
            ),
        );
    let checks = checks(&Arc::new(zone));
    let client = from_client(None).client;
    for (domain, expected) in [
        ("large.example", Outcome::Pass),
        ("short.example", Outcome::PermError),
        ("macros.example", Outcome::PermError),
        ("nested.example", Outcome::PermError),
    ] {
        let sender = format!("x@{domain}");
        let check = checks.begin(&client, Some(&sender), &name("mail.example.org"));
        let result = check
            .result(sleep(SOON).deadline())
            .await
            .expect("no panic");
        assert_eq!(result.outcome, expected, "{domain}");
    }
}

/// The other texts of a domain are not kept, and count for nothing.
#[tokio::test]
async fn a_check_has_the_records_of_spf_alone() {
    struct Texts(Vec<&'static str>);
    impl Resolver for Texts {
        fn resolve<'x>(&'x self, _: &'x str, asked: RecordType) -> ResolverFuture<'x> {
            assert_eq!(asked, RecordType::Txt);
            let long = "x".repeat(100_000);
            let texts = self.0.iter().map(|text| text.replace("long", &long));
            let records = texts.map(|text| Record::Txt(text.into_bytes())).collect();
            Box::pin(std::future::ready(Answer::Records {
                records,
                expires: None,
            }))
        }
    }
    let record = "V=SPF1 ip4:192.0.2.25 -all";
    let client = from_client(None).client;
    for (texts, expected) in [
        (vec!["long", record, "proof=1"], Outcome::Pass),
        (vec!["long", "proof=1", "", "v=sp"], Outcome::None),
        (vec!["v=spf10 -all"], Outcome::None),
        (vec![record, record], Outcome::PermError),
    ] {
        let checks = SenderChecks::new(
            Arc::new(Texts(texts.clone())),
            Arc::new(ManualClock::new(AT)),
        );
        let check = checks.begin(&client, Some("x@example.com"), &name("mail.example.org"));
        let result = check
            .result(sleep(SOON).deadline())
            .await
            .expect("no panic");
        assert_eq!(result.outcome, expected, "{texts:?}");
    }
}

/// Nothing of the message changes what `mail-auth` is asked for a sender.
#[tokio::test]
async fn a_sender_without_a_domain_has_no_spf() {
    let zone = Arc::new(Zone::default());
    for sender in ["x", "x@", "x@[192.0.2.1]", "x@example.com."] {
        let client = from_client(None).client;
        let check = checks(&zone).begin(&client, Some(sender), &name("mail.example.org"));
        let result = check
            .result(sleep(SOON).deadline())
            .await
            .expect("no panic");
        assert_eq!(
            (result.outcome, result.domain),
            (Outcome::None, None),
            "{sender}"
        );
    }
    assert_eq!(zone.asked(), [""; 0]);
    let known = SpfParameters::helo(CLIENT, "a.example", "b.example");
    let output = checks(&zone)
        .authenticator(Arc::clone(&zone) as _)
        .verify_spf(known)
        .await;
    assert_eq!(Outcome::from(output.result()), Outcome::None);
}

/// More than any lookup is waited for.
const SILENT: Duration = Duration::from_secs(60);

/// What becomes of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Refused,
    Deferred,
    Filed(Decision),
}

impl Judge {
    async fn fate(
        &self,
        text: &(impl AsRef<[u8]> + ?Sized),
        sender: Option<&str>,
    ) -> (Fate, MessageVerdict) {
        let verdict = self.judge(text, from_client(sender)).await;
        let fate = if verdict.refusal.is_some() {
            Fate::Refused
        } else if verdict.is_deferred {
            Fate::Deferred
        } else {
            Fate::Filed(self.filed(&verdict, text).await)
        };
        (fate, verdict)
    }
}

/// A stranger signs for as many silent domains as there are turns, one label
/// away from the author or two.
#[tokio::test]
async fn silent_signers_take_no_turn_of_the_author() {
    for (test, author, silent) in [
        ("turns", "example.com", "silent.example"),
        ("turns-below", "victim.co.uk", "co.uk"),
    ] {
        let mut zone = Zone::default().dmarc(author, "p=reject");
        let mut text = signed(&message(&format!("a@{author}")), author, &["From"]);
        for signer in 1..DKIM_SIGNATURES_MAX {
            let signer = format!("d{signer}.{silent}");
            zone = zone.slow(&signer, SILENT);
            text = signed(&text, &signer, &["From"]);
        }
        let judge = Judge::over(test, zone, "").await;
        let (fate, _) = judge.fate(&text, None).await;
        assert_eq!(fate, Fate::Refused, "{author}");
    }
}

/// Without memory for more, the first lookups are made, and those of the policy of
/// the author are among them.
#[tokio::test]
async fn without_memory_a_message_has_the_lookups_counted_for_it() {
    let zone = || {
        Zone::default()
            .dmarc("example.com", "p=reject")
            .signer("example.com")
    };
    let mut text = signed(&message("a@example.com"), "example.com", &["From"]);
    for signer in 1..DKIM_SIGNATURES_MAX {
        text = signed(&text, &format!("d{signer}.signer.example"), &["From"]);
    }
    let mut judge = Judge::over("rich", zone(), "").await;
    judge.judge(&text, from_client(None)).await;
    let keys = |judge: &Judge| {
        let asked = judge.zone.asked();
        asked
            .iter()
            .filter(|name| name.contains("_domainkey"))
            .count()
    };
    assert_eq!(keys(&judge), DKIM_SIGNATURES_MAX);
    judge = Judge::over("poor", zone(), "").await;
    judge.filter = judge
        .filter
        .borrowing_from(Arc::new(crate::compute::NoMemory));
    let verdict = judge.judge(&text, from_client(None)).await;
    let policies = record_names("example.com").len();
    assert_eq!(keys(&judge), KEY_LOOKUPS_COUNTED - policies);
    assert!(said(&verdict, "dmarc")[0].starts_with("pass "));

    // Those of a long name have none left for the rest.
    let mut judge = Judge::over("poor-policies", zone(), "").await;
    judge.filter = judge
        .filter
        .borrowing_from(Arc::new(crate::compute::NoMemory));
    let authors = "a@a.b.c.d.e.f.one.example, a@a.b.c.d.e.f.two.example";
    judge.judge(&message(authors), from_client(None)).await;
    let asked = judge.zone.asked();
    let policies = asked.iter().filter(|name| name.starts_with("_dmarc"));
    assert_eq!(policies.count(), KEY_LOOKUPS_COUNTED);
}

/// Whoever signs chooses what stands at the name of the key.
#[tokio::test]
async fn a_key_that_is_too_long_is_not_kept() {
    let public = STANDARD.encode(key().public_key());
    let of = |length: usize| {
        let key = format!("v=DKIM1; k=ed25519; p={public}; n=");
        let filled = key.clone() + &"x".repeat(length - key.len());
        Zone::default().text("s._domainkey.example.com", &filled)
    };
    let text = signed(&message("a@example.com"), "example.com", &["From"]);
    // A record and what the allocator takes beside its text.
    let beside = size_of::<Record>() + 32;
    for (length, expected) in [
        (KEY_ANSWER_MAX_BYTES - beside, "pass"),
        (KEY_ANSWER_MAX_BYTES - beside + 1, "temperror"),
    ] {
        let judge = Judge::over(&format!("long-key-{length}"), of(length), "").await;
        let verdict = judge.judge(&text, from_client(None)).await;
        let said = said(&verdict, "dkim");
        assert!(said[0].starts_with(expected), "{length}: {said:?}");
    }
}

/// The keys of the chain have turns of their own.
#[tokio::test]
async fn silent_signers_take_no_turn_of_a_forwarder() {
    let zone = || {
        Zone::default()
            .dmarc("example.com", "p=reject")
            .signer("example.com")
            .signer("forwarder.example")
            .slow("silent.example", SILENT)
    };
    let mut text = forwarded(&Arc::new(zone()), "forwarder.example").await;
    for signer in 2..DKIM_SIGNATURES_MAX {
        text = signed(&text, &format!("d{signer}.silent.example"), &["From"]);
    }
    let judge = Judge::over("turns-chain", zone(), "forwarder.example").await;
    let (fate, verdict) = judge.fate(&text, None).await;
    assert_eq!(said(&verdict, "arc"), ["pass"]);
    assert_eq!(fate, Fate::Filed(Decision::Inbox));
}

#[tokio::test]
async fn what_may_prove_the_author_and_has_no_answer_is_asked_again() {
    let zone = Zone::default()
        .dmarc("reject.example", "p=reject")
        .dmarc("quarantine.example", "p=quarantine")
        .dmarc("none.example", "p=none")
        .text("reject.example", "v=spf1 include:silent.example -all")
        .slow("_domainkey.reject.example", SILENT)
        .slow("_domainkey.quarantine.example", SILENT)
        .slow("_domainkey.none.example", SILENT)
        .slow("silent.example", SILENT);
    let judge = Judge::over("undetermined", zone, "").await;
    let inbox = Fate::Filed(Decision::Inbox);
    for (domain, expected, signal) in [
        ("reject.example", Fate::Deferred, Some("dmarc-undetermined")),
        (
            "quarantine.example",
            Fate::Filed(Decision::Junk),
            Some("dmarc-undetermined"),
        ),
        ("none.example", inbox, None),
    ] {
        let text = signed(&message(&format!("a@{domain}")), domain, &["From"]);
        let (fate, verdict) = judge.fate(&text, None).await;
        assert_eq!(fate, expected, "{domain}");
        assert_eq!(signals(&verdict).first().copied(), signal, "{domain}");
        assert_eq!(verdict.findings.author_proof(), AuthorProof::Undetermined);
    }
    let text = message("a@reject.example");
    let (fate, _) = judge.fate(&text, Some("x@reject.example")).await;
    assert_eq!(fate, Fate::Deferred);
    // What is silent and not of the author changes nothing.
    let text = signed(&text, "silent.example", &["From"]);
    let (fate, _) = judge.fate(&text, Some("x@silent.example")).await;
    assert_eq!(fate, Fate::Refused);
    // Nor does one author among others.
    let text = message("a@silent.example, b@reject.example");
    let (fate, _) = judge.fate(&text, None).await;
    assert_eq!(fate, Fate::Refused);
}

/// The nameserver of a subdomain is dead, and the domain above it answers.
#[tokio::test]
async fn a_silent_subdomain_has_the_policy_of_its_organization() {
    let zone = Zone::default()
        .dmarc("reject.example", "p=none; sp=reject")
        .dmarc("quarantine.example", "p=none; sp=quarantine")
        .dmarc("none.example", "p=reject; sp=none")
        .slow("dead.reject.example", SILENT)
        .slow("dead.quarantine.example", SILENT)
        .slow("dead.none.example", SILENT)
        // No nameserver answers at once: one that is asked when the time is
        // over is asked for nothing.
        .slow("_dmarc.reject.example", Duration::from_millis(50))
        .slow("_dmarc.quarantine.example", Duration::from_millis(50))
        .signer("reject.example");
    let judge = Judge::over("dead", zone, "").await;
    for (organization, expected) in [
        ("reject.example", Fate::Deferred),
        ("quarantine.example", Fate::Filed(Decision::Junk)),
        ("none.example", Fate::Filed(Decision::Inbox)),
    ] {
        let text = message(&format!("a@dead.{organization}"));
        let (fate, verdict) = judge.fate(&text, None).await;
        assert_eq!(fate, expected, "{organization}");
        assert!(said(&verdict, "dmarc")[0].starts_with("temperror"));
        assert_eq!(verdict.findings.author_proof(), AuthorProof::NotAligned);
    }
    // The record of the subdomain may want no other domain to align.
    let text = signed(
        &message("a@dead.reject.example"),
        "reject.example",
        &["From"],
    );
    assert_eq!(judge.fate(&text, None).await.0, Fate::Deferred);
    // The domain itself aligns whatever the records say, if it is above that
    // has no answer.
    let zone = Zone::default()
        .dmarc("a.dead.example", "p=reject")
        .slow("_dmarc.dead.example", SILENT)
        .text("a.dead.example", "v=spf1 +all")
        .signer("a.dead.example");
    let judge = Judge::over("dead-above", zone, "").await;
    let text = message("a@a.dead.example");
    let inbox = Fate::Filed(Decision::Inbox);
    assert_eq!(judge.fate(&text, None).await.0, Fate::Deferred);
    let sent = judge.fate(&text, Some("x@a.dead.example")).await;
    assert_eq!(sent.0, inbox);
    let text = signed(&text, "a.dead.example", &["From"]);
    assert_eq!(judge.fate(&text, None).await.0, inbox);
}

/// Of two authors, the one that is surely forged decides.
#[tokio::test]
async fn an_undetermined_author_does_not_save_a_forged_one() {
    let zone = Zone::default()
        .dmarc("other.example", "p=reject")
        .dmarc("example.com", "p=reject")
        .slow("_domainkey.other.example", SILENT);
    let judge = Judge::over("two-authors", zone, "").await;
    let text = message("a@other.example, b@example.com");
    let text = signed(&text, "other.example", &["From"]);
    let (fate, verdict) = judge.fate(&text, None).await;
    assert!(said(&verdict, "dmarc")[0].starts_with("temperror"));
    assert_eq!(fate, Fate::Refused);
}

/// Some subdomains of the author that sign as well may be silent.
#[tokio::test]
async fn silent_subdomains_leave_a_turn_to_the_key_of_the_author() {
    let mut zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("example.com");
    let mut text = signed(&message("a@example.com"), "example.com", &["From"]);
    for signer in 1..AUTHOR_KEYS_AT_ONCE {
        let signer = format!("d{signer}.example.com");
        zone = zone.slow(&signer, SILENT);
        text = signed(&text, &signer, &["From"]);
    }
    let judge = Judge::over("turns-own", zone, "").await;
    let (fate, _) = judge.fate(&text, None).await;
    assert_eq!(fate, Fate::Filed(Decision::Inbox));
}

/// The list broke the signature of the author or kept it: nobody can tell
/// while the key has no answer, and it may never have one.
#[tokio::test]
async fn a_list_goes_to_junk_when_the_key_of_the_author_is_silent() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("lists.example")
        .slow("_domainkey.example.com", SILENT);
    let judge = Judge::over("silent-list", zone, "").await;
    let text = signed(&message("a@example.com"), "example.com", &["From"]);
    assert_eq!(judge.fate(&text, None).await.0, Fate::Deferred);
    let text = format!("List-Id: <t.lists.example>\r\n{text}");
    let text = signed(&text, "lists.example", &["From", "List-Id"]);
    assert_eq!(judge.fate(&text, None).await.0, Fate::Filed(Decision::Junk));
}

/// Keeps a thread of the layers busy for longer than keys are waited for.
struct Busy<const PLACE: usize>;

impl<const PLACE: usize> ServerLayer for Busy<PLACE> {
    const NAME: &'static str = ["busy", "busier"][PLACE];

    async fn judge(
        &self,
        _: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let time = AUTHENTICATION_KEYS_TIME_MAX + Duration::from_millis(500);
        let work = compute.run(move |_| {
            std::thread::sleep(time);
            Ok(())
        });
        work.await.map(|()| ServerReport::new())
    }
}

#[tokio::test]
async fn the_wait_for_a_thread_takes_no_time_of_the_nameservers() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("example.com")
        .slow("example.com", Duration::from_millis(50));
    let zone = Arc::new(zone);
    let none = TrustedForwarders::parse("").expect("a list");
    let layer = SenderAuthentication::new(checks(&zone), move || none.clone());
    let round = ServerRound::new().with(Busy::<0>).with(Busy::<1>);
    let layers = Layers::none().then_server(round.with(layer));
    let judge = Judge {
        site: Site::open("authentication-busy").await,
        filter: Filter::new(layers, Thresholds::default).expect("a filter"),
        zone,
    };
    let text = signed(&message("a@example.com"), "example.com", &["From"]);
    let (fate, verdict) = judge.fate(&text, None).await;
    assert!(said(&verdict, "dkim")[0].starts_with("pass"));
    assert_eq!(fate, Fate::Filed(Decision::Inbox));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_whose_check_ends_late_is_to_come_again() {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(held);
    let zone = Arc::new(Zone::default().dmarc("example.com", "p=reject"));
    let layer = SenderAuthentication::new(checks(&zone), move || {
        // It ends when the other side goes.
        let _ = held.lock().expect("not poisoned").recv();
        TrustedForwarders::parse("").expect("a list")
    });
    let layers = Layers::none().then_server(ServerRound::new().with(layer));
    let site = Site::open("authentication-late").await;
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    let mail = Judge::mail(&message("a@example.com"), from_client(None));
    let pool = site.store().blocking();
    let judged = filter.judge_message(&pool, &mail, &[], Refusals::Made);
    let verdict = judged.await;
    drop(release);
    let causes: Vec<_> = verdict.failures.iter().map(|failed| failed.cause).collect();
    assert_eq!(causes, [Cause::Late]);
    assert!(verdict.is_deferred && verdict.refusal.is_none());
}

/// A message with a field of `bytes` that so many signatures of a stranger
/// cover, over `text`.
fn heavy(text: &str, signatures: usize, bytes: usize) -> String {
    let text = format!("X-A: {}\r\n{text}", "a ".repeat(bytes / 2));
    let signature = signed(&text, "costly.example", &["X-A", "From"]);
    let signature = signature.strip_suffix(&text).expect("before it");
    signature.repeat(signatures) + &text
}

/// What is not checked for its cost has no answer, and is not said to be
/// absent.
#[tokio::test]
async fn the_signatures_that_cover_too_much_are_undetermined() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("example.com")
        .signer("costly.example");
    let judge = Judge::over("covered", zone, "").await;
    let text = signed(&message("a@example.com"), "example.com", &["From"]);
    let bytes = SIGNED_HEADER_BYTES_MAX * 2 / 5;
    let two = heavy(&text, 2, bytes);
    let (fate, verdict) = judge.fate(&two, None).await;
    let dkim = said(&verdict, "dkim");
    assert_eq!(dkim.len(), 3);
    assert!(dkim.iter().all(|said| said.starts_with("pass")), "{dkim:?}");
    assert_eq!(fate, Fate::Filed(Decision::Inbox));
    let three = heavy(&text, 3, bytes);
    let (fate, verdict) = judge.fate(&three, None).await;
    let dkim = said(&verdict, "dkim");
    let outcomes = dkim.iter().filter_map(|said| said.split(' ').next());
    let outcomes: Vec<_> = outcomes.collect();
    assert_eq!(outcomes, ["pass", "pass", "temperror", "temperror"]);
    assert_eq!(fate, Fate::Deferred);
}

/// An SPF check that does not end leaves the time to find out which domains
/// align, and the policy is there by then.
#[tokio::test]
async fn a_silent_sender_leaves_the_time_for_the_policy() {
    let late = Duration::from_millis(1500);
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .slow("_dmarc.example.com", late)
        // It is asked for once SPF is known, to say whether the signer aligns.
        .slow("_dmarc.a.example.com", Duration::from_millis(200))
        .signer("a.example.com")
        .slow("silent.example", SILENT);
    let judge = Judge::over("silent-sender", zone, "").await;
    let text = message("a@b.example.com");
    let sender = Some("x@silent.example");
    let (fate, _) = judge.fate(&text, sender).await;
    assert_eq!(fate, Fate::Refused);
    let text = signed(&text, "a.example.com", &["From"]);
    let (_, verdict) = judge.fate(&text, sender).await;
    let expected = AuthorProof::Aligned(AlignedBy::Dkim);
    assert_eq!(verdict.findings.author_proof(), expected);
}

/// The blanks before a colon are none of what is signed (RFC 6376, section
/// 3.4.2), in a signature and in an ARC chain.
#[tokio::test]
async fn an_author_with_blanks_before_the_colon_is_proved_as_another() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .signer("example.com");
    let judge = Judge::over("blanks", zone, "").await;
    let text = signed(&message("a@example.com"), "example.com", &["From"]);
    let (_, verdict) = judge.fate(&text, None).await;
    let proof = AuthorProof::Aligned(AlignedBy::Dkim);
    assert_eq!(verdict.findings.author_proof(), proof);
    let blank = text.replace("\r\nFrom:", "\r\nFrom \t:");
    assert_ne!(blank, text);
    let (fate, verdict) = judge.fate(&blank, None).await;
    assert_eq!(verdict.findings.author_proof(), proof);
    assert_eq!(fate, Fate::Filed(Decision::Inbox));
    // Another one above it, which nobody signed.
    let twice = format!("From : ceo@example.com\r\n{blank}");
    let (_, verdict) = judge.fate(&twice, None).await;
    assert_ne!(verdict.findings.author_proof(), proof);
}

/// The other mailbox hides none, and what can be read is still judged.
#[tokio::test]
async fn an_author_that_cannot_be_read_beside_another_goes_to_junk() {
    let zone = Zone::default()
        .dmarc("example.com", "p=reject")
        .text("spammer.example", "v=spf1 +all")
        .dmarc("spammer.example", "p=none");
    let judge = Judge::over("beside", zone, "").await;
    let sender = Some("x@spammer.example");
    for from in [
        "ceo@example.com., x@spammer.example",
        "ceo@example.com.",
        "\"ceo\" <ceo@example.com.>, <x@spammer.example>",
        "ceo@[example.com], x@spammer.example",
        "ceo@exam ple.com, x@spammer.example",
        "\"ceo@example.com\", x@spammer.example",
        "ceo (@example.com), x@spammer.example",
        "ceo\u{ff20}example.com, x@spammer.example",
        "=?utf-8?q?ceo=40example.com?=, x@spammer.example",
        "=?utf-8?b?Y2VvQGV4YW1wbGUuY29t?= <ceo>, x@spammer.example",
        "=?utf-8?q?ceo=40example.com?=: x@spammer.example;",
        "ceo, <ceo@example.com, x@spammer.example",
        "ceo, boss",
        "undisclosed-recipients:;",
        "<ceo@example.com> <x@spammer.example>",
        "x@spammer.example (, ceo@example.com",
        "x@spammer.example \", ceo@example.com",
        "ceo@example.com:x@spammer.example",
        "x@spammer.example\r\nFrom: x@spammer.example",
        "x@spammer.example\r\nFrom : ceo",
    ] {
        let (fate, verdict) = judge.fate(&message(from), sender).await;
        let signals = signals(&verdict);
        assert!(signals[0].starts_with("from-"), "{from}: {signals:?}");
        let is_read = said(&verdict, "dmarc")
            .iter()
            .any(|said| said.contains("=example.com "));
        let expected = if is_read {
            Fate::Refused
        } else {
            Fate::Filed(Decision::Junk)
        };
        assert_eq!(fate, expected, "{from}");
    }
    let text = message("ceo@example.com, nobody");
    assert_eq!(judge.fate(&text, sender).await.0, Fate::Refused);
    let long = "y".repeat(AUTHENTICATED_HEADER_MAX_BYTES);
    let from = format!("x@spammer.example\r\nX: {long}\r\nFrom: ceo@example.com");
    let (fate, verdict) = judge.fate(&message(&from), sender).await;
    assert_eq!(fate, Fate::Filed(Decision::Junk));
    assert_eq!(signals(&verdict)[0], "from-unreadable");
}

/// As old clients and the forms of web sites write it. The author is read, so
/// its own mail goes to the Inbox and what a stranger forges is refused.
#[tokio::test]
async fn a_name_written_the_old_way_hides_no_author() {
    let zone = Zone::default()
        .text("example.com", "v=spf1 +all")
        .dmarc("example.com", "p=reject")
        .text("spammer.example", "v=spf1 +all");
    let judge = Judge::over("old-names", zone, "").await;
    for from in [
        &b"Smith, John <j@example.com>"[..],
        b"Smith, John, Dr. <j@example.com>",
        b"Smith; John <j@example.com>",
        b"j@example.com, Smith",
        b"<j@example.com> Smith, John",
        b"j@example.com (Smith, John)",
        b"Smith, John (Sales) <j@example.com>",
        b"Example, Inc. <j@example.com>",
        b"J. R. Smith <j@example.com>",
        b"John \"Jack, Smith <j@example.com>",
        b"John (Sales <j@example.com>",
        b"John O'Brien, Sales <j@example.com>",
        b"<j@example.com>, ",
        b"\"a@b\" <j@example.com>",
        b"a@b <j@example.com>",
        b"j@example.com <j@example.com>",
        b"j@example.com, Smith <j@example.com>",
        b"\"Smith, John\" <j@example.com>",
        b"<root>, John <j@example.com>",
        b"Sales: John <j@example.com>",
        b"Sales: Smith, John <j@example.com>;",
        b"undisclosed:;, j@example.com",
        b"Andr\xe9 <j@example.com>",
        b"M\xfcller, Andr\xe9 <j@example.com>",
        "M\u{fc}ller, Andr\u{e9} <j@example.com>".as_bytes(),
        b"=?utf-8?q?M=C3=BCller?=, =?utf-8?b?QW5kcsOp?= <j@example.com>",
        b"=?utf-8?q?M=C3=BCller, Andr=C3=A9?= <j@example.com>",
        b"=?iso-8859-1?Q?M=FCller,_Andr=E9?= <j@example.com>",
        b"=?shift_jis?b?jlKBQA==?=, Taro <j@example.com>",
    ] {
        let shown = from.escape_ascii();
        let text = [&b"From: "[..], from, b"\r\n\r\nThe body.\r\n"].concat();
        let (fate, verdict) = judge.fate(&text, Some("j@example.com")).await;
        assert_eq!(signals(&verdict), [""; 0], "{shown}");
        assert_eq!(fate, Fate::Filed(Decision::Inbox), "{shown}");
        let (fate, _) = judge.fate(&text, Some("x@spammer.example")).await;
        assert_eq!(fate, Fate::Refused, "{shown}");
    }
}

/// Our reader and `mail-auth` must agree on who the author is: the signature
/// is about what the latter reads.
#[test]
fn an_author_counts_when_both_readers_find_the_same() {
    let author = name("xn--bcher-kva.example");
    assert!(is_read_alike(&author, "xn--bcher-kva.example"));
    for other in ["", "example.com", "a.xn--bcher-kva.example"] {
        assert!(!is_read_alike(&author, other), "{other}");
    }
}

#[tokio::test]
async fn an_author_the_verifier_does_not_read_is_not_proven() {
    let zone = Zone::default().signer("example.com");
    let judge = Judge::over("read-alike", zone, "").await;
    let aligned = AuthorProof::Aligned(AlignedBy::Dkim);
    // `mail-auth` finds no author behind the quote that is never closed.
    for (from, proof) in [
        ("\"x\" <a@example.com>", aligned),
        ("\"x\\\" <a@example.com>", AuthorProof::NotAligned),
    ] {
        let text = signed(&message(from), "example.com", &["From"]);
        let mail = Judge::mail(&text, Envelope::default());
        let found = author(mail.message()).expect("we do");
        assert_eq!(found.domain, name("example.com"));
        let verdict = judge.judge(&text, from_client(None)).await;
        assert!(said(&verdict, "dkim")[0].starts_with("pass"), "{from}");
        assert_eq!(verdict.findings.author_proof(), proof, "{from}");
    }
}

/// What was signed is sent again below another author.
#[tokio::test]
async fn a_signature_that_leaves_an_author_out_counts_for_nothing() {
    let zone = || {
        Zone::default()
            .dmarc("example.com", "p=reject")
            .signer("example.com")
            .signer("lists.example")
            .signer("forwarder.example")
    };
    let judge = Judge::over("above", zone(), "forwarder.example,lists.example").await;
    let of_the_author = |covers| signed(&message("me@example.com"), "example.com", covers);
    let list = format!("List-Id: <t.lists.example>\r\n{}", message("a@example.com"));
    let sealed = forwarded(&Arc::new(zone()), "forwarder.example").await;
    for text in [
        of_the_author(&["From", "Subject"]),
        signed(&list, "lists.example", &["From", "List-Id"]),
        sealed,
    ] {
        let (fate, _) = judge.fate(&text, None).await;
        assert_eq!(fate, Fate::Filed(Decision::Inbox), "{text}");
        for above in ["From", "from", "From "] {
            let text = format!("{above}: The boss <boss@example.com>\r\n{text}");
            let (fate, verdict) = judge.fate(&text, None).await;
            assert_eq!(fate, Fate::Refused, "{text}");
            assert_eq!(verdict.findings.author_proof(), AuthorProof::NotAligned);
        }
    }
    // One that names it once more than there are has none above it.
    let twice = of_the_author(&["From", "From"]);
    let (fate, _) = judge.fate(&twice, None).await;
    assert_eq!(fate, Fate::Filed(Decision::Inbox));
    for above in ["From", "From "] {
        let text = format!("{above}: The boss <boss@example.com>\r\n{twice}");
        assert_eq!(judge.fate(&text, None).await.0, Fate::Refused, "{text}");
    }
    // The author signed both.
    let both = message("me@example.com\r\nFrom: you@example.com");
    let both = signed(&both, "example.com", &["From", "From"]);
    let (fate, verdict) = judge.fate(&both, None).await;
    assert_eq!(fate, Fate::Filed(Decision::Junk));
    assert_eq!(signals(&verdict), ["from-repeated"]);
}

/// Nobody knows whether the names of the client match, were it forged by who
/// holds its reverse zone or honest with a slow one.
#[tokio::test]
async fn a_silent_reverse_zone_leaves_the_question_open() {
    let zone = Zone::default()
        .dmarc("ptr.example", "p=reject")
        .text("ptr.example", "v=spf1 ptr -all")
        .dmarc("macro.example", "p=reject")
        .text("macro.example", "v=spf1 exists:%{p}.macro.example -all")
        .dmarc("other.example", "p=reject")
        .text("other.example", "v=spf1 ptr ip4:192.0.2.25 -all")
        .dmarc("plain.example", "p=reject")
        .text("plain.example", "v=spf1 a -all")
        .slow("in-addr.arpa", SILENT);
    let judge = Judge::over("reverse", zone, "").await;
    for (domain, spf, expected) in [
        ("ptr.example", "temperror", Fate::Deferred),
        ("macro.example", "temperror", Fate::Deferred),
        ("other.example", "pass", Fate::Filed(Decision::Inbox)),
        ("plain.example", "fail", Fate::Refused),
    ] {
        let from = format!("a@{domain}");
        let (fate, verdict) = judge.fate(&message(&from), Some(&from)).await;
        assert_eq!(fate, expected, "{domain}");
        let expected = format!("{spf} smtp.mailfrom={domain}");
        assert_eq!(said(&verdict, "spf"), [expected]);
    }
}

/// The names a reverse zone gives are as slow as its holder wants.
#[tokio::test(start_paused = true)]
async fn the_names_of_a_client_share_one_short_time() {
    struct Reverse;
    impl Resolver for Reverse {
        fn resolve<'x>(&'x self, _: &'x str, asked: RecordType) -> ResolverFuture<'x> {
            Box::pin(async move {
                if asked != RecordType::Ptr {
                    sleep(SPF_REVERSE_TIME_MAX * 2 / 3).await;
                }
                let names = (0..9).map(|name| Record::Ptr(format!("H{name}.silent.example.")));
                Answer::Records {
                    records: names.collect(),
                    expires: None,
                }
            })
        }
    }
    let lookups = lookups::SpfLookups::new(Arc::new(Reverse));
    let began = now();
    lookups.resolve("25.in-addr.arpa.", RecordType::Ptr).await;
    assert!(!lookups.has_run_out());
    let mut answers = Vec::new();
    for name in 0..9 {
        let name = format!("h{name}.silent.example.");
        let answer = lookups.resolve(&name, RecordType::A).await;
        answers.push(matches!(answer, Answer::Records { .. }));
    }
    assert_eq!(answers, [vec![true], vec![false; 8]].concat());
    assert!(now().duration_since(began) < SPF_REVERSE_TIME_MAX * 2);
    // Any other name has all its time.
    let answer = lookups.resolve("example.com.", RecordType::A).await;
    assert!(matches!(answer, Answer::Records { .. }));
    assert!(lookups.has_run_out());
}

/// An honest message is not refused for good because the nameserver of a
/// forwarder that is trusted is slow for once.
#[tokio::test]
async fn a_trusted_forwarder_whose_key_is_late_has_the_message_come_again() {
    let zone = |silent: &str| {
        Zone::default()
            .dmarc("example.com", "p=reject")
            .signer("example.com")
            .signer("forwarder.example")
            .slow(silent, SILENT)
    };
    let sealed = forwarded(&Arc::new(zone("nobody.example")), "forwarder.example").await;
    let list = format!(
        "List-Id: <t.forwarder.example>\r\n{}",
        message("a@example.com")
    );
    let of_a_list = signed(&list, "forwarder.example", &["From", "List-Id"]);
    let trusting = Judge::over(
        "late-trusted",
        zone("forwarder.example"),
        "forwarder.example",
    )
    .await;
    let strangers = Judge::over("late-stranger", zone("forwarder.example"), "").await;
    for text in [sealed, of_a_list] {
        let (fate, verdict) = trusting.fate(&text, None).await;
        assert_eq!(fate, Fate::Deferred, "{text}");
        assert!(signals(&verdict).contains(&"forwarder-undetermined"));
        assert_eq!(strangers.fate(&text, None).await.0, Fate::Refused, "{text}");
    }
}

/// Where to report a failure to, and who may sign for another, are no part of
/// a result.
#[tokio::test]
async fn nothing_is_asked_for_that_no_result_is_made_of() {
    let zone = Zone::default().signer("example.org");
    let judge = Judge::over("no-use", zone, "").await;
    let text = message("a@example.com");
    let signature = DkimSigner::from_key(key())
        .domain("example.org")
        .selector("s")
        .headers(["From", "Subject"])
        .reporting(true)
        .atps("example.com")
        .sign(text.as_bytes())
        .expect("signed");
    let text = signature.to_header() + &text;
    for text in [text.clone(), text.replace("hello", "bye")] {
        judge.judge(&text, from_client(None)).await;
    }
    let asked = judge.zone.asked();
    let keys = asked.iter().filter(|name| name.contains("_domainkey"));
    assert!(keys.eq(["s._domainkey.example.org"; 2]), "{asked:?}");
    assert!(
        !asked.iter().any(|name| name.contains("_atps")),
        "{asked:?}"
    );
}

/// A chain that is too long is not read, whoever wrote it.
#[tokio::test]
async fn a_chain_has_so_many_sets() {
    let zone = || Zone::default().dmarc("example.com", "p=reject");
    let of_one = forwarded(&Arc::new(zone()), "forwarder.example").await;
    let (set, rest) = of_one.split_at(of_one.find("DKIM-Signature").expect("signed"));
    let judge = Judge::over("long-chain", zone(), "").await;
    for (sets, is_read) in [(2, true), (ARC_SETS_MAX, true), (ARC_SETS_MAX + 1, false)] {
        let verdict = judge
            .judge(&(set.repeat(sets) + rest), from_client(None))
            .await;
        assert_eq!(said(&verdict, "arc"), ["fail"]);
        let is_told = signals(&verdict).contains(&"arc-ignored");
        assert_eq!(is_told, is_read, "{sets}");
    }
}

/// Whoever forges a sender may send others what keeps the threads.
#[tokio::test]
async fn a_forged_message_is_never_accepted_for_want_of_a_thread() {
    let zone = Zone::default()
        .dmarc("reject.example", "p=reject")
        .signer("spammer.example");
    let checks = checks(&Arc::new(zone));
    let round = || {
        let nobody = || TrustedForwarders::parse("").expect("a list");
        ServerRound::new().with(SenderAuthentication::new(checks.clone(), nobody))
    };
    // Long enough to need the long lane while the clock runs.
    let long = message("bank@reject.example") + &"A line of the body.\r\n".repeat(1_000_000);
    let forged = signed(&long, "spammer.example", &["From"]);
    let mail = Judge::mail(&forged, from_client(Some("a@spammer.example")));
    is_put_off_while_there_is_no_thread(round, SenderAuthentication::NAME, &mail, None).await;
}
