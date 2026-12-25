//! A client a reputation service lists, over real sockets: from the nameserver
//! of the test to the answer of port 25, at the end of the message by a layer
//! written here, and at its recipient.

use std::net::Ipv4Addr;
use std::task::Poll;

use tabellarius_dns::{Dns, TrustAnchor};
use tabellarius_spam::reputation::{self, Confidence, Reputation, Subjects};
use tabellarius_spam::{
    Cause, Compute, HardSignal, Mail, ServerFindings, ServerLayer, ServerReport, ServerRound,
};
use tabellarius_types::egress::reputation::Standing;

use super::*;
use crate::process_tests::inbound::connect_from;
use crate::test_nameserver::{Nameserver, Reply};

const NAMESERVER: &str = "127.0.53.5";
/// Where the peer connects from. The address 127.0.0.1 is the one no list holds.
const CLIENT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 9);
const CLIENT_IN_ZEN: &str = "9.0.0.127.zen.spamhaus.org";

/// Refuses the clients a service of high confidence lists.
struct Listed(Arc<Reputation>);

impl ServerLayer for Listed {
    const NAME: &'static str = "listed";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let client = mail.envelope().client.address.expect("an address");
        let address = Some(client);
        let subjects = Subjects {
            address,
            ..Subjects::default()
        };
        let answers = self.0.ask(subjects).await.address;
        let is_high =
            |answer: &reputation::Answer| answer.opinion.against() == Some(Confidence::High);
        let report = ServerReport::new();
        Ok(match answers.iter().any(is_high) {
            true => report.refuse(HardSignal::HighConfidenceListing, None),
            false => report,
        })
    }
}

/// What stands where the list should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answers {
    /// The list, which has the client.
    AsDocumented,
    /// A list that closed.
    Everything,
    /// A list that refuses the resolver of the host.
    Refusal,
    /// Whoever has the domain now.
    AnotherHost,
    /// A resolver that is refused, and says so of every name.
    Nothing,
    /// A failure.
    Failure,
}

impl Answers {
    const WRONG: [Answers; 5] = [
        Answers::Everything,
        Answers::Refusal,
        Answers::AnotherHost,
        Answers::Nothing,
        Answers::Failure,
    ];

    fn about(self, name: &str) -> Reply {
        let listed = || {
            let codes = [2, 4, 10].map(|code| Ipv4Addr::new(127, 0, 0, code));
            Reply::Addresses(codes.into())
        };
        if !name.ends_with(".zen.spamhaus.org") {
            return Reply::NoName;
        }
        match self {
            Answers::AsDocumented if name.starts_with("2.0.0") || name == CLIENT_IN_ZEN => listed(),
            Answers::AsDocumented | Answers::Nothing => Reply::NoName,
            Answers::Everything => listed(),
            Answers::Refusal => Reply::Addresses(vec![Ipv4Addr::new(127, 255, 255, 254)]),
            Answers::AnotherHost => Reply::Addresses(vec![Ipv4Addr::new(198, 51, 100, 1)]),
            Answers::Failure => Reply::Failure,
        }
    }
}

impl Peer {
    async fn from_client(to: SocketAddr) -> Self {
        let stream = connect_from(CLIENT, to).expect("connected");
        let mut peer = Self(BufReader::new(Box::new(stream)));
        assert!(peer.reply().await.starts_with("220 "));
        peer
    }
}

/// A list that answers wrongly fails its test, so it is never asked about a
/// client and refuses nobody.
#[tokio::test]
async fn a_list_refuses_a_client_only_while_it_answers_as_it_documents() {
    let how = Arc::new(Mutex::new(Answers::AsDocumented));
    let told = Arc::clone(&how);
    let nameserver = Nameserver::on(NAMESERVER, move |name| {
        told.lock().expect("held").about(name)
    });
    let directory = std::env::temp_dir();
    let resolv_conf = directory.join(format!("tabellarius-listed-{}", std::process::id()));
    nameserver.name_in(&resolv_conf);
    for answers in [Answers::AsDocumented].into_iter().chain(Answers::WRONG) {
        *how.lock().expect("held") = answers;
        let dns = Dns::new(tabellarius_dns::Settings {
            resolv_conf: resolv_conf.clone(),
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::new(NoAlerts),
            clock: Arc::new(SystemClock),
            cache_usage: Box::new(|_| ()),
        });
        dns.check().await;
        let changes = tokio::sync::watch::Sender::new(0);
        let services = services(Arc::new(dns), changes.subscribe());
        let services = Arc::new(services.with_test_addresses());
        let running = tokio::spawn(Arc::clone(&services).run());
        let zen = services.test(Some("spamhaus-zen")).await.expect("known");
        assert_eq!(zen[0].standing, Standing::On);

        let round = ServerRound::new().with(Listed(services));
        let stage = Stage::judged_by(Layers::none().then_server(round)).await;
        let listening = Listening::start(stage.smtp(PATIENCE)).await;
        let mut peer = Peer::from_client(listening.at).await;
        peer.begin(Way::OneAccount).await;
        let reply = peer.say(&whole(TEXT)).await;
        let asked = nameserver.asked();
        let was_asked = asked.iter().any(|name| name == CLIENT_IN_ZEN);
        // The first of them is the one that works.
        assert!(was_asked, "{answers:?}: {asked:?}");
        if answers == Answers::AsDocumented {
            assert!(reply.starts_with("550 5.7.1 "), "{reply}");
        } else {
            assert!(reply.starts_with("250 "), "{answers:?}: {reply}");
            let of_client = asked.iter().filter(|name| *name == CLIENT_IN_ZEN);
            assert_eq!(of_client.count(), 1, "{answers:?}");
            stage.assert_stored(Way::OneAccount, 1).await;
        }
        drop(peer);
        listening.stop().await;
        running.abort();
        stage.close().await;
    }
    let _ = std::fs::remove_file(resolv_conf);
}

/// The recipient is refused by the session itself, before there is a message, and
/// an Administrator finds it in the rejection log as one that was refused later.
#[tokio::test]
async fn a_listed_client_is_refused_at_its_recipient_and_has_a_row() {
    let nameserver = Nameserver::on("127.0.53.45", |name| Answers::AsDocumented.about(name));
    let resolv_conf =
        std::env::temp_dir().join(format!("tabellarius-refused-{}", std::process::id()));
    nameserver.name_in(&resolv_conf);
    let dns = Arc::new(Dns::new(tabellarius_dns::Settings {
        resolv_conf: resolv_conf.clone(),
        trust_anchor: TrustAnchor::root(),
        alerts: Arc::new(NoAlerts),
        clock: Arc::new(SystemClock),
        cache_usage: Box::new(|_| ()),
    }));
    dns.check().await;
    let changes = watch::Sender::new(0);
    let services = services(Arc::clone(&dns) as _, changes.subscribe());
    let services = Arc::new(services.with_test_addresses());
    let running = tokio::spawn(Arc::clone(&services).run());
    services.test(Some("spamhaus-zen")).await.expect("known");

    let mut stage = Stage::new().await;
    stage.clients = ClientChecks::new(services, dns);
    let listening = Listening::start(stage.smtp(PATIENCE)).await;
    let mut peer = Peer::from_client(listening.at).await;
    assert!(peer.say("EHLO a\r\n").await.starts_with("250"));
    peer.say("MAIL FROM:<sender@example.net>\r\n").await;
    for recipient in ["user01", "team"] {
        let refused = format!("RCPT TO:<{recipient}@example.org>\r\n");
        let reply = peer.say(&refused).await;
        assert!(reply.starts_with("550 5.7.1 "), "{reply}");
        assert!(reply.contains("spamhaus-zen"), "{reply}");
    }
    stage.assert_shown("tabellarius_smtp_events_total{event=\"listed_client_refused\"} 2");
    drop(peer);
    // A stop waits for the row.
    listening.stop().await;
    let rejections = stage.rejections().await;
    let [row] = rejections.as_slice() else {
        panic!("{} rows", rejections.len());
    };
    let tabellarius_spam::Logged::One(details) = &row.of else {
        panic!("{row:?}");
    };
    assert_eq!(details.sender.as_deref(), Some("sender@example.net"));
    let recipients = ["user01@example.org", "team@example.org"];
    assert_eq!(details.recipients, recipients);
    assert_eq!(details.signals[0].detail.as_deref(), Some("spamhaus-zen"));
    let client = details.client.as_deref().expect("a pseudonym");
    assert!(!client.contains("127.0.0.9"), "{client}");
    running.abort();
    stage.close().await;
    let _ = std::fs::remove_file(resolv_conf);
}

/// A stop waits for the row of refused recipients from the moment the session told
/// of them, before the task that writes it began.
#[tokio::test]
async fn a_stop_waits_for_the_row_of_refused_recipients() {
    let stage = Stage::new().await;
    let site = stage.site();
    site.note_refused(RefusedRecipients {
        peer: tabellarius_types::peer::Peer::direct(CLIENT.into()),
        list: "spamhaus-zen",
        sender: None,
        recipients: vec!["user01@example.org".to_owned()],
        at_unix_ms: SystemClock.now_unix_ms(),
    });
    // The runtime has one thread, which ran nothing else yet.
    let mut ended = Box::pin(site.deliveries.ended());
    let first = std::future::poll_fn(|context| Poll::Ready(ended.as_mut().poll(context)));
    assert!(first.await.is_pending());
    ended.await;
    assert_eq!(stage.rejections().await.len(), 1);
    drop(site);
    stage.close().await;
}
