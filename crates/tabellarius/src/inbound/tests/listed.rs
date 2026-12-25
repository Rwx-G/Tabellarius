//! A client a reputation service lists, over real sockets: from the nameserver
//! of the test to the answer of port 25. The layer that refuses is written here.

use std::net::Ipv4Addr;

use tabellarius_dns::{Dns, TrustAnchor};
use tabellarius_spam::reputation::{self, Ask, Confidence, Reputation, Subjects};
use tabellarius_spam::{
    Cause, Compute, HardSignal, Mail, ServerFindings, ServerLayer, ServerReport, ServerRound,
};
use tabellarius_types::alert::AlertSink;
use tabellarius_types::egress::reputation::{InstallType, Service, Standing, Switch};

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
        let alerts: Arc<dyn AlertSink> = Arc::new(NoAlerts);
        let dns = Dns::new(tabellarius_dns::Settings {
            resolv_conf: resolv_conf.clone(),
            trust_anchor: TrustAnchor::root(),
            alerts: Arc::clone(&alerts),
            clock: Arc::new(SystemClock),
            cache_usage: Box::new(|_| ()),
        });
        dns.check().await;
        let changes = tokio::sync::watch::Sender::new(0);
        let services = Reputation::new(reputation::Settings {
            catalog: Service::CATALOG,
            asks: Arc::new(dns) as Arc<dyn Ask>,
            wanted: Box::new(|_| reputation::Wanted {
                install_type: InstallType::Personal,
                switch: Switch::Auto,
                key: None,
            }),
            changes: changes.subscribe(),
            alerts,
            clock: Arc::new(SystemClock),
            is_hosted: Box::new(|_| false),
            counted: Box::new(|_, _| ()),
        });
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
