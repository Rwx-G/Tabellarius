//! The view in which the sample is labeled, of a server that runs as a process.

use std::io::Cursor;

use tabellarius_http::REQUEST_HEADER;
use tabellarius_spam::shadow::{self, Judged, Kept};
use tabellarius_spam::{Decision, Score, ServerFindings, Thresholds, VerdictRecord};
use tabellarius_store::{MessageFields, MessageMetadata};

use super::content::{CONTENT_HOST, WEB_HOST, answer_until_done};
use super::*;

mod sample;

/// That of the packaged file. No test that runs beside these listens on it.
pub(super) const ADDRESS_OF_ADMIN: &str = "127.0.0.1:325";
const ORIGIN: &str = "http://127.0.0.1:325";
/// The name of the view behind a proxy, for the browsers.
const ADMIN_HOST: &str = "admin.mx.test";

/// The verdict on a message in which nothing was found.
fn plain_record() -> VerdictRecord {
    VerdictRecord {
        score: Score::points(1),
        thresholds: Thresholds::default(),
        decision: Decision::Inbox,
        withheld: None,
        is_protected: false,
        layers: Vec::new(),
        signals: Vec::new(),
        author_proof: tabellarius_spam::AuthorProof::Undetermined,
        facts: tabellarius_spam::Facts::new(),
        signals_left_out: 0,
        withheld_deferral: false,
        authentication: Vec::new(),
        standing: None,
    }
}

/// A site whose view is at `address`, with one message in the sample, and its id.
fn site_with_a_message(address: SocketAddr) -> (Site, i64) {
    let site = Site::new();
    site.configure(&listener("admin", address));
    let id = current_thread().block_on(async {
        let clock = SystemClock;
        let store = open_store(&site, test_registries(), Arc::new(SystemClock)).await;
        let actor = Actor::new(Principal::System);
        // The report tells of a week once it is over.
        let at_unix_ms = clock.now_unix_ms() - 14 * tabellarius_types::clock::DAY_MS;
        let begun = shadow::begin(&store, actor, Origin::System, at_unix_ms);
        begun.await.expect("begun");
        let text = b"Subject: s\r\n\r\nA message.\r\n";
        let verdict = shadow::Verdict {
            recipients: vec!["user01@example.org".to_owned()],
            outcome: shadow::Outcome::Filed(Decision::Inbox),
            record: plain_record(),
        };
        let copy = Judged {
            at_unix_ms,
            size: text.len() as u64,
            server_version: "0.1.0",
            sender: None,
            client: None,
            findings: &ServerFindings::default(),
            refusal: None,
            withheld: Vec::new(),
            verdicts: vec![verdict],
            said: &MessageMetadata::fit(MessageFields::default()),
        };
        let kept = shadow::keep(&store, copy, Cursor::new(text)).await;
        let Kept::InTheSample(id) = kept.expect("counted") else {
            panic!("it is kept");
        };
        store.close().await.expect("closed");
        id
    });
    site.hand_over();
    (site, id)
}

/// Sends `body` to `path` of the view as its page does, and gives the answer.
fn post(path: &str, cookie: &str, body: &str) -> String {
    let mut stream = TcpStream::connect_timeout(
        &ADDRESS_OF_ADMIN.parse().expect("an address"),
        harness::PATIENCE,
    )
    .expect("connected");
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {ADDRESS_OF_ADMIN}\r\nOrigin: {ORIGIN}\r\n\
         {REQUEST_HEADER}: 1\r\nContent-Type: application/json\r\nCookie: {cookie}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("answered");
    answer
}

/// The cookie of the session that the link in `printed` opens.
fn open(printed: &str) -> String {
    let token = printed
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{ORIGIN}/shadow#")))
        .expect("a link on a line of its own");
    let body = format!("{{\"token\":\"{token}\"}}");
    let answer = post("/shadow/session", "", &body);
    assert!(answer.starts_with("HTTP/1.1 204 "), "{answer}");
    let again = post("/shadow/session", "", &body);
    assert!(again.starts_with("HTTP/1.1 403 "), "{again}");
    let cookie = answer
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "));
    let cookie = cookie.and_then(|cookie| cookie.split(';').next());
    cookie.expect("a cookie").to_owned()
}

/// What a click was answered for is there after a loss of power; the session is
/// in no file.
#[test]
fn a_label_outlives_the_process_and_its_session_does_not() {
    let address = ADDRESS_OF_ADMIN.parse().expect("an address");
    let (site, id) = site_with_a_message(address);
    let mut server = start_child(&site, BREAKABLE, None);
    server.wait_ready();
    let printed = site.administer(&["shadow", "label"]);
    let tunnel = format!(
        "ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 \
         -L 127.0.0.1:8725:127.0.0.1:325 <user>@{MAIL_HOST}"
    );
    assert!(printed.contains(&tunnel), "{printed}");
    // There is no certificate here.
    assert!(printed.starts_with("warning: "), "{printed}");
    let cookie = open(&printed);

    let label = format!("{{\"labels\":[{{\"message\":\"{id}\",\"label\":\"spam\"}}]}}");
    let answer = post("/shadow/labels", &cookie, &label);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    server.signal(Signal::KILL);
    let (_, log) = server.wait_exit();
    let token = printed.rsplit('#').next().expect("a token").trim();
    let (_, secret) = cookie.split_once('=').expect("a cookie");
    assert!(!log.contains(token) && !log.contains(secret), "{log}");

    let mut server = start_child(&site, BREAKABLE, None);
    server.wait_ready();
    let answer = post("/shadow/next", &cookie, "{}");
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    let report = site.administer(&["shadow", "report"]);
    let expected = "The one message that would have reached the Inbox is labelled. 1 was spam.";
    assert!(report.contains(expected), "{report}");
    server.stop();
}

/// Any user of the host can take the port, and would be sent the token. The server
/// starts all the same, gives no link, and takes the port once it is free.
#[test]
fn somebody_else_has_the_port_of_the_view() {
    let somebody = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = somebody.local_addr().expect("an address");
    let (site, _) = site_with_a_message(address);
    let mut server = start_child(&site, BREAKABLE, None);
    server.wait_ready();
    let refused = site.administer_refused(&["shadow", "label"]);
    assert!(refused.contains("is not open"), "{refused}");
    drop(somebody);
    let is_taken = (0..600).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok()
    });
    assert!(is_taken, "the server does not take it");
    let printed = site.administer(&["shadow", "label"]);
    assert!(printed.contains(&format!("http://{address}/shadow#")));
    // Whoever had it may have left something in a browser.
    let warning = format!("any user of this host can take port {}", address.port());
    assert!(printed.contains(&warning), "{printed}");
    server.stop();
}

/// An origin alone serves nothing.
#[test]
fn the_command_says_what_the_link_needs() {
    let site = Site::new();
    site.configure("admin_origin = \"https://admin.example.com\"\n");
    site.hand_over();
    let mut server = site.serve();
    server.wait_ready();
    let refused = site.administer_refused(&["shadow", "label"]);
    assert!(refused.contains("protocol `admin`"), "{refused}");
    let report = site.administer(&["shadow", "report"]);
    assert_eq!(report, "there is no sample, and no Shadow mode ended\n");
    server.stop();
}

/// Not a test by itself: the site whose sample the browsers of
/// `tests/e2e/browser/label.mjs` label, until they say that they are done. They
/// ask it for what the command line prints, and for the proxy to be the way in.
#[test]
#[ignore = "the browsers of tests/e2e/run.sh labeling open it"]
fn the_site_of_the_labels() {
    let site = Site::new();
    let address = std::env::var(ADDRESS_VARIABLE).expect("where to listen");
    let https = format!("{address}:443").parse().expect("an address");
    let admin = ADDRESS_OF_ADMIN.parse().expect("an address");
    let configure = |more: &str| {
        site.write_config(&format!(
            "data_directory = \"{}\"\nhost_name = \"{WEB_HOST}\"\n{more}{}{}",
            site.data().display(),
            listener("https", https),
            listener("admin", admin)
        ));
    };
    configure("");
    let authority = Authority::of(&site);
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let names = [WEB_HOST, CONTENT_HOST];
        authority.store_one(&store, None, &names).await;
        sample::make(&store, SystemClock.now_unix_ms()).await;
        store.close().await.expect("closed");
    });
    site.hand_over();
    let mut server = site.serve();
    server.wait_ready();
    let mut server = Some(server);
    answer_until_done(&address, |path| match path {
        "link" => site.administer(&["shadow", "label"]),
        "report" => site.administer(&["shadow", "report"]),
        "behind-a-proxy" => {
            server.take().expect("it runs").stop();
            configure(&format!("admin_origin = \"https://{ADMIN_HOST}:8443\"\n"));
            site.hand_over();
            let mut next = site.serve();
            next.wait_ready();
            server = Some(next);
            String::new()
        }
        _ => String::new(),
    });
    server.take().expect("it runs").stop();
}
