//! Mail that an application submits on ports 465 and 587 of a server that runs
//! as a process, with a Sending identity its commands created.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tabellarius_tls::ClientStream;
use tabellarius_types::limits::SENDING_RECIPIENTS_RATE_MAX;
use tabellarius_types::sending::SendingIdentityType;
use tokio::io::AsyncBufReadExt;

use super::inbound::mail_in;
use super::*;

pub(super) const SHOP: &str = "shop";
/// What it may send as.
pub(super) const SENDER: &str = "shop@example.org";
/// The name its host gives itself, for nobody else to read.
const HELLO: &str = "app01.internal.example.org";
/// How long the answer to a message may take, whatever else the server does.
const ANSWERED_WITHIN: Duration = Duration::from_secs(1);
/// See [`judged`].
const LATE_ONE_IN: usize = 20;

/// The listeners of submission of a server, and the certification authority
/// its clients trust.
pub(super) struct Desk {
    anchors: PathBuf,
    submissions: SocketAddr,
    submission: SocketAddr,
}

impl Desk {
    /// Gives the server of `site`, which does not run, both listeners, those of
    /// `more`, and a certificate.
    pub(super) fn open(site: &Site, more: &str) -> Self {
        let authority = Authority::of(site);
        let desk = Self::beside(site, more, &authority);
        current_thread().block_on(async {
            let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
            authority.store_one(&store, None, &[MAIL_HOST]).await;
            store.close().await.expect("closed");
        });
        site.hand_over();
        desk
    }

    /// The same for a server that has a certificate of `authority`.
    pub(super) fn beside(site: &Site, more: &str, authority: &Authority) -> Self {
        let desk = Self {
            anchors: authority.anchors.clone(),
            submissions: free_address(),
            submission: free_address(),
        };
        let listeners = [
            ("submissions", desk.submissions),
            ("submission", desk.submission),
        ];
        let listeners = listeners.map(|(protocol, address)| listener(protocol, address));
        site.configure(&(more.to_owned() + &listeners.concat()));
        desk
    }

    /// A client of port 465 that has said `EHLO`; none when the server does not
    /// take it.
    async fn dial(&self) -> Option<Application> {
        let stream = connected(self.submissions)?;
        let mut client = self.encrypt(stream).await?;
        client
            .reply()
            .await
            .filter(|greeting| greeting.starts_with("220 "))?;
        client.say(&format!("EHLO {HELLO}\r\n")).await?;
        Some(client)
    }

    /// The same of port 587.
    pub(super) async fn dial_starttls(&self) -> Option<Application> {
        let mut stream = tokio::io::BufReader::new(connected(self.submission)?);
        stream
            .write_all(format!("EHLO {HELLO}\r\nSTARTTLS\r\n").as_bytes())
            .await
            .ok()?;
        for code in ["220 ", "250 ", "220 "] {
            let reply = reply_of(&mut stream).await?;
            assert!(reply.starts_with(code), "{reply}");
        }
        let mut client = self.encrypt(stream.into_inner()).await?;
        client.say(&format!("EHLO {HELLO}\r\n")).await?;
        Some(client)
    }

    async fn encrypt(&self, stream: tokio::net::TcpStream) -> Option<Application> {
        let anchors = TrustAnchors::read(&self.anchors).await.expect("anchors");
        let stream = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock))
            .connect(&anchors, MAIL_HOST, stream)
            .await;
        Some(Application(tokio::io::BufReader::new(stream.ok()?)))
    }

    /// A client of port 465 signed in with `secret`.
    pub(super) async fn sign_in(&self, secret: &str) -> Option<Application> {
        let mut client = self.dial().await?;
        let answer = client.sign_in(SHOP, secret).await?;
        assert!(answer.starts_with("235 "), "{answer}");
        Some(client)
    }

    /// Has an application submit a message to `recipient` once a second until
    /// `is_over`, and gives how long the answer to each took, from the end of
    /// the message on; none for one that was put off.
    pub(super) async fn submit_until(
        &self,
        secret: &str,
        recipient: &str,
        is_over: &AtomicBool,
    ) -> Vec<Option<Duration>> {
        let mut client = self.sign_in(secret).await.expect("signed in");
        let mut ticks = tokio::time::interval(Duration::from_secs(1));
        let mut took = Vec::new();
        while !is_over.load(Ordering::Relaxed) {
            ticks.tick().await;
            if client.begin(&[recipient]).await.is_none() {
                took.push(None);
                let reset = client.say("RSET\r\n").await.expect("an answer");
                assert!(reset.starts_with("250 "), "{reset}");
                continue;
            }
            let begun = now();
            let answer = client.say(&message("An order")).await.expect("an answer");
            let (is_stored, is_put_off) = (answer.starts_with("250 "), answer.starts_with("451 "));
            assert!(is_stored || is_put_off, "{answer}");
            took.push(is_stored.then(|| now() - begun));
        }
        took
    }
}

/// Says what [`Desk::submit_until`] gave, and whether it is in time: all of it
/// but one answer in [`LATE_ONE_IN`], since a runner stops now and then for
/// reasons of its own.
pub(super) fn judged(took: &[Option<Duration>]) -> (String, bool) {
    let in_time = took
        .iter()
        .flatten()
        .filter(|took| **took < ANSWERED_WITHIN);
    let in_time = in_time.count();
    let said = format!(
        "{} submissions beside, {in_time} answered within {ANSWERED_WITHIN:?}, the slowest in {:?}",
        took.len(),
        took.iter().flatten().max()
    );
    let late = took.len() - in_time;
    (said, in_time > 0 && late * LATE_ONE_IN <= took.len())
}

/// Creates the Sending identity [`SHOP`] on the running server of `site`, as
/// free as one can be, and gives its secret.
pub(super) fn add_the_shop(site: &Site) -> String {
    add_the_shop_sending_as(site, SENDER)
}

/// The same for one that may send as `sender`.
pub(super) fn add_the_shop_sending_as(site: &Site, sender: &str) -> String {
    add_the_shop_of(site, sender, SendingIdentityType::Transactional)
}

/// The same for one of `kind`.
pub(super) fn add_the_shop_of(site: &Site, sender: &str, kind: SendingIdentityType) -> String {
    let most = SENDING_RECIPIENTS_RATE_MAX.to_string();
    let line = ["sending-identity", "create", SHOP, "--type", kind.name()];
    let limits = [
        "--per-minute",
        &most,
        "--per-hour",
        &most,
        "--per-day",
        &most,
    ];
    site.administer(&[&line[..], &["--sender", sender], &limits].concat());
    create_sending_credential(site, "web01").1
}

fn connected(to: SocketAddr) -> Option<tokio::net::TcpStream> {
    let stream = TcpStream::connect_timeout(&to, harness::PATIENCE).ok()?;
    stream.set_nonblocking(true).ok()?;
    tokio::net::TcpStream::from_std(stream).ok()
}

/// The last line of the next reply; none once the connection is gone.
async fn reply_of(stream: &mut (impl AsyncBufReadExt + Unpin)) -> Option<String> {
    loop {
        let mut line = String::new();
        let read = timeout(harness::PATIENCE, stream.read_line(&mut line)).await;
        let read = read.expect("in time").ok()?;
        if read == 0 || !line.ends_with('\n') {
            return None;
        }
        if line.as_bytes().get(3) != Some(&b'-') {
            return Some(line);
        }
    }
}

/// An application that submits. What it reads is `None` once the connection is
/// gone.
pub(super) struct Application(tokio::io::BufReader<ClientStream<tokio::net::TcpStream>>);

impl Application {
    async fn reply(&mut self) -> Option<String> {
        reply_of(&mut self.0).await
    }

    pub(super) async fn say(&mut self, text: &str) -> Option<String> {
        let stream = self.0.get_mut();
        stream.write_all(text.as_bytes()).await.ok()?;
        stream.flush().await.ok()?;
        self.reply().await
    }

    pub(super) async fn sign_in(&mut self, login: &str, secret: &str) -> Option<String> {
        let credentials = STANDARD.encode(format!("\0{login}\0{secret}"));
        self.say(&format!("AUTH PLAIN {credentials}\r\n")).await
    }

    /// Comes to where the text of a message for `recipients` is waited for; none
    /// when the server puts it off too.
    pub(super) async fn begin(&mut self, recipients: &[&str]) -> Option<()> {
        let mut commands = vec![(format!("MAIL FROM:<{SENDER}>\r\n"), "250 ")];
        let named = recipients.iter();
        commands.extend(named.map(|to| (format!("RCPT TO:<{to}>\r\n"), "250 ")));
        commands.push(("DATA\r\n".to_owned(), "354 "));
        for (command, code) in commands {
            let reply = self.say(&command).await?;
            if reply.starts_with('4') {
                return None;
            }
            assert!(reply.starts_with(code), "{command}: {reply}");
        }
        Some(())
    }
}

/// A message about `subject`, with its end.
pub(super) fn message(subject: &str) -> String {
    format!(
        "From: Shop <{SENDER}>\r\nBcc: hidden@example.org\r\nSubject: {subject}\r\n\
         Authentication-Results: {MAIL_HOST}; dmarc=pass header.from=example.org\r\n\r\n\
         A text\r\n.\r\n"
    )
}

#[test]
fn an_application_submits_on_both_ports_and_its_host_is_told_to_nobody() {
    let site = Site::new();
    let desk = Desk::open(&site, "");
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let account = printed_id(&site.administer(&["account", "create", USER]));
    let secret = add_the_shop(&site);
    current_thread().block_on(async {
        let clients = [desk.dial().await, desk.dial_starttls().await];
        for (client, subject) in clients.into_iter().zip(["By TLS", "By STARTTLS"]) {
            let mut client = client.expect("a client");
            let refused = client.sign_in(SHOP, "a secret of nobody").await;
            assert!(refused.expect("an answer").starts_with("535 5.7.8 "));
            let let_in = client.sign_in(SHOP, &secret).await;
            assert!(let_in.expect("an answer").starts_with("235 2.7.0 "));
            client.begin(&[USER]).await.expect("begun");
            let stored = client.say(&message(subject)).await.expect("an answer");
            assert!(stored.starts_with("250 2.0.0 "), "{stored}");
        }
    });
    let log = server.stop();
    for private in [&secret, SENDER, USER, HELLO, "127.0.0.1", "By TLS"] {
        assert!(!log.contains(private), "{private}: {log}");
    }
    let mail = mail_in(&site.data(), account);
    assert_eq!(mail.len(), 2);
    // The copies of two messages are made in any order.
    for subject in ["By TLS", "By STARTTLS"] {
        let line = format!("\r\nSubject: {subject}\r\n");
        let text = mail.iter().find(|text| text.contains(&line));
        let text = text.expect("it was delivered");
        assert!(text.contains(" with ESMTPSA "), "{text}");
        assert!(text.contains("\r\nDate: ") && text.contains("\r\nMessage-ID: <"));
        for private in [HELLO, "127.0.0.1", "hidden@example.org", "Bcc"] {
            assert!(!text.contains(private), "{private}: {text}");
        }
        // A client shows them as what this server found.
        assert!(!text.contains("Authentication-Results"), "{text}");
    }
}

/// Or whoever makes the server stop has the limits start again.
#[test]
fn a_limit_that_is_reached_is_reached_after_a_restart_too() {
    let site = Site::new();
    let desk = Desk::open(&site, "");
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    site.administer(&["account", "create", USER]);
    let secret = add_the_shop(&site);
    let limits = ["--per-minute", "1", "--per-hour", "1", "--per-day", "1"];
    site.administer(&[&["sending-identity", "change", SHOP], &limits[..]].concat());
    let attempt = async || {
        let mut client = desk.sign_in(&secret).await.expect("signed in");
        for command in [
            format!("MAIL FROM:<{SENDER}>\r\n"),
            format!("RCPT TO:<{USER}>\r\n"),
        ] {
            let reply = client.say(&command).await.expect("a reply");
            assert!(reply.starts_with("250 "), "{reply}");
        }
        let reply = client.say("DATA\r\n").await.expect("a reply");
        if !reply.starts_with("354 ") {
            return reply;
        }
        client.say(&message("An order")).await.expect("a reply")
    };
    current_thread().block_on(async {
        let first = attempt().await;
        assert!(first.starts_with("250 "), "{first}");
        let second = attempt().await;
        assert!(second.starts_with("451 4.7.1 "), "{second}");
        assert!(second.contains("day"), "{second}");
    });
    server.stop();
    let mut server = site.serve();
    server.wait_ready();
    let third = current_thread().block_on(attempt());
    assert!(third.starts_with("451 4.7.1 "), "{third}");
    server.stop();
}

#[test]
fn a_message_submitted_at_the_signal_is_stored_and_acknowledged() {
    let site = Site::new();
    let desk = Desk::open(&site, "");
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let account = printed_id(&site.administer(&["account", "create", USER]));
    let secret = add_the_shop(&site);
    // Enough for any machine.
    site.administer(&["config", "set", DRAIN, "20s"]);
    current_thread().block_on(async {
        let mut idle = desk.sign_in(&secret).await.expect("signed in");
        let mut client = desk.sign_in(&secret).await.expect("signed in");
        client.begin(&[USER]).await.expect("begun");
        server.signal(Signal::TERM);
        let told = idle.reply().await.expect("told");
        assert!(told.starts_with("421 "), "{told}");
        let stored = client.say(&message("An order")).await.expect("an answer");
        assert!(stored.starts_with("250 "), "{stored}");
        let told = client.reply().await.expect("told");
        assert!(told.starts_with("421 "), "{told}");
    });
    let (status, log) = server.wait_exit();
    assert_eq!(status.code(), Some(0), "{log}");
    assert_eq!(mail_in(&site.data(), account).len(), 1);
}
