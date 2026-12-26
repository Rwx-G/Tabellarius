//! Mail that comes through another mail server in wide use, the Postfix of
//! the end-to-end harness, and from another TLS client. The other tests are
//! their own peer.
//!
//! Each test serves port 25 at the address of the mail exchanger of a domain
//! of the harness, so they run one at a time.

use std::net::Ipv6Addr;
use std::process::{Command, Stdio};

use tabellarius_spam::shadow::Outcome;
use tabellarius_types::shadow::COPY_SUFFIX;

use super::spam::with_file;
use super::*;

#[path = "../../../../smtp/tests/support/smuggling.rs"]
mod smuggling;

use smuggling::{SMUGGLED_SENDER, SMUGGLING, smuggled};

/// Where the mail server of the harness takes mail.
const PEER: &str = "TABELLARIUS_E2E_PEER";
/// Its log, which shows its dialogues with this server.
const PEER_LOG: &str = "TABELLARIUS_E2E_PEER_LOG";

const HOST_NAME: &str = "post.test";
const RECIPIENT: &str = "user01@letters.test";
/// How long a certificate may take, as the other tests of the harness wait
/// for one.
const ISSUED_WITHIN: Duration = Duration::from_secs(90);

struct Harness {
    site: Site,
    server: Server,
    account: AccountId,
    relay: SocketAddr,
}

impl Harness {
    fn start() -> Self {
        Self::listening_at(Ipv4Addr::UNSPECIFIED.into())
    }

    fn listening_at(everywhere: IpAddr) -> Self {
        let relay = std::env::var(PEER).expect("the address of the mail server");
        let site = Site::new();
        let everywhere = |port| (everywhere, port).into();
        site.write_config(&format!(
            "data_directory = \"{}\"\nhost_name = \"{HOST_NAME}\"\n{}{}{}",
            site.data().display(),
            listener("smtp", everywhere(25)),
            listener("http", everywhere(80)),
            listener("imaps", everywhere(993)),
        ));
        let mut server = site.serve();
        server.wait_ready();
        site.administer(&["domain", "add", "letters.test"]);
        let account = printed_id(&site.administer(&["account", "create", RECIPIENT]));
        Self {
            site,
            server,
            account,
            relay: relay.parse().expect("an address"),
        }
    }

    /// Gives `data`, what follows the reply to `DATA`, to the other server.
    /// It may defer it, as any server.
    fn relay(&self, recipients: &[&str], data: &str) {
        wait_until("the mail server of the harness takes the message", || {
            let peer = Peer::connect(self.relay);
            let reply = peer.and_then(|mut peer| {
                peer.begin(recipients)?;
                peer.say(data)
            });
            reply.is_some_and(|reply| reply.starts_with("250 "))
        });
    }

    /// Relays each of `texts`, and waits until this server has as many more.
    fn relay_all(&self, texts: &[String]) {
        let before = self.ended("stored");
        for text in texts {
            self.relay(&[RECIPIENT], &on_the_wire(text));
        }
        wait_until("the messages are stored", || {
            self.ended("stored") >= before + texts.len()
        });
    }

    /// The messages the log says were `how`: stored or refused.
    fn ended(&self, how: &str) -> usize {
        self.server.log().matches(&format!("message {how}")).count()
    }

    fn get_a_certificate(&self) {
        for (name, value) in [
            ("acme.directory", "https://pebble.test:14000/dir"),
            ("acme.contact", "postmaster@post.test"),
        ] {
            self.site.administer(&["config", "set", name, value]);
        }
        let deadline = now() + ISSUED_WITHIN;
        loop {
            let certificates = self.site.administer(&["certificates", "list"]);
            if certificates.contains("certificate   ecdsa-p256, issued") {
                return;
            }
            assert!(now() < deadline, "{certificates}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Stops the server, and gives the mail of the account and of `others`.
    fn stop<const OTHERS: usize>(
        self,
        others: [AccountId; OTHERS],
    ) -> (Vec<String>, [Vec<String>; OTHERS]) {
        self.server.stop();
        let mail_of = |account| mail_in(&self.site.data(), account);
        (mail_of(self.account), others.map(mail_of))
    }
}

/// The certificate of the certification authority of the harness.
fn authority(harness: &Harness) -> PathBuf {
    let authority = harness.site.root().join("authority");
    let fetched = Command::new("curl")
        .args(["-fsS", "--max-time", "10"])
        .args(["--cacert", "/etc/ssl/certs/ca-certificates.crt"])
        .args(["https://pebble.test:15000/roots/0", "-o"])
        .arg(&authority)
        .status();
    assert!(fetched.expect("curl runs").success());
    authority
}

/// The first `count` messages of the account, as curl reads them over IMAP
/// with an App password.
fn read_with_curl(harness: &Harness, authority: &Path, count: usize) -> Vec<String> {
    let line = ["account", "app-password", "create", RECIPIENT];
    let device = ["--label", "curl", "--scope", "imap"];
    let created = harness.site.administer(&[line, device].concat());
    let secret = created.lines().last().expect("a secret");
    let read = |uid| {
        let output = Command::new("curl")
            .args(["-fsS", "--max-time", "30", "--resolve"])
            .arg(format!("{HOST_NAME}:993:127.0.0.1"))
            .arg("--cacert")
            .arg(authority)
            .args(["--user", &format!("{RECIPIENT}:{secret}")])
            .arg(format!("imaps://{HOST_NAME}/INBOX;UID={uid}"))
            .output()
            .expect("curl runs");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("text")
    };
    (1..=count).map(read).collect()
}

/// Sends `text` over TLS with the client of OpenSSL, which verifies the
/// certificate against `authority`.
fn send_with_openssl(authority: &Path, text: &str) {
    let mut client = Command::new("timeout")
        .args(["30", "openssl", "s_client", "-quiet", "-starttls", "smtp"])
        .args(["-connect", "127.0.0.1:25", "-servername", HOST_NAME])
        .args(["-verify_hostname", HOST_NAME, "-verify_return_error"])
        .arg("-CAfile")
        .arg(authority)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("openssl runs");
    let dialogue = format!(
        "EHLO openssl.example.net\r\nMAIL FROM:<{SENDER}>\r\n\
         RCPT TO:<{RECIPIENT}>\r\nDATA\r\n{}QUIT\r\n",
        on_the_wire(text)
    );
    let mut input = client.stdin.take().expect("piped");
    input.write_all(dialogue.as_bytes()).expect("sent");
    let output = client.wait_with_output().expect("ended");
    drop(input);
    let replies = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(replies.contains("\r\n250 2.0.0 Message "), "{replies}");
}

#[test]
#[ignore = "needs the mail server of the harness: sh tests/e2e/run.sh mail"]
fn mail_is_relayed_in_plaintext_then_over_tls_and_read_as_it_was_sent() {
    let harness = Harness::start();
    let dots = format!(
        "Message-ID: <1@mail.example.net>\r\nFrom: <{SENDER}>\r\nSubject: Dots\r\n\r\n.\r\n..\r\n.end\r\n"
    );
    let in_plaintext = [dots.clone(), text_of(2, 2 * LONGEST)];
    harness.relay_all(&in_plaintext);
    harness.get_a_certificate();
    let over_tls = [dots.replace("<1@", "<3@"), text_of(4, 2 * LONGEST)];
    harness.relay_all(&over_tls);
    let by_openssl = [text_of(5, 1_000)];
    let authority = authority(&harness);
    send_with_openssl(&authority, &by_openssl[0]);
    let mut read = read_with_curl(&harness, &authority, harness.ended("stored"));

    let (mut mail, []) = harness.stop([]);
    mail.sort();
    read.sort();
    assert!(read == mail, "a client reads other bytes than those stored");
    for (texts, from, transport) in [
        (&in_plaintext[..], "peer.test", " with ESMTP id "),
        (&over_tls[..], "peer.test", " with ESMTPS id "),
        (&by_openssl[..], "openssl.example.net", " with ESMTPS id "),
    ] {
        for text in texts {
            // A server that saw no answer brings its message again.
            let copies: Vec<_> = mail
                .extract_if(.., |stored| stored.ends_with(text))
                .collect();
            assert!(!copies.is_empty(), "{}", &text[..40]);
            for stored in copies {
                let trace = &stored[..stored.len() - text.len()];
                let start =
                    format!("Return-Path: <{SENDER}>\r\nAuthentication-Results: {HOST_NAME};\r\n");
                assert!(trace.starts_with(&start), "{trace}");
                let received = format!("\r\nReceived: from {from} ([");
                assert!(trace.contains(&received), "{trace}");
                assert!(trace.contains(transport), "{trace}");
                assert_eq!(trace.contains(" tls TLS_"), transport.contains("ESMTPS"));
            }
        }
    }
    assert!(mail.is_empty(), "{} that nobody sent", mail.len());
}

/// The other server passes on the stray line ends that this one has to
/// refuse, and hides the others.
#[test]
#[ignore = "needs the mail server of the harness: sh tests/e2e/run.sh mail"]
fn no_second_message_is_smuggled_in_directly_or_through_another_server() {
    const SMUGGLED_TO: &str = "user02@letters.test";
    let harness = Harness::start();
    let fooled = printed_id(&harness.site.administer(&["account", "create", SMUGGLED_TO]));
    let own = (Ipv4Addr::LOCALHOST, 25).into();
    for end in SMUGGLING {
        let mut peer = Peer::connect(own).expect("connected");
        peer.begin(&[RECIPIENT]).expect("begun");
        let reply = peer.say(&smuggled(end, SMUGGLED_TO)).expect("told");
        assert!(reply.starts_with("554 5.6.0 "), "{end:?}: {reply}");
        assert_eq!(peer.reply(), None, "{end:?}: closed");
    }
    assert_eq!(harness.ended("stored"), 0);

    // The end that every server knows is in some: for the other server, what
    // follows it is another message.
    let hidden = SMUGGLING.iter().filter(|end| !end.contains("\r\n.\r\n"));
    let mut relayed = 0;
    for end in hidden {
        harness.relay(&[RECIPIENT], &smuggled(end, SMUGGLED_TO));
        relayed += 1;
    }
    let through_it = || harness.ended("refused") - SMUGGLING.len();
    wait_until("the messages are stored or refused", || {
        harness.ended("stored") + through_it() >= relayed
    });
    assert!(harness.ended("stored") > 0, "nothing was hidden");
    assert!(through_it() > 0, "nothing was passed on");

    let (mail, [smuggled]) = harness.stop([fooled]);
    for stored in &mail {
        assert!(
            stored.starts_with(&format!("Return-Path: <{SENDER}>\r\n")),
            "{stored}"
        );
        assert!(!stored.contains(&format!("\r\nReturn-Path: <{SMUGGLED_SENDER}>")));
    }
    assert_eq!(smuggled, Vec::<String>::new());
}

/// What the other server sent to this one and was answered since its log was
/// `from` long, once it said goodbye and heard what became of its message: `>` and
/// `<` begin the lines.
fn dialogue_since(from: usize) -> Vec<String> {
    let path = std::env::var(PEER_LOG).expect("the log of the mail server");
    let mut dialogue = Vec::new();
    wait_until("the mail server of the harness ends its session", || {
        let log = std::fs::read(&path).expect("read");
        let log = String::from_utf8_lossy(&log[from..]);
        dialogue = log
            .lines()
            .filter_map(|line| {
                let (_, said) = line.split_once("postfix/smtp[")?.1.split_once("]: ")?;
                let (direction, rest) = said.split_at_checked(2)?;
                let (_, text) = rest.strip_prefix(HOST_NAME)?.split_once(": ")?;
                matches!(direction, "> " | "< ").then(|| format!("{direction}{text}"))
            })
            .collect();
        // It may say goodbye before the reply to the message has come.
        let mut after_the_message = dialogue.iter().skip_while(|line| *line != "> .");
        dialogue.iter().any(|line| line == "> QUIT")
            && after_the_message.any(|line| line.starts_with("< "))
    });
    dialogue
}

fn length_of_the_log() -> usize {
    let path = std::env::var(PEER_LOG).expect("the log of the mail server");
    std::fs::read(path).expect("read").len()
}

/// The setting decides who is believed, and the other server says what it
/// knows to whoever offers to hear it.
#[test]
#[ignore = "needs the mail server of the harness: sh tests/e2e/run.sh mail"]
fn another_server_names_its_client_while_it_is_a_trusted_relay() {
    let harness = Harness::start();
    let relay = harness.relay.ip().to_string();
    let client = Peer::connect(harness.relay).expect("connected");
    let client = client.0.get_ref().local_addr().expect("connected").ip();
    let mut texts = Vec::new();
    for (number, relays) in [(1, &*relay), (2, "")] {
        harness
            .site
            .administer(&["config", "set", TRUSTED_RELAYS, relays]);
        let from = length_of_the_log();
        texts.push(text_of(number, 1_000));
        harness.relay_all(&texts[texts.len() - 1..]);
        let dialogue = dialogue_since(from);
        let said: Vec<_> = dialogue
            .iter()
            .filter_map(|line| line.strip_prefix("> XFORWARD "))
            .collect();
        let is_offered = dialogue
            .iter()
            .any(|line| line.starts_with("< 250-XFORWARD "));
        assert_eq!(is_offered, !relays.is_empty(), "{dialogue:#?}");
        assert_eq!(!said.is_empty(), !relays.is_empty(), "{dialogue:#?}");
        if !relays.is_empty() {
            let said = format!(" {} ", said.join(" "));
            for attribute in [
                format!(" ADDR={client} "),
                " HELO=client.example.net ".into(),
            ] {
                assert!(said.contains(&attribute), "{said}");
            }
        }
        let is_refused = |line: &&String| line.starts_with("< 4") || line.starts_with("< 5");
        assert_eq!(dialogue.iter().find(is_refused), None);
    }
    harness.server.stop();
    let found = found_in(&harness.site.data(), &[harness.account]);
    let of_the_client = (client.to_string(), "client.example.net");
    let of_the_relay = (relay, "peer.test");
    for (text, (address, helo)) in texts.iter().zip([of_the_client, of_the_relay]) {
        // A server that saw no answer brings its message again.
        let copies = found.messages[0].iter();
        let copies: Vec<_> = copies
            .filter(|(_, stored)| stored.ends_with(text))
            .collect();
        assert!(!copies.is_empty(), "{address}");
        for (message, stored) in copies {
            let known = message.client.address.map(|address| address.to_string());
            assert_eq!(known.as_ref(), Some(&address));
            assert_eq!(message.client.helo.as_deref(), Some(helo));
            // Whoever sent it, the relay is what connected.
            assert!(
                stored.contains("\r\nReceived: from peer.test (["),
                "{stored}"
            );
        }
    }
}

/// The other server gives a message once, with all of its recipients. One that
/// saw no answer brings it again, so an account may have several copies: that
/// the server makes one for each `250` is in the loops of kills.
#[test]
#[ignore = "needs the mail server of the harness: sh tests/e2e/run.sh mail"]
fn a_message_relayed_for_several_accounts_is_in_each_of_them() {
    const OTHERS: [&str; 2] = ["user02@letters.test", "user03@letters.test"];
    const TEAM: &str = "team@letters.test";
    let harness = Harness::start();
    let others =
        OTHERS.map(|address| printed_id(&harness.site.administer(&["account", "create", address])));
    let alias = [&["alias", "create", TEAM], &OTHERS[..]].concat();
    harness.site.administer(&alias);
    let to_two = text_of(1, 1_000);
    // One that waits in a file.
    let to_the_alias = text_of(2, 2 * LONGEST);
    harness.relay(&[RECIPIENT, OTHERS[0]], &on_the_wire(&to_two));
    harness.relay(&[TEAM], &on_the_wire(&to_the_alias));
    let done = || harness.server.log().matches("inbound record done").count();
    wait_until("each account has its copy", || done() >= 2);

    let (mail, [second, third]) = harness.stop(others);
    for (mail, expected) in [
        (mail, vec![&to_two]),
        (second, vec![&to_two, &to_the_alias]),
        (third, vec![&to_the_alias]),
    ] {
        for text in &expected {
            assert!(mail.iter().any(|stored| stored.ends_with(*text)));
        }
        for stored in &mail {
            assert!(expected.iter().any(|text| stored.ends_with(*text)));
        }
    }
}

/// A forged sender may ask for a report, and gets none, whether its message is
/// stored, put aside or refused as the domain of its author asks: the mail
/// server of the sender sees no connection but the one of the test, which
/// shows that it would have seen another.
#[test]
#[ignore = "needs the mail server of the harness: sh tests/e2e/run.sh mail"]
fn nobody_is_written_to_about_a_message_with_a_forged_sender() {
    const FORGED: &str = "MAIL FROM:<forged@peer.test> RET=FULL\r\n";
    let harness = Harness::start();
    let from = length_of_the_log();
    let own = (Ipv4Addr::LOCALHOST, 25).into();
    let of = |number, domain: &str| {
        let author = format!("<ann@{domain}>");
        text_of(number, 1_000).replacen(&format!("<{SENDER}>"), &author, 1)
    };
    let recipient = format!("RCPT TO:<{RECIPIENT}> NOTIFY=SUCCESS,FAILURE\r\n");
    let mut peer = Peer::connect(own).expect("connected");
    let greeted = peer.say("EHLO client.example.net\r\n").expect("told");
    assert!(greeted.starts_with("250 "), "{greeted}");
    let mut refuses = |text: &str| {
        for (said, code) in [
            (FORGED, "250 "),
            (&*recipient, "250 "),
            ("DATA\r\n", "354 "),
        ] {
            let reply = peer.say(said).expect("told");
            assert!(reply.starts_with(code), "{said}: {reply}");
        }
        let reply = peer.say(&on_the_wire(text)).expect("told");
        reply.starts_with("550 5.7.1 ")
    };
    assert!(refuses(&of(2, "refuses.test")));
    assert!(!refuses(&of(3, "sets-aside.test")));
    let text = text_of(1, 1_000);
    for (said, code) in [
        (FORGED, "250 "),
        (
            "RCPT TO:<nobody@letters.test> NOTIFY=FAILURE\r\n",
            "550 5.1.1 ",
        ),
        (&recipient, "250 "),
        ("DATA\r\n", "354 "),
        (&on_the_wire(&text), "250 "),
    ] {
        let reply = peer.say(said).expect("told");
        assert!(reply.starts_with(code), "{said}: {reply}");
    }
    wait_until("the messages are stored", || harness.ended("stored") == 2);
    let explained = |number: u64| {
        let id = format!("<{number}@mail.example.net>");
        harness
            .site
            .administer(&["spam", "explain", RECIPIENT, "--message-id", &id])
    };
    for (number, mailbox) in [(1, "Inbox"), (3, "Junk")] {
        let explained = explained(number);
        let place = format!("    in             {mailbox}, UID 1\n");
        assert!(explained.contains(&place), "{explained}");
    }
    let log = &["spam", "rejections", "--reason", "dmarc-reject"];
    wait_until("the refusal is in the log", || {
        harness.site.administer(log).contains("forged@peer.test")
    });
    // The same as copies of the Shadow mode, of every outcome.
    for key in [TRUSTED_RELAYS, "spam.shadow.source"] {
        let source = ["config", "set", key, "127.0.0.1"];
        harness.site.administer(&source);
    }
    let mut live = Peer::connect(own).expect("connected");
    let copy = format!("RCPT TO:<{RECIPIENT}{COPY_SUFFIX}> NOTIFY=SUCCESS,FAILURE\r\n");
    for domain in ["refuses.test", "sets-aside.test", "example.invalid"] {
        for (said, code) in [
            (
                "XFORWARD ADDR=192.0.2.9 HELO=client.example.net\r\n",
                "250 ",
            ),
            (FORGED, "250 "),
            (&*copy, "250 "),
            ("DATA\r\n", "354 "),
            (&on_the_wire(&of(4, domain)), "250 "),
        ] {
            let reply = live.say(said).expect("told");
            assert!(reply.starts_with(code), "{said}: {reply}");
        }
    }
    let status = harness.site.administer(&["shadow", "status"]);
    for outcome in Outcome::ALL {
        let expected = format!("1   verdict {}", outcome.name());
        assert!(status.contains(&expected), "{status}");
    }
    // A server that writes to its peers has begun by then.
    std::thread::sleep(Duration::from_secs(5));
    let control = Peer::connect(harness.relay).expect("connected");
    let address = control.0.get_ref().local_addr().expect("connected").ip();
    let connections = || {
        let path = std::env::var(PEER_LOG).expect("the log of the mail server");
        let log = std::fs::read(path).expect("read");
        let log = String::from_utf8_lossy(&log[from..]).into_owned();
        let of_this_host = format!("[{address}]");
        let is_one =
            |line: &&str| line.contains(": connect from ") && line.ends_with(&of_this_host);
        log.lines().filter(is_one).count()
    };
    wait_until("the mail server of the harness logs a connection", || {
        connections() > 0
    });
    assert_eq!(connections(), 1);
    drop(control);
    let (mail, []) = harness.stop([]);
    assert_eq!(mail.len(), 2);
}

/// Clients of the Internet, as far as the server can tell: a host that connects to
/// an address of its own comes from it. The one whose name leads back, for a domain
/// that says so, brings the code of a sign-up at once.
#[test]
#[ignore = "needs the mail server of the harness: sh tests/e2e/run.sh mail"]
fn a_client_of_the_internet_is_taken_told_to_come_back_or_refused() {
    let harness = Harness::listening_at(Ipv6Addr::UNSPECIFIED.into());
    let from = |network| SocketAddr::from(([0x2002, 0xc000, 0x200, network, 0, 0, 0, 0x81], 25));
    let [named, nameless, listed] = [1, 2, 3].map(from);
    wait_until("the list is in use", || {
        let test = ["reputation", "test", "spamhaus-zen"];
        harness.site.administer(&test).contains("IPv6: in use")
    });
    let begin = |at, sender: &str| {
        let mut peer = Peer::connect(at).expect("greeted");
        let said = peer.say(&format!("MAIL FROM:<{sender}>\r\n"));
        assert!(said.expect("told").starts_with("250 "));
        let reply = peer.say(&format!("RCPT TO:<{RECIPIENT}>\r\n"));
        (peer, reply.expect("told"))
    };
    let send = |at, sender: &str| {
        let (mut peer, reply) = begin(at, sender);
        assert!(reply.starts_with("250 "), "{reply}");
        assert!(peer.say("DATA\r\n").expect("told").starts_with("354 "));
        let text = format!("From: <{sender}>\r\nSubject: Your code\r\n\r\n123456\r\n");
        peer.say(&on_the_wire(&text)).expect("told")
    };
    let reply = send(named, "signup@codes.test");
    assert!(reply.starts_with("250 "), "{reply}");
    let reply = send(nameless, "signup@codes.test");
    assert!(reply.starts_with("451 4.7.1 "), "{reply}");
    let (peer, reply) = begin(listed, "signup@codes.test");
    assert!(reply.starts_with("550 5.7.1 "), "{reply}");
    assert!(reply.contains("spamhaus-zen"), "{reply}");
    drop(peer);
    let log = &["spam", "rejections", "--reason", "high-confidence-listing"];
    wait_until("the refusal is in the log", || {
        harness.site.administer(log).contains("signup@codes.test")
    });
    let (mail, []) = harness.stop([]);
    let [stored] = &mail[..] else {
        panic!("{} messages", mail.len());
    };
    assert!(stored.ends_with("\r\n123456\r\n"), "{stored}");
}

/// The user of the other server reads what it says in its notice of failure.
#[test]
#[ignore = "needs the mail server of the harness: sh tests/e2e/run.sh mail"]
fn another_server_hears_which_file_is_not_taken() {
    let harness = Harness::start();
    let from = length_of_the_log();
    let text = with_file(1, "Payroll.xlsm", "Some text");
    harness.relay(&[RECIPIENT], &on_the_wire(&text));
    let dialogue = dialogue_since(from);
    let reply = "< 550 5.7.1 An attachment is of a kind not taken here: a document with macros \
                 (.xlsm), attached";
    assert!(dialogue.iter().any(|line| line == reply), "{dialogue:#?}");
    let set = ["config", "set", "spam.macros", "score"];
    harness.site.administer(&set);
    harness.relay_all(&[text]);
    let place = ["--mailbox", "Junk", "--uid", "1"];
    let command = [&["spam", "explain", RECIPIENT][..], &place].concat();
    let explained = harness.site.administer(&command);
    let found = "files: macros (a document with macros (.xlsm), attached)";
    assert!(explained.contains(found), "{explained}");
    let (mail, []) = harness.stop([]);
    assert_eq!(mail.len(), 1);
}
