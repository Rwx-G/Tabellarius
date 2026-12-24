//! Signing in on ports 993 and 143 of a server that runs as a process, with
//! accounts its commands created and activated.

use tabellarius_tls::ClientStream;
use tabellarius_types::limits::SIGN_IN_BURST_MIN;
use tokio::io::AsyncBufReadExt;

use super::*;

#[path = "imap/limits.rs"]
mod limits;
mod memory;
mod stop;

const PASSWORD: &str = "the first passphrase";
const WRONG: &str = "a passphrase of nobody";
/// The sign-ins sent at once, whose hashes outlast what a test does meanwhile.
const AT_ONCE: usize = 16;

/// A site whose server has a certificate and both listeners.
struct Stage {
    site: Site,
    authority: Authority,
    imaps: SocketAddr,
    imap: SocketAddr,
}

impl Stage {
    /// Its account can sign in with [`PASSWORD`].
    fn new() -> (Self, Server) {
        let (stage, server) = Self::without_accounts();
        stage.site.administer(&["domain", "add", DOMAIN]);
        activated_account(&stage.site, USER);
        (stage, server)
    }

    fn without_accounts() -> (Self, Server) {
        let site = Site::new();
        let (imaps, imap) = (free_address(), free_address());
        let authority = Authority::of(&site);
        let stage = Self {
            site,
            authority,
            imaps,
            imap,
        };
        let Self {
            site, authority, ..
        } = &stage;
        site.configure(&stage.listeners());
        current_thread().block_on(async {
            let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
            authority.store_one(&store, None, &[MAIL_HOST]).await;
            store.close().await.expect("closed");
        });
        site.hand_over();
        let mut server = site.serve();
        server.wait_ready();
        (stage, server)
    }

    /// What its bootstrap file says of them.
    fn listeners(&self) -> String {
        listener("imaps", self.imaps) + &listener("imap", self.imap)
    }

    /// A client of port 993, once it was greeted.
    async fn client(&self) -> Client {
        let mut client = self.encrypt(plain(self.imaps)).await;
        assert!(client.line().await.starts_with("* OK [CAPABILITY "));
        client
    }

    /// A client of port 143, once it is encrypted.
    async fn client_of_starttls(&self) -> Client {
        let mut stream = tokio::io::BufReader::new(plain(self.imap));
        let mut line = String::new();
        stream.read_line(&mut line).await.expect("greeted");
        assert!(line.contains(" STARTTLS "), "{line}");
        stream.write_all(b"a STARTTLS\r\n").await.expect("sent");
        line.clear();
        stream.read_line(&mut line).await.expect("answered");
        assert!(line.starts_with("a OK "), "{line}");
        self.encrypt(stream.into_inner()).await
    }

    async fn encrypt(&self, stream: tokio::net::TcpStream) -> Client {
        let anchors = TrustAnchors::read(&self.authority.anchors)
            .await
            .expect("anchors");
        let stream = ClientTls::new(Arc::new(PolicyText::default), Arc::new(SystemClock))
            .connect(&anchors, MAIL_HOST, stream)
            .await
            .expect("encrypted");
        Client(tokio::io::BufReader::new(stream))
    }

    /// [`AT_ONCE`] clients whose sign-in with `password` the server has read.
    async fn signing_in(&self, password: &str) -> Vec<Client> {
        let mut clients = Vec::new();
        for _ in 0..AT_ONCE {
            clients.push(self.client().await);
        }
        let sent = format!("a NOOP\r\nb LOGIN {USER} \"{password}\"\r\n");
        for client in &mut clients {
            client.send(&sent).await;
        }
        for client in &mut clients {
            // It came with the sign-in, which is asked for next.
            assert_eq!(client.line().await, "a OK Done\r\n");
        }
        clients
    }
}

/// Creates the account `address`, which can then sign in with [`PASSWORD`].
fn activated_account(site: &Site, address: &str) {
    let created = site.administer(&["account", "create", address]);
    let input = format!("{}\n{PASSWORD}\n", printed_link(&created));
    assert!(activate(site, &input).status.success());
}

/// Every account of the reference load.
fn reference_accounts(site: &Site) -> Vec<String> {
    site.administer(&["domain", "add", DOMAIN]);
    let accounts = (1..=REFERENCE_ACCOUNTS).map(|number| {
        let address = format!("user{number:02}@{DOMAIN}");
        activated_account(site, &address);
        address
    });
    accounts.collect()
}

fn plain(address: SocketAddr) -> tokio::net::TcpStream {
    let stream = dial(address);
    stream.set_nonblocking(true).expect("set");
    tokio::net::TcpStream::from_std(stream).expect("a stream")
}

struct Client(tokio::io::BufReader<ClientStream<tokio::net::TcpStream>>);

impl Client {
    async fn send(&mut self, text: &str) {
        let stream = self.0.get_mut();
        stream.write_all(text.as_bytes()).await.expect("sent");
        stream.flush().await.expect("sent");
    }

    /// The next line; nothing once the server closed.
    async fn line(&mut self) -> String {
        let mut line = String::new();
        let read = timeout(harness::PATIENCE, self.0.read_line(&mut line)).await;
        read.expect("in time").expect("read");
        line
    }

    async fn sign_in(&mut self, password: &str) -> String {
        self.send(&format!("s LOGIN {USER} \"{password}\"\r\n"))
            .await;
        self.line().await
    }

    async fn assert_goes_on(&mut self) {
        self.send("n NOOP\r\n").await;
        assert_eq!(self.line().await, "n OK Done\r\n");
    }

    async fn assert_signed_out(&mut self) {
        let told = "* BYE This sign-in was taken back\r\n";
        assert_eq!(self.line().await, told);
        assert_eq!(self.line().await, "", "closed");
    }
}

/// Each success and the count of the failures the journal of `site` has.
fn journal(site: &Site) -> String {
    stored(
        site,
        "SELECT format('%d signed in, %d failed',
                       coalesce(sum(count) FILTER (WHERE succeeded), 0),
                       coalesce(sum(count) FILTER (WHERE NOT succeeded), 0))
         FROM auth_sign_ins WHERE protocol = 'imap'",
    )
}

#[test]
fn an_account_signs_in_on_both_ports_with_the_password_its_holder_chose() {
    let (stage, server) = Stage::new();
    current_thread().block_on(async {
        for mut client in [stage.client().await, stage.client_of_starttls().await] {
            let answer = client.sign_in(WRONG).await;
            assert_eq!(answer, "s NO [AUTHENTICATIONFAILED] Sign-in failed\r\n");
            let answer = client.sign_in(PASSWORD).await;
            assert!(answer.starts_with("s OK [CAPABILITY "), "{answer}");
            client.send("a STATUS INBOX (MESSAGES)\r\n").await;
            assert_eq!(client.line().await, "* STATUS INBOX (MESSAGES 0)\r\n");
            assert_eq!(client.line().await, "a OK Done\r\n");
        }
        // A stolen password is taken back.
        let revoke = ["account", "reset-password", USER, "--revoke-password"];
        stage.site.administer(&revoke);
        let answer = stage.client().await.sign_in(PASSWORD).await;
        assert_eq!(answer, "s NO [AUTHENTICATIONFAILED] Sign-in failed\r\n");
    });
    let log = server.stop();
    assert!(!log.contains("listener refused"), "{log}");
    for secret in [PASSWORD, WRONG, "passphrase"] {
        assert!(!log.contains(secret), "{log}");
    }
    assert_eq!(journal(&stage.site), "2 signed in, 3 failed");
}

/// A session ends with what it was opened with, whatever command takes it
/// back, and no other session does.
#[test]
fn a_session_ends_when_its_sign_in_is_taken_back() {
    let (stage, server) = Stage::new();
    let site = &stage.site;
    let (phone_id, phone) = create_app_password(site, "Pixel", "imap");
    let (_, tablet) = create_app_password(site, "Tablet", "imap");
    let (_, calendar) = create_app_password(site, "Calendar", "dav");
    let another = "the second passphrase";
    current_thread().block_on(async {
        let open = async |password: &str| {
            let mut client = stage.client().await;
            let answer = client.sign_in(password).await;
            assert!(answer.starts_with("s OK "), "{answer}");
            client
        };
        let account = |change: &[&str]| site.administer(&[&["account"], change].concat());
        let set = |issued: &str, password: &str| {
            let input = format!("{}\n{password}\n", printed_link(issued));
            assert!(activate(site, &input).status.success());
        };
        let refused = "s NO [AUTHENTICATIONFAILED] Sign-in failed\r\n";
        let answer = stage.client().await.sign_in(&calendar).await;
        assert_eq!(answer, refused, "it is not for IMAP");

        let mut on_phone = [open(&phone).await, stage.client_of_starttls().await];
        assert!(on_phone[1].sign_in(&phone).await.starts_with("s OK "));
        let mut on_tablet = open(&tablet).await;
        let mut by_password = open(PASSWORD).await;
        // It is in the middle of a command.
        on_phone[0].send("a ID (\"name\"").await;
        account(&["app-password", "revoke", USER, &phone_id]);
        for client in &mut on_phone {
            client.assert_signed_out().await;
        }
        assert_eq!(stage.client().await.sign_in(&phone).await, refused);
        on_tablet.assert_goes_on().await;
        by_password.assert_goes_on().await;

        let revoked = account(&["reset-password", USER, "--revoke-password"]);
        by_password.assert_signed_out().await;
        on_tablet.assert_goes_on().await;

        set(&revoked, PASSWORD);
        let mut by_password = open(PASSWORD).await;
        let reset = account(&["reset-password", USER]);
        by_password.assert_goes_on().await;
        set(&reset, another);
        by_password.assert_signed_out().await;
        on_tablet.assert_goes_on().await;

        for (stop, start) in [("suspend", "resume"), ("delete", "undelete")] {
            let mut both = [open(&tablet).await, open(another).await];
            account(&[stop, USER]);
            for client in &mut both {
                client.assert_signed_out().await;
            }
            account(&[start, USER]);
        }
        on_tablet.assert_signed_out().await;
    });
    let log = server.stop();
    for secret in [&phone, &tablet, &calendar] {
        assert!(!log.contains(secret.as_str()), "a secret is in the log");
    }
}

/// Each is answered before it is told goodbye, and in the journal.
#[test]
fn a_stop_answers_the_sign_ins_under_way() {
    let (stage, server) = Stage::new();
    let longest = format!("{}s", DRAIN_DEADLINE_MAX.as_secs());
    let set = ["config", "set", "server.drain_deadline", &longest];
    stage.site.administer(&set);
    current_thread().block_on(async {
        let clients = stage.signing_in(PASSWORD).await;
        server.signal(Signal::TERM);
        for mut client in clients {
            let answer = client.line().await;
            assert!(answer.starts_with("b OK "), "{answer}");
            assert_eq!(client.line().await, "* BYE The server is stopping\r\n");
        }
    });
    let (status, log) = server.wait_exit();
    assert_eq!(status.code(), Some(0), "{log}");
    let expected = format!("{AT_ONCE} signed in, 0 failed");
    assert_eq!(journal(&stage.site), expected);
}

/// Whoever leaves before the answer has made its attempt all the same, and
/// keeps nobody from signing in.
#[test]
fn a_client_that_leaves_during_its_sign_in_is_counted() {
    let (stage, server) = Stage::new();
    current_thread().block_on(async {
        drop(stage.signing_in(WRONG).await);
        let answer = stage.client().await.sign_in(PASSWORD).await;
        assert!(answer.starts_with("s OK "), "{answer}");
    });
    server.stop();
    let expected = format!("1 signed in, {AT_ONCE} failed");
    assert_eq!(journal(&stage.site), expected);
}

/// The settings hold without a restart, and refuse what is out of bounds.
#[test]
fn a_network_that_fails_too_often_waits_as_the_settings_say() {
    let (stage, server) = Stage::new();
    let site = &stage.site;
    let key = "auth.limits.source_burst";
    let set = |burst: u32| site.administer(&["config", "set", key, &burst.to_string()]);
    let outside = (SIGN_IN_BURST_MIN - 1).to_string();
    site.administer_refused(&["config", "set", key, &outside]);
    set(SIGN_IN_BURST_MIN);
    current_thread().block_on(async {
        for number in 0..SIGN_IN_BURST_MIN {
            let answer = stage.client().await.sign_in(&format!("no {number}")).await;
            assert!(answer.contains(" NO [AUTHENTICATIONFAILED] "), "{answer}");
        }
        let answer = stage.client().await.sign_in(PASSWORD).await;
        assert!(answer.starts_with("s NO [LIMIT] "), "{answer}");
        // One more than those that failed.
        set(SIGN_IN_BURST_MIN + 1);
        let answer = stage.client().await.sign_in(PASSWORD).await;
        assert!(answer.starts_with("s OK "), "{answer}");
    });
    server.stop();
    let failed = SIGN_IN_BURST_MIN + 1;
    let expected = format!("1 signed in, {failed} failed");
    assert_eq!(journal(&stage.site), expected);
}

/// The password may be right, so nobody is told it is wrong.
#[test]
fn a_sign_in_the_server_cannot_judge_is_not_a_failed_one() {
    let (stage, server) = Stage::new();
    server.stop();
    let site = tampered(
        &stage.site,
        "ALTER TABLE auth_passwords RENAME COLUMN hash TO lost",
    );
    site.configure(&stage.listeners());
    let stage = Stage { site, ..stage };
    let mut server = stage.site.serve();
    server.wait_ready();
    current_thread().block_on(async {
        for _ in 0..3 {
            let answer = stage.client().await.sign_in(PASSWORD).await;
            assert_eq!(answer, "s NO [UNAVAILABLE] Try again later\r\n");
        }
    });
    let log = server.stop();
    // Once: any peer can have it, again and again.
    let logged = log.matches("a sign-in cannot be judged: ").count();
    assert_eq!(logged, 1, "{log}");
    assert_eq!(journal(&stage.site), "0 signed in, 0 failed");
}
