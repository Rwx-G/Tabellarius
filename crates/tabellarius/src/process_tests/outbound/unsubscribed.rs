//! The links of the List mail of a server that runs as a process: whoever asks by
//! one is on the list, whatever happens to the server next.

use tabellarius_identity::{ListRecipients, UnsubscribeKeys};
use tabellarius_queue::{Outbound, Unsubscribes};
use tabellarius_types::address_key::AddressKey;
use tabellarius_types::id::{SendingIdentityId, SendingRecipientId};
use tabellarius_types::sending::SendingIdentityType;
use tabellarius_types::unsubscribe::{IdHolder, UNSUBSCRIBE_PATH, UnsubscribeToken, Unsubscriber};

use super::super::submission::{self, Application, Desk};
use super::bounced::{bring, deliver_all, delivery};
use super::sent::{
    AUTHOR_DOMAIN, DKIM_LOG, VERIFIED, let_it_leave, publish_its_keys, queue_of, read, text_of,
};
use super::*;

const LIST: SendingIdentityType = SendingIdentityType::List;

/// The tokens of the copies for `recipients` of the server of `site`, which does
/// not run: they are those of its deliveries from 1, of its first identity.
fn tokens(site: &Site, recipients: &[String]) -> Vec<UnsubscribeToken> {
    let site = copy_of(site);
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::new(SystemClock)).await;
        let identities = tabellarius_identity::Identities::load(&store).await;
        let identities = Arc::new(identities.expect("loaded"));
        let (identity, _) = identities.snapshot().iter().next().expect("one");
        let keys = UnsubscribeKeys::load(&store, SystemClock.now_unix_ms()).await;
        let keys = Arc::new(keys.expect("loaded"));
        let outbound = Arc::new(Outbound::new(Arc::new(SystemClock)));
        let unsubscribes = Unsubscribes::new(identities, keys, outbound);
        let to = recipients.iter().map(|to| AddressKey::of(to));
        let to = to.collect::<Option<Vec<_>>>().expect("addresses");
        let source = tabellarius_queue::Source::Identity(identity);
        let listed = unsubscribes.recipients(&store, source, to.clone()).await;
        let ListRecipients::Of(ids) = listed.expect("read") else {
            panic!("it sends List mail");
        };
        let known = ids.into_iter().zip(&to).zip(1..);
        let tokens = known.map(|((recipient, address), number)| {
            let of = Unsubscriber {
                recipient: recipient.expect("known"),
                delivery: delivery(number),
            };
            let token = unsubscribes.token(of, source, address);
            token.expect("a key signs")
        });
        let tokens = tokens.collect();
        drop(unsubscribes);
        store.close().await.expect("closed");
        tokens
    })
}

/// The token of the next delivery after `deliveries` of the server of `site`, which
/// does not run, if its next identity sends List mail to `recipient`: that is
/// neither there yet, nor known.
fn token_to_come(site: &Site, deliveries: u64, recipient: &str) -> UnsubscribeToken {
    let site = copy_of(site);
    let next = |last| NonZeroU64::new(last + 1).expect("not zero");
    current_thread().block_on(async {
        let store = open_store(&site, test_registries(), Arc::new(SystemClock)).await;
        let keys = UnsubscribeKeys::load(&store, SystemClock.now_unix_ms()).await;
        let of = Unsubscriber {
            recipient: SendingRecipientId::from_allocated(next(deliveries)),
            delivery: delivery(deliveries + 1),
        };
        let holder = IdHolder {
            identity: SendingIdentityId::from_allocated(next(1)),
            address: &AddressKey::of(recipient).expect("an address"),
        };
        let token = keys.expect("loaded").token(of, holder);
        store.close().await.expect("closed");
        token.expect("a key signs")
    })
}

/// Who is on the list of the shop, as the command shows it.
fn listed(site: &Site) -> String {
    site.administer(&["sending-identity", "suppression", "list", submission::SHOP])
}

/// What the server at `https` answers to a request by `method` of the link of
/// `token`: its status, and the whole of it.
fn asked(
    authority: &Authority,
    https: SocketAddr,
    method: &str,
    token: &UnsubscribeToken,
) -> (u16, String) {
    let path = format!("{UNSUBSCRIBE_PATH}{token}");
    let answer = authority.asked_by(method, https, MAIL_HOST, MAIL_HOST, &path);
    let answer = answer.expect("a handshake");
    let status = answer.split(' ').nth(1).expect("a status");
    (status.parse().expect("a number"), answer)
}

/// Gives the server of `site` its certificate.
fn certify(site: &Site, authority: &Authority) {
    current_thread().block_on(async {
        let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
        authority.store_one(&store, None, &[MAIL_HOST]).await;
        store.close().await.expect("closed");
    });
    site.hand_over();
}

fn counted(server: &Server, way: &str, outcome: &str) -> bool {
    let (status, metrics) = server.request("GET", "/metrics").expect("answered");
    assert_eq!(status, 200);
    let mut counts = metrics
        .lines()
        .filter(|line| line.starts_with("tabellarius_unsubscribes_total{"));
    counts.any(|line| {
        line.contains(&format!("way=\"{way}\""))
            && line.contains(&format!("outcome=\"{outcome}\""))
            && line.ends_with(" 1")
    })
}

#[test]
fn who_was_told_that_no_more_mail_comes_is_on_the_list_after_a_kill() {
    let site = Site::new();
    let (smtp, https) = (free_address(), free_address());
    let authority = Authority::of(&site);
    let more = listener("smtp", smtp) + &listener("https", https);
    let desk = Desk::beside(&site, &more, &authority);
    certify(&site, &authority);
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", DOMAIN]);
    let sender = format!("shop@{DOMAIN}");
    let secret = submission::add_the_shop_of(&site, &sender, LIST);
    server.stop();

    let recipients = [1, 2, 3].map(|number| format!("user0{number}@elsewhere.example"));
    site.take_back();
    queue_of(&site, LIST, &recipients, |number| text_of(number, 1));
    site.take_back();
    deliver_all(&site);
    let all = tokens(&site, &recipients);
    let [first, second, third] = &all[..] else {
        panic!("three");
    };

    let later = "user04@elsewhere.example";
    let to_come = token_to_come(&site, 3, later);

    let mut server = site.serve();
    server.wait_ready();
    let (status, page) = asked(&authority, https, "GET", first);
    assert_eq!(status, 200, "{page}");
    assert!(page.contains("<form method=\"post\">"), "{page}");
    let none = listed(&site);
    assert!(none.starts_with("nothing found"), "{none}");
    let (status, page) = asked(&authority, https, "POST", first);
    assert_eq!(status, 200, "{page}");
    server.signal(Signal::KILL);
    server.wait_exit();

    let server = breakable_server(&site, None);
    let shown = listed(&site);
    assert!(shown.contains(&recipients[0]), "{shown}");
    assert!(shown.contains("unsubscribed"), "{shown}");
    assert!(!shown.contains(&recipients[1]), "{shown}");
    // By mail, from anybody and with nothing in it.
    let to = format!("{}@{DOMAIN}", second.local_part());
    assert_eq!(bring(smtp, &to, "a"), ["250", "250"]);
    let forged = UnsubscribeToken::signed(
        third.key_version(),
        Unsubscriber {
            recipient: SendingRecipientId::from_allocated(NonZeroU64::MIN),
            delivery: delivery(1),
        },
        IdHolder {
            identity: SendingIdentityId::from_allocated(NonZeroU64::MIN),
            address: &AddressKey::of(&recipients[2]).expect("an address"),
        },
        |_| [7; UnsubscribeToken::MAC_BYTES],
    );
    let to = format!("{}@{DOMAIN}", forged.local_part());
    assert_eq!(bring(smtp, &to, "a"), ["550", "554"]);
    assert_eq!(asked(&authority, https, "POST", &forged).0, 404);
    assert_eq!(asked(&authority, https, "POST", first).0, 200);
    for (way, outcome) in [
        ("mail", "unsubscribed"),
        ("mail", "forged"),
        ("link", "forged"),
        ("link", "again"),
    ] {
        assert!(counted(&server, way, outcome), "{way} {outcome}");
    }
    let shown = listed(&site);
    let there = recipients.each_ref().map(|to| shown.contains(to));
    assert_eq!(there, [true, true, false], "{shown}");

    // Released by the Administrator, and asked for once more.
    let remove = [
        "sending-identity",
        "suppression",
        "remove",
        submission::SHOP,
    ];
    site.administer(&[&remove[..], &[&recipients[0]]].concat());
    assert!(!listed(&site).contains(&recipients[0]));
    assert_eq!(asked(&authority, https, "POST", first).0, 200);
    assert!(listed(&site).contains(&recipients[0]));

    let_it_leave(&site);
    // The links know an identity made since the server started.
    assert_eq!(asked(&authority, https, "POST", &to_come).0, 404);
    let (news, line) = ("news", ["sending-identity", "create", "news"]);
    let kind = ["--type", LIST.name(), "--sender", &sender];
    site.administer(&[&line[..], &kind].concat());
    let line = ["sending-identity", "credential", "create", news];
    let created = site.administer(&[&line[..], &["--label", "web02"]].concat());
    let secret_of_news = created.lines().last().expect("the secret");
    current_thread().block_on(async {
        let mut client = desk.dial_starttls().await.expect("a client");
        let signed_in = client.sign_in(news, secret_of_news).await;
        let signed_in = signed_in.expect("an answer");
        assert!(signed_in.starts_with("235 "), "{signed_in}");
        for (line, code) in [
            (format!("MAIL FROM:<{sender}>\r\n"), "250 "),
            (format!("RCPT TO:<{later}>\r\n"), "250 "),
            ("DATA\r\n".to_owned(), "354 "),
            (format!("From: {sender}\r\n\r\na\r\n.\r\n"), "250 "),
        ] {
            let answer = client.say(&line).await.expect("an answer");
            assert!(answer.starts_with(code), "{answer}");
        }
    });
    assert_eq!(asked(&authority, https, "POST", &to_come).0, 200);

    // The application learns of it with its next message, an Administrator from
    // the history.
    current_thread().block_on(async {
        let mut client = desk.sign_in(&secret).await.expect("signed in");
        assert_refused(&mut client, &sender, &recipients[0]).await;
    });
    let shown = site.administer(&["delivery", "show", &delivery(1).to_string()]);
    for says in [
        "  unsubscribed\n    cause: The recipient unsubscribed with the link of this message.",
        "on the Suppression list of this identity: unsubscribed, since ",
        "sending-identity suppression remove -- shop ",
    ] {
        assert!(shown.contains(says), "{says}: {shown}");
    }
    let log = server.stop();
    for token in &all {
        assert!(!log.contains(&token.to_string()), "{log}");
    }
    assert!(!log.contains("elsewhere"), "{log}");
}

/// An application that names `recipient` in a message of `sender` learns that they
/// unsubscribed.
async fn assert_refused(client: &mut Application, sender: &str, recipient: &str) {
    let from = client.say(&format!("MAIL FROM:<{sender}>\r\n")).await;
    let from = from.expect("an answer");
    assert!(from.starts_with("250 "), "{from}");
    let to = client.say(&format!("RCPT TO:<{recipient}>\r\n")).await;
    let to = to.expect("an answer");
    assert!(to.starts_with("550 5.7.1 "), "{to}");
    assert!(to.ends_with("(unsubscribed)\r\n"), "{to}");
}

/// The signatures of a copy hold for another verifier, behind another mail server,
/// and its link works: its recipient is refused from then on.
#[test]
#[ignore = "needs the mail servers of the harness: sh tests/e2e/run.sh mail"]
fn another_verifier_passes_a_copy_of_list_mail_and_its_link_unsubscribes() {
    let site = Site::new();
    let https = free_address();
    let authority = Authority::of(&site);
    let desk = Desk::beside(&site, &listener("https", https), &authority);
    certify(&site, &authority);
    let mut server = site.serve();
    server.wait_ready();
    site.administer(&["domain", "add", AUTHOR_DOMAIN]);
    site.administer(&["dkim", "create", AUTHOR_DOMAIN]);
    publish_its_keys(&site);
    site.administer(&["dkim", "confirm", AUTHOR_DOMAIN]);
    let sender = format!("news@{AUTHOR_DOMAIN}");
    let secret = submission::add_the_shop_of(&site, &sender, LIST);
    let_it_leave(&site);
    let before = read(DKIM_LOG).len();
    let id = format!("<list@{AUTHOR_DOMAIN}>");
    current_thread().block_on(async {
        let mut client = desk.dial_starttls().await.expect("a client");
        let signed_in = client.sign_in(submission::SHOP, &secret).await;
        let signed_in = signed_in.expect("an answer");
        assert!(signed_in.starts_with("235 "), "{signed_in}");
        let text = format!(
            "From: {sender}\r\nSubject: News\r\nMessage-ID: {id}\r\n\
             List-Unsubscribe: <https://elsewhere.example/a>\r\n\r\nA text\r\n.\r\n"
        );
        for (line, code) in [
            (format!("MAIL FROM:<{sender}>\r\n"), "250 "),
            (format!("RCPT TO:<{VERIFIED}>\r\n"), "250 "),
            ("DATA\r\n".to_owned(), "354 "),
            (text, "250 "),
        ] {
            let answer = client.say(&line).await.expect("an answer");
            assert!(answer.starts_with(code), "{answer}");
        }
    });
    let verified = || {
        let log = read(DKIM_LOG).split_off(before);
        let of_it = log.lines().filter(|line| line.starts_with(&id));
        let mut lines: Vec<String> = of_it.map(str::to_owned).collect();
        lines.sort();
        lines
    };
    wait_until("the other verifier saw each signature", || {
        verified().len() >= 2
    });
    let passes = ["ed25519-sha256", "rsa-sha256"]
        .map(|algorithm| format!("{id} {AUTHOR_DOMAIN} {algorithm} pass"));
    assert_eq!(verified(), passes);
    wait_until("its answer is recorded", || {
        server.log().contains("delivery tried")
    });
    let mut log = server.stop();

    let recipients = [VERIFIED.to_owned()];
    let sent = tokens(&site, &recipients);
    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(asked(&authority, https, "POST", &sent[0]).0, 200);
    let shown = listed(&site);
    assert!(shown.contains(VERIFIED), "{shown}");
    current_thread().block_on(async {
        let mut client = desk.dial_starttls().await.expect("a client");
        let signed_in = client.sign_in(submission::SHOP, &secret).await;
        let signed_in = signed_in.expect("an answer");
        assert!(signed_in.starts_with("235 "), "{signed_in}");
        assert_refused(&mut client, &sender, VERIFIED).await;
    });
    log += &server.stop();
    for secret in [VERIFIED, &sent[0].to_string()] {
        assert!(!log.contains(secret), "{log}");
    }
}
