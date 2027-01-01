//! The Content origin of a server that runs as a process: under the name its
//! setting gives it, and before the browsers of `tests/e2e/browser`.

use std::collections::BTreeMap;

use axum::extract::Path as UrlPath;
use tabellarius_content::ContentUrls;
use tabellarius_types::id::MessageId;
use tabellarius_types::limits::CONTENT_URL_LIFE;

use super::*;

const SETTING: &str = "content.host_name";

/// What the content host answers whose URL is none: every name else says
/// that it has no such page, or that it is not the one.
const REFUSED: &str = "HTTP/1.1 403 ";
/// What every answer of the content host says and no refusal of another one.
const OF_CONTENT: [&str; 2] = [
    "referrer-policy: no-referrer",
    "strict-transport-security: ",
];

/// The name of the setting serves the content once the server started again,
/// and the one before does not. A name of something else is not taken: the
/// content would have the origin of a session, or a Hosted domain would lose its
/// policy.
#[test]
fn the_content_is_served_under_the_name_of_its_setting() {
    let site = Site::new();
    let https = free_address();
    site.configure(&listener("https", https));
    let authority = Authority::of(&site);
    let (by_default, other) = ("content.mail.example.com", "usercontent.example.net");
    let policy_host = &format!("mta-sts.{DOMAIN}");
    current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        let names = [MAIL_HOST, by_default, other];
        authority.store_one(&store, None, &names).await;
        store.close().await.expect("closed");
    });
    site.hand_over();
    let serves = |name: &str| {
        let answer = authority.asked(https, name);
        answer.is_some_and(|answer| {
            let is_content = answer.starts_with(REFUSED);
            let has_all = OF_CONTENT.iter().all(|header| answer.contains(header));
            assert_eq!(is_content, has_all, "{answer}");
            is_content
        })
    };

    let mut server = site.serve();
    server.wait_ready();
    assert_eq!(site.setting(SETTING).0, "");
    assert!(serves(by_default) && !serves(MAIL_HOST) && !serves(other));
    site.administer(&["domain", "add", DOMAIN]);
    for refused in [
        "Content.example.net",
        "content.example.net.",
        "a b",
        MAIL_HOST,
        policy_host,
    ] {
        site.administer_refused(&["config", "set", SETTING, refused]);
    }
    site.administer(&["config", "set", SETTING, by_default]);
    site.administer(&["config", "set", SETTING, other]);
    assert!(serves(by_default), "it waits for a restart");
    let log = server.stop();
    assert!(!log.contains("ERROR"), "{log}");

    let mut server = site.serve();
    server.wait_ready();
    assert!(serves(other) && !serves(by_default) && !serves(MAIL_HOST));
    // A name that nobody had, until a Hosted domain took it.
    let taken = &format!("imap.{DOMAIN}");
    site.administer(&["config", "set", SETTING, taken]);
    site.administer(&["domain", "host-name", "add", DOMAIN, taken]);
    server.stop();

    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("the content of messages needs a name of its own");
    assert!(serves(by_default) && !serves(MAIL_HOST) && !serves(other));

    // The default is a name like another once it is not in use.
    site.administer(&["config", "set", SETTING, other]);
    server.stop();
    let mut server = site.serve();
    server.wait_ready();
    let around = "example.com";
    site.administer(&["domain", "add", around]);
    site.administer(&["domain", "host-name", "add", around, by_default]);
    for refused in ["", by_default] {
        let refused = site.administer_refused(&["config", "set", SETTING, refused]);
        assert!(
            refused.contains("is a name of the Hosted domain"),
            "{refused}"
        );
    }
    server.stop();
    let audited = "SELECT count(*) || ' ' || min(weakens_security) FROM audit_entries
                   WHERE target LIKE '%content.host_name%'";
    assert_eq!(stored(&site, audited), "4 1");
}

/// The role of a child that gives out URLs: no command does.
pub(super) const ISSUING: &str = "issuing";

/// The host names of the zones of the harness, which the browsers find at the
/// address of this container.
pub(super) const WEB_HOST: &str = "mx.test";
pub(super) const CONTENT_HOST: &str = "content.mx.test";

/// Adds to the admin API what signs a URL of a purpose, for an account, a
/// message and a part.
pub(super) fn issuing(
    api: Router,
    store: &Arc<Store>,
    _: &Arc<Alerts>,
    _: &Arc<Metrics>,
    _: &mut JoinSet<()>,
) -> Router {
    let host = DomainName::parse(CONTENT_HOST).expect("a name");
    let urls = ContentUrls::new(Arc::clone(store), Arc::new(SystemClock), host);
    let issue = async move |UrlPath(asked): UrlPath<(String, u64, u64, u32)>| {
        let (purpose, account, message, part) = asked;
        let of = |number| NonZeroU64::new(number).expect("not zero");
        let account = AccountId::from_allocated(of(account));
        let message = MessageId::from_allocated(of(message));
        let url = match purpose.as_str() {
            "page" => urls.page(account, message, CONTENT_URL_LIFE),
            _ => urls.download(account, message, Some(part), CONTENT_URL_LIFE),
        };
        url.expect("signed").as_str().to_owned()
    };
    api.route("/issue/{purpose}/{account}/{message}/{part}", get(issue))
}

/// A picture the browsers can show: one point of a GIF.
const PICTURE: &str = "R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==";
/// A file with a name a header has to encode.
const FILE: &str = "Content-Type: text/html\r\n\
                    Content-Disposition: attachment; filename*=UTF-8''caf%C3%A9.html\r\n\r\n\
                    <script>alert('a file ran')</script>\r\n";
const FILE_PART: u32 = 3;

/// `html` as the message a sender makes of it, with a picture and a file.
fn message_of(html: &[u8]) -> Vec<u8> {
    let head = "Subject: s\r\nMIME-Version: 1.0\r\n\
                Content-Type: multipart/related; boundary=\"=_b\"\r\n\r\n\
                --=_b\r\nContent-Type: text/html; charset=utf-8\r\n\
                Content-Transfer-Encoding: 8bit\r\n\r\n";
    let rest = format!(
        "\r\n--=_b\r\nContent-Type: image/gif\r\nContent-ID: <picture@example.net>\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{PICTURE}\r\n--=_b\r\n{FILE}--=_b--\r\n"
    );
    [head.as_bytes(), html, rest.as_bytes()].concat()
}

/// Answers what the script of the browsers asks for on port 8080 of `address`, by
/// the path without its slash, until it asks for `done`.
pub(super) fn answer_until_done(address: &str, mut answer: impl FnMut(&str) -> String) {
    let listener = std::net::TcpListener::bind((address, 8080)).expect("bound");
    for stream in listener.incoming() {
        let mut stream = stream.expect("accepted");
        let mut line = String::new();
        let mut reader = BufReader::new(stream.try_clone().expect("cloned"));
        reader.read_line(&mut line).expect("read");
        let path = line.split(' ').nth(1).expect("a path").to_owned();
        while line != "\r\n" {
            line.clear();
            reader.read_line(&mut line).expect("read");
        }
        let answer = answer(&path[1..]);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            answer.len()
        );
        stream.write_all(head.as_bytes()).expect("sent");
        stream.write_all(answer.as_bytes()).expect("sent");
        if path == "/done" {
            break;
        }
    }
}

/// Not a test by itself: the site the browsers of `tests/e2e/browser` open,
/// until they say that they are done. Its messages are the files of
/// `TABELLARIUS_E2E_MARKUP`. Then the log of the server, at its most verbose,
/// has no URL they were given.
#[test]
#[ignore = "the browsers of tests/e2e/run.sh browser open it"]
fn the_site_of_the_browsers() {
    let site = Site::new();
    let address = std::env::var(ADDRESS_VARIABLE).expect("where to listen");
    let https = format!("{address}:443").parse().expect("an address");
    site.write_config(&format!(
        "data_directory = \"{}\"\nhost_name = \"{WEB_HOST}\"\nlog_level = \"trace\"\n{}",
        site.data().display(),
        listener("https", https)
    ));
    let markup = PathBuf::from(std::env::var_os("TABELLARIUS_E2E_MARKUP").expect("the messages"));
    let authority = Authority::of(&site);
    let (account, messages) = current_thread().block_on(async {
        let store = open_store(&site, Registries::assemble(), Arc::new(SystemClock)).await;
        authority
            .store_one(&store, None, &[WEB_HOST, CONTENT_HOST])
            .await;
        let store = Arc::new(store);
        let hosts = Bootstrap::load(&site.config()).expect("valid").hosts;
        let directory = Directory::load(hosts, Vec::new(), &store).await;
        let directory = directory.expect("loaded");
        let actor = || Actor::new(Principal::System);
        let domain = DomainName::parse(DOMAIN).expect("a name");
        let added = directory.create_domain(&store, actor(), 0, domain.clone(), None);
        added.await.expect("added");
        let user = Address::new("reader", domain).expect("an address");
        let created = directory.create_account(&store, actor(), 0, user, |_, _| Ok(()));
        let account = created.await.expect("created").id;
        let delivery = Delivery::new(Arc::new(SystemClock));
        let mut messages = BTreeMap::new();
        for directory_of in ["attacks", "mail", "probes"] {
            for file in std::fs::read_dir(markup.join(directory_of)).expect("listed") {
                let file = file.expect("a file");
                let name = file.file_name().into_string().expect("text");
                let message = message_of(&std::fs::read(file.path()).expect("read"));
                let length = message.len();
                let message = IncomingMessage::import(0, length, std::io::Cursor::new(message));
                let to = [Recipient { account, tag: None }];
                let delivered = delivery.deliver(&store, &directory, message, &to).await;
                let id = delivered.expect("delivered").place.id;
                messages.insert(format!("{directory_of}/{name}"), id);
            }
        }
        directory.finish().await;
        let store = Arc::into_inner(store).expect("the last one");
        store.close().await.expect("closed");
        (account, messages)
    });
    site.hand_over();
    let mut server = start_child(&site, ISSUING, None);
    server.wait_ready();

    println!("{} messages to open", messages.len());
    let mut issued = Vec::new();
    answer_until_done(&address, |path| match path.split_once('/') {
        Some((purpose, name)) => {
            let message = messages[name].allocated();
            let account = account.allocated();
            let path = format!("/issue/{purpose}/{account}/{message}/{FILE_PART}");
            let (status, url) = server.request("GET", &path).expect("answered");
            assert_eq!(status, 200, "{url}");
            issued.push(url.clone());
            url
        }
        None => messages.keys().cloned().collect::<Vec<_>>().join("\n"),
    });
    let log = server.stop();
    assert!(issued.len() > messages.len(), "nobody opened them");
    assert!(log.contains("TRACE") || log.contains("DEBUG"), "{log}");
    for url in &issued {
        let token = url.rsplit('/').next().expect("a token");
        // Nor a part of one: the generation, the ids and the time are not secret,
        // the MAC at its end is.
        for part in [token, &token[token.len() - 20..]] {
            assert!(!log.contains(part), "a URL is in the log");
        }
    }
}
