//! NFR-1: what the shipped binary holds while the reference load does
//! nothing, measured from outside by the script of spike S4.

use tabellarius_types::limits::{IDLE_ANON_MEMORY_CEILING_BYTES, REFERENCE_SESSIONS};

use super::super::inbound::bring;
use super::*;
use crate::listeners::Protocol;

/// The messages each account gets just before, so that its database is open
/// and its pages are read.
const MESSAGES_EACH: usize = 4;
/// How long the memory is read, once a second. The accounts must not close
/// before its end, or their memory would be missing.
const WINDOW: Duration = Duration::from_secs(120);

/// The scripts are run in place: a copy could fall behind.
fn script(name: &str) -> Command {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts")
        .join(name);
    let mut command = Command::new("sh");
    command.arg(path);
    command
}

/// Runs `script`, whose output says why it failed.
fn succeeds(mut script: Command) {
    let output = script.output().expect("started");
    let (said, complaint) = (
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    println!("{said}");
    assert!(output.status.success(), "{script:?}: {complaint}");
}

/// Every account of the reference load, created and activated.
fn activated_accounts(site: &Site) -> Vec<String> {
    site.administer(&["domain", "add", DOMAIN]);
    let accounts = (1..=REFERENCE_ACCOUNTS).map(|number| {
        let address = format!("user{number:02}@{DOMAIN}");
        let created = site.administer(&["account", "create", &address]);
        let input = format!("{}\n{PASSWORD}\n", printed_link(&created));
        assert!(activate(site, &input).status.success());
        address
    });
    accounts.collect()
}

#[test]
#[ignore = "takes minutes, on a release build: sh scripts/check.sh memory"]
fn the_idle_reference_load_stays_within_the_memory_ceiling() {
    // A gate that cannot fail proves nothing.
    succeeds(script("gate-selftest.sh"));

    let site = Site::new();
    let mut listeners = String::new();
    let addresses = Protocol::ALL.map(|protocol| {
        let address = free_address();
        listeners += &listener(protocol.name(), address);
        (protocol.name(), address)
    });
    let at = |name| {
        let found = addresses.iter().find(|(protocol, _)| *protocol == name);
        found.expect("it is a protocol of the server").1
    };
    let stage = Stage {
        authority: Authority::of(&site),
        site,
        imaps: at("imaps"),
        imap: at("imap"),
    };
    let site = &stage.site;
    site.configure(&listeners);
    current_thread().block_on(async {
        let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
        stage.authority.store_one(&store, None, &[MAIL_HOST]).await;
        store.close().await.expect("closed");
    });
    site.hand_over();
    let mut server = site.serve();
    server.wait_ready();
    let accounts = activated_accounts(site);

    current_thread().block_on(async {
        let mut sessions = Vec::new();
        for number in 0..REFERENCE_SESSIONS as usize {
            let mut client = if number % 2 == 0 {
                stage.client().await
            } else {
                stage.client_of_starttls().await
            };
            let account = &accounts[number % accounts.len()];
            client
                .send(&format!("s LOGIN {account} \"{PASSWORD}\"\r\n"))
                .await;
            let answer = client.line().await;
            assert!(answer.starts_with("s OK "), "{answer}");
            sessions.push(client);
        }
        let opened = now();
        for number in 0..MESSAGES_EACH {
            for account in &accounts {
                let line = "The text of a message that fills a line of it.\r\n";
                let text = format!("Subject: Mail {number}\r\n\r\n{}", line.repeat(1_000));
                let brought = bring(&text, at("smtp"), account).await;
                brought.expect("one at a time is taken");
            }
        }
        let limit = IDLE_ANON_MEMORY_CEILING_BYTES / 1024;
        let mut measure = script("rssanon.sh");
        measure
            .arg(server.pid().to_string())
            .arg(WINDOW.as_secs().to_string())
            .env("RSSANON_LIMIT_KIB", limit.to_string());
        succeeds(measure);
        assert!(
            now() - opened < ACCOUNT_IDLE_CLOSE,
            "an account may have closed before the end"
        );
        for session in &mut sessions {
            session.send("n NOOP\r\n").await;
            let answer = session.line().await;
            assert!(answer.starts_with("n OK "), "{answer}");
        }
    });
    server.stop();
}
