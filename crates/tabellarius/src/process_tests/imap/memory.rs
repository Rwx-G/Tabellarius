//! NFR-1: what the shipped binary holds while the reference load does
//! nothing, measured from outside by the script of spike S4.

use tabellarius_types::limits::{
    IDLE_ANON_MEMORY_CEILING_BYTES, REFERENCE_LARGEST_MAILBOX_MESSAGES, REFERENCE_SESSIONS,
};

use super::super::inbound::{SENDER, bring};
use super::super::labeling::ADDRESS_OF_ADMIN;
use super::*;
use crate::imap::tests::mail_store::fill;
use crate::listeners::Protocol;

/// The messages each account gets just before, so that its database is open
/// and its pages are read. Its sessions are told of them.
const MESSAGES_EACH: u64 = 4;
/// Those that were in its INBOX. With them it has as many as the memory budget
/// has for each session: one more would have no room.
const MESSAGES_THERE: u64 = REFERENCE_LARGEST_MAILBOX_MESSAGES - MESSAGES_EACH;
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

/// Fills the INBOX of every account of `site`, whose server is stopped.
async fn fill_inboxes(site: &Site) {
    let store = open_store(site, Registries::assemble(), Arc::new(SystemClock)).await;
    let read = store.read(DatabaseName::Global, |reader| {
        let mut statement = reader.prepare("SELECT id FROM accounts")?;
        let ids = statement.query_map([], |row| row.get::<_, u32>(0))?;
        ids.collect::<Result<Vec<_>, _>>()
    });
    let ids = read.await.expect("read");
    assert_eq!(ids.len() as u64, REFERENCE_ACCOUNTS);
    for id in ids {
        let id = NonZeroU64::new(id.into()).expect("not zero");
        let account = AccountId::from_allocated(id);
        fill(&store, account, "INBOX", MESSAGES_THERE).await;
    }
    store.close().await.expect("closed");
}

/// Reads up to the line that starts with `end`, and gives those before.
async fn lines_before(client: &mut Client, end: &str) -> Vec<String> {
    let mut before = Vec::new();
    loop {
        let line = client.line().await;
        if line.starts_with(end) {
            return before;
        }
        assert!(line.starts_with("* "), "{line}");
        before.push(line);
    }
}

#[test]
#[ignore = "takes minutes, on a release build: sh scripts/check.sh memory"]
fn the_idle_reference_load_stays_within_the_memory_ceiling() {
    // A gate that cannot fail proves nothing.
    succeeds(script("gate-selftest.sh"));

    let site = Site::new();
    let mut listeners = String::new();
    let addresses = Protocol::ALL.map(|protocol| {
        let address = match protocol.public_port() {
            Some(_) => free_address(),
            None => ADDRESS_OF_ADMIN.parse().expect("an address"),
        };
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
    let accounts = reference_accounts(site);
    server.stop();
    site.take_back();
    current_thread().block_on(fill_inboxes(site));
    site.hand_over();
    let mut server = site.serve();
    server.wait_ready();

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
            client.send("o SELECT INBOX\r\ni IDLE\r\n").await;
            let told = lines_before(&mut client, "o OK ").await;
            let there = format!("* {MESSAGES_THERE} EXISTS\r\n");
            assert!(told.contains(&there), "{told:?}");
            assert_eq!(client.line().await, "+ Idling\r\n");
            sessions.push(client);
        }
        let opened = now();
        for number in 0..MESSAGES_EACH {
            for account in &accounts {
                let line = "The text of a message that fills a line of it.\r\n";
                let text = format!(
                    "From: <{SENDER}>\r\nSubject: Mail {number}\r\n\r\n{}",
                    line.repeat(1_000)
                );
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
            session.send("DONE\r\n").await;
            let told = lines_before(session, "i OK ").await;
            let now = format!("* {} EXISTS\r\n", MESSAGES_THERE + MESSAGES_EACH);
            assert_eq!(told.last(), Some(&now), "{told:?}");
        }
    });
    server.stop();
}
