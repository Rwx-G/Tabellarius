//! What a stop does with every account and every session of the reference load.

use std::fs;

use tabellarius_types::limits::REFERENCE_SESSIONS;

use super::*;

/// Adds a message to the INBOX, so that its account has something to write
/// back when it closes.
async fn append(client: &mut Client) {
    let text = "Subject: Mail\r\n\r\nA line.\r\n";
    let command = format!("m APPEND INBOX {{{}}}\r\n", text.len());
    client.send(&command).await;
    assert_eq!(client.line().await, "+ Go on\r\n");
    client.send(&format!("{text}\r\n")).await;
    while !client.line().await.starts_with("m OK ") {}
}

/// They have a Mailbox selected, half of them are in IDLE, and none closes its
/// side.
#[test]
fn a_stop_closes_every_account_whatever_its_sessions_do() {
    let (stage, server) = Stage::without_accounts();
    let accounts = reference_accounts(&stage.site);
    // What is closed is the matter here, not how fast this machine does it.
    let longest = format!("{}s", DRAIN_DEADLINE_MAX.as_secs());
    let set = ["config", "set", "server.drain_deadline", &longest];
    stage.site.administer(&set);
    current_thread().block_on(async {
        let mut sessions = Vec::new();
        for number in 0..REFERENCE_SESSIONS as usize {
            let mut client = stage.client().await;
            let account = &accounts[number % accounts.len()];
            let sign_in = format!("s LOGIN {account} \"{PASSWORD}\"\r\n");
            client.send(&sign_in).await;
            assert!(client.line().await.starts_with("s OK "));
            append(&mut client).await;
            client.send("o SELECT INBOX\r\n").await;
            while !client.line().await.starts_with("o OK ") {}
            sessions.push(client);
        }
        for client in sessions.iter_mut().step_by(2) {
            client.send("i IDLE\r\n").await;
            while client.line().await != "+ Idling\r\n" {}
        }
        let logs = || {
            let accounts = fs::read_dir(stage.site.data().join("accounts")).expect("listed");
            let of_accounts = accounts.map(|entry| {
                let directory = entry.expect("entry").path();
                directory.join("account.db-wal")
            });
            let of_server =
                ["global.db-wal", "queue.db-wal"].map(|log| stage.site.data().join(log));
            let logs = of_accounts.chain(of_server);
            logs.filter(|log| log.exists()).count()
        };
        assert!(logs() >= accounts.len(), "the accounts are open");
        let log = server.stop();
        assert!(log.lines().any(|line| line.ends_with(" stopped")), "{log}");
        // SQLite removes each with the last connection to its database, once
        // all it holds is in there.
        assert_eq!(logs(), 0, "{log}");
        for client in &mut sessions {
            let mut line = client.line().await;
            // What the others added may come first.
            while line.starts_with("* ") && !line.starts_with("* BYE ") {
                line = client.line().await;
            }
            assert_eq!(line, "* BYE The server is stopping\r\n");
        }
    });
}
