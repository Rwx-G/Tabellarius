//! What the mail of others gets while one address sends files that cost the most to
//! read.

use std::collections::BTreeMap;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::spam::base64;
use super::*;
use crate::made;

#[path = "../../../../mime/tests/support/pages.rs"]
mod pages;

/// For so long the costly mail comes.
const FLOODED_FOR: Duration = Duration::from_secs(30);

/// A session of a client.
struct Session(BufReader<tokio::net::TcpStream>);

impl Session {
    /// None when the server takes no connection now.
    async fn from(client: Ipv4Addr, to: SocketAddr) -> Option<Self> {
        let mut session = Self(BufReader::new(connect_from(client, to).ok()?));
        session
            .reply()
            .await
            .filter(|reply| reply.starts_with("220 "))?;
        session.say("EHLO client.example.net\r\n").await?;
        Some(session)
    }

    async fn reply(&mut self) -> Option<String> {
        loop {
            let mut line = String::new();
            if self.0.read_line(&mut line).await.ok()? == 0 {
                return None;
            }
            if line.as_bytes().get(3) != Some(&b'-') {
                return Some(line.trim_end().to_owned());
            }
        }
    }

    async fn say(&mut self, text: &str) -> Option<String> {
        self.0.write_all(text.as_bytes()).await.ok()?;
        self.reply().await
    }

    /// The reply to the end of `text`, or to what the server did not take before.
    async fn send(&mut self, text: &str) -> Option<String> {
        for command in [
            format!("MAIL FROM:<{SENDER}>\r\n"),
            format!("RCPT TO:<{USER}>\r\n"),
            "DATA\r\n".to_owned(),
        ] {
            let reply = self.say(&command).await?;
            if !reply.starts_with(['2', '3']) {
                return Some(reply);
            }
        }
        self.say(&format!("{text}.\r\n")).await
    }
}

/// A message with these files.
fn with_files(files: &[Vec<u8>]) -> String {
    let parts = files.iter().map(|file| {
        format!(
            "--b\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}",
            base64(file)
        )
    });
    format!(
        "From: <{SENDER}>\r\nSubject: Files\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
         {}--b--\r\n",
        parts.collect::<String>()
    )
}

/// A message with the page that takes the filter the longest.
fn with_page() -> String {
    const LONGEST: &str = "a long condition around others";
    let mut shapes = pages::SHAPES.iter();
    let (_, page) = shapes.find(|(name, _)| *name == LONGEST).expect("it");
    let page = base64(page(1 << 20).as_bytes());
    format!(
        "From: <{SENDER}>\r\nSubject: A page\r\nContent-Type: text/html\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{page}"
    )
}

/// How often each reply was given, and the longest that was waited for one.
#[derive(Default, Debug)]
struct Replies {
    count: BTreeMap<String, usize>,
    longest: Duration,
}

impl Replies {
    fn take(&mut self, reply: Option<String>, begun: Duration) {
        let mut reply = reply.unwrap_or_default();
        if reply.starts_with("250 ") {
            // What follows names the message.
            reply.truncate(3);
        }
        *self.count.entry(reply).or_default() += 1;
        self.longest = self.longest.max(now() - begun);
    }
}

/// Sends `text` from `client`, over a connection of its own each half a second.
async fn now_and_then(client: Ipv4Addr, to: SocketAddr, text: String) -> Replies {
    let start = now();
    let mut replies = Replies::default();
    sleep(Duration::from_secs(1)).await;
    while now() - start < FLOODED_FOR {
        let begun = now();
        let reply = match Session::from(client, to).await {
            Some(mut session) => session.send(&text).await,
            None => None,
        };
        replies.take(reply, begun);
        sleep(Duration::from_millis(500)).await;
    }
    replies
}

/// Neither the files nor the pages that cost the most have a program accepted, or
/// keep the mail of others waiting for more than some of their turns.
#[test]
#[ignore = "measures a release build: sh scripts/check.sh burst"]
fn costly_mail_of_one_address_keeps_no_mail_of_others_waiting() {
    /// What layers may wait for their turns, after which mail is put off.
    const WAITED_MAX: Duration = Duration::from_secs(4);
    let costly = || made::zip_of_one_header(b"a\0".repeat(32_500), 385);
    let program = with_files(&[costly(), made::zip_of(&["setup.exe"])]);
    // As many connections as one address may have, then one of each of many networks:
    // those can keep others waiting, and are here for the numbers.
    let one = [Ipv4Addr::new(127, 0, 1, 1); SMTP_CONNECTIONS_PER_ADDRESS_MAX];
    let many: Vec<_> = (0..100).map(|it| Ipv4Addr::new(127, 1, it, 1)).collect();
    for (name, flood, clients) in [
        ("a costly zip in each", with_files(&[costly()]), &one[..]),
        (
            "ten costly zips in each",
            with_files(&vec![costly(); 10]),
            &one,
        ),
        ("a costly page in each", with_page(), &one),
        ("a costly page in each, of 100 networks", with_page(), &many),
    ] {
        let site = Site::new();
        let (at, _) = prepare(&site);
        let mut server = site.serve();
        server.wait_ready();
        println!("{name}, of {} bytes", flood.len());
        let (costly, honest, programs) = current_thread().block_on(async {
            let mut flooding = JoinSet::new();
            for &client in clients {
                let flood = flood.clone();
                flooding.spawn(async move {
                    let start = now();
                    let mut replies = Replies::default();
                    while now() - start < FLOODED_FOR {
                        let Some(mut session) = Session::from(client, at).await else {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        while now() - start < FLOODED_FOR {
                            let begun = now();
                            let reply = session.send(&flood).await;
                            let is_over = reply.is_none();
                            replies.take(reply, begun);
                            if is_over {
                                break;
                            }
                        }
                    }
                    replies
                });
            }
            let honest = "Subject: Hello\r\n\r\nHello\r\n".to_owned();
            let honest = now_and_then(Ipv4Addr::new(127, 0, 2, 1), at, honest);
            let programs = (0..5_u8).map(|number| {
                now_and_then(Ipv4Addr::new(127, 0, 3, number + 1), at, program.clone())
            });
            let mut programs: JoinSet<_> = programs.collect();
            let honest = honest.await;
            let mut all = Replies::default();
            while let Some(replies) = programs.join_next().await {
                merge(&mut all, replies.expect("no panic"));
            }
            let mut of_flood = Replies::default();
            while let Some(replies) = flooding.join_next().await {
                merge(&mut of_flood, replies.expect("no panic"));
            }
            (of_flood, honest, all)
        });
        println!("costly {costly:#?}\nhonest {honest:#?}\nprograms {programs:#?}");
        server.stop();
        assert!(!programs.count.contains_key("250"), "a program is accepted");
        if clients.len() > one.len() {
            continue;
        }
        assert!(honest.count.keys().eq(["250"]), "honest mail is put off");
        assert!(honest.longest < WAITED_MAX, "{:?}", honest.longest);
    }
}

fn merge(all: &mut Replies, one: Replies) {
    for (reply, count) in one.count {
        *all.count.entry(reply).or_default() += count;
    }
    all.longest = all.longest.max(one.longest);
}
