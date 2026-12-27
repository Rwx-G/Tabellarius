//! A server whose spam filter never ends with some messages, and fails on others: defects
//! nobody knows.

use tabellarius_spam::{Cause, Compute, Mail, ServerFindings, ServerLayer, ServerReport};
use tabellarius_types::limits::{
    SPAM_EVALUATION_TIME_MAX, SPAM_HELD_AFTER, SPAM_HELD_CHECK_INTERVAL, SPAM_PANICS_TOLD,
    SPAM_THREADS_LOST_MAX,
};

use super::*;

/// The subject of a message whose work never ends.
const SUBJECT: &str = "endless";
/// That of one the code of the layer fails on.
const FAILS: &str = "fails";

/// A layer mail may not go without, with a defect.
pub(in crate::process_tests) struct Endless;

impl ServerLayer for Endless {
    const NAME: &'static str = "endless";
    const MUST_JUDGE: bool = true;

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        compute: &Compute,
    ) -> Result<ServerReport, Cause> {
        let mail = Arc::clone(mail);
        let read = compute.run(move |_| {
            let subject = &mail.message().subject;
            assert!(subject != FAILS, "on purpose");
            let is_endless = subject == SUBJECT;
            if is_endless {
                loop {
                    std::thread::park();
                }
            }
            Ok(())
        });
        read.await?;
        Ok(ServerReport::new())
    }
}

/// The reply to a message of this `subject`.
fn reply_to(subject: &str, at: SocketAddr) -> String {
    let mut peer = Peer::connect(at).expect("connected");
    let reply = peer.send(USER, &text_of_subject(subject));
    reply.expect("a reply")
}

fn text_of_subject(subject: &str) -> String {
    format!("Subject: {subject}\r\n\r\nHello\r\n")
}

/// Whether the server has the alert `text` is of open.
fn is_told(site: &Site, text: &str) -> bool {
    let alerts = site.administer(&["alerts", "list"]);
    let lines: Vec<&str> = alerts.lines().collect();
    let is_it = |pair: &[&str]| pair[0].starts_with("open") && pair[1].contains(text);
    lines.windows(2).any(is_it)
}

/// A message the layer fails on is put off each time, and told of once that repeats.
/// Work that never ends costs a thread, and the next one takes the last: then mail is
/// put off, never accepted without the layer, and the server stops for its service
/// manager to start it again, with an alert. Not once more so soon after: it stays, and
/// puts mail off.
#[test]
#[ignore = "waits for what counts as work that never ends: sh scripts/check.sh burst"]
fn a_server_without_threads_stops_and_starts_with_them_again() {
    const HELLO: &str = "Hello";
    let site = Site::new();
    let (at, _) = prepare(&site);
    let within = SPAM_HELD_AFTER + SPAM_EVALUATION_TIME_MAX + 2 * SPAM_HELD_CHECK_INTERVAL;
    // Until `is_so`, each half of a second.
    let until = |what: &str, is_so: &mut dyn FnMut() -> bool| {
        let begun = now();
        while !is_so() {
            assert!(now() - begun < within, "{what}: not within {within:?}");
            std::thread::sleep(Duration::from_millis(500));
        }
        println!("{what} after {:?}", now() - begun);
    };
    for is_first in [true, false] {
        let mut server = start_child(&site, ENDLESS, None);
        server.wait_ready();
        assert_eq!(is_told(&site, "the server stopped at"), !is_first);
        if is_first {
            const TOLD: &str = "fails on some messages: those it cannot judge are put off";
            for _ in 0..SPAM_PANICS_TOLD {
                assert!(!is_told(&site, TOLD));
                assert!(reply_to(FAILS, at).starts_with("451 "));
            }
            assert!(reply_to(HELLO, at).starts_with("250 "));
            until("the failures are told of", &mut || is_told(&site, TOLD));
        }
        for _ in 0..SPAM_THREADS_LOST_MAX {
            assert!(reply_to(SUBJECT, at).starts_with("451 "));
            until("mail is judged again", &mut || {
                reply_to(HELLO, at).starts_with("250 ")
            });
            until("the thread is told of", &mut || {
                is_told(&site, "mail is judged as before")
            });
        }
        assert!(reply_to(SUBJECT, at).starts_with("451 "));
        if is_first {
            until("the server stops", &mut || {
                let reply =
                    Peer::connect(at).and_then(|mut peer| peer.send(USER, &text_of_subject(HELLO)));
                let is_put_off = |reply: &String| !reply.starts_with("250 ");
                assert!(reply.as_ref().is_none_or(is_put_off), "{reply:?}");
                server
                    .log()
                    .contains("the server stops to be started again")
            });
            let (status, log) = server.wait_exit();
            assert_eq!(
                status.code(),
                Some(i32::from(exit_status::FAILURE)),
                "{log}"
            );
            // The drain is a clean one, whatever the threads do.
            assert!(
                log.contains("stopped") && !log.contains("the drain deadline"),
                "{log}"
            );
            continue;
        }
        until("the operator is told", &mut || {
            is_told(&site, "mail is put off")
        });
        std::thread::sleep(2 * SPAM_HELD_CHECK_INTERVAL);
        assert!(reply_to(HELLO, at).starts_with("451 "));
        server.stop();
    }
}
