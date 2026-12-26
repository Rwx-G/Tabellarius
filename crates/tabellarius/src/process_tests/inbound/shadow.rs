//! The Shadow mode of the shipped binary, from its command line.

use tabellarius_types::shadow::COPY_SUFFIX;

use super::*;

const SOURCE: &str = "spam.shadow.source";
const SUBJECT: &str = "Mail";

/// The files under `directory`.
fn files_in(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).expect("listed") {
        let path = entry.expect("an entry").path();
        match path.is_dir() {
            true => files.extend(files_in(&path)),
            false => files.push(path),
        }
    }
    files
}

/// Those of the sample.
fn sample_files(site: &Site) -> Vec<PathBuf> {
    files_in(&site.data().join("shadow"))
}

/// Sends the copy `number` of a message of the live server.
fn send_copy(to: SocketAddr, number: u64) -> String {
    let mut peer = Peer::connect(to).expect("connected");
    let copy = format!("elsewhere@live.example{COPY_SUFFIX}");
    peer.send(&copy, &text_of(number, 100)).expect("told")
}

/// From a source that is no relay to the end that nobody can answer for, through a
/// kill and a restart. No log has an address, nor the subject.
#[test]
fn the_mode_is_run_from_the_command_line_and_outlives_a_kill() {
    let site = Site::new();
    let (at, accounts) = prepare(&site);
    let mut server = site.serve();
    server.wait_ready();
    let status = || site.administer(&["shadow", "status"]);
    assert_eq!(status(), "Shadow mode is off\nthere is no sample\n");
    let refused = site.administer_refused(&["config", "set", SOURCE, "127.0.0.1"]);
    assert!(refused.contains(TRUSTED_RELAYS), "{refused}");
    site.administer(&["config", "set", TRUSTED_RELAYS, "127.0.0.1"]);
    site.administer(&["config", "set", SOURCE, "127.0.0.1"]);
    let reply = send_copy(at, 1);
    assert!(reply.starts_with("250 "), "{reply}");
    let shown = status();
    for line in [
        "Shadow mode is on, for the copies of 127.0.0.1",
        "    in the sample  1, of which 0 labeled",
    ] {
        assert!(shown.lines().any(|found| found == line), "{shown}");
    }
    assert!(shown.contains("problem: 1 of 1 copies"), "{shown}");
    server.signal(Signal::KILL);
    let (_, log) = server.wait_exit();
    assert!(!log.contains("live.example") && !log.contains(SUBJECT));

    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("Shadow mode is on");
    let reply = send_copy(at, 2);
    assert!(reply.starts_with("250 "), "{reply}");
    assert!(status().contains("    in the sample  2, "));
    assert!(!sample_files(&site).is_empty());

    // The input of a script is no answer.
    let end = ["shadow", "end", "--reason", "the tests"];
    let refused = site.administer_refused(&end);
    assert!(refused.contains("--yes"), "{refused}");
    assert!(status().contains("    in the sample  2, "));
    let ended = site.administer(&[&end[..], &["--yes"]].concat());
    assert!(ended.starts_with("Shadow mode is off"), "{ended}");
    assert_eq!(sample_files(&site), Vec::<PathBuf>::new());
    let shown = status();
    assert!(shown.starts_with("Shadow mode is off\nthere is no sample\na Shadow mode ended on "));
    let refused = site.administer_refused(&[&end[..], &["--yes"]].concat());
    assert!(refused.contains("nothing to end"), "{refused}");
    let mut peer = Peer::connect(at).expect("connected");
    peer.say("MAIL FROM:<>\r\n").expect("told");
    let copy = format!("RCPT TO:<elsewhere@live.example{COPY_SUFFIX}>\r\n");
    let reply = peer.say(&copy).expect("told");
    assert!(reply.starts_with("550 5.7.1 "), "{reply}");
    drop(peer);
    let log = server.stop();
    assert!(!log.contains("live.example") && !log.contains(SUBJECT));
    for account in accounts {
        assert_eq!(mail_in(&site.data(), account), Vec::<String>::new());
    }
}
