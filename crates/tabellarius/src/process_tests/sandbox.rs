//! The confined children of the shipped binary.

use std::process::Command;
use std::time::Duration;

use super::harness::{SERVICE_UID, Site, server_binary, wait_until};

/// How many processes `server` has started and are not gone.
pub(super) fn children_of(server: u32) -> usize {
    let processes = std::fs::read_dir("/proc").expect("processes");
    let parents = processes.filter_map(|entry| {
        let status = std::fs::read_to_string(entry.ok()?.path().join("stat")).ok()?;
        let fields = status.rsplit_once(')')?.1.to_owned();
        fields.split_whitespace().nth(1)?.parse::<u32>().ok()
    });
    parents.filter(|&parent| parent == server).count()
}

/// Given a server that starts, then a child of it decodes a picture, confined,
/// and an idle server has none left.
#[test]
fn a_child_of_the_shipped_binary_is_confined_and_none_is_left_idle() {
    let site = Site::new();
    let mut server = site.serve();
    server.wait_ready();
    server.wait_for_log("the pictures of messages are looked at in a confined process");
    let pid = server.pid();
    wait_until("no child of an idle server", || children_of(pid) == 0);
    server.stop();
}

/// Given a host on which no child can be confined, here for a descriptor the
/// server was started with, then the log says why, once, and the server runs.
#[test]
fn a_server_whose_children_cannot_be_confined_runs_all_the_same() {
    let site = Site::new();
    // The shell leaves the descriptor open to what it becomes.
    let mut command: Command = site.command("sh", SERVICE_UID);
    command
        .args(["-c", r#"exec 9</dev/null; exec "$0" serve --config "$1""#])
        .arg(server_binary())
        .arg(site.config());
    let mut server = site.start(command);
    server.wait_ready();
    let reason = "the sandbox does not start, since it inherited a descriptor";
    server.wait_for_log(reason);
    std::thread::sleep(Duration::from_millis(200));
    assert!(site.admin_status(SERVICE_UID).status.success());
    let log = server.stop();
    assert_eq!(log.matches(reason).count(), 1, "{log}");
}

/// What a person who finds the command sees.
#[test]
fn the_command_of_the_children_refuses_to_run_by_hand() {
    let site = Site::new();
    let output = site
        .command(server_binary(), SERVICE_UID)
        .args(["sandbox", "--role", "image"])
        .output()
        .expect("runs");
    assert!(!output.status.success());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("for the server alone"), "{message}");
}
