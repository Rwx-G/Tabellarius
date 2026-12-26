//! The files of `dist/` and the procedure that installs them, against what
//! the server does.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use tabellarius_crypto::CREDENTIAL_NAME;
use tabellarius_types::limits::{
    DRAIN_DEADLINE_MAX, GLIBC_MALLOC_ARENAS, SERVICE_LOG_RETENTION, SERVICE_WATCHDOG_PERIOD,
    SPOOL_FILES_BYTES,
};

use crate::admin_socket::DEFAULT_RUNTIME_DIRECTORY;
use crate::bootstrap::{Bootstrap, DEFAULT_PATH};
use crate::listeners::Protocol;
use crate::{exit_status, keys};

const UNIT: &str = include_str!("../../../dist/tabellarius.service");
const SYSUSERS: &str = include_str!("../../../dist/tabellarius.sysusers");
const TMPFILES: &str = include_str!("../../../dist/tabellarius.tmpfiles");
const JOURNALD: &str = include_str!("../../../dist/journald@tabellarius.conf");
const BOOTSTRAP: &str = include_str!("../../../dist/tabellarius.toml");
const PROCEDURE: &str = include_str!("../../../docs/operations/interim-host.md");

/// The lines of a file that are no comment.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The one value of `key` in a file of systemd.
#[track_caller]
fn value<'a>(text: &'a str, key: &str) -> &'a str {
    let mut values = lines(text).filter_map(|line| line.strip_prefix(key)?.strip_prefix('='));
    let value = values.next().unwrap_or_else(|| panic!("no {key}="));
    assert_eq!(values.next(), None, "{key}= twice");
    value
}

/// A time as the files of `dist/` write it, a number and its unit.
#[track_caller]
fn duration(text: &str) -> Duration {
    let digits = text.trim_end_matches(|character: char| character.is_ascii_alphabetic());
    let seconds = match &text[digits.len()..] {
        "s" => 1,
        "min" => 60,
        "day" => 24 * 60 * 60,
        unit => panic!("the unit `{unit}` of {text}"),
    };
    Duration::from_secs(digits.parse::<u64>().expect("a number") * seconds)
}

fn example() -> Bootstrap {
    Bootstrap::parse(BOOTSTRAP).unwrap_or_else(|problem| panic!("the example {problem}"))
}

#[test]
fn the_unit_agrees_with_the_server_about_its_life() {
    assert_eq!(
        value(UNIT, "RestartPreventExitStatus"),
        exit_status::UNKNOWN_OP.to_string()
    );
    assert_eq!(value(UNIT, "Restart"), "on-failure");
    assert_eq!(value(UNIT, "Type"), "notify");
    assert_eq!(value(UNIT, "NotifyAccess"), "main");
    assert_eq!(
        duration(value(UNIT, "WatchdogSec")),
        SERVICE_WATCHDOG_PERIOD
    );
    assert!(duration(value(UNIT, "TimeoutStopSec")) > DRAIN_DEADLINE_MAX);
    // systemd's own 90 s would end a long opening, again at each start.
    assert!(duration(value(UNIT, "TimeoutStartSec")) >= Duration::from_secs(10 * 60));
}

/// What nothing in the server depends on, and nobody would miss before it is
/// needed.
#[test]
fn the_unit_sets_the_limits_it_was_reviewed_with() {
    for (key, expected) in [
        ("StartLimitIntervalSec", "0"),
        ("KillMode", "mixed"),
        ("LimitNOFILE", "65536"),
        // The memory of the largest install, NFR-10.
        ("MemoryMax", "1536M"),
        ("OOMPolicy", "continue"),
        ("MemorySwapMax", "0"),
        ("LimitCORE", &keys::CORE_FILE_MAX_BYTES.to_string()),
        ("RuntimeDirectoryMode", "0700"),
        ("UMask", "0077"),
    ] {
        assert_eq!(value(UNIT, key), expected, "{key}=");
    }
}

/// The children of the sandbox install their filter by this call, which comes
/// after what is refused or is refused with it.
#[test]
fn the_unit_lets_the_children_of_the_sandbox_confine_themselves() {
    let filters: Vec<_> = lines(UNIT)
        .filter_map(|line| line.strip_prefix("SystemCallFilter="))
        .collect();
    assert_eq!(filters.last(), Some(&"seccomp"), "{filters:?}");
}

/// The budget of `types::limits` counts on it.
#[test]
fn the_unit_caps_the_arenas_of_the_allocator() {
    assert_eq!(
        value(UNIT, "Environment"),
        format!("MALLOC_ARENA_MAX={GLIBC_MALLOC_ARENAS}")
    );
}

#[test]
fn the_unit_agrees_with_the_server_about_its_files() {
    let example = example();
    assert_eq!(value(UNIT, "LoadCredentialEncrypted"), CREDENTIAL_NAME);
    assert_eq!(example.master_key_credential.as_str(), CREDENTIAL_NAME);
    let data = example.data_directory.to_str().expect("text");
    assert_eq!(value(UNIT, "ReadWritePaths"), data);
    assert_eq!(value(UNIT, "RequiresMountsFor"), data);
    let runtime = Path::new("/run").join(value(UNIT, "RuntimeDirectory"));
    assert_eq!(runtime, Path::new(DEFAULT_RUNTIME_DIRECTORY));

    let user = value(UNIT, "User");
    assert_eq!(value(UNIT, "Group"), user);
    let created: Vec<&str> = lines(SYSUSERS).collect();
    let [created] = created[..] else {
        panic!("one user: {created:?}")
    };
    assert!(created.starts_with(&format!("u {user} ")), "{created}");
    assert!(created.ends_with(&format!(" {data}")), "{created}");
    assert_eq!(
        lines(TMPFILES).collect::<Vec<_>>(),
        [format!("d {data} 0700 {user} {user} -")]
    );

    // The server is started without `--config`, so from the default file.
    let command = value(UNIT, "ExecStart");
    let (binary, arguments) = command.split_once(' ').expect("arguments");
    assert_eq!(arguments, "serve");
    for (source, target) in [
        ("tabellarius", binary),
        ("tabellarius.toml", DEFAULT_PATH),
        (
            "journald@tabellarius.conf",
            "/etc/systemd/journald@tabellarius.conf",
        ),
    ] {
        assert!(
            PROCEDURE
                .lines()
                .map(|line| line.trim_end_matches(" &&"))
                .any(|line| line.ends_with(&format!(" {source} {target}"))),
            "{source} is not installed as {target}"
        );
    }
}

/// Where the documents and the command have a browser find it.
const ADMIN_ADDRESS: &str = "127.0.0.1:8725";

/// And the procedure has its Operator open the ports.
#[test]
fn the_example_serves_every_protocol_on_its_port_of_each_family() {
    let example = example();
    let mut listed: Vec<_> = example
        .listeners
        .iter()
        .map(|listener| (listener.protocol.as_str(), listener.address))
        .collect();
    let mut served = Vec::new();
    for protocol in Protocol::ALL {
        let Some((port, _)) = protocol.public_port() else {
            served.push((protocol.name(), ADMIN_ADDRESS.parse().expect("an address")));
            continue;
        };
        assert!(PROCEDURE.contains(&format!("**Port {port}**")), "{port}");
        for any in [
            IpAddr::from(Ipv4Addr::UNSPECIFIED),
            IpAddr::from(Ipv6Addr::UNSPECIFIED),
        ] {
            served.push((protocol.name(), (any, port).into()));
        }
    }
    listed.sort();
    served.sort();
    assert_eq!(listed, served);
}

#[test]
fn the_logs_are_kept_as_long_as_their_personal_data_may_be() {
    let namespace = value(UNIT, "LogNamespace");
    assert_eq!(namespace, "tabellarius", "the name of its file in dist/");
    assert_eq!(
        duration(value(JOURNALD, "MaxRetentionSec")),
        SERVICE_LOG_RETENTION
    );
    // A file is deleted whole: one that held more would keep lines longer.
    assert!(duration(value(JOURNALD, "MaxFileSec")) <= Duration::from_secs(24 * 60 * 60));
    assert_eq!(value(JOURNALD, "ForwardToSyslog"), "no");
    // The default writes to the disk only where a directory is there already.
    assert_eq!(value(JOURNALD, "Storage"), "persistent");
}

/// What the procedure tells the Operator, where it names a value of the
/// code.
#[test]
fn the_procedure_names_what_the_code_does() {
    let days = SERVICE_LOG_RETENTION.as_secs() / (24 * 60 * 60);
    for stated in [
        format!("{}/{CREDENTIAL_NAME}", keys::CREDENTIAL_STORE),
        format!("systemd {} or later", keys::SYSTEMD_VERSION_MIN),
        format!("ends with status {}", exit_status::UNKNOWN_OP),
        format!("for {days} days"),
        format!("{} GiB", SPOOL_FILES_BYTES >> 30),
        keys::HOST_SECRET.to_owned(),
        keys::MACHINE_ID.to_owned(),
        value(UNIT, "ReadWritePaths").to_owned(),
    ] {
        assert!(PROCEDURE.contains(&stated), "{stated}");
    }
}

/// Whether `line` has systemd start a unit that does not run, or enable it.
fn starts_a_unit(line: &str) -> bool {
    line.split("systemctl").skip(1).any(|arguments| {
        let verb = arguments
            .split_whitespace()
            .find(|word| !word.starts_with('-'));
        // `try-restart` starts no unit that does not run.
        verb.is_some_and(|verb| {
            verb.ends_with("start") && !verb.starts_with("try-") || verb.ends_with("enable")
        })
    })
}

/// The service is enabled by one command, and only after the checks. Any
/// other one starts it only where it is enabled.
#[test]
fn the_procedure_starts_no_host_that_the_checks_refuse() {
    for starting in ["start x", "restart x", "--now enable x", "reenable x"] {
        assert!(starts_a_unit(&format!("systemctl {starting}")));
    }
    assert!(!starts_a_unit("systemctl try-restart x"));
    let starts: Vec<&str> = PROCEDURE
        .lines()
        .filter(|line| starts_a_unit(line))
        .collect();
    assert_eq!(
        starts,
        [
            "tabellarius preflight && systemctl enable --now tabellarius.service",
            "systemctl is-enabled --quiet tabellarius.service && systemctl restart tabellarius.service &&",
        ]
    );
}
