//! Reads the servers' query logs (dnstap captures printed by `kdig -G`)
//! next to the vector results and checks where `mail-auth`'s lookups went.

use crate::json;
use crate::vectors::VECTORS;
use std::collections::BTreeSet;

/// The runners' fixed addresses (compose.yaml), which tell the modes and
/// the shared-cache probe apart in the authoritative server's log.
pub const DIRECT_RUNNER_IP: &str = "10.253.56.21";
pub const BRIDGE_RUNNER_IP: &str = "10.253.56.22";
pub const OWNER_RUNNER_IP: &str = "10.253.56.23";

/// The name the system-resolver probe looks up.
pub const PROBE_NAME: &str = "probe-system.test";

/// One response a server sent, from its dnstap log.
#[derive(Debug, PartialEq, Eq)]
pub struct Logged {
    pub client: String,
    pub qname: String,
    pub qtype: String,
    pub status: String,
}

/// Parses the text `kdig -G <capture>` prints: one block per message, the
/// header line first and the `;; To <client>@<port>(<proto>)` line last.
pub fn parse_kdig(text: &str) -> Vec<Logged> {
    let mut entries = Vec::new();
    let (mut status, mut question) = (String::new(), None::<(String, String)>);
    let mut in_question = false;
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix(";; ->>HEADER<<-") {
            status = rest
                .split(';')
                .find_map(|field| field.trim().strip_prefix("status: "))
                .unwrap_or_default()
                .to_string();
            question = None;
        } else if line == ";; QUESTION SECTION:" {
            in_question = true;
        } else if in_question {
            in_question = false;
            let fields: Vec<&str> = line.trim_start_matches(";;").split_whitespace().collect();
            if let [name, .., kind] = fields.as_slice() {
                question = Some((name.to_ascii_lowercase(), (*kind).to_string()));
            }
        } else if let Some(rest) = line.strip_prefix(";; To ") {
            let client = rest.split('@').next().unwrap_or_default().to_string();
            if let Some((qname, qtype)) = question.take() {
                entries.push(Logged {
                    client,
                    qname,
                    qtype,
                    status: status.clone(),
                });
            }
        }
    }
    entries
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|err| format!("{path}: {err}"))
}

fn names(set: &BTreeSet<(String, String)>) -> String {
    json::strings(
        set.iter()
            .map(|(name, kind)| format!("{kind} {name}"))
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str),
    )
}

fn logged_lines(server: &str, entries: &[Logged]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| {
            format!(
                "{{\"kind\":\"query\",\"server\":{},\"client\":{},\"qname\":{},\"qtype\":{},\"status\":{}}}",
                json::string(server),
                json::string(&entry.client),
                json::string(&entry.qname),
                json::string(&entry.qtype),
                json::string(&entry.status),
            )
        })
        .collect()
}

/// Writes `dns-queries.jsonl` and returns the summary as one JSON object.
/// `failures` lists every check the run did not pass; findings
/// (divergences from RFC 9989) are reported, not failures.
pub fn run(taps: &str, results: &str) -> Result<String, String> {
    let auth: Vec<Logged> = parse_kdig(&read(&format!("{taps}/auth.txt"))?)
        .into_iter()
        .filter(|entry| entry.client != "127.0.0.1")
        .collect();
    let canary: Vec<Logged> = parse_kdig(&read(&format!("{taps}/canary.txt"))?)
        .into_iter()
        .filter(|entry| entry.client != "127.0.0.1")
        .collect();
    let mut queries = logged_lines("auth", &auth);
    queries.extend(logged_lines("canary", &canary));
    std::fs::write(
        format!("{results}/dns-queries.jsonl"),
        queries.join("\n") + "\n",
    )
    .map_err(|err| err.to_string())?;

    let vectors = read(&format!("{results}/vectors.jsonl"))?;
    let lines: Vec<&str> = vectors.lines().collect();
    let of_kind = |kind: &str, mode: &str, phase: &str| -> Vec<&str> {
        lines
            .iter()
            .copied()
            .filter(|line| {
                json::member(line, "kind") == Some(kind)
                    && json::member(line, "mode") == Some(mode)
                    && json::member(line, "phase") == Some(phase)
            })
            .collect()
    };

    let probe = format!("{PROBE_NAME}.");
    let probe_seen = canary.iter().any(|entry| entry.qname == probe);
    let bypass: Vec<&Logged> = canary.iter().filter(|entry| entry.qname != probe).collect();

    let asked: BTreeSet<(String, String)> = of_kind("lookup", "bridge", "up")
        .iter()
        .filter_map(|line| {
            Some((
                json::member(line, "qname")?.to_ascii_lowercase(),
                json::member(line, "qtype")?.to_string(),
            ))
        })
        .collect();
    let from = |client: &str| -> BTreeSet<(String, String)> {
        auth.iter()
            .filter(|entry| entry.client == client)
            .map(|entry| (entry.qname.clone(), entry.qtype.clone()))
            .collect()
    };
    let bridge_logged = from(BRIDGE_RUNNER_IP);
    let direct_logged = from(DIRECT_RUNNER_IP);
    let other_clients: BTreeSet<&str> = auth
        .iter()
        .map(|entry| entry.client.as_str())
        .filter(|client| ![BRIDGE_RUNNER_IP, DIRECT_RUNNER_IP, OWNER_RUNNER_IP].contains(client))
        .collect();

    let asked_not_logged: BTreeSet<_> = asked.difference(&bridge_logged).cloned().collect();
    let logged_not_asked: BTreeSet<_> = bridge_logged.difference(&asked).cloned().collect();
    let direct_only: BTreeSet<_> = direct_logged.difference(&asked).cloned().collect();
    let asked_not_direct: BTreeSet<_> = asked.difference(&direct_logged).cloned().collect();

    let mut failures: Vec<String> = Vec::new();
    if !probe_seen {
        failures.push("the system-resolver probe did not reach the canary".into());
    }
    if !bypass.is_empty() {
        failures.push("lookups reached the canary".into());
    }
    if !other_clients.is_empty() {
        failures.push("the auth server answered an unknown client".into());
    }
    if !asked_not_logged.is_empty() || !logged_not_asked.is_empty() {
        failures.push("the bridge's lookups and the auth log differ".into());
    }
    if !direct_only.is_empty() || !asked_not_direct.is_empty() {
        failures.push("direct and bridge lookups differ".into());
    }

    let vector_count = VECTORS.len();
    let mut mode_summaries = Vec::new();
    for mode in ["direct", "bridge"] {
        let up = of_kind("vector", mode, "up");
        let named = |filter: &dyn Fn(&str) -> bool| -> Vec<&str> {
            up.iter()
                .copied()
                .filter(|line| filter(line))
                .filter_map(|line| json::member(line, "vector"))
                .collect()
        };
        let divergent = named(&|line| !line.contains("\"differs\":[]"));
        let errors = up.iter().filter(|line| line.contains("\"error\":")).count();
        let walk_checked = named(&|line| line.contains("\"walk_checked\":true"));
        let walk_matched = named(&|line| line.contains("\"walk_matches\":true"));
        let walk_mismatch = named(&|line| line.contains("\"walk_matches\":false"));
        let down = of_kind("vector", mode, "down");
        let not_failed: Vec<&str> = down
            .iter()
            .filter(|line| !line.contains("\"every_lookup_failed\":true"))
            .filter_map(|line| json::member(line, "vector"))
            .collect();

        if up.len() != vector_count || down.len() != vector_count {
            failures.push(format!("{mode}: not every vector ran in both phases"));
        }
        if errors != 0 {
            failures.push(format!("{mode}: {errors} vector runs errored"));
        }
        if !not_failed.is_empty() {
            failures.push(format!(
                "{mode}: lookups succeeded with the auth server stopped"
            ));
        }
        if !walk_mismatch.is_empty() {
            failures.push(format!("{mode}: a Tree Walk differs from its vector"));
        }
        if mode == "bridge" && walk_checked.is_empty() {
            failures.push("bridge: no Tree Walk was checked".into());
        }

        mode_summaries.push(format!(
            "{}:{{\"vectors_up\":{},\"vector_errors\":{errors},\"divergent\":{},\
             \"walk_checked\":{},\"walk_matched\":{},\"walk_mismatch\":{},\
             \"vectors_down\":{},\"down_not_all_failed\":{}}}",
            json::string(mode),
            up.len(),
            json::strings(divergent),
            json::strings(walk_checked),
            json::strings(walk_matched),
            json::strings(walk_mismatch),
            down.len(),
            json::strings(not_failed),
        ));
    }

    let shared_summary = shared_cache(&lines, &auth, &mut failures);

    Ok(format!(
        "{{\"failures\":{},\"vector_count\":{vector_count},\
         \"auth_responses\":{},\"canary_responses\":{},\"system_probe_reached_canary\":{probe_seen},\
         \"bypass_queries\":{},\"auth_other_clients\":{},\
         \"bridge_asked\":{},\"bridge_asked_not_in_auth_log\":{},\"auth_log_not_asked_by_bridge\":{},\
         \"direct_logged\":{},\"direct_logged_not_asked_by_bridge\":{},\"bridge_asked_not_logged_for_direct\":{},\
         \"shared_cache\":{shared_summary},{}}}",
        json::strings(failures.iter().map(String::as_str)),
        auth.len(),
        canary.len(),
        json::strings(
            bypass
                .iter()
                .map(|entry| format!("{} {} {}", entry.client, entry.qtype, entry.qname))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str)
        ),
        json::strings(other_clients),
        asked.len(),
        names(&asked_not_logged),
        names(&logged_not_asked),
        direct_logged.len(),
        names(&direct_only),
        names(&asked_not_direct),
        mode_summaries.join(","),
    ))
}

/// The shared-cache probe passes when both clone lookups succeeded,
/// `mail-auth` gave the vector's expected outcome with no difference, and
/// the auth server saw each of the two names once from the owner runner,
/// although both sides read both.
fn shared_cache(lines: &[&str], auth: &[Logged], failures: &mut Vec<String>) -> String {
    let Some(line) = lines
        .iter()
        .find(|line| json::member(line, "kind") == Some("shared_cache"))
    else {
        failures.push("the shared-cache probe did not run".into());
        return "{\"probe_ran\":false}".to_string();
    };
    let owner: Vec<&Logged> = auth
        .iter()
        .filter(|entry| entry.client == OWNER_RUNNER_IP)
        .collect();
    let asked = |name: Option<&str>| {
        owner
            .iter()
            .filter(|entry| entry.qtype == "TXT" && Some(entry.qname.as_str()) == name)
            .count()
    };
    let first_queries = asked(json::member(line, "clone_first"));
    let after_queries = asked(json::member(line, "clone_after"));
    let first_outcome = json::member(line, "clone_first_outcome").unwrap_or_default();
    let after_outcome = json::member(line, "clone_after_outcome").unwrap_or_default();
    let result = json::member(line, "mail_auth_result").unwrap_or_default();
    let expected = VECTORS
        .iter()
        .find(|vector| Some(vector.name) == json::member(line, "vector"))
        .map(|vector| vector.expected.result);
    let no_difference = line.contains("\"differs\":[]");
    let passed = first_outcome == "ok"
        && after_outcome == "ok"
        && Some(result) == expected
        && no_difference
        && first_queries == 1
        && after_queries == 1;
    if !passed {
        failures.push("the shared-cache probe failed".into());
    }
    format!(
        "{{\"probe_ran\":true,\"passed\":{passed},\"clone_first_outcome\":{},\"clone_after_outcome\":{},\
         \"mail_auth_result\":{},\"expected_result\":{},\"no_difference\":{no_difference},\
         \"clone_first_queries\":{first_queries},\"clone_after_queries\":{after_queries},\"owner_queries\":{}}}",
        json::string(first_outcome),
        json::string(after_outcome),
        json::string(result),
        json::opt_string(expected),
        json::strings(
            owner
                .iter()
                .map(|entry| format!("{} {} {}", entry.qtype, entry.qname, entry.status))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str)
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = ";; ->>HEADER<<- opcode: QUERY; status: NXDOMAIN; id: 33195
;; Flags: qr aa rd; QUERY: 1; ANSWER: 0; AUTHORITY: 1; ADDITIONAL: 1

;; EDNS PSEUDOSECTION:
;; Version: 0; flags: ; UDP size: 1232 B; ext-rcode: NOERROR

;; QUESTION SECTION:
;; Nope.Example.test.  \t IN A

;; AUTHORITY SECTION:
test.               \t300 IN SOA ns.test. hostmaster.test. 1 3600 600 86400 300

;; Sent 96 B
;; Time 2026-12-20 08:24:17 UTC
;; To 10.253.56.22@50393(UDP) in 0.0 ms
";

    #[test]
    fn parses_one_kdig_block() {
        assert_eq!(
            parse_kdig(SAMPLE),
            vec![Logged {
                client: "10.253.56.22".into(),
                qname: "nope.example.test.".into(),
                qtype: "A".into(),
                status: "NXDOMAIN".into(),
            }]
        );
    }
}
