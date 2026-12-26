//! A nameserver for the tests, without DNSSEC, whose answers a test gives.

#[path = "../../dns/tests/support/sockets.rs"]
mod sockets;

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// The types of the records it has.
const A: u8 = 1;
const PTR: u8 = 12;
const TXT: u8 = 16;

/// What [`Nameserver`] has at a name.
pub(crate) enum Reply {
    /// These addresses.
    Addresses(Vec<Ipv4Addr>),
    /// The name an address belongs to.
    Host(&'static str),
    /// This text.
    Text(&'static str),
    /// That there is no such name.
    NoName,
    /// That it failed.
    Failure,
    /// Nothing.
    Silence,
}

/// The names a nameserver was asked for, in lowercase.
#[derive(Clone)]
pub(crate) struct Nameserver {
    address: &'static str,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Nameserver {
    /// Answers on port 53 of `address`, one of its own on the loopback, as
    /// `reply` says.
    pub(crate) fn on(
        address: &'static str,
        reply: impl Fn(&str) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let names = Arc::clone(&asked);
        sockets::serve(address.parse().expect("an address"), move |query, _| {
            let name = name_asked(query);
            names.lock().expect("held").push(name.clone());
            answered(query, reply(&name))
        });
        Self { address, asked }
    }

    /// Writes the `resolv.conf` that names it alone.
    pub(crate) fn name_in(&self, resolv_conf: &Path) {
        let line = format!("nameserver {}\n", self.address);
        std::fs::write(resolv_conf, line).expect("written");
    }

    /// Forgets which names it was asked for.
    pub(crate) fn forget(&self) {
        self.asked.lock().expect("held").clear();
    }

    /// Whether it was asked for `name`.
    pub(crate) fn was_asked(&self, name: &str) -> bool {
        self.asked().iter().any(|asked| asked == name)
    }

    /// Every name it was asked for so far.
    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("held").clone()
    }
}

/// The answer to `query`, if there is one: about anything else than what it has,
/// a name says nothing.
fn answered(query: &[u8], reply: Reply) -> Option<Vec<u8>> {
    let name = query[12..].iter().position(|byte| *byte == 0)?;
    let question = 12 + name + 5;
    let [high, asked, 0, 1] = query[question - 4..question] else {
        return None;
    };
    let mut answer = query[..question].to_vec();
    answer[2] |= 0x80;
    // No record but the ones it has, and the OPT record left out.
    answer[6..12].fill(0);
    let (code, kind, records) = match reply {
        Reply::Addresses(addresses) => {
            let addresses = addresses.iter().map(|address| address.octets().to_vec());
            (0, A, addresses.collect())
        }
        Reply::Host(name) => {
            let labels = name.split('.').chain([""]);
            (0, PTR, vec![labels.flat_map(with_its_length).collect()])
        }
        Reply::Text(text) => (0, TXT, vec![with_its_length(text)]),
        Reply::NoName => (3, asked, Vec::new()),
        Reply::Failure => (2, asked, Vec::new()),
        Reply::Silence => return None,
    };
    answer[3] = 0x80 | code;
    if (high, asked) != (0, kind) {
        return Some(answer);
    }
    answer[7] = u8::try_from(records.len()).expect("a few");
    for record in records {
        let record: Vec<u8> = record;
        let length = u8::try_from(record.len()).expect("short");
        answer.extend([0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 60, 0, length]);
        answer.extend(record);
    }
    Some(answer)
}

/// `text` as the DNS has a label, and a text.
fn with_its_length(text: &str) -> Vec<u8> {
    let length = u8::try_from(text.len()).expect("short");
    std::iter::once(length).chain(text.bytes()).collect()
}

/// The name the DNS message `query` asks for.
fn name_asked(query: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut rest = &query[12..];
    while let Some((length, after)) = rest.split_first().filter(|(length, _)| **length > 0) {
        let (label, after) = after.split_at(usize::from(*length));
        labels.push(String::from_utf8_lossy(label).to_lowercase());
        rest = after;
    }
    labels.join(".")
}
