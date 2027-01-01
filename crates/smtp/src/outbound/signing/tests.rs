//! The signing step alone: what no message of the queue has yet, and the form of
//! a signature.

use std::future::poll_fn;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use tabellarius_crypto::DkimKey;
use tabellarius_store::test_families::test_master_keys;
use tabellarius_types::ManualClock;
use tabellarius_types::actor::{Actor, Principal};
use tabellarius_types::dkim::Selector;
use tabellarius_types::limits::{
    DKIM_OPEN_DOMAINS_MAX, DKIM_OPEN_KEY_BYTES, OUTGOING_HEADER_MAX_BYTES,
};

use super::*;
use hosted::{Hosted, MADE_AT, families, intents};

#[expect(dead_code, reason = "the tests of the delivery use the rest")]
#[path = "../../../tests/hosted/mod.rs"]
mod hosted;
#[expect(dead_code, reason = "the peak is measured, not what stays")]
#[path = "../../../../types/tests/support/memory.rs"]
mod memory;

const DOMAIN: &str = "example.org";
const TEXT: &str = "From: a@example.org\r\nSubject: hello\r\n\r\nhello\r\n";

/// A directory, removed on drop.
struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Root {
    fn new(test: &str) -> Self {
        let process = std::process::id();
        let root = std::env::temp_dir().join(format!("tabellarius-signing-{process}-{test}"));
        std::fs::create_dir_all(root.join("data")).expect("created");
        Self(root)
    }
}

struct Site {
    _root: Option<Root>,
    store: Arc<Store>,
    hosted: Hosted,
    signer: Signer,
}

impl Site {
    async fn open(test: &str) -> Self {
        let root = Root::new(test);
        let site = Self::open_at(&root.0).await;
        Self {
            _root: Some(root),
            ..site
        }
    }

    async fn open_at(root: &Path) -> Self {
        let store = Store::open_with_intents(
            root.join("data"),
            test_master_keys(&root.join("credentials")).expect("KEK"),
            Arc::new(families().build().expect("a registry")),
            Arc::new(intents()),
            Arc::new(ManualClock::new(MADE_AT)),
        );
        let store = Arc::new(store.await.expect("opened"));
        let hosted = Hosted::load(&store).await;
        let signer = Signer::new(Arc::clone(&hosted.keys), Arc::clone(&hosted.alerts) as _);
        Self {
            _root: None,
            store,
            hosted,
            signer,
        }
    }

    async fn message(&self, head: &str, text: &str) -> Unsigned<'static> {
        let mut writer = self.store.outbound_spool().receive();
        writer.append(text.as_bytes()).await.expect("room");
        Unsigned {
            recipients: Arc::default(),
            head: head.into(),
            text: writer.finish().await.expect("whole"),
            has_eight_bit: false,
            has_utf8_header: false,
            returned: None,
            id: None,
        }
    }

    /// The message with `head` and `text`, of which each recipient gets a copy.
    async fn copies(&self, head: &str, text: &str) -> Copies<'static> {
        let message = self.message(head, text).await;
        let origin = OutgoingOrigin::IdentitySubmission;
        let read = self.signer.read(&self.store, message.text.clone(), origin);
        let read = read.await.expect("read");
        let copies = self
            .signer
            .finish_copies(&self.store, message, &read, MADE_AT);
        copies.await.expect("prepared")
    }

    /// The lines above the text of the message with `head` and `text` as it
    /// leaves, and how many signatures it has.
    async fn finished(
        &self,
        origin: OutgoingOrigin,
        head: &str,
        text: &str,
    ) -> Result<(String, Option<Signatures>), ReleaseError> {
        let message = self.message(head, text).await;
        let read = self.signer.read(&self.store, message.text.clone(), origin);
        let read = read.await?;
        let finished = self.signer.finish(&self.store, message, &read, MADE_AT);
        let (outgoing, signatures) = finished.await?;
        let head = String::from_utf8(outgoing.head.clone()).expect("text");
        Ok((head, signatures))
    }
}

/// A stranger who writes a Hosted domain in `From` does not have it proved by
/// sending through an Alias, and nobody is told that the domain has no key.
#[tokio::test]
async fn mail_is_signed_for_those_the_server_vouches_for_alone() {
    let site = Site::open("origins").await;
    site.hosted.host(DOMAIN).await;
    let passed_on = [
        OutgoingOrigin::SieveRedirect,
        OutgoingOrigin::UserForwarding,
        OutgoingOrigin::AliasForward,
    ];
    let head = "Received: from b\r\n";
    for has_keys in [false, true] {
        if has_keys {
            site.hosted.create(DOMAIN).await;
            site.hosted.confirm(DOMAIN).await;
        }
        for origin in passed_on {
            let finished = site.finished(origin, head, TEXT).await;
            assert_eq!(finished.expect("released"), (head.to_owned(), None));
        }
        assert_eq!(site.hosted.alerts.raised(), []);
    }
    for &origin in OutgoingOrigin::ALL {
        let finished = site.finished(origin, head, TEXT).await;
        let (_, signatures) = finished.expect("released");
        let is_signed = signatures == Some(Signatures::Both);
        assert_eq!(is_signed, !passed_on.contains(&origin), "{origin:?}");
    }
}

/// What the fields of one copy alone are in these tests.
fn own_fields() -> [Field; 2] {
    ["List-Unsubscribe", "List-Unsubscribe-Post"].map(|name| (name, " a\r\n".to_owned()))
}

/// Polls `waiting` until none of it has been ready for a while.
async fn poll_while_it_goes_on<F: Future + Unpin>(
    waiting: &mut Vec<F>,
    mut done: impl FnMut(F::Output),
) {
    const ROUNDS: usize = 200;
    let mut left = ROUNDS;
    while left > 0 && !waiting.is_empty() {
        left -= 1;
        poll_fn(|context| {
            waiting.retain_mut(|one| match Pin::new(one).poll(context) {
                Poll::Ready(output) => {
                    done(output);
                    left = ROUNDS;
                    false
                }
                Poll::Pending => true,
            });
            Poll::Ready(())
        })
        .await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// The keys of a copy count among what the signatures hold: those that find no
/// place among the open ones are held as long as it is signed.
#[tokio::test]
async fn a_copy_takes_a_turn_to_be_signed_and_none_to_leave_unsigned() {
    let site = Site::open("turns").await;
    site.hosted.with_keys(DOMAIN).await;
    let head = "Received: from b\r\n";
    let signed = site.copies(head, TEXT).await;
    let unsigned = TEXT.replace(DOMAIN, "elsewhere.example");
    let unsigned = site.copies(head, &unsigned).await;
    let (store, signer) = (&site.store, &site.signer);

    let most = u32::try_from(OUTBOUND_SIGNINGS_MAX).expect("few");
    let turns = signer.turns.acquire_many(most).await.expect("open");
    let mut waiting = vec![Box::pin(signed.with(store, signer, own_fields()))];
    poll_while_it_goes_on(&mut waiting, |_| panic!("it has a turn")).await;
    let other = unsigned.with(store, signer, own_fields()).await;
    assert!(other.expect("made").1 == Signatures::None);
    drop(turns);
    let (_, signatures) = waiting.remove(0).await.expect("signed");
    assert!(signatures == Signatures::Both);
    // Nobody keeps a turn.
    let turns = signer.turns.try_acquire_many(most);
    assert!(turns.is_ok());
}

/// Far more than stay open: the keys of all of them would take many times what
/// the signatures may.
const MANY_DOMAINS: usize = 500;
/// What the count of the system may be off by, for the one processor there is.
const COUNT_IS_OFF_BY: u64 = 256 * 1_024;
/// What a process of the test below does, and where.
const MEMORY_STEP: &str = "TABELLARIUS_COPIES_MEMORY_STEP";
const MEMORY_ROOT: &str = "TABELLARIUS_COPIES_MEMORY_ROOT";

/// Hosts that many domains, each with a key of the largest size.
async fn fill(site: &Site) {
    let files = include_str!("../../../../crypto/tests/fixtures/dkim-keys.txt");
    let (_, file) = files.split_once("== rsa-4096-pkcs1\n").expect("there");
    let (file, _) = file.split_once("== ").expect("another follows");
    for number in 0..MANY_DOMAINS {
        let domain = numbered(number);
        site.hosted.host(domain.as_str()).await;
        let key = DkimKey::from_pem(file.as_bytes()).expect("a key");
        let (keys, selector) = (&site.hosted.keys, Selector::parse("s1").expect("one"));
        let actor = Actor::new(Principal::System);
        let imported = keys.import(&site.store, actor, MADE_AT, domain, selector, key);
        imported.await.expect("stored");
    }
}

/// Has a copy for each of the domains ask for its keys at once, and measures what
/// is held while no signature comes to its end.
async fn hold_for_all(site: &Site) {
    let domains: Vec<DomainName> = (0..MANY_DOMAINS).map(numbered).collect();
    let (store, signer) = (&site.store, &site.signer);
    let ask = |domain| Box::pin(signer.keys_in_turn(store, domain));
    // What the first ones take once and for all is not of the keys.
    for domain in &domains[..2 * DKIM_OPEN_DOMAINS_MAX] {
        let keys = ask(domain).await.expect("read");
        assert_eq!(keys.expect("it signs").signers.len(), 1);
    }
    let mut held = Vec::with_capacity(MANY_DOMAINS);
    let mut waiting: Vec<_> = domains.iter().map(ask).collect();
    // The peak starts again from what is held now (proc_pid_clear_refs(5)).
    std::fs::write("/proc/self/clear_refs", "5").expect("its own");
    let before = memory::size("self", "VmRSS:").expect("Linux");
    poll_while_it_goes_on(&mut waiting, |keys| held.push(keys.expect("read"))).await;
    let peak = memory::size("self", "VmHWM:").expect("Linux");
    let taken = peak.saturating_sub(before);
    let of_one = DKIM_OPEN_KEY_BYTES * DkimKeyType::ALL.len() as u64;
    let most = OUTBOUND_SIGNINGS_MAX as u64 * of_one + COUNT_IS_OFF_BY;
    println!(
        "{} of {MANY_DOMAINS} copies have their keys: {taken} bytes of {most}",
        held.len()
    );
    assert!(taken < most, "{taken} of {most}");
    assert_eq!(held.len(), OUTBOUND_SIGNINGS_MAX);

    // Each of the others has its turn once one is over.
    let mut done = held.len();
    while !waiting.is_empty() {
        held.clear();
        poll_while_it_goes_on(&mut waiting, |keys| {
            done += 1;
            drop(keys);
        })
        .await;
    }
    assert_eq!(done, MANY_DOMAINS);
}

/// Alone in its process, whose memory it measures. Another one stored the keys,
/// and had their room in its heap.
#[tokio::test]
async fn the_copies_for_many_domains_at_once_hold_the_keys_of_a_few() {
    if let Some(step) = std::env::var_os(MEMORY_STEP) {
        let root = PathBuf::from(std::env::var_os(MEMORY_ROOT).expect("set"));
        let site = Site::open_at(&root).await;
        return match step == "fill" {
            true => fill(&site).await,
            false => hold_for_all(&site).await,
        };
    }
    let root = Root::new("memory");
    for step in ["fill", "measure"] {
        // The count of the system is off by so much for each processor.
        let done = std::process::Command::new("taskset")
            .args(["--cpu-list", "0"])
            .arg(std::env::current_exe().expect("this test"))
            .args(["--exact", "--nocapture"])
            .arg("outbound::signing::tests::the_copies_for_many_domains_at_once_hold_the_keys_of_a_few")
            .env(MEMORY_STEP, step)
            .env(MEMORY_ROOT, &root.0)
            .output();
        let done = done.expect("util-linux");
        let said = String::from_utf8_lossy(&done.stdout);
        let failed = String::from_utf8_lossy(&done.stderr);
        println!("{said}");
        assert!(said.contains("1 passed"), "{step}: {said}");
        let status = done.status;
        assert!(status.success(), "{step}: {status}\n{said}\n{failed}");
    }
}

/// The bounces of a message come back to the domain of its author.
#[tokio::test]
async fn the_author_is_told_of_any_header_a_client_may_submit() {
    let site = Site::open("author").await;
    let origin = OutgoingOrigin::IdentitySubmission;
    let around = "From: \"\" <a@example.org>\r\n".len();
    let name = "x".repeat(OUTGOING_HEADER_MAX_BYTES - around);
    let longest = format!("From: \"{name}\" <a@example.org>\r\n\r\nFrom: b@example.net\r\n");
    for (text, expected) in [
        (longest.as_str(), Some("example.org")),
        ("Subject: a\r\n\r\nFrom: a@example.org\r\n", None),
        ("From: a@example.org\r\nFrom: a@example.org\r\n\r\n", None),
    ] {
        let text = site.message("", text).await.text;
        let read = site.signer.read(&site.store, text, origin).await;
        let author = read.expect("read").author();
        assert_eq!(author.as_ref().map(DomainName::as_str), expected);
    }
}

/// What a list adds for each recipient is above the text, which is read once.
#[tokio::test]
async fn copies_of_a_text_are_each_signed_with_what_is_above_it() {
    let site = Site::open("copies").await;
    site.hosted.with_keys(DOMAIN).await;
    let signers = site.hosted.signers(DOMAIN).await;
    let domain = DomainName::parse(DOMAIN).expect("a name");
    let text = site.message("", TEXT).await.text;
    let origin = OutgoingOrigin::IdentitySubmission;
    let read = site.signer.read(&site.store, text, origin).await;
    let read = read.expect("read");
    let mut all = std::collections::BTreeSet::new();
    for copy in 0..3 {
        let head = format!(
            "List-Unsubscribe: <https://example.org/{copy}>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
        );
        // It leaves with the text that was read, whatever it had.
        let message = site.message(&head, "another").await;
        let signed = site.signer.finish(&site.store, message, &read, MADE_AT);
        let (outgoing, signatures) = signed.await.expect("signed");
        assert_eq!(signatures, Some(Signatures::Both));
        assert_eq!(outgoing.text.size(), TEXT.len());
        let whole = [head.as_bytes(), TEXT.as_bytes()];
        let made = signatures_of(whole, &domain, &signers, MADE_AT).expect("signed");
        assert!(made[0].contains("List-Unsubscribe:List-Unsubscribe-Post"));
        assert_eq!(outgoing.head, [made.concat(), head].concat().into_bytes());
        all.extend(made);
    }
    assert_eq!(all.len(), 3 * DkimKeyType::ALL.len());
}

#[tokio::test]
async fn a_text_that_a_server_could_end_early_never_leaves_whoever_sends_it() {
    let site = Site::open("line-ends").await;
    for &origin in OutgoingOrigin::ALL {
        for text in ["From: a@example.org\n", "a\r\n\r\nb\r"] {
            let finished = site.finished(origin, "", text).await;
            assert!(matches!(finished, Err(ReleaseError::LineEnds)), "{text:?}");
        }
    }
}

/// Each limit at its last byte, and one past it.
#[tokio::test]
async fn what_is_too_large_to_sign_leaves_unsigned() {
    let site = Site::open("too-large").await;
    site.hosted.host(DOMAIN).await;
    site.hosted.import(DOMAIN, "s1", DkimKeyType::Ed25519).await;
    let origin = OutgoingOrigin::IdentitySubmission;
    let signatures = async |above: &str| {
        let text = format!("{above}{TEXT}");
        let finished = site.finished(origin, "", &text).await;
        let (head, signatures) = finished.expect("released");
        let signatures = signatures.expect("vouched for");
        assert_eq!(head.is_empty(), signatures == Signatures::None);
        (head.len(), signatures)
    };
    let long = |bytes: usize| format!("References: {}\r\n", "a".repeat(bytes));
    let (length, _) = signatures(&long(1)).await;
    let of_text = "From: a@example.org\r\nSubject: hello\r\n".len() + long(0).len();
    let most = SIGNED_FIELDS_BYTES_MAX - length - of_text;
    assert_eq!(signatures(&long(most)).await, (length, Signatures::One));
    assert_eq!(signatures(&long(most + 1)).await, (0, Signatures::None));
    assert_eq!(
        signatures(&long(SIGNED_FIELDS_BYTES_MAX)).await,
        (0, Signatures::None)
    );
    // What is not signed does not count.
    let other = format!("X-Other: {}\r\n", "a".repeat(SIGNED_FIELDS_BYTES_MAX));
    assert_eq!(signatures(&other).await.1, Signatures::One);

    let many = |times: usize| "Sender:\r\n".repeat(times);
    let fits = DKIM_SIGNATURE_MAX_BYTES / "Sender:".len();
    let (length, one) = signatures(&many(fits * 9 / 10)).await;
    assert_eq!(one, Signatures::One);
    assert!(length <= DKIM_SIGNATURE_MAX_BYTES);
    assert_eq!(signatures(&many(fits)).await, (0, Signatures::None));
    assert_eq!(site.hosted.alerts.raised(), [], "the domain has its keys");
}

/// Without being read whole, and without a signature that is thrown away.
#[tokio::test]
async fn thousands_of_short_fields_leave_unsigned() {
    let site = Site::open("short-fields").await;
    site.hosted.with_keys(DOMAIN).await;
    let fields = "Sender:\r\n".repeat(SIGNED_FIELDS_BYTES_MAX / 2 / "Sender:\r\n".len());
    let origin = OutgoingOrigin::IdentitySubmission;
    let finished = site.finished(origin, "", &format!("{fields}{TEXT}")).await;
    let expected = (String::new(), Some(Signatures::None));
    assert_eq!(finished.expect("released"), expected);
}

/// The digests the two RFC give, or that openssl gives for the body they ask for.
#[tokio::test]
async fn the_digest_of_a_body_is_the_one_the_rfc_has() {
    let site = Site::open("bodies").await;
    site.hosted.with_keys(DOMAIN).await;
    let signers = site.hosted.signers(DOMAIN).await;
    let domain = DomainName::parse(DOMAIN).expect("a name");
    // RFC 6376, sections 3.4.4 and A.2; RFC 8463, section A.3, has the second too.
    let empty = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    let game = "2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=";
    let text = "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.";
    for (body, digest) in [
        (String::new(), empty),
        ("\r\n".to_owned(), empty),
        ("\r\n \t\r\n\r\n".to_owned(), empty),
        (format!("{text}\r\n"), game),
        (text.to_owned(), game),
        (format!("{text} \t\r\n\r\n\r\n"), game),
        (text.replace("  ", "\t "), game),
    ] {
        let message = format!("From: a@example.org\r\n\r\n{body}");
        for at in 0..=message.len() {
            let (first, last) = message.as_bytes().split_at(at);
            let signatures = signatures_of([first, last], &domain, &signers[..1], MADE_AT);
            let signature = signatures.expect("signed").concat().replace("\r\n\t", "");
            let has_digest = signature.contains(&format!("bh={digest};"));
            assert!(has_digest, "{body:?} cut at {at}: {signature}");
        }
    }
}

#[tokio::test]
async fn a_signature_is_folded_where_it_may_be() {
    let site = Site::open("folded").await;
    let long = format!("{}.example", ["d".repeat(50), "e".repeat(50)].join("."));
    for domain in [DOMAIN, &long] {
        site.hosted.with_keys(domain).await;
        let signers = site.hosted.signers(domain).await;
        let domain = DomainName::parse(domain).expect("a name");
        // So that each name stands at each place of a line.
        for times in 0..40 {
            let text = format!("{}{TEXT}", "List-Id: a\r\n".repeat(times));
            let signatures = signatures_of([text.as_bytes()], &domain, &signers, MADE_AT);
            for signature in signatures.expect("signed") {
                let lines: Vec<&str> = signature.split("\r\n").collect();
                let (last, lines) = lines.split_last().expect("one");
                assert_eq!(*last, "");
                for line in lines {
                    let is_domain = line.trim_start() == format!("d={domain};");
                    // RFC 5322, section 2.1.1.
                    assert!(line.len() <= 78 || is_domain, "{line}");
                    assert!(
                        line.trim_end() == *line && !line.trim().is_empty(),
                        "{line:?}"
                    );
                }
                assert!(lines[1..].iter().all(|line| line.starts_with('\t')));
            }
        }
    }
}

fn numbered(number: usize) -> DomainName {
    DomainName::parse(&format!("d{number}.example")).expect("a name")
}

const NO_KEY: Standing = Standing::Lacking {
    effect: UnsignedEffect::Leaves,
    has_waiting: false,
};

/// The alerts that are open when a sink with room for all took each call.
fn open(alerts: &tabellarius_types::alert::RecordingAlerts) -> BTreeSet<AlertKey> {
    let cleared = alerts.cleared();
    let raised = alerts.raised();
    let raised = raised.iter().map(Alert::key);
    raised.filter(|key| !cleared.contains(key)).collect()
}

/// The other alerts of the server keep their room.
#[tokio::test]
async fn so_many_domains_have_an_alert_each_and_the_others_are_counted_in_one() {
    const DOMAINS: usize = 300;
    let site = Site::open("many").await;
    let alerts = &site.hosted.alerts;
    for number in 0..DOMAINS {
        site.signer.tell(&numbered(number), NO_KEY, MADE_AT);
    }
    let unnamed = DOMAINS - DKIM_ALERTS_MAX;
    assert_eq!(
        alerts.raised().last(),
        Some(&Alert::DomainsUnsigned { unnamed })
    );
    assert_eq!(open(alerts).len(), DKIM_ALERTS_MAX + 1);

    // One that is well again leaves its alert to another.
    let last = numbered(DOMAINS - 1);
    site.signer.tell(&numbered(0), Standing::Well, MADE_AT);
    assert!(!open(alerts).contains(&AlertKey::domain_unsigned(&numbered(0))));
    let later = MADE_AT + again_ms();
    site.signer.tell(&last, NO_KEY, later);
    let raised = alerts.raised();
    let [.., named, others] = &raised[..] else {
        panic!("{raised:?}");
    };
    assert_eq!(named.key(), AlertKey::domain_unsigned(&last));
    let unnamed = unnamed - 1;
    assert_eq!(*others, Alert::DomainsUnsigned { unnamed });

    // None of them is hosted here, which the next look finds.
    site.signer.look_again(&site.store, &[], later).await;
    let cleared = alerts.cleared();
    for number in 0..DOMAINS {
        let key = AlertKey::domain_unsigned(&numbered(number));
        assert!(cleared.contains(&key), "{number}");
    }
    assert_eq!(
        cleared
            .iter()
            .filter(|key| **key == AlertKey::domains_unsigned())
            .count(),
        1
    );
}

/// An earlier run of the server left alerts, one of them about a domain that is
/// not named any more.
#[tokio::test]
async fn the_alerts_of_an_earlier_run_go_when_nothing_holds_them() {
    let site = Site::open("earlier").await;
    let gone = AlertKey::domain_unsigned(&numbered(0));
    let before = [gone.clone(), AlertKey::domains_unsigned()];
    site.signer.look_again(&site.store, &before, MADE_AT).await;
    assert_eq!(site.hosted.alerts.cleared(), before);

    for number in 1..=DKIM_ALERTS_MAX {
        site.signer.tell(&numbered(number), NO_KEY, MADE_AT);
    }
    site.signer.tell(&numbered(0), NO_KEY, MADE_AT);
    assert_eq!(site.hosted.alerts.cleared().last(), Some(&gone));
}

/// The sink may have had no room, and does not say so.
#[tokio::test]
async fn what_was_told_is_offered_again_after_a_while_and_not_before() {
    let site = Site::open("again").await;
    let tell = |at| site.signer.tell(&numbered(0), NO_KEY, at);
    let raised = || site.hosted.alerts.raised().len();
    tell(MADE_AT);
    tell(MADE_AT + again_ms() - 1);
    assert_eq!(raised(), 1);
    tell(MADE_AT + again_ms());
    assert_eq!(raised(), 2);
    // The clock was set back.
    tell(MADE_AT);
    assert_eq!(raised(), 3);
}

/// A server of a hundred thousand domains remembers a part of them, and those
/// that lack something first.
#[tokio::test]
async fn what_was_told_is_remembered_of_so_many_domains() {
    let site = Site::open("told").await;
    let remembered = || site.signer.told().domains.len();
    for number in 0..DKIM_TOLD_DOMAINS_MAX {
        let standing = if number == 0 { NO_KEY } else { Standing::Well };
        site.signer.tell(&numbered(number), standing, MADE_AT);
    }
    assert_eq!(remembered(), DKIM_TOLD_DOMAINS_MAX);
    let tell = |number| {
        let domain = numbered(DKIM_TOLD_DOMAINS_MAX + number);
        site.signer.tell(&domain, NO_KEY, MADE_AT);
    };
    tell(0);
    assert_eq!(remembered(), 2);
    for number in 1..=DKIM_TOLD_DOMAINS_MAX {
        tell(number);
    }
    assert_eq!(remembered(), DKIM_TOLD_DOMAINS_MAX);
}
