//! What the signer holds of a message: alone in its process, whose memory it
//! measures.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};

use tabellarius_crypto::DkimKey;
use tabellarius_identity::DkimSigner;
use tabellarius_smtp::outbound::signatures_of;
use tabellarius_types::dkim::{DkimKeyType, Selector};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::{
    DKIM_OPEN_KEY_BYTES, OUTBOUND_PIECE_BYTES, OUTBOUND_SIGNING_BYTES, OUTBOUND_SIGNINGS_MAX,
    SIGNED_FIELDS_BYTES_MAX, SMTP_MESSAGE_SIZE_MAX_BYTES,
};

/// Room for the signature in what it covers.
const OF_THE_SIGNATURE: usize = 1_024;

/// The memory of this process that is no file, in bytes. The pages are counted one
/// by one (`proc_pid_smaps(5)`): what `/proc/self/status` says, the peak above
/// all, may leave out as much for each thread as what is measured here.
fn anonymous_memory() -> u64 {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").expect("Linux");
    let size = rollup
        .lines()
        .find_map(|line| line.strip_prefix("Anonymous:"))
        .and_then(|size| size.trim().strip_suffix(" kB"))
        .expect("the size");
    1_024 * size.parse::<u64>().expect("a number")
}

/// The largest message there is, with as much to sign in its header as may be.
/// The keys are measured where they are kept (`crates/crypto`).
#[test]
fn the_signer_holds_the_fields_and_none_of_the_body() {
    let signers: Vec<DkimSigner> = DkimKeyType::ALL
        .iter()
        .map(|&key_type| DkimSigner {
            selector: Selector::parse(&key_type.to_string()).expect("a selector"),
            key: DkimKey::generate(key_type).expect("generated"),
        })
        .collect();
    let domain = DomainName::parse("example.org").expect("a name");
    let field = b"References: ";
    let long = vec![b'a'; SIGNED_FIELDS_BYTES_MAX - field.len() - OF_THE_SIGNATURE];
    let header = [&field[..], &long, b"\r\n\r\n"].concat();
    let line = b"0123456789abcdef0123456789abcd\r\n";
    let piece = line.repeat(OUTBOUND_PIECE_BYTES / line.len());
    let pieces = SMTP_MESSAGE_SIZE_MAX_BYTES / piece.len();

    let started = Arc::new(Barrier::new(OUTBOUND_SIGNINGS_MAX + 1));
    let read = Barrier::new(OUTBOUND_SIGNINGS_MAX + 1);
    let held = std::thread::scope(|scope| {
        let sign = || {
            started.wait();
            started.wait();
            let body = std::iter::repeat_n(&piece[..], pieces);
            // All of them hold what they ever will at one moment.
            let end = std::iter::once_with(|| {
                read.wait();
                read.wait();
                &b""[..]
            });
            let message = header.chunks(OUTBOUND_PIECE_BYTES).chain(body).chain(end);
            let signatures = signatures_of(message, &domain, &signers, 0);
            assert_eq!(signatures.expect("signed").len(), signers.len());
        };
        let threads: Vec<_> = (0..OUTBOUND_SIGNINGS_MAX)
            .map(|_| scope.spawn(sign))
            .collect();
        started.wait();
        let before = anonymous_memory();
        started.wait();
        read.wait();
        let held = anonymous_memory().saturating_sub(before);
        read.wait();
        for thread in threads {
            thread.join().expect("no panic");
        }
        held / OUTBOUND_SIGNINGS_MAX as u64
    });
    println!("a message that is signed takes {held} bytes at most");
    assert!(held >= long.len() as u64, "nothing was measured");
    let of_keys = DkimKeyType::ALL.len() as u64 * DKIM_OPEN_KEY_BYTES;
    assert!(held <= OUTBOUND_SIGNING_BYTES - of_keys, "{held}");
}
