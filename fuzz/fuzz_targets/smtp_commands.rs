//! An SMTP session (`smtp-proto-tab`): the command lines a peer sends, and
//! the message data and chunks they announce. The same session is read
//! whole, cut into reads, and by a strict reader, which also checks that an
//! address given out is the one between the brackets of its own line, and
//! that a client given out is the one a relay named.

#![no_main]

use libfuzzer_sys::fuzz_target;
use smtp_proto_tab::Request;
use tabellarius_fuzz::strict_reader::{Event, assert_read_strictly};
use tabellarius_fuzz::{SMTP_LIMITS, StreamInput};
use tabellarius_types::text::is_one_line;

fn is_printable_ascii(text: &str) -> bool {
    text.bytes().all(|ch| matches!(ch, b' '..=b'~'))
}

fuzz_target!(|input: StreamInput<'_>| {
    for event in assert_read_strictly(SMTP_LIMITS, input.stream, &input.reads()) {
        match event {
            Event::Command(Request::Mail { from }) => {
                assert!(is_one_line(&from.address));
                for decoded in [from.env_id, from.auth].into_iter().flatten() {
                    assert!(is_printable_ascii(&decoded));
                }
            }
            Event::Command(Request::Rcpt { to }) => {
                assert!(is_one_line(&to.address));
                if let Some(original) = to.orcpt {
                    assert!(is_one_line(&original.address));
                    assert!(
                        original.kind.eq_ignore_ascii_case("utf-8")
                            || is_printable_ascii(&original.address)
                    );
                }
            }
            Event::Command(
                Request::Ehlo { host } | Request::Helo { host } | Request::Lhlo { host },
            ) => assert!(is_one_line(&host)),
            Event::Command(
                Request::Xclient {
                    client: Err(refusal),
                }
                | Request::Xforward {
                    client: Err(refusal),
                },
            )
            | Event::Refused(refusal) => assert!(is_one_line(&refusal.to_string())),
            _ => {}
        }
    }
});
