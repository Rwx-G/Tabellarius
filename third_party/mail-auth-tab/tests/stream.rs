//! The two bounds a streamed message is read with.

#![forbid(unsafe_code)]

use encodify::base64;
use mail_auth_tab::{
    DkimResult, Limits, MessageAuthenticator,
    crypto::Ed25519Key,
    dkim::DkimSigner,
    dns::{Answer, Record, RecordType, Resolver, ResolverFuture},
    headers::HeaderWriter,
    stream::{MessageStream, StreamedMessage},
};
use std::sync::Arc;

const LIMITS: Limits = Limits {
    spf_lookups: 10,
    spf_void_lookups: 2,
    spf_mx_names: 10,
    spf_ptr_names: 10,
    arc_sets: 50,
    signed_header_bytes: usize::MAX,
};

/// Publishes one key under every name.
struct OneKey(Vec<u8>);

impl Resolver for OneKey {
    fn resolve<'x>(&'x self, _: &'x str, _: RecordType) -> ResolverFuture<'x> {
        Box::pin(async {
            Answer::Records {
                records: vec![Record::Txt(self.0.clone())],
                expires: None,
            }
        })
    }
}

fn key() -> Ed25519Key {
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    pkcs8.extend_from_slice(&[0x5a; 32]);
    Ed25519Key::from_pkcs8_maybe_unchecked_der(&pkcs8).unwrap()
}

const MESSAGE: &str = "From: sender@example.com\r\nSubject: hello\r\n\r\nThe body.\r\n";

/// [`MESSAGE`] under `count` signatures that say how much of it they cover.
fn signed(count: usize) -> String {
    let signature = DkimSigner::from_key(key())
        .domain("example.com")
        .selector("s")
        .headers(["From", "Subject"])
        .body_length(true)
        .sign(MESSAGE.as_bytes())
        .unwrap()
        .to_header();
    assert!(signature.contains("l="), "{signature}");
    format!("{}{MESSAGE}", signature.repeat(count))
}

fn read(stream: MessageStream, message: &str) -> StreamedMessage {
    let mut stream = stream;
    for chunk in message.as_bytes().chunks(7) {
        stream.write(chunk);
    }
    stream.finish().unwrap()
}

async fn passes(stream: MessageStream, message: &str) -> Vec<bool> {
    let public = base64::STANDARD.encode(key().public_key());
    let record = format!("v=DKIM1; k=ed25519; p={public}");
    MessageAuthenticator::new(Arc::new(OneKey(record.into_bytes())), 0, LIMITS)
        .verify_dkim(&read(stream, message).message())
        .await
        .iter()
        .map(|output| output.result() == &DkimResult::Pass)
        .collect()
}

#[tokio::test]
async fn a_signature_of_a_part_of_the_body_fails_when_there_is_more() {
    let message = signed(1);
    let longer = format!("{message}And a word of somebody else.\r\n");
    let by_length = || MessageStream::new().strict(false);
    assert_eq!(passes(by_length(), &message).await, [true]);
    assert_eq!(passes(by_length(), &longer).await, [true]);
    let whole = || by_length().whole_body();
    assert_eq!(passes(whole(), &message).await, [true]);
    assert_eq!(passes(whole(), &longer).await, [false]);
}

#[tokio::test]
async fn blanks_before_a_colon_change_nothing_and_a_form_feed_is_no_blank() {
    let message = signed(1);
    for (written, changed, pass) in [
        ("\nFrom: ", "\nFrom \t: ", true),
        ("\nFrom: ", "\nFrom\u{c}: ", false),
        (
            "example.com\r\nSubject: hello",
            "example.com\r\nSubject: \u{c}hello",
            false,
        ),
        ("\nSubject: hello\r\n", "\nSubject: hello\u{c}\r\n", false),
    ] {
        assert!(message.contains(written));
        let changed = message.replace(written, changed);
        let stream = MessageStream::new().strict(false);
        assert_eq!(passes(stream, &changed).await, [pass], "{changed:?}");
    }
}

#[tokio::test]
async fn no_more_signatures_are_read_than_allowed() {
    let message = signed(5);
    let stream = MessageStream::new().strict(false).max_dkim_signatures(3);
    assert_eq!(passes(stream, &message).await, [true; 3]);
}
