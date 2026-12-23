//! The commands of an IMAP session (`tabellarius-imap`): where each ends, and
//! what the ones the server knows ask for. The stream is read whole and cut
//! into reads, and every valid command is the one the codec finds, whose
//! grammar is the reference, credentials included.

#![no_main]

use imap_codec::CommandCodec;
use imap_codec::decode::Decoder;
use imap_types::IntoStatic;
use imap_types::auth::AuthMechanism;
use imap_types::command::CommandBody;
use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{StreamInput, imap_commands};
use tabellarius_imap::Stage;
use tabellarius_imap::wire::{Asked, Authenticate, Command, SignInAttempt};
use tabellarius_types::limits::{IMAP_ENABLE_NAMES_MAX, IMAP_ID_FIELDS_MAX, IMAP_TAG_MAX_BYTES};

/// What the user name and the password a sign-in holds are.
fn credential(attempt: &SignInAttempt) -> Option<(&[u8], &[u8])> {
    match attempt {
        SignInAttempt::With(credential) => Some((
            credential.username.as_bytes(),
            credential.password.as_bytes(),
        )),
        SignInAttempt::Hopeless => None,
    }
}

/// The same, for whoever may be anybody: nothing for what is no text.
fn text<'a>(username: &'a [u8], password: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let is_text = |bytes| std::str::from_utf8(bytes).is_ok();
    (is_text(username) && is_text(password)).then_some((username, password))
}

/// How many fields an `ID` has.
fn fields<T>(parameters: &Option<Vec<T>>) -> usize {
    parameters.as_ref().map_or(0, Vec::len)
}

fn assert_asks_for(asked: &Asked, body: CommandBody<'_>) {
    match (body, asked) {
        (CommandBody::Login { username, password }, Asked::Login(Some(attempt))) => {
            let expected = text(username.as_ref(), password.declassify().as_ref());
            assert_eq!(credential(attempt), expected);
        }
        (
            CommandBody::Authenticate {
                mechanism: AuthMechanism::Plain,
                initial_response,
            },
            Asked::Authenticate(asked),
        ) => match initial_response {
            None => assert_eq!(asked, &Some(Authenticate::Plain(None))),
            Some(response) => {
                let parts = response.declassify().split(|&byte| byte == 0);
                match (&parts.collect::<Vec<_>>()[..], asked) {
                    (&[acts_for, username, password], Some(Authenticate::Plain(Some(attempt)))) => {
                        let acts_for_itself = acts_for.is_empty() || acts_for == username;
                        let expected = text(username, password).filter(|_| acts_for_itself);
                        assert_eq!(credential(attempt), expected);
                    }
                    ([_, _, _], asked) => panic!("{asked:?}"),
                    (_, asked) => assert_eq!(asked, &None),
                }
            }
        },
        (CommandBody::Authenticate { .. }, asked) => {
            assert_eq!(asked, &Asked::Authenticate(Some(Authenticate::Other)));
        }
        (CommandBody::Id { parameters }, asked) if fields(&parameters) > IMAP_ID_FIELDS_MAX => {
            assert_eq!(asked, &Asked::TooMany);
        }
        (CommandBody::Enable { capabilities }, asked)
            if capabilities.as_ref().len() > IMAP_ENABLE_NAMES_MAX =>
        {
            assert_eq!(asked, &Asked::TooMany);
        }
        (body, Asked::Other(asked)) => {
            assert_eq!(asked.as_deref(), Some(&body.into_static()));
        }
        (body, asked) => {
            assert_eq!(asked, &Asked::Unknown, "{body:?}");
            let is_known = matches!(
                body,
                CommandBody::Login { .. }
                    | CommandBody::Capability
                    | CommandBody::Noop
                    | CommandBody::Logout
                    | CommandBody::StartTLS
                    | CommandBody::Id { .. }
                    | CommandBody::Enable { .. }
                    | CommandBody::Namespace
            );
            assert!(!is_known, "{body:?}");
        }
    }
}

fuzz_target!(|input: StreamInput<'_>| {
    let (commands, end) = imap_commands(&[input.stream]);
    assert_eq!(imap_commands(&input.reads()), (commands.clone(), end));

    let mut rest = input.stream;
    for command in &commands {
        assert!(command.ends_with(b"\r\n"));
        // Where the credentials are read.
        let asked = Command::read(command, Stage::Encrypted);
        // What is no command for the codec may be one here, which is refused.
        let Ok((after, expected)) = CommandCodec::new().decode(rest) else {
            return;
        };
        assert_eq!(command[..], rest[..rest.len() - after.len()]);
        rest = after;
        if expected.tag.as_ref().len() > IMAP_TAG_MAX_BYTES {
            assert_eq!(asked, None);
            continue;
        }
        let asked = asked.expect("it has a tag");
        assert_eq!(asked.tag, expected.tag.as_ref());
        assert_asks_for(&asked.asked, expected.body);
    }
});
