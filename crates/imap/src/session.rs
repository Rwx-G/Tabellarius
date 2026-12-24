//! Answers the commands of one session.

use std::time::Duration;

use imap_types::command::CommandBody;
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::{
    ACTOR_TEXT_MAX_BYTES, IMAP_BAD_COMMANDS_MAX, IMAP_COMMAND_MAX_BYTES, IMAP_FAILED_SIGN_INS_MAX,
    IMAP_STRANGER_COMMAND_MAX_BYTES,
};
use tabellarius_types::text::one_line;

use crate::capability::{Capability, Stage, listed_at};
use crate::command::{Asked, Command};
use crate::credential::{Authenticate, SignInAttempt, of_response};
use crate::mail_command::MailCommand;
use crate::name::NameForm;
use crate::response;
use crate::resync::Awareness;
use crate::scanner::Scanner;
use crate::server::{AccountPlace, Event};
use crate::view::View;

/// What a client says it is, bounded and on one line each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Client {
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
}

/// What a session knows of its peer.
pub(crate) struct Session {
    is_encrypted: bool,
    /// Its place among the sessions of the account that signed in.
    pub(crate) place: Option<AccountPlace>,
    pub(crate) client: Client,
    /// The commands refused with `BAD` since the last one that was not.
    bad_commands: usize,
    failed_sign_ins: usize,
    /// The tag of the `AUTHENTICATE` whose response comes next.
    challenged: Option<String>,
    pub(crate) selected: Selected,
    /// How the names of Mailboxes go to the client and come from it.
    pub(crate) form: NameForm,
    /// Whether the client enabled `IMAP4rev2`: it is answered as RFC 9051 has
    /// it, and no more as RFC 3501.
    pub(crate) is_rev2: bool,
    /// What the client is told of the MODSEQs. It never goes back.
    pub(crate) awareness: Awareness,
}

/// What a session has selected.
#[derive(Debug)]
pub(crate) enum Selected {
    Nothing,
    Open(Box<View>),
    /// A Mailbox that was deleted since, which the client was told.
    Gone,
}

/// What a command leads to, its answer being written.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    /// The next command.
    Next,
    /// The response to a challenge.
    Challenged,
    /// A sign-in, not answered yet.
    SignIn { tag: String, attempt: SignInAttempt },
    /// A command on Mailboxes, not answered yet.
    Mail { tag: String, command: MailCommand },
    /// The client waits for what changes, and is not told so yet.
    Idle { tag: String },
    /// The handshake, not answered yet.
    StartTls { tag: String },
    /// The peer is leaving.
    Logout,
    /// The end, for that reason. The peer is told no more than what is
    /// written already.
    Close(Event),
}

impl Session {
    pub(crate) fn new() -> Self {
        Self {
            is_encrypted: false,
            place: None,
            client: Client::default(),
            bad_commands: 0,
            failed_sign_ins: 0,
            challenged: None,
            selected: Selected::Nothing,
            form: NameForm::default(),
            is_rev2: false,
            awareness: Awareness::None,
        }
    }

    /// Goes on over TLS. What the client said before was not protected
    /// (RFC 3501, section 6.2.1).
    pub(crate) fn encrypt(&mut self) {
        self.is_encrypted = true;
        self.client = Client::default();
    }

    pub(crate) fn stage(&self) -> Stage {
        match (&self.place, self.is_encrypted) {
            (Some(_), _) => Stage::SignedIn,
            (None, true) => Stage::Encrypted,
            (None, false) => Stage::Plaintext,
        }
    }

    pub(crate) fn account(&self) -> Option<AccountId> {
        self.place.as_ref().map(|place| place.account)
    }

    /// The longest command the peer may send now.
    pub(crate) fn longest_command(&self) -> usize {
        match self.stage() {
            Stage::Plaintext | Stage::Encrypted => IMAP_STRANGER_COMMAND_MAX_BYTES,
            Stage::SignedIn => IMAP_COMMAND_MAX_BYTES,
        }
    }

    pub(crate) fn greet(&self, output: &mut Vec<u8>) {
        let capabilities = listed_at(self.stage());
        line(
            output,
            &format!("* OK [{capabilities}] Tabellarius is ready"),
        );
    }

    /// Answers `bytes`, a command or the response waited for, whole.
    pub(crate) fn answer(&mut self, bytes: &[u8], output: &mut Vec<u8>) -> Turn {
        if let Some(tag) = self.challenged.take() {
            return self.take_response(tag, bytes, output);
        }
        let Some(Command { tag, asked }) = Command::read(bytes, self.stage()) else {
            return self.refuse("*", "No command", output);
        };
        match asked {
            Asked::SignInOutOfPlace if self.place.is_some() => {
                self.refuse(&tag, "Already signed in", output)
            }
            Asked::SignInOutOfPlace => self.refuse_plaintext(&tag, output),
            Asked::TooMany => self.refuse(&tag, "Too many fields", output),
            Asked::Login(None) | Asked::Authenticate(None) | Asked::Other(None) => {
                self.refuse(&tag, "Invalid arguments", output)
            }
            Asked::Mail(_) if self.place.is_none() => self.refuse(&tag, "Sign in first", output),
            Asked::Mail(None) => self.refuse(&tag, "Invalid arguments", output),
            Asked::Mail(Some(command)) => match (*command, &self.selected) {
                (
                    MailCommand::Check
                    | MailCommand::Close { .. }
                    | MailCommand::Fetch(_)
                    | MailCommand::Search(_)
                    | MailCommand::Arrange(_)
                    | MailCommand::Store(_)
                    | MailCommand::Transfer(_)
                    | MailCommand::Expunge { .. }
                    | MailCommand::TooMuch,
                    Selected::Nothing,
                ) => self.refuse(&tag, "No Mailbox is selected", output),
                (command, _) if command.needs() > self.awareness => {
                    self.refuse(&tag, "Enable QRESYNC first", output)
                }
                (command, _) => {
                    self.become_aware(command.enables());
                    Turn::Mail { tag, command }
                }
            },
            Asked::Login(Some(attempt))
            | Asked::Authenticate(Some(Authenticate::Plain(Some(attempt)))) => {
                Turn::SignIn { tag, attempt }
            }
            Asked::Authenticate(Some(Authenticate::Plain(None))) => {
                line(output, "+ ");
                self.challenged = Some(tag);
                Turn::Challenged
            }
            Asked::Authenticate(Some(Authenticate::Other)) => {
                self.finish(&tag, "NO Unsupported mechanism", output)
            }
            Asked::Other(Some(body)) => self.obey(tag, *body, output),
            Asked::Unknown => self.refuse(&tag, "Unknown command", output),
        }
    }

    fn take_response(&mut self, tag: String, response: &[u8], output: &mut Vec<u8>) -> Turn {
        let response = Scanner::new(response).rest().unwrap_or_default();
        if response == b"*" {
            return self.refuse(&tag, "Cancelled", output);
        }
        match of_response(response) {
            Some(attempt) => Turn::SignIn { tag, attempt },
            None => self.refuse(&tag, "Invalid response", output),
        }
    }

    /// Answers a command that holds no credential.
    fn obey(&mut self, tag: String, body: CommandBody<'_>, output: &mut Vec<u8>) -> Turn {
        let stage = self.stage();
        match body {
            CommandBody::Capability => {
                line(output, &format!("* {}", listed_at(stage)));
                self.finish(&tag, "OK Listed", output)
            }
            CommandBody::Noop if !matches!(self.selected, Selected::Nothing) => Turn::Mail {
                tag,
                command: MailCommand::Check,
            },
            CommandBody::Noop => self.finish(&tag, "OK Done", output),
            CommandBody::Logout => {
                line(output, "* BYE Goodbye");
                self.finish(&tag, "OK Goodbye", output);
                Turn::Logout
            }
            CommandBody::StartTLS if stage == Stage::Plaintext => Turn::StartTls { tag },
            CommandBody::StartTLS => self.refuse(&tag, "TLS is active already", output),
            CommandBody::Id { parameters } => {
                let fields = parameters.unwrap_or_default();
                let value = |wanted: &str| {
                    let is_wanted = |name: &[u8]| name.eq_ignore_ascii_case(wanted.as_bytes());
                    let field = fields.iter().find(|(name, _)| is_wanted(name.as_ref()));
                    field.and_then(|(_, value)| Some(kept(value.0.as_ref()?.as_ref())))
                };
                self.client = Client {
                    name: value("name"),
                    version: value("version"),
                };
                line(output, "* ID (\"name\" \"Tabellarius\")");
                self.finish(&tag, "OK Done", output)
            }
            CommandBody::Enable { capabilities } if stage == Stage::SignedIn => {
                let asked = capabilities.as_ref().iter().map(ToString::to_string);
                let asked: Vec<String> = asked.collect();
                let mut enabled = "* ENABLED".to_owned();
                for capability in [
                    Capability::Imap4Rev2,
                    Capability::Utf8Accept,
                    Capability::CondStore,
                    Capability::QResync,
                ] {
                    let name = capability.name();
                    if !asked.iter().any(|asked| asked.eq_ignore_ascii_case(name)) {
                        continue;
                    }
                    enabled.push(' ');
                    enabled.push_str(name);
                    match capability {
                        Capability::Imap4Rev2 => {
                            self.is_rev2 = true;
                            self.form = NameForm::Utf8;
                        }
                        Capability::CondStore => self.become_aware(Awareness::CondStore),
                        Capability::QResync => self.become_aware(Awareness::QResync),
                        _ => self.form = NameForm::Utf8,
                    }
                }
                line(output, &enabled);
                self.finish(&tag, "OK Done", output)
            }
            CommandBody::Idle if stage == Stage::SignedIn => Turn::Idle { tag },
            CommandBody::Namespace if stage == Stage::SignedIn => {
                line(output, "* NAMESPACE ((\"\" \"/\")) NIL NIL");
                self.finish(&tag, "OK Done", output)
            }
            CommandBody::Enable { .. } | CommandBody::Namespace | CommandBody::Idle => {
                self.refuse(&tag, "Sign in first", output)
            }
            // The codec is given no other.
            _ => self.refuse(&tag, "Unknown command", output),
        }
    }

    fn become_aware(&mut self, awareness: Awareness) {
        if self.awareness == Awareness::None
            && awareness > Awareness::None
            && let Selected::Open(view) = &mut self.selected
        {
            // It is owed the MODSEQ of the Mailbox (RFC 7162, section 3.1).
            view.believed = None;
        }
        self.awareness = self.awareness.max(awareness);
    }

    /// Tells a client that keeps the MODSEQ of the Mailbox which one is right
    /// before a command ends, unless it has it: it would take the highest of
    /// those it saw, which may be above a change it was not told of (RFC 7162,
    /// section 3.2).
    pub(crate) fn settle(&mut self, output: &mut Vec<u8>) {
        if self.awareness == Awareness::None {
            return;
        }
        if let Selected::Open(view) = &mut self.selected {
            let told = view.told_modseq();
            if view.believed.replace(told) != Some(told) {
                response::highest_modseq(output, told);
            }
        }
    }

    /// Says whether the peer that waits may send the literal it announced
    /// after `so_far`: nothing then. Else the command is refused, before the
    /// peer sends more of it.
    pub(crate) fn refuse_literal(&mut self, so_far: &[u8], output: &mut Vec<u8>) -> Option<Turn> {
        let Some(head) = Scanner::new(so_far).head() else {
            return Some(self.refuse("*", "No command", output));
        };
        let is_login = head.is("LOGIN");
        match self.stage() {
            _ if head.is("ID") => None,
            Stage::Encrypted if is_login => None,
            Stage::SignedIn if MailCommand::is_named(&head) => None,
            Stage::Plaintext if is_login || head.is("AUTHENTICATE") => {
                Some(self.refuse_plaintext(head.tag, output))
            }
            _ => Some(self.refuse(head.tag, "No literal is taken here", output)),
        }
    }

    /// Refuses the literal announced after `so_far`, too large, whose peer
    /// waits.
    pub(crate) fn refuse_size(&mut self, so_far: &[u8], output: &mut Vec<u8>) -> Turn {
        match Scanner::new(so_far).head() {
            Some(head) => self.finish(head.tag, "NO [TOOBIG] Literal too large", output),
            None => self.refuse("*", "No command", output),
        }
    }

    /// Answers a sign-in that nobody is known by.
    pub(crate) fn fail_sign_in(&mut self, tag: &str, output: &mut Vec<u8>) -> Turn {
        self.count_failed_sign_in(tag, "NO [AUTHENTICATIONFAILED] Sign-in failed", output)
    }

    /// Answers a sign-in that came after too many others. It has a code of its
    /// own, as one that is put off does, and counts all the same: the next one
    /// is worth no more on this connection.
    pub(crate) fn limit_sign_in(
        &mut self,
        tag: &str,
        wait: Duration,
        output: &mut Vec<u8>,
    ) -> Turn {
        let seconds = wait.as_millis().div_ceil(1000).max(1);
        let answer = format!("NO [LIMIT] Too many sign-ins; try again in {seconds} seconds");
        self.count_failed_sign_in(tag, &answer, output)
    }

    fn count_failed_sign_in(&mut self, tag: &str, answer: &str, output: &mut Vec<u8>) -> Turn {
        self.failed_sign_ins += 1;
        self.finish(tag, answer, output);
        if self.failed_sign_ins >= IMAP_FAILED_SIGN_INS_MAX {
            line(output, "* BYE Too many failed sign-ins");
            return Turn::Close(Event::TooManyFailedSignIns);
        }
        Turn::Next
    }

    /// Answers a sign-in the server cannot judge, which is no failed one: a
    /// client that took it for one would ask its owner for another password.
    pub(crate) fn put_off_sign_in(&mut self, tag: &str, output: &mut Vec<u8>) -> Turn {
        self.finish(tag, "NO [UNAVAILABLE] Try again later", output)
    }

    /// Answers a sign-in to the account that `place` is for, or whose places
    /// are all taken.
    pub(crate) fn sign_in(
        &mut self,
        tag: &str,
        place: Option<AccountPlace>,
        output: &mut Vec<u8>,
    ) -> Turn {
        if place.is_none() {
            self.finish(tag, "NO [LIMIT] Too many sessions", output);
            line(output, "* BYE Too many sessions; close one first");
            return Turn::Close(Event::TooManySessions);
        }
        self.place = place;
        let capabilities = listed_at(self.stage());
        self.finish(tag, &format!("OK [{capabilities}] Signed in"), output)
    }

    /// No credential is taken in plaintext.
    fn refuse_plaintext(&mut self, tag: &str, output: &mut Vec<u8>) -> Turn {
        self.finish(tag, "NO [PRIVACYREQUIRED] Start TLS first", output)
    }

    /// Ends a command with `answer`. One that is a `BAD` is not counted: it was
    /// a valid command.
    pub(crate) fn finish(&mut self, tag: &str, answer: &str, output: &mut Vec<u8>) -> Turn {
        self.bad_commands = 0;
        line(output, &format!("{tag} {answer}"));
        Turn::Next
    }

    /// Ends a command that is not valid. A session that sends too many of them
    /// in a row ends.
    pub(crate) fn refuse(&mut self, tag: &str, why: &str, output: &mut Vec<u8>) -> Turn {
        line(output, &format!("{tag} BAD {why}"));
        self.bad_commands += 1;
        if self.bad_commands >= IMAP_BAD_COMMANDS_MAX {
            line(output, "* BYE Too many invalid commands");
            return Turn::Close(Event::TooManyBadCommands);
        }
        Turn::Next
    }
}

/// Writes `text` and the end of its line.
pub(crate) fn line(output: &mut Vec<u8>, text: &str) {
    output.extend_from_slice(text.as_bytes());
    output.extend_from_slice(b"\r\n");
}

/// What is kept of `value`, a field of `ID`.
fn kept(value: &[u8]) -> String {
    // One character may take more bytes than it was sent in.
    let value = &value[..value.len().min(ACTOR_TEXT_MAX_BYTES)];
    let mut text = one_line(&String::from_utf8_lossy(value)).into_owned();
    text.truncate(text.floor_char_boundary(ACTOR_TEXT_MAX_BYTES));
    text
}
