//! Reads secrets from the standard input: line by line from a pipe or a
//! file, and from a terminal that shows none of what is typed.
//!
//! The terminal gets its settings back however the reading ends, a signal
//! included: the process would otherwise leave a shell that shows nothing.
//! It cannot be suspended meanwhile, for the same reason.

use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};

use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, isatty, tcgetattr, tcsetattr,
};
use tokio::runtime::Runtime;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// The longest line that is read: the longest password somebody can choose,
/// or a link, and much more.
const LINE_MAX_BYTES: usize = 4096;

/// Why no secret was read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PromptError {
    #[error("the input ends before the {0}")]
    Missing(&'static str),
    #[error("the {0} is longer than any there is")]
    TooLong(&'static str),
    #[error("the {0} is not text in UTF-8")]
    NotText(&'static str),
    #[error("nobody can be asked, for the input is no terminal: add `--yes`")]
    NoTerminal,
    #[error("the two passwords are not the same")]
    NotTheSame,
    #[error("interrupted")]
    Interrupted,
    #[error("the input cannot be read: {0}")]
    Unreadable(#[from] io::Error),
}

impl From<rustix::io::Errno> for PromptError {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Unreadable(error.into())
    }
}

/// An Activation link and the password chosen with it.
pub(crate) struct LinkAndPassword {
    pub(crate) link: Zeroizing<String>,
    pub(crate) password: Zeroizing<String>,
}

/// Reads both from the standard input, in this order, one to a line. A
/// terminal is asked, and for the password twice: nobody sees what they type.
pub(crate) fn link_and_password(
    interruptions: &mut Interruptions,
) -> Result<LinkAndPassword, PromptError> {
    let input = io::stdin();
    if !isatty(&input) {
        return interruptions.unless(|| {
            let input = io::stdin();
            Ok(LinkAndPassword {
                link: line(input.as_fd(), "link")?,
                password: line(input.as_fd(), "password")?,
            })
        })?;
    }
    let silent = Silent::start(input.as_fd())?;
    let answer = interruptions.unless(ask)?;
    silent.end()?;
    answer
}

/// Reads one secret, the `what`, from the standard input. A terminal is asked
/// with `prompt`: nobody sees what they type.
pub(crate) fn secret(
    interruptions: &mut Interruptions,
    prompt: &'static str,
    what: &'static str,
) -> Result<Zeroizing<String>, PromptError> {
    let input = io::stdin();
    if !isatty(&input) {
        return interruptions.unless(move || line(io::stdin().as_fd(), what))?;
    }
    let silent = Silent::start(input.as_fd())?;
    let answer = interruptions.unless(move || asked(prompt, what))?;
    silent.end()?;
    answer
}

/// Whether somebody answers `question` with `yes`. A terminal alone is asked: what
/// a script gives as input is no answer.
pub(crate) fn confirmed(
    interruptions: &mut Interruptions,
    question: String,
) -> Result<bool, PromptError> {
    if !isatty(io::stdin()) {
        return Err(PromptError::NoTerminal);
    }
    let answer = interruptions.unless(move || asked(&question, "answer"))??;
    Ok(is_yes(&answer))
}

fn is_yes(answer: &str) -> bool {
    answer.trim() == "yes"
}

/// What is typed after `prompt`.
fn asked(prompt: &str, what: &'static str) -> Result<Zeroizing<String>, PromptError> {
    // On the standard error, so the output stays the answer alone.
    let mut terminal = io::stderr();
    write!(terminal, "{prompt}: ").and_then(|()| terminal.flush())?;
    line(io::stdin().as_fd(), what)
}

fn ask() -> Result<LinkAndPassword, PromptError> {
    let link = asked("Activation link", "link")?;
    let password = asked("New password", "password")?;
    let again = asked("New password again", "password")?;
    if password != again {
        return Err(PromptError::NotTheSame);
    }
    Ok(LinkAndPassword { link, password })
}

/// The signals that would end the process. From the start of the watch to the
/// end of the process they do so no more, for the handlers of tokio are never
/// taken back: what takes long after that runs in [`Interruptions::unless`].
pub(crate) struct Interruptions {
    runtime: Runtime,
    signals: Vec<Signal>,
}

impl Interruptions {
    pub(crate) fn watch() -> Result<Self, PromptError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let kinds = [
            SignalKind::interrupt(),
            SignalKind::quit(),
            SignalKind::terminate(),
            SignalKind::hangup(),
        ];
        let signals = {
            let _within = runtime.enter();
            kinds.into_iter().map(signal).collect::<io::Result<_>>()?
        };
        Ok(Self { runtime, signals })
    }

    /// What `work` gives, unless a signal comes first, one that came since the
    /// watch began included. The thread of `work` is then left behind, for the
    /// process ends.
    pub(crate) fn unless<T: Send + 'static>(
        &mut self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PromptError> {
        let Self { runtime, signals } = self;
        runtime.block_on(async {
            let signalled = std::future::poll_fn(|context| {
                let came = signals
                    .iter_mut()
                    .any(|signal| signal.poll_recv(context).is_ready());
                if came {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            });
            let (answer, answered) = oneshot::channel();
            std::thread::Builder::new()
                .name("prompt".to_owned())
                .spawn(move || {
                    let _ = answer.send(work());
                })?;
            tokio::select! {
                () = signalled => Err(PromptError::Interrupted),
                answered = answered => answered.map_err(|_| PromptError::Interrupted),
            }
        })
    }
}

/// The value of a key of a terminal that no key has (`_POSIX_VDISABLE` of
/// Linux).
const NO_KEY: u8 = 0;

/// A terminal that does not show what is typed, until this is dropped.
struct Silent<'a> {
    terminal: BorrowedFd<'a>,
    before: Termios,
}

impl<'a> Silent<'a> {
    fn start(terminal: BorrowedFd<'a>) -> Result<Self, PromptError> {
        let before = tcgetattr(terminal)?;
        let mut silent = before.clone();
        silent.local_modes.remove(LocalModes::ECHO);
        // The end of a line still shows.
        silent.local_modes.insert(LocalModes::ECHONL);
        // Linux has no other key that suspends.
        silent.special_codes[SpecialCodeIndex::VSUSP] = NO_KEY;
        tcsetattr(terminal, OptionalActions::Now, &silent)?;
        Ok(Self { terminal, before })
    }

    /// Gives the terminal its settings back, and says so if it cannot.
    fn end(self) -> Result<(), PromptError> {
        Ok(tcsetattr(
            self.terminal,
            OptionalActions::Now,
            &self.before,
        )?)
    }
}

impl Drop for Silent<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.terminal, OptionalActions::Now, &self.before);
    }
}

/// The next line of `input`, without its end. It is read byte by byte: a
/// buffer would keep a copy of it that nobody wipes.
fn line(input: BorrowedFd<'_>, what: &'static str) -> Result<Zeroizing<String>, PromptError> {
    // Never grown, so no copy is left behind unzeroized.
    let mut line = Zeroizing::new(Vec::with_capacity(LINE_MAX_BYTES));
    let mut byte = Zeroizing::new([0u8]);
    loop {
        match rustix::io::read(input, &mut byte[..]) {
            Ok(0) if line.is_empty() => return Err(PromptError::Missing(what)),
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() == LINE_MAX_BYTES => return Err(PromptError::TooLong(what)),
            Ok(_) => line.push(byte[0]),
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let text = std::str::from_utf8(&line).map_err(|_| PromptError::NotText(what))?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines read of `text`, up to the first that is none.
    fn lines(text: &[u8]) -> (Vec<String>, PromptError) {
        let (read, write) = io::pipe().expect("a pipe");
        let text = text.to_vec();
        let writer = std::thread::spawn(move || {
            // Whoever reads may stop before the end.
            let _ = { write }.write_all(&text);
        });
        let mut lines = Vec::new();
        let end = loop {
            match line(read.as_fd(), "line") {
                Ok(line) => lines.push(line.to_string()),
                Err(end) => break end,
            }
        };
        drop(read);
        writer.join().expect("written");
        (lines, end)
    }

    #[test]
    fn a_line_ends_as_each_system_ends_it() {
        for text in ["a link\n a password \n", "a link\r\n a password "] {
            let (read, end) = lines(text.as_bytes());
            assert_eq!(read, ["a link", " a password "], "{text:?}");
            assert!(matches!(end, PromptError::Missing(_)), "{end}");
        }
        let (read, _) = lines(b"\n\n");
        assert_eq!(read, ["", ""]);
    }

    #[test]
    fn a_line_without_end_or_that_is_no_text_is_refused() {
        let longest = "x".repeat(LINE_MAX_BYTES);
        assert_eq!(lines(longest.as_bytes()).0, [&*longest]);
        let (read, end) = lines(format!("{longest}x").as_bytes());
        assert!(read.is_empty() && matches!(end, PromptError::TooLong(_)));
        let (_, end) = lines(b"\xff\n");
        assert!(matches!(end, PromptError::NotText(_)), "{end}");
        assert!(!end.to_string().contains("ff"), "{end}");
    }

    #[test]
    fn only_yes_is_yes() {
        for (answer, expected) in [
            ("yes", true),
            (" yes ", true),
            ("y", false),
            ("", false),
            ("no", false),
            ("yes, but", false),
        ] {
            assert_eq!(is_yes(answer), expected, "{answer:?}");
        }
    }
}
