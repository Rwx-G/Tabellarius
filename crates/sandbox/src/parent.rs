//! The side of the server: it starts a child for the pictures of a message,
//! asks it about each, and ends it.

use std::ffi::OsString;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tabellarius_types::limits::{
    IMAGE_FILE_MAX_BYTES, IMAGES_PER_MESSAGE_MAX, IMAGES_TRIED_PER_MESSAGE_MAX,
    SANDBOX_CHECK_PAUSE, SANDBOX_CHECK_TRIES, SANDBOX_CHILDREN_MAX, SANDBOX_MESSAGE_TIME_MAX,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::child::Role;
use crate::confinement::Step;
use crate::frame::{LENGTH_BYTES, REPLY_BYTES, REPLY_LENGTH, Reply};
use crate::hash::ImageHash;
use crate::picture::Seen;

/// What is known of a picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Its hash.
    Hash(ImageHash),
    /// It is too small, or one color: an icon, a line, a blank.
    Plain,
    /// It has too little detail to be told from another, such as a gradient.
    Faint,
    /// Nothing, and why.
    Unknown(Unknown),
}

/// Why nothing is known of a picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unknown {
    /// It is damaged, or no picture of a format that is read. So does the
    /// decoder of JPEG call one it has not the memory for.
    Undecodable,
    /// It is a picture of a format no child reads. The caller alone says so: a
    /// child does not know it from any other file.
    NotRead,
    /// Its file, its pixels or the memory they take are past the limits.
    TooLarge,
    /// The message has more pictures than are looked at.
    TooMany,
    /// The pictures of other messages had the sandbox until the deadline.
    Busy,
    /// The caller had no memory left for a child.
    NoMemory,
    /// The time of the message was over.
    Late,
    /// It was over before a child was ready: the host is slow, or the disk.
    SlowStart,
    /// The child died of it: a crash, or a limit it went past.
    Died,
    /// The child answered what no child of this version does.
    Garbled,
    /// No child could be started, or none could confine itself.
    Unavailable,
    /// The server stops, or nobody waits for the answer any more.
    Stopped,
}

impl Unknown {
    /// Every cause.
    pub const ALL: &[Self] = &[
        Self::Undecodable,
        Self::NotRead,
        Self::TooLarge,
        Self::TooMany,
        Self::Busy,
        Self::NoMemory,
        Self::Late,
        Self::SlowStart,
        Self::Died,
        Self::Garbled,
        Self::Unavailable,
        Self::Stopped,
    ];
}

/// The program a child runs.
#[derive(Clone, Debug)]
pub struct Program {
    path: PathBuf,
    arguments: Vec<OsString>,
}

impl Program {
    /// This version of this binary, as `role`. The link of the kernel leads to
    /// it whatever took its place on the disk since.
    pub fn this_one(role: Role) -> Self {
        Self::new("/proc/self/exe", ["sandbox", "--role", role.name()])
    }

    /// The program at `path`, which has to call [`run`](crate::run) or
    /// [`run_with`](crate::run_with) when it is given `arguments`.
    pub fn new(
        path: impl Into<PathBuf>,
        arguments: impl IntoIterator<Item = impl Into<OsString>>,
    ) -> Self {
        Self {
            path: path.into(),
            arguments: arguments.into_iter().map(Into::into).collect(),
        }
    }
}

/// How long the pictures of a message may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Patience {
    /// Until the message has a place, at most: those of others may be looked at
    /// before.
    pub for_a_place: Duration,
    /// Until there is an answer for each picture, at most, the wait for a place
    /// included.
    pub within: Duration,
}

/// All of it may go by without a place.
impl From<Duration> for Patience {
    fn from(within: Duration) -> Self {
        Self {
            for_a_place: within,
            within,
        }
    }
}

/// The children of the server.
pub struct Sandbox {
    shared: Arc<Shared>,
    /// One for each message whose pictures are looked at.
    messages: Mutex<JoinSet<()>>,
    stop: CancellationToken,
}

struct Shared {
    program: Program,
    places: Arc<Semaphore>,
    tell: Box<dyn Fn(Answer) + Send + Sync>,
    /// Whether the last child could not be started, which the log has once.
    failing: AtomicBool,
}

impl Sandbox {
    /// Children that run `program`, all of which end once `stop` is cancelled.
    /// `tell` is given the answer for each picture.
    pub fn new(
        program: Program,
        stop: CancellationToken,
        tell: impl Fn(Answer) + Send + Sync + 'static,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                program,
                places: Arc::new(Semaphore::new(SANDBOX_CHILDREN_MAX)),
                tell: Box::new(tell),
                failing: AtomicBool::new(false),
            }),
            messages: Mutex::default(),
            stop,
        }
    }

    /// Looks at the pictures of one message, given as their files. There is an
    /// answer for each, in their order, once `patience` is over at the latest,
    /// whatever the pictures do and however many others wait.
    ///
    /// They are looked at in their order until [`IMAGES_PER_MESSAGE_MAX`] were
    /// decoded, or were too much for a child. Those that turn out to be no
    /// picture do not count, up to [`IMAGES_TRIED_PER_MESSAGE_MAX`] in all: a
    /// few bytes would otherwise take the place of a picture. The rest are
    /// [`Unknown::TooMany`].
    ///
    /// `lend` is called once the message has its place, before its child starts.
    /// What it gives, such as a share of a memory budget, is dropped once no
    /// child of the message is left, even when the caller has its answers or has
    /// gone. When it gives nothing no child starts, and the pictures are
    /// [`Unknown::NoMemory`].
    pub async fn hashes<H: Send + 'static>(
        &self,
        pictures: Vec<Vec<u8>>,
        patience: impl Into<Patience>,
        lend: impl FnOnce() -> Option<H> + Send + 'static,
    ) -> Vec<Answer> {
        let (answers, start) = self.look_at(pictures, patience.into(), lend).await;
        self.shared.log(start);
        answers
    }

    /// Counts the `answer` for a picture the caller knows enough of not to have
    /// it looked at.
    pub fn count(&self, answer: Answer) {
        (self.shared.tell)(answer);
    }

    /// [`Sandbox::hashes`], with how the last start of a child went, if one was
    /// tried.
    async fn look_at<H: Send + 'static>(
        &self,
        pictures: Vec<Vec<u8>>,
        patience: Patience,
        lend: impl FnOnce() -> Option<H> + Send + 'static,
    ) -> (Vec<Answer>, Start) {
        let count = pictures.len();
        let (answer, answers) = oneshot::channel();
        let stop = self.stop.child_token();
        let _until_the_caller_leaves = stop.clone().drop_guard();
        let shared = Arc::clone(&self.shared);
        {
            let mut messages = self.messages.lock().unwrap_or_else(PoisonError::into_inner);
            while messages.try_join_next().is_some() {}
            messages.spawn(async move {
                let mut message = Message::new(shared, lend);
                let answers = message.look_at(&pictures, patience, &stop).await;
                if let Err((_, start)) = answer.send((answers, message.start.take())) {
                    // The caller has gone, and says nothing.
                    message.shared.log(start);
                }
                message.end(pictures).await;
            });
        }
        let stopped = |_| (vec![Answer::Unknown(Unknown::Stopped); count], None);
        answers.await.unwrap_or_else(stopped)
    }

    /// Looks at a picture of its own, and says in the log whether this host lets
    /// it: it may refuse the confinement, which nobody would see before a
    /// message has a picture. A start that is too slow is tried again: the binary
    /// may come from a disk that had other things to do.
    pub async fn check(&self) {
        const PICTURE: &[u8] = include_bytes!("../data/check.png");
        let mut tries = 1;
        let (answers, start) = loop {
            let picture = vec![PICTURE.to_vec()];
            // Its own time ends it, and not the wait for a place.
            let within = 2 * SANDBOX_MESSAGE_TIME_MAX;
            let (answers, start) = self.look_at(picture, within.into(), || Some(())).await;
            let slow = matches!(
                answers[..],
                [Answer::Unknown(
                    Unknown::SlowStart | Unknown::Late | Unknown::Busy
                )]
            );
            if !slow || tries == SANDBOX_CHECK_TRIES {
                break (answers, start);
            }
            tries += 1;
            sleep(SANDBOX_CHECK_PAUSE).await;
        };
        self.shared.log(start);
        match answers.first() {
            Some(Answer::Hash(_)) => {
                tracing::info!("the pictures of messages are looked at in a confined process");
            }
            // The log has that already, or the server stops.
            Some(Answer::Unknown(Unknown::Unavailable | Unknown::SlowStart | Unknown::Stopped)) => {
            }
            other => tracing::error!(answer = ?other, "the check of the sandbox failed"),
        }
    }

    /// Waits until every child has ended. They are being killed already when
    /// the token the sandbox was made with is cancelled.
    pub async fn finish(&self) {
        let mut messages = {
            let mut messages = self.messages.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *messages)
        };
        while messages.join_next().await.is_some() {}
    }
}

/// The pictures of one message, with the child that looks at them and its
/// place among all the children.
struct Message<L, H> {
    shared: Arc<Shared>,
    /// The child, from its first moment on: whatever cuts its start short, it is
    /// here to be ended.
    running: Option<Running>,
    start: Start,
    /// Gives `lent` once the message has its place.
    lend: Option<L>,
    /// What stands for the memory of the child.
    lent: Option<H>,
    /// Given up after `lent`, as the fields are dropped in this order: the next
    /// message would find that memory still taken.
    place: Option<OwnedSemaphorePermit>,
}

/// How a start of a child went: why it failed, or nothing when none was tried.
type Start = Option<Result<(), String>>;

/// A child.
struct Running {
    child: Child,
    socket: UnixStream,
    /// Whether it said that it is confined.
    ready: bool,
}

impl Shared {
    /// Says in the log that children do not start, or that they do again, once
    /// each.
    fn log(&self, start: Start) {
        match start {
            None => {}
            Some(Ok(())) => {
                if self.failing.swap(false, Ordering::Relaxed) {
                    tracing::info!("the sandbox works again");
                }
            }
            Some(Err(_)) if self.failing.swap(true, Ordering::Relaxed) => {}
            Some(Err(reason)) => {
                tracing::error!(
                    "the pictures of messages are not looked at: the sandbox does not start, since {reason}"
                );
            }
        }
    }
}

/// Why a child gave no answer.
enum Lost {
    /// The socket is closed, which the child alone does, by its end.
    Ended,
    Garbled,
}

impl From<io::Error> for Lost {
    fn from(_: io::Error) -> Self {
        Self::Ended
    }
}

impl<H, L: FnOnce() -> Option<H>> Message<L, H> {
    const fn new(shared: Arc<Shared>, lend: L) -> Self {
        Self {
            shared,
            running: None,
            start: None,
            lend: Some(lend),
            lent: None,
            place: None,
        }
    }

    /// The answers for `pictures`, at the end of `patience` at the latest. A
    /// child may be left at work, for [`Message::end`].
    async fn look_at(
        &mut self,
        pictures: &[Vec<u8>],
        patience: Patience,
        stop: &CancellationToken,
    ) -> Vec<Answer> {
        let mut answers = Vec::with_capacity(pictures.len());
        let mut had_its_time = false;
        let cut = tokio::select! {
            biased;
            () = stop.cancelled() => Unknown::Stopped,
            () = self.look_at_each(pictures, patience.for_a_place, &mut answers) => {
                had_its_time = true;
                Unknown::Late
            }
            () = sleep(patience.within) => {
                if self.place.is_some() { Unknown::Late } else { Unknown::Busy }
            }
        };
        let starting = self.running.as_ref().is_some_and(|child| !child.ready);
        let cut = if starting && cut == Unknown::Late && answers.len() < pictures.len() {
            // One whose place came at the last moment says nothing of the host.
            if had_its_time {
                self.start = Some(Err("a child was not ready in time".to_owned()));
            }
            Unknown::SlowStart
        } else {
            cut
        };
        answers.resize(pictures.len(), Answer::Unknown(cut));
        for answer in &answers {
            (self.shared.tell)(*answer);
        }
        answers
    }

    /// Adds an answer for each of `pictures` to `answers`, but for those the
    /// time of a message does not suffice for.
    async fn look_at_each(
        &mut self,
        pictures: &[Vec<u8>],
        for_a_place: Duration,
        answers: &mut Vec<Answer>,
    ) {
        // For all of them, but for those no child would be given.
        let of_all = |cause| {
            let causes = pictures.iter().enumerate();
            causes.map(move |(index, picture)| {
                Answer::Unknown(refused(index, picture, 0).unwrap_or(cause))
            })
        };
        if of_all(Unknown::Busy).all(|answer| answer != Answer::Unknown(Unknown::Busy)) {
            // Without a place, which others may wait for.
            answers.extend(of_all(Unknown::Busy));
            return;
        }
        let places = Arc::clone(&self.shared.places);
        let Ok(place) = timeout(for_a_place, places.acquire_owned()).await else {
            answers.extend(of_all(Unknown::Busy));
            return;
        };
        // They are never closed.
        self.place = place.ok();
        self.lent = self.lend.take().and_then(|lend| lend());
        if self.lent.is_none() {
            answers.extend(of_all(Unknown::NoMemory));
            return;
        }
        let in_turn = async {
            let mut decoded = 0;
            for (index, picture) in pictures.iter().enumerate() {
                let answer = match refused(index, picture, decoded) {
                    None => self.look_at_one(picture).await,
                    Some(cause) => Answer::Unknown(cause),
                };
                decoded += usize::from(takes_a_place(answer));
                answers.push(answer);
            }
        };
        // The others that wait have their turn, however slow these are.
        let _ = timeout(SANDBOX_MESSAGE_TIME_MAX, in_turn).await;
    }

    async fn look_at_one(&mut self, picture: &[u8]) -> Answer {
        if self.running.is_none() {
            let started = match Running::spawn(&self.shared.program) {
                Ok(running) => self.running.insert(running).until_ready().await,
                Err(reason) => Err(reason),
            };
            self.start = Some(started);
            if matches!(self.start, Some(Err(_))) {
                self.end_child().await;
            }
        }
        let Some(running) = &mut self.running else {
            return Answer::Unknown(Unknown::Unavailable);
        };
        let lost = match running.ask(picture).await {
            Ok(Seen::Hash(hash)) => return Answer::Hash(hash),
            Ok(Seen::Plain) => return Answer::Plain,
            Ok(Seen::Faint) => return Answer::Faint,
            Ok(Seen::Undecodable) => return Answer::Unknown(Unknown::Undecodable),
            Ok(Seen::TooLarge) => return Answer::Unknown(Unknown::TooLarge),
            Err(Lost::Ended) => Unknown::Died,
            Err(Lost::Garbled) => Unknown::Garbled,
        };
        // The next picture has a child of its own.
        self.end_child().await;
        Answer::Unknown(lost)
    }

    /// Kills the child, if there is one, and waits for its end.
    async fn end_child(&mut self) {
        if let Some(running) = &mut self.running {
            // Fails when it ended by itself.
            let _ = running.child.kill().await;
        }
        self.running = None;
    }

    /// Ends the child, then gives up the memory of `pictures`, what stands for
    /// it, and the place.
    async fn end(mut self, pictures: Vec<Vec<u8>>) {
        self.end_child().await;
        drop(pictures);
    }
}

/// Why no child is given `picture`, the one at `index` of a message `decoded`
/// ones of which had their place; or nothing.
const fn refused(index: usize, picture: &[u8], decoded: usize) -> Option<Unknown> {
    if picture.len() > IMAGE_FILE_MAX_BYTES {
        Some(Unknown::TooLarge)
    } else if index >= IMAGES_TRIED_PER_MESSAGE_MAX || decoded >= IMAGES_PER_MESSAGE_MAX {
        Some(Unknown::TooMany)
    } else {
        None
    }
}

/// Whether a picture with this `answer` is one of the
/// [`IMAGES_PER_MESSAGE_MAX`]: one that was decoded, or that cost a child.
const fn takes_a_place(answer: Answer) -> bool {
    !matches!(
        answer,
        Answer::Unknown(Unknown::Undecodable | Unknown::TooLarge | Unknown::TooMany)
    )
}

impl Running {
    /// Starts a child; or says why there is none.
    fn spawn(program: &Program) -> Result<Self, String> {
        let (child, socket) =
            spawn(program).map_err(|error| format!("no process can be started: {error}"))?;
        // The runtime alone can refuse it, and the child goes with it.
        let socket = UnixStream::from_std(socket)
            .map_err(|error| format!("its socket cannot be used: {error}"))?;
        Ok(Self {
            child,
            socket,
            ready: false,
        })
    }

    /// Waits until the child is confined; or says what is wrong with it.
    async fn until_ready(&mut self) -> Result<(), String> {
        match self.reply().await {
            Ok(Reply::Ready) => {
                self.ready = true;
                Ok(())
            }
            Ok(Reply::Seen(_)) | Err(Lost::Garbled) => Err("it is not this version".to_owned()),
            Err(Lost::Ended) => Err(match self.child.wait().await {
                Ok(status) => describe(status),
                Err(error) => format!("its end is not known: {error}"),
            }),
        }
    }

    async fn ask(&mut self, picture: &[u8]) -> Result<Seen, Lost> {
        let length = u32::try_from(picture.len()).map_err(|_| Lost::Garbled)?;
        self.socket.write_all(&length.to_le_bytes()).await?;
        self.socket.write_all(picture).await?;
        match self.reply().await? {
            Reply::Seen(seen) => Ok(seen),
            Reply::Ready => Err(Lost::Garbled),
        }
    }

    /// Reads one reply, and never more than one takes.
    async fn reply(&mut self) -> Result<Reply, Lost> {
        let mut length = [0; LENGTH_BYTES];
        self.socket.read_exact(&mut length).await?;
        if length != REPLY_LENGTH {
            return Err(Lost::Garbled);
        }
        let mut body = [0; REPLY_BYTES];
        self.socket.read_exact(&mut body).await?;
        Reply::parse(&body).ok_or(Lost::Garbled)
    }
}

/// Starts `program`, and gives it with the socket that is its standard input.
/// It has nothing else of this process: no variable of the environment, which
/// names where the Master key is, and no descriptor, since each is opened to be
/// closed at an exec.
fn spawn(program: &Program) -> io::Result<(Child, std::os::unix::net::UnixStream)> {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    ours.set_nonblocking(true)?;
    // The command holds the end of the child, and goes with this function: the
    // socket is at its end once the child is.
    let child = Command::new(&program.path)
        .arg0("tabellarius")
        .args(&program.arguments)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    Ok((child, ours))
}

/// Why a child that ended with `status` never was confined.
fn describe(status: ExitStatus) -> String {
    match status.code().and_then(Step::of_status) {
        Some(step) => step.to_string(),
        None => format!("it ended with {status} before it was confined"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that runs for a year looks at millions of messages.
    #[tokio::test]
    async fn what_is_done_with_a_message_is_not_kept() {
        let nowhere = Program::new("/nowhere", ["x"]);
        let sandbox = Sandbox::new(nowhere, CancellationToken::new(), |_| ());
        for _ in 0..20 {
            sandbox
                .hashes(vec![vec![0]], SANDBOX_MESSAGE_TIME_MAX, || Some(()))
                .await;
            // The task ends after it has answered.
            tokio::task::yield_now().await;
        }
        let kept = sandbox.messages.lock().expect("the tasks").len();
        assert!(kept < 5, "{kept}");
    }
}
