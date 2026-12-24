//! The side of the child: it confines itself, then answers for one picture
//! after the other until the server closes the socket or ends it.

use std::io;
use std::process::exit;

use rustix::io::Errno;
use tabellarius_types::limits::IMAGE_FILE_MAX_BYTES;

use crate::confinement::confine;
use crate::frame::{LENGTH_BYTES, Reply};
use crate::picture::{self, Seen};

/// What a child does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Decodes pictures and gives their perceptual hashes.
    Image,
}

impl Role {
    /// Every role.
    pub const ALL: [Self; 1] = [Self::Image];

    /// The role as the command line has it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Image => "image",
        }
    }
}

/// The status of a child whose server is gone.
const SERVED: i32 = 0;

/// The status of a child that was sent something else than a picture.
const MISLED: i32 = 1;

/// The status of a child whose decoder panicked.
const PANICKED: i32 = 101;

/// Is a child of `role`, to the end of the process. A process that serves
/// nobody ends with a message.
pub fn run(role: Role) -> ! {
    match role {
        Role::Image => run_with(picture::look_at),
    }
}

/// [`run`] with `look_at` in the place of the role: the tests have children
/// that misbehave.
///
/// It never returns, since the end of `main` makes calls that are not allowed
/// here.
pub fn run_with(look_at: impl Fn(&[u8]) -> Seen) -> ! {
    // The message of a panic would quote what was decoded, and has nowhere to
    // go: standard error is closed to a confined child.
    std::panic::set_hook(Box::new(|_| exit(PANICKED)));
    if let Err(step) = confine() {
        // Read by a person who started it by hand; the server has the status.
        eprintln!("tabellarius: this command is for the server alone, and ends since {step}");
        exit(i32::from(step.status()));
    }
    exit(match serve(look_at) {
        Ok(()) => SERVED,
        Err(_) => MISLED,
    })
}

fn serve(look_at: impl Fn(&[u8]) -> Seen) -> io::Result<()> {
    write_all(&Reply::Ready.frame())?;
    loop {
        let mut length = [0; LENGTH_BYTES];
        if !read_exact(&mut length)? {
            return Ok(());
        }
        let length = u32::from_le_bytes(length) as usize;
        if length > IMAGE_FILE_MAX_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut picture = vec![0; length];
        if !read_exact(&mut picture)? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        write_all(&Reply::Seen(look_at(&picture)).frame())?;
    }
}

/// Fills `buffer` from the socket; false when it is at its end instead.
///
/// The descriptor is used as it is: `std` would make a second one of it, which
/// the filter does not know.
fn read_exact(mut buffer: &mut [u8]) -> io::Result<bool> {
    while !buffer.is_empty() {
        match rustix::io::read(rustix::stdio::stdin(), &mut *buffer) {
            Ok(0) => return Ok(false),
            Ok(read) => buffer = &mut buffer[read..],
            Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(true)
}

fn write_all(mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match rustix::io::write(rustix::stdio::stdin(), bytes) {
            Ok(written) => bytes = &bytes[written..],
            Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
