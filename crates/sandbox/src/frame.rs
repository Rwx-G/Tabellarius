//! What goes over the socket between the server and a child. Each frame is the
//! length of its body, 4 bytes in little-endian order, then the body.
//!
//! The server sends pictures, whose body is their file. The child sends
//! replies, the body of which always has [`REPLY_BYTES`]: the kind, the version
//! of the hash, and the hash, which is zero for a reply without one.

use crate::hash::{HASH_BYTES, HASH_VERSION, ImageHash};
use crate::picture::Seen;

/// The length at the start of a frame.
pub(crate) const LENGTH_BYTES: usize = 4;

/// The body of a reply.
pub const REPLY_BYTES: usize = 2 + HASH_BYTES;

/// What a child says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// It is confined, and reads pictures from now on.
    Ready,
    /// What it made of the picture it was sent.
    Seen(Seen),
}

const READY: u8 = 0;
const HASH: u8 = 1;
const PLAIN: u8 = 2;
const UNDECODABLE: u8 = 3;
const TOO_LARGE: u8 = 4;
const FAINT: u8 = 5;

impl Reply {
    /// The body of the reply.
    pub fn to_bytes(self) -> [u8; REPLY_BYTES] {
        let kind = match self {
            Self::Ready => READY,
            Self::Seen(Seen::Hash(_)) => HASH,
            Self::Seen(Seen::Plain) => PLAIN,
            Self::Seen(Seen::Faint) => FAINT,
            Self::Seen(Seen::Undecodable) => UNDECODABLE,
            Self::Seen(Seen::TooLarge) => TOO_LARGE,
        };
        let mut body = [0; REPLY_BYTES];
        body[0] = kind;
        body[1] = HASH_VERSION;
        if let Self::Seen(Seen::Hash(hash)) = self {
            body[2..].copy_from_slice(&hash.to_bytes());
        }
        body
    }

    /// The reply `body` is, unless it is none: the child may be in the hands
    /// of whoever made its picture.
    pub fn parse(body: &[u8; REPLY_BYTES]) -> Option<Self> {
        let [kind, version, hash @ ..] = body;
        if *version != HASH_VERSION {
            return None;
        }
        if *kind == HASH {
            return Some(Self::Seen(Seen::Hash(ImageHash::from_bytes(*hash))));
        }
        if hash.iter().any(|&byte| byte != 0) {
            return None;
        }
        match *kind {
            READY => Some(Self::Ready),
            PLAIN => Some(Self::Seen(Seen::Plain)),
            FAINT => Some(Self::Seen(Seen::Faint)),
            UNDECODABLE => Some(Self::Seen(Seen::Undecodable)),
            TOO_LARGE => Some(Self::Seen(Seen::TooLarge)),
            _ => None,
        }
    }

    /// The whole frame of the reply.
    pub(crate) fn frame(self) -> [u8; LENGTH_BYTES + REPLY_BYTES] {
        let mut frame = [0; LENGTH_BYTES + REPLY_BYTES];
        frame[..LENGTH_BYTES].copy_from_slice(&REPLY_LENGTH);
        frame[LENGTH_BYTES..].copy_from_slice(&self.to_bytes());
        frame
    }
}

/// The length every reply starts with. The server compares it before it reads
/// any more: a child has no other to give.
#[expect(clippy::cast_possible_truncation, reason = "some tens of bytes")]
pub(crate) const REPLY_LENGTH: [u8; LENGTH_BYTES] = (REPLY_BYTES as u32).to_le_bytes();

#[cfg(test)]
mod tests {
    use super::*;

    fn replies() -> [Reply; 6] {
        let hash = ImageHash::from_bytes(std::array::from_fn(|at| u8::try_from(at).expect("few")));
        [
            Reply::Seen(Seen::Hash(hash)),
            Reply::Ready,
            Reply::Seen(Seen::Plain),
            Reply::Seen(Seen::Faint),
            Reply::Seen(Seen::Undecodable),
            Reply::Seen(Seen::TooLarge),
        ]
    }

    #[test]
    fn a_reply_is_read_as_it_was_written() {
        for reply in replies() {
            assert_eq!(Reply::parse(&reply.to_bytes()), Some(reply));
        }
    }

    #[test]
    fn a_reply_has_one_form_only() {
        for reply in replies() {
            let mut other_version = reply.to_bytes();
            other_version[1] = HASH_VERSION + 1;
            assert_eq!(Reply::parse(&other_version), None, "{reply:?}");
            let mut trailing = reply.to_bytes();
            trailing[REPLY_BYTES - 1] ^= 1;
            assert_ne!(Reply::parse(&trailing), Some(reply), "{reply:?}");
        }
        let mut unknown = Reply::Ready.to_bytes();
        unknown[0] = u8::MAX;
        assert_eq!(Reply::parse(&unknown), None);
    }
}
