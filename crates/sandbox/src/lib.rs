//! The confined processes that decode what strangers send (AD-19). The server
//! never decodes a picture itself: a flaw of a decoder would reach its keys
//! and its stores.
//!
//! [`Sandbox`] is the side of the server. It starts this same binary again as
//! `tabellarius sandbox --role <role>`, one child for the pictures of one
//! message, sends it the pictures over a socket and reads its answers. The
//! child is ended after its last answer: none is kept, so none sees two
//! messages, and an idle server has no child.
//!
//! [`run`] is the side of the child, which confines itself before it reads a
//! byte (`confinement.rs` has the steps and the calls it may still make).
//!
//! Whatever goes wrong with a picture, its answer is [`Answer::Unknown`] with a
//! cause, which is counted: a child that dies, hangs, answers something else or
//! cannot confine itself never fails its caller.
//!
//! The one role there is, [`Role::Image`], answers with an [`ImageHash`], which
//! two copies of a picture share but for some bits.

#![forbid(unsafe_code)]

mod child;
mod confinement;
mod frame;
mod hash;
#[cfg(test)]
mod hash_tests;
mod parent;
mod picture;

pub use child::{Role, run, run_with};
pub use frame::REPLY_BYTES;
pub use hash::{Band, HASH_VERSION, ImageHash};
pub use parent::{Answer, Patience, Program, Sandbox, Unknown};
pub use picture::Seen;

/// What a child does with bytes of strangers, and the server with those of a
/// child, for the fuzz targets.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::frame::Reply;
    pub use crate::picture::look_at;
}
