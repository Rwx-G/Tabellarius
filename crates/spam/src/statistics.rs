//! What an account learned of its mail (FR-30, FR-31): the tokens of a message,
//! the examples an account keeps, and what they say of the next message.
//!
//! - [`Tokens`] are what a message is known by: its words, who wrote it, where
//!   its links lead, how it is made. Each is a keyed hash.
//! - An [`Example`] is a message with its [`Label`]. [`train`] and [`untrain`]
//!   give the ops for the batch of a caller. The latest examples are kept, and
//!   the count of each token is always the sum of the examples there are.
//! - [`learned`] reads what is about a message, and [`judge`] compares them, by the
//!   method of Robinson and Fisher.

mod combine;
pub(crate) mod examples;
mod tokens;

pub use combine::{Counts, Judgement, Learned, Supplement, judge};
pub use examples::{
    Example, Label, Source, Training, TrainingError, build_counts, is_outdated, learned, train,
    untrain,
};
pub use tokens::{Said, Sign, Tokens, sign_with};
