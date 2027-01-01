//! Foundation types of Tabellarius (layer L0). Every crate may depend on
//! this one; it depends on no other workspace crate.

#![forbid(unsafe_code)]

pub mod actor;
pub mod address;
pub mod address_key;
pub mod alert;
pub mod bounce;
pub mod catalog;
pub mod clock;
pub mod dkim;
pub mod egress;
pub mod family;
pub mod host;
pub mod id;
pub mod intent;
pub mod junk;
pub mod lifecycle;
pub mod limits;
pub mod lookalike;
pub mod mta_sts;
pub mod origin;
pub mod peer;
pub mod reach;
pub mod registered;
pub mod sending;
pub mod shadow;
pub mod text;
pub mod unsubscribe;
pub mod utc;
pub mod week;

pub use clock::{Clock, ManualClock, SystemClock};
