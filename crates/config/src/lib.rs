//! The settings of Tabellarius (layer L2, AD-23): what an Operator can
//! change while the server runs, each registered with its reason, safe
//! default and bounds, stored in `global.db` and read through live handles.
//!
//! # Registering
//!
//! The crate a setting configures declares it as a [`Setting`] constant and
//! registers it with the binary's [`SettingsBuilder`], which gives back its
//! [`Handle`]. The handles of a section go together in a struct its service
//! keeps. An invalid registration refuses the start of the server.
//!
//! # Reading
//!
//! A service reads its handles, when it needs the value and not before: a
//! change is then in use without a restart. This crate alone reads the
//! table, once, in [`Settings::load`]. A stored value this build refuses
//! leaves the default in use rather than stopping the start, since only a
//! running server can repair it.
//!
//! # Changing
//!
//! [`Settings::set`] checks the value, commits it with its audit entry in
//! one batch, then updates the handles, in the order of the commits.
//! Settings hold no secret: values are listed, audited and logged as they
//! are. The registration of one whose value is about a person, such as a
//! contact address, says so ([`Setting::personal`]): its values are still
//! listed to the Operator, but its audit entries say only that it changed,
//! and no message repeats them.

#![forbid(unsafe_code)]

mod family;
mod registry;
mod settings;
mod value;

#[cfg(test)]
mod tests;

pub use family::{SettingsError, SettingsFamily, SettingsOp, StoreSetting};
pub use registry::{Handle, Setting, SettingsBuilder, SettingsRegistry, SettingsRegistryError};
pub use settings::{Ignored, Outcome, SetError, SettingState, Settings, Source};
pub use value::{Kind, Range, Refusal, SettingType, TextBounds, TextRule, Value};
