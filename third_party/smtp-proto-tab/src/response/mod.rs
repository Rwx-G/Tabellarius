/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Changed for Tabellarius: the `rkyv` form of `Response` is gone, and so
 * are the tokens, since the keywords are read by the names they are written
 * with; an enhanced code shows only when there is one.
 */

use std::fmt::Display;

use crate::{EhloResponse, Response};

pub mod generate;
pub mod parser;

impl<T: Display> EhloResponse<T> {
    /// Returns the hostname of the SMTP server.
    pub fn hostname(&self) -> &T {
        &self.hostname
    }

    /// Returns the capabilities of the SMTP server.
    pub fn capabilities(&self) -> u32 {
        self.capabilities
    }

    /// Returns `true` if the SMTP server supports a given extension.
    pub fn has_capability(&self, capability: u32) -> bool {
        (self.capabilities & capability) != 0
    }

    /// Returns all supported authentication mechanisms.
    pub fn auth(&self) -> u64 {
        self.auth_mechanisms
    }
}

impl<T: Display> Display for Response<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Code: {}, ", self.code)?;
        if self.esc != generate::NO_ENHANCED_CODE {
            let [class, subject, detail] = self.esc;
            write!(f, "Enhanced code: {class}.{subject}.{detail}, ")?;
        }
        write!(f, "Message: {}", self.message)
    }
}
