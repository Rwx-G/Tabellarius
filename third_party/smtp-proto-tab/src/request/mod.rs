/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Changed for Tabellarius: the parser is internal, reached through the
 * receiver; the `address` and `forwarded` modules; no token for an address type nor for a
 * mechanism, which are read by their names.
 */

use crate::tokens::{define_tokens_64, define_tokens_128};

mod address;
pub(crate) mod forwarded;
pub(crate) mod parser;
pub mod receiver;
mod scan;

pub use address::is_domain_or_literal;

pub const AUTH: u64 = crate::tokens::token64("AUTH"); // special, because it is `pub` instead of `pub(crate)`

define_tokens_64! {
    // SMTP commands
    EHLO,
    HELO,
    LHLO,
    MAIL,
    RCPT,
    DATA,
    BDAT,
    RSET,
    VRFY,
    EXPN,
    HELP,
    NOOP,
    QUIT,
    ETRN,
    ATRN,
    BURL,
    STARTTLS,
    XCLIENT,
    XFORWARD,

    // Arguments
    FROM,
    TO,
    LAST,

    // Parameters
    N,
    NT,
    C,
    R,
    RT,
    FULL,
    HDRS,
}

define_tokens_128! {
    // Parameters
    BODY,
    SEVENBIT = "7BIT",
    EIGHBITMIME = "8BITMIME",
    BINARYMIME,
    SIZE,
    TRANSID,
    BY,
    NOTIFY,
    ORCPT,
    RET,
    ENVID,
    NEVER,
    SUCCESS,
    FAILURE,
    DELAY,
    SOLICIT,
    MTRK,
    AUTH_ = "AUTH",
    HOLDFOR,
    HOLDUNTIL,
    SMTPUTF8,
    CONPERM,
    CONNEG,
    MT_PRIORITY = "MT-PRIORITY",
    RRVS,
    REQUIRETLS,
}
