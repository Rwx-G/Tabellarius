/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Changed for Tabellarius: DEL is not `atext`; the searches for a line end
 * inside a command are gone, since the parser is given one line.
 */

const ATEXT: [bool; 256] = build_atext();

pub(super) const TOKEN_UPPER: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut index = 0;
    while index < table.len() {
        let ch = index as u8;
        table[index] = match ch {
            b'A'..=b'Z' | b'0'..=b'9' | b'-' => ch,
            b'a'..=b'z' => ch - b'a' + b'A',
            _ => 0,
        };
        index += 1;
    }
    table
};

const fn build_atext() -> [bool; 256] {
    let mut table = [false; 256];
    let mut index = 0;
    while index < 256 {
        table[index] = is_atext(index as u8);
        index += 1;
    }
    table
}

#[inline(always)]
const fn is_atext(ch: u8) -> bool {
    matches!(
        ch,
        b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'/'
            | b'='
            | b'?'
            | b'^'
            | b'_'
            | b'`'
            | b'{'
            | b'|'
            | b'}'
            | b'~'
            | 0x80..=u8::MAX
    )
}

#[inline(always)]
pub(super) fn find_non_atext(slice: &[u8]) -> Option<usize> {
    slice.iter().position(|&ch| !ATEXT[ch as usize])
}
