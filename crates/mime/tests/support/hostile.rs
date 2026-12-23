//! Hostile parameters of a header (RFC 2231), well written and not, out of
//! pieces. Each label is a mark, so that others take its place.

use crate::choice::{Choice, replaced};

/// What is before the text of an extended parameter, well written or
/// not. The label is a mark, so that others take its place.
pub const STARTS: &[&[u8]] = &[
    b"LABEL''",
    b"LABEL'en'",
    b"'LABEL'",
    b"''",
    b"",
    b"\r\n LABEL''",
    b"\n\tLABEL''",
    b"\rLABEL''",
    b" LABEL''",
    b"\\LABEL''",
    b"x\\LABEL''",
    b"LAB\\LABEL''",
    b"\\LABEL\\''",
    b"LABEL\\'''",
    b"LABEL'",
    b"utf-8'LABEL'",
    b"x'\\LABEL'",
    b"=?utf-8?q?a?=LABEL''",
];
/// A backslash is before what it hides alone: the parser takes it past
/// white space and words, to the quote that ends the value.
pub const TEXTS: &[&[u8]] = &[
    b"a",
    b"LABEL",
    b"%41",
    b"%C3%A9",
    b"%C3",
    b"%A9",
    b"%4",
    b"%",
    b"%zz",
    b"'",
    b" ",
    b"\\b",
    b"\\'",
    b"\\%41",
    b"\\\"",
    b"\\\\",
    b"\r\n ",
    b"\n\t",
    b"\r",
    b";",
    b"=",
    b"?=",
    b"(x)",
    b"\xc3\xa9",
    b"\xff",
];
pub const WORDS: &[&[u8]] = &[
    b"",
    b"=?LABEL?q?b=43_?=",
    b" =?LABEL*en?b?Yg==?=",
    b"=?LABEL?q?=4?=",
    b"=?LABEL?b?*?=",
    b"\\=?LABEL?q?b?=z",
    b"x=?LABEL?q?b?=",
];
pub const FORMS: &[&[u8]] = &[
    b"", b"*", b"*0", b"*0*", b"*1", b"*1*", b"*2*", b"*3", b"*0*x", b"**0", b"*x", b"*x*", b"*+1*",
];

/// Parameters with some of these `names`. `BOUNDARY` is the label in those
/// called `boundary`, and `OTHER` in the others. All are between quotes and
/// parted by semicolons when the list `is_valid`.
pub fn list(choice: &mut Choice, names: &[&[u8]], texts: &[&[u8]], is_valid: bool) -> Vec<u8> {
    const BETWEEN: &[&[u8]] = &[
        b"; ",
        b";",
        b" ",
        b";\r\n ",
        b"\r\n ",
        b"; (x) ",
        b"; (OTHER''",
        b"\"",
        b"; x; ",
    ];
    let mut list = Vec::new();
    for _ in 0..1 + choice.below(4) {
        let name = choice.of(names);
        let label: &[u8] = if name.trim_ascii_end().eq_ignore_ascii_case(b"boundary") {
            b"BOUNDARY"
        } else {
            b"OTHER"
        };
        let quote: &[u8] = [&b"\""[..], b""][if is_valid { 0 } else { choice.below(2) }];
        let value = [
            choice.of(STARTS),
            &choice.row(texts, 3),
            choice.of(WORDS),
            &choice.row(texts, 2),
        ]
        .concat();
        list.extend_from_slice(name);
        list.extend_from_slice(choice.of(FORMS));
        list.extend_from_slice(b"=");
        list.extend_from_slice(quote);
        list.extend(replaced(&value, b"LABEL", label));
        list.extend_from_slice(quote);
        list.extend_from_slice(if is_valid { b"; " } else { choice.of(BETWEEN) });
    }
    list
}
