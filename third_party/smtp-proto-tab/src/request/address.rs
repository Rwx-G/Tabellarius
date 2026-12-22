/*
 * SPDX-FileCopyrightText: 2026 Romain G.
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Written for Tabellarius, not part of smtp-proto, whose parser took off the
 * quotes of a local part, so that `"a@b"@c` and `a@b@c` read the same.
 */

//! The path of `MAIL FROM` and `RCPT TO` (RFC 5321, section 4.1.2, with the
//! UTF-8 of RFC 6531). An address is given as the peer wrote it or not at
//! all: only a source route is left out, as section 4.1.1.3 asks.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::scan::find_non_atext;

/// The longest domain and the longest ASCII label of one (RFC 1035, section
/// 2.3.4).
const MAX_DOMAIN_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
/// The most characters of a label that is not ASCII. The 63 bytes are those
/// of its `xn--` form, not of its UTF-8, which may be longer (RFC 5890,
/// section 4.2). After those four, that form has one at least for each
/// character.
const MAX_U_LABEL_CHARS: usize = MAX_LABEL_LEN - "xn--".len();
/// What some software takes for the dot between two labels (RFC 3490,
/// section 3.1): the full stops of East Asian scripts.
const OTHER_DOTS: [char; 3] = ['\u{3002}', '\u{ff0e}', '\u{ff61}'];
/// The longest address, its source route not counted.
const MAX_ADDRESS_LEN: usize = 256;
/// The one recipient that needs no domain (RFC 5321, section 4.5.1).
const POSTMASTER: &str = "postmaster";

/// Where the `>` of a path is in `text`, which starts after its `<`. One
/// within quotes is part of the address.
pub(super) fn path_end(text: &[u8]) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    text.iter().position(|&ch| {
        match ch {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'>' => return !quoted,
            _ => {}
        }
        false
    })
}

/// The address of a reverse path, empty for the null one.
pub(super) fn sender(path: &str) -> Option<&str> {
    if path.is_empty() {
        Some(path)
    } else {
        mailbox(path)
    }
}

/// The address of a forward path.
pub(super) fn recipient(path: &str) -> Option<&str> {
    if path.eq_ignore_ascii_case(POSTMASTER) {
        Some(path)
    } else {
        mailbox(path)
    }
}

fn mailbox(path: &str) -> Option<&str> {
    let address = without_source_route(path)?;
    let local_end = if address.starts_with('"') {
        quoted_string_end(address)?
    } else {
        address.find('@')?
    };
    let (local, domain) = address.split_at_checked(local_end)?;
    let domain = domain.strip_prefix('@')?;
    let valid = address.len() <= MAX_ADDRESS_LEN
        && (local.starts_with('"') || is_dot_string(local))
        && is_domain_or_literal(domain);
    valid.then_some(address)
}

fn without_source_route(path: &str) -> Option<&str> {
    if !path.starts_with('@') {
        return Some(path);
    }
    let (route, address) = path.split_once(':')?;
    route
        .split(',')
        .all(|hop| hop.strip_prefix('@').is_some_and(is_domain))
        .then_some(address)
}

/// Where the quoted string `text` starts with ends, its last quote included.
fn quoted_string_end(text: &str) -> Option<usize> {
    let mut escaped = false;
    text.bytes()
        .enumerate()
        .skip(1)
        .find(|&(_, ch)| {
            let closes = ch == b'"' && !escaped;
            escaped = ch == b'\\' && !escaped;
            closes
        })
        .map(|(at, _)| at + 1)
}

fn is_dot_string(text: &str) -> bool {
    text.split('.')
        .all(|atom| !atom.is_empty() && find_non_atext(atom.as_bytes()).is_none())
}

/// Whether `name` is what RFC 5321, section 4.1.1.1, has a client give in
/// `EHLO`: a domain or an address literal. Says nothing of whether the name
/// exists.
pub fn is_domain_or_literal(name: &str) -> bool {
    is_domain(name) || is_address_literal(name)
}

fn is_domain(text: &str) -> bool {
    text.len() <= MAX_DOMAIN_LEN && text.split('.').all(is_label)
}

/// Host names with an underscore exist and send mail.
fn is_label(label: &str) -> bool {
    let is_short = if label.is_ascii() {
        label.len() <= MAX_LABEL_LEN
    } else {
        label.chars().count() <= MAX_U_LABEL_CHARS
    };
    is_short
        && !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '-' | '_')
                || !ch.is_ascii() && !OTHER_DOTS.contains(&ch)
        })
}

/// IPv6 is the only tag registered for an address literal.
fn is_address_literal(text: &str) -> bool {
    let Some(literal) = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
    else {
        return false;
    };
    match literal.split_once(':') {
        Some((tag, address)) => {
            tag.eq_ignore_ascii_case("IPv6") && address.parse::<Ipv6Addr>().is_ok()
        }
        None => literal.parse::<Ipv4Addr>().is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_given_as_it_was_written() {
        for address in [
            "user@example.com",
            "User+Tag@EXAMPLE.com",
            "a.b.c@example.com",
            "!#$%&'*+-/=?^_`{|}~@example.com",
            "user@host_name.example",
            "\"quoted local\"@example.com",
            "\"user\"@example.com",
            "\"a@b\"@example.com",
            "\"a>b\"@example.com",
            r#""a\"b\\"@example.com"#,
            "\"\"@example.com",
            "user@[192.0.2.1]",
            "user@[IPv6:2001:db8::1]",
            "user@[ipv6:2001:db8::1]",
            "user@a--b.xn--9ca.example",
            "\u{5b6b}\u{5b50}@\u{e1}\u{e9}.example",
        ] {
            assert_eq!(sender(address), Some(address));
            assert_eq!(recipient(address), Some(address));
            assert_eq!(
                path_end(format!("{address}>").as_bytes()),
                Some(address.len())
            );
        }
    }

    #[test]
    fn what_is_no_address_is_refused() {
        for path in [
            "user",
            "@example.com",
            "user@",
            "@",
            "user@@example.com",
            "a@b@example.com",
            ".user@example.com",
            "user.@example.com",
            "a..b@example.com",
            "user@example..com",
            "user@.example.com",
            "user@example.com.",
            " user@example.com",
            "user @example.com",
            "user@example.com ",
            "user@exam!ple.com",
            "user@-example.com",
            "user@example-.com",
            "user@-",
            "user@-\u{e9}.example",
            "user@\u{e9}-.example",
            "user@example\u{3002}com",
            "user@example\u{ff0e}com",
            "user@example\u{ff61}com",
            "\"user@example.com",
            "\"user\"example.com",
            "\"user\"x@example.com",
            "x\"user\"@example.com",
            // Two readings of one address: `a@b` at `c`, or `a` at a domain
            // with quotes in it.
            "a@b\"@c\"",
            "a@b\"@c\".example",
            "user@\"example.com\"",
            "user@b\"c\".example",
            "user@[192.0.2.256]",
            "user@[192.0.2.1",
            "user@192.0.2.1]",
            "user@[2001:db8::1]",
            "user@[IPv6:192.0.2.1]",
            "user@[X-tag:text]",
            "user@[]",
            "\u{7f}@example.com",
        ] {
            assert_eq!(sender(path), None, "{path:?}");
            assert_eq!(recipient(path), None, "{path:?}");
        }
    }

    #[test]
    fn only_a_sender_is_empty_and_only_a_recipient_is_postmaster() {
        assert_eq!(sender(""), Some(""));
        assert_eq!(recipient(""), None);
        assert_eq!(sender("postmaster"), None);
        assert_eq!(recipient("PostMaster"), Some("PostMaster"));
    }

    #[test]
    fn a_source_route_is_left_out() {
        for (path, address) in [
            (
                "@a.example,@b.example:user@example.com",
                Some("user@example.com"),
            ),
            ("@a.example:user@example.com", Some("user@example.com")),
            (
                "@a.example:\"a:b\"@example.com",
                Some("\"a:b\"@example.com"),
            ),
            ("@a.example,b.example:user@example.com", None),
            ("@a.example,:user@example.com", None),
            ("@:user@example.com", None),
            ("@a.example:@b.example:user@example.com", None),
            ("@a.example:", None),
            ("@a.example:postmaster", None),
        ] {
            assert_eq!(sender(path), address, "{path:?}");
            assert_eq!(recipient(path), address, "{path:?}");
        }
    }

    #[test]
    fn an_address_has_a_longest_length() {
        let of_length = |length: usize| {
            let domain = "@example.com";
            format!("{}{domain}", "a".repeat(length - domain.len()))
        };
        let longest = of_length(MAX_ADDRESS_LEN);
        assert_eq!(sender(&longest), Some(longest.as_str()));
        assert_eq!(sender(&of_length(MAX_ADDRESS_LEN + 1)), None);
        assert_eq!(sender(&of_length(1000)), None);
    }

    #[test]
    fn a_label_and_a_domain_have_a_longest_length() {
        let ascii = |length: usize| format!("{}.example", "a".repeat(length));
        assert!(is_domain_or_literal(&ascii(MAX_LABEL_LEN)));
        assert!(!is_domain_or_literal(&ascii(MAX_LABEL_LEN + 1)));
        // More bytes than an ASCII label has, in fewer characters.
        let other = |length: usize| format!("{}.example", "\u{5b6b}".repeat(length));
        assert!(is_domain_or_literal(&other(MAX_U_LABEL_CHARS)));
        assert!(!is_domain_or_literal(&other(MAX_U_LABEL_CHARS + 1)));

        let label = "a".repeat(MAX_LABEL_LEN);
        let longest = [label.as_str(); 4].join(".");
        assert_eq!(longest.len(), MAX_DOMAIN_LEN);
        assert!(is_domain_or_literal(&longest));
        assert!(!is_domain_or_literal(&format!("{}.a", &longest[1..])));
    }

    #[test]
    fn the_name_of_a_client_is_a_domain_or_an_address_literal() {
        for name in [
            "mail.example.com",
            "localhost",
            "[192.0.2.1]",
            "[IPv6:2001:db8::1]",
        ] {
            assert!(is_domain_or_literal(name), "{name:?}");
        }
        for name in ["", "my printer", "mail.example.com.", "[192.0.2.1", "a@b"] {
            assert!(!is_domain_or_literal(name), "{name:?}");
        }
    }

    #[test]
    fn a_path_without_its_end_has_none() {
        assert_eq!(path_end(b"user@example.com"), None);
        assert_eq!(path_end(b"\"user>"), None);
        assert_eq!(path_end(br#""user\">"#), None);
        assert_eq!(path_end(b">"), Some(0));
    }
}
