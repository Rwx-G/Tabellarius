//! The base subject of RFC 5256, section 2.1.

use tabellarius_types::limits::MIME_TEXT_MAX_BYTES;

/// The base subject of a decoded `subject`, in lower case.
///
/// The steps are those of the RFC, in its order. Each pass drops something
/// from one end, so the cost is the length of the subject. The leader of the
/// RFC may start with `[...]` blobs; they are dropped by the step that drops
/// blobs, since something always follows them in a leader. A few letters are
/// longer in lower case: the result is cut at [`MIME_TEXT_MAX_BYTES`] too.
pub(crate) fn base_subject(subject: &str) -> String {
    let spaced: Vec<&str> = subject.split_whitespace().collect();
    let lower = spaced.join(" ").to_lowercase();
    let mut base = lower.as_str();
    loop {
        base = without_trailers(base);
        base = without_leaders(base);
        match base
            .strip_prefix("[fwd:")
            .and_then(|inner| inner.strip_suffix(']'))
        {
            Some(inner) => base = inner,
            None => {
                return base[..base.floor_char_boundary(MIME_TEXT_MAX_BYTES)].to_owned();
            }
        }
    }
}

fn without_trailers(mut text: &str) -> &str {
    loop {
        text = text.trim_end();
        match text.strip_suffix("(fwd)") {
            Some(rest) => text = rest,
            None => return text,
        }
    }
}

fn without_leaders(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        if let Some(rest) = after_reply_or_forward(text) {
            text = rest;
        } else if let Some(rest) = after_blob(text).filter(|rest| !rest.is_empty()) {
            text = rest;
        } else {
            return text;
        }
    }
}

/// What follows a `re`, `fw` or `fwd`, its optional blob and its colon.
fn after_reply_or_forward(text: &str) -> Option<&str> {
    let rest = text
        .strip_prefix("re")
        .or_else(|| text.strip_prefix("fwd"))
        .or_else(|| text.strip_prefix("fw"))?
        .trim_start();
    after_blob(rest).unwrap_or(rest).strip_prefix(':')
}

/// What follows a `[...]` that holds no bracket, and the white space after
/// it.
fn after_blob(text: &str) -> Option<&str> {
    let inner = text.strip_prefix('[')?;
    let end = inner.find(['[', ']'])?;
    Some(inner[end..].strip_prefix(']')?.trim_start())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_base_subject_is_what_the_rfc_leaves() {
        for (subject, base) in [
            ("Re: Fwd: [list] Re[2]: x (fwd)", "x"),
            ("x", "x"),
            ("  Two \t words  ", "two words"),
            ("RE: re: rE : fw: FWD:x", "x"),
            ("Re [3] : x", "x"),
            ("[a] [b]x", "x"),
            ("[a][b] Re: x", "x"),
            ("x (fwd) (FWD) ", "x"),
            ("[Fwd: [list] x (fwd)]", "x"),
            ("[fwd: [fwd: x]]", "x"),
            ("Re: [fwd: Re: x]", "x"),
            // Only what the RFC names is removed.
            ("Re x", "re x"),
            ("Reply: x", "reply: x"),
            ("AW: x", "aw: x"),
            ("Re[2: x", "re[2: x"),
            ("[a[b]] x", "[a[b]] x"),
            ("[fwd: x] y", "y"),
            ("x [list]", "x [list]"),
            ("\u{c9}t\u{c9}", "\u{e9}t\u{e9}"),
        ] {
            assert_eq!(base_subject(subject), base, "{subject:?}");
        }
    }

    #[test]
    fn a_base_subject_that_grows_in_lower_case_is_cut() {
        let base = base_subject(&"\u{130}".repeat(MIME_TEXT_MAX_BYTES / 2));
        assert!((MIME_TEXT_MAX_BYTES - 3..=MIME_TEXT_MAX_BYTES).contains(&base.len()));
        assert!(base.starts_with("i\u{307}i"));
    }

    #[test]
    fn a_subject_of_prefixes_alone_has_an_empty_base() {
        for subject in ["", "  ", "Re:", "Re: Fwd: ", "[a] Re:", "(fwd)", "[fwd:]"] {
            assert_eq!(base_subject(subject), "", "{subject:?}");
        }
        // A blob alone stays: without it nothing would be left (step 4).
        assert_eq!(base_subject("Re: [a] [b]"), "[b]");
    }
}
