//! Which parts of a message are its body.

use tabellarius_store::{MessagePart, PartContent};

/// The places in `parts` of what a reader of HTML is shown as the body of the
/// message, in order: the `htmlBody` of JMAP (RFC 8621, section 4.1.4). They
/// are texts, and pictures, sounds and films that are neither attached nor of
/// a page.
///
/// A disposition nobody knows is an attachment (RFC 2183, section 2.8). What a
/// message holds of other messages is no part of its body.
pub fn shown_parts(parts: &[MessagePart]) -> Vec<u32> {
    let mut children = vec![Vec::new(); parts.len()];
    let mut top = Vec::new();
    for (place, part) in parts.iter().enumerate() {
        match part.parent {
            // A part comes after the one that holds it.
            Some(parent) if (parent as usize) < place => children[parent as usize].push(place),
            Some(_) => {}
            None => top.push(place),
        }
    }
    let mut walk = Walk {
        parts,
        children,
        html: Vec::new(),
        text: Vec::new(),
    };
    walk.go(&top, "mixed", false, true, true);
    let html = walk.html.into_iter();
    html.filter_map(|place| u32::try_from(place).ok()).collect()
}

struct Walk<'x> {
    parts: &'x [MessagePart],
    /// The parts each one holds.
    children: Vec<Vec<usize>>,
    html: Vec<usize>,
    text: Vec<usize>,
}

fn is_text(part: &MessagePart, subtype: &str) -> bool {
    part.media_type == "text" && part.media_subtype == subtype
}

impl Walk<'_> {
    /// `parseStructure` of the RFC, for the parts of a multipart of `subtype`.
    /// Those of a body in several forms are of one form each: the other list
    /// takes them no more. It goes as deep as parts are read (`MIME_DEPTH_MAX`).
    fn go(
        &mut self,
        places: &[usize],
        subtype: &str,
        in_alternative: bool,
        mut to_html: bool,
        mut to_text: bool,
    ) {
        let (html_before, text_before) = (self.html.len(), self.text.len());
        for (index, &place) in places.iter().enumerate() {
            let part = &self.parts[place];
            if part.content == PartContent::Multipart {
                let held = std::mem::take(&mut self.children[place]);
                let is_alternative = in_alternative || part.media_subtype == "alternative";
                self.go(&held, &part.media_subtype, is_alternative, to_html, to_text);
                continue;
            }
            let is_attached = part
                .disposition
                .as_deref()
                .is_some_and(|disposition| !disposition.eq_ignore_ascii_case("inline"));
            let (is_plain, is_html) = (is_text(part, "plain"), is_text(part, "html"));
            let is_media = matches!(part.media_type.as_str(), "image" | "audio" | "video");
            let is_first_or_nameless =
                index == 0 || (subtype != "related" && (is_media || part.file_name.is_none()));
            let is_shown = part.content == PartContent::Leaf
                && !is_attached
                && (is_plain || is_html || is_media)
                && is_first_or_nameless;
            if !is_shown {
                continue;
            }
            if subtype == "alternative" {
                if is_plain && to_text {
                    self.text.push(place);
                } else if is_html && to_html {
                    self.html.push(place);
                }
                continue;
            }
            if in_alternative {
                to_html &= !is_plain;
                to_text &= !is_html;
            }
            if to_text {
                self.text.push(place);
            }
            if to_html {
                self.html.push(place);
            }
        }
        // One form alone is there: it stands for the other.
        if subtype == "alternative" && to_html && to_text {
            if self.text.len() == text_before {
                self.text.extend(&self.html[html_before..]);
            } else if self.html.len() == html_before {
                self.html.extend(&self.text[text_before..]);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use tabellarius_store::PartSource;

    use super::*;

    /// A part of `kind`, `type/subtype`, that the one at `parent` holds.
    pub(crate) fn part(parent: Option<u32>, kind: &str) -> MessagePart {
        let (media_type, media_subtype) = kind.split_once('/').expect("a type");
        MessagePart {
            parent,
            content: match media_type {
                "multipart" => PartContent::Multipart,
                "message" => PartContent::Message,
                _ => PartContent::Leaf,
            },
            media_type: media_type.to_owned(),
            media_subtype: media_subtype.to_owned(),
            charset: None,
            encoding: "7bit".to_owned(),
            disposition: None,
            file_name: None,
            content_id: None,
            source: PartSource::Blob,
            header: 0..0,
            body: 0..0,
        }
    }

    fn with(part: MessagePart, disposition: &str, name: &str) -> MessagePart {
        MessagePart {
            disposition: Some(disposition.to_owned()),
            file_name: Some(name.to_owned()),
            ..part
        }
    }

    /// The example of RFC 8621, section 4.1.4, whose `htmlBody` is A, E and K.
    #[test]
    fn the_example_of_the_rfc_has_the_body_it_says() {
        let parts = [
            part(None, "multipart/mixed"),
            part(Some(0), "text/plain"), // A
            part(Some(0), "multipart/mixed"),
            part(Some(2), "multipart/alternative"),
            part(Some(3), "multipart/mixed"),
            part(Some(4), "text/plain"), // B
            part(Some(4), "image/jpeg"), // C
            part(Some(4), "text/plain"), // D
            part(Some(3), "multipart/related"),
            part(Some(8), "text/html"),  // E
            part(Some(8), "image/jpeg"), // F
            with(part(Some(2), "image/jpeg"), "attachment", "g.jpg"),
            part(Some(2), "application/x-excel"),
            part(Some(2), "message/rfc822"),
            part(Some(13), "text/plain"), // K of the message it holds
            part(Some(0), "text/plain"),  // K
        ];
        assert_eq!(shown_parts(&parts), [1, 9, 15]);
    }

    #[test]
    fn a_body_in_one_form_stands_for_the_other() {
        let of = |kinds: &[&str]| {
            let mut parts = vec![part(None, "multipart/alternative")];
            parts.extend(kinds.iter().map(|kind| part(Some(0), kind)));
            shown_parts(&parts)
        };
        assert_eq!(of(&["text/plain", "text/html"]), [2]);
        assert_eq!(of(&["text/plain"]), [1]);
        assert_eq!(of(&["text/plain", "text/calendar"]), [1]);
        assert_eq!(of(&["text/calendar"]), [0; 0]);
        assert_eq!(shown_parts(&[part(None, "text/plain")]), [0]);
        assert_eq!(shown_parts(&[]), [0; 0]);
    }

    #[test]
    fn what_is_attached_or_belongs_to_a_page_is_not_shown_apart() {
        let shown = |second: MessagePart, holder: &str| {
            let parts = [part(None, holder), part(Some(0), "text/html"), second];
            shown_parts(&parts).contains(&2)
        };
        let picture = || part(Some(0), "image/png");
        assert!(shown(picture(), "multipart/mixed"));
        assert!(!shown(picture(), "multipart/related"));
        assert!(shown(with(picture(), "INLINE", "a.png"), "multipart/mixed"));
        assert!(!shown(
            with(picture(), "attachment", "a.png"),
            "multipart/mixed"
        ));
        assert!(!shown(
            with(picture(), "x-other", "a.png"),
            "multipart/mixed"
        ));
        let text = || part(Some(0), "text/plain");
        assert!(shown(text(), "multipart/mixed"));
        assert!(!shown(with(text(), "inline", "a.txt"), "multipart/mixed"));
        assert!(!shown(part(Some(0), "application/pdf"), "multipart/mixed"));
    }
}
