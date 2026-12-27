//! What must hold of what is read of any message.

use std::time::Duration;

use looks::Looks;
use tabellarius_mime::read;
use tabellarius_spam::content::{Content, PictureFile, Place, Target};
use tabellarius_spam::{AuthorProof, MessageContent, Score};
use tabellarius_types::limits::{
    SPAM_CONTENT_MAX_BYTES, SPAM_LINK_TEXT_MAX_BYTES, SPAM_LINKS_MAX, SPAM_SHOWN_TEXT_MAX_BYTES,
};
use tabellarius_types::text::shows_nothing;

#[path = "../../../mime/tests/support/looks.rs"]
mod looks;

/// The longest that reading may go on without asking whether to stop, in a build
/// that is as slow as that of the fuzzers, on a slow machine.
const STRETCH: Duration = Duration::from_millis(500);

/// Reads the texts of the message `bytes` are.
///
/// # Panics
///
/// When something does not hold.
pub fn check(bytes: &[u8]) -> Content {
    let message = read(bytes);
    let (content, stretch) = Looks::stretch_of(STRETCH, |looks| {
        Content::of_while(&message, bytes, &mut || looks.go_on()).expect("never told to stop")
    });
    assert!(
        stretch <= STRETCH,
        "{stretch:?} without a look at the budget"
    );
    assert!(content.memory() <= SPAM_CONTENT_MAX_BYTES);
    assert!(!content.unread.for_want_of_memory);

    let text = &content.text;
    assert!(text.len() <= SPAM_SHOWN_TEXT_MAX_BYTES);
    assert_eq!(text.trim(), text);
    assert!(!text.contains("  ") && !text.contains(" \n") && !text.contains("\n\n"));
    assert!(!text.contains(shows_nothing));
    let characters = text.chars().filter(|it| !it.is_whitespace()).count();
    if content.is_text_cut {
        assert!(characters < content.characters);
    } else {
        assert_eq!(characters, content.characters);
    }

    assert!(content.surely_shown <= content.characters);

    assert!(content.links.len() <= SPAM_LINKS_MAX);
    assert!(
        content
            .links
            .is_sorted_by(|one, other| one.seen >= other.seen)
    );
    for link in &content.links {
        assert!(link.times > 0 && link.text.len() <= SPAM_LINK_TEXT_MAX_BYTES);
        assert!(!link.text.contains('\n'));
        match &link.target {
            Target::Remote(address) => {
                check_host(&address.host);
                let is_web = ["http://", "https://"]
                    .iter()
                    .any(|it| address.url.starts_with(it));
                assert!(is_web);
                assert!(address.is_cut || address.url.contains(&address.host));
            }
            Target::Mail(address) => assert!(address.starts_with("mailto:")),
            _ => assert_ne!(link.place, Place::Text),
        }
    }
    assert!(content.pictures.len() <= SPAM_LINKS_MAX);
    for picture in &content.pictures {
        for side in [picture.width, picture.height].into_iter().flatten() {
            assert!(side.is_finite() && side >= 0.0);
        }
        match &picture.file {
            PictureFile::Remote(host) => check_host(host),
            PictureFile::Part(part) => assert!(message.parts[*part].content_id.is_some()),
            PictureFile::Page(_) | PictureFile::Unknown => {}
        }
    }
    for proof in [AuthorProof::NotAligned, AuthorProof::Undetermined] {
        let found = MessageContent::found_offline(&message, bytes, proof);
        // Alone it refuses none, and speaks for none.
        assert!((Score::ZERO..=Score::points(12)).contains(&found.score()));
    }
    content
}

fn check_host(host: &str) {
    assert!(!host.is_empty() && host.is_ascii());
    assert!(!host.contains(['/', '@', '?', '#', ' ', '\\']), "{host}");
    assert!(host.starts_with('[') || !host.contains(':'), "{host}");
}
