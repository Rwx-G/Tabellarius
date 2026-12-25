//! What a picture says of itself in its first bytes (`mime`), as the server
//! reads it before anybody decodes the picture. No picture a child knows is
//! passed over, a start of a file says the same as all of it, or less, and the
//! frames of a GIF are the same in any pieces.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{pass_the_known_assertion, seen};
use tabellarius_mime::{GifFrames, PictureHeader, PictureType, is_other_picture, show_first_frame};
use tabellarius_sandbox::Seen;
use tabellarius_types::limits::{IMAGE_PIXELS_MAX, IMAGE_SIDE_MAX, IMAGE_SIDE_MIN};

fuzz_target!(init: pass_the_known_assertion(), |picture: &[u8]| {
    let whole = PictureHeader::read(picture);
    assert_eq!(whole.map(|header| header.kind), PictureType::of(picture));
    assert!(whole.is_none() || !is_other_picture(picture));
    for end in [picture.len() / 4, picture.len() / 2, picture.len().saturating_sub(1)] {
        let Some(start) = PictureHeader::read(&picture[..end]) else {
            continue;
        };
        let whole = whole.expect("it was a picture");
        assert_eq!(start.kind, whole.kind);
        assert!(start.size.is_none() || start.size == whole.size);
        assert!(start.is_animated.is_none() || start.is_animated == whole.is_animated);
    }
    if whole.is_some_and(|header| header.kind == PictureType::Gif) {
        // By pieces of a length the file chooses.
        let mut frames = GifFrames::default();
        for piece in picture.chunks(usize::from(picture[picture.len() - 1]).max(1)) {
            frames.read(piece);
        }
        let mut at_once = GifFrames::default();
        at_once.read(picture);
        assert_eq!(frames.pixels(), at_once.pixels());
        // The later ones only add to the first.
        assert!(whole.and_then(|header| header.pixels()) <= Some(frames.pixels()));
    }
    // The child is given a GIF whose screen holds its first frame.
    let mut shown = picture.to_vec();
    show_first_frame(&mut shown);
    let read = whole.and_then(|header| header.size);
    if read.is_some_and(|(width, height)| width.max(height) <= IMAGE_SIDE_MAX) {
        assert_eq!(PictureHeader::read(&shown), whole);
    }
    if matches!(seen(&shown), Some(Seen::Hash(_) | Seen::Faint)) {
        let header = whole.expect("a child knows it");
        if let Some((width, height)) = header.size {
            assert!(width.min(height) >= IMAGE_SIDE_MIN);
            assert!(width.max(height) <= IMAGE_SIDE_MAX);
            assert!(header.pixels() <= Some(IMAGE_PIXELS_MAX));
        }
    }
});
