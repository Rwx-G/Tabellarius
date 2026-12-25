//! What a picture says of itself in its first bytes (`mime`), as the server
//! reads it before a child decodes the picture. No picture a child knows is
//! passed over, and more bytes say no other thing.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_fuzz::{pass_the_known_assertion, seen};
use tabellarius_mime::{image_header, is_animation, is_other_picture, show_first_frame};
use tabellarius_sandbox::Seen;
use tabellarius_types::limits::{IMAGE_PIXELS_MAX, IMAGE_SIDE_MAX, IMAGE_SIDE_MIN};

fuzz_target!(init: pass_the_known_assertion(), |picture: &[u8]| {
    let whole = image_header(picture);
    let half = image_header(&picture[..picture.len() / 2]);
    if let Some(half) = half {
        let whole = whole.expect("it was a picture");
        assert_eq!(half.format, whole.format);
        assert!(half.sides.is_none() || half == whole);
    }
    is_animation(picture);
    assert!(whole.is_none() || !is_other_picture(picture));
    // The child is given a GIF whose screen holds its first frame.
    let mut shown = picture.to_vec();
    show_first_frame(&mut shown);
    let read = whole.and_then(|header| header.sides);
    if read.is_some_and(|(width, height)| width.max(height) <= IMAGE_SIDE_MAX) {
        assert_eq!(image_header(&shown), whole);
    }
    if matches!(seen(&shown), Some(Seen::Hash(_) | Seen::Faint)) {
        let header = whole.expect("a child knows it");
        if let Some((width, height)) = header.sides {
            assert!(width.min(height) >= IMAGE_SIDE_MIN);
            assert!(width.max(height) <= IMAGE_SIDE_MAX);
            assert!(u64::from(width) * u64::from(height) <= IMAGE_PIXELS_MAX);
        }
    }
});
