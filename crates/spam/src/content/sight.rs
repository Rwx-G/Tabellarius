//! Whether a reader sees a text of a page.

use tabellarius_mime::{Shown, TextStyle};

/// No text of this size, in pixels, is read.
const TINY: f32 = 2.0;

/// No room of this size, in pixels, shows a line.
const NO_ROOM: f32 = 2.0;

/// What is this far out of its place, in pixels, is out of the page.
const OUT_OF_THE_PAGE: f32 = 1_000.0;

/// What lets this much of what is behind it through is not seen.
const FAINT: f32 = 0.05;

/// How far two colours may be apart and still look the same: `#fff` and
/// `#f7f7f7` are, and `#eee`, which some read, is not. Of 765.
const SAME_COLOUR: f32 = 24.0;

/// Whether something shows on a screen in light colours, the most hidden last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Sight {
    Shown,
    /// It shows, unless a style that is not worked out hides it.
    Doubtful,
    /// Hidden, unless a rule that depends on something else shows it.
    MaybeHidden,
    Hidden,
}

/// Whether what is shown hides, and then whether it surely does.
fn is<T: Copy>(shown: &Shown<T>, hides: impl Fn(T) -> bool) -> Option<bool> {
    shown.value.is_some_and(hides).then_some(shown.is_certain)
}

impl Sight {
    /// That of a picture, or of anything else that has no letters.
    pub(super) fn of_a_picture(style: &TextStyle) -> Self {
        let ways = [
            is(&style.is_displayed, |is_displayed| !is_displayed),
            is(&style.is_visible, |is_visible| !is_visible),
            is(&style.opacity, |opacity| opacity <= FAINT),
            is(&style.room, |room| room < NO_ROOM),
            is(&style.shift, |shift| shift >= OUT_OF_THE_PAGE),
        ];
        match ways.into_iter().flatten().max() {
            Some(true) => Self::Hidden,
            Some(false) => Self::MaybeHidden,
            None if style.hidings.is_empty() => Self::Shown,
            None => Self::Doubtful,
        }
    }

    /// That of a text.
    pub(super) fn of_a_text(style: &TextStyle) -> Self {
        // Over a picture nobody knows what is behind the text.
        let is_on_a_colour = is(&style.is_over_image, |is_over| !is_over);
        let has_no_contrast = is(&style.contrast(), |contrast| contrast <= SAME_COLOUR);
        let ways = [
            is(&style.font_size, |size| size <= TINY),
            has_no_contrast
                .zip(is_on_a_colour)
                .map(|(one, other)| one && other),
        ];
        let of_the_letters = match ways.into_iter().flatten().max() {
            Some(true) => Self::Hidden,
            Some(false) => Self::MaybeHidden,
            None => Self::Shown,
        };
        of_the_letters.max(Self::of_a_picture(style))
    }

    /// Whether most readers see it.
    pub(super) fn is_seen(self) -> bool {
        matches!(self, Self::Shown | Self::Doubtful)
    }
}
