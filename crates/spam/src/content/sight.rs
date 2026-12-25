//! Whether a reader sees a text of a page.

use tabellarius_mime::{Hiding, Shown, TextStyle};

/// No text of this size, in pixels, is read.
const TINY: f32 = 4.0;

/// No room of this size, in pixels, shows a line.
const NO_ROOM: f32 = 5.0;

/// What is this far out of its place, in pixels, is out of the page.
const OUT_OF_THE_PAGE: f32 = 1_000.0;

/// What is this far out of it is out of a narrow window.
const ASIDE: f32 = 500.0;

/// Lines of this height, in pixels, are one over the other.
const NO_LINE: f32 = 2.0;

/// What lets this much of what is behind it through is not seen.
const FAINT: f32 = 0.1;

/// How far two colours may be apart and still look the same: `#fff` and
/// `#f7f7f7` are, and `#eee`, which some read, is not. Of 765.
const SAME_COLOUR: f32 = 24.0;

/// How far apart few can read one on the other: `#eee` on white.
const NEAR_COLOUR: f32 = 52.0;

/// Whether something shows on a screen in light colours, the most hidden last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Sight {
    Shown,
    /// It shows once its reader opens what holds it.
    Folded,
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

/// Whether a style sets it to what nobody works out here.
fn is_unknown<T>(shown: &Shown<T>) -> bool {
    shown.value.is_none()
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
            None => {
                let mut others = Hiding::ALL.into_iter();
                let others =
                    others.any(|way| way != Hiding::ClosedDetails && style.hidings.has(way));
                let is_unknown = is_unknown(&style.is_displayed)
                    || is_unknown(&style.is_visible)
                    || is_unknown(&style.opacity);
                if others || is_unknown || is(&style.shift, |it| it >= ASIDE).is_some() {
                    Self::Doubtful
                } else if style.hidings.is_empty() {
                    Self::Shown
                } else {
                    Self::Folded
                }
            }
        }
    }

    /// That of a text.
    pub(super) fn of_a_text(style: &TextStyle) -> Self {
        // Over a picture nobody knows what is behind the text.
        let is_on_a_colour = is(&style.is_over_image, |is_over| !is_over);
        let has_no_contrast = is(&style.contrast(), |contrast| contrast <= SAME_COLOUR);
        let is_pale = is(&style.contrast(), |contrast| contrast <= NEAR_COLOUR);
        let is_over_a_picture = style.is_over_image.value == Some(true);
        let is_hard_to_read = is_pale.and(is_on_a_colour).is_some()
            || is_unknown(&style.contrast()) && !is_over_a_picture
            || is(&style.line_height, |height| height <= NO_LINE).is_some();
        let ways = [
            is(&style.font_size, |size| size <= TINY),
            has_no_contrast
                .zip(is_on_a_colour)
                .map(|(one, other)| one && other),
        ];
        let of_the_letters = match ways.into_iter().flatten().max() {
            Some(true) => Self::Hidden,
            Some(false) => Self::MaybeHidden,
            None if is_hard_to_read => Self::Doubtful,
            None => Self::Shown,
        };
        of_the_letters.max(Self::of_a_picture(style))
    }

    /// Whether most readers see it.
    pub(super) fn is_seen(self) -> bool {
        matches!(self, Self::Shown | Self::Folded | Self::Doubtful)
    }
}
