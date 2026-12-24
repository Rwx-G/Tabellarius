//! Texts without their case, where the index does not see to it.

/// The characters `character` is compared by when the case does not matter.
///
/// Each is folded by itself, unlike in `str::to_lowercase`, which writes a
/// capital sigma in two ways: as it stands at the end of a word or not. Both
/// are one letter here, as in the index.
pub(crate) fn without_case(character: char) -> impl Iterator<Item = char> {
    character.to_lowercase().map(|lower| match lower {
        '\u{3c2}' => '\u{3c3}',
        lower => lower,
    })
}
