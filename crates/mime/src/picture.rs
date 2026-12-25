//! What the first bytes of a picture say of it: its type, its size and whether
//! it moves. Nothing is decoded, so the size is known before anybody holds the
//! pixels.

/// A type of picture that every browser shows and that runs nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PictureType {
    /// PNG, APNG included.
    Png,
    /// JPEG.
    Jpeg,
    /// GIF.
    Gif,
    /// WebP.
    WebP,
}

impl PictureType {
    /// Every one of them.
    pub const ALL: [Self; 4] = [Self::Png, Self::Jpeg, Self::Gif, Self::WebP];

    /// Its media type.
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::WebP => "image/webp",
        }
    }

    /// The type of the file that starts with `start`, by its signature.
    pub fn of(start: &[u8]) -> Option<Self> {
        if start.starts_with(PNG_SIGNATURE) {
            Some(Self::Png)
        } else if start.starts_with(&[0xff, 0xd8, 0xff]) {
            Some(Self::Jpeg)
        } else if start.starts_with(b"GIF87a") || start.starts_with(b"GIF89a") {
            Some(Self::Gif)
        } else if start.starts_with(b"RIFF") && start.get(8..12) == Some(b"WEBP") {
            Some(Self::WebP)
        } else {
            None
        }
    }
}

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// What a picture says of itself at its start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PictureHeader {
    /// Its type, by its bytes and by nothing a message says.
    pub kind: PictureType,
    /// Its width and its height in pixels, neither of them zero. Those of a GIF
    /// hold its first frame, which readers show whole though it is larger than
    /// the screen of the file. `None` when the bytes that were read do not say
    /// it: they end too early, or are not what the readers of the type expect.
    pub size: Option<(u32, u32)>,
    /// Whether it has more than one image to show in turn. `None` when that is
    /// further than the bytes that were read.
    pub is_animated: Option<bool>,
}

impl PictureHeader {
    /// Reads the header of the picture that starts with `start`: its first
    /// bytes, or all of them. `None` when it is not one of [`PictureType`]. One
    /// whose size is unknown may say it in more bytes: a JPEG may have hundreds
    /// of kilobytes before, such as a profile of colours or a small copy of
    /// itself, and a GIF a long comment. More bytes never give another size.
    ///
    /// The later frames of a GIF may go further: see [`GifFrames`].
    ///
    /// What is there is what the file says. A decoder may still find it
    /// damaged, but does not make a larger picture of it.
    ///
    /// ```
    /// use tabellarius_mime::{PictureHeader, PictureType};
    ///
    /// let gif = b"GIF89a\x02\0\x03\0\0\0\0,\0\0\0\0\x02\0\x03\0\0\x02\x01\0\0;";
    /// let header = PictureHeader::read(gif).expect("a picture");
    /// assert_eq!(header.size, Some((2, 3)));
    /// assert_eq!(header.kind, PictureType::Gif);
    /// assert_eq!(header.is_animated, Some(false));
    /// assert_eq!(PictureHeader::read(b"<svg/>"), None);
    /// ```
    pub fn read(start: &[u8]) -> Option<Self> {
        let kind = PictureType::of(start)?;
        let (size, is_animated) = match kind {
            PictureType::Png => png(start),
            // No JPEG moves.
            PictureType::Jpeg => (jpeg(start), Some(false)),
            PictureType::Gif => gif(start),
            PictureType::WebP => webp(start).unwrap_or_default(),
        };
        Some(Self {
            kind,
            size: size.filter(|&(width, height)| width > 0 && height > 0),
            is_animated,
        })
    }

    /// Its pixels, when its size is known.
    pub fn pixels(&self) -> Option<u64> {
        let (width, height) = self.size?;
        Some(u64::from(width) * u64::from(height))
    }
}

type Size = (u32, u32);

/// A size, and whether the picture moves.
type Found = (Option<Size>, Option<bool>);

/// Bytes read in order. Nothing is read past their end.
struct Bytes<'x> {
    bytes: &'x [u8],
    position: usize,
}

impl<'x> Bytes<'x> {
    fn from(bytes: &'x [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.position.checked_add(N)?;
        let taken = self.bytes.get(self.position..end)?.try_into().ok()?;
        self.position = end;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take::<1>().map(|[byte]| byte)
    }

    fn u16_be(&mut self) -> Option<u16> {
        self.take().map(u16::from_be_bytes)
    }

    fn u16_le(&mut self) -> Option<u16> {
        self.take().map(u16::from_le_bytes)
    }

    fn u32_be(&mut self) -> Option<u32> {
        self.take().map(u32::from_be_bytes)
    }

    fn u24_le(&mut self) -> Option<u32> {
        let [low, middle, high] = self.take()?;
        Some(u32::from_le_bytes([low, middle, high, 0]))
    }

    /// Goes past `count` bytes, which may be past the end: the next read then
    /// gives nothing.
    fn skip(&mut self, count: usize) {
        self.position = self.position.saturating_add(count);
    }
}

/// The size is in the first chunk. One that moves says so before its pixels
/// (APNG).
fn png(start: &[u8]) -> Found {
    let mut bytes = Bytes::from(start, PNG_SIGNATURE.len());
    let (Some(length), Some(b"IHDR")) = (bytes.u32_be(), bytes.take().as_ref()) else {
        return Found::default();
    };
    let is_animated = png_moves(Bytes::from(start, bytes.position), length);
    let size = bytes.u32_be().zip(bytes.u32_be());
    (size, is_animated)
}

/// Whether a PNG says before its pixels that it has several images. `chunks` is
/// at the data of the first one, which has `length` bytes.
fn png_moves(mut chunks: Bytes<'_>, mut length: u32) -> Option<bool> {
    const CHECKSUM: usize = 4;
    loop {
        chunks.skip(usize::try_from(length).unwrap_or(usize::MAX));
        chunks.skip(CHECKSUM);
        length = chunks.u32_be()?;
        match &chunks.take()? {
            b"acTL" => return chunks.u32_be().map(|images| images > 1),
            b"IDAT" | b"IEND" => return Some(false),
            _ => {}
        }
    }
}

/// The size is in the header of the frame, after what else the file says of
/// itself.
fn jpeg(start: &[u8]) -> Option<Size> {
    let mut bytes = Bytes::from(start, 2);
    loop {
        if bytes.byte()? != 0xff {
            return None;
        }
        // Any number of them may come before the marker.
        let marker = loop {
            match bytes.byte()? {
                0xff => {}
                marker => break marker,
            }
        };
        match marker {
            // The markers that stand alone.
            0x01 | 0xd0..=0xd8 => {}
            // The pixels, or the end, before any size.
            0x00 | 0xd9 | 0xda => return None,
            // The headers of a frame: C4, C8 and CC are something else.
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                const LENGTH_AND_PRECISION: usize = 3;
                bytes.skip(LENGTH_AND_PRECISION);
                let (height, width) = (bytes.u16_be()?, bytes.u16_be()?);
                return Some((width.into(), height.into()));
            }
            _ => {
                let length = bytes.u16_be()?;
                bytes.skip(usize::from(length.checked_sub(2)?));
            }
        }
    }
}

/// The size is that of the screen, or of what the first frame takes of it and
/// beyond.
fn gif(start: &[u8]) -> Found {
    let mut frames = GifFrames::default();
    frames.read(start);
    let is_animated = match frames.next {
        _ if frames.count > 1 => Some(true),
        Expected::Nothing => Some(false),
        _ => None,
    };
    (frames.first, is_animated)
}

/// Reads a GIF from its start to its end, in pieces of any length, for the size
/// of every frame: each one says its own and its place, and may do so long after
/// the header that [`PictureHeader::read`] is given.
///
/// ```
/// use tabellarius_mime::GifFrames;
///
/// let gif = b"GIF89a\x02\0\x03\0\0\0\0,\0\0\0\0\x09\0\x03\0\0\x02\x01\0\0;";
/// let mut frames = GifFrames::default();
/// frames.read(&gif[..13]);
/// assert_eq!(frames.pixels(), 2 * 3);
/// frames.read(&gif[13..]);
/// assert_eq!(frames.pixels(), 9 * 3);
/// ```
#[derive(Clone, Debug, Default)]
pub struct GifFrames {
    next: Expected,
    /// The bytes to go past before what comes next.
    skipped: usize,
    /// The start of what comes next, from the piece before.
    held: [u8; SCREEN_BYTES],
    held_count: usize,
    /// What holds the screen and every frame so far.
    size: Option<Size>,
    /// The same with the first frame alone, once it is known, or without any
    /// when there is none.
    first: Option<Size>,
    count: u64,
}

/// What a GIF has at a place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Expected {
    #[default]
    Screen,
    /// A frame, an extension or the end.
    Block,
    Frame,
    /// The label of an extension.
    Label,
    /// The length of a run of data, none at the end of them.
    Data,
    /// The end was there, or what is no block, where decoders stop.
    Nothing,
}

/// The signature, the size of the screen, its flags and two bytes more.
const SCREEN_BYTES: usize = 13;

/// Where the size of the screen is.
const SCREEN_SIDES: std::ops::Range<usize> = 6..10;

impl Expected {
    /// Its bytes.
    fn bytes(self) -> usize {
        match self {
            Self::Screen => SCREEN_BYTES,
            Self::Frame => 9,
            Self::Block | Self::Label | Self::Data => 1,
            Self::Nothing => 0,
        }
    }
}

impl GifFrames {
    /// Reads the bytes that follow those that were read.
    pub fn read(&mut self, mut piece: &[u8]) {
        while self.next != Expected::Nothing {
            let past = self.skipped.min(piece.len());
            self.skipped -= past;
            piece = &piece[past..];
            if piece.is_empty() {
                return;
            }
            let wanted = self.next.bytes();
            let taken = (wanted - self.held_count).min(piece.len());
            self.held[self.held_count..][..taken].copy_from_slice(&piece[..taken]);
            self.held_count += taken;
            piece = &piece[taken..];
            if self.held_count < wanted {
                return;
            }
            self.held_count = 0;
            self.take();
        }
    }

    /// Takes what was expected, which is held.
    fn take(&mut self) {
        let held = self.held;
        let side = |place: usize| u32::from(u16::from_le_bytes([held[place], held[place + 1]]));
        self.next = match self.next {
            Expected::Screen => {
                self.size = Some((side(6), side(8)));
                self.skipped = colors(held[10]);
                Expected::Block
            }
            Expected::Block => match held[0] {
                b'!' => Expected::Label,
                b',' => Expected::Frame,
                _ => {
                    self.first = self.first.or(self.size);
                    Expected::Nothing
                }
            },
            Expected::Frame => {
                let (width, height) = self.size.unwrap_or_default();
                let (right, bottom) = (side(0) + side(4), side(2) + side(6));
                self.size = Some((width.max(right), height.max(bottom)));
                self.first = self.first.or(self.size);
                self.count += 1;
                // The least size of a code comes before the pixels.
                self.skipped = colors(held[8]) + 1;
                Expected::Data
            }
            Expected::Label => Expected::Data,
            Expected::Data if held[0] == 0 => Expected::Block,
            Expected::Data => {
                self.skipped = usize::from(held[0]);
                Expected::Data
            }
            Expected::Nothing => Expected::Nothing,
        };
    }

    /// The pixels of what holds the screen and every frame that was read, none
    /// before the whole screen was.
    pub fn pixels(&self) -> u64 {
        let (width, height) = self.size.unwrap_or_default();
        u64::from(width) * u64::from(height)
    }
}

/// The bytes of the table of colours that `flags` tell of.
fn colors(flags: u8) -> usize {
    if flags & 0x80 == 0 {
        0
    } else {
        3 << ((flags & 7) + 1)
    }
}

/// Has the screen of a GIF hold its first frame: a decoder that cuts it to the
/// screen would see less than readers show. Any other file stays as it is.
pub fn show_first_frame(file: &mut [u8]) {
    let header = PictureHeader::read(file).filter(|header| header.kind == PictureType::Gif);
    let Some((width, height)) = header.and_then(|header| header.size) else {
        return;
    };
    let sides = [width, height].map(u16::try_from);
    if let ([Ok(width), Ok(height)], Some(screen)) = (sides, file.get_mut(SCREEN_SIDES)) {
        screen[..2].copy_from_slice(&width.to_le_bytes());
        screen[2..].copy_from_slice(&height.to_le_bytes());
    }
}

/// Whether the file that starts with `start` is a picture of a format
/// [`PictureHeader`] does not read, and some reader of mail or the system beside
/// it shows.
///
/// ```
/// use tabellarius_mime::is_other_picture;
///
/// assert!(is_other_picture(b"II*\x00\x08\x00\x00\x00"), "a TIFF");
/// assert!(!is_other_picture(b"GIF89a"));
/// assert!(!is_other_picture(b"BM, a text"));
/// ```
pub fn is_other_picture(start: &[u8]) -> bool {
    const STARTS: [&[u8]; 10] = [
        // TIFF, and its form for long files.
        b"II*\0",
        b"MM\0*",
        b"II+\0",
        b"MM\0+",
        // JPEG XL, bare and in a box.
        b"\xff\x0a",
        b"\0\0\0\x0cJXL ",
        // JPEG 2000.
        b"\0\0\0\x0cjP  ",
        // Photoshop.
        b"8BPS",
        // An icon.
        b"\0\0\x01\0",
        // A Windows metafile.
        b"\xd7\xcd\xc6\x9a",
    ];
    // AVIF and HEIC, by what the file says it is compatible with first.
    const BRANDS: [&[u8; 4]; 11] = [
        b"avif", b"avis", b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"mif2",
        b"msf1",
    ];
    let is_bitmap = || {
        // Two fields are kept at zero, and the next header is a short one.
        start.starts_with(b"BM")
            && start.get(6..10) == Some(&[0; 4])
            && start.get(15..18) == Some(&[0; 3])
    };
    let is_boxed = || {
        let brand = start.get(8..12);
        start.get(4..8) == Some(b"ftyp")
            && brand.is_some_and(|brand| BRANDS.iter().any(|known| *known == brand))
    };
    let is_metafile = || start.starts_with(&[1, 0, 0, 0]) && start.get(40..44) == Some(b" EMF");
    STARTS.iter().any(|known| start.starts_with(known))
        || is_bitmap()
        || is_boxed()
        || is_metafile()
        || is_svg(start)
}

/// Whether a file is an SVG by its first element.
fn is_svg(start: &[u8]) -> bool {
    let text = start.trim_ascii_start();
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
    text.starts_with(b"<svg")
        || (text.starts_with(b"<?xml") && text.windows(4).any(|word| word == b"<svg"))
}

/// The size is in the first chunk, in one of three forms.
fn webp(start: &[u8]) -> Option<Found> {
    let mut bytes = Bytes::from(start, 12);
    let kind = bytes.take::<4>()?;
    bytes.skip(4);
    match &kind {
        b"VP8X" => {
            const MOVES: u8 = 0b10;
            let flags = bytes.byte()?;
            bytes.skip(3);
            let (width, height) = (bytes.u24_le()? + 1, bytes.u24_le()? + 1);
            Some((Some((width, height)), Some(flags & MOVES != 0)))
        }
        b"VP8L" => {
            if bytes.byte()? != 0x2f {
                return None;
            }
            // Fourteen bits for each, less one.
            let bits = u32::from_le_bytes(bytes.take()?);
            let side = |bits: u32| (bits & 0x3fff) + 1;
            Some((Some((side(bits), side(bits >> 14))), Some(false)))
        }
        b"VP8 " => {
            // The tag of the frame, then its start code.
            bytes.skip(3);
            if bytes.take()? != [0x9d, 0x01, 0x2a] {
                return None;
            }
            // The two bits above say how to scale it.
            let side = |bits: u16| u32::from(bits & 0x3fff);
            let size = (side(bytes.u16_le()?), side(bytes.u16_le()?));
            Some((Some(size), Some(false)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let length = u32::try_from(data.len()).expect("small").to_be_bytes();
        [&length[..], kind, data, &[0; 4]].concat()
    }

    fn png_of(width: u32, height: u32, more: &[Vec<u8>]) -> Vec<u8> {
        let size = [width.to_be_bytes(), height.to_be_bytes()].concat();
        let header = [&size[..], &[8, 6, 0, 0, 0]].concat();
        [PNG_SIGNATURE, &chunk(b"IHDR", &header), &more.concat()].concat()
    }

    fn gif_of(screen: (u16, u16), frames: &[(u16, u16)]) -> Vec<u8> {
        let size = |(wide, high): (u16, u16)| [wide.to_le_bytes(), high.to_le_bytes()].concat();
        // Two colours for all the frames.
        let mut gif = [&b"GIF89a"[..], &size(screen), &[0x80, 0, 0], &[0; 6]].concat();
        for frame in frames {
            // How long the frame is shown, which has four bytes.
            gif.extend(b"!\xf9\x04\0\0\0\0\0,\0\0\0\0");
            gif.extend(size(*frame));
            gif.extend(b"\0\x02\x02\x4c\x01\0");
        }
        gif.push(b';');
        gif
    }

    fn webp_of(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        [&b"RIFF\0\0\0\0WEBP"[..], kind, &[0; 4], data].concat()
    }

    fn jpeg_of(segments: &[(u8, &[u8])]) -> Vec<u8> {
        let mut jpeg = vec![0xff, 0xd8];
        for (marker, data) in segments {
            let length = u16::try_from(data.len() + 2).expect("small");
            jpeg.extend([0xff, *marker]);
            jpeg.extend(length.to_be_bytes());
            jpeg.extend(*data);
        }
        jpeg
    }

    /// A picture, with its size and whether it moves.
    type Sample = (PictureType, Vec<u8>, (u32, u32), bool);

    /// One of each form.
    fn samples() -> Vec<Sample> {
        let frame = [8, 0x01, 0x02, 0x03, 0x04, 3];
        let size = (0x0304, 0x0102);
        let long = [0; 60_000];
        vec![
            (
                PictureType::Png,
                png_of(
                    60_000,
                    70_000,
                    &[chunk(b"gAMA", &[0; 4]), chunk(b"IDAT", &[])],
                ),
                (60_000, 70_000),
                false,
            ),
            (
                PictureType::Png,
                png_of(
                    3,
                    4,
                    &[
                        chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]),
                        chunk(b"IDAT", &[]),
                    ],
                ),
                (3, 4),
                true,
            ),
            (PictureType::Jpeg, jpeg_of(&[(0xc0, &frame)]), size, false),
            // Markers without a length before the frame, one of them filled up.
            (
                PictureType::Jpeg,
                [
                    &b"\xff\xd8\xff\x01\xff\xd0\xff\xff\xff\xd8"[..],
                    &jpeg_of(&[(0xc9, &frame)])[2..],
                ]
                .concat(),
                size,
                false,
            ),
            (
                PictureType::Jpeg,
                jpeg_of(&[(0xe1, &long), (0xe2, &long), (0xc4, &[1]), (0xc2, &frame)]),
                size,
                false,
            ),
            (PictureType::Gif, gif_of((5, 6), &[(5, 6)]), (5, 6), false),
            (
                PictureType::Gif,
                gif_of((5, 6), &[(5, 6), (1, 1)]),
                (5, 6),
                true,
            ),
            // The first frame counts, the later ones do not.
            (
                PictureType::Gif,
                gif_of((1, 1), &[(50_000, 1), (1, 40_000)]),
                (50_000, 1),
                true,
            ),
            (
                PictureType::WebP,
                webp_of(b"VP8X", &[2, 0, 0, 0, 0xff, 0, 0, 0xff, 0xff, 0]),
                (256, 65_536),
                true,
            ),
            (
                PictureType::WebP,
                webp_of(b"VP8X", &[0x10, 0, 0, 0, 1, 0, 0, 2, 0, 0]),
                (2, 3),
                false,
            ),
            (
                PictureType::WebP,
                webp_of(b"VP8L", &[0x2f, 0xff, 0xff, 0xff, 0x0f]),
                (16_384, 16_384),
                false,
            ),
            (
                PictureType::WebP,
                webp_of(b"VP8 ", &[0, 0, 0, 0x9d, 1, 0x2a, 7, 0x40, 8, 0]),
                (7, 8),
                false,
            ),
        ]
    }

    #[test]
    fn each_type_says_its_size_and_whether_it_moves() {
        for (kind, bytes, size, is_animated) in samples() {
            let expected = PictureHeader {
                kind,
                size: Some(size),
                is_animated: Some(is_animated),
            };
            assert_eq!(PictureHeader::read(&bytes), Some(expected));
            assert_eq!(PictureType::of(&bytes), Some(kind));
        }
        for kind in PictureType::ALL {
            assert!(samples().iter().any(|(sample, ..)| *sample == kind));
        }
    }

    /// The pictures the decoders are tested with, which real encoders wrote:
    /// cut anywhere, each is of its type or none, and has its size from some
    /// byte on.
    #[test]
    fn the_pictures_of_real_encoders_say_their_size() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let directory = directory.join("../sandbox/tests/pictures/small");
        let mut seen = std::collections::HashSet::new();
        for file in std::fs::read_dir(directory).expect("the pictures") {
            let path = file.expect("a picture").path();
            let picture = std::fs::read(&path).expect("read");
            let kind = PictureType::of(&picture).expect("a type");
            seen.insert(kind);
            let mut is_known = false;
            for end in 0..=picture.len() {
                let start = &picture[..end];
                assert!(PictureType::of(start).map_or(end < 12, |of| of == kind));
                let size = PictureHeader::read(start).and_then(|header| header.size);
                assert!(size.is_some() || !is_known, "{}: {end}", path.display());
                assert!(size.is_none_or(|size| size == (80, 60)));
                is_known = size.is_some();
            }
            assert!(is_known, "{}", path.display());
            let name = path.file_name().expect("a name").to_string_lossy();
            let moves = PictureHeader::read(&picture).and_then(|header| header.is_animated);
            assert_eq!(moves, Some(name.starts_with("animated")), "{name}");
            assert!(!is_other_picture(&picture), "{name}");
        }
        assert_eq!(seen.len(), PictureType::ALL.len());
    }

    /// What is not there yet is unknown, never something else.
    #[test]
    fn a_start_says_the_same_or_less() {
        for (_, bytes, ..) in samples() {
            let whole = PictureHeader::read(&bytes).expect("a picture");
            for end in 0..bytes.len() {
                let Some(read) = PictureHeader::read(&bytes[..end]) else {
                    continue;
                };
                assert_eq!(read.kind, whole.kind);
                assert!(read.size.is_none() || read.size == whole.size, "{end}");
                assert!(
                    read.is_animated.is_none() || read.is_animated == whole.is_animated,
                    "{end}: {read:?}"
                );
            }
        }
    }

    /// Where a frame is counts as much as its size, and how the bytes come does
    /// not.
    #[test]
    fn the_frames_of_a_gif_are_the_same_in_any_pieces() {
        let mut gif = gif_of((5, 6), &[(1, 1), (2, 3)]);
        let last = gif.iter().rposition(|byte| *byte == b',').expect("a frame");
        gif[last + 1..last + 5].copy_from_slice(&[0x2c, 1, 0x90, 1]);
        for length in 1..=gif.len() {
            let mut frames = GifFrames::default();
            for piece in gif.chunks(length) {
                frames.read(piece);
            }
            assert_eq!(frames.pixels(), (300 + 2) * (400 + 3), "by {length}");
        }
        let header = PictureHeader::read(&gif).expect("a picture");
        assert_eq!(header.size, Some((5, 6)));
        for (frames, pixels) in [
            (&[(50_000, 40_000)][..], 2_000_000_000),
            (&[(1, 1), (1, 7), (9, 1)], 63),
        ] {
            let mut read = GifFrames::default();
            read.read(&gif_of((1, 1), frames));
            assert_eq!(read.pixels(), pixels);
        }
        // Nothing after the end counts.
        let mut frames = GifFrames::default();
        frames.read(&gif_of((5, 6), &[]));
        frames.read(&gif_of((50, 60), &[(70, 80)]));
        assert_eq!(frames.pixels(), 30);
    }

    #[test]
    fn what_is_no_picture_has_no_header() {
        let nothing = png_of(0, 5, &[]);
        let no_frame = jpeg_of(&[(0xe0, &[0; 4]), (0xda, &[0; 4])]);
        let no_size = [&jpeg_of(&[])[..], &[0xff, 0xe0, 0, 1, 0xff, 0xc0]].concat();
        let astray = [&jpeg_of(&[])[..], b"\xff\xe0\0\x02text"].concat();
        for bytes in [
            &b""[..],
            b"<!DOCTYPE html><script>alert(1)</script>",
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
            b"%PDF-1.7",
            b"BM\0\0",
            b"RIFF\0\0\0\0WAVEfmt ",
            b"GIF88a\x01\0\x01\0\0\0\0",
        ] {
            assert_eq!(PictureHeader::read(bytes), None, "{bytes:?}");
        }
        for bytes in [
            &webp_of(b"ICCP", &[0; 32]),
            &webp_of(b"VP8L", &[0; 32]),
            &webp_of(b"VP8 ", &[0; 32]),
            &nothing,
            &no_frame,
            &no_size,
            &astray,
        ] {
            let header = PictureHeader::read(bytes).expect("of a type");
            assert_eq!(header.size, None, "{bytes:?}");
            assert_eq!(header.pixels(), None);
        }
    }

    /// A frame of a GIF, as it is described.
    fn described_frame(left: u16, top: u16, width: u16, height: u16) -> Vec<u8> {
        let sides = [left, top, width, height].map(u16::to_le_bytes).concat();
        // One color table of two, and a piece of data.
        [
            &b","[..],
            &sides,
            b"\x80\0\0\0\xff\xff\xff\x02\x02\x4c\x01\0",
        ]
        .concat()
    }

    /// One whose screen has these sides.
    fn described_gif(width: u16, height: u16, blocks: &[&[u8]]) -> Vec<u8> {
        let sides = [width, height].map(u16::to_le_bytes).concat();
        let colors = b"\x80\0\0\0\0\0\xff\xff\xff";
        [&b"GIF89a"[..], &sides, colors, &blocks.concat()].concat()
    }

    #[test]
    fn a_gif_is_as_large_as_its_first_frame() {
        let sides = |file: &[u8]| PictureHeader::read(file).expect("a picture").size;
        let comment = b"!\xfe\x02hi\x01!\0";
        for (file, expected) in [
            (
                described_gif(1, 1, &[&described_frame(0, 0, 640, 480)]),
                (640, 480),
            ),
            (
                described_gif(1, 1, &[comment, &described_frame(10, 20, 640, 480)]),
                (650, 500),
            ),
            (
                described_gif(800, 1, &[&described_frame(0, 0, 640, 480)]),
                (800, 480),
            ),
            (
                described_gif(0, 0, &[&described_frame(0, 0, 640, 480)]),
                (640, 480),
            ),
            // The later ones do not count, nor does what nobody knows.
            (
                described_gif(
                    1,
                    1,
                    &[&described_frame(0, 0, 1, 1), &described_frame(0, 0, 9, 9)],
                ),
                (1, 1),
            ),
            (described_gif(3, 4, &[b";"]), (3, 4)),
            (
                described_gif(3, 4, &[b"\0", &described_frame(0, 0, 9, 9)]),
                (3, 4),
            ),
        ] {
            assert_eq!(sides(&file), Some(expected));
            let mut shown = file.clone();
            show_first_frame(&mut shown);
            let width = u16::from_le_bytes([shown[6], shown[7]]);
            let height = u16::from_le_bytes([shown[8], shown[9]]);
            assert_eq!((u32::from(width), u32::from(height)), expected);
            assert_eq!((&shown[..6], &shown[10..]), (&file[..6], &file[10..]));
        }
        assert_eq!(
            sides(&described_gif(1, 1, &[comment])),
            None,
            "more has to be read"
        );
        // One that goes further than a screen can stays as it is.
        let far = described_gif(1, 1, &[&described_frame(1, 0, u16::MAX, 1)]);
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\0\0\0\x02\0".to_vec();
        for file in [far, png, b"GIF89a\x01".to_vec()] {
            let mut same = file.clone();
            show_first_frame(&mut same);
            assert_eq!(same, file);
        }
    }

    #[test]
    fn an_animation_has_more_than_one_frame() {
        let is_animation = |file: &[u8]| {
            let header = PictureHeader::read(file).expect("a picture");
            header.is_animated == Some(true)
        };
        let (one, other) = (described_frame(0, 0, 9, 9), described_frame(0, 0, 9, 9));
        let pause = b"!\xf9\x04\0\0\0\0\0";
        assert!(is_animation(&described_gif(
            9,
            9,
            &[pause, &one, pause, &other]
        )));
        assert!(!is_animation(&described_gif(
            9,
            9,
            &[pause, &one, pause, b";"]
        )));
        assert!(!is_animation(&described_gif(9, 9, &[&one, b";", &other])));
        let png = |chunks: &[&[u8]]| [b"\x89PNG\r\n\x1a\n", &chunks.concat()[..]].concat();
        let header = b"\0\0\0\x01IHDR\0\0\0\0\0";
        let frames = |count| [b"\0\0\0\x08acTL\0\0\0", &[count][..], &[0; 8]].concat();
        let data = b"\0\0\0\0IDAT\0\0\0\0";
        assert!(is_animation(&png(&[header, &frames(2), data])));
        assert!(!is_animation(&png(&[header, &frames(1), data])));
        assert!(!is_animation(&png(&[header, data, &frames(2)])));
        assert!(!is_animation(b"\x89PNG\r\n\x1a\n\xff\xff\xff\xffxxxx"));
    }

    #[test]
    fn the_pictures_no_child_reads_are_known() {
        let bitmap = [&b"BM\x99\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0"[..], &[1; 20]].concat();
        let metafile = [&b"\x01\0\0\0"[..], &[7; 36], b" EMF"].concat();
        for start in [
            &bitmap[..],
            &metafile,
            b"MM\0*",
            b"\0\0\0\x1cftypavif\0\0\0\0",
            b"\0\0\0\x18ftypheic\0\0\0\0",
            b"\xff\x0a\x01",
            b"<svg xmlns='x'>",
            b"\xef\xbb\xbf<?xml version='1.0'?><!-- x --><svg>",
        ] {
            assert!(is_other_picture(start), "{start:?}");
            assert_eq!(PictureHeader::read(start), None);
        }
        for start in [
            &b"BM, says the letter, and more of it"[..],
            b"\0\0\0\x18ftypisom\0\0\0\0",
            b"<html><svg>",
            b"<?xml version='1.0'?><note/>",
            b"%PDF-1.7",
            b"",
        ] {
            assert!(!is_other_picture(start), "{start:?}");
        }
    }

    /// What a file has where its sides would be is not always a header.
    #[test]
    fn sides_are_read_from_a_header_alone() {
        let sides = |file: &[u8]| PictureHeader::read(file).expect("a picture").size;
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\0\0\0\x02\0";
        assert_eq!(sides(png), Some((256, 512)));
        assert_eq!(
            sides(&png.map(|byte| if byte == b'H' { b'h' } else { byte })),
            None
        );

        // The two bits above the 14 of a side are a scale.
        let lossy = *b"RIFF\0\0\0\0WEBPVP8 \0\0\0\0\0\0\0\x9d\x01\x2a\x40\xc1\xf0\x40";
        assert_eq!(sides(&lossy), Some((0x140, 0xf0)));
        let lossless = *b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f\x3f\xc1\x3b\x00";
        assert_eq!(sides(&lossless), Some((0x140, 0xf0)));
        for (file, places) in [(&lossy[..], 23..26), (&lossless, 20..21)] {
            for place in places {
                let mut other = file.to_vec();
                other[place] ^= 1;
                assert_eq!(sides(&other), None, "{place}");
            }
        }
    }

    #[test]
    fn what_stands_before_the_frame_of_a_jpeg_is_passed_over() {
        let sides = |segments: &[&[u8]]| {
            let file = [&b"\xff\xd8"[..], &segments.concat()].concat();
            PictureHeader::read(&file).expect("a picture").size
        };
        let frame: &[u8] = b"\xff\xc2\x00\x0b\x08\x01\x02\x03\x04\x01";
        let known = Some((0x304, 0x102));
        assert_eq!(sides(&[frame]), known);
        let long = [&b"\xff\xe1\xff\xff"[..], &[0xff; 0xfffd]].concat();
        for before in [
            &long[..],
            b"\xff\xff\xff\xff\xe0\x00\x02",
            b"\xff\x01\xff\xd0",
            b"\xff\xc4\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x00\x00",
            b"\xff\xc8\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x00\x00",
            b"\xff\xcc\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x00\x00",
        ] {
            assert_eq!(sides(&[before, before, frame]), known, "{before:?}");
        }
        for before in [
            &b"\xff\xe0\x00\x01"[..],
            b"\xff\xda\x00\x02",
            b"\xff\xd9",
            b"\xff\xe0\x00\x02\x00",
        ] {
            assert_eq!(sides(&[before, frame]), None, "{before:?}");
        }
    }

    /// A height of zero in a JPEG is told later, and the screen of a GIF may be
    /// that of its first frame.
    #[test]
    fn a_side_of_zero_is_not_known() {
        for file in [
            &b"GIF89a\x00\x00\x01\x00"[..],
            b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x00\x03\x04\x01",
        ] {
            assert_eq!(PictureHeader::read(file).expect("a picture").size, None);
        }
    }
}
