//! What a client gets of a message (`tabellarius-imap`): any bytes, read as a
//! delivery does (`tabellarius-delivery`), then described and given by
//! sections. The description is one a client can read, whatever the writes it
//! goes out in; a piece of a section is that piece of the whole one, and the
//! sections that share a message out are all of it.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tabellarius_delivery::read_message;
use tabellarius_fuzz::imap_grammar::assert_describes;
use tabellarius_imap::wire::{
    BodyForm, BodyItem, Section, SectionBytes, SectionText, description, section,
};

#[derive(Debug, Arbitrary)]
struct Input<'a> {
    /// How much goes out at once.
    write: u16,
    path: [u8; 3],
    form: u8,
    origin: u8,
    count: u8,
    message: &'a [u8],
}

fuzz_target!(|input: Input<'_>| {
    let message = input.message;
    let text = read_message(message);
    let write = usize::from(input.write).max(message.len() / 64) + 1;

    let whole = description(&text, message, usize::MAX).expect("in memory");
    assert_describes(&whole);
    if whole.len() / write < 1_000 {
        let cut = description(&text, message, write).expect("in memory");
        assert_eq!(cut, whole);
    }

    let give = |item: &BodyItem, write| section(item, &text, message, write).expect("in memory");
    let ask = |form, path: &[u32], text, partial| BodyItem {
        form,
        section: Section {
            path: path.to_vec(),
            text,
        },
        partial,
        peek: true,
    };
    let bytes = |path: &[u32], text| match give(&ask(BodyForm::Body, path, text, None), write) {
        SectionBytes::Bytes(bytes) => Some(bytes),
        SectionBytes::Nothing => None,
        other => panic!("{other:?}"),
    };
    assert_eq!(bytes(&[], SectionText::Whole).as_deref(), Some(message));
    let path = input.path.iter().map(|number| u32::from(*number));
    let path: Vec<u32> = path.take_while(|number| *number > 0).collect();
    let names = |others| SectionText::Fields {
        names: vec![b"subject".to_vec(), b"To".to_vec()],
        others,
    };
    let whole = bytes(&path, SectionText::Whole);
    if let Some(header) = bytes(&path, SectionText::Header) {
        let whole = whole.as_ref().expect("what has a header");
        let rest = bytes(&path, SectionText::Text).expect("what has a header");
        // A part that holds a message is this message.
        assert_eq!([&header[..], &rest].concat(), *whole);
        let of = |others| {
            bytes(&path, names(others))
                .expect("what has a header")
                .len()
        };
        // The empty line at the end is in both.
        assert!((header.len()..=header.len() + 2).contains(&(of(false) + of(true))));
    }

    let form = [BodyForm::Body, BodyForm::Binary][usize::from(input.form & 1)];
    let kind = match (form, input.form >> 1) {
        (BodyForm::Body, 1) => SectionText::Header,
        (BodyForm::Body, 2) => SectionText::Text,
        (BodyForm::Body, 3) => names(false),
        (BodyForm::Body, 4) if !path.is_empty() => SectionText::Mime,
        _ => SectionText::Whole,
    };
    let whole = give(&ask(form, &path, kind.clone(), None), usize::MAX);
    assert_eq!(give(&ask(form, &path, kind.clone(), None), write), whole);
    let (origin, count) = (u32::from(input.origin), u32::from(input.count) + 1);
    let piece = give(&ask(form, &path, kind, Some((origin, count))), write);
    match &whole {
        SectionBytes::Bytes(whole) => {
            let start = whole.len().min(origin as usize);
            let end = whole.len().min(start + count as usize);
            assert_eq!(piece, SectionBytes::Bytes(whole[start..end].to_vec()));
            if form == BodyForm::Binary {
                let size = ask(BodyForm::BinarySize, &path, SectionText::Whole, None);
                assert_eq!(give(&size, write), SectionBytes::Size(whole.len() as u64));
            }
        }
        other => assert_eq!(&piece, other),
    }
});
