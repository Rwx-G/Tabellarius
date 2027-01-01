//! As much of DER (X.690) as tells the algorithm of a private key and the size
//! of an RSA one: `aws-lc-rs` refuses a short key without its size. Nothing is
//! copied, and the library reads again every key that is kept.

/// The content of the identifier `rsaEncryption` (RFC 8017, appendix A.1).
pub(crate) const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// The content of the identifier `id-Ed25519` (RFC 8410, section 3).
pub(crate) const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const SEQUENCE: u8 = 0x30;

/// The integers of an `RSAPrivateKey` of two primes after its modulus (RFC 8017,
/// appendix A.1.2).
const RSA_PRIVATE_INTEGERS: usize = 7;

/// The content of the element of the type `tag` that `rest` begins with, which
/// is taken from it.
fn element<'a>(rest: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&found, after) = rest.split_first()?;
    let (&first, after) = after.split_first()?;
    let (length, after) = if first < 0x80 {
        (usize::from(first), after)
    } else {
        // Two bytes are enough for the files that are read.
        let (length, after) = after.split_at_checked(usize::from(first & 0x7f))?;
        let length = match *length {
            [one] => usize::from(one),
            [one, two] => usize::from(u16::from_be_bytes([one, two])),
            _ => return None,
        };
        (length, after)
    };
    let (content, after) = after.split_at_checked(length)?;
    *rest = after;
    (found == tag).then_some(content)
}

/// The content of the one element of the type `tag` that `document` is.
fn whole(mut document: &[u8], tag: u8) -> Option<&[u8]> {
    let content = element(&mut document, tag)?;
    document.is_empty().then_some(content)
}

/// The identifier of the algorithm and the key of a `PrivateKeyInfo` (RFC 5208,
/// section 5, and RFC 5958, section 2).
pub(crate) fn private_key_info(document: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut info = whole(document, SEQUENCE)?;
    element(&mut info, INTEGER)?;
    let mut algorithm = element(&mut info, SEQUENCE)?;
    let algorithm = element(&mut algorithm, OBJECT_IDENTIFIER)?;
    Some((algorithm, element(&mut info, OCTET_STRING)?))
}

/// The size of the key an `RSAPrivateKey` is.
pub(crate) fn rsa_private_key_bits(document: &[u8]) -> Option<u32> {
    let mut key = whole(document, SEQUENCE)?;
    let version = element(&mut key, INTEGER)?;
    let modulus = element(&mut key, INTEGER)?;
    for _ in 0..RSA_PRIVATE_INTEGERS {
        element(&mut key, INTEGER)?;
    }
    (version == [0] && key.is_empty())
        .then(|| bits(modulus))
        .flatten()
}

/// The size of the key an `RSAPublicKey` is (RFC 8017, appendix A.1.1).
pub(crate) fn rsa_public_key_bits(document: &[u8]) -> Option<u32> {
    bits(element(&mut whole(document, SEQUENCE)?, INTEGER)?)
}

/// The bits of the positive integer whose content is `integer`.
fn bits(integer: &[u8]) -> Option<u32> {
    if integer.first()? & 0x80 != 0 {
        return None;
    }
    let start = integer.iter().position(|&byte| byte != 0)?;
    let bytes = u32::try_from(integer.len() - start).ok()?;
    Some(8 * bytes - integer[start].leading_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_element_is_read_whole_or_not_at_all() {
        let long = [&[OCTET_STRING, 0x81, 0x80][..], &[7; 0x80]].concat();
        let longer = [&[OCTET_STRING, 0x82, 0x01, 0x00][..], &[7; 0x100]].concat();
        for (bytes, length) in [
            (&[OCTET_STRING, 0][..], 0),
            (&[OCTET_STRING, 1, 7], 1),
            (&long, 0x80),
            (&longer, 0x100),
        ] {
            let with_more = [bytes, &[9]].concat();
            let mut rest = &with_more[..];
            let content = element(&mut rest, OCTET_STRING).expect("whole");
            assert_eq!((content.len(), rest), (length, &[9][..]));
            assert_eq!(whole(bytes, OCTET_STRING), Some(content));
            assert_eq!(whole(&with_more, OCTET_STRING), None, "something follows");
            assert_eq!(whole(bytes, INTEGER), None, "another type");
            for end in 0..bytes.len() {
                assert_eq!(whole(&bytes[..end], OCTET_STRING), None, "cut at {end}");
            }
        }
        // Of no length that is given, and of more bytes than are read.
        for bytes in [
            &[OCTET_STRING, 0x80, 0, 0][..],
            &[OCTET_STRING, 0x83, 0, 0, 1, 7],
        ] {
            assert_eq!(whole(bytes, OCTET_STRING), None);
        }
    }

    #[test]
    fn the_bits_of_an_integer_are_counted_from_its_first_one() {
        for (integer, expected) in [
            (&[1][..], Some(1)),
            (&[0x7f], Some(7)),
            (&[0, 0x80], Some(8)),
            (&[0, 0xff, 0], Some(16)),
            (&[1, 0], Some(9)),
            (&[0], None),
            (&[], None),
            (&[0x80], None),
        ] {
            assert_eq!(bits(integer), expected, "{integer:?}");
        }
    }
}
