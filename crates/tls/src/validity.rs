//! From when to when a certificate is valid, read from its DER form
//! (RFC 5280, section 4.1).
//!
//! rustls reads the dates only while it verifies a chain, so the few bytes
//! that lead to them are walked here, after rustls read the certificate.

use tabellarius_types::clock::milliseconds;
use tabellarius_types::limits::CERTIFICATE_CLOCK_TOLERANCE;

const INTEGER: u8 = 0x02;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
/// The version of a certificate, which one of version 1 leaves out.
const VERSION: u8 = 0xa0;

const DAY_SECONDS: i64 = 24 * 60 * 60;

/// From when to when a certificate is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    /// Its first moment, UTC Unix milliseconds.
    pub not_before_unix_ms: i64,
    /// Its last moment, UTC Unix milliseconds.
    pub not_after_unix_ms: i64,
}

impl Validity {
    /// How long the certificate is valid, in milliseconds.
    pub fn lifetime_ms(&self) -> i64 {
        self.not_after_unix_ms
            .saturating_sub(self.not_before_unix_ms)
            .max(0)
    }

    /// Whether the certificate is over at `now_unix_ms`.
    pub fn is_over(&self, now_unix_ms: i64) -> bool {
        self.not_after_unix_ms < now_unix_ms
    }

    /// From when on the certificate is of use, UTC Unix milliseconds: the
    /// clock of its issuer may be ahead by [`CERTIFICATE_CLOCK_TOLERANCE`].
    pub fn begins_at_unix_ms(&self) -> i64 {
        let tolerance = milliseconds(CERTIFICATE_CLOCK_TOLERANCE);
        self.not_before_unix_ms.saturating_sub(tolerance)
    }

    /// Whether the certificate is of use at `now_unix_ms`, or was before.
    pub fn has_begun(&self, now_unix_ms: i64) -> bool {
        self.begins_at_unix_ms() <= now_unix_ms
    }

    /// The validity of the certificate `der`; nothing when it has none that
    /// can be read.
    pub(crate) fn read(der: &[u8]) -> Option<Self> {
        let (certificate, _) = element(der, SEQUENCE)?;
        let (mut fields, _) = element(certificate, SEQUENCE)?;
        if let Some((_, after)) = element(fields, VERSION) {
            fields = after;
        }
        // The serial number, the algorithm of the signature and the issuer.
        for tag in [INTEGER, SEQUENCE, SEQUENCE] {
            (_, fields) = element(fields, tag)?;
        }
        let (validity, _) = element(fields, SEQUENCE)?;
        let (not_before_unix_ms, after) = time(validity)?;
        let (not_after_unix_ms, _) = time(after)?;
        Some(Self {
            not_before_unix_ms,
            not_after_unix_ms,
        })
    }
}

/// The content of the element of type `tag` at the start of `der`, and what
/// follows it.
fn element(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&[found, first], rest) = der.split_first_chunk()?;
    if found != tag {
        return None;
    }
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        // The length takes as many bytes as this says; a chain is bounded
        // well below what three of them count.
        0x81..=0x83 => {
            let (length, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let length = length
                .iter()
                .fold(0, |length, byte| length << 8 | usize::from(*byte));
            (length, rest)
        }
        _ => return None,
    };
    rest.split_at_checked(length)
}

/// The time at the start of `der`, in UTC Unix milliseconds, and what follows
/// it.
fn time(der: &[u8]) -> Option<(i64, &[u8])> {
    let (year, text, rest) = if let Some((text, rest)) = element(der, UTC_TIME) {
        let (year, text) = text.split_at_checked(2)?;
        let year = number(year)?;
        // RFC 5280, section 4.1.2.5.1.
        (year + if year < 50 { 2000 } else { 1900 }, text, rest)
    } else {
        let (text, rest) = element(der, GENERALIZED_TIME)?;
        let (year, text) = text.split_at_checked(4)?;
        (number(year)?, text, rest)
    };
    let text = text.strip_suffix(b"Z").filter(|text| text.len() == 10)?;
    let mut fields = text.chunks(2).map(number);
    let mut field = |allowed: std::ops::RangeInclusive<i64>| {
        fields
            .next()
            .flatten()
            .filter(|value| allowed.contains(value))
    };
    let (month, day) = (field(1..=12)?, field(1..=31)?);
    let (hour, minute, second) = (field(0..=23)?, field(0..=59)?, field(0..=60)?);
    // Days from a year that starts in March, so that a leap day ends it.
    let (year, month) = if month < 3 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let leap_days = year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    let days = 365 * year + leap_days + (153 * month + 2) / 5 + day - 1 - 719_468;
    let seconds = days * DAY_SECONDS + hour * 3600 + minute * 60 + second;
    Some((seconds * 1000, rest))
}

/// The number the digits `text` write.
fn number(text: &[u8]) -> Option<i64> {
    text.iter().try_fold(0, |number, byte| {
        let digit = byte.is_ascii_digit().then(|| i64::from(byte - b'0'))?;
        Some(10 * number + digit)
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, date_time_ymd};

    use super::*;

    fn of(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut element = vec![tag, u8::try_from(content.len()).expect("short")];
        element.extend_from_slice(content);
        element
    }

    #[test]
    fn the_dates_of_a_certificate_are_read() {
        // Both forms: a date from 2050 on is written with four digits of the
        // year.
        for (from, to) in [
            ((2026, 12, 6), (2027, 3, 6)),
            ((1999, 2, 28), (2056, 2, 29)),
        ] {
            let mut params =
                CertificateParams::new(["mail.example.com".to_owned()]).expect("a name");
            params.not_before = date_time_ymd(from.0, from.1, from.2);
            params.not_after = date_time_ymd(to.0, to.1, to.2);
            let expected = Validity {
                not_before_unix_ms: params.not_before.unix_timestamp() * 1000,
                not_after_unix_ms: params.not_after.unix_timestamp() * 1000,
            };
            let key = KeyPair::generate().expect("generated");
            let certificate = params.self_signed(&key).expect("signed");
            assert_eq!(Validity::read(certificate.der()), Some(expected));
            for end in 0..certificate.der().len() {
                assert_eq!(Validity::read(&certificate.der()[..end]), None, "{end}");
            }
        }
    }

    #[test]
    fn a_time_is_read_in_the_forms_of_a_certificate_alone() {
        let read = |tag, text: &str| time(&of(tag, text.as_bytes())).map(|(at, _)| at);
        assert_eq!(read(UTC_TIME, "700101000000Z"), Some(0));
        assert_eq!(read(UTC_TIME, "491231235959Z"), Some(2_524_607_999_000));
        assert_eq!(
            read(GENERALIZED_TIME, "20500101000000Z"),
            Some(2_524_608_000_000)
        );
        for (tag, text) in [
            (UTC_TIME, ""),
            (UTC_TIME, "7001010000Z"),
            (UTC_TIME, "700101000000"),
            (UTC_TIME, "700101000000+0100"),
            (UTC_TIME, "701301000000Z"),
            (UTC_TIME, "700100000000Z"),
            (UTC_TIME, "700101240000Z"),
            (UTC_TIME, "7001010000-1Z"),
            (GENERALIZED_TIME, "20500101000000.5Z"),
            (INTEGER, "700101000000Z"),
        ] {
            assert_eq!(read(tag, text), None, "{text}");
        }
    }

    #[test]
    fn a_length_past_the_end_or_of_another_form_is_refused() {
        assert_eq!(element(&[SEQUENCE, 1], SEQUENCE), None);
        assert_eq!(element(&[SEQUENCE, 0x80, 0, 0], SEQUENCE), None);
        assert_eq!(element(&[SEQUENCE, 0x81], SEQUENCE), None);
        assert_eq!(element(&[SEQUENCE, 0x84, 0, 0, 0, 0], SEQUENCE), None);
        assert_eq!(element(&[SEQUENCE, 0x83, 255, 255, 255], SEQUENCE), None);
        assert_eq!(
            element(&[SEQUENCE, 0x81, 1, 7, 8], SEQUENCE),
            Some((&[7][..], &[8][..]))
        );
    }
}
