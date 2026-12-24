//! Reads the tokens of a command the receiver gave whole.

use imap_types::utils::indicators::{is_astring_char, is_atom_char, is_list_char};
use tabellarius_store::FlagAction;
use tabellarius_types::limits::IMAP_TAG_MAX_BYTES;
use zeroize::Zeroizing;

use crate::number_set::{End, NumberSet, TooManyRanges};

/// What is left to read of a command. Each method takes one token, or nothing
/// at all when another one comes.
#[derive(Clone, Copy)]
pub(crate) struct Scanner<'a>(&'a [u8]);

/// The start of a command: what the server answers to, and what it is asked.
pub(crate) struct Head<'a> {
    pub(crate) tag: &'a str,
    /// In the case the peer wrote it in.
    pub(crate) name: &'a str,
    /// What follows the name.
    pub(crate) arguments: Scanner<'a>,
}

impl Head<'_> {
    pub(crate) fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Whether the command names messages by their numbers, or is answered
    /// with these: they are to stay the same up to its end, however it ends
    /// (RFC 3501, section 7.4.1).
    pub(crate) fn counts_messages(&self) -> bool {
        ["FETCH", "SEARCH", "SORT", "STORE", "THREAD"]
            .iter()
            .any(|name| self.is(name))
    }
}

impl<'a> Scanner<'a> {
    pub(crate) fn new(command: &'a [u8]) -> Self {
        Self(command)
    }

    /// The tag and the name of a command, be it whole or not. A command
    /// without a name has an empty one, and one whose tag is longer than
    /// [`IMAP_TAG_MAX_BYTES`] is no command.
    pub(crate) fn head(mut self) -> Option<Head<'a>> {
        let tag = self.word(|byte| is_astring_char(byte) && byte != b'+')?;
        if tag.len() > IMAP_TAG_MAX_BYTES {
            return None;
        }
        self.byte(b' ')?;
        let name = self.word(is_atom_char).unwrap_or_default();
        Some(Head {
            tag,
            name,
            arguments: self,
        })
    }

    pub(crate) fn space(&mut self) -> Option<()> {
        self.byte(b' ')
    }

    /// The end of the command.
    pub(crate) fn end(&self) -> Option<()> {
        (self.0 == b"\r\n").then_some(())
    }

    pub(crate) fn atom(&mut self) -> Option<&'a str> {
        self.word(is_atom_char)
    }

    /// Everything up to the end of the line, which is that of the command.
    pub(crate) fn rest(self) -> Option<&'a [u8]> {
        self.0.strip_suffix(b"\r\n")
    }

    /// The content of an `astring` of RFC 3501: an atom, a quoted string or a
    /// literal. A quoted string may hold bytes past ASCII, which nobody looked
    /// at: a password in another charset is a wrong one, and no mistake of the
    /// command.
    pub(crate) fn astring(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        match self.0.first()? {
            b'"' => self.quoted(),
            b'{' => self.literal().map(|content| content.to_vec().into()),
            _ => self
                .word(is_astring_char)
                .map(|atom| atom.as_bytes().to_vec().into()),
        }
    }

    /// The same for what is no secret. A quoted string is in UTF-8 (RFC 9051,
    /// section 9, and RFC 9755, section 3).
    pub(crate) fn astring_bytes(&mut self) -> Option<Vec<u8>> {
        let is_quoted = self.0.first() == Some(&b'"');
        let content = std::mem::take(&mut *self.astring()?);
        (!is_quoted || std::str::from_utf8(&content).is_ok()).then_some(content)
    }

    /// The content of a `list-mailbox`: an `astring` where a wildcard needs no
    /// quotes.
    pub(crate) fn list_mailbox(&mut self) -> Option<Vec<u8>> {
        match self.0.first()? {
            b'"' | b'{' => self.astring_bytes(),
            _ => self.word(is_list_char).map(|text| text.as_bytes().to_vec()),
        }
    }

    /// The name of an attribute, which a backslash starts.
    pub(crate) fn attribute(&mut self) -> Option<&'a str> {
        self.byte(b'\\')?;
        self.atom()
    }

    /// A flag, with its backslash if it has one.
    pub(crate) fn flag(&mut self) -> Option<&'a str> {
        let all = self.0;
        let backslash = usize::from(self.byte(b'\\').is_some());
        let length = self.atom()?.len();
        std::str::from_utf8(&all[..backslash + length]).ok()
    }

    /// `FLAGS`, with a sign and `.SILENT` or without: what becomes of the
    /// flags, and whether the client does not want to hear of it.
    pub(crate) fn flag_action(&mut self) -> Option<(FlagAction, bool)> {
        let action = if self.byte(b'+').is_some() {
            FlagAction::Add
        } else if self.byte(b'-').is_some() {
            FlagAction::Remove
        } else {
            FlagAction::Replace
        };
        let name = self.item_name()?;
        let is_silent = name.eq_ignore_ascii_case("FLAGS.SILENT");
        (is_silent || name.eq_ignore_ascii_case("FLAGS")).then_some((action, is_silent))
    }

    /// A `date` of a search, in quotes or not: its day, its month and its year,
    /// be there such a day or not.
    pub(crate) fn date(&mut self) -> Option<(u8, u8, u16)> {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let is_quoted = self.byte(b'"').is_some();
        let mut parts = self.atom()?.split('-');
        let number = |lengths: std::ops::RangeInclusive<usize>, part: &str| {
            let is_number = part.bytes().all(|byte| byte.is_ascii_digit());
            let is_taken = is_number && lengths.contains(&part.len());
            part.parse::<u16>().ok().filter(|_| is_taken)
        };
        let day = number(1..=2, parts.next()?)?;
        let month = parts.next()?;
        let mut months = MONTHS.iter();
        let month = months.position(|name| name.eq_ignore_ascii_case(month))?;
        let year = number(4..=4, parts.next()?)?;
        if parts.next().is_some() || is_quoted && self.byte(b'"').is_none() {
            return None;
        }
        Some((u8::try_from(day).ok()?, u8::try_from(month + 1).ok()?, year))
    }

    /// Whether a set of messages comes next.
    pub(crate) fn is_at_number_set(&self) -> bool {
        let first = self.0.first();
        first.is_some_and(|byte| byte.is_ascii_digit() || matches!(byte, b'*' | b'$'))
    }

    /// A date in quotes, with them.
    pub(crate) fn quoted_date(&mut self) -> Option<&'a [u8]> {
        let content = self.0.strip_prefix(b"\"")?;
        let length = content.iter().position(|&byte| byte == b'"')?;
        let (date, rest) = self.0.split_at(length + 2);
        self.0 = rest;
        Some(date)
    }

    /// Whether all that is left announces a literal.
    pub(crate) fn is_at_announcement(&self) -> bool {
        let mut rest = *self;
        let is_announced =
            rest.byte(b'{').is_some() && rest.word(|byte| byte.is_ascii_digit()).is_some();
        let _ = rest.byte(b'+');
        is_announced && rest.0 == b"}\r\n"
    }

    /// The same for one that may hold any byte (RFC 3516).
    pub(crate) fn is_at_binary_announcement(&self) -> bool {
        let mut rest = *self;
        rest.byte(b'~').is_some() && rest.is_at_announcement()
    }

    pub(crate) fn open(&mut self) -> Option<()> {
        self.byte(b'(')
    }

    pub(crate) fn close(&mut self) -> Option<()> {
        self.byte(b')')
    }

    pub(crate) fn is_at_list(&self) -> bool {
        self.0.first() == Some(&b'(')
    }

    /// The name of an item of `FETCH`, or what a section says before a list:
    /// letters, digits and dots.
    pub(crate) fn item_name(&mut self) -> Option<&'a str> {
        self.word(|byte| byte.is_ascii_alphanumeric() || byte == b'.')
    }

    pub(crate) fn is_at_section(&self) -> bool {
        self.0.first() == Some(&b'[')
    }

    pub(crate) fn open_section(&mut self) -> Option<()> {
        self.byte(b'[')
    }

    pub(crate) fn close_section(&mut self) -> Option<()> {
        self.byte(b']')
    }

    fn number(&mut self) -> Option<u32> {
        self.word(|byte| byte.is_ascii_digit())?.parse().ok()
    }

    pub(crate) fn long_number(&mut self) -> Option<u64> {
        self.word(|byte| byte.is_ascii_digit())?.parse().ok()
    }

    pub(crate) fn number_but_zero(&mut self) -> Option<u32> {
        self.number().filter(|number| *number > 0)
    }

    /// A MODSEQ some message may have. It may be above any there is.
    pub(crate) fn modseq(&mut self) -> Option<u64> {
        self.long_number().filter(|number| *number > 0)
    }

    /// A set where `*` is not allowed (`known-uids` of RFC 7162), nor `$`: it
    /// stands for nothing where a Mailbox is selected, and the client would be
    /// told that nothing left.
    pub(crate) fn known_set(&mut self) -> Option<Result<NumberSet, TooManyRanges>> {
        let depends = |set: &NumberSet| set.has_star() || set.names_saved();
        self.number_set()
            .filter(|set| !set.as_ref().is_ok_and(depends))
    }

    /// `"/flags/<flag>"`, the name of what a MODSEQ is that of (`entry-name` of
    /// RFC 7162).
    pub(crate) fn entry_name(&mut self) -> Option<()> {
        const START: &[u8] = b"\"/flags/";
        let (start, rest) = self.0.split_at_checked(START.len())?;
        if !start.eq_ignore_ascii_case(START) {
            return None;
        }
        self.0 = rest;
        // The backslash of a flag of the system, escaped as in any string.
        if self.byte(b'\\').is_some() {
            self.byte(b'\\')?;
        }
        self.atom()?;
        self.byte(b'"')
    }

    /// The same as its ranges, up to the first that does not go up from the one
    /// before: a client has to send them in order. So they take no more than
    /// the numbers they are written in.
    pub(crate) fn ascending_ranges(&mut self) -> Option<Vec<(u32, u32)>> {
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut is_ascending = true;
        loop {
            let first = self.number_but_zero()?;
            let last = match self.byte(b':') {
                Some(()) => self.number_but_zero()?,
                None => first,
            };
            is_ascending &= first <= last && ranges.last().is_none_or(|before| before.1 < first);
            if is_ascending {
                ranges.push((first, last));
            }
            if self.byte(b',').is_none() {
                return Some(ranges);
            }
        }
    }

    /// `<origin.count>`, which may not be there.
    pub(crate) fn partial(&mut self) -> Option<Option<(u32, u32)>> {
        if self.byte(b'<').is_none() {
            return Some(None);
        }
        let origin = self.number()?;
        self.byte(b'.')?;
        let count = self.number_but_zero()?;
        self.byte(b'>')?;
        Some(Some((origin, count)))
    }

    /// A `sequence-set`, or that it has too many ranges: it is read to its end
    /// all the same.
    pub(crate) fn number_set(&mut self) -> Option<Result<NumberSet, TooManyRanges>> {
        let mut set = NumberSet::default();
        let mut is_taken = Ok(());
        loop {
            // Nothing follows it, says the grammar of RFC 5182.
            if self.byte(b'$').is_some() {
                set.add_saved();
                break;
            }
            let first = self.end_of_range()?;
            let last = match self.byte(b':') {
                Some(()) => self.end_of_range()?,
                None => first,
            };
            is_taken = is_taken.and_then(|()| set.add(first, last));
            if self.byte(b',').is_none() {
                break;
            }
        }
        Some(is_taken.and_then(|()| set.finish()).map(|()| set))
    }

    fn end_of_range(&mut self) -> Option<End> {
        match self.byte(b'*') {
            Some(()) => Some(None),
            None => self.number_but_zero().map(Some),
        }
    }

    /// Values in parentheses, with a space between two, each of which `read`
    /// takes. Gives how many there are.
    pub(crate) fn list(&mut self, mut read: impl FnMut(&mut Self) -> Option<()>) -> Option<usize> {
        self.open()?;
        if self.close().is_some() {
            return Some(0);
        }
        let mut count = 0;
        loop {
            read(self)?;
            count += 1;
            if self.close().is_some() {
                return Some(count);
            }
            self.space()?;
        }
    }

    /// Whether more than `limit` values follow, atoms or strings, on one level
    /// of parentheses or none. Nothing is copied: this comes before what makes
    /// something of each.
    pub(crate) fn has_more_values_than(mut self, limit: usize) -> bool {
        let mut values = 0;
        while values <= limit {
            let read = match self.0.first() {
                Some(b' ' | b'(') => {
                    self.0 = &self.0[1..];
                    continue;
                }
                Some(b'"') => self.skip_quoted(),
                Some(b'{') => self.literal().map(|_| ()),
                _ => self.atom().map(|_| ()),
            };
            if read.is_none() {
                return false;
            }
            values += 1;
        }
        true
    }

    fn skip_quoted(&mut self) -> Option<()> {
        let mut bytes = self.0.strip_prefix(b"\"")?.iter();
        loop {
            match bytes.next()? {
                b'"' => break,
                b'\\' => drop(bytes.next()?),
                _ => {}
            }
        }
        self.0 = bytes.as_slice();
        Some(())
    }

    fn quoted(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let mut bytes = self.0.strip_prefix(b"\"")?.iter();
        // Not longer, so that it never grows and leaves its bytes behind.
        let mut content = Zeroizing::new(Vec::with_capacity(bytes.len()));
        loop {
            match bytes.next()? {
                b'"' => break,
                b'\\' => match bytes.next()? {
                    &escaped @ (b'"' | b'\\') => content.push(escaped),
                    _ => return None,
                },
                b'\0' | b'\r' | b'\n' => return None,
                &byte => content.push(byte),
            }
        }
        self.0 = bytes.as_slice();
        Some(content)
    }

    fn literal(&mut self) -> Option<&'a [u8]> {
        let mut scanner = Self(self.0.strip_prefix(b"{")?);
        let length = scanner.word(|byte| byte.is_ascii_digit())?.parse().ok()?;
        // Whether the peer waited changes nothing any more.
        let _ = scanner.byte(b'+');
        let content = scanner.0.strip_prefix(b"}\r\n")?;
        let (content, rest) = content.split_at_checked(length)?;
        if content.contains(&b'\0') {
            return None;
        }
        self.0 = rest;
        Some(content)
    }

    fn byte(&mut self, expected: u8) -> Option<()> {
        self.0 = self.0.strip_prefix(&[expected])?;
        Some(())
    }

    /// One byte at least of those that are `allowed`, which are all ASCII.
    fn word(&mut self, allowed: impl Fn(u8) -> bool) -> Option<&'a str> {
        let length = self.0.iter().take_while(|&&byte| allowed(byte)).count();
        let (word, rest) = self.0.split_at(length);
        let word = std::str::from_utf8(word)
            .ok()
            .filter(|word| !word.is_empty())?;
        self.0 = rest;
        Some(word)
    }
}
