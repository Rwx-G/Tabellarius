//! The order of the messages a sort gives (RFC 5256, SORT).
//!
//! Each key is a column with one value a message, whose memory is counted
//! before it is read ([`memory_of`]). The values are read in the order of the
//! table, then the places of the messages are put in order: nothing of a
//! message moves.

use std::borrow::Cow;
use std::cmp::Ordering;

use tabellarius_query::Uid;
use tabellarius_store::{AddressGroup, MessageDetails, Snapshot, StoreError};
use tabellarius_types::address::unquoted;
use tabellarius_types::limits::{
    REFERENCE_LARGEST_MAILBOX_MESSAGES, SEARCH_INDEX_MEMORY_MAX_BYTES, SEARCH_SORT_TEXT_MAX_BYTES,
};

use crate::case::without_case;
use crate::evaluation::{Member, place_of};

/// What messages are sorted by. Texts are compared without their case, by code
/// points, up to [`SEARCH_SORT_TEXT_MAX_BYTES`]; dates to the second, which is
/// what a client is shown of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    /// The date the server received it.
    Arrival,
    /// The local part of the first address of `Cc`, empty when there is none.
    Cc,
    /// The date sent, in UTC, or the date received when there is none that can
    /// be read.
    Date,
    /// The local part of the first address of `From`, empty when there is none.
    From,
    /// The bytes of the message.
    Size,
    /// The subject without what answers and forwards add to it.
    Subject,
    /// The local part of the first address of `To`, empty when there is none.
    To,
}

impl SortKey {
    /// Every key.
    pub const ALL: [Self; 7] = [
        Self::Arrival,
        Self::Cc,
        Self::Date,
        Self::From,
        Self::Size,
        Self::Subject,
        Self::To,
    ];

    const fn is_text(self) -> bool {
        match self {
            Self::Cc | Self::From | Self::Subject | Self::To => true,
            Self::Arrival | Self::Date | Self::Size => false,
        }
    }

    const fn reads_details(self) -> bool {
        match self {
            Self::Cc | Self::Date | Self::From | Self::To => true,
            Self::Arrival | Self::Size | Self::Subject => false,
        }
    }

    const fn bytes_per_message(self) -> u64 {
        if self.is_text() {
            (SEARCH_SORT_TEXT_MAX_BYTES + size_of::<u32>()) as u64
        } else {
            size_of::<i64>() as u64
        }
    }
}

/// One criterion of a sort: the next one decides between the messages it finds
/// equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SortBy {
    /// What is compared.
    pub key: SortKey,
    /// Whether the largest comes first. It holds for this key alone.
    pub is_reversed: bool,
}

/// What a sort holds of a message beside its keys: its numbers, its place and
/// its UID in the answer.
const BYTES_PER_MESSAGE: u64 = (size_of::<Member>() + size_of::<u32>() + size_of::<Uid>()) as u64;

const _: () = {
    let mut bytes = BYTES_PER_MESSAGE;
    let mut key = 0;
    while key < SortKey::ALL.len() {
        bytes += SortKey::ALL[key].bytes_per_message();
        key += 1;
    }
    assert!(
        bytes * REFERENCE_LARGEST_MAILBOX_MESSAGES <= SEARCH_INDEX_MEMORY_MAX_BYTES,
        "a sort of the largest Mailbox of reference by every key is refused"
    );
    assert!(
        SEARCH_INDEX_MEMORY_MAX_BYTES <= u32::MAX as u64,
        "the end of a text does not fit"
    );
};

/// `by` without the keys that come again: messages they are asked about are
/// equal by them. So a list of any length takes the memory of
/// [`SortKey::ALL`] at most.
pub(crate) fn once_each(by: &[SortBy]) -> Vec<SortBy> {
    let mut once: Vec<SortBy> = Vec::new();
    for by in by {
        if once.iter().all(|before| before.key != by.key) {
            once.push(*by);
        }
    }
    once
}

/// The memory a sort of so many `messages` takes at most, or `None` when that
/// is more than a search may have.
pub(crate) fn memory_of(messages: usize, by: &[SortBy]) -> Option<u64> {
    let keys: u64 = by.iter().map(|by| by.key.bytes_per_message()).sum();
    let bytes = (messages as u64).saturating_mul(BYTES_PER_MESSAGE + keys);
    (bytes <= SEARCH_INDEX_MEMORY_MAX_BYTES).then_some(bytes)
}

/// The values of one key, in the order of the messages.
enum Column {
    Numbers(Vec<i64>),
    /// The texts in a row, and where each ends. The memory is asked for at
    /// once and the system gives what is written of it.
    Texts {
        bytes: Vec<u8>,
        ends: Vec<u32>,
    },
}

impl Column {
    fn of(key: SortKey, messages: usize) -> Self {
        if key.is_text() {
            Self::Texts {
                bytes: Vec::with_capacity(messages * SEARCH_SORT_TEXT_MAX_BYTES),
                ends: Vec::with_capacity(messages),
            }
        } else {
            Self::Numbers(Vec::with_capacity(messages))
        }
    }

    fn push(&mut self, key: SortKey, row: &Row) {
        match self {
            Self::Numbers(numbers) => numbers.push(match key {
                SortKey::Size => row.size,
                SortKey::Date => sent_or_received(&row.details, row.received_at),
                _ => seconds(row.received_at),
            }),
            Self::Texts { bytes, ends } => {
                let details = &row.details;
                let text = match key {
                    SortKey::Cc => first_local_part(&details.cc),
                    SortKey::From => first_local_part(&details.from),
                    SortKey::To => first_local_part(&details.to),
                    _ => Cow::Borrowed(row.base_subject.as_str()),
                };
                push_folded(bytes, &text);
                ends.push(bytes.len() as u32);
            }
        }
    }

    fn compare(&self, one: usize, other: usize) -> Ordering {
        match self {
            Self::Numbers(numbers) => numbers[one].cmp(&numbers[other]),
            Self::Texts { bytes, ends } => {
                let text = |place: usize| {
                    let start = place.checked_sub(1).map_or(0, |before| ends[before]);
                    &bytes[start as usize..ends[place] as usize]
                };
                // The bytes of UTF-8 are in the order of the code points.
                text(one).cmp(text(other))
            }
        }
    }
}

/// Adds the start of `text` that is compared. Each character is folded by
/// itself, so what follows it does not change it.
fn push_folded(bytes: &mut Vec<u8>, text: &str) {
    let most = bytes.len() + SEARCH_SORT_TEXT_MAX_BYTES;
    for character in text.chars().flat_map(without_case) {
        if bytes.len() + character.len_utf8() > most {
            return;
        }
        bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
    }
}

/// The local part of the first address, as its holder writes it: the quotes an
/// envelope may put around it say nothing.
fn first_local_part(groups: &[AddressGroup]) -> Cow<'_, str> {
    let first = groups
        .iter()
        .flat_map(|group| &group.members)
        .find_map(|member| member.address.as_deref());
    first.map_or(Cow::Borrowed(""), |address| {
        unquoted(address.rsplit_once('@').map_or(address, |(local, _)| local))
    })
}

fn seconds(unix_ms: i64) -> i64 {
    unix_ms.div_euclid(1_000)
}

/// The date a message was sent, or the date it was received when it has none
/// that can be read, in seconds.
pub(crate) fn sent_or_received(details: &MessageDetails, received_at_unix_ms: i64) -> i64 {
    let received = || seconds(received_at_unix_ms);
    details.sent.map_or_else(received, |sent| sent.unix_seconds)
}

/// What is read of a message for its keys.
#[derive(Default)]
struct Row {
    received_at: i64,
    size: i64,
    base_subject: String,
    details: MessageDetails,
}

/// The UIDs of `messages` in the order of the keys `by`, each of which is
/// there once, then in the order of the Mailbox. A message that was destroyed
/// since it was found is left out.
pub(crate) fn sorted(
    snapshot: &Snapshot<'_>,
    mailbox: i64,
    messages: &[Member],
    by: &[SortBy],
) -> Result<Vec<Uid>, StoreError> {
    let mut columns: Vec<Column> = by
        .iter()
        .map(|by| Column::of(by.key, messages.len()))
        .collect();
    let mut places: Vec<u32> = Vec::with_capacity(messages.len());
    match (by, &mut columns[..]) {
        ([], _) => places.extend(0..messages.len() as u32),
        ([by], [Column::Numbers(arrivals)]) if by.key == SortKey::Arrival => {
            read_arrivals(snapshot, mailbox, messages, arrivals, &mut places)?;
        }
        _ => read_rows(snapshot, messages, by, &mut columns, &mut places)?,
    }
    places.sort_unstable_by(|&one, &other| {
        let (one, other) = (one as usize, other as usize);
        by.iter()
            .zip(&columns)
            .map(|(by, column)| {
                let order = column.compare(one, other);
                if by.is_reversed {
                    order.reverse()
                } else {
                    order
                }
            })
            .find(|order| order.is_ne())
            .unwrap_or_else(|| messages[one].uid.cmp(&messages[other].uid))
    });
    let uid = |place: &u32| Uid::new(messages[*place as usize].uid);
    let mut uids = Vec::with_capacity(places.len());
    uids.extend(places.iter().filter_map(uid));
    Ok(uids)
}

/// The dates received, from the index that has them: no row is read. A message
/// that left the Mailbox gets no place.
fn read_arrivals(
    snapshot: &Snapshot<'_>,
    mailbox: i64,
    messages: &[Member],
    arrivals: &mut Vec<i64>,
    places: &mut Vec<u32>,
) -> Result<(), StoreError> {
    arrivals.resize(messages.len(), 0);
    let mut members = snapshot.statement(
        "SELECT message_id, received_at FROM memberships INDEXED BY memberships_by_date
         WHERE mailbox_id = ?1",
    )?;
    members.each_row([mailbox], |row| {
        if let Some(place) = place_of(messages, row.get(0)?) {
            arrivals[place] = seconds(row.get(1)?);
            places.push(place as u32);
        }
        Ok(())
    })
}

/// The values of every column, from the row of each message in the order of the
/// table. One that is gone gets no place.
fn read_rows(
    snapshot: &Snapshot<'_>,
    messages: &[Member],
    by: &[SortBy],
    columns: &mut [Column],
    places: &mut Vec<u32>,
) -> Result<(), StoreError> {
    let reads_details = by.iter().any(|by| by.key.reads_details());
    let mut rows = snapshot.statement(if reads_details {
        "SELECT received_at, size, base_subject, details FROM messages WHERE id = ?1"
    } else {
        "SELECT received_at, size, base_subject FROM messages WHERE id = ?1"
    })?;
    let mut stored: Vec<u8> = Vec::new();
    let mut read = Row::default();
    for (place, member) in messages.iter().enumerate() {
        rows.each_row([member.key], |row| {
            read.received_at = row.get(0)?;
            read.size = row.get(1)?;
            read.base_subject.clear();
            read.base_subject.push_str(row.get_ref(2)?.as_str()?);
            if reads_details {
                stored.clear();
                stored.extend_from_slice(row.get_ref(3)?.as_blob()?);
            }
            places.push(place as u32);
            Ok(())
        })?;
        if reads_details && places.last() == Some(&(place as u32)) {
            read.details = MessageDetails::from_stored(&stored)?;
        }
        for (by, column) in by.iter().zip(columns.iter_mut()) {
            column.push(by.key, &read);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tabellarius_types::id::AllocatedId;

    use super::*;
    use crate::support::Site;

    fn by(key: SortKey) -> SortBy {
        SortBy {
            key,
            is_reversed: false,
        }
    }

    #[test]
    fn a_text_is_cut_between_two_characters_once_it_is_folded() {
        // Each takes one byte more in lower case.
        let longer = "\u{23a}".repeat(SEARCH_SORT_TEXT_MAX_BYTES);
        let mut bytes = b"before".to_vec();
        push_folded(&mut bytes, &longer);
        let text = std::str::from_utf8(&bytes).expect("whole characters");
        let count = SEARCH_SORT_TEXT_MAX_BYTES / '\u{2c65}'.len_utf8();
        assert_eq!(text, format!("before{}", "\u{2c65}".repeat(count)));
        for text in ["", "\u{c9}T\u{c9}"] {
            let mut bytes = Vec::new();
            push_folded(&mut bytes, text);
            assert_eq!(bytes, text.to_lowercase().as_bytes());
        }
    }

    #[test]
    fn a_key_that_comes_again_takes_no_memory_and_too_many_messages_are_refused() {
        let every: Vec<SortBy> = SortKey::ALL.map(by).into();
        let twice = [&every[..], &every[..]].concat();
        assert_eq!(once_each(&twice), every);
        let reversed = SortBy {
            is_reversed: true,
            ..by(SortKey::Date)
        };
        assert_eq!(once_each(&[reversed, by(SortKey::Date)]), [reversed]);

        assert_eq!(memory_of(0, &every), Some(0));
        let one = memory_of(1, &every).expect("little");
        let most = (SEARCH_INDEX_MEMORY_MAX_BYTES / one) as usize;
        assert!(memory_of(most, &every).is_some());
        assert_eq!(memory_of(most + 1, &every), None);
        assert_eq!(memory_of(usize::MAX, &[]), None);
    }

    /// One destroyed after it was found, whose key names nothing any more.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_message_that_is_gone_is_left_out() {
        let site = Site::open("sort-gone").await;
        let inbox = site.inbox().await;
        let mut found = Vec::new();
        for subject in ["c", "b", "a"] {
            let added = site.add(inbox, &format!("Subject: {subject}\n\nx\n")).await;
            found.push(Member {
                key: added.id.allocated().get().cast_signed(),
                uid: added.uid,
            });
        }
        found.insert(
            2,
            Member {
                key: found[1].key + 1_000,
                uid: 9,
            },
        );
        found[3].key += 2_000;
        for (key, expected) in [
            (SortKey::Subject, vec![2, 1]),
            (SortKey::From, vec![1, 2]),
            (SortKey::Arrival, vec![1, 2]),
        ] {
            let messages = found.clone();
            let mailbox = inbox.allocated().get().cast_signed();
            let read = site
                .store()
                .read_snapshot(site.database(), move |snapshot| {
                    sorted(snapshot, mailbox, &messages, &[by(key)])
                });
            let uids: Vec<u32> = read
                .await
                .expect("read")
                .iter()
                .map(|uid| uid.get())
                .collect();
            assert_eq!(uids, expected, "{key:?}");
        }
    }
}
