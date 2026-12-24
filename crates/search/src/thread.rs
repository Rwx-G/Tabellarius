//! The messages a search finds, by Conversation (RFC 5256, THREAD).
//!
//! The Conversations are the stored ones. Every message of those that hold one
//! that was found is a [`Node`], since an answer may lead to a message that was
//! found by way of others that were not. The nodes are linked by their places,
//! and everything that follows links goes from one to the next in a loop: how
//! deep a Conversation is was chosen by who wrote the mail.
//!
//! An identifier is held as a keyed hash of 64 bits, so that a node has one
//! size. Nobody can choose two that have the same, and by chance two of 50,000
//! do once in ten billion answers: a message would then be shown below another
//! one of its Conversation.

use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroU64;

use tabellarius_query::Uid;
use tabellarius_store::{MessageDetails, Snapshot, SnapshotStatement, StoreError};
use tabellarius_types::limits::{SEARCH_INDEX_MEMORY_MAX_BYTES, SEARCH_THREADED_BYTES_PER_MESSAGE};

use crate::evaluation::{Member, place_of};
use crate::sort::sent_or_received;

/// A message of the answer of [`Search::thread`](crate::Search::thread), with
/// the parentheses around it as RFC 5256 writes them. In the order of the
/// answer, the messages are written one after the other:
///
/// ```
/// use std::fmt::Write;
/// use tabellarius_query::Uid;
/// use tabellarius_search::ThreadedMessage;
///
/// fn write(threads: &[ThreadedMessage]) -> String {
///     let mut line = String::from("* THREAD");
///     // After a message that closes nothing comes one below it.
///     let mut is_below = false;
///     for (place, message) in threads.iter().enumerate() {
///         if place == 0 || is_below {
///             line.push(' ');
///         }
///         (0..message.opens).for_each(|_| line.push('('));
///         write!(line, "{}", message.uid).expect("memory");
///         (0..message.closes).for_each(|_| line.push(')'));
///         is_below = message.closes == 0;
///     }
///     line
/// }
///
/// let message = |uid, opens, closes| ThreadedMessage {
///     uid: Uid::new(uid).expect("not zero"),
///     opens,
///     closes,
/// };
/// let threads = [
///     message(2, 1, 1),
///     message(3, 1, 0),
///     message(6, 0, 0),
///     message(4, 1, 0),
///     message(23, 0, 1),
///     message(44, 1, 2),
///     // Two of one Conversation that answer no message that is there.
///     message(5, 2, 1),
///     message(7, 1, 2),
/// ];
/// assert_eq!(write(&threads), "* THREAD (2)(3 6 (4 23)(44))((5)(7))");
/// assert_eq!(write(&[]), "* THREAD");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadedMessage {
    /// The message.
    pub uid: Uid,
    /// The parentheses that open before it.
    pub opens: u8,
    /// Those that close after it.
    pub closes: u32,
}

/// No node.
const NONE: u32 = u32::MAX;

/// A walk along the links has not come here.
const UNSEEN: u32 = 0;
/// The parent of the node is known for good.
const SETTLED: u32 = u32::MAX;

/// A message of a Conversation of the answer.
struct Node {
    id: i64,
    thread: i64,
    /// In seconds.
    sent: i64,
    /// The hash of its own identifier.
    name: Option<NonZeroU64>,
    /// That of the first identifier it answers.
    answers: Option<NonZeroU64>,
    answers_several: bool,
    /// Zero for a message that was not found.
    uid: u32,
    parent: u32,
    /// The walk that came here last.
    walk: u32,
    first_child: u32,
    next_sibling: u32,
}

impl Node {
    fn is_found(&self) -> bool {
        self.uid != 0
    }

    fn date(&self) -> (i64, u32) {
        (self.sent, self.uid)
    }
}

const _: () = {
    // A node, its place among the names or among the messages found, that of
    // its Conversation, and the message in the answer.
    let bytes = size_of::<Node>() + 3 * size_of::<u32>() + size_of::<ThreadedMessage>();
    assert!(
        bytes as u64 <= SEARCH_THREADED_BYTES_PER_MESSAGE,
        "a message takes more memory than is counted for it"
    );
};

/// How much there is to read for the Conversations of some messages.
#[derive(Clone, Copy)]
pub(crate) struct Extent {
    /// The nodes that are held at once at most.
    nodes: usize,
    /// The key of the last message there was: those that come later do not
    /// count.
    last: i64,
}

impl Extent {
    /// That of the Conversations of `found`.
    pub(crate) fn read(snapshot: &Snapshot<'_>, found: &[Member]) -> Result<Self, StoreError> {
        let mut last = 0;
        snapshot.each_key("SELECT coalesce(max(id), 0) FROM messages", [], |id| {
            last = id;
        })?;
        let (mut kept, mut here, mut nodes) = (0, 0, 0);
        let mut current = (0, false);
        each_message(snapshot, last, |thread, id| {
            if thread != current.0 {
                kept += if current.1 { here } else { 0 };
                (here, current) = (0, (thread, false));
            }
            here += 1;
            current.1 |= place_of(found, id).is_some();
            nodes = nodes.max(kept + here);
        })?;
        Ok(Self { nodes, last })
    }

    /// The memory the answer for `found` messages takes at most, or `None`
    /// when that is more than a search may have.
    pub(crate) fn memory(self, found: usize) -> Option<u64> {
        let nodes = (self.nodes as u64).saturating_mul(SEARCH_THREADED_BYTES_PER_MESSAGE);
        let found = (found as u64).saturating_mul(size_of::<Member>() as u64);
        let bytes = nodes.saturating_add(found);
        (bytes <= SEARCH_INDEX_MEMORY_MAX_BYTES).then_some(bytes)
    }
}

/// Gives `take` the thread and the key of each message of the account up to
/// `last`, one thread after the other. The index has both: no row is read.
fn each_message(
    snapshot: &Snapshot<'_>,
    last: i64,
    mut take: impl FnMut(i64, i64),
) -> Result<(), StoreError> {
    let mut messages = snapshot.statement(
        "SELECT thread_id, id FROM messages INDEXED BY messages_by_thread
         WHERE id <= ?1 ORDER BY thread_id",
    )?;
    messages.each_row([last], |row| {
        take(row.get(0)?, row.get(1)?);
        Ok(())
    })
}

/// The messages `found`, whose keys are in ascending order, as they are
/// written. One that was destroyed since is left out.
pub(crate) fn threaded(
    snapshot: &Snapshot<'_>,
    extent: Extent,
    found: &[Member],
) -> Result<Vec<ThreadedMessage>, StoreError> {
    let mut nodes = nodes_of(snapshot, extent, found)?;
    let mut rows = Rows::of(snapshot)?;
    for node in &mut nodes {
        rows.read(node)?;
    }
    link_to_parents(&mut nodes, &mut rows)?;
    settle_unfound(&mut nodes);
    skip_unfound(&mut nodes);
    open_circles(&mut nodes);
    let conversations = link_to_children(&mut nodes);
    Ok(written(&nodes, &conversations))
}

/// The messages of the Conversations of those `found`, their keys in ascending
/// order, which is that of the table.
fn nodes_of(
    snapshot: &Snapshot<'_>,
    extent: Extent,
    found: &[Member],
) -> Result<Vec<Node>, StoreError> {
    let mut nodes: Vec<Node> = Vec::with_capacity(extent.nodes);
    let mut start = 0;
    let drop_unfound = |nodes: &mut Vec<Node>, start: usize| {
        if !nodes[start..].iter().any(Node::is_found) {
            nodes.truncate(start);
        }
    };
    each_message(snapshot, extent.last, |thread, id| {
        if nodes.last().is_some_and(|last| last.thread != thread) {
            drop_unfound(&mut nodes, start);
            start = nodes.len();
        }
        nodes.push(Node {
            id,
            thread,
            sent: 0,
            name: None,
            answers: None,
            answers_several: false,
            uid: place_of(found, id).map_or(0, |place| found[place].uid),
            parent: NONE,
            walk: UNSEEN,
            first_child: NONE,
            next_sibling: NONE,
        });
    })?;
    drop_unfound(&mut nodes, start);
    nodes.sort_unstable_by_key(|node| node.id);
    Ok(nodes)
}

/// Reads what a message says of itself and of those it answers.
struct Rows<'a> {
    statement: SnapshotStatement<'a>,
    hashes: RandomState,
    stored: Vec<u8>,
}

impl<'a> Rows<'a> {
    fn of(snapshot: &'a Snapshot<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            statement: snapshot.statement(
                "SELECT received_at, header_message_id, details FROM messages WHERE id = ?1",
            )?,
            hashes: RandomState::new(),
            stored: Vec::new(),
        })
    }

    fn hash(&self, identifier: &str) -> Option<NonZeroU64> {
        NonZeroU64::new(self.hashes.hash_one(identifier).max(1))
    }

    /// When the message with this key was received, its own identifier, and its
    /// details, whose `In-Reply-To` is left without that identifier.
    fn row(&mut self, id: i64) -> Result<(i64, Option<String>, MessageDetails), StoreError> {
        let (mut received_at, mut name) = (0, None);
        let stored = &mut self.stored;
        self.statement.each_row([id], |row| {
            received_at = row.get(0)?;
            name = row.get(1)?;
            stored.clear();
            stored.extend_from_slice(row.get_ref(2)?.as_blob()?);
            Ok(())
        })?;
        let mut details = MessageDetails::from_stored(stored)?;
        details
            .in_reply_to
            .retain(|answered| Some(answered) != name.as_ref());
        Ok((received_at, name, details))
    }

    fn read(&mut self, node: &mut Node) -> Result<(), StoreError> {
        let (received_at, name, details) = self.row(node.id)?;
        node.sent = sent_or_received(&details, received_at);
        node.name = name.and_then(|name| self.hash(&name));
        let answered = &details.in_reply_to;
        node.answers = answered.first().and_then(|answered| self.hash(answered));
        node.answers_several = answered.len() > 1;
        Ok(())
    }

    /// Every identifier the message with this key answers.
    fn answers(&mut self, id: i64) -> Result<Vec<Option<NonZeroU64>>, StoreError> {
        let (_, _, details) = self.row(id)?;
        let answered = details.in_reply_to.iter();
        Ok(answered.map(|answered| self.hash(answered)).collect())
    }
}

/// Gives each node the message it answers as its parent: the first one its
/// identifiers name. Of several messages with one identifier, as a copy that
/// came back from a list, one that was found is preferred, then the oldest.
///
/// A node has room for one identifier. The few messages that answer several are
/// read again when nothing has the first.
fn link_to_parents(nodes: &mut [Node], rows: &mut Rows<'_>) -> Result<(), StoreError> {
    let mut named: Vec<u32> = Vec::with_capacity(nodes.len());
    named.extend((0..nodes.len() as u32).filter(|place| nodes[*place as usize].name.is_some()));
    let name = |node: &Node| (node.thread, node.name);
    named.sort_unstable_by_key(|place| {
        let node = &nodes[*place as usize];
        (name(node), !node.is_found(), node.id)
    });
    for place in 0..nodes.len() {
        let node = &nodes[place];
        let with = |answered: Option<NonZeroU64>| {
            let answered = (node.thread, Some(answered?));
            let first = named.partition_point(|named| name(&nodes[*named as usize]) < answered);
            let first = *named.get(first)?;
            (name(&nodes[first as usize]) == answered).then_some(first)
        };
        let mut parent = with(node.answers);
        if parent.is_none() && node.answers_several {
            parent = rows.answers(node.id)?.into_iter().find_map(with);
        }
        nodes[place].parent = parent.unwrap_or(NONE);
    }
    Ok(())
}

/// Gives each node that was not found the nearest one that was as its parent,
/// or none when its links lead nowhere or in a circle.
fn settle_unfound(nodes: &mut [Node]) {
    for start in 0..nodes.len() as u32 {
        let walk = start + 1;
        let mut place = start;
        while let Some(node) = nodes.get_mut(place as usize)
            && !node.is_found()
            && node.walk == UNSEEN
        {
            node.walk = walk;
            place = node.parent;
        }
        let nearest = match nodes.get(place as usize) {
            Some(node) if node.is_found() => place,
            Some(node) if node.walk == SETTLED => node.parent,
            _ => NONE,
        };
        let mut place = start;
        while let Some(node) = nodes.get_mut(place as usize)
            && node.walk == walk
        {
            node.walk = SETTLED;
            place = std::mem::replace(&mut node.parent, nearest);
        }
    }
}

/// Puts each node that was found below the nearest one that was, once
/// [`settle_unfound`] says which. One that leads back to itself is below none.
fn skip_unfound(nodes: &mut [Node]) {
    for place in 0..nodes.len() {
        let parent = nodes[place].parent;
        if let Some(answered) = nodes.get(parent as usize)
            && nodes[place].is_found()
        {
            let nearest = if answered.is_found() {
                parent
            } else {
                answered.parent
            };
            nodes[place].parent = if nearest == place as u32 {
                NONE
            } else {
                nearest
            };
        }
    }
}

/// Takes the first message of each circle out from below the one it answers.
fn open_circles(nodes: &mut [Node]) {
    for start in 0..nodes.len() as u32 {
        let walk = start + 1;
        let mut place = start;
        while let Some(node) = nodes.get_mut(place as usize)
            && node.is_found()
            && node.walk == UNSEEN
        {
            node.walk = walk;
            place = node.parent;
        }
        let Some(met) = nodes.get(place as usize).filter(|met| met.walk == walk) else {
            continue;
        };
        let (mut first, mut next) = (place, met.parent);
        while next != place {
            if nodes[next as usize].date() < nodes[first as usize].date() {
                first = next;
            }
            next = nodes[next as usize].parent;
        }
        nodes[first as usize].parent = NONE;
    }
}

/// Links the messages that were found to those below them, in their order, and
/// gives the first message of each Conversation, in the order of these.
fn link_to_children(nodes: &mut [Node]) -> Vec<u32> {
    let mut found: Vec<u32> = Vec::with_capacity(nodes.len());
    found.extend((0..nodes.len() as u32).filter(|place| nodes[*place as usize].is_found()));
    found.sort_unstable_by_key(|place| {
        let node = &nodes[*place as usize];
        (node.thread, node.date())
    });
    let mut conversations = Vec::with_capacity(found.len());
    let mut first = NONE;
    // Each goes before those that were linked, so the last one comes first.
    for (index, &place) in found.iter().enumerate().rev() {
        let Node { parent, thread, .. } = nodes[place as usize];
        let before = match nodes.get_mut(parent as usize) {
            Some(parent) => &mut parent.first_child,
            None => &mut first,
        };
        let next = std::mem::replace(before, place);
        nodes[place as usize].next_sibling = next;
        let is_last = index
            .checked_sub(1)
            .is_none_or(|before| nodes[found[before] as usize].thread != thread);
        if is_last {
            conversations.push(std::mem::replace(&mut first, NONE));
        }
    }
    conversations.sort_unstable_by_key(|first| nodes[*first as usize].date());
    conversations
}

/// The messages as they are written: each before those below it.
///
/// A list, in parentheses, begins at each message at the top, and at each one
/// that is below the same message as another. It ends after all that is below
/// it. Several messages at the top have a list around theirs.
fn written(nodes: &[Node], conversations: &[u32]) -> Vec<ThreadedMessage> {
    let has_sibling = |first: u32| nodes[first as usize].next_sibling != NONE;
    let begins_a_list = |node: &Node| {
        nodes
            .get(node.parent as usize)
            .is_none_or(|parent| has_sibling(parent.first_child))
    };
    let mut written = Vec::with_capacity(nodes.len());
    for &first in conversations {
        let around = u8::from(has_sibling(first));
        let mut opens = around;
        let mut place = first;
        while let Some(node) = nodes.get(place as usize) {
            opens += u8::from(begins_a_list(node));
            let mut closes = 0;
            place = node.first_child;
            let mut last = node;
            while place == NONE {
                // Nothing is left below `last`.
                closes += u32::from(begins_a_list(last));
                place = last.next_sibling;
                if place == NONE {
                    let Some(parent) = nodes.get(last.parent as usize) else {
                        closes += u32::from(around);
                        break;
                    };
                    last = parent;
                }
            }
            if let Some(uid) = Uid::new(node.uid) {
                written.push(ThreadedMessage { uid, opens, closes });
            }
            opens = 0;
        }
    }
    written
}

#[cfg(test)]
mod tests {
    use tabellarius_types::id::AllocatedId;

    use super::*;
    use crate::support::{Site, written_as_text};

    /// A node that was found, whose UID, date and place are the same.
    fn node(place: u32, parent: u32) -> Node {
        Node {
            id: i64::from(place),
            thread: 1,
            sent: i64::from(place),
            name: None,
            answers: None,
            answers_several: false,
            uid: place,
            parent,
            walk: UNSEEN,
            first_child: NONE,
            next_sibling: NONE,
        }
    }

    fn conversation(mut nodes: Vec<Node>) -> Vec<ThreadedMessage> {
        settle_unfound(&mut nodes);
        skip_unfound(&mut nodes);
        open_circles(&mut nodes);
        let conversations = link_to_children(&mut nodes);
        written(&nodes, &conversations)
    }

    /// The message with the UID zero, which stands for one that was not found,
    /// is at the place zero.
    fn nodes(count: u32, parent: impl Fn(u32) -> u32) -> Vec<Node> {
        (0..count).map(|place| node(place, parent(place))).collect()
    }

    #[test]
    fn a_conversation_is_as_deep_as_who_wrote_it_wants() {
        const COUNT: u32 = 500_000;
        // Each answers the one before, the first one nothing that was found.
        let row = conversation(nodes(COUNT, |place| place.wrapping_sub(1)));
        assert_eq!(row.len(), COUNT as usize - 1);
        assert_eq!((row[0].opens, row[0].closes), (1, 0));
        let last = row.last().expect("some");
        assert_eq!((last.uid.get(), last.opens, last.closes), (COUNT - 1, 0, 1));

        // Each odd one has two answers, and the later one of them goes on: a
        // list in a list at each step.
        let nested = conversation(nodes(COUNT, |place| match place {
            0 | 1 => NONE,
            _ if place % 2 == 0 => place - 1,
            _ => place - 2,
        }));
        let opened: u32 = nested.iter().map(|message| u32::from(message.opens)).sum();
        let closed: u32 = nested.iter().map(|message| message.closes).sum();
        assert_eq!((opened, closed), (COUNT - 1, COUNT - 1));
        assert!(nested.last().expect("some").closes > COUNT / 4);

        // A circle of all of them, met from its middle and through one that was
        // not found.
        let circle = conversation(nodes(COUNT, |place| (place + 1) % COUNT));
        assert_eq!(circle.len(), COUNT as usize - 1);
        assert_eq!(circle[0].uid.get(), 1);
        assert_eq!(circle[1].uid.get(), COUNT - 1);
    }

    #[test]
    fn circles_of_messages_that_were_not_found_lead_nowhere() {
        // 0 answers itself; 1 answers 0.
        assert_eq!(written_as_text(&conversation(nodes(2, |_| 0))), "(1)");
        // 3 and 4 were not found and answer one another; 1 answers 3 and 2
        // answers 4.
        let mut circle = nodes(5, |place| [NONE, 3, 4, 4, 3][place as usize]);
        circle[3].uid = 0;
        circle[4].uid = 0;
        assert_eq!(written_as_text(&conversation(circle)), "((1)(2))");
        // 1 answers itself by way of 2, and 3 answers 2.
        let mut circle = nodes(4, |place| [NONE, 2, 1, 2][place as usize]);
        circle[2].uid = 0;
        assert_eq!(written_as_text(&conversation(circle)), "(1 3)");
    }

    /// What happens between the two readings of an answer: a message is
    /// destroyed, and others come.
    #[tokio::test(flavor = "multi_thread")]
    async fn messages_that_come_and_go_meanwhile_take_no_more_memory() {
        let site = Site::open("thread-meanwhile").await;
        let trash = site.role(tabellarius_store::MailboxRole::Trash).await;
        let answer = |id: u32, to: u32| {
            format!(
                "Message-ID: <{id}@example.org>\nIn-Reply-To: <{to}@example.org>\nSubject: a\n\nb\n"
            )
        };
        let mut found = Vec::new();
        for id in 1..=3 {
            let added = site.add(trash, &answer(id, id - 1)).await;
            found.push(Member {
                key: added.id.allocated().get().cast_signed(),
                uid: added.uid,
            });
        }
        let messages = found.clone();
        let read = site
            .store()
            .read_snapshot(site.database(), move |snapshot| {
                Extent::read(snapshot, &messages)
            });
        let extent = read.await.expect("read");
        assert_eq!(extent.nodes, 3);
        // Those that were not found count too.
        let one = [found[1]];
        let read = site
            .store()
            .read_snapshot(site.database(), move |snapshot| {
                Extent::read(snapshot, &one)
            });
        assert_eq!(read.await.expect("read").nodes, 3);
        assert_eq!(
            extent.memory(3),
            Some(3 * (SEARCH_THREADED_BYTES_PER_MESSAGE + size_of::<Member>() as u64))
        );
        assert_eq!(
            Extent {
                nodes: usize::MAX,
                ..extent
            }
            .memory(1),
            None
        );

        site.destroy(vec![2]).await;
        site.add(trash, &answer(4, 3)).await;
        let read = site
            .store()
            .read_snapshot(site.database(), move |snapshot| {
                let nodes = nodes_of(snapshot, extent, &found)?;
                assert_eq!((nodes.len(), nodes.capacity()), (2, 3));
                threaded(snapshot, extent, &found)
            });
        assert_eq!(written_as_text(&read.await.expect("read")), "((1)(3))");
    }
}
