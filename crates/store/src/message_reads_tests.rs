//! The reads that give a message to a client.

use std::future::ready;

use tabellarius_types::actor::Origin;

use crate::mail_test_support::{AT, Site, account, run};
use tabellarius_types::limits::STORE_READ_POOL_CONNECTIONS;

use crate::{MailboxOp, MailboxRole, MessageRow, StoreError};

/// The bytes of `row` from `position`, chunk after chunk.
async fn bytes_from(site: &Site, row: &MessageRow, position: u64) -> Result<Vec<u8>, StoreError> {
    let read = site
        .store()
        .look_at_bytes(account(), row, ready(()), move |bytes, ()| {
            let (mut position, mut read) = (position, Vec::new());
            loop {
                let piece = bytes.at(position)?;
                if piece.is_empty() {
                    return Ok(read);
                }
                position += piece.len() as u64;
                read.extend_from_slice(piece);
            }
        });
    read.await
}

#[test]
fn rows_come_in_the_order_asked_for_without_those_that_are_not_there() {
    run(async {
        let site = Site::open("rows").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        for (fill, keywords) in [(b'a', &["$seen", "work"][..]), (b'b', &[]), (b'c', &[])] {
            site.append(AT, inbox, fill, keywords).await;
        }
        let asked = vec![3, 9, 1, 2];
        let rows = site.store().message_rows(account(), inbox, asked);
        let rows = rows.await.expect("read").rows;
        let uids: Vec<u32> = rows.iter().map(|row| row.flags.uid).collect();
        assert_eq!(uids, [3, 1, 2]);
        let first = &rows[1];
        assert_eq!(
            first.flags.keywords().collect::<Vec<_>>(),
            ["$seen", "work"]
        );
        assert_eq!((first.size, first.received_at_unix_ms), (10, AT));
        assert!(first.details_len > 0);
        for (row, fill) in rows.iter().zip(*b"cab") {
            assert_eq!(bytes_from(&site, row, 4).await.expect("read"), [fill; 6]);
            assert_eq!(bytes_from(&site, row, 10).await.expect("read"), []);
            let message =
                site.store()
                    .look_at_message(account(), row, ready(()), |text, bytes, ()| {
                        Ok((text.message_id, bytes.at(0)?.to_vec()))
                    });
            let expected = (Some(char::from(fill).to_string()), vec![fill; 10]);
            assert_eq!(message.await.expect("read"), Some(expected));
        }
    });
}

/// What counts the memory of a read is never held by one that waits for a
/// connection of its account.
#[test]
fn the_place_of_a_read_is_taken_once_there_is_a_connection() {
    run(async {
        let site = Site::open("places").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        site.append(AT, inbox, b'a', &[]).await;
        let rows = site.store().message_rows(account(), inbox, vec![1]);
        let rows = rows.await.expect("read").rows;
        let name = crate::DatabaseName::Account(account());
        let database = site.store().database(name).await.expect("open");
        let every = u32::try_from(STORE_READ_POOL_CONNECTIONS).expect("few");
        let connections = std::sync::Arc::clone(&database.read_permits);
        let connections = connections.acquire_many_owned(every).await.expect("free");

        let is_taken = std::cell::Cell::new(false);
        let place = async { is_taken.set(true) };
        let look = |_, _: &mut crate::MessageBytes<'_>, ()| Ok(());
        let read = site
            .store()
            .look_at_message(account(), &rows[0], place, look);
        let mut read = std::pin::pin!(read);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        for _ in 0..10 {
            assert!(read.as_mut().poll(&mut context).is_pending());
            tokio::task::yield_now().await;
        }
        assert!(!is_taken.get());
        drop(connections);
        assert_eq!(read.await.expect("read"), Some(()));
        assert!(is_taken.get());
    });
}

#[test]
fn a_message_that_left_meanwhile_is_none_and_a_lost_blob_is_told_as_such() {
    run(async {
        let site = Site::open("lost").await;
        let inbox = site.role(MailboxRole::Inbox).await;
        for fill in *b"abc" {
            site.append(AT, inbox, fill, &[]).await;
        }
        let rows = site.store().message_rows(account(), inbox, vec![1, 2, 3]);
        let rows = rows.await.expect("read").rows;
        // From the Inbox it goes to Trash, and from there it is destroyed.
        let trash = site.role(MailboxRole::Trash).await;
        for mailbox in [inbox, trash] {
            let op = MailboxOp::remove_messages(mailbox, vec![1]);
            site.submit(AT, Origin::User, [op]).await.expect("removed");
        }
        let gone = site
            .store()
            .look_at_message(account(), &rows[0], ready(()), |_, _, ()| Ok(()));
        assert_eq!(gone.await.expect("read"), None);

        // Those of the two messages that are left.
        let files = site.blob_files().await;
        std::fs::remove_file(&files[0]).expect("removed");
        let mut damaged = std::fs::read(&files[1]).expect("read");
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        std::fs::write(&files[1], damaged).expect("written");
        for row in &rows[1..] {
            let error = bytes_from(&site, row, 0).await.expect_err("lost");
            assert!(error.is_blob_lost(), "{error}");
        }
        assert!(!StoreError::Closed.is_blob_lost());
    });
}
