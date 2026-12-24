//! Tells a client that comes back what it missed of a Mailbox (RFC 7162).
//!
//! Everything goes in slices: a job of the store reads one, and what a line
//! says of it is sent before the next is read. What is asked for costs what
//! the Mailbox has, never what the client names.

use tabellarius_store::{ChangePosition, Departed};
use tabellarius_types::id::AccountId;
use tabellarius_types::limits::IMAP_ANSWER_RANGES_MAX;

use super::mail::Halt;
use super::*;
use crate::number_set::Numbers;
use crate::response::{self, Changed};
use crate::resync::Resync;
use crate::view::View;

/// The messages that left a client may have missed.
pub(super) struct Missed<'a> {
    /// The UIDs it asks about.
    pub(super) known: &'a Numbers,
    /// Those up to there are not told: it knows that they left.
    pub(super) told_up_to: u32,
    /// What it was told of came up to this MODSEQ.
    pub(super) since: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<'_, S> {
    /// Tells what changed in the Mailbox of `view`, just opened, since the
    /// client left it as `resync` says.
    pub(super) async fn resynchronize(
        &mut self,
        account: AccountId,
        view: &mut View,
        resync: Resync,
    ) -> Result<(), Halt> {
        let Resync {
            modseq,
            known,
            sample,
            ..
        } = resync;
        let told_up_to = sample.last_match(view.uids()).unwrap_or(0);
        drop(sample);
        // It has no `*`, so whatever the last UID is.
        let known = known.map_or_else(Numbers::all, |known| known.numbers(0));
        let missed = Missed {
            known: &known,
            told_up_to,
            since: modseq,
        };
        self.tell_missed(account, view, missed).await?;
        let opened_at = view.changed;
        let mut at = ChangePosition::after_modseq(modseq);
        loop {
            self.go_on()?;
            let read = self.server.store.changed_flags(account, view.mailbox, at);
            let slice = read.await?;
            // Those of now are told next, as in any open Mailbox.
            let rows = slice
                .rows
                .iter()
                .take_while(|row| row.modseq <= opened_at.modseq());
            if view.learn_keywords(rows.clone()) {
                response::flags(&mut self.output, view);
            }
            for row in rows {
                // `$` stands for nothing in a Mailbox just opened.
                if known.has(row.uid, |_| false)
                    && let Some(number) = view.number_of(row.uid)
                {
                    let told = Changed::FlagsAndModSeq;
                    response::changed(&mut self.output, number, row, told);
                    self.send_full().await?;
                }
            }
            match slice.rows.last() {
                Some(last) if slice.has_more && last.modseq <= opened_at.modseq() => {
                    at = last.into();
                }
                _ => return Ok(()),
            }
        }
    }

    /// Tells which messages left. None of `view` is among them: one that left
    /// since is told as a change of the open Mailbox.
    pub(super) async fn tell_missed(
        &mut self,
        account: AccountId,
        view: &View,
        missed: Missed<'_>,
    ) -> Result<(), Halt> {
        let Missed {
            known,
            told_up_to,
            since,
        } = missed;
        let mut at = ChangePosition::after_modseq(since);
        loop {
            self.go_on()?;
            let store = &self.server.store;
            let mut page = match store.departed(account, view.mailbox, at).await? {
                Departed::Recorded(page) => page,
                Departed::Unknown => break,
                Departed::Gone => return Ok(()),
            };
            let Some(last) = page.last() else {
                return Ok(());
            };
            at = last.into();
            page.retain(|left| {
                left.uid > told_up_to
                    && left.uid <= view.highest_uid_told()
                    // What `$` stands for is in `view`.
                    && known.has(left.uid, |_| false)
                    && !view.has(left.uid)
            });
            page.sort_unstable_by_key(|left| left.uid);
            let uids = response::as_ranges(page.iter().map(|left| left.uid));
            let ranges: Vec<_> = uids.collect();
            for line in ranges.chunks(IMAP_ANSWER_RANGES_MAX) {
                response::vanished(&mut self.output, true, line);
                self.send_full().await?;
            }
        }
        // No record says which ones: every UID without a message does.
        let mut next = told_up_to.checked_add(1);
        while let Some(from) = next {
            let (absent, more) = view.absent_from(known, from, IMAP_ANSWER_RANGES_MAX);
            next = more;
            if !absent.is_empty() {
                response::vanished(&mut self.output, true, &absent);
                self.send_full().await?;
            }
        }
        Ok(())
    }
}
