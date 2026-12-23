//! The flows the crate that owns their kind runs itself (AD-27): the store
//! keeps the intent and the applied records, as for those of a handler, and
//! the owner does the rest.

use std::any::TypeId;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tabellarius_types::Clock;
use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::intent::IntentKind;
use tabellarius_types::limits::INTENT_ROWS_PER_TRANSACTION;

use crate::Store;
use crate::database::DatabaseName;
use crate::error::StoreError;
use crate::intents::{IntentHome, IntentId, IntentStart, IntentStep};
use crate::ops::{CodecError, DatabaseKind, decode_payload, encode_payload};
use crate::writer::{Batch, Committed};

/// A kind of flows its owner runs, for follow-ups that take more than the ops
/// an [`IntentHandler`](crate::IntentHandler) makes from a payload.
///
/// The owner lists the open ones ([`Store::owned_flows`]) once the store is
/// open and from time to time afterwards. For each target of a flow where it
/// was not applied yet ([`Store::owned_applied`]) it makes a
/// batch and commits it with the record that the flow was applied there
/// ([`Store::follow_up_owned`]), so a follow-up that committed is never
/// applied again, whatever stopped the flow after it. Then it completes the
/// flow ([`Store::complete_owned`]).
///
/// The store expires none of these flows. One that is run more than
/// [`INTENT_APPLIED_RETENTION`](tabellarius_types::limits::INTENT_APPLIED_RETENTION)
/// after a follow-up was applied may find its record pruned, and apply it
/// twice: whether that is worse than to give the flow up is for its owner to
/// say.
pub trait OwnedFlow: Send + Sync + 'static {
    /// The kind, registered in `tabellarius_types::intent`.
    const KIND: IntentKind;
    /// The database the kind's flows start in.
    const HOME: IntentHome;
    /// The store holding the authoritative state of the entity the kind's
    /// flows touch.
    const AUTHORITATIVE: DatabaseKind;

    /// What a flow carries, recorded with the intent and encoded with
    /// `postcard`.
    type Payload: Serialize + DeserializeOwned + Send + Sync + 'static;
}

/// An open flow of the kind of `F`, as its home records it.
pub struct OpenFlow<F: OwnedFlow> {
    ordinal: i64,
    id: IntentId,
    /// When it started, UTC Unix milliseconds, by the store's clock.
    pub created_at_unix_ms: i64,
    /// What it carries.
    pub payload: F::Payload,
}

/// The columns of [`Row`].
const COLUMNS: &str = "ordinal, id, created_at, payload";

/// A page of the open flows of the kind of `F`, in the order they started: at
/// most [`INTENT_ROWS_PER_TRANSACTION`] of them.
pub struct OpenFlows<F: OwnedFlow> {
    /// Those whose payload was read.
    pub flows: Vec<OpenFlow<F>>,
    /// The others: what they carry is none this build knows. They hide none
    /// of the flows after them.
    pub unreadable: Vec<IntentId>,
    /// The ordinal of the last one, from which the next page goes on.
    last: i64,
}

impl<F: OwnedFlow> OpenFlows<F> {
    /// Whether no flow is on it: the page before was the last one.
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty() && self.unreadable.is_empty()
    }
}

type Row = (i64, String, i64, Vec<u8>);

fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

/// The flow `row` holds, or its id and why its payload is not read.
fn open_flow<F: OwnedFlow>(row: Row) -> Result<OpenFlow<F>, (IntentId, CodecError)> {
    let (ordinal, id, created_at_unix_ms, payload) = row;
    let id = IntentId::recorded(id);
    match decode_payload(&payload) {
        Ok(payload) => Ok(OpenFlow {
            ordinal,
            id,
            created_at_unix_ms,
            payload,
        }),
        Err(error) => Err((id, error)),
    }
}

/// The open flows of `kind` past `after`, in the order they started, at most
/// a page.
fn open_after(connection: &Connection, kind: u16, after: i64) -> rusqlite::Result<Vec<Row>> {
    connection
        .prepare(&format!(
            "SELECT {COLUMNS} FROM store_intents
             WHERE completed_at IS NULL AND ordinal > ?1 AND kind = ?2
             ORDER BY ordinal LIMIT {INTENT_ROWS_PER_TRANSACTION}"
        ))?
        .query_map((after, kind), row)?
        .collect()
}

impl Store {
    /// Starts a flow of the kind of `F`, as [`Store::start_intent`] does one
    /// of a handler: `batch` commits in its home with the intent `id`.
    /// Nothing runs it but its owner.
    pub async fn start_owned<F: OwnedFlow>(
        &self,
        id: IntentId,
        payload: &F::Payload,
        batch: Batch,
    ) -> Result<IntentStart, StoreError> {
        let intents = &self.state()?.intents;
        intents.check_start(F::KIND, F::HOME, TypeId::of::<F>())?;
        let payload = encode_payload(payload)?;
        self.start_recorded(F::KIND, F::HOME, id, payload, batch)
            .await
    }

    /// The flow `id` of the kind of `F`, while it is open.
    pub async fn owned_flow<F: OwnedFlow>(
        &self,
        id: &IntentId,
    ) -> Result<Option<OpenFlow<F>>, StoreError> {
        let id = id.as_str().to_owned();
        let found = self
            .read(F::HOME.database(), move |connection| {
                connection
                    .query_row(
                        &format!(
                            "SELECT {COLUMNS} FROM store_intents
                             WHERE completed_at IS NULL AND kind = ?1 AND id = ?2"
                        ),
                        (F::KIND.code(), id),
                        row,
                    )
                    .optional()
            })
            .await?;
        found
            .map(open_flow)
            .transpose()
            .map_err(|(_, error)| error.into())
    }

    /// The open flows of the kind of `F` that started after those of the page
    /// `after`, or from the first one. An [empty](OpenFlows::is_empty) page is
    /// the end.
    pub async fn owned_flows<F: OwnedFlow>(
        &self,
        after: Option<&OpenFlows<F>>,
    ) -> Result<OpenFlows<F>, StoreError> {
        let after = after.map_or(0, |page| page.last);
        let rows = self
            .read(F::HOME.database(), move |connection| {
                open_after(connection, F::KIND.code(), after)
            })
            .await?;
        let mut page = OpenFlows {
            flows: Vec::new(),
            unreadable: Vec::new(),
            last: rows.last().map_or(after, |(ordinal, ..)| *ordinal),
        };
        for row in rows {
            match open_flow(row) {
                Ok(flow) => page.flows.push(flow),
                Err((id, _)) => page.unreadable.push(id),
            }
        }
        Ok(page)
    }

    /// Whether `flow` was applied in `target`: a follow-up made for it there
    /// would write nothing. One that was asked for and whose answer nobody
    /// waited for may still commit after this
    /// ([`Store::owned_applied_at_last`]).
    pub async fn owned_applied<F: OwnedFlow>(
        &self,
        flow: &OpenFlow<F>,
        target: DatabaseName,
    ) -> Result<bool, StoreError> {
        let (id, ordinal) = (flow.id.as_str().to_owned(), flow.ordinal);
        self.read(target, move |connection| {
            connection.query_row(
                "SELECT EXISTS (SELECT 1 FROM store_applied_intents
                 WHERE home = ?1 AND kind = ?2 AND id = ?3 AND ordinal = ?4)",
                (F::HOME.code(), F::KIND.code(), id, ordinal),
                |row| row.get(0),
            )
        })
        .await
    }

    /// [`Store::owned_applied`] once every commit `target` was asked for
    /// before this call is over, so that `false` stays true until its owner
    /// asks for another follow-up.
    pub async fn owned_applied_at_last<F: OwnedFlow>(
        &self,
        flow: &OpenFlow<F>,
        target: DatabaseName,
    ) -> Result<bool, StoreError> {
        // The writer takes what it is asked for in order, and refuses a batch
        // without anything in it when its turn comes.
        let now = self.state()?.wall.now_unix_ms();
        let nothing = Batch::new(Actor::new(Principal::System), Origin::System, now);
        match self.submit(target, nothing).await {
            Ok(_) | Err(StoreError::EmptyBatch) => self.owned_applied(flow, target).await,
            Err(error) => Err(error),
        }
    }

    /// Commits `batch` in `target` with the record that `flow` was applied
    /// there. `None` when it was already: nothing was written.
    pub async fn follow_up_owned<F: OwnedFlow>(
        &self,
        flow: &OpenFlow<F>,
        target: DatabaseName,
        mut batch: Batch,
    ) -> Result<Option<Committed>, StoreError> {
        let state = self.state()?;
        batch.intent = Some(IntentStep::Apply {
            home: F::HOME,
            kind: F::KIND,
            id: flow.id.clone(),
            ordinal: flow.ordinal,
            created_at: flow.created_at_unix_ms,
            clock: Arc::clone(&state.wall) as Arc<dyn Clock>,
            prune_at: state.wall.high_water(),
        });
        match self.submit(target, batch).await {
            Ok(committed) => Ok(Some(committed)),
            Err(StoreError::IntentAppliedAlready { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Marks `flow` complete, once every follow-up is applied. Nothing
    /// changes when it was already.
    pub async fn complete_owned<F: OwnedFlow>(&self, flow: &OpenFlow<F>) -> Result<(), StoreError> {
        let state = Arc::clone(self.state()?);
        let prune_at = state.wall.high_water();
        self.complete_recorded(&state, F::HOME, flow.ordinal, prune_at)
            .await
    }
}
