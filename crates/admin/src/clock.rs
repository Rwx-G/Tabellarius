//! The time the store has recorded, and the way back from a wrong one.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_audit::{Action, NotRecorded, Target};
use tabellarius_store::WallClockStanding;
use tabellarius_types::actor::Origin;
use tabellarius_types::utc::Utc;

use crate::domains::{Body, acting};
use crate::failure::{Refused, store_failure};
use crate::{Admin, LocalPeer};

/// How the clock of the host stands to the latest time the store recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "standing", rename_all = "snake_case")]
pub enum ClockStatus {
    /// The store follows the clock.
    Followed {
        /// What the clock reads, UTC Unix milliseconds.
        clock_unix_ms: i64,
    },
    /// The store recorded a later time: the clock ran ahead and was set right,
    /// or is late now.
    Behind {
        /// The time the store recorded, UTC Unix milliseconds.
        recorded_unix_ms: i64,
        /// What the clock reads.
        clock_unix_ms: i64,
    },
    /// The clock is further ahead of that time than can have passed.
    Ahead {
        /// The time the store recorded, UTC Unix milliseconds.
        recorded_unix_ms: i64,
        /// What the clock reads.
        clock_unix_ms: i64,
    },
}

impl From<WallClockStanding> for ClockStatus {
    fn from(standing: WallClockStanding) -> Self {
        match standing {
            WallClockStanding::Followed { clock_unix_ms } => Self::Followed { clock_unix_ms },
            WallClockStanding::Behind {
                recorded_unix_ms,
                clock_unix_ms,
            } => Self::Behind {
                recorded_unix_ms,
                clock_unix_ms,
            },
            WallClockStanding::Ahead(anomaly) => Self::Ahead {
                recorded_unix_ms: anomaly.recorded_unix_ms,
                clock_unix_ms: anomaly.clock_unix_ms,
            },
        }
    }
}

/// The body that sets the time of the store back to the clock. The answer is
/// how they stood, always [`ClockStatus::Behind`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClockReset {
    /// Why, for the audit log.
    pub reason: Option<String>,
}

const NOT_SET_BACK: &str = "the time of the store was not set back";

pub(crate) async fn status(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Response {
    match admin.store.wall_clock_standing() {
        Ok(standing) => Json(ClockStatus::from(standing)).into_response(),
        Err(error) => store_failure(&error, "the time of the store cannot be read"),
    }
}

/// The times of a store whose time can be set back, or why it is not.
fn times(standing: WallClockStanding) -> Result<(i64, i64), Refused> {
    let refused = |detail| Err(Refused::because(StatusCode::CONFLICT, detail));
    match standing {
        WallClockStanding::Behind {
            recorded_unix_ms,
            clock_unix_ms,
        } => Ok((recorded_unix_ms, clock_unix_ms)),
        WallClockStanding::Followed { .. } => {
            refused("the store follows the clock, so there is nothing to set back".to_owned())
        }
        WallClockStanding::Ahead(anomaly) => refused(format!(
            "the clock of the host reads {}, which is further ahead of the {} the store recorded than time can have passed: set the clock right",
            Utc(anomaly.clock_unix_ms),
            Utc(anomaly.recorded_unix_ms)
        )),
    }
}

pub(crate) async fn reset(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(ClockReset { reason }): Body<ClockReset>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let (recorded_unix_ms, clock_unix_ms) = match admin.store.wall_clock_standing() {
        Ok(standing) => times(standing)?,
        Err(error) => return Ok(store_failure(&error, NOT_SET_BACK)),
    };
    let action = Action::ClockReset {
        recorded_unix_ms,
        clock_unix_ms,
    };
    let (store, origin) = (&admin.store, Origin::Administrator);
    let recorded =
        tabellarius_audit::record(store, actor, origin, clock_unix_ms, action, Target::Clock);
    if let Err(NotRecorded(error)) = recorded.await {
        return Ok(store_failure(&error, NOT_SET_BACK));
    }
    Ok(match store.reset_wall_clock().await {
        Ok(standing) => {
            // The clock may have been set since.
            times(standing)?;
            Json(ClockStatus::from(standing)).into_response()
        }
        Err(error) => store_failure(&error, NOT_SET_BACK),
    })
}
