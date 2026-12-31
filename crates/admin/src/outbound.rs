//! Whether mail may leave the server. A Preflight that somebody else made is
//! judged here: the server has no way to make it (its unit keeps the state of
//! the clock from it), and whoever may use this API could override every check
//! anyway, so a false report gains nothing.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tabellarius_config::Outcome;
use tabellarius_dnscheck::outbound::{CheckName, Finding, Ipv6Use, Ipv6Watch, Sending, decide};
use tabellarius_dnscheck::preflight::Sources;

use crate::domains::{Body, acting};
use crate::failure::Refused;
use crate::settings::not_changed;
use crate::{Admin, LocalPeer};

/// Whether mail may leave and from where, as [`Admin::outbound`] reads it.
pub struct Outbound {
    /// The key of the setting that holds the state.
    pub key: &'static str,
    /// Reads the state.
    pub sending: Box<dyn Fn() -> Sending + Send + Sync>,
    /// Reads the addresses that are set for mail to leave from.
    pub sources: Box<dyn Fn() -> Sources + Send + Sync>,
    /// Says why these addresses are not known, so that nothing may leave,
    /// whatever the setting holds.
    pub source_trouble: Box<dyn Fn() -> Option<String> + Send + Sync>,
    /// Whether IPv6 may be used.
    pub ipv6: Arc<Ipv6Watch>,
}

/// The addresses set for mail to leave from. The host chooses where there is
/// none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundSources {
    /// Over IPv4.
    pub ipv4: Option<Ipv4Addr>,
    /// Over IPv6.
    pub ipv6: Option<Ipv6Addr>,
}

impl From<Sources> for OutboundSources {
    fn from(Sources { ipv4, ipv6 }: Sources) -> Self {
        Self { ipv4, ipv6 }
    }
}

impl From<OutboundSources> for Sources {
    fn from(OutboundSources { ipv4, ipv6 }: OutboundSources) -> Self {
        Self { ipv4, ipv6 }
    }
}

/// Whether mail may leave the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundStatus {
    /// Whether it may.
    pub is_on: bool,
    /// Why it may not, when it was turned on and does not count.
    pub why_off: Option<String>,
    /// The checks that did not pass when it was turned on and were overridden,
    /// by name.
    pub overridden: Vec<String>,
    /// The addresses set for it to leave from.
    pub sources: OutboundSources,
    /// How IPv6 stands.
    pub ipv6: Ipv6View,
}

/// How IPv6 stands: the server looks up the reverse DNS of its address by
/// itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6View {
    /// The one address mail may leave from over IPv6.
    pub address: Option<Ipv6Addr>,
    /// Why there is none.
    pub why_not: Option<String>,
    /// Why the last look told nothing, when it did not.
    pub unanswered: Option<String>,
    /// When the last look ended, UTC Unix milliseconds.
    pub looked_at_unix_ms: Option<i64>,
}

impl From<Ipv6Use> for Ipv6View {
    fn from(ipv6: Ipv6Use) -> Self {
        let (address, why_not) = match ipv6.allowed {
            Ok(address) => (Some(address), None),
            Err(why) => (None, Some(why)),
        };
        Self {
            address,
            why_not,
            unanswered: ipv6.unanswered,
            looked_at_unix_ms: ipv6.looked_at_unix_ms,
        }
    }
}

/// What a check of a Preflight found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckResult {
    /// Nothing against it, or a warning.
    Passed,
    /// It was not made, and the host is fit without it.
    NotNeeded,
    /// It could not be made.
    NotMade,
    /// The host is not fit.
    Failed,
}

impl From<Finding> for CheckResult {
    fn from(finding: Finding) -> Self {
        match finding {
            Finding::Passed => Self::Passed,
            Finding::NotNeeded => Self::NotNeeded,
            Finding::NotMade => Self::NotMade,
            Finding::Failed => Self::Failed,
        }
    }
}

impl From<CheckResult> for Finding {
    fn from(result: CheckResult) -> Self {
        match result {
            CheckResult::Passed => Self::Passed,
            CheckResult::NotNeeded => Self::NotNeeded,
            CheckResult::NotMade => Self::NotMade,
            CheckResult::Failed => Self::Failed,
        }
    }
}

/// One check of a Preflight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundCheck {
    /// Its name, one of [`CheckName::ALL`].
    pub name: String,
    /// What it found.
    pub result: CheckResult,
}

/// The body that lets mail leave, after a Preflight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundEnabling {
    /// What the Preflight found, under every name.
    pub checks: Vec<OutboundCheck>,
    /// The mail host it was about.
    pub mail_host: String,
    /// The addresses it was about, as [`OutboundStatus`] gave them.
    pub sources: OutboundSources,
    /// The names of the checks that did not pass and need not.
    #[serde(default)]
    pub overrides: Vec<String>,
    /// Why, for the audit log.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The answer to an [`OutboundEnabling`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundEnabled {
    /// The checks that were overridden, by name.
    pub overridden: Vec<String>,
    /// Whether mail leaves over IPv4 alone, because the reverse DNS of IPv6 did
    /// not pass.
    pub leaves_ipv6_out: bool,
}

/// The body that keeps mail from leaving.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutboundDisabling {
    /// Why, for the audit log.
    pub reason: Option<String>,
}

/// The answer to an [`OutboundDisabling`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundDisabled {
    /// Whether mail might leave before.
    pub was_on: bool,
}

fn names(checks: &[CheckName]) -> Vec<String> {
    checks.iter().map(ToString::to_string).collect()
}

fn overridden(sending: &Sending) -> Vec<String> {
    match sending {
        Sending::Off => Vec::new(),
        Sending::On { overridden } => names(overridden),
    }
}

pub(crate) async fn status(_: LocalPeer, State(admin): State<Arc<Admin>>) -> Json<OutboundStatus> {
    let outbound = &admin.outbound;
    let sending = (outbound.sending)();
    Json(OutboundStatus {
        is_on: sending.is_on(),
        why_off: (outbound.source_trouble)(),
        overridden: overridden(&sending),
        sources: (outbound.sources)().into(),
        ipv6: outbound.ipv6.current().into(),
    })
}

fn refused(why: impl std::fmt::Display) -> Refused {
    Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why.to_string())
}

pub(crate) async fn enable(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(request): Body<OutboundEnabling>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, request.reason)?;
    let findings = request
        .checks
        .iter()
        .map(|check| Ok((check.name.parse().map_err(refused)?, check.result.into())))
        .collect::<Result<Vec<(CheckName, Finding)>, Refused>>()?;
    let overrides = request
        .overrides
        .iter()
        .map(|name| name.parse().map_err(refused))
        .collect::<Result<Vec<CheckName>, Refused>>()?;
    let snapshot = admin.directory.snapshot();
    let mail_host = snapshot.hosts().mail_host();
    if request.mail_host != mail_host.to_string() {
        return Err(refused(format_args!(
            "the checks were about the mail host {}, and that of this server is {mail_host}: name its bootstrap file with `--config`",
            request.mail_host.escape_debug()
        )));
    }
    let decision = decide(&findings, &overrides).map_err(refused)?;

    let checked = Sources::from(request.sources);
    let refusal = {
        let admin = Arc::clone(&admin);
        move || {
            let outbound = &admin.outbound;
            if let Some(trouble) = (outbound.source_trouble)() {
                return Some(trouble);
            }
            if (outbound.sources)() != checked {
                return Some(
                    "the addresses mail leaves from changed since the checks, so make them again"
                        .to_owned(),
                );
            }
            // Before mail may leave: the watch may have looked an hour ago.
            if decision.leaves_ipv6_out {
                outbound.ipv6.withdraw();
            }
            None
        }
    };
    let value = decision.sending.to_string();
    let changed = admin.settings.set_unless(
        &admin.store,
        actor,
        admin.clock.now_unix_ms(),
        admin.outbound.key,
        &value,
        refusal,
    );
    Ok(match changed.await {
        Ok(_) => {
            admin.outbound.ipv6.look_again();
            Json(OutboundEnabled {
                overridden: overridden(&decision.sending),
                leaves_ipv6_out: decision.leaves_ipv6_out,
            })
            .into_response()
        }
        Err(error) => not_changed(&error, "whether mail may leave was not changed"),
    })
}

pub(crate) async fn disable(
    peer: LocalPeer,
    State(admin): State<Arc<Admin>>,
    headers: HeaderMap,
    Body(OutboundDisabling { reason }): Body<OutboundDisabling>,
) -> Result<Response, Refused> {
    let actor = acting(peer, &headers, reason)?;
    let off = Sending::Off.to_string();
    let changed = admin.settings.set(
        &admin.store,
        actor,
        admin.clock.now_unix_ms(),
        admin.outbound.key,
        &off,
    );
    Ok(match changed.await {
        Ok(outcome) => {
            let was_on = matches!(outcome, Outcome::Changed { old, .. } if old.to_string() != off);
            Json(OutboundDisabled { was_on }).into_response()
        }
        Err(error) => not_changed(&error, "whether mail may leave was not changed"),
    })
}
