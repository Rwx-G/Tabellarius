//! What the job tells: the state of each group, and the alerts.

use std::collections::{BTreeMap, BTreeSet};

use tabellarius_types::alert::{Alert, AlertKey, AlertKind};
use tabellarius_types::host::DomainName;
use tabellarius_types::limits::ACME_RETRY_MIN;
use tabellarius_types::utc::Utc;

use super::{Issuance, RECORD_AWAITED, rank};
use crate::groups::{GroupId, Position};
use crate::ops::DnsRecord;
use crate::renewal::Renewal;
use crate::status::{Attempt, AwaitedRecord, CertificateStatus, GroupStatus, LeftOut, State};

/// What a certificate serves that no other does.
struct LastToServe {
    names: Vec<DomainName>,
    renewal: Renewal,
    /// Whether another one took its place in its group.
    is_kept: bool,
}

impl Issuance {
    /// Shows the state of `groups`, the one of `ordered` being ordered.
    pub(super) fn show(
        &self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        ordered: Option<&GroupId>,
    ) {
        let now = self.now_unix_ms();
        let shown = groups.iter().map(|(id, names)| {
            let memory = self.groups.get(id);
            let held = self.stored.held.get(id);
            let order = self.stored.orders.get(id);
            let waiting = self.waiting.get(id).filter(|waiting| !waiting.is_over);
            let left_out = self.left_out(id, names);
            let records = order.zip(waiting).map(|(order, waiting)| {
                let records = order.records.iter().enumerate();
                let records = records.map(|(at, record)| AwaitedRecord {
                    line: record.line(),
                    lacking: waiting
                        .lacking
                        .as_ref()
                        .and_then(|lacking| lacking.get(at).cloned()),
                });
                records.collect()
            });
            let status = GroupStatus {
                group: id.to_string(),
                names: names.iter().map(ToString::to_string).collect(),
                certificate: held.map(|held| CertificateStatus {
                    names: held.names.iter().map(ToString::to_string).collect(),
                    key_type: held.key.key_type().name(),
                    directory: held.directory.clone(),
                    issued_at_unix_ms: held.issued_at_unix_ms,
                    expires_at_unix_ms: held.certificate.validity().not_after_unix_ms,
                    expired: held.certificate.validity().is_over(now),
                }),
                state: if ordered == Some(id) {
                    State::Ordering
                } else {
                    self.state(id, names, &left_out)
                },
                left_out,
                records: records.unwrap_or_default(),
                records_changed: waiting.is_some()
                    && order.is_some_and(|order| order.replaces_records),
                last_attempt: memory
                    .and_then(|memory| memory.last_attempt.clone())
                    .or_else(|| {
                        // The one of a server stopped since.
                        held.map(|held| Attempt {
                            at_unix_ms: held.issued_at_unix_ms,
                            error: None,
                        })
                    }),
            };
            (Position(id.clone()), status)
        });
        self.status.set(shown.collect());
    }

    /// Those of `names`, of the group `id`, that are left out for now.
    fn left_out(&self, id: &GroupId, names: &[DomainName]) -> Vec<LeftOut> {
        let now = self.now_unix_ms();
        let awaited = self.awaited(id);
        let missing = self.missing(id, names).into_iter();
        let left_out = missing.filter_map(|name| {
            let reason = if awaited.contains(&name) {
                RECORD_AWAITED.to_owned()
            } else {
                self.names.get(&name)?.left_out.clone()?
            };
            let kept = self.stored.kept.values();
            let serving = kept.filter(|kept| kept.names.contains(&name));
            let expiries = serving.map(|kept| kept.certificate.validity().not_after_unix_ms);
            Some(LeftOut {
                reason,
                served_until_unix_ms: expiries.max().filter(|expiry| *expiry >= now),
                name: name.to_string(),
            })
        });
        left_out.collect()
    }

    /// What the job makes of the group `id` while it does not order it.
    fn state(&self, id: &GroupId, names: &[DomainName], left_out: &[LeftOut]) -> State {
        let waiting = |reason: &str| State::Waiting {
            reason: reason.to_owned(),
        };
        let missing = self.missing(id, names);
        let is_due = self.due(id, names).is_some();
        let validity = self.valid(id).map(|held| held.certificate.validity());
        if let Some(validity) = validity.filter(|validity| !validity.has_begun(self.now_unix_ms()))
        {
            let begins = Utc(validity.not_before_unix_ms);
            return waiting(&format!(
                "the certificate issued is not valid before {begins}, so the clock of the server may be late: it is used from then on"
            ));
        }
        if missing.is_empty() && !is_due {
            return State::Issued;
        }
        let memory = self.groups.get(id);
        let held = self.valid(id);
        let awaited = self.awaited(id);
        if let Some(blocked) = self.blocked() {
            waiting(blocked)
        } else if memory.is_some_and(|memory| memory.failed.is_some()) {
            let retry = ACME_RETRY_MIN.as_secs() / 60;
            State::Waiting {
                reason: format!(
                    "the last attempt did not end well, another one follows; after a restart of the server, no later than {retry} minutes after it"
                ),
            }
        } else if !awaited.is_empty() && missing.iter().all(|name| awaited.contains(name)) {
            waiting("somebody has to publish its DNS records, on every nameserver of their zones")
        } else if let Some((_, reason)) = memory.and_then(|memory| memory.held_back.as_ref()) {
            waiting(reason)
        } else if is_due {
            waiting("it is due for renewal, and its turn has not come yet")
        } else if left_out.len() == missing.len() {
            waiting("the names left out are tried again")
        } else if held.is_some_and(|held| held.directory != self.followed.directory) {
            waiting(
                "the certificate in use comes from another certification authority than the one of the setting acme.directory, and its turn has not come yet",
            )
        } else {
            waiting("its turn has not come yet")
        }
    }

    /// Raises the alerts whose condition holds, and clears the others: those
    /// a server stopped since raised too, for they are still open.
    pub(super) fn tell(&self, groups: &BTreeMap<GroupId, Vec<DomainName>>) {
        let open: Vec<AlertKey> = [AlertKind::CertificateExpiry, AlertKind::DnsRecord]
            .into_iter()
            .flat_map(|kind| (self.open_alerts)(kind))
            .collect();
        let mut wanted = Vec::new();
        for ((id, _), last) in self.last_to_serve(groups) {
            wanted.extend(self.expiry_alert(groups, id, &last, &open));
        }
        wanted.extend(groups.keys().filter_map(|id| self.record_alert(id, &open)));
        for key in &open {
            if !wanted.iter().any(|alert| alert.key() == *key) {
                self.alerts.clear(key);
            }
        }
        for alert in wanted {
            self.alerts.raise(alert);
        }
    }

    /// The certificates that serve a name of `groups` as no other does once
    /// they expire, by their group and expiry, those that expired included.
    fn last_to_serve(
        &self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
    ) -> BTreeMap<(&GroupId, i64), LastToServe> {
        let held = self.stored.held.iter();
        let held = held.map(|(id, held)| (id, held.issued_at_unix_ms, held, false));
        let kept = self.stored.kept.iter();
        let kept = kept.map(|((id, issued_at), kept)| (id, *issued_at, kept, true));
        let mut by_name: BTreeMap<&DomainName, Vec<_>> = BTreeMap::new();
        let hosts: BTreeSet<&DomainName> = groups.values().flatten().collect();
        for certificate in held.chain(kept) {
            for name in certificate
                .2
                .names
                .iter()
                .filter(|name| hosts.contains(name))
            {
                by_name.entry(name).or_default().push(certificate);
            }
        }
        let mut last: BTreeMap<(&GroupId, i64), LastToServe> = BTreeMap::new();
        for (name, certificates) in by_name {
            for &(id, issued_at, held, is_kept) in &certificates {
                let own = rank(id, issued_at, held);
                let until = own.0.max(self.now_unix_ms());
                let is_outlived = certificates.iter().any(|&(id, issued_at, other, _)| {
                    let begins = other.certificate.validity().begins_at_unix_ms();
                    rank(id, issued_at, other) > own && begins <= until
                });
                if !is_outlived {
                    let last = last.entry((id, own.0)).or_insert_with(|| LastToServe {
                        names: Vec::new(),
                        renewal: self.renewal_of(held),
                        is_kept,
                    });
                    last.names.push(name.clone());
                }
            }
        }
        last
    }

    /// The alert about a certificate of the group `id` that expires soon, or
    /// expired, while no other has the names of `last`. It is raised once an
    /// attempt was made, or when none will be. Once open, it stays so until
    /// another certificate has them.
    fn expiry_alert(
        &self,
        groups: &BTreeMap<GroupId, Vec<DomainName>>,
        id: &GroupId,
        last: &LastToServe,
        open: &[AlertKey],
    ) -> Option<Alert> {
        let (renewal, now) = (last.renewal, self.now_unix_ms());
        let is_of = |names: &Vec<DomainName>| last.names.iter().any(|name| names.contains(name));
        let (owner, _) = groups.iter().find(|(_, names)| is_of(names))?;
        let memory = self.groups.get(owner);
        let attempt = memory.and_then(|memory| memory.last_attempt.as_ref());
        let held_back = memory.and_then(|memory| memory.held_back.as_ref());
        let awaited = self.awaited(owner);
        let is_awaited = last.names.iter().any(|name| awaited.contains(name));
        let tried_at = memory.map(|memory| memory.tried_at_unix_ms);
        let tried_at = tried_at.max(attempt.map(|attempt| attempt.at_unix_ms));
        let was_tried = tried_at.is_some_and(|at| at >= renewal.due);
        let is_failing = last.is_kept
            || held_back.is_some()
            || memory.is_some_and(|memory| memory.failed.is_some());
        let is_wanted = now >= renewal.alert
            && (self.blocked().is_some()
                || was_tried && is_failing && !is_awaited
                || (was_tried || is_awaited) && now >= renewal.without_names);
        let key = AlertKey::certificate_expiry(&id.to_string(), renewal.expiry);
        if now < renewal.due || !is_wanted && !open.contains(&key) {
            return None;
        }
        let left_out = || {
            let mut names = last.names.iter();
            names.find_map(|name| self.names.get(name)?.left_out.clone())
        };
        let of_names = is_awaited
            .then(|| RECORD_AWAITED.to_owned())
            .or_else(|| last.is_kept.then(left_out)?);
        let reason = self
            .blocked()
            .map(str::to_owned)
            .or(of_names)
            .or_else(|| held_back.map(|(_, reason)| reason.clone()))
            .or_else(|| attempt?.error.clone())
            .or_else(left_out);
        let nothing_known = if last.is_kept {
            "the certificate that took its place was issued without what it alone serves"
        } else {
            "no attempt was made yet"
        };
        Some(Alert::CertificateExpiring {
            group: id.to_string(),
            names: last.names.iter().map(ToString::to_string).collect(),
            not_after_unix_ms: renewal.expiry,
            expired: renewal.expiry < now,
            reason: reason.unwrap_or_else(|| nothing_known.to_owned()),
        })
    }

    /// The alert about the DNS records somebody has to publish for a
    /// certificate of the group `id` to be renewed. That of a first one is
    /// asked for by the person who would read it, and the list shows it. Open
    /// when the order is over, it stays so until another takes its place.
    fn record_alert(&self, id: &GroupId, open: &[AlertKey]) -> Option<Alert> {
        let order = self.stored.orders.get(id)?;
        let serves = |names: &[DomainName]| {
            let mut hosts = order.records.iter().map(|record| &record.host);
            hosts.any(|host| names.iter().any(|name| name.as_str() == host))
        };
        let held = self.stored.held.get(id).into_iter();
        let kept = self.stored.kept.iter();
        let kept = kept.filter(|((of, _), _)| of == id).map(|(_, kept)| kept);
        let renewals = held.chain(kept).filter(|held| serves(&held.names));
        // The records are for the names, which the last of them serves.
        let renewal: Renewal = renewals
            .map(|held| self.renewal_of(held))
            .max_by_key(|renewal| renewal.expiry)?;
        let key = AlertKey::dns_record(&id.to_string(), order.made_at_unix_ms);
        let is_over = self.waiting.get(id).is_some_and(|waiting| waiting.is_over);
        let now = self.now_unix_ms();
        if (now < renewal.due || is_over) && !open.contains(&key) {
            return None;
        }
        let records = if is_over { &[][..] } else { &order.records };
        Some(Alert::DnsRecordAwaited {
            group: id.to_string(),
            records: records.iter().map(DnsRecord::line).collect(),
            not_after_unix_ms: renewal.expiry,
            expired: renewal.expiry < now,
            since_unix_ms: order.made_at_unix_ms,
        })
    }
}
