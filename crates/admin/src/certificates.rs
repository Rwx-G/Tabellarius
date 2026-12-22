use std::sync::Arc;

use axum::Json;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use tabellarius_acme::{GroupStatus, Position, State as GroupState};
use tabellarius_types::limits::CERTIFICATES_PAGE_BYTES;

use crate::failure::Refused;
use crate::page::page_start;
use crate::{Admin, LocalPeer};

/// A group of names that share a certificate, as `tabellarius admin
/// certificates list` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateGroup {
    /// Its name: the Hosted domain, or the server itself.
    pub group: String,
    /// The names it must have a certificate for.
    pub names: Vec<String>,
    /// The certificate in use, or the one that expired.
    pub certificate: Option<CertificateInUse>,
    /// Those of its names that are left out for now.
    pub left_out: Vec<NameLeftOut>,
    /// The DNS records somebody has to publish for it.
    pub dns_records: Vec<DnsRecordToPublish>,
    /// Whether these records took the place of others, which are of no use
    /// any more.
    pub dns_records_changed: bool,
    /// What is made of it.
    #[serde(flatten)]
    pub state: IssuanceState,
    /// The last attempt at a certificate.
    pub last_attempt: Option<IssuanceAttempt>,
}

/// The certificate a [`CertificateGroup`] uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInUse {
    /// Its names.
    pub names: Vec<String>,
    /// The type of its key.
    pub key_type: String,
    /// The directory of the certification authority it comes from.
    pub directory: String,
    /// When it was issued, UTC Unix milliseconds.
    pub issued_at_unix_ms: i64,
    /// When it expires, UTC Unix milliseconds.
    pub expires_at_unix_ms: i64,
    /// Whether it did, so that it is served no more.
    pub expired: bool,
}

/// A name left out of a certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameLeftOut {
    /// It.
    pub name: String,
    /// Why.
    pub reason: String,
    /// Until when an older certificate serves it, UTC Unix milliseconds;
    /// nothing when none does.
    pub served_until_unix_ms: Option<i64>,
}

/// A DNS record a certification authority looks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordToPublish {
    /// It, as the line of a zone file.
    pub record: String,
    /// What the nameservers that lack it hold instead, one text for each;
    /// nothing before they were asked.
    pub lacking: Option<Vec<String>>,
}

/// What is made of a [`CertificateGroup`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum IssuanceState {
    /// The certificate in use has every name.
    Issued,
    /// A certificate is being ordered.
    Ordering,
    /// A certificate is ordered later.
    Waiting {
        /// What for.
        reason: String,
    },
}

/// An attempt at a certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuanceAttempt {
    /// When it began, UTC Unix milliseconds.
    pub at_unix_ms: i64,
    /// Why it gave no certificate; nothing when it gave one.
    pub error: Option<String>,
}

/// A page of the groups, those of the server first, then by domain: those
/// after the place the query gives as
/// [`AFTER_PARAMETER`](crate::AFTER_PARAMETER), or the first ones.
///
/// A page ends with the group that brings it to [`CERTIFICATES_PAGE_BYTES`].
/// Between two pages a group can come or go: one that was there all along is
/// shown once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePage {
    /// The groups.
    pub groups: Vec<CertificateGroup>,
    /// What to ask the next page after; none in the last page.
    pub next: Option<String>,
}

impl CertificatePage {
    /// The page of `groups`, in their order, after `start`.
    fn after(
        start: Option<&Position>,
        groups: Vec<(Position, GroupStatus)>,
    ) -> Result<Self, serde_json::Error> {
        let mut rest = groups
            .into_iter()
            .filter(|(position, _)| start.is_none_or(|start| position > start));
        let mut page = Self {
            groups: Vec::new(),
            next: None,
        };
        let mut last = None;
        let mut size = 0;
        while size < CERTIFICATES_PAGE_BYTES {
            let Some((position, group)) = rest.next() else {
                return Ok(page);
            };
            let group = CertificateGroup::from(group);
            size += serde_json::to_vec(&group)?.len();
            page.groups.push(group);
            last = Some(position);
        }
        if rest.next().is_some() {
            page.next = last.map(|last| last.to_string());
        }
        Ok(page)
    }
}

pub(crate) async fn certificates(
    _: LocalPeer,
    State(admin): State<Arc<Admin>>,
    RawQuery(query): RawQuery,
) -> Result<Json<CertificatePage>, Refused> {
    let start = page_start(query.as_deref(), "the place to list after")?;
    let start = start.map(str::parse::<Position>).transpose();
    let start = start
        .map_err(|error| Refused::because(StatusCode::UNPROCESSABLE_ENTITY, error.to_string()))?;
    CertificatePage::after(start.as_ref(), admin.certificates.groups())
        .map(Json)
        .map_err(|error| {
            tracing::error!("the certificates cannot be written as JSON: {error}");
            Refused::because(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the certificates cannot be listed".to_owned(),
            )
        })
}

impl From<GroupStatus> for CertificateGroup {
    fn from(group: GroupStatus) -> Self {
        Self {
            group: group.group,
            names: group.names,
            certificate: group.certificate.map(|certificate| CertificateInUse {
                names: certificate.names,
                key_type: certificate.key_type.to_owned(),
                directory: certificate.directory,
                issued_at_unix_ms: certificate.issued_at_unix_ms,
                expires_at_unix_ms: certificate.expires_at_unix_ms,
                expired: certificate.expired,
            }),
            left_out: group
                .left_out
                .into_iter()
                .map(|out| NameLeftOut {
                    name: out.name,
                    reason: out.reason,
                    served_until_unix_ms: out.served_until_unix_ms,
                })
                .collect(),
            dns_records: group
                .records
                .into_iter()
                .map(|awaited| DnsRecordToPublish {
                    record: awaited.line,
                    lacking: awaited.lacking,
                })
                .collect(),
            dns_records_changed: group.records_changed,
            state: match group.state {
                GroupState::Issued => IssuanceState::Issued,
                GroupState::Ordering => IssuanceState::Ordering,
                GroupState::Waiting { reason } => IssuanceState::Waiting { reason },
            },
            last_attempt: group.last_attempt.map(|attempt| IssuanceAttempt {
                at_unix_ms: attempt.at_unix_ms,
                error: attempt.error,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tabellarius_acme::{Attempt, AwaitedRecord, CertificateStatus, LeftOut};
    use tabellarius_types::limits::{
        ACME_RECORD_SERVERS_TOLD_MAX, ACME_RECORD_TOLD_MAX_CHARS, ADMIN_REPLY_MAX_BYTES,
        CERTIFICATE_NAMES_MAX,
    };

    use super::*;

    /// A group whose status takes about `size` bytes.
    fn group(position: &str, size: usize) -> (Position, GroupStatus) {
        let status = GroupStatus {
            group: position.to_owned(),
            names: vec!["n".repeat(size)],
            certificate: None,
            left_out: Vec::new(),
            records: Vec::new(),
            records_changed: false,
            state: GroupState::Issued,
            last_attempt: None,
        };
        (position.parse().expect("a position"), status)
    }

    fn names(page: &CertificatePage) -> Vec<&str> {
        let groups = page.groups.iter();
        groups.map(|group| group.group.as_str()).collect()
    }

    #[test]
    fn the_pages_hold_each_group_once() {
        let third = CERTIFICATES_PAGE_BYTES / 3;
        let all = [
            "/0",
            "/1",
            "example.net/0",
            "example.org/0",
            "example.org/1",
        ];
        let groups = || all.map(|position| group(position, third)).to_vec();
        let first = CertificatePage::after(None, groups()).expect("written");
        assert_eq!(names(&first), all[..3]);
        assert_eq!(first.next.as_deref(), Some(all[2]));
        let next = all[2].parse().expect("a position");
        let mut without_the_last = groups();
        without_the_last.remove(2);
        for left in [groups(), without_the_last] {
            let second = CertificatePage::after(Some(&next), left).expect("written");
            assert_eq!(names(&second), all[3..]);
            assert_eq!(second.next, None);
        }

        // The last one fills its page.
        let filled = CertificatePage::after(None, groups()[..3].to_vec()).expect("written");
        assert_eq!(names(&filled), all[..3]);
        assert_eq!(filled.next, None);
        let none = CertificatePage::after(None, Vec::new()).expect("written");
        assert_eq!((none.groups, none.next), (Vec::new(), None));
    }

    /// One more group than a page needed, the largest there is.
    #[test]
    fn a_command_reads_the_largest_page() {
        const NAME: usize = 253;
        const REASON: usize = 4096;
        let name = "n".repeat(NAME);
        let names = vec![name.clone(); CERTIFICATE_NAMES_MAX];
        let largest = GroupStatus {
            group: name.clone(),
            names: names.clone(),
            certificate: Some(CertificateStatus {
                names,
                key_type: "ecdsa-p384",
                directory: "d".repeat(REASON),
                issued_at_unix_ms: i64::MAX,
                expires_at_unix_ms: i64::MAX,
                expired: false,
            }),
            left_out: vec![
                LeftOut {
                    name,
                    reason: "r".repeat(REASON),
                    served_until_unix_ms: Some(i64::MAX),
                };
                CERTIFICATE_NAMES_MAX
            ],
            records: vec![
                AwaitedRecord {
                    line: "l".repeat(2 * NAME),
                    // Each nameserver named, and one text for the others.
                    lacking: Some(vec![
                        "\"".repeat(ACME_RECORD_TOLD_MAX_CHARS);
                        ACME_RECORD_SERVERS_TOLD_MAX + 1
                    ]),
                };
                CERTIFICATE_NAMES_MAX
            ],
            records_changed: false,
            state: GroupState::Waiting {
                reason: "r".repeat(REASON),
            },
            last_attempt: Some(Attempt {
                at_unix_ms: i64::MAX,
                error: Some("r".repeat(REASON)),
            }),
        };
        let groups = vec![
            group("/0", CERTIFICATES_PAGE_BYTES - 200),
            ("example.org/0".parse().expect("a position"), largest),
        ];
        let page = CertificatePage::after(None, groups).expect("written");
        assert_eq!(page.groups.len(), 2);
        let size = serde_json::to_vec(&page).expect("written").len();
        assert!(size <= ADMIN_REPLY_MAX_BYTES, "{size}");
    }

    #[test]
    fn a_group_keeps_every_field_through_the_api() {
        let group = GroupStatus {
            group: "example.org".to_owned(),
            names: vec!["a.example.org".to_owned(), "b.example.org".to_owned()],
            certificate: Some(CertificateStatus {
                names: vec!["a.example.org".to_owned()],
                key_type: "ecdsa-p384",
                directory: "https://ca.example.com/directory".to_owned(),
                issued_at_unix_ms: 1,
                expires_at_unix_ms: 3,
                expired: true,
            }),
            left_out: vec![LeftOut {
                name: "b.example.org".to_owned(),
                reason: "no address".to_owned(),
                served_until_unix_ms: Some(4),
            }],
            records: vec![AwaitedRecord {
                line: "_acme-challenge.b.example.org. 300 IN TXT \"x\"".to_owned(),
                lacking: Some(vec!["ns1.example.net has nothing".to_owned()]),
            }],
            records_changed: true,
            state: GroupState::Waiting {
                reason: "it lasts".to_owned(),
            },
            last_attempt: Some(Attempt {
                at_unix_ms: 2,
                error: Some("refused".to_owned()),
            }),
        };
        let mut expected = json!({
            "group": "example.org",
            "names": ["a.example.org", "b.example.org"],
            "certificate": {
                "names": ["a.example.org"],
                "key_type": "ecdsa-p384",
                "directory": "https://ca.example.com/directory",
                "issued_at_unix_ms": 1,
                "expires_at_unix_ms": 3,
                "expired": true,
            },
            "left_out": [
                { "name": "b.example.org", "reason": "no address", "served_until_unix_ms": 4 },
            ],
            "dns_records": [{
                "record": "_acme-challenge.b.example.org. 300 IN TXT \"x\"",
                "lacking": ["ns1.example.net has nothing"],
            }],
            "dns_records_changed": true,
            "state": "waiting",
            "reason": "it lasts",
            "last_attempt": { "at_unix_ms": 2, "error": "refused" },
        });
        let sent = CertificateGroup::from(group.clone());
        assert_eq!(serde_json::to_value(&sent).expect("encoded"), expected);
        let read: CertificateGroup = serde_json::from_value(expected.clone()).expect("read");
        assert_eq!(read, sent);

        for (state, shown) in [
            (GroupState::Issued, "issued"),
            (GroupState::Ordering, "ordering"),
        ] {
            let group = GroupStatus {
                certificate: None,
                state,
                last_attempt: None,
                ..group.clone()
            };
            let sent = CertificateGroup::from(group);
            let object = expected.as_object_mut().expect("an object");
            object.remove("reason");
            for (field, value) in [
                ("certificate", json!(null)),
                ("last_attempt", json!(null)),
                ("state", json!(shown)),
            ] {
                object.insert(field.to_owned(), value);
            }
            assert_eq!(serde_json::to_value(&sent).expect("encoded"), expected);
            let read: CertificateGroup = serde_json::from_value(expected.clone()).expect("read");
            assert_eq!(read, sent);
        }
    }
}
