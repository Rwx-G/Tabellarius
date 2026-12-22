//! Which names share a certificate.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use tabellarius_types::host::{DomainName, HostSet};
use tabellarius_types::limits::CERTIFICATE_NAMES_MAX;

/// A group of names that share a certificate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct GroupId {
    /// The Hosted domain the names belong to; none for those of the server.
    pub(crate) domain: Option<DomainName>,
    /// Which of the groups of these names it is, from 0.
    pub(crate) part: u32,
}

impl GroupId {
    /// The group a row is of.
    pub(crate) fn from_stored(domain: &str, part: i64) -> Option<Self> {
        let domain = match domain {
            "" => None,
            domain => Some(DomainName::parse(domain).ok()?),
        };
        let part = u32::try_from(part).ok()?;
        Some(Self { domain, part })
    }

    pub(crate) fn stored_domain(&self) -> Option<String> {
        self.domain
            .as_ref()
            .map(|domain| domain.as_str().to_owned())
    }
}

/// The place of a group in the list of them, which has those of the server
/// first and does not depend on which others there are. Its text form holds
/// nothing a query must escape.
///
/// ```
/// use tabellarius_acme::Position;
///
/// let position: Position = "example.org/0".parse().expect("a position");
/// assert_eq!(position.to_string(), "example.org/0");
/// assert!("/0".parse::<Position>().expect("a position") < position);
/// assert!("example.org".parse::<Position>().is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position(pub(crate) GroupId);

/// A text that is no [`Position`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("it is no place in the list of certificates")]
pub struct InvalidPosition;

impl fmt::Display for Position {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let domain = self.0.domain.as_ref().map_or("", DomainName::as_str);
        write!(formatter, "{domain}/{}", self.0.part)
    }
}

impl FromStr for Position {
    type Err = InvalidPosition;

    fn from_str(text: &str) -> Result<Self, InvalidPosition> {
        let (domain, part) = text.rsplit_once('/').ok_or(InvalidPosition)?;
        let part = part.parse().map_err(|_| InvalidPosition)?;
        GroupId::from_stored(domain, part)
            .map(Self)
            .ok_or(InvalidPosition)
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.domain {
            Some(domain) => domain.fmt(formatter),
            None => formatter.write_str("server"),
        }?;
        match self.part {
            0 => Ok(()),
            part => write!(formatter, " ({})", part + 1),
        }
    }
}

/// The groups of the names of `hosts`, the mail host first in its own. A
/// name stays in the group whose certificate, in `held`, has it; the others
/// fill the groups that have room, so a new name replaces one certificate.
pub(crate) fn groups<'a>(
    hosts: &HostSet,
    held: impl Iterator<Item = (&'a GroupId, &'a [DomainName])>,
) -> BTreeMap<GroupId, Vec<DomainName>> {
    let mut groups: BTreeMap<GroupId, Vec<DomainName>> = BTreeMap::new();
    let mut placed = BTreeSet::new();
    for (id, names) in held {
        for name in names {
            let wanted = hosts.get(name).is_some_and(|host| host.domain == id.domain);
            let group = groups.entry(id.clone()).or_default();
            if wanted && group.len() < CERTIFICATE_NAMES_MAX && placed.insert(name) {
                group.push(name.clone());
            }
        }
    }
    let mail_host = hosts.mail_host();
    let others = hosts.iter().filter(|(name, _)| *name != mail_host);
    let first = hosts.get(mail_host).map(|host| (mail_host, host));
    for (name, host) in first.into_iter().chain(others) {
        if placed.contains(name) {
            continue;
        }
        let mut id = GroupId {
            domain: host.domain.clone(),
            part: 0,
        };
        while groups
            .get(&id)
            .is_some_and(|names| names.len() >= CERTIFICATE_NAMES_MAX)
        {
            id.part += 1;
        }
        groups.entry(id).or_default().push(name.clone());
    }
    for names in groups.values_mut() {
        // Stable: the others stay in their order.
        names.sort_by_key(|name| name != mail_host);
    }
    groups.retain(|_, names| !names.is_empty());
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).expect("a name")
    }

    fn server(part: u32) -> GroupId {
        GroupId { domain: None, part }
    }

    fn of(domain: &str, part: u32) -> GroupId {
        GroupId {
            domain: Some(name(domain)),
            part,
        }
    }

    /// A server with the Hosted domain example.org and `clients` names of
    /// mail clients in it.
    fn hosts(clients: usize) -> HostSet {
        let mut hosts = HostSet::new(name("mail.example.com")).expect("short enough");
        let clients = (0..clients)
            .map(|index| name(&format!("c{index:03}.example.org")))
            .collect();
        hosts
            .add_domain(&name("example.org"), &clients)
            .expect("short enough");
        hosts
    }

    #[test]
    fn the_server_and_each_domain_have_a_group_each() {
        let groups = groups(&hosts(1), std::iter::empty());
        assert_eq!(
            groups.keys().cloned().collect::<Vec<_>>(),
            [server(0), of("example.org", 0)]
        );
        assert_eq!(
            groups[&server(0)],
            [name("mail.example.com"), name("content.mail.example.com")]
        );
    }

    #[test]
    fn a_group_with_too_many_names_is_split() {
        let hosts = hosts(2 * CERTIFICATE_NAMES_MAX);
        let groups = groups(&hosts, std::iter::empty());
        assert_eq!(groups.len(), 4);
        for names in groups.values() {
            assert!(names.len() <= CERTIFICATE_NAMES_MAX);
        }
        let all: BTreeSet<_> = groups.values().flatten().collect();
        assert_eq!(all.len(), hosts.iter().count(), "each name once");
        assert_eq!(all.len(), groups.values().map(Vec::len).sum::<usize>());
    }

    #[test]
    fn a_new_name_changes_one_group() {
        let before = groups(&hosts(2 * CERTIFICATE_NAMES_MAX), std::iter::empty());
        // In front of all the others in the order of names.
        let mut hosts = hosts(2 * CERTIFICATE_NAMES_MAX);
        hosts
            .add_domain(&name("example.org"), &[name("a.example.org")].into())
            .expect("short enough");
        let after = groups(&hosts, before.iter().map(|(id, names)| (id, &names[..])));
        let changed: Vec<_> = after
            .iter()
            .filter(|(id, names)| before.get(id) != Some(names))
            .collect();
        assert_eq!(changed.len(), 1, "{changed:?}");
        assert!(changed[0].1.contains(&name("a.example.org")));
    }

    #[test]
    fn names_gone_leave_their_group_and_an_empty_one_is_no_more() {
        let hosts = HostSet::new(name("mail.example.com")).expect("short enough");
        let gone = [name("mta-sts.example.net")];
        let renamed = [name("old.example.com"), name("content.mail.example.com")];
        let held = [(of("example.net", 0), &gone[..]), (server(0), &renamed[..])];
        let groups = groups(&hosts, held.iter().map(|(id, names)| (id, *names)));
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[&server(0)],
            [name("mail.example.com"), name("content.mail.example.com")]
        );
    }
}
