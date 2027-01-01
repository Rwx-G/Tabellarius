//! What a Sending identity is made of (FR-47, FR-48): its name, which is its
//! login, its type, the addresses it sends as, the networks it signs in from
//! and its limits.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::address::{Address, InvalidAddress, check_dot_string, unquoted};
use crate::host::DomainName;
use crate::limits::{
    SENDING_IDENTITY_NAME_MAX_LEN, SENDING_QUEUE_EXPIRY_DEFAULT, SENDING_QUEUE_EXPIRY_MAX,
    SENDING_QUEUE_EXPIRY_MIN, SENDING_RECIPIENTS_PER_DAY_DEFAULT,
    SENDING_RECIPIENTS_PER_HOUR_DEFAULT, SENDING_RECIPIENTS_PER_MESSAGE_DEFAULT,
    SENDING_RECIPIENTS_PER_MESSAGE_MAX, SENDING_RECIPIENTS_PER_MINUTE_DEFAULT,
    SENDING_RECIPIENTS_RATE_MAX,
};
use crate::peer::is_of_no_host;

/// What stands for any run of characters in an [`AllowedSender`].
const WILDCARD: char = '*';

/// The bits before the IPv4 address in an IPv6 one it is mapped into.
const MAPPED_PREFIX: u8 = 96;

/// Has a type stored as its text, which must be in the form it is written in.
macro_rules! stored_as_text {
    ($type:ty, $error:ty) => {
        impl TryFrom<String> for $type {
            type Error = String;

            fn try_from(text: String) -> Result<Self, String> {
                let read = <$type>::parse_typed(&text)
                    .map_err(|rule: $error| format!("`{}`: {rule}", text.escape_debug()))?;
                if read.to_string() != text {
                    return Err(format!("`{}` is in another form", text.escape_debug()));
                }
                Ok(read)
            }
        }

        impl From<$type> for String {
            fn from(value: $type) -> Self {
                value.to_string()
            }
        }
    };
}

/// The name of a Sending identity, which it signs in with. It has no `@`, so
/// it is never the address of an account.
///
/// ```
/// use tabellarius_types::sending::SendingIdentityName;
///
/// let name = SendingIdentityName::parse_typed("Shop-01").expect("a name");
/// assert_eq!(name.as_str(), "shop-01");
/// assert!(SendingIdentityName::parse_typed("shop@example.org").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SendingIdentityName(String);

/// Why a text is no [`SendingIdentityName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the name of a Sending identity has 1 to {SENDING_IDENTITY_NAME_MAX_LEN} ASCII letters, digits, `-`, `_` and `.`, and begins and ends with a letter or a digit"
)]
pub struct InvalidSendingIdentityName;

impl SendingIdentityName {
    /// Reads `text` in any case.
    pub fn parse_typed(text: &str) -> Result<Self, InvalidSendingIdentityName> {
        let bytes = text.as_bytes();
        let at_the_ends = [bytes.first(), bytes.last()];
        let is_name = bytes.len() <= SENDING_IDENTITY_NAME_MAX_LEN
            && at_the_ends
                .iter()
                .all(|byte| byte.is_some_and(u8::is_ascii_alphanumeric))
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(byte));
        is_name
            .then(|| Self(text.to_ascii_lowercase()))
            .ok_or(InvalidSendingIdentityName)
    }

    /// The name, in lowercase.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SendingIdentityName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

stored_as_text!(SendingIdentityName, InvalidSendingIdentityName);

/// What a Sending identity sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum SendingIdentityType {
    /// Messages each caused by something its recipient did.
    Transactional,
    /// Messages to the subscribers of a list.
    List,
}

/// A text names no [`SendingIdentityType`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the type of a Sending identity is one of: {}", SendingIdentityType::ALL.map(SendingIdentityType::name).join(", "))]
pub struct InvalidSendingIdentityType;

impl SendingIdentityType {
    /// Every type.
    pub const ALL: [Self; 2] = [Self::Transactional, Self::List];

    /// Its name, never given to another.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Transactional => "transactional",
            Self::List => "list",
        }
    }

    /// The type whose name is `text`.
    pub fn parse_typed(text: &str) -> Result<Self, InvalidSendingIdentityType> {
        Self::ALL
            .into_iter()
            .find(|of| of.name() == text)
            .ok_or(InvalidSendingIdentityType)
    }
}

impl fmt::Display for SendingIdentityType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

stored_as_text!(SendingIdentityType, InvalidSendingIdentityType);

/// An address a Sending identity may send as, or a pattern of them: one `*` in
/// the local part stands for any run of characters, an empty one too. The
/// domain is the one it names, and none below it.
///
/// ```
/// use tabellarius_types::sending::AllowedSender;
///
/// let sender = AllowedSender::parse_typed("News-*@Example.org").expect("a pattern");
/// assert_eq!(sender.to_string(), "news-*@example.org");
/// assert!(AllowedSender::parse_typed("*@*.example.org").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AllowedSender {
    domain: DomainName,
    local_part: String,
}

/// Why a text is no [`AllowedSender`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAllowedSender {
    /// It is neither an address nor would be one with something for its `*`.
    #[error(transparent)]
    Address(#[from] InvalidAddress),
    /// It has more than one `*`.
    #[error("an allowed sender has at most one `{WILDCARD}`")]
    Wildcards,
}

impl AllowedSender {
    /// Reads `text` as a person types it, its domain as
    /// [`DomainName::parse_typed`] does.
    pub fn parse_typed(text: &str) -> Result<Self, InvalidAllowedSender> {
        let (local_part, domain) = text.rsplit_once('@').ok_or(InvalidAddress::NoDomain)?;
        check_dot_string(local_part)?;
        if local_part.matches(WILDCARD).count() > 1 {
            return Err(InvalidAllowedSender::Wildcards);
        }
        let domain = DomainName::parse_typed(domain).map_err(InvalidAddress::from)?;
        if local_part.len() + 1 + domain.as_str().len() > Address::MAX_LEN {
            return Err(InvalidAddress::TooLong.into());
        }
        Ok(Self {
            domain,
            local_part: local_part.to_ascii_lowercase(),
        })
    }

    /// Whether `address`, as a message or its envelope writes it, is one of
    /// those. Neither case nor quotes tell two apart. A `*` stands for ASCII
    /// characters alone, those shown with a glyph: what is hidden or foreign in
    /// an address would say something else to its reader than to the Operator.
    ///
    /// ```
    /// use tabellarius_types::sending::AllowedSender;
    ///
    /// let sender = AllowedSender::parse_typed("news-*@example.org").expect("a pattern");
    /// assert!(sender.allows("\"News-01\"@EXAMPLE.org"));
    /// assert!(!sender.allows("news@example.org"));
    /// ```
    pub fn allows(&self, address: &str) -> bool {
        let Some((local_part, domain)) = address.rsplit_once('@') else {
            return false;
        };
        let local_part = unquoted(local_part).to_ascii_lowercase();
        let is_allowed = match self.local_part.split_once(WILDCARD) {
            Some((start, end)) => local_part
                .strip_prefix(start)
                .and_then(|rest| rest.strip_suffix(end))
                .is_some_and(|run| run.bytes().all(|byte| byte.is_ascii_graphic())),
            None => local_part == self.local_part,
        };
        is_allowed && DomainName::parse_typed(domain).is_ok_and(|domain| domain == self.domain)
    }

    /// The part before the `@`, with its `*` if it has one.
    pub fn local_part(&self) -> &str {
        &self.local_part
    }

    /// The part after the `@`.
    pub fn domain(&self) -> &DomainName {
        &self.domain
    }
}

impl fmt::Display for AllowedSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}@{}", self.local_part, self.domain)
    }
}

stored_as_text!(AllowedSender, InvalidAllowedSender);

/// A network a Sending identity signs in from: one address or all those that
/// begin with the same bits. An IPv4 one mapped into IPv6 is the IPv4 one.
///
/// ```
/// use tabellarius_types::sending::SourceNetwork;
///
/// let network = SourceNetwork::parse_typed("::ffff:192.0.2.0/120").expect("a network");
/// assert_eq!(network.to_string(), "192.0.2.0/24");
/// assert!(network.contains("192.0.2.9".parse().expect("an address")));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SourceNetwork {
    address: IpAddr,
    prefix: u8,
}

/// Why a text is no [`SourceNetwork`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSourceNetwork {
    /// It is neither an address nor one with a prefix it can have.
    #[error("a source is an IPv4 or IPv6 address, or a network such as 192.0.2.0/24")]
    Form,
    /// Its prefix is 0.
    #[error("a network with a prefix of 0 is every address: leave the sources out for that")]
    Everything,
    /// It is a network of IPv6 that begins inside the mapped addresses and
    /// ends outside.
    #[error(
        "a network of IPv4 addresses mapped into IPv6 has a prefix of at least {MAPPED_PREFIX}"
    )]
    MappedPrefix,
    /// Its address has bits after its prefix.
    #[error("the address of a network has no bit after its prefix")]
    HostBits,
    /// No client connects from it.
    #[error("no client connects from an address that is unspecified, multicast or broadcast")]
    NoHost,
}

const fn bits(address: &IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// The first `prefix` bits of `address`, as a number.
fn first_bits(address: IpAddr, prefix: u8) -> u128 {
    let value = match address {
        IpAddr::V4(address) => address.to_bits().into(),
        IpAddr::V6(address) => address.to_bits(),
    };
    let dropped = bits(&address) - prefix;
    value.checked_shr(dropped.into()).unwrap_or(0)
}

impl SourceNetwork {
    /// Reads an address, or one followed by `/` and the length of the prefix.
    pub fn parse_typed(text: &str) -> Result<Self, InvalidSourceNetwork> {
        use InvalidSourceNetwork::{Everything, Form, HostBits, MappedPrefix, NoHost};

        let (typed, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let typed: IpAddr = typed.parse().map_err(|_| Form)?;
        let prefix = match prefix {
            Some(prefix) => prefix
                .parse()
                .ok()
                .filter(|&length: &u8| length <= bits(&typed) && length.to_string() == prefix)
                .ok_or(Form)?,
            None => bits(&typed),
        };
        let address = typed.to_canonical();
        let prefix = match prefix {
            0 => return Err(Everything),
            _ if address.is_ipv4() == typed.is_ipv4() => prefix,
            MAPPED_PREFIX => return Err(Everything),
            _ => prefix.checked_sub(MAPPED_PREFIX).ok_or(MappedPrefix)?,
        };
        let is_one = prefix == bits(&address);
        if address.is_multicast() || (is_one && is_of_no_host(&address)) {
            return Err(NoHost);
        }
        let network = Self { address, prefix };
        let rest = u32::from(bits(&address) - prefix);
        let whole = first_bits(address, bits(&address));
        if first_bits(address, prefix).checked_shl(rest) != Some(whole) {
            return Err(HostBits);
        }
        Ok(network)
    }

    /// Whether `client` is in it.
    pub fn contains(&self, client: IpAddr) -> bool {
        let client = client.to_canonical();
        client.is_ipv4() == self.address.is_ipv4()
            && first_bits(client, self.prefix) == first_bits(self.address, self.prefix)
    }
}

/// One address is shown without its prefix.
impl fmt::Display for SourceNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.address)?;
        if self.prefix != bits(&self.address) {
            write!(formatter, "/{}", self.prefix)?;
        }
        Ok(())
    }
}

stored_as_text!(SourceNetwork, InvalidSourceNetwork);

/// What a Sending identity may send: recipients in a minute, an hour, a day
/// and a message, and how long its mail waits in the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingLimits {
    /// Recipients in a minute.
    pub per_minute: u32,
    /// Recipients in an hour.
    pub per_hour: u32,
    /// Recipients in a day.
    pub per_day: u32,
    /// Recipients of one message.
    pub per_message: u32,
    /// The seconds after which mail that was not delivered is given up.
    pub queue_expiry_seconds: u32,
}

/// A limit is outside what it can be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSendingLimits {
    /// Of the recipients in some time.
    #[error(
        "the limit of recipients in a minute, an hour or a day is between 1 and {SENDING_RECIPIENTS_RATE_MAX}"
    )]
    Rate,
    /// Of the recipients of a message.
    #[error(
        "the limit of recipients of a message is between 1 and {SENDING_RECIPIENTS_PER_MESSAGE_MAX}"
    )]
    PerMessage,
    /// Of the time in the queue.
    #[error(
        "mail waits in the queue between {} and {} seconds",
        SENDING_QUEUE_EXPIRY_MIN.as_secs(),
        SENDING_QUEUE_EXPIRY_MAX.as_secs()
    )]
    QueueExpiry,
}

impl Default for SendingLimits {
    fn default() -> Self {
        Self {
            per_minute: SENDING_RECIPIENTS_PER_MINUTE_DEFAULT,
            per_hour: SENDING_RECIPIENTS_PER_HOUR_DEFAULT,
            per_day: SENDING_RECIPIENTS_PER_DAY_DEFAULT,
            per_message: SENDING_RECIPIENTS_PER_MESSAGE_DEFAULT,
            queue_expiry_seconds: SENDING_QUEUE_EXPIRY_DEFAULT.as_secs() as u32,
        }
    }
}

impl SendingLimits {
    /// Says which of them is outside what it can be, if one is.
    pub fn check(&self) -> Result<(), InvalidSendingLimits> {
        let rates = [self.per_minute, self.per_hour, self.per_day];
        if !rates
            .iter()
            .all(|rate| (1..=SENDING_RECIPIENTS_RATE_MAX).contains(rate))
        {
            return Err(InvalidSendingLimits::Rate);
        }
        if !(1..=SENDING_RECIPIENTS_PER_MESSAGE_MAX).contains(&self.per_message) {
            return Err(InvalidSendingLimits::PerMessage);
        }
        let expiry = Duration::from_secs(self.queue_expiry_seconds.into());
        if !(SENDING_QUEUE_EXPIRY_MIN..=SENDING_QUEUE_EXPIRY_MAX).contains(&expiry) {
            return Err(InvalidSendingLimits::QueueExpiry);
        }
        Ok(())
    }

    /// Whether a message may have more recipients than some time allows: one
    /// with as many can never be sent.
    pub fn message_exceeds_a_rate(&self) -> bool {
        let rates = [self.per_minute, self.per_hour, self.per_day];
        rates.iter().any(|&rate| rate < self.per_message)
    }
}

impl fmt::Display for SendingLimits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/minute, {}/hour, {}/day, {}/message, {} s in the queue",
            self.per_minute,
            self.per_hour,
            self.per_day,
            self.per_message,
            self.queue_expiry_seconds
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::InvalidDomainName;

    #[test]
    fn a_name_is_a_login_in_lowercase_and_never_an_address() {
        let longest = "a".repeat(SENDING_IDENTITY_NAME_MAX_LEN);
        for (text, name) in [
            ("shop", "shop"),
            ("Shop.EU_2-b", "shop.eu_2-b"),
            ("7", "7"),
            (&longest, &longest),
        ] {
            let read = SendingIdentityName::parse_typed(text).expect(text);
            assert_eq!(read.as_str(), name);
        }
        let too_long = format!("{longest}a");
        for text in [
            "",
            " shop",
            "shop@example.org",
            "-shop",
            "shop.",
            "_",
            "sh op",
            "sh\u{f6}p",
            "a/b",
            &too_long,
        ] {
            assert!(SendingIdentityName::parse_typed(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_sender_has_one_wildcard_at_most_and_a_domain_without_one() {
        for (text, form) in [
            ("shop@example.org", "shop@example.org"),
            ("*@Example.ORG", "*@example.org"),
            ("News-*@b\u{fc}cher.example", "news-*@xn--bcher-kva.example"),
            ("a.*@example.org", "a.*@example.org"),
            ("orders+eu@example.org", "orders+eu@example.org"),
        ] {
            let read = AllowedSender::parse_typed(text).expect(text);
            assert_eq!(read.to_string(), form);
        }
        let longest = format!("{}@{}a.org", "a".repeat(64), "a.".repeat(92));
        assert_eq!(longest.len(), Address::MAX_LEN);
        assert!(AllowedSender::parse_typed(&longest).is_ok());
        for (text, rule) in [
            ("shop", InvalidAddress::NoDomain.into()),
            ("@example.org", InvalidAddress::LocalPartLength.into()),
            ("a*b*@example.org", InvalidAllowedSender::Wildcards),
            ("a..b@example.org", InvalidAddress::LocalPartDots.into()),
            (
                "\"a b\"@example.org",
                InvalidAddress::LocalPartCharacter.into(),
            ),
            (
                "*@*.example.org",
                InvalidAddress::Domain(InvalidDomainName::LabelCharacter).into(),
            ),
            (
                &format!("{}.{longest}", "a".repeat(9)),
                InvalidAddress::LocalPartLength.into(),
            ),
            (
                &longest.replace("a.org", "aaa.org"),
                InvalidAddress::TooLong.into(),
            ),
        ] {
            assert_eq!(AllowedSender::parse_typed(text), Err(rule), "{text}");
        }
    }

    #[test]
    fn a_sender_is_allowed_in_every_way_it_is_written_and_no_other_is() {
        for (allowed, address, expected) in [
            ("shop@example.org", "Shop@Example.ORG", true),
            ("shop@example.org", "\"sh\\op\"@example.org.", true),
            ("shop@example.org", "shop+a@example.org", false),
            ("shop@example.org", "shop@mail.example.org", false),
            ("shop@example.org", "shop@example.net", false),
            ("shop@example.org", "shop", false),
            ("shop@example.org", "", false),
            ("shop@example.org", "shop@example.net@example.org", false),
            ("a@b\u{fc}cher.example", "a@B\u{dc}CHER.example", true),
            ("a@b\u{fc}cher.example", "a@xn--bcher-kva.example", true),
            ("*@example.org", "anybody@example.org", true),
            ("*@example.org", "\"a@b\"@example.org", true),
            ("*@example.org", "a@[192.0.2.1]", false),
            ("*@example.org", "ann\u{e9}@example.org", false),
            ("*@example.org", "\"a b\"@example.org", false),
            ("news-*@example.org", "news-@example.org", true),
            ("news-*@example.org", "news@example.org", false),
            ("a*a@example.org", "aa@example.org", true),
            ("a*a@example.org", "a@example.org", false),
            ("a*b@example.org", "axxb@example.org", true),
            ("a*b@example.org", "axxbc@example.org", false),
            // Its `*` is one of the pattern, not one of the address alone.
            ("a@example.org", "*@example.org", false),
        ] {
            let sender = AllowedSender::parse_typed(allowed).expect(allowed);
            assert_eq!(sender.allows(address), expected, "{allowed}: {address}");
        }
    }

    #[test]
    fn a_source_is_an_address_or_a_whole_network() {
        for (text, form) in [
            ("192.0.2.1", "192.0.2.1"),
            ("192.0.2.1/32", "192.0.2.1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
            ("128.0.0.0/1", "128.0.0.0/1"),
            ("2001:DB8::/32", "2001:db8::/32"),
            ("2001:db8::1", "2001:db8::1"),
            ("127.0.0.1", "127.0.0.1"),
        ] {
            let read = SourceNetwork::parse_typed(text).expect(text);
            assert_eq!(read.to_string(), form);
        }
        use InvalidSourceNetwork::{Everything, Form, HostBits, MappedPrefix, NoHost};
        for (text, rule) in [
            ("", Form),
            ("app.example.org", Form),
            ("192.0.2.0/33", Form),
            ("192.0.2.0/024", Form),
            ("192.0.2.0/+24", Form),
            ("192.0.2.0/", Form),
            ("fe80::1%eth0", Form),
            ("0.0.0.0/0", Everything),
            ("::/0", Everything),
            ("::ffff:0:0/96", Everything),
            ("::ffff:0:0/95", MappedPrefix),
            ("::ffff:192.0.2.0/24", MappedPrefix),
            ("192.0.2.5/24", HostBits),
            ("2001:db8::1/64", HostBits),
            ("0.0.0.0", NoHost),
            ("::", NoHost),
            ("255.255.255.255", NoHost),
            ("224.0.0.0/4", NoHost),
            ("ff02::1", NoHost),
        ] {
            assert_eq!(SourceNetwork::parse_typed(text), Err(rule), "{text}");
        }
    }

    #[test]
    fn a_network_holds_the_addresses_with_its_first_bits() {
        let holds = |network: &str, client: &str| {
            let network = SourceNetwork::parse_typed(network).expect("a network");
            network.contains(client.parse().expect("an address"))
        };
        assert!(holds("192.0.2.0/24", "192.0.2.255"));
        assert!(holds("192.0.2.0/24", "::ffff:192.0.2.1"));
        assert!(!holds("192.0.2.0/24", "192.0.3.0"));
        assert!(holds("192.0.2.1", "192.0.2.1"));
        assert!(!holds("192.0.2.1", "192.0.2.2"));
        assert!(holds("2001:db8::/32", "2001:db8:ffff::1"));
        assert!(!holds("2001:db8::/32", "2001:db9::"));
        // The same bits, in the other version.
        assert!(!holds("::/1", "0.0.0.1"));
        assert!(!holds("0.0.0.0/1", "::1"));
    }

    #[test]
    fn no_limit_is_none_and_the_defaults_let_a_message_of_their_size_pass() {
        let default = SendingLimits::default();
        assert_eq!(default.check(), Ok(()));
        assert!(!default.message_exceeds_a_rate());
        let changed = |change: fn(&mut SendingLimits, u32), to| {
            let mut limits = default;
            change(&mut limits, to);
            limits.check()
        };
        let rates: [fn(&mut SendingLimits, u32); 3] = [
            |limits, to| limits.per_minute = to,
            |limits, to| limits.per_hour = to,
            |limits, to| limits.per_day = to,
        ];
        for rate in rates {
            let mut limits = default;
            rate(&mut limits, default.per_message - 1);
            assert!(limits.message_exceeds_a_rate());
            assert_eq!(changed(rate, SENDING_RECIPIENTS_RATE_MAX), Ok(()));
            for wrong in [0, SENDING_RECIPIENTS_RATE_MAX + 1] {
                assert_eq!(changed(rate, wrong), Err(InvalidSendingLimits::Rate));
            }
        }
        for wrong in [0, SENDING_RECIPIENTS_PER_MESSAGE_MAX + 1] {
            let refused = changed(|limits, to| limits.per_message = to, wrong);
            assert_eq!(refused, Err(InvalidSendingLimits::PerMessage));
        }
        let [shortest, longest] =
            [SENDING_QUEUE_EXPIRY_MIN, SENDING_QUEUE_EXPIRY_MAX].map(|time| time.as_secs() as u32);
        for (seconds, expected) in [
            (shortest, Ok(())),
            (longest, Ok(())),
            (shortest - 1, Err(InvalidSendingLimits::QueueExpiry)),
            (longest + 1, Err(InvalidSendingLimits::QueueExpiry)),
        ] {
            let found = changed(|limits, to| limits.queue_expiry_seconds = to, seconds);
            assert_eq!(found, expected, "{seconds}");
        }
    }

    #[test]
    fn a_stored_text_is_read_in_its_own_form_alone() {
        let read = |text: &str| AllowedSender::try_from(text.to_owned());
        assert!(read("shop@example.org").is_ok());
        assert!(read("Shop@example.org").is_err());
        assert!(SourceNetwork::try_from("192.0.2.1/32".to_owned()).is_err());
        assert!(SendingIdentityName::try_from("Shop".to_owned()).is_err());
        for of in SendingIdentityType::ALL {
            assert_eq!(SendingIdentityType::try_from(String::from(of)), Ok(of));
        }
        assert!(SendingIdentityType::try_from("bulk".to_owned()).is_err());
    }
}
