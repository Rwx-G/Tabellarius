//! The settings registry of the binary (AD-23): every setting of this
//! build. The crate a setting configures declares it and joins here, in
//! the change that adds it, with a struct of the handles of its section;
//! the settings of the server process itself are declared below.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tabellarius_auth::{Limits, Rate};
use tabellarius_config::{
    Handle, Range, Secret, SecretHandle, SecretSetting, Setting, Settings, SettingsBuilder,
    SettingsRegistry, SettingsRegistryError, TextBounds,
};
use tabellarius_directory::Directory;
use tabellarius_dnscheck::outbound::Sending;
use tabellarius_dnscheck::preflight::{Family, Sources};
use tabellarius_http::{MtaStsPolicies, MtaStsPolicy};
use tabellarius_spam::reputation::{Key, Wanted};
use tabellarius_spam::{FilePolicy, FileRule, Score, Thresholds, TrustedForwarders};
use tabellarius_types::egress::reputation::{InstallType, Provider, Service, Standing, Switch};
use tabellarius_types::host::{DomainName, HostRole, HostSet};
use tabellarius_types::limits::{
    DELIVERY_HISTORY_RETENTION, DELIVERY_HISTORY_RETENTION_MAX, DELIVERY_HISTORY_RETENTION_MIN,
    DRAIN_DEADLINE_DEFAULT, DRAIN_DEADLINE_MAX, DRAIN_DEADLINE_MIN, MESSAGE_SIZE_MAX_DEFAULT_BYTES,
    MTA_STS_MAX_AGE_DEFAULT, MTA_STS_MAX_AGE_MAX, SIGN_IN_ACCOUNT_BURST_DEFAULT, SIGN_IN_BURST_MAX,
    SIGN_IN_BURST_MIN, SIGN_IN_INTERVAL_DEFAULT, SIGN_IN_INTERVAL_MAX, SIGN_IN_INTERVAL_MIN,
    SIGN_IN_KNOWN_SOURCE_FOR, SIGN_IN_SOURCE_BURST_DEFAULT, SMTP_MESSAGE_SIZE_MAX_BYTES,
    SMTP_MESSAGE_SIZE_MIN_BYTES, SPAM_JUNK_THRESHOLD_DEFAULT, SPAM_REFUSAL_THRESHOLD_DEFAULT,
    SPAM_THRESHOLD_MAX, SPAM_VOTERS_MIN_ORGANIZATION, SPAM_VOTERS_MIN_PERSONAL,
    SUPPRESSION_LIST_RETENTION, SUPPRESSION_LIST_RETENTION_MAX, SUPPRESSION_LIST_RETENTION_MIN,
};
use tabellarius_types::peer::TrustedRelays;

const DRAIN_DEADLINE: Setting<Duration> = Setting {
    key: "server.drain_deadline",
    reason: "how long a stop lets the work under way end: a short restart cuts more of it",
    default: DRAIN_DEADLINE_DEFAULT,
    bounds: Range {
        min: DRAIN_DEADLINE_MIN,
        max: DRAIN_DEADLINE_MAX,
    },
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const TLS_FLOOR: Setting<String> = Setting {
    key: "tls.floor",
    reason: "the lowest version of TLS accepted: 1.3 keeps out the clients and mail servers that only know 1.2",
    default: tabellarius_tls::DEFAULT_FLOOR,
    bounds: TextBounds::rule(
        tabellarius_tls::allows_floor,
        tabellarius_tls::describe_floor,
    ),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

const TLS_GROUPS: Setting<String> = Setting {
    key: "tls.groups",
    reason: "the key exchange groups accepted; a client that connects chooses among them; SMTP always accepts a classical one too, and a mail server is offered the default classical ones after these where its mail would leave in plaintext otherwise",
    default: tabellarius_tls::DEFAULT_GROUPS,
    bounds: TextBounds::rule(
        tabellarius_tls::allows_groups,
        tabellarius_tls::describe_groups,
    ),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

const TLS_SUITES: Setting<String> = Setting {
    key: "tls.suites",
    reason: "the cipher suites accepted, the preferred first: the server chooses the first one the client knows too; a mail server is offered the default ones of TLS 1.2 after these, and every default one where its mail would leave in plaintext otherwise",
    default: tabellarius_tls::DEFAULT_SUITES,
    bounds: TextBounds::rule(
        tabellarius_tls::allows_suites,
        tabellarius_tls::describe_suites,
    ),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

/// The `tls` section: what a handshake may negotiate.
#[derive(Clone)]
pub(crate) struct TlsSettings {
    floor: Handle<String>,
    groups: Handle<String>,
    suites: Handle<String>,
}

impl TlsSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            floor: settings.register(TLS_FLOOR),
            groups: settings.register(TLS_GROUPS),
            suites: settings.register(TLS_SUITES),
        }
    }

    /// The section as the crate `tls` reads it, at each handshake.
    pub(crate) fn source(&self) -> tabellarius_tls::PolicySource {
        let section = self.clone();
        Arc::new(move || tabellarius_tls::PolicyText {
            floor: section.floor.get(),
            groups: section.groups.get(),
            suites: section.suites.get(),
        })
    }
}

const ACME_CONTACT: Setting<String> = Setting {
    key: "acme.contact",
    reason: "the address the certification authority may write to; no certificate is asked for before it is set, and setting it accepts the terms of service of that authority",
    default: "",
    bounds: TextBounds::rule(
        tabellarius_acme::allows_contact,
        tabellarius_acme::describe_contact,
    ),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: true,
};

const ACME_DIRECTORY: Setting<String> = Setting {
    key: "acme.directory",
    reason: "the certification authority asked for certificates, by the URL of its ACME directory; when it changes, every certificate is ordered again from the new one, and the old ones stay in use until then",
    default: tabellarius_acme::DEFAULT_DIRECTORY,
    bounds: TextBounds::rule(
        tabellarius_acme::allows_directory,
        tabellarius_acme::describe_directory,
    ),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

const ACME_KEY_TYPE: Setting<String> = Setting {
    key: "acme.key_type",
    reason: "the type of the key of the next certificates; those in use keep theirs",
    default: tabellarius_acme::DEFAULT_KEY_TYPE.name(),
    bounds: TextBounds::rule(
        tabellarius_acme::allows_key_type,
        tabellarius_acme::describe_key_type,
    ),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const ACME_DNS_NAMES: Setting<String> = Setting {
    key: "acme.dns_names",
    reason: "the host names verified through a DNS record you publish, for those a certification authority cannot reach on port 443 or 80; `tabellarius admin certificates list` shows each record, and every renewal asks for another one; a name that is not one of the server has no effect",
    default: "",
    bounds: TextBounds::rule(
        tabellarius_acme::allows_dns_names,
        tabellarius_acme::describe_dns_names,
    ),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

/// The `acme` section: how certificates are obtained.
#[derive(Clone)]
pub(crate) struct AcmeSettings {
    contact: Handle<String>,
    directory: Handle<String>,
    key_type: Handle<String>,
    dns_names: Handle<String>,
}

impl AcmeSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            contact: settings.register(ACME_CONTACT),
            directory: settings.register(ACME_DIRECTORY),
            key_type: settings.register(ACME_KEY_TYPE),
            dns_names: settings.register(ACME_DNS_NAMES),
        }
    }

    /// The section as the crate `acme` reads it, at each attempt.
    pub(crate) fn source(&self) -> tabellarius_acme::SettingsSource {
        let section = self.clone();
        Arc::new(move || tabellarius_acme::Settings {
            contact: section.contact.get(),
            directory: section.directory.get(),
            key_type: section.key_type.get(),
            dns_names: section.dns_names.get(),
        })
    }
}

const MTA_STS_MAX_AGE: Setting<Duration> = Setting {
    key: "mta_sts.max_age",
    reason: "how long a mail server that sends to a Hosted domain keeps the MTA-STS policy it read: longer protects better against someone who hides the next one, and makes a mistake in the policy last longer",
    default: MTA_STS_MAX_AGE_DEFAULT,
    bounds: Range {
        min: Duration::ZERO,
        max: MTA_STS_MAX_AGE_MAX,
    },
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

const HISTORY_RETENTION: Setting<Duration> = Setting {
    key: "outbound.history_retention",
    reason: "how long the server remembers what became of a message it sent, from the moment nobody waits for it: longer answers later questions, and keeps for longer who wrote to whom",
    default: DELIVERY_HISTORY_RETENTION,
    bounds: Range {
        min: DELIVERY_HISTORY_RETENTION_MIN,
        max: DELIVERY_HISTORY_RETENTION_MAX,
    },
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const SUPPRESSION_RETENTION: Setting<Duration> = Setting {
    key: "outbound.suppression_retention",
    reason: "how long a Sending identity writes no more to an address whose server said that it is none, from the first time it said so: longer writes to fewer addresses that are still none, and a mailbox that came back waits longer",
    default: SUPPRESSION_LIST_RETENTION,
    bounds: Range {
        min: SUPPRESSION_LIST_RETENTION_MIN,
        max: SUPPRESSION_LIST_RETENTION_MAX,
    },
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const CONTENT_HOST_NAME: Setting<String> = Setting {
    key: "content.host_name",
    reason: "the host the content of messages is served under, on an origin without any session; by default `content` below the name of the server; a name in a domain that serves nothing else keeps that content further from the webmail, and one that is a name of something else puts it at risk; publish the addresses of the server for the name before you set it",
    default: "",
    bounds: TextBounds::rule(allows_content_host, describe_content_host),
    needs_restart: true,
    weakens_security: true,
    public: false,
    personal: false,
};

fn allows_content_host(text: &str) -> bool {
    text.is_empty() || DomainName::parse(text).is_ok_and(|name| name.as_str() == text)
}

fn describe_content_host() -> String {
    "a host name in lowercase, in the form the DNS holds, without a final dot, or nothing"
        .to_owned()
}

/// The `content` section: where the content of messages is served.
pub(crate) struct ContentSettings {
    host_name: Handle<String>,
}

impl ContentSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            host_name: settings.register(CONTENT_HOST_NAME),
        }
    }

    /// The name that is set for the content of messages, when `all`, every name
    /// of the server, does not have it for something else: that would give the
    /// content of messages the origin of a session, or take the policy of a
    /// Hosted domain away.
    pub(crate) fn host_among(&self, all: &HostSet) -> Option<DomainName> {
        let name = self.host_name.get();
        let host = DomainName::parse(&name).ok()?;
        let Some(refusal) = content_host_refusal(CONTENT_HOST_NAME.key, &name, all) else {
            return Some(host);
        };
        tracing::error!(
            setting = CONTENT_HOST_NAME.key,
            used = %all.content_host(),
            "the content of messages needs a name of its own, and the one that is set is not taken: {refusal}"
        );
        None
    }
}

/// Why the setting `key` cannot be `value` while the server has the names
/// `all`, which no rule on the value alone can tell.
pub(crate) fn content_host_refusal(key: &str, value: &str, all: &HostSet) -> Option<String> {
    if key != CONTENT_HOST_NAME.key {
        return None;
    }
    // Nothing stands for the default, which a Hosted domain may have taken while
    // another name was set.
    let name = if value.is_empty() {
        all.default_content_host().ok()?
    } else {
        DomainName::parse(value).ok()?
    };
    let host = all
        .get(&name)
        .filter(|host| host.role != HostRole::Content)?;
    Some(match &host.domain {
        Some(domain) => format!("{name} is a name of the Hosted domain {domain}"),
        None => format!("{name} is the mail host"),
    })
}

/// The `mta_sts` section: what the policies of all Hosted domains share.
#[derive(Clone)]
pub(crate) struct MtaStsSettings {
    max_age: Handle<Duration>,
}

impl MtaStsSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            max_age: settings.register(MTA_STS_MAX_AGE),
        }
    }

    /// The policies of the Hosted domains of `directory`, read at each
    /// request.
    pub(crate) fn policies(&self, directory: Arc<Directory>) -> MtaStsPolicies {
        let max_age = self.max_age.clone();
        Arc::new(move |domain| {
            Some(MtaStsPolicy {
                mode: directory.snapshot().mta_sts_mode(domain)?,
                max_age: max_age.get(),
            })
        })
    }
}

const SMTP_INBOUND_MAX_MESSAGE_SIZE: Setting<i64> = Setting {
    key: "smtp.inbound.max_message_size",
    reason: "the largest message taken from another mail server, or added by a mail client, in bytes: a larger one is refused for good, and each one takes that much memory while it is delivered",
    default: MESSAGE_SIZE_MAX_DEFAULT_BYTES as i64,
    bounds: Range {
        min: SMTP_MESSAGE_SIZE_MIN_BYTES as i64,
        max: SMTP_MESSAGE_SIZE_MAX_BYTES as i64,
    },
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const SMTP_INBOUND_TRUSTED_RELAYS: Setting<String> = Setting {
    key: "smtp.inbound.trusted_relays",
    reason: "the addresses of the mail servers believed when they say, with XFORWARD or XCLIENT, which client a message comes from: list the previous server while it still relays mail to this one, and remove it afterwards; a change holds for the connections opened after it",
    default: "",
    bounds: TextBounds::rule(TrustedRelays::allows, TrustedRelays::describe),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

/// The `smtp.inbound` section: the mail that comes from other servers.
#[derive(Clone)]
pub(crate) struct SmtpInboundSettings {
    max_message_size: Handle<i64>,
    trusted_relays: Handle<String>,
}

impl SmtpInboundSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            max_message_size: settings.register(SMTP_INBOUND_MAX_MESSAGE_SIZE),
            trusted_relays: settings.register(SMTP_INBOUND_TRUSTED_RELAYS),
        }
    }

    /// The largest message, in bytes, read at each one.
    pub(crate) fn largest_message(&self) -> usize {
        // The bounds of the setting are far from the ends of both types.
        usize::try_from(self.max_message_size.get()).unwrap_or(MESSAGE_SIZE_MAX_DEFAULT_BYTES)
    }

    /// The Trusted relays, read at each connection.
    pub(crate) fn trusted_relays(&self) -> TrustedRelays {
        // The registry takes no other text. Nobody is trusted for one.
        TrustedRelays::parse(&self.trusted_relays.get()).unwrap_or_default()
    }
}

const OUTBOUND_SENDING: Setting<String> = Setting {
    key: "outbound.sending",
    reason: "whether mail may leave the server, and which checks of the host did not pass when it was let out: `tabellarius admin outbound enable` makes them and turns it on",
    default: "off",
    bounds: TextBounds::rule(
        |text| text.parse::<Sending>().is_ok(),
        || {
            "`off`; `tabellarius admin outbound enable` alone writes anything else, after its checks"
                .to_owned()
        },
    ),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

const OUTBOUND_SOURCE_IPV4: Setting<String> = Setting {
    key: Sources::setting(Family::Ipv4),
    reason: "the address mail leaves from over IPv4, for a host that has several: receivers judge the server by it; empty, the host chooses",
    default: "",
    bounds: TextBounds::rule(
        |text| text.is_empty() || text.parse().is_ok_and(Sources::allows_ipv4),
        || "one IPv4 address of this host that leads outside, or nothing".to_owned(),
    ),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const OUTBOUND_SOURCE_IPV6: Setting<String> = Setting {
    key: Sources::setting(Family::Ipv6),
    reason: "the address mail leaves from over IPv6, for a host that has several or changes them: its reverse DNS has to lead back to it, or IPv6 is not used; empty, the host chooses",
    default: "",
    bounds: TextBounds::rule(
        |text| text.is_empty() || text.parse().is_ok_and(Sources::allows_ipv6),
        || "one public IPv6 address of this host, or nothing".to_owned(),
    ),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

/// The `outbound` section: whether mail may leave, and from where, how long
/// what became of it is known, and how long a dead address is not written to.
#[derive(Clone)]
pub(crate) struct OutboundSettings {
    sending: Handle<String>,
    source_ipv4: Handle<String>,
    source_ipv6: Handle<String>,
    history_retention: Handle<Duration>,
    suppression_retention: Handle<Duration>,
}

impl OutboundSettings {
    /// The key of the setting that lets mail leave.
    pub(crate) const KEY: &'static str = OUTBOUND_SENDING.key;

    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            sending: settings.register(OUTBOUND_SENDING),
            source_ipv4: settings.register(OUTBOUND_SOURCE_IPV4),
            source_ipv6: settings.register(OUTBOUND_SOURCE_IPV6),
            history_retention: settings.register(HISTORY_RETENTION),
            suppression_retention: settings.register(SUPPRESSION_RETENTION),
        }
    }

    /// How long the Delivery history is kept, as it is set at each call.
    pub(crate) fn history_retention(&self) -> Box<dyn Fn() -> Duration + Send + Sync> {
        let set = self.history_retention.clone();
        Box::new(move || set.get())
    }

    /// How long an entry of a Suppression list counts, as it is set at each
    /// call.
    pub(crate) fn suppression_retention(&self) -> Box<dyn Fn() -> Duration + Send + Sync> {
        let set = self.suppression_retention.clone();
        Box::new(move || set.get())
    }

    /// Whether mail may leave now. It may not while an address it has to leave
    /// from is not known.
    pub(crate) fn sending(&self, settings: &Settings) -> Sending {
        match Self::source_trouble(settings) {
            Some(_) => Sending::Off,
            None => self.stored(),
        }
    }

    /// What the stored value of an address, refused at the start, keeps from
    /// being known.
    pub(crate) fn source_trouble(settings: &Settings) -> Option<String> {
        Family::ALL.into_iter().find_map(|family| {
            let key = Sources::setting(family);
            let refusal = settings.refused(key)?;
            Some(format!(
                "the value stored for {key} was refused at the start: {refusal}. Run `tabellarius admin outbound disable`, set it again, then `tabellarius admin outbound enable`"
            ))
        })
    }

    /// What the setting says, whatever the addresses.
    fn stored(&self) -> Sending {
        // The registry takes no other text. Nothing leaves for one.
        self.sending.get().parse().unwrap_or_default()
    }

    /// The addresses mail leaves from now, where they are set.
    pub(crate) fn sources(&self) -> Sources {
        Sources {
            ipv4: self.source_ipv4.get().parse().ok(),
            ipv6: self.source_ipv6(),
        }
    }

    pub(crate) fn source_ipv6(&self) -> Option<Ipv6Addr> {
        self.source_ipv6.get().parse().ok()
    }

    /// Why the setting `key` cannot be `value` now: nobody turns sending on
    /// without the checks, and they were made for the addresses in use.
    pub(crate) fn refusal(&self, settings: &Settings, key: &str, value: &str) -> Option<String> {
        if key == OUTBOUND_SENDING.key {
            let is_off = value.parse() == Ok(Sending::Off);
            return (!is_off).then(|| {
                "`tabellarius admin outbound enable` alone lets mail leave, once it made its checks"
                    .to_owned()
            });
        }
        let is_another = if key == OUTBOUND_SOURCE_IPV4.key {
            value.parse::<Ipv4Addr>().ok() != self.sources().ipv4
        } else if key == OUTBOUND_SOURCE_IPV6.key {
            value.parse::<Ipv6Addr>().ok() != self.sources().ipv6
        } else {
            false
        };
        // Any value takes the place of one that was refused.
        let is_another = is_another || settings.refused(key).is_some();
        (is_another && self.stored().is_on()).then(|| {
            "the checks that let mail leave were about the present address: run `tabellarius admin outbound disable`, change it, then `tabellarius admin outbound enable`"
                .to_owned()
        })
    }
}

const fn spam_threshold(key: &'static str, reason: &'static str, default: i32) -> Setting<i64> {
    Setting {
        key,
        reason,
        default: default as i64,
        bounds: Range {
            min: 1,
            max: SPAM_THRESHOLD_MAX as i64,
        },
        needs_restart: false,
        weakens_security: true,
        public: false,
        personal: false,
    }
}

const SPAM_JUNK_THRESHOLD: Setting<i64> = spam_threshold(
    "spam.junk_threshold",
    "the score from which a message goes to Junk, in points: lower it when spam reaches the Inbox, raise it when wanted mail is found in Junk; a change holds for the messages received after it",
    SPAM_JUNK_THRESHOLD_DEFAULT,
);

const SPAM_REFUSAL_THRESHOLD: Setting<i64> = spam_threshold(
    "spam.refusal_threshold",
    "the score from which a message is refused before it is stored, in points: its sender is told, and its recipients are not, so raise it when the rejection log has wanted mail; a change holds for the messages received after it",
    SPAM_REFUSAL_THRESHOLD_DEFAULT,
);

const SPAM_TRUSTED_FORWARDERS: Setting<String> = Setting {
    key: "spam.trusted_forwarders",
    reason: "the domains whose word is taken for mail they forward or send to a list: a message that breaks the policy of its author's domain on the way is kept when one of them signed that it was authentic before, and anyone who controls one of these domains can then write in the name of anybody, so list only those you would let vouch for a sender; a change holds for the messages received after it",
    default: "",
    bounds: TextBounds::rule(TrustedForwarders::allows, TrustedForwarders::describe),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

const fn file_rule(key: &'static str, reason: &'static str) -> Setting<String> {
    Setting {
        key,
        reason,
        default: FileRule::Refuse.name(),
        bounds: TextBounds::rule(
            |text| FileRule::from_name(text).is_some(),
            || one_of(&FileRule::ALL.map(FileRule::name)),
        ),
        needs_restart: false,
        weakens_security: true,
        public: false,
        personal: false,
    }
}

const SPAM_PROGRAMS: Setting<String> = file_rule(
    "spam.programs",
    "what is done with a message that has a program or a script attached, or a program in an archive: `refuse` tells its sender at once; `score` sends it to Junk, and to the Inbox when the account knows the sender, so anyone who takes over the mailbox of a correspondent can have a program there; a change holds for the messages received after it",
);

const SPAM_MACROS: Setting<String> = file_rule(
    "spam.macros",
    "what is done with a message that has an Office document with macros attached: `refuse` tells its sender at once; `score` sends it to Junk, and to the Inbox when the account knows the sender, for those who work with such documents; a change holds for the messages received after it",
);

const SPAM_SERVER_STATISTICS: Setting<bool> = Setting {
    key: "spam.server_statistics",
    reason: "whether an account that has learned little yet is helped by what the others learned: it is told how common a word is in the spam and in the wanted mail of several accounts, never whose; off, each account has its own examples alone, and what was learned together is deleted",
    default: true,
    bounds: (),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const SPAM_SHADOW_SOURCE: Setting<String> = Setting {
    key: "spam.shadow.source",
    reason: "the address of the live server that sends a copy of its mail to be judged and not delivered, which has to be one of `smtp.inbound.trusted_relays`; while it is set, a sample of the mail of everybody there is kept on this server; emptied, no copy is taken and the sample stays until `tabellarius admin shadow end`",
    default: "",
    bounds: TextBounds::rule(allows_shadow_source, describe_shadow_source),
    needs_restart: false,
    weakens_security: true,
    public: false,
    personal: false,
};

fn allows_shadow_source(text: &str) -> bool {
    text.is_empty() || text.parse::<IpAddr>().is_ok()
}

fn describe_shadow_source() -> String {
    "one IP address, or nothing".to_owned()
}

/// Why the setting `key` cannot be `value` while `relays` are the Trusted relays.
pub(crate) fn shadow_source_refusal(
    key: &str,
    value: &str,
    relays: &TrustedRelays,
) -> Option<String> {
    if key != SPAM_SHADOW_SOURCE.key {
        return None;
    }
    let source = value.parse().ok()?;
    let listed = SMTP_INBOUND_TRUSTED_RELAYS.key;
    (!relays.peer(source).is_trusted_relay())
        .then(|| format!("it is not in the setting {listed}, so add it there first"))
}

/// Which server the Shadow mode takes copies of, read each time.
#[derive(Clone)]
pub(crate) struct ShadowSettings {
    source: Handle<String>,
    inbound: SmtpInboundSettings,
}

impl ShadowSettings {
    /// The key of the setting that turns the mode on.
    pub(crate) const KEY: &'static str = SPAM_SHADOW_SOURCE.key;

    /// The address that is set. While there is one, the mode is on.
    pub(crate) fn source(&self) -> Option<IpAddr> {
        // The registry takes no other text.
        self.source.get().parse().ok()
    }

    /// Whether `peer` may bring copies: it is the source, and a Trusted relay
    /// still.
    pub(crate) fn is_source(&self, peer: IpAddr) -> bool {
        let source = self.source();
        source.is_some_and(|source| source.to_canonical() == peer.to_canonical())
            && self.is_trusted(peer)
    }

    /// Whether `address` is one of the Trusted relays now.
    pub(crate) fn is_trusted(&self, address: IpAddr) -> bool {
        let relays = self.inbound.trusted_relays();
        relays.peer(address).is_trusted_relay()
    }
}

/// The `spam` section: what the filter does with a score and with some files,
/// whom it believes and whom it learns from.
#[derive(Clone)]
pub(crate) struct SpamSettings {
    junk_threshold: Handle<i64>,
    refusal_threshold: Handle<i64>,
    trusted_forwarders: Handle<String>,
    programs: Handle<String>,
    macros: Handle<String>,
    server_statistics: Handle<bool>,
    shadow_source: Handle<String>,
}

impl SpamSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            junk_threshold: settings.register(SPAM_JUNK_THRESHOLD),
            refusal_threshold: settings.register(SPAM_REFUSAL_THRESHOLD),
            trusted_forwarders: settings.register(SPAM_TRUSTED_FORWARDERS),
            programs: settings.register(SPAM_PROGRAMS),
            macros: settings.register(SPAM_MACROS),
            server_statistics: settings.register(SPAM_SERVER_STATISTICS),
            shadow_source: settings.register(SPAM_SHADOW_SOURCE),
        }
    }

    /// What is done with the files that are refused at first, read for each
    /// message.
    pub(crate) fn files(&self) -> impl Fn() -> FilePolicy + Send + Sync + 'static {
        let (programs, macros) = (self.programs.clone(), self.macros.clone());
        // The registry takes no other text. The stricter rule stands for it.
        let rule = |rule: &Handle<String>| FileRule::from_name(&rule.get()).unwrap_or_default();
        move || FilePolicy {
            programs: rule(&programs),
            macros: rule(&macros),
        }
    }

    /// The settings of the Shadow mode, whose source is one of the relays of
    /// `inbound`.
    pub(crate) fn shadow(&self, inbound: &SmtpInboundSettings) -> ShadowSettings {
        ShadowSettings {
            source: self.shadow_source.clone(),
            inbound: inbound.clone(),
        }
    }

    /// The domains believed about the mail they forward, read for each
    /// message.
    pub(crate) fn trusted_forwarders(
        &self,
    ) -> impl Fn() -> TrustedForwarders + Send + Sync + 'static {
        let forwarders = self.trusted_forwarders.clone();
        // The registry takes no other text. Nobody is believed for one.
        move || TrustedForwarders::parse(&forwarders.get()).unwrap_or_default()
    }

    /// Whether an account uses what the others learned, read for each copy.
    pub(crate) fn server_statistics(&self) -> impl Fn() -> bool + Send + Sync + 'static {
        let server_statistics = self.server_statistics.clone();
        move || server_statistics.get()
    }

    /// The thresholds, read for each message.
    pub(crate) fn thresholds(&self) -> impl Fn() -> Thresholds + Send + Sync + 'static {
        let (junk, refusal) = (self.junk_threshold.clone(), self.refusal_threshold.clone());
        let points = |threshold: &Handle<i64>| {
            // The bounds of the settings are far from the ends of both types.
            Score::points(i32::try_from(threshold.get()).unwrap_or(SPAM_THRESHOLD_MAX))
        };
        move || Thresholds {
            junk: points(&junk),
            refusal: points(&refusal),
        }
    }
}

const fn sign_in_burst(key: &'static str, reason: &'static str, default: u32) -> Setting<i64> {
    Setting {
        key,
        reason,
        default: default as i64,
        bounds: Range {
            min: SIGN_IN_BURST_MIN as i64,
            max: SIGN_IN_BURST_MAX as i64,
        },
        needs_restart: false,
        weakens_security: true,
        public: false,
        personal: false,
    }
}

const fn sign_in_time(
    key: &'static str,
    reason: &'static str,
    default: Duration,
    bounds: Range<Duration>,
) -> Setting<Duration> {
    Setting {
        key,
        reason,
        default,
        bounds,
        needs_restart: false,
        weakens_security: true,
        public: false,
        personal: false,
    }
}

const SIGN_IN_INTERVALS: Range<Duration> = Range {
    min: SIGN_IN_INTERVAL_MIN,
    max: SIGN_IN_INTERVAL_MAX,
};

const AUTH_SOURCE_BURST: Setting<i64> = sign_in_burst(
    "auth.limits.source_burst",
    "the failed sign-ins one network may have in a row, over every protocol, before it has to wait: more lets a guesser try more, fewer makes the people who share a network wait for each other",
    SIGN_IN_SOURCE_BURST_DEFAULT,
);

const AUTH_SOURCE_INTERVAL: Setting<Duration> = sign_in_time(
    "auth.limits.source_interval",
    "how long a network that had its failed sign-ins waits for each one more",
    SIGN_IN_INTERVAL_DEFAULT,
    SIGN_IN_INTERVALS,
);

const AUTH_ACCOUNT_BURST: Setting<i64> = sign_in_burst(
    "auth.limits.account_burst",
    "the failed sign-ins one address may have in a row, from all networks together, before those that did not sign in to it lately have to wait: more lets a guesser with many networks try more, fewer lets it keep the owner out of a new network more easily",
    SIGN_IN_ACCOUNT_BURST_DEFAULT,
);

const AUTH_ACCOUNT_INTERVAL: Setting<Duration> = sign_in_time(
    "auth.limits.account_interval",
    "how long an address that had its failed sign-ins waits for each one more",
    SIGN_IN_INTERVAL_DEFAULT,
    SIGN_IN_INTERVALS,
);

const AUTH_KNOWN_SOURCE_FOR: Setting<Duration> = sign_in_time(
    "auth.limits.known_source_for",
    "how long after a sign-in to an account its network is spared the limit of the account: shorter makes an owner who is seldom there wait during an attack, and nothing spares anybody",
    SIGN_IN_KNOWN_SOURCE_FOR,
    Range {
        min: Duration::ZERO,
        max: SIGN_IN_KNOWN_SOURCE_FOR,
    },
);

/// The `auth.limits` section: how often somebody may try to sign in.
#[derive(Clone)]
pub(crate) struct AuthLimitsSettings {
    source_burst: Handle<i64>,
    source_interval: Handle<Duration>,
    account_burst: Handle<i64>,
    account_interval: Handle<Duration>,
    known_source_for: Handle<Duration>,
}

impl AuthLimitsSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            source_burst: settings.register(AUTH_SOURCE_BURST),
            source_interval: settings.register(AUTH_SOURCE_INTERVAL),
            account_burst: settings.register(AUTH_ACCOUNT_BURST),
            account_interval: settings.register(AUTH_ACCOUNT_INTERVAL),
            known_source_for: settings.register(AUTH_KNOWN_SOURCE_FOR),
        }
    }

    /// The section as the crate `auth` reads it, at each sign-in.
    pub(crate) fn source(&self) -> impl Fn() -> Limits + Send + Sync + 'static {
        let section = self.clone();
        let rate = |burst: &Handle<i64>, interval: &Handle<Duration>| Rate {
            // The registry takes no other number. The least there is for one.
            burst: u32::try_from(burst.get()).unwrap_or(SIGN_IN_BURST_MIN),
            interval: interval.get(),
        };
        move || Limits {
            source: rate(&section.source_burst, &section.source_interval),
            account: rate(&section.account_burst, &section.account_interval),
            known_source_for: section.known_source_for.get(),
        }
    }
}

/// The `server` section: the settings of the process itself.
pub(crate) struct ServerSettings {
    /// How long a stop may take, the close of the store included, read when
    /// it begins.
    pub(crate) drain_deadline: Handle<Duration>,
}

impl ServerSettings {
    pub(crate) fn register(settings: &mut SettingsBuilder) -> Self {
        Self {
            drain_deadline: settings.register(DRAIN_DEADLINE),
        }
    }
}

const INSTALL_TYPE: Setting<String> = Setting {
    key: "server.install_type",
    reason: "what the server is for: `personal` for a person or a family without commercial use, `organization` for any other; the terms of most reputation services turn on it",
    default: InstallType::Personal.as_str(),
    bounds: TextBounds::rule(
        |text| text.parse::<InstallType>().is_ok(),
        || one_of(&InstallType::ALL),
    ),
    needs_restart: false,
    weakens_security: false,
    public: false,
    personal: false,
};

const fn reputation_switch(key: &'static str) -> Setting<String> {
    Setting {
        key,
        reason: "whether this reputation service is asked: `auto` asks it when its terms allow it for the Install type and the key there is; `on` asks it whatever the terms say, which is for you to answer for; `off` never asks it",
        default: Switch::Auto.as_str(),
        bounds: TextBounds::rule(
            |text| text.parse::<Switch>().is_ok(),
            || one_of(&Switch::ALL),
        ),
        needs_restart: false,
        weakens_security: false,
        public: false,
        personal: false,
    }
}

const fn provider_key(provider: Provider) -> SecretSetting {
    SecretSetting {
        key: provider.secret(),
        reason: "the key of this server to the reputation services of a provider",
        allows: Provider::allows_key,
        allowed: Provider::describe_key,
    }
}

fn one_of(names: &[impl std::fmt::Display]) -> String {
    let names: Vec<String> = names.iter().map(ToString::to_string).collect();
    names.join(" or ")
}

/// The key of a provider, for what asks its services.
struct KeyInUse(Arc<Secret>);

impl Key for KeyInUse {
    fn expose(&self) -> &str {
        self.0.expose()
    }
}

/// The Install type, the switch of each reputation service and the keys of
/// their providers.
#[derive(Clone)]
pub(crate) struct ReputationSettings {
    install_type: Handle<String>,
    switches: Vec<(&'static Service, Handle<String>)>,
    keys: Vec<(Provider, SecretHandle)>,
}

impl ReputationSettings {
    fn register(settings: &mut SettingsBuilder) -> Self {
        let switch = |service: &'static Service, settings: &mut SettingsBuilder| {
            let handle = settings.register(reputation_switch(service.setting));
            (service, handle)
        };
        Self {
            install_type: settings.register(INSTALL_TYPE),
            switches: Service::CATALOG
                .iter()
                .map(|service| switch(service, settings))
                .collect(),
            keys: Provider::ALL
                .into_iter()
                .map(|provider| (provider, settings.register_secret(provider_key(provider))))
                .collect(),
        }
    }

    /// The keys, for what keeps them out of a text.
    pub(crate) fn keys(&self) -> Vec<SecretHandle> {
        self.keys.iter().map(|(_, key)| key.clone()).collect()
    }

    /// How many other accounts must agree on a sender before what they said counts for
    /// an account, and how many on a text before it is on the list, read each time: the people of an Organization share more
    /// senders than those of a Personal server.
    pub(crate) fn voters_min(&self) -> impl Fn() -> usize + Send + Sync + 'static {
        let install_type = self.install_type.clone();
        move || match install_type.get().parse() {
            Ok(InstallType::Personal) => SPAM_VOTERS_MIN_PERSONAL,
            // The registry takes no other text. The more careful one stands for it.
            Ok(InstallType::Organization) | Err(_) => SPAM_VOTERS_MIN_ORGANIZATION,
        }
    }

    /// The services a key of `provider` is for, each with whether it is to be
    /// asked now.
    pub(crate) fn services_of(&self, provider: Provider) -> Vec<(&'static Service, Standing)> {
        let services = self.switches.iter().map(|(service, _)| *service);
        services
            .filter(|service| {
                let keyed = service.keyed_zone;
                keyed.is_some_and(|keyed| keyed.provider == provider)
            })
            .map(|service| (service, self.wanted(service).standing(service)))
            .collect()
    }

    /// What the Operator wants of `service` now.
    pub(crate) fn wanted(&self, service: &'static Service) -> Wanted {
        // The registry takes no other text. The narrower one stands for it.
        let install_type = self.install_type.get().parse();
        let install_type = install_type.unwrap_or(InstallType::Organization);
        let mut switches = self.switches.iter();
        let switch = switches.find(|(known, _)| known.name() == service.name());
        let switch = switch.and_then(|(_, switch)| switch.get().parse().ok());
        let key = service.keyed_zone.and_then(|keyed| {
            let mut keys = self.keys.iter();
            let (_, key) = keys.find(|(provider, _)| *provider == keyed.provider)?;
            Some(Arc::new(KeyInUse(key.get()?)) as Arc<dyn Key>)
        });
        Wanted {
            install_type,
            switch: switch.unwrap_or(Switch::Off),
            key,
        }
    }
}

/// Every setting of a build, with the handles of each section.
pub(crate) struct Sections {
    pub(crate) registry: SettingsRegistry,
    pub(crate) server: ServerSettings,
    pub(crate) tls: TlsSettings,
    pub(crate) acme: AcmeSettings,
    pub(crate) mta_sts: MtaStsSettings,
    pub(crate) smtp_inbound: SmtpInboundSettings,
    pub(crate) spam: SpamSettings,
    pub(crate) auth_limits: AuthLimitsSettings,
    pub(crate) reputation: ReputationSettings,
    pub(crate) content: ContentSettings,
    pub(crate) outbound: OutboundSettings,
}

impl Sections {
    /// The settings of this build and those `more` registers.
    pub(crate) fn with(
        more: impl FnOnce(&mut SettingsBuilder),
    ) -> Result<Self, SettingsRegistryError> {
        let mut settings = SettingsBuilder::default();
        let server = ServerSettings::register(&mut settings);
        let tls = TlsSettings::register(&mut settings);
        let acme = AcmeSettings::register(&mut settings);
        let mta_sts = MtaStsSettings::register(&mut settings);
        let smtp_inbound = SmtpInboundSettings::register(&mut settings);
        let spam = SpamSettings::register(&mut settings);
        let auth_limits = AuthLimitsSettings::register(&mut settings);
        let reputation = ReputationSettings::register(&mut settings);
        let content = ContentSettings::register(&mut settings);
        let outbound = OutboundSettings::register(&mut settings);
        more(&mut settings);
        Ok(Self {
            registry: settings.build()?,
            server,
            tls,
            acme,
            mta_sts,
            smtp_inbound,
            spam,
            auth_limits,
            reputation,
            content,
            outbound,
        })
    }
}

/// Every setting of this build.
pub(crate) fn assemble() -> Result<Sections, SettingsRegistryError> {
    Sections::with(|_| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The settings and the limits both have defaults.
    #[test]
    fn the_sign_ins_are_limited_as_the_crate_says_by_default() {
        let sections = assemble().expect("valid");
        assert_eq!(sections.auth_limits.source()(), Limits::default());
    }

    #[test]
    fn each_reputation_service_has_its_switch_and_each_provider_its_services() {
        let sections = assemble().expect("valid");
        let reputation = &sections.reputation;
        let switched: Vec<&str> = reputation
            .switches
            .iter()
            .map(|(service, switch)| {
                assert_eq!(switch.get(), Switch::Auto.as_str());
                service.name()
            })
            .collect();
        let known: Vec<&str> = Service::CATALOG.iter().map(Service::name).collect();
        assert_eq!(switched, known);
        assert_eq!(reputation.keys().len(), Provider::ALL.len());
        for provider in Provider::ALL {
            let services = reputation.services_of(provider);
            assert!(!services.is_empty(), "{provider}");
            for (service, standing) in services {
                let expected = service.standing(InstallType::Personal, Switch::Auto, false);
                assert_eq!(standing, expected, "{}", service.name());
            }
        }
    }

    #[test]
    fn nothing_may_leave_by_default_and_the_host_chooses_its_addresses() {
        let outbound = assemble().expect("valid").outbound;
        assert_eq!(outbound.stored(), Sending::Off);
        assert_eq!(outbound.sources(), Sources::default());
    }

    #[test]
    fn mail_leaves_from_addresses_of_the_right_family_that_lead_outside() {
        let allows = |setting: Setting<String>, text: &str| {
            let rule = setting.bounds.rule.expect("one");
            (rule.allows)(text)
        };
        for allowed in ["", "192.0.2.25", "10.0.0.10", "100.64.0.1"] {
            assert!(allows(OUTBOUND_SOURCE_IPV4, allowed), "{allowed}");
        }
        for refused in [
            "2001:db8::25",
            "::ffff:192.0.2.25",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "169.254.1.1",
            "255.255.255.255",
            "192.0.2.25 ",
            "192.0.2.0/24",
            "mail.example.org",
        ] {
            assert!(!allows(OUTBOUND_SOURCE_IPV4, refused), "{refused}");
        }
        for allowed in ["", "2001:db8::25"] {
            assert!(allows(OUTBOUND_SOURCE_IPV6, allowed), "{allowed}");
        }
        for refused in [
            "192.0.2.25",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "fe80::1%eth0",
            "fd00::1",
            "::ffff:192.0.2.25",
        ] {
            assert!(!allows(OUTBOUND_SOURCE_IPV6, refused), "{refused}");
        }
    }

    #[test]
    fn the_spam_filter_has_the_thresholds_the_crate_says_by_default() {
        let sections = assemble().expect("valid");
        assert_eq!(sections.spam.thresholds()(), Thresholds::default());
        assert_eq!(sections.spam.files()(), FilePolicy::default());
    }
}
