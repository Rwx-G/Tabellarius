//! Op payloads (`store`, AD-5): each family's postcard decoder, for any
//! variant and version, as replay and consumers read them. A payload that
//! decodes must survive a second encode and decode unchanged.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tabellarius_acme::AcmeFamily;
use tabellarius_alert::AlertFamily;
use tabellarius_audit::AuditFamily;
use tabellarius_auth::AuthFamily;
use tabellarius_config::SettingsFamily;
use tabellarius_directory::DirectoryFamily;
use tabellarius_fuzz::{PayloadFamily, PayloadInput};
use tabellarius_identity::IdentityFamily;
use tabellarius_pim::PimFamily;
use tabellarius_queue::QueueFamily;
use tabellarius_spam::SpamFamily;
use tabellarius_store::{KeyringFamily, MailboxFamily, OpFamily, SequenceFamily};

fn round_trip<F: OpFamily>(input: &PayloadInput<'_>)
where
    F::Op: PartialEq + std::fmt::Debug,
{
    let Ok(op) = F::decode(input.variant, input.version, input.payload) else {
        return;
    };
    let variant = F::variant(&op);
    let encoded = F::encode(&op).expect("a decoded op encodes");
    let version = F::VARIANTS
        .iter()
        .find(|known| known.number == variant)
        .map(|known| known.version)
        .expect("a decoded op is of a registered variant");
    let decoded = F::decode(variant, version, &encoded).expect("an encoded op decodes");
    assert_eq!(decoded, op);
}

fuzz_target!(|input: PayloadInput<'_>| {
    match input.family {
        PayloadFamily::Keyring => round_trip::<KeyringFamily>(&input),
        PayloadFamily::Sequence => round_trip::<SequenceFamily>(&input),
        PayloadFamily::Audit => round_trip::<AuditFamily>(&input),
        PayloadFamily::Settings => round_trip::<SettingsFamily>(&input),
        PayloadFamily::Alert => round_trip::<AlertFamily>(&input),
        PayloadFamily::Directory => round_trip::<DirectoryFamily>(&input),
        PayloadFamily::Acme => round_trip::<AcmeFamily>(&input),
        PayloadFamily::Mailbox => round_trip::<MailboxFamily>(&input),
        PayloadFamily::Queue => round_trip::<QueueFamily>(&input),
        PayloadFamily::Auth => round_trip::<AuthFamily>(&input),
        PayloadFamily::Pim => round_trip::<PimFamily>(&input),
        PayloadFamily::Spam => round_trip::<SpamFamily>(&input),
        PayloadFamily::Identity => round_trip::<IdentityFamily>(&input),
    }
});
