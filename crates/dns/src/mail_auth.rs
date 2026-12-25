//! The lookups of SPF, DKIM, DMARC and ARC, which `mail-auth` asks for.

use hickory_resolver::proto::rr::{Name, RData, RecordType};
use mail_auth_tab::dns as asked;

use crate::answer::{Absence, Answer, Found};
use crate::service::Dns;

impl asked::Resolver for Dns {
    fn resolve<'x>(
        &'x self,
        name: &'x str,
        record_type: asked::RecordType,
    ) -> asked::ResolverFuture<'x> {
        Box::pin(async move {
            let Some(name) = complete(name) else {
                return asked::Answer::InvalidName;
            };
            let record_type = match record_type {
                asked::RecordType::A => RecordType::A,
                asked::RecordType::Aaaa => RecordType::AAAA,
                asked::RecordType::Mx => RecordType::MX,
                asked::RecordType::Ptr => RecordType::PTR,
                asked::RecordType::Txt => RecordType::TXT,
            };
            answered(self.lookup_name(&name, record_type).await)
        })
    }
}

/// The name `text` writes, whatever its characters: a macro of SPF may put a
/// local part in it, and `SRS0=x=y=example.com=user` is a common one, which
/// is no host name.
fn complete(text: &str) -> Option<Name> {
    let labels = text.strip_suffix('.').unwrap_or(text).split('.');
    let mut name = Name::from_labels(labels.map(str::as_bytes)).ok()?;
    name.set_fqdn(true);
    Some(name)
}

fn answered(answer: Answer) -> asked::Answer {
    match answer {
        Answer::Secure(found) | Answer::Insecure(found) => match found {
            // The caches are those of the resolver.
            Found::Records(records) => asked::Answer::Records {
                records: records.iter().filter_map(record).collect(),
                expires: None,
            },
            Found::Absent(absence) => asked::Answer::Absent {
                code: match absence {
                    Absence::Name => asked::ResponseCode::NXDomain,
                    Absence::Records => asked::ResponseCode::NoError,
                },
                negative_ttl: None,
            },
        },
        Answer::Bogus => asked::Answer::Unavailable("the signatures do not hold".to_owned()),
        Answer::Unavailable { reason } => asked::Answer::Unavailable(reason),
    }
}

fn record(data: &RData) -> Option<asked::Record> {
    Some(match data {
        RData::A(address) => asked::Record::A(address.0),
        RData::AAAA(address) => asked::Record::Aaaa(address.0),
        RData::MX(mx) => asked::Record::Mx {
            preference: mx.preference,
            exchange: mx.exchange.to_ascii(),
        },
        RData::PTR(name) => asked::Record::Ptr(name.0.to_ascii()),
        RData::TXT(text) => asked::Record::Txt(text.txt_data.concat()),
        _ => return None,
    })
}
