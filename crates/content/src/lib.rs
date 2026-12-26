//! What the Content origin serves (AD-16): the body of a message as a page,
//! its pictures and its files, each under a signed URL that lives for minutes.
//!
//! What a message holds is written by a stranger. It is cleaned, and shown on
//! an origin of its own besides, where no request has a cookie and no page has
//! a script, so that whatever the cleaning would miss acts for nobody.
//!
//! [`ContentUrls`] signs the URLs, for whoever already knows that the reader
//! may read the message, and [`SampleReads`] those of the sample of the Shadow
//! mode, once the audit log has who reads it: a URL is all it takes to read what it names, as often
//! as it is asked for, until it expires. [`Content`] answers them. It reads
//! nothing of the store before the signature of a URL is checked. What it may
//! use is counted: [`Site`] gives it memory.

#![forbid(unsafe_code)]

mod body;
mod disposition;
mod files;
mod page;
mod reads;
mod sample;
mod serve;
mod shares;
mod token;
mod urls;

pub use body::shown_parts;
pub use sample::{NotShown, SampleReader, SampleReads};
pub use serve::{Content, SentWithin, protected};
pub use shares::{Awaited, Memory, Share, Site};
pub use urls::{ContentUrl, ContentUrls};

/// What reads the bytes of strangers, for the fuzz targets.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::disposition::{attachment, clean_name};
    pub use crate::token::{Object, Principal, Purpose, open, write};
}
