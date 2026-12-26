//! The pages of the web interface that the binary has in it.

use tabellarius_http::Pages;

/// Those in which the sample of the Shadow mode is labeled: none in a build
/// without the web interface, whose view and command say so.
pub(crate) const LABELING: Option<&Pages> = tabellarius_admin::LABELING_PAGES;
