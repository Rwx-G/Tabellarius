//! A spam filter for the tests: that of the server that is released gives no
//! points.

use std::sync::Arc;

use tabellarius_delivery::Delivery;
use tabellarius_spam::{
    Cause, Compute, Filter, Layers, Mail, Score, ServerFindings, ServerLayer, ServerReport,
    ServerRound, Thresholds,
};
use tabellarius_types::Clock;

/// Gives a message as many points as a function says of its bytes.
pub struct Scoring(pub fn(&[u8]) -> i32);

impl ServerLayer for Scoring {
    const NAME: &'static str = "scoring";

    async fn judge(
        &self,
        mail: &Arc<Mail>,
        _: &ServerFindings,
        _: &Compute,
    ) -> Result<ServerReport, Cause> {
        let points = Score::points(self.0(mail.bytes()));
        Ok(ServerReport::new().signal("points", points, None))
    }
}

/// The pipeline of a server whose filter has `layers`.
pub fn judged_by(clock: Arc<dyn Clock>, layers: Layers) -> Delivery {
    let filter = Filter::new(layers, Thresholds::default).expect("a filter");
    Delivery::with_filter(clock, filter, Arc::new(()))
}

/// One that files to Junk the messages [`goes_to_junk`] says.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub fn sorting(clock: Arc<dyn Clock>) -> Delivery {
    let sort = Scoring(|bytes| if goes_to_junk(bytes) { 7 } else { 1 });
    judged_by(
        clock,
        Layers::none().then_server(ServerRound::new().with(sort)),
    )
}

/// Which messages go to Junk: about half of those with a random text, whatever
/// trace headers stand before it.
#[allow(dead_code, reason = "each test binary uses what it needs of it")]
pub fn goes_to_junk(bytes: &[u8]) -> bool {
    bytes.last().is_some_and(|last| last % 2 == 1)
}
