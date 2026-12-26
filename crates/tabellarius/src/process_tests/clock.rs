//! The clock of the host and the time of the store, from the command line.

use tabellarius_types::alert::NoAlerts;
use tabellarius_types::clock::DAY_MS;

use super::*;

/// A store that a clock 40 days ahead left behind is set back once somebody
/// says so, and stays so after a restart.
#[test]
fn a_store_left_ahead_is_set_back_from_the_command_line() {
    let site = Site::new();
    let ahead = Arc::new(ManualClock::new(SystemClock.now_unix_ms() + 40 * DAY_MS));
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    runtime.block_on(async {
        let store = open_store(&site, Registries::assemble(), ahead).await;
        let report = store.maintain(&NoAlerts).await.expect("open");
        assert!(report.wall_clock_high_water_unix_ms.is_some());
        store.close().await.expect("closed");
    });
    site.hand_over();

    let mut server = site.serve();
    server.wait_ready();
    let status = || site.administer(&["clock", "status"]);
    let shown = status();
    assert!(shown.contains("the store is ahead of the clock"), "{shown}");
    // The input of a script is no answer.
    let reset = ["clock", "reset", "--reason", "a wrong date"];
    let refused = site.administer_refused(&reset);
    assert!(refused.contains("--yes"), "{refused}");
    assert_eq!(status().lines().last(), shown.lines().last());

    let confirmed = [&reset[..], &["--yes"]].concat();
    site.administer(&confirmed);
    let follows = "the store follows the clock of the host: ";
    assert!(status().starts_with(follows), "{}", status());
    let refused = site.administer_refused(&confirmed);
    assert!(refused.contains("nothing to set back"), "{refused}");
    server.stop();

    let mut server = site.serve();
    server.wait_ready();
    assert!(status().starts_with(follows), "{}", status());
    server.stop();
}
