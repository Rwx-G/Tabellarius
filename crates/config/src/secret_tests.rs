//! Secrets over a real store: where one is, where it never is, and what
//! becomes of one that does not open.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tabellarius_store::{Batch, Store, StoreError};
use tabellarius_types::actor::Origin;
use tabellarius_types::limits::REPLACED_SECRET_HIDDEN_FOR;

use super::*;
use crate::{Secret, SecretHandle, SecretSetting, SettingsOp, StoreSecret};

const KEY: SecretSetting = SecretSetting {
    key: "test.secret",
    reason: "the tests need one",
    allows: |text| text.len() > 4,
    allowed: || "a text of five characters at least".to_owned(),
};
/// One of another build.
const OTHER: SecretSetting = SecretSetting {
    key: "test.other_secret",
    ..KEY
};
const FIRST: &str = "first-secret-text";
const SECOND: &str = "second-secret-text";

async fn start(site: &Site) -> (Arc<Store>, Settings, SecretHandle, Vec<Ignored>) {
    let store = site.open().await;
    let mut builder = SettingsBuilder::default();
    builder.register(WAIT);
    let handle = builder.register_secret(KEY);
    let registry = builder.build().expect("valid");
    let (settings, ignored) = Settings::load(registry, &store).await.expect("loaded");
    (store, settings, handle, ignored)
}

async fn set_secret(settings: &Settings, store: &Arc<Store>, text: &str) -> Result<bool, SetError> {
    let secret = Secret::new(text.to_owned());
    settings
        .set_secret(store, peer(), AT, KEY.key, secret)
        .await
}

fn in_use(handle: &SecretHandle) -> Option<String> {
    handle.get().map(|secret| secret.expose().to_owned())
}

fn hidden(handle: &SecretHandle) -> Vec<String> {
    let hidden = handle.to_hide().into_iter();
    hidden.map(|secret| secret.expose().to_owned()).collect()
}

/// The audit entries about a secret: the action, the target and every value.
async fn audited(store: &Store) -> Vec<(String, String, Option<String>, Option<String>)> {
    store
        .read(GLOBAL, |connection| {
            connection
                .prepare(
                    "SELECT action, target, old_value, new_value FROM audit_entries
                     WHERE action LIKE 'secret.%' ORDER BY position",
                )?
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect()
        })
        .await
        .expect("read")
}

fn assert_nowhere_below(directory: &Path, text: &str) {
    for entry in std::fs::read_dir(directory).expect("listed") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            assert_nowhere_below(&path, text);
            continue;
        }
        let content = std::fs::read(&path).expect("read");
        let found = content
            .windows(text.len())
            .any(|window| window == text.as_bytes());
        assert!(!found, "{} holds it", path.display());
    }
}

#[tokio::test]
async fn a_secret_is_in_use_at_once_and_is_shown_nowhere() {
    let site = Site::new("secret");
    let (store, settings, handle, ignored) = start(&site).await;
    assert_eq!(ignored, []);
    assert_eq!(in_use(&handle), None);
    let mut changes = settings.changes();

    assert!(!set_secret(&settings, &store, FIRST).await.expect("set"));
    assert!(changes.has_changed().expect("open"), "told of the change");
    changes.mark_unchanged();
    assert_eq!(in_use(&handle).as_deref(), Some(FIRST));
    assert!(set_secret(&settings, &store, SECOND).await.expect("set"));
    assert_eq!(in_use(&handle).as_deref(), Some(SECOND));
    assert_eq!(hidden(&handle), [FIRST, SECOND], "the replaced one too");

    assert!(settings.list().iter().all(|state| state.key != KEY.key));
    let set = || ("secret.set".to_owned(), KEY.key.to_owned(), None, None);
    assert_eq!(audited(&store).await, [set(), set()]);
    let logged = store.recorded_oplog(GLOBAL).await.expect("read");
    let logged = format!("{logged:?}");
    stop(store, settings).await;
    for text in [FIRST, SECOND] {
        assert!(!logged.contains(text));
        assert_nowhere_below(&site.0, text);
    }

    let (store, settings, handle, ignored) = start(&site).await;
    assert_eq!(ignored, []);
    assert_eq!(in_use(&handle).as_deref(), Some(SECOND));
    let remove = || settings.remove_secret(&store, peer(), AT, KEY.key);
    assert!(remove().await.expect("removed"));
    assert_eq!(in_use(&handle), None);
    assert_eq!(hidden(&handle), [SECOND]);
    let before = log_length(&store).await;
    assert!(!remove().await.expect("nothing to remove"));
    assert_eq!(log_length(&store).await, before);
    let removed = ("secret.remove".to_owned(), KEY.key.to_owned(), None, None);
    assert_eq!(audited(&store).await, [set(), set(), removed]);
    stop(store, settings).await;
    let (store, settings, handle, _) = start(&site).await;
    assert_eq!(in_use(&handle), None);
    stop(store, settings).await;
}

#[tokio::test]
async fn a_refused_secret_is_not_repeated_and_commits_nothing() {
    let site = Site::new("secret-refused");
    let (store, settings, handle, _) = start(&site).await;
    let before = log_length(&store).await;
    let refused = set_secret(&settings, &store, "s3cr").await;
    let refused = refused.expect_err("too short");
    assert!(matches!(refused, SetError::SecretRefused { .. }));
    let shown = format!("{refused} {refused:?}");
    assert!(shown.contains(&(KEY.allowed)()), "{shown}");
    assert!(!shown.contains("s3cr"), "{shown}");

    // A setting is no secret, and a secret is no setting.
    let secret = Secret::new(FIRST.to_owned());
    let as_secret = settings.set_secret(&store, peer(), AT, WAIT.key, secret);
    let as_secret = as_secret.await.expect_err("a setting");
    assert!(matches!(as_secret, SetError::UnknownKey { .. }));
    let as_setting = set(&settings, &store, KEY.key, FIRST).await;
    let as_setting = as_setting.expect_err("a secret");
    assert!(matches!(as_setting, SetError::UnknownKey { .. }));
    assert!(!format!("{as_setting} {as_setting:?}").contains(FIRST));
    assert_eq!(in_use(&handle), None);
    assert_eq!(log_length(&store).await, before);
    stop(store, settings).await;
}

#[tokio::test]
async fn a_secret_that_does_not_open_is_out_of_use_and_can_be_replaced_or_removed() {
    let site = Site::new("secret-damaged");
    let (store, settings, _, _) = start(&site).await;
    set_secret(&settings, &store, FIRST).await.expect("set");
    // The same bytes under another key: a row is bound to its own.
    let moved = format!(
        "INSERT INTO secrets SELECT '{}', key_generation, sealed FROM secrets;
         UPDATE secrets SET sealed = x'00' WHERE key = '{}'",
        OTHER.key, KEY.key
    );
    store.tamper(GLOBAL, moved).await.expect("written");
    stop(store, settings).await;

    let store = site.open().await;
    let mut builder = SettingsBuilder::default();
    let handles = [KEY, OTHER].map(|secret| builder.register_secret(secret));
    let registry = builder.build().expect("valid");
    let (settings, ignored) = Settings::load(registry, &store).await.expect("loaded");
    let not_opened: Vec<_> = ignored
        .iter()
        .map(|ignored| match ignored {
            Ignored::SecretNotOpened { key, .. } => *key,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(not_opened, [OTHER.key, KEY.key]);
    assert!(handles.iter().all(|handle| handle.get().is_none()));

    let replaced = set_secret(&settings, &store, SECOND).await.expect("set");
    assert!(replaced);
    assert_eq!(in_use(&handles[0]).as_deref(), Some(SECOND));
    let removed = settings.remove_secret(&store, peer(), AT, OTHER.key).await;
    assert!(removed.expect("removed"));
    stop(store, settings).await;
    let (store, settings, _, ignored) = start(&site).await;
    assert_eq!(ignored, []);
    stop(store, settings).await;
}

#[tokio::test]
async fn secrets_are_sealed_again_so_a_generation_can_retire() {
    let site = Site::new("secret-reseal");
    // Another build stored one this build does not know.
    let store = site.open().await;
    let mut builder = SettingsBuilder::default();
    builder.register_secret(OTHER);
    let registry = builder.build().expect("valid");
    let (settings, _) = Settings::load(registry, &store).await.expect("loaded");
    let secret = Secret::new(SECOND.to_owned());
    let stored = settings.set_secret(&store, peer(), AT, OTHER.key, secret);
    stored.await.expect("set");
    stop(store, settings).await;

    let (store, settings, handle, ignored) = start(&site).await;
    let key = OTHER.key.to_owned();
    assert_eq!(ignored, [Ignored::UnknownKey { key }]);
    set_secret(&settings, &store, FIRST).await.expect("set");
    let damaged = "INSERT INTO secrets SELECT 'test.damaged', key_generation, x'00'
                   FROM secrets LIMIT 1";
    store.tamper(GLOBAL, damaged).await.expect("written");
    let before = log_length(&store).await;
    let reseal = || settings.reseal_secrets(&store, AT);
    assert!(reseal().await.expect("sealed").is_empty());
    assert_eq!(log_length(&store).await, before, "nothing to do");

    let first = store.newest_server_dek_generation().expect("one");
    let late = store.seal_secret(&Secret::new(FIRST.to_owned()), b"late");
    let late = late.expect("sealed");
    store.rotate_server_dek().await.expect("rotated");
    assert_eq!(reseal().await.expect("sealed"), ["test.damaged"]);
    let removed = (
        "secret.remove".to_owned(),
        "test.damaged".to_owned(),
        None,
        None,
    );
    assert_eq!(audited(&store).await.last(), Some(&removed));
    // The audit entries name the generation too, and outlive this test.
    let one_left = format!(
        "DELETE FROM audit_entries;
         INSERT INTO secrets VALUES ('test.left', {}, x'00')",
        first.get()
    );
    store.tamper(GLOBAL, one_left).await.expect("written");
    assert!(matches!(
        store.retire_server_dek(first).await,
        Err(StoreError::ServerDekNamed {
            table: "secrets",
            rows: 1,
            ..
        })
    ));
    let none_left = "DELETE FROM secrets WHERE key = 'test.left'";
    store.tamper(GLOBAL, none_left).await.expect("written");
    store.retire_server_dek(first).await.expect("retired");
    assert_eq!(in_use(&handle).as_deref(), Some(FIRST));

    // An op sealed before the retirement comes too late.
    let mut batch = Batch::new(peer(), Origin::Administrator, AT);
    batch.push::<SettingsFamily>(SettingsOp::StoreSecret(StoreSecret {
        key: KEY.key.to_owned(),
        secret: late,
    }));
    assert!(store.submit(GLOBAL, batch).await.is_err());
    stop(store, settings).await;

    let store = site.open().await;
    let mut builder = SettingsBuilder::default();
    let handles = [KEY, OTHER].map(|secret| builder.register_secret(secret));
    let registry = builder.build().expect("valid");
    let (settings, ignored) = Settings::load(registry, &store).await.expect("loaded");
    assert_eq!(ignored, []);
    assert_eq!(in_use(&handles[0]).as_deref(), Some(FIRST));
    assert_eq!(in_use(&handles[1]).as_deref(), Some(SECOND));
    stop(store, settings).await;
}

/// A secret that was replaced is hidden for as long as something may write
/// it, and once however often it was set.
#[tokio::test]
async fn a_replaced_secret_is_hidden_for_a_time_and_once() {
    let site = Site::new("secret-hidden");
    let (store, settings, handle, _) = start(&site).await;
    let second = Duration::from_secs(1);
    let begun = Duration::from_secs(1_000);
    let upper = FIRST.to_ascii_uppercase();
    for text in [FIRST, FIRST, &upper, SECOND, FIRST] {
        set_secret(&settings, &store, text).await.expect("set");
    }
    assert_eq!(hidden(&handle), [FIRST, SECOND]);
    settings.forget_replaced_secrets(begun);
    settings.forget_replaced_secrets(begun + REPLACED_SECRET_HIDDEN_FOR - second);
    assert_eq!(hidden(&handle), [FIRST, SECOND]);
    settings.forget_replaced_secrets(begun + REPLACED_SECRET_HIDDEN_FOR);
    assert_eq!(hidden(&handle), [FIRST]);
    assert_eq!(in_use(&handle).as_deref(), Some(FIRST));

    // The time of one set again counts from the next time it is replaced.
    let later = begun + 2 * REPLACED_SECRET_HIDDEN_FOR;
    let remove = async || settings.remove_secret(&store, peer(), AT, KEY.key).await;
    assert!(remove().await.expect("removed"));
    settings.forget_replaced_secrets(later);
    set_secret(&settings, &store, FIRST).await.expect("set");
    settings.forget_replaced_secrets(later + second);
    assert!(remove().await.expect("removed"));
    let again = later + REPLACED_SECRET_HIDDEN_FOR;
    settings.forget_replaced_secrets(again);
    assert_eq!(hidden(&handle), [FIRST]);
    settings.forget_replaced_secrets(again + REPLACED_SECRET_HIDDEN_FOR);
    assert_eq!(hidden(&handle), [""; 0]);
    stop(store, settings).await;
}

/// The row that no key opens goes at the reseal, and what the server holds
/// goes with it: else it would work until a restart that finds nothing.
#[tokio::test]
async fn a_secret_removed_by_the_reseal_is_out_of_use_at_once() {
    let site = Site::new("secret-reseal-damaged");
    let (store, settings, handle, _) = start(&site).await;
    set_secret(&settings, &store, FIRST).await.expect("set");
    let damage = "UPDATE secrets SET sealed = x'00'".to_owned();
    store.tamper(GLOBAL, damage).await.expect("written");
    store.rotate_server_dek().await.expect("rotated");
    let mut changes = settings.changes();
    let removed = settings.reseal_secrets(&store, AT).await;
    assert_eq!(removed.expect("sealed"), [KEY.key]);
    assert_eq!(in_use(&handle), None);
    assert!(changes.has_changed().expect("open"), "told of the change");
    changes.mark_unchanged();
    let again = settings.remove_secret(&store, peer(), AT, KEY.key).await;
    assert!(!again.expect("nothing to remove"));
    assert!(!set_secret(&settings, &store, SECOND).await.expect("set"));
    assert_eq!(in_use(&handle).as_deref(), Some(SECOND));
    stop(store, settings).await;
}

/// The header of a sealed secret says what opens it, whatever the column of
/// its row says. Of a row that was altered so, the retirement of the true one
/// knows nothing, and the next start says that the secret is lost.
#[tokio::test]
async fn a_row_that_names_a_later_generation_than_its_own_is_found_at_the_start() {
    let site = Site::new("secret-generation");
    let (store, settings, _, _) = start(&site).await;
    set_secret(&settings, &store, FIRST).await.expect("set");
    let first = store.newest_server_dek_generation().expect("one");
    store.rotate_server_dek().await.expect("rotated");
    // The end of the audit log names the newest one from now on.
    let audited = set(&settings, &store, WAIT.key, "5s").await;
    audited.expect("set");
    let lying = "UPDATE secrets SET key_generation = key_generation + 1;
                 DELETE FROM audit_entries"
        .to_owned();
    store.tamper(GLOBAL, lying).await.expect("written");
    let resealed = settings.reseal_secrets(&store, AT).await;
    assert_eq!(resealed.expect("sealed"), [""; 0]);
    store.retire_server_dek(first).await.expect("retired");
    stop(store, settings).await;
    let (store, settings, handle, ignored) = start(&site).await;
    assert!(matches!(ignored[..], [Ignored::SecretNotOpened { .. }]));
    assert_eq!(in_use(&handle), None);
    stop(store, settings).await;
}

/// Each change waits for its turn, so that what is in use is what was
/// committed last.
#[tokio::test]
async fn a_change_of_a_secret_and_the_reseal_wait_for_their_turn() {
    const LONG_ENOUGH: Duration = Duration::from_millis(500);
    let site = Site::new("secret-turn");
    let (store, settings, handle, _) = start(&site).await;
    set_secret(&settings, &store, FIRST).await.expect("set");
    store.rotate_server_dek().await.expect("rotated");
    let before = log_length(&store).await;

    let turn = settings.turn().await;
    let mut change = Box::pin(set_secret(&settings, &store, SECOND));
    let waits = tokio::time::timeout(LONG_ENOUGH, &mut change).await;
    assert!(waits.is_err(), "it did not wait");
    assert_eq!(log_length(&store).await, before);
    assert_eq!(in_use(&handle).as_deref(), Some(FIRST));
    drop(turn);
    assert!(change.await.expect("set"));
    assert_eq!(in_use(&handle).as_deref(), Some(SECOND));

    store.rotate_server_dek().await.expect("rotated");
    let before = log_length(&store).await;
    let turn = settings.turn().await;
    let mut reseal = Box::pin(settings.reseal_secrets(&store, AT));
    let waits = tokio::time::timeout(LONG_ENOUGH, &mut reseal).await;
    assert!(waits.is_err(), "it did not wait");
    assert_eq!(log_length(&store).await, before);
    drop(turn);
    assert!(reseal.await.expect("sealed").is_empty());
    assert!(log_length(&store).await > before);
    stop(store, settings).await;
}
