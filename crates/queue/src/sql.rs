//! The statements this crate runs, in one place so that a test can ask how
//! SQLite finds the rows of each: none may slow as closed records add up.

macro_rules! statements {
    ($($(#[$doc:meta])* $name:ident = $sql:expr;)*) => {
        $($(#[$doc])* pub(crate) const $name: &str = $sql;)*

        /// Every statement, by its name.
        #[cfg(test)]
        pub(crate) const ALL: &[(&str, &str)] = &[$((stringify!($name), $name)),*];
    };
}

statements! {
    ADD_RECORD = "INSERT INTO inbound_records (position, id, accepted_at, body, envelope)
         VALUES (?1, ?2, ?3, ?2, ?4)";
    ADD_TARGET =
        "INSERT INTO inbound_targets (record, account, outcome, tag) VALUES (?1, ?2, ?3, ?4)";

    /// The place of a record.
    POSITION = "SELECT position FROM inbound_records WHERE id = ?1";
    /// Whether a record is open.
    IS_OPEN = "SELECT closed_at IS NULL FROM inbound_records WHERE id = ?1";
    /// A row for each target of a record. One statement, so all of it is of
    /// the same moment.
    RECORD = "SELECT accepted_at, closed_at, envelope, account, outcome, tag
         FROM inbound_records JOIN inbound_targets ON record = position
         WHERE id = ?1 ORDER BY account";
    /// The open records after a place, in order.
    OPEN_RECORDS = "SELECT position, id, accepted_at FROM inbound_records
         WHERE closed_at IS NULL AND position > ?1 ORDER BY position LIMIT ?2";

    /// How many records are open.
    COUNT_OPEN = "SELECT count(*) FROM inbound_records WHERE closed_at IS NULL";
    /// An open record.
    OPEN_RECORD = "SELECT accepted_at, envelope FROM inbound_records
         WHERE id = ?1 AND closed_at IS NULL";
    /// The targets of a record that wait, after an account, in order.
    WAITING_TARGETS = "SELECT account, tag FROM inbound_targets
         WHERE record = (SELECT position FROM inbound_records WHERE id = ?1)
               AND account > ?2 AND outcome = 0 ORDER BY account LIMIT ?3";

    /// The outcome of a target.
    OUTCOME = "SELECT outcome FROM inbound_targets WHERE record = ?1 AND account = ?2";
    /// Whether another account than `?2` still waits.
    ANOTHER_WAITS = "SELECT 1 FROM inbound_targets
         WHERE record = ?1 AND outcome = 0 AND account <> ?2 LIMIT 1";
    SET_OUTCOME = "UPDATE inbound_targets SET outcome = ?3, tag = NULL
         WHERE record = (SELECT position FROM inbound_records WHERE id = ?1)
               AND account = ?2 AND outcome = 0";
    CLOSE_RECORD = "UPDATE inbound_records SET closed_at = ?2, body = NULL, envelope = NULL
         WHERE id = ?1";

    /// The records closed before a time, in the order they closed, each with
    /// the number of its targets, counted as its row is read.
    CLOSED_BEFORE = "SELECT closed_at, position,
                (SELECT count(*) FROM inbound_targets WHERE record = position)
         FROM inbound_records WHERE closed_at < ?1 ORDER BY closed_at, position LIMIT ?2";
    PRUNE_TARGETS = "DELETE FROM inbound_targets WHERE record IN
         (SELECT position FROM inbound_records WHERE (closed_at, position) <= (?1, ?2))";
    PRUNE_RECORDS = "DELETE FROM inbound_records WHERE (closed_at, position) <= (?1, ?2)";
}
