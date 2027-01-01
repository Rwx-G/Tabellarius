//! The statements this crate runs, in one place so that a test can ask how
//! SQLite finds the rows of each: none may slow as closed records and messages
//! add up.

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

    ADD_MESSAGE = "INSERT INTO outbound_messages (position, id, origin, submitter, sender,
                received_id, size, tls, submitted_at, expires_at, body, envelope)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?2, ?11)";
    ADD_DELIVERY = "INSERT INTO delivery_records (id, message, origin, submitter, recipient,
                recipient_key, submitted_at, status, status_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7)";
    ADD_WAITING_RECIPIENT = "INSERT INTO outbound_recipients (delivery, message, domain,
                next_attempt_at, tries, parameters)
         VALUES (?1, ?2, ?3, ?4, 0, ?5)";
    ADD_WAITING_ACCOUNT = "INSERT INTO outbound_accounts (delivery, account) VALUES (?1, ?2)";

    ADD_EVENT = "INSERT INTO delivery_events (delivery, number, kind, at, detail)
         SELECT ?1, coalesce(max(number), 0) + 1, ?2, ?3, ?4
         FROM delivery_events WHERE delivery = ?1";
    SET_STATUS = "UPDATE delivery_records SET status = ?2, status_at = ?3 WHERE id = ?1";

    /// The place of a message.
    MESSAGE = "SELECT position FROM outbound_messages WHERE id = ?1";
    /// Whether a message is open.
    MESSAGE_IS_OPEN = "SELECT closed_at IS NULL FROM outbound_messages WHERE id = ?1";
    /// The tries a waiting recipient of a message had, and when it expires.
    TRIES = "SELECT tries, expires_at FROM outbound_recipients
                CROSS JOIN outbound_messages ON position = message
         WHERE delivery = ?1 AND id = ?2";
    DEFER = "UPDATE outbound_recipients SET next_attempt_at = ?2, tries = ?3 WHERE delivery = ?1";
    END_RECIPIENT = "DELETE FROM outbound_recipients WHERE delivery = ?1";
    /// The message a recipient waits in.
    WAITS_IN = "SELECT message FROM outbound_recipients WHERE delivery = ?1";
    /// The latest of the copies of a submitter that wait for a recipient at another
    /// server, each with its message.
    WAITING_TO = "SELECT delivery_records.id, outbound_messages.id, position, domain
         FROM delivery_records INDEXED BY delivery_records_by_recipient
                CROSS JOIN outbound_recipients ON delivery = delivery_records.id
                CROSS JOIN outbound_messages ON position = outbound_recipients.message
         WHERE recipient_key = ?1 AND delivery_records.origin = ?2
               AND delivery_records.submitter = ?3
         ORDER BY delivery_records.submitted_at DESC LIMIT ?4";
    /// What the last event of a recipient says, but for those of one kind.
    LAST_DETAIL = "SELECT detail FROM delivery_events WHERE delivery = ?1 AND kind <> ?2
         ORDER BY number DESC LIMIT 1";

    /// The local recipients of a message that wait for an account.
    WAITING_FOR = "SELECT delivery FROM delivery_records CROSS JOIN outbound_accounts
                ON delivery = id
         WHERE message = ?1 AND account = ?2";
    /// Whether every account of a local recipient has its outcome in a record,
    /// and whether one is `?3`.
    LOCAL_OUTCOME = "SELECT min(outcome) > 0, max(outcome = ?3)
         FROM outbound_accounts CROSS JOIN inbound_targets
                ON inbound_targets.account = outbound_accounts.account
         WHERE delivery = ?1
               AND record = (SELECT position FROM inbound_records WHERE id = ?2)";
    END_ACCOUNTS = "DELETE FROM outbound_accounts WHERE delivery = ?1";
    CLOSE_MESSAGE = "UPDATE outbound_messages SET closed_at = ?2, body = NULL, envelope = NULL
         WHERE position = ?1 AND closed_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM outbound_recipients WHERE message = ?1)
               AND NOT EXISTS (SELECT 1 FROM delivery_records CROSS JOIN outbound_accounts
                                      ON delivery = delivery_records.id
                               WHERE message = ?1)";

    /// The first domain after another that a recipient waits for, and when the
    /// first and the last one there are due.
    NEXT_DOMAIN = "SELECT domain, next_attempt_at,
                (SELECT max(next_attempt_at) FROM outbound_recipients AS others
                 WHERE others.domain = first.domain)
         FROM outbound_recipients AS first
         WHERE domain > ?1 ORDER BY domain, next_attempt_at LIMIT 1";
    /// The recipients of a domain that are due from one time to another: the
    /// message, the tries, the expiry and the time.
    IN_DOMAIN = "SELECT message, tries,
                (SELECT expires_at FROM outbound_messages WHERE position = message),
                next_attempt_at
         FROM outbound_recipients WHERE domain = ?1 AND next_attempt_at BETWEEN ?2 AND ?3
         ORDER BY next_attempt_at";
    /// What an attempt needs of an open message.
    MESSAGE_TO_SEND = "SELECT id, origin, submitter, sender, received_id, size, tls,
                submitted_at, expires_at, envelope
         FROM outbound_messages WHERE position = ?1 AND closed_at IS NULL";
    /// The recipients of a message in a domain that are due at a time, those
    /// due after a later one included: no pause is that long.
    DUE_RECIPIENTS = "SELECT delivery, tries, recipient, parameters FROM outbound_recipients
                CROSS JOIN delivery_records ON id = delivery
         WHERE outbound_recipients.message = ?1 AND domain = ?2
               AND NOT (?3 < next_attempt_at AND next_attempt_at <= ?4)";
    /// How many recipients wait, and how many of them are due, as above.
    COUNT_WAITING = "SELECT count(*), count(*) FILTER
                (WHERE NOT (?1 < next_attempt_at AND next_attempt_at <= ?2))
         FROM outbound_recipients";
    /// The waiting recipients of the messages that expired.
    EXPIRED = "SELECT delivery, message, domain, id
         FROM outbound_messages INDEXED BY outbound_messages_by_expiry
                CROSS JOIN outbound_recipients ON message = position
         WHERE closed_at IS NULL AND expires_at <= ?1 ORDER BY expires_at";

    /// A row for each event of a Delivery record.
    DELIVERY = "SELECT outbound_messages.id, delivery_records.origin, delivery_records.submitter,
                recipient, delivery_records.submitted_at, status, status_at, kind, at, detail
         FROM delivery_records JOIN delivery_events ON delivery = delivery_records.id
                LEFT JOIN outbound_messages ON position = message
         WHERE delivery_records.id = ?1 ORDER BY number";

    /// The Delivery records submitted from a moment on and before a place, the
    /// latest first.
    HISTORY = "SELECT id, origin, submitter, recipient, submitted_at, status, status_at
         FROM delivery_records
         WHERE submitted_at >= ?1 AND (submitted_at, id) < (?2, ?3)
         ORDER BY submitted_at DESC, id DESC";
    /// Those to a recipient.
    HISTORY_OF_RECIPIENT = "SELECT id, origin, submitter, recipient, submitted_at, status, status_at
         FROM delivery_records
         WHERE recipient_key = ?4 AND submitted_at >= ?1 AND (submitted_at, id) < (?2, ?3)
         ORDER BY submitted_at DESC, id DESC";
    /// Those a submitter sent.
    HISTORY_OF_SUBMITTER = "SELECT id, origin, submitter, recipient, submitted_at, status, status_at
         FROM delivery_records
         WHERE origin = ?4 AND submitter = ?5 AND submitted_at >= ?1 AND (submitted_at, id) < (?2, ?3)
         ORDER BY submitted_at DESC, id DESC";
    /// A Delivery record with its message, if it has one.
    DELIVERY_HEAD = "SELECT delivery_records.id, delivery_records.origin,
                delivery_records.submitter, recipient, delivery_records.submitted_at, status,
                status_at, sender, received_id, size
         FROM delivery_records LEFT JOIN outbound_messages ON position = message
         WHERE delivery_records.id = ?1";
    EVENTS_OF = "SELECT number, kind, at, detail FROM delivery_events WHERE delivery = ?1
         ORDER BY number";

    /// What a bounce needs of a Delivery record.
    SENT_DELIVERY = "SELECT origin, submitter, recipient, status FROM delivery_records
         WHERE id = ?1";

    /// Adds the next address of a try.
    ADD_ATTEMPT = "INSERT INTO outbound_attempts (delivery, try, number, at, detail)
         SELECT ?1, ?2, coalesce(max(number), 0) + 1, ?3, ?4
         FROM outbound_attempts WHERE delivery = ?1 AND try = ?2";
    /// The addresses the tries of a Delivery record went to.
    ATTEMPTS_OF = "SELECT try, at, detail FROM outbound_attempts WHERE delivery = ?1
         ORDER BY try, number";
    /// The same without what is known of each.
    ATTEMPT_NUMBERS_OF = "SELECT try, number FROM outbound_attempts WHERE delivery = ?1
         ORDER BY try, number";
    ATTEMPT = "SELECT at, detail FROM outbound_attempts
         WHERE delivery = ?1 AND try = ?2 AND number = ?3";
    /// The Delivery records after another that have such rows, and whether each
    /// is still there.
    ATTEMPTED_AFTER = "SELECT delivery,
                EXISTS (SELECT 1 FROM delivery_records WHERE id = delivery)
         FROM outbound_attempts WHERE delivery > ?1
         GROUP BY delivery ORDER BY delivery LIMIT ?2";
    PRUNE_ATTEMPTS = "DELETE FROM outbound_attempts WHERE delivery = ?1";

    /// The policy kept for a domain.
    KEPT_POLICY = "SELECT id, policy, fetched_at, expires_at FROM mta_sts_policies
         WHERE domain = ?1";
    POLICY_ROW = "SELECT rowid FROM mta_sts_policies WHERE domain = ?1";
    KEEP_POLICY = "INSERT OR REPLACE INTO mta_sts_policies
                (domain, id, policy, fetched_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)";
    /// Whether a policy expired, or is to for longer than one can be valid.
    POLICIES_TO_PRUNE = "SELECT EXISTS (SELECT 1 FROM mta_sts_policies WHERE expires_at <= ?1)
                OR EXISTS (SELECT 1 FROM mta_sts_policies WHERE expires_at > ?2)";
    PRUNE_POLICIES = "DELETE FROM mta_sts_policies WHERE domain IN
         (SELECT domain FROM mta_sts_policies WHERE expires_at <= ?1
          ORDER BY expires_at LIMIT ?2)";
    SHORTEN_POLICIES = "UPDATE mta_sts_policies
         SET fetched_at = ?1, expires_at = ?1 + expires_at - fetched_at WHERE expires_at > ?2";

    /// What a mail server is remembered by.
    KEPT_FALLBACK = "SELECT way, since FROM tls_fallbacks WHERE host = ?1";
    KEEP_FALLBACK = "INSERT OR REPLACE INTO tls_fallbacks (host, way, since)
         VALUES (?1, ?2, ?3)";
    FORGET_FALLBACK = "DELETE FROM tls_fallbacks WHERE host = ?1";
    /// Whether one is from before a time, or from after another.
    FALLBACKS_TO_PRUNE = "SELECT EXISTS (SELECT 1 FROM tls_fallbacks WHERE since <= ?1)
                OR EXISTS (SELECT 1 FROM tls_fallbacks WHERE since > ?2)";
    PRUNE_OLD_FALLBACKS = "DELETE FROM tls_fallbacks WHERE since <= ?1";
    PRUNE_LATE_FALLBACKS = "DELETE FROM tls_fallbacks WHERE since > ?1";

    /// The messages closed before a time, in the order they closed, each with
    /// the number of its events, counted as its row is read.
    MESSAGES_CLOSED_BEFORE = "SELECT closed_at, position,
                (SELECT count(*) FROM delivery_records CROSS JOIN delivery_events
                        ON delivery = delivery_records.id
                 WHERE message = position)
         FROM outbound_messages WHERE closed_at < ?1 ORDER BY closed_at, position LIMIT ?2";
    PRUNE_EVENTS = "DELETE FROM delivery_events WHERE delivery IN
         (SELECT id FROM delivery_records WHERE message IN
             (SELECT position FROM outbound_messages WHERE (closed_at, position) <= (?1, ?2)))";
    PRUNE_DELIVERIES = "DELETE FROM delivery_records WHERE message IN
         (SELECT position FROM outbound_messages WHERE (closed_at, position) <= (?1, ?2))";
    PRUNE_MESSAGES = "DELETE FROM outbound_messages WHERE (closed_at, position) <= (?1, ?2)";

    /// Whether a recipient has a Delivery record with a status, submitted from one
    /// time to another.
    RECORDED_SINCE = "SELECT 1
         FROM delivery_records INDEXED BY delivery_records_by_recipient
         WHERE recipient_key = ?1 AND submitted_at BETWEEN ?2 AND ?3
               AND origin = ?4 AND submitter = ?5 AND status = ?6 LIMIT 1";
    /// The Delivery records without a message that ended before a time, in order.
    SUPPRESSED_BEFORE = "SELECT status_at, id
         FROM delivery_records INDEXED BY delivery_records_by_status
         WHERE status = ?1 AND status_at < ?2 AND message IS NULL
         ORDER BY status_at, id LIMIT ?3";
    PRUNE_SUPPRESSED_EVENTS = "DELETE FROM delivery_events WHERE delivery IN
         (SELECT id FROM delivery_records INDEXED BY delivery_records_by_status
          WHERE status = ?1 AND (status_at, id) <= (?2, ?3) AND message IS NULL)";
    PRUNE_SUPPRESSED = "DELETE FROM delivery_records INDEXED BY delivery_records_by_status
         WHERE status = ?1 AND (status_at, id) <= (?2, ?3) AND message IS NULL";
    /// The Delivery records that came to a status from one time to another, each
    /// with what the event of that status says: an unsubscribe may follow.
    ENDED_BETWEEN = "SELECT origin, submitter, recipient_key, status_at,
                (SELECT detail FROM delivery_events WHERE delivery = id AND kind = status
                 ORDER BY number DESC LIMIT 1)
         FROM delivery_records WHERE status = ?1 AND status_at BETWEEN ?2 AND ?3";

    /// What the Sending identities sent from a minute on.
    SENDING_COUNTS = "SELECT identity, minute, recipients FROM sending_counts WHERE minute >= ?1";
    ADD_TO_COUNT = "INSERT INTO sending_counts (identity, minute, recipients) VALUES (?1, ?2, ?3)
         ON CONFLICT (minute, identity) DO UPDATE SET recipients = recipients + excluded.recipients";
    /// Has what was sent after a minute, by a clock that was set back since,
    /// count in that minute.
    BRING_COUNTS_BACK = "INSERT INTO sending_counts (identity, minute, recipients)
         SELECT identity, ?1, recipients FROM sending_counts WHERE minute > ?1
         ON CONFLICT (minute, identity) DO UPDATE SET recipients = recipients + excluded.recipients";
    PRUNE_LATER_COUNTS = "DELETE FROM sending_counts WHERE minute > ?1";
    HAS_OLD_COUNTS = "SELECT EXISTS (SELECT 1 FROM sending_counts WHERE minute < ?1)";
    PRUNE_COUNTS = "DELETE FROM sending_counts WHERE minute < ?1";
}
