//! The memory budget of the server (spine conventions, Memory budget) and
//! the pool, buffer and channel sizes it rests on (AD-1, AD-3). A crate
//! sizes its caches, pools and channels only from these constants and
//! exports its usage as a metric. The AD-15 hostile-input limits (sizes,
//! depths and counts per request) are here too.
//!
//! The initial values come from spike S4 (story 1.6,
//! `spikes/s4-memory/VERDICT.md`): a skeleton of `tabellarius serve` on the
//! AD-1 runtime, with every listener, the NFR-1 reference sessions and the
//! reference accounts open on the S1 engine with encryption on, its
//! anonymous resident memory (`RssAnon`) sampled every second. Each
//! constant says whether its value is measured by S4, a capacity derived
//! from other constants, or a share of the headroom S4 could not measure
//! (the skeleton has no such component).
//!
//! [`MEMORY_BUDGET`] adds the components up for the NFR-1 reference load;
//! a compile-time assertion keeps the total under
//! [`IDLE_ANON_MEMORY_CEILING_BYTES`].
//!
//! The NFR-23 retention defaults live here too, so the stories owning
//! each kind of data reference one constant.

use std::time::Duration;

use crate::egress::reputation::Service;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// NFR-1: anonymous resident memory of the process tree on the reference
/// load, sandbox children included (AD-19 counts them with NFR-1). NFR-1
/// says 256 MB; the decimal reading is the stricter one.
pub const IDLE_ANON_MEMORY_CEILING_BYTES: u64 = 256_000_000;

/// NFR-2: the memory of the server at its busiest, an inbound burst
/// included.
pub const PEAK_MEMORY_CEILING_BYTES: u64 = 1_000_000_000;

/// NFR-1 reference load: Mailbox accounts open, one `account.db` each.
pub const REFERENCE_ACCOUNTS: u64 = 50;

/// NFR-1 reference load: open IDLE or push sessions, each over TLS.
pub const REFERENCE_SESSIONS: u64 = 150;

/// NFR-1 reference load: messages of the largest account, so of the
/// largest mailbox a session can select.
pub const REFERENCE_LARGEST_MAILBOX_MESSAGES: u64 = 50_000;

/// Server-wide databases the `store` crate keeps open beside the account
/// databases: `global.db` and `queue.db`.
pub const SERVER_DATABASES: u64 = 2;

/// AD-1: the runtime has `min(cores, RUNTIME_WORKER_THREADS_MAX)` worker
/// threads. S4 measured the skeleton with 4 workers (24 cores seen) at
/// 0.4 MiB of anonymous memory for the runtime and every listener.
pub const RUNTIME_WORKER_THREADS_MAX: usize = 4;

/// AD-1: threads of the one bounded blocking pool, where every SQLite,
/// fsync and blob call runs. S4 kept the AD-1 value: idle blocking threads
/// exit after Tokio's keep-alive, so the idle skeleton held none of them
/// (only the main thread and the workers were alive). Beside them it has those the spam
/// layers may lose ([`SPAM_THREADS_LOST_MAX`]): the server works as before without them.
/// And those of the submissions ([`SUBMISSIONS_ACCEPTED_AT_ONCE`]), which take none from
/// the mail that comes in.
pub const STORE_BLOCKING_THREADS: usize =
    16 + 2 * SUBMISSIONS_ACCEPTED_AT_ONCE + SPAM_THREADS_LOST_MAX;

/// Stack bytes one runtime thread touches. `RssAnon` counts only the
/// touched pages of Tokio's default stack. A share, not measured by S4
/// (its idle skeleton held no blocking thread).
pub const THREAD_STACK_TOUCHED_BYTES: u64 = 512 * KIB;

/// AD-1: password hashes running at once, behind a semaphore on the
/// blocking pool. S4 kept the AD-1 value.
pub const CONCURRENT_PASSWORD_HASHES: usize = 2;

/// Memory of one argon2id hash: the FR-17 baseline (m = 19 MiB, story
/// 3.1). `auth` takes its memory parameter from here, so the budget line
/// moves with it. A capacity, not measured by S4. `auth` keeps the memory of
/// the [`CONCURRENT_PASSWORD_HASHES`] from one hash to the next.
pub const PASSWORD_HASH_MEMORY_BYTES: u64 = 19 * MIB;

/// Password hashes that wait for one of the [`CONCURRENT_PASSWORD_HASHES`]
/// places; whoever comes after them is refused at once (FR-17). A hash takes
/// some tens of milliseconds, so the last of them waits a few seconds, which
/// a mail client bears, and longer would only serve a flood. What waits holds
/// a password and no memory for its hash. As many as [`IMAP_STRANGERS_MAX`] and
/// [`SUBMISSION_STRANGERS_MAX`]: after a restart every client signs in at once,
/// and none may be told that its password is wrong for that. An initial value,
/// not measured.
pub const PASSWORD_HASHES_WAITING_MAX: usize = 160;

/// The shortest password somebody may choose (FR-17), in code points after
/// normalization.
pub const PASSWORD_MIN_CODE_POINTS: usize = 15;

/// The longest password somebody may choose (FR-17), in code points after
/// normalization. No longer one is stored, so none is hashed at a sign-in.
pub const PASSWORD_MAX_CODE_POINTS: usize = 128;

/// The shortest local part no password of its account may contain (FR-17), in
/// code points. A shorter one is in too many good passwords.
pub const PASSWORD_LOCAL_PART_MIN_CODE_POINTS: usize = 4;

/// The longest text that is normalized as a password. A password of
/// [`PASSWORD_MAX_CODE_POINTS`] typed in its decomposed form takes at most
/// four code points of four bytes for each of its own; what is longer is
/// refused before any work is done on it.
pub const PASSWORD_TEXT_MAX_BYTES: usize = PASSWORD_MAX_CODE_POINTS * 4 * 4;

/// How long an Activation link can be used (FR-10).
pub const ACTIVATION_LINK_LIFETIME: Duration = Duration::from_secs(72 * 60 * 60);

/// How far ahead of the clock an Activation link may have been issued and
/// still work: the steps of a time synchronisation. One from further ahead
/// was issued while the clock was wrong, and would outlive
/// [`ACTIVATION_LINK_LIFETIME`]. A value chosen here, not measured.
pub const ACTIVATION_LINK_ISSUED_AHEAD_MAX: Duration = Duration::from_secs(5 * 60);

/// The App passwords one account may have. An initial value: a person has one
/// for each program on each device, and what is left over is revoked.
pub const APP_PASSWORDS_PER_ACCOUNT_MAX: usize = 64;

/// The longest label of an App password, in code points. An initial value: a
/// device and a program, on one line of a list.
pub const APP_PASSWORD_LABEL_MAX_CODE_POINTS: usize = 64;

/// How long the last use of an App password stays as it was written while its
/// device signs in again and again: a client that opens a connection for each
/// folder makes one write of them. The time a list shows is late by as much.
/// An initial value, not measured.
pub const APP_PASSWORD_USE_WRITTEN_EVERY: Duration = Duration::from_secs(5 * 60);

/// The Sending identities of a server. An initial value: one for each
/// application, not for each customer of one.
pub const SENDING_IDENTITIES_MAX: usize = 128;

/// The longest name of a Sending identity, in characters.
pub const SENDING_IDENTITY_NAME_MAX_LEN: usize = 64;

/// The addresses and patterns one Sending identity may send as.
pub const SENDING_IDENTITY_SENDERS_MAX: usize = 32;

/// The networks one Sending identity may sign in from.
pub const SENDING_IDENTITY_SOURCES_MAX: usize = 32;

/// The credentials one Sending identity may have: one for each host of its
/// application, and some more while they are replaced.
pub const SENDING_CREDENTIALS_PER_IDENTITY_MAX: usize = 8;

/// The longest domain a Sending identity may send as, in characters. Its mail
/// has addresses there whose local part the server makes: that of its bounces, and
/// that which takes an unsubscribe.
pub const SENDING_DOMAIN_MAX_LEN: usize = 195;

const _: () = {
    let (bounce, unsubscribe) = (
        crate::bounce::BounceToken::TEXT_LEN,
        crate::unsubscribe::UnsubscribeToken::LOCAL_PART_LEN,
    );
    let longest = if bounce > unsubscribe {
        bounce
    } else {
        unsubscribe
    };
    assert!(
        longest + 1 + SENDING_DOMAIN_MAX_LEN <= crate::address::Address::MAX_LEN,
        "an address the server makes is too long"
    );
};

/// How long a bounce is still taken that comes to a token whose key signs no
/// more. Each attempt makes its token anew, so this covers the queue of the
/// receiver alone, which seldom keeps a message longer (RFC 5321, section
/// 4.5.4.1, asks for 4 to 5 days).
pub const BOUNCE_KEY_TAKEN_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The keys of the bounce tokens the server has at once: the one that signs, and
/// those whose bounces are still taken. An initial value: who rotates it as
/// often within [`BOUNCE_KEY_TAKEN_AFTER`] waits.
pub const BOUNCE_KEYS_MAX: usize = 16;

/// How long a key signs the tokens of an unsubscribe before the server makes
/// another.
pub const UNSUBSCRIBE_KEY_SIGNS: Duration = Duration::from_secs(90 * DAY_SECONDS);

/// How long a token is still taken whose key signs no more: no link works for
/// less.
pub const UNSUBSCRIBE_KEY_TAKEN_AFTER: Duration = Duration::from_secs(180 * DAY_SECONDS);

/// How long a recipient of List mail is known after the last message that was
/// submitted for it: as long as the links of that message may work.
pub const SENDING_RECIPIENT_RETENTION: Duration = Duration::from_secs(180 * DAY_SECONDS);

/// How often the date of a known recipient moves at most: one that is written to
/// again and again costs one write of it a day.
pub const SENDING_RECIPIENT_DATED_EVERY: Duration = Duration::from_secs(DAY_SECONDS);

/// The known recipients one prune op deletes at most. An initial value, as
/// [`SUPPRESSIONS_PER_PRUNE`].
pub const SENDING_RECIPIENTS_PER_PRUNE: u32 = 1_000;

/// The bytes of a request to unsubscribe, which are read and not looked at.
pub const UNSUBSCRIBE_BODY_MAX_BYTES: usize = 4 * 1024;

/// The unsubscribes over the web that are written at once. Past them a client is
/// asked to come back.
pub const UNSUBSCRIBES_AT_ONCE: usize = 8;

/// When such a client is asked to come back.
pub const UNSUBSCRIBE_RETRY_AFTER: Duration = Duration::from_secs(30);

/// The copies that wait for a recipient which one commit of their unsubscribe ends,
/// the latest messages first. Others follow until none is left.
pub const UNSUBSCRIBE_ENDS_MAX: usize = 256;

/// The tokens nobody here made that one
/// [`source_network`](crate::peer::source_network) may ask for over the web in
/// [`UNSUBSCRIBE_GUESSES_PERIOD`] before it is told to stop.
pub const UNSUBSCRIBE_GUESSES_MAX: usize = 20;

/// For how long they are counted, from the first one.
pub const UNSUBSCRIBE_GUESSES_PERIOD: Duration = Duration::from_secs(60);

/// The networks whose bad tokens are counted at once. Past it no other one is
/// counted: a token cannot be guessed, and the limit is for the noise alone.
pub const UNSUBSCRIBE_GUESSERS_MAX: usize = 448;

/// What counting them takes at most; nothing on an idle server.
pub const UNSUBSCRIBE_GUESSERS_BYTES: u64 = 32 * KIB;

/// The recipients a Sending identity may write to in a minute, an hour and a
/// day until somebody says otherwise (FR-48).
pub const SENDING_RECIPIENTS_PER_MINUTE_DEFAULT: u32 = 50;
/// See [`SENDING_RECIPIENTS_PER_MINUTE_DEFAULT`].
pub const SENDING_RECIPIENTS_PER_HOUR_DEFAULT: u32 = 300;
/// See [`SENDING_RECIPIENTS_PER_MINUTE_DEFAULT`].
pub const SENDING_RECIPIENTS_PER_DAY_DEFAULT: u32 = 1000;

/// The most any of them can be: no Sending identity is without a limit.
pub const SENDING_RECIPIENTS_RATE_MAX: u32 = 100_000;

/// The recipients of one message of a Sending identity, by default (FR-48).
pub const SENDING_RECIPIENTS_PER_MESSAGE_DEFAULT: u32 = 50;
const _: () = assert!(
    SENDING_RECIPIENTS_PER_MESSAGE_DEFAULT <= SENDING_RECIPIENTS_PER_MINUTE_DEFAULT,
    "a message of the size the defaults allow could never be sent"
);

/// The most they can be: what one transaction takes.
pub const SENDING_RECIPIENTS_PER_MESSAGE_MAX: u32 = SMTP_RECIPIENTS_MAX as u32;

/// How long mail of a Sending identity waits in the queue before it is given
/// up, by default (FR-41).
pub const SENDING_QUEUE_EXPIRY_DEFAULT: Duration = Duration::from_secs(5 * DAY_SECONDS);
/// The shortest that can be.
pub const SENDING_QUEUE_EXPIRY_MIN: Duration = Duration::from_secs(60 * 60);
/// The longest that can be.
pub const SENDING_QUEUE_EXPIRY_MAX: Duration = Duration::from_secs(7 * DAY_SECONDS);
const _: () = assert!(
    SENDING_QUEUE_EXPIRY_MAX.as_secs() < SENDING_RECIPIENT_RETENTION.as_secs(),
    "a message would wait for a recipient that is known no more"
);

/// The recipients of each Sending identity in the last minute, hour and day, in
/// memory. Taken from [`PROCESS_BASELINE_BYTES`]; `queue` holds its types to it.
pub const SENDING_COUNTS_BYTES: u64 = 128 * KIB;

/// How long the counts of a minute stay in the journal: a day, and the hour by
/// which the count of a day may free its places late.
pub const SENDING_COUNTS_RETENTION: Duration = Duration::from_secs(DAY_SECONDS + 60 * 60);

/// The rows the right secrets of one Sending identity take in the journal in
/// an hour before those of another network share the last one of their
/// credential, protocol and outcome. An initial value, not measured.
pub const SENDING_SIGN_IN_ROWS_PER_HOUR: usize = 64;

/// The refusals of right secrets of Sending identities that wait in memory for
/// the next rows of the journal, those from one network of one credential
/// together; past it those of another network share one, and what has none is
/// among the failed sign-ins alone. An initial value, not measured.
pub const SENDING_REFUSALS_PER_INTERVAL: usize = 32;

/// The memory they take at most, an upper estimate that `auth` holds its
/// entries to. No line of [`MEMORY_BUDGET`], as that of
/// [`SIGN_IN_FAILURE_COUNTS_BYTES`].
pub const SENDING_REFUSALS_BYTES: usize = 8 * 1024;

/// The Sending identities in memory, each with every sender and source it may
/// have, and one of them twice while it is changed: `identity` holds its types
/// to it. Taken from [`PROCESS_BASELINE_BYTES`].
pub const SENDING_IDENTITIES_BYTES: u64 = 7 * MIB / 4;

/// What the grant of one open session takes: the handle of the session, its
/// entry among the grants and the password hash the entry may hold, which
/// `auth` holds its types to. An upper estimate.
pub const SIGN_IN_GRANT_BYTES: u64 = 512;

/// The rows the failed sign-ins of one journal interval take at most, one
/// for each account, protocol and peer; past it they are counted together
/// (AD-12), so a guess at one account from a few addresses keeps its rows. An
/// initial value, not measured.
pub const SIGN_IN_FAILURE_ROWS_PER_INTERVAL: usize = 16;

/// The memory the counts of [`SIGN_IN_FAILURE_ROWS_PER_INTERVAL`] take at
/// most, an upper estimate that `auth` holds its entries to. No line of
/// [`MEMORY_BUDGET`]: it is lost in the rounding of the process baseline.
pub const SIGN_IN_FAILURE_COUNTS_BYTES: usize = 4 * 1024;

/// The rows the failed sign-ins of one hour take at most; past it they are
/// counted together, in one more row for the hour. It is the budget of a day
/// given out by the hour, so that a flood in the morning does not leave the
/// whole day without an address. An initial value, not measured.
pub const SIGN_IN_FAILURE_ROWS_PER_HOUR: u32 = 400;

/// What a row of the journal of sign-ins takes on the disk with its indexes,
/// an upper estimate that a test of `auth` holds it to.
pub const SIGN_IN_ROW_BYTES: u64 = 128;

/// What the failed sign-ins take on the disk at most, when a flood lasts as
/// long as they are kept: 401 rows for each of the 4,392 hours of
/// [`SECURITY_EVENTS_RETENTION`] are 1.76 million rows, 225 MB.
pub const SIGN_IN_FAILURES_DISK_BYTES: u64 = 256 * MIB;

const _: () = assert!(
    (SIGN_IN_FAILURE_ROWS_PER_HOUR as u64 + 1)
        * (SECURITY_EVENTS_RETENTION.as_secs() / (60 * 60))
        * SIGN_IN_ROW_BYTES
        <= SIGN_IN_FAILURES_DISK_BYTES,
    "a flood of failed sign-ins fills more of the disk than its bound"
);

/// The least time a password hash takes on any processor: it fills and reads
/// [`PASSWORD_HASH_MEMORY_BYTES`] twice. An estimate, not measured.
pub const PASSWORD_HASH_SHORTEST: Duration = Duration::from_millis(10);

/// The sign-in events one prune deletes at most, and those whose address it
/// makes a pseudonym of, so that it does not hold the writer for long.
pub const SIGN_IN_EVENTS_PER_PRUNE: u32 = 4096;

/// The rows the sign-ins that succeed for one account take in an hour at most,
/// one for each protocol and network; past it the last one counts those of
/// other networks too, and shows the last of them. An initial value, not
/// measured: more than the networks a phone crosses in an hour.
pub const SIGN_IN_SUCCESS_ROWS_PER_HOUR: usize = 64;

// The most rows that come in an hour: a success for each hash there is time
// for, the failures of each second, the interval of the journal, and all that
// the accounts may have by App password, which costs no hash.
const _: () = assert!(
    60 * 60
        * (1000 / PASSWORD_HASH_SHORTEST.as_millis() as u64 * CONCURRENT_PASSWORD_HASHES as u64
            + SIGN_IN_FAILURE_ROWS_PER_INTERVAL as u64
            + 1)
        + REFERENCE_ACCOUNTS * SIGN_IN_SUCCESS_ROWS_PER_HOUR as u64
        <= 60 * 60 / MAINTENANCE_INTERVAL.as_secs() * SIGN_IN_EVENTS_PER_PRUNE as u64,
    "sign-ins are written faster than they are pruned"
);

// Those of the Sending identities have a prune of their own. One past its rows
// has another for each credential and each thing that can come of it: as many
// again at most, which `auth` checks.
const _: () = assert!(
    2 * (SENDING_IDENTITIES_MAX * SENDING_SIGN_IN_ROWS_PER_HOUR) as u64
        <= 60 * 60 / MAINTENANCE_INTERVAL.as_secs() * SIGN_IN_EVENTS_PER_PRUNE as u64,
    "the sign-ins of Sending identities are written faster than they are pruned"
);

/// FR-17: bytes of one entry of the embedded list of breached passwords,
/// the first 64 bits of a SHA-1 hash.
pub const BREACHED_PASSWORD_ENTRY_BYTES: usize = 8;

/// FR-17: entries of the embedded list of breached passwords at most.
/// `scripts/vendor_password_list.py` has this bound, the one above and the
/// one below too, and its test compares them.
pub const BREACHED_PASSWORDS_MAX: usize = 1_000_000;

/// FR-17: size of the embedded list of breached passwords at most.
pub const BREACHED_PASSWORD_LIST_MAX_BYTES: usize = 8_000_000;

const _: () = assert!(
    BREACHED_PASSWORDS_MAX * BREACHED_PASSWORD_ENTRY_BYTES == BREACHED_PASSWORD_LIST_MAX_BYTES,
    "the two bounds of the list of breached passwords disagree"
);

/// The failed sign-ins one network may have in a row, over every protocol,
/// before it waits (FR-20). An initial value, not measured: a household or an
/// office where each device tries a few passwords stays below it, and a device
/// that repeats one wrong password counts once.
pub const SIGN_IN_SOURCE_BURST_DEFAULT: u32 = 20;

/// The failed sign-ins one address may have in a row, from all networks
/// together, before those that did not sign in to it lately wait (FR-20). The
/// failures of a network that did count too, while there is room. An initial
/// value, not measured: more than [`SIGN_IN_SOURCE_BURST_DEFAULT`], so that it
/// takes several networks to keep the owner out of a new one.
pub const SIGN_IN_ACCOUNT_BURST_DEFAULT: u32 = 50;

/// How long either limit takes to allow one more failed sign-in. An initial
/// value, not measured: a guesser has some 1,440 attempts a day, nothing
/// against a password of [`PASSWORD_MIN_CODE_POINTS`], and somebody who
/// mistyped waits no longer than a person does.
pub const SIGN_IN_INTERVAL_DEFAULT: Duration = Duration::from_secs(60);

const _: () = assert!(
    SIGN_IN_ACCOUNT_BURST_DEFAULT > SIGN_IN_SOURCE_BURST_DEFAULT,
    "one network alone keeps the owner of an account out of a new one"
);

/// The bounds of the settings of [`SIGN_IN_SOURCE_BURST_DEFAULT`] and
/// [`SIGN_IN_ACCOUNT_BURST_DEFAULT`]: with less, one client that tries its
/// password a few times waits; with more, the limit is none.
pub const SIGN_IN_BURST_MIN: u32 = 5;
/// See [`SIGN_IN_BURST_MIN`].
pub const SIGN_IN_BURST_MAX: u32 = 1000;

/// The bounds of the settings of [`SIGN_IN_INTERVAL_DEFAULT`]. The longest is
/// what somebody who shares a network with a guesser may be asked to wait.
pub const SIGN_IN_INTERVAL_MIN: Duration = Duration::from_secs(1);
/// See [`SIGN_IN_INTERVAL_MIN`].
pub const SIGN_IN_INTERVAL_MAX: Duration = Duration::from_secs(60 * 60);

/// How long a network that signed in to an account is spared the limit of the
/// account, the default and the most: the journal the networks are read back
/// from has no address past it.
pub const SIGN_IN_KNOWN_SOURCE_FOR: Duration = SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER;

/// The sign-ins that succeed for one address from one network in a row, before
/// they wait too: each is a write, and with an App password there is no hash to
/// slow them down. An initial value, not measured: some fifteen clients that
/// open all of [`IMAP_SESSIONS_PER_ACCOUNT_MAX`] at once stay below it.
pub const SIGN_IN_SUCCESSES_BURST: u32 = 300;

/// How long that limit takes to allow one more. An initial value: a client
/// that opens a connection for each thing it does stays below one a second.
pub const SIGN_IN_SUCCESSES_INTERVAL: Duration = Duration::from_secs(1);

/// The sign-ins that succeed for one account in a row, from all networks
/// together, before its App passwords wait, so that a new network does not
/// start afresh. A password waits for its hash instead. An initial value:
/// several times [`SIGN_IN_SUCCESSES_BURST`], here and in the interval, so that
/// a client gone wrong in one network does not keep out those elsewhere.
pub const SIGN_IN_ACCOUNT_SUCCESSES_BURST: u32 = 1000;

/// How long that limit takes to allow one more.
pub const SIGN_IN_ACCOUNT_SUCCESSES_INTERVAL: Duration = Duration::from_millis(250);

const _: () = assert!(
    SIGN_IN_ACCOUNT_SUCCESSES_BURST > SIGN_IN_SUCCESSES_BURST
        && SIGN_IN_ACCOUNT_SUCCESSES_INTERVAL.as_millis() < SIGN_IN_SUCCESSES_INTERVAL.as_millis(),
    "one network alone uses up the sign-ins of an account"
);

/// The sign-ins that succeed for one Sending identity in a row, from all
/// networks together. Beside them no login and network has a limit: an
/// application may open a connection for each message, so what holds it is the
/// recipients it may write to. This is as many as the largest limit allows, and
/// it catches only one that signs in without end and sends nothing.
pub const SIGN_IN_IDENTITY_SUCCESSES_BURST: u32 = SENDING_RECIPIENTS_RATE_MAX;

/// How long that limit takes to allow one more: the burst again in an hour, the
/// largest limit of one being that of a message for each of them.
pub const SIGN_IN_IDENTITY_SUCCESSES_INTERVAL: Duration =
    Duration::from_millis(60 * 60 * 1000 / SENDING_RECIPIENTS_RATE_MAX as u64);

/// How long a wrong password is remembered after it was last tried, so that
/// trying it again counts no more: longer than a mail client waits between two
/// tries. An initial value.
pub const SIGN_IN_WRONG_PASSWORD_REMEMBERED_FOR: Duration = Duration::from_secs(DAY_SECONDS);

/// The networks whose failed sign-ins are counted at once. A full table
/// forgets the one that would be forgotten first, here and below. Initial
/// values, not measured: far more than the networks and the addresses that
/// fail in the same hour at a server of [`REFERENCE_ACCOUNTS`].
pub const SIGN_IN_SOURCES_MAX: usize = 2048;

/// The addresses whose failed sign-ins are counted at once.
pub const SIGN_IN_ACCOUNTS_MAX: usize = 2048;

/// The pairs of an address and a network whose sign-ins that succeed are
/// counted at once. Each sign-in counts for [`SIGN_IN_SUCCESSES_INTERVAL`], so
/// a pair does not stay long.
pub const SIGN_IN_SUCCESSES_MAX: usize = 512;

/// The accounts and Sending identities whose sign-ins that succeed are counted
/// at once.
pub const SIGN_IN_ACCOUNT_SUCCESSES_MAX: usize = 128;

/// The wrong passwords remembered at once.
pub const SIGN_IN_WRONG_PASSWORDS_MAX: usize = 2048;

/// The pairs of an account and a network that signed in to it that are known
/// at once.
pub const SIGN_IN_KNOWN_SOURCES_MAX: usize = 4096;

/// Those of one account; a new one takes the place of its oldest. An initial
/// value, not measured: the networks a phone has in
/// [`SIGN_IN_KNOWN_SOURCE_FOR`].
pub const SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX: usize = 64;

const _: () = assert!(
    REFERENCE_ACCOUNTS as usize * SIGN_IN_KNOWN_SOURCES_PER_ACCOUNT_MAX
        <= SIGN_IN_KNOWN_SOURCES_MAX,
    "the networks of some accounts take the place of those of others"
);

/// What the tables of the limiter of the sign-ins take, all full, which `auth`
/// holds its entries to. They are allocated at the start and never grow.
pub const SIGN_IN_LIMITER_BYTES: usize = 208 * KIB as usize;

/// How long the errors of the sign-ins the server cannot judge stay out of the
/// log after one: any peer can repeat it as often as it likes.
pub const SIGN_IN_FAULT_LOG_INTERVAL: Duration = TLS_FAULT_LOG_INTERVAL;

/// AD-3: read connections of one database's read pool, beside its one
/// write connection. S4 measured one read connection of an account in
/// ordinary use at 0.6 MiB with
/// [`SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION`] (the cache full after one
/// list, one resync and one search).
pub const STORE_READ_POOL_CONNECTIONS: usize = 2;

/// The steps of SQLite between two looks at whether a read that can be
/// stopped should go on: some microseconds of work, so the look costs nothing
/// that shows and a read stops at once. Decided by story 3.9.
pub const STOPPABLE_READ_STEPS: i32 = 100;

/// What a read that can be stopped reads of a database file at once, whatever
/// the page it needs: it may have thousands to wait for, which are near each
/// other and seldom in a row. Measured by story 3.9 on the first search of an
/// account of 50,000 messages, with nothing of it in memory: the search with the
/// most reads waits 605 times for the disk instead of 2,735, and has it read
/// 42 MB instead of 12. Blocks of 256 KiB would wait less still, and have an
/// ordinary search read 40 MB.
pub const SNAPSHOT_READ_BLOCK_BYTES: usize = 64 * KIB as usize;

/// AD-3: write connections of one database.
pub const STORE_WRITE_CONNECTIONS: usize = 1;

/// `PRAGMA cache_size` of every SQLite connection, in bytes. S4 measured
/// the warm p99 of the S1 canonical reads on the 50,000-message account
/// (one connection, the store in the OS page cache, a 24-core host)
/// nearly unchanged from 4 MiB (the S1 size) down to 256 KiB, every one
/// far under NFR-6, while 4 MiB per connection put the reference load at
/// 628 MiB once every cache was full. The nightly NFR-6 gate on the
/// target host confirms the size.
pub const SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION: u64 = 512 * KIB;

/// Anonymous memory of one open SQLite connection besides its page cache
/// (schema, prepared statements). S4 measured 70 KiB: the bytes glibc had
/// in use with every page cache of the reference accounts full, less the
/// caches, the sessions, the selected mailboxes and the channels, divided
/// by the connections. That figure also holds the WAL index, budgeted
/// apart below; the rest is margin for the real schema's statements.
///
/// The full-text index adds some 120 KiB an account, measured by story 3.9 on
/// 50 accounts that each took five messages: half of it is pages of its tables
/// in the page cache, the rest FTS5 itself, on the connection that writes. It
/// fits in what the WAL index is counted twice for.
pub const SQLITE_CONNECTION_OVERHEAD_BYTES: u64 = 80 * KIB;

/// The WAL index the S2 VFS keeps in process memory, per database: two of
/// SQLite's 32 KiB wal-index blocks. The first indexes more frames than
/// the default autocheckpoint leaves in the WAL; the second is margin. A
/// capacity, measured by S4 only inside the connection overhead.
pub const WAL_INDEX_BYTES_PER_DATABASE: u64 = 64 * KIB;

/// SQLite temporary storage, held in memory (`SQLITE_TEMP_STORE=3`), for
/// every statement running at once. A share, not measured by S4 apart
/// from its totals.
pub const SQLITE_TEMP_STORE_BYTES: u64 = 4 * MIB;

/// Read buffer of every client session.
pub const SESSION_READ_BUFFER_BYTES: u64 = 8 * KIB;

/// Write buffer of every client session.
pub const SESSION_WRITE_BUFFER_BYTES: u64 = 8 * KIB;

/// The largest TLS record rustls buffers in each direction: 16 KiB of
/// plaintext plus the TLS 1.2 ciphertext expansion limit.
pub const TLS_RECORD_BUFFER_BYTES: u64 = 16 * KIB + 2 * KIB;

/// Measured anonymous memory of one idle TLS session: the rustls
/// connection, the task and the touched pages of its buffers. S4 measured
/// 26.8 KiB per session (the reference sessions idle on the S3
/// configuration, half of them after STARTTLS), rounded up. The budget
/// adds every buffer at full capacity on top (see [`MEMORY_BUDGET`]).
pub const TLS_SESSION_IDLE_BYTES: u64 = 27 * KIB;

/// Bytes per message of the UID map an IMAP session keeps for its
/// selected mailbox (S4: a `u32` per message, 3.4 MiB for the INBOXes of
/// the reference accounts).
pub const SELECTED_MAILBOX_BYTES_PER_MESSAGE: u64 = 4;

/// Submissions queued for one store writer before senders wait.
pub const STORE_SUBMISSION_CHANNEL_DEPTH: u64 = 32;

/// Longest `reason` and `client` of an [`Actor`](crate::actor::Actor), in
/// UTF-8 bytes: every logged op stores them. A reason is the caller's own
/// text and is refused past it; a client identification comes from the
/// peer (an IMAP `ID`, a user agent) and is truncated to it.
pub const ACTOR_TEXT_MAX_BYTES: usize = 256;

/// Longest value of a text setting (AD-23), in UTF-8 bytes. A registration
/// may set a lower bound. A change stores the value three times: in its
/// row, and in the audit entry as the old and the new value.
pub const SETTING_TEXT_MAX_BYTES: usize = 4096;

/// Most Trusted relays. They are the servers mail comes through while a
/// domain moves here, so a few, and whoever holds one of these addresses is
/// believed about who sends.
pub const TRUSTED_RELAYS_MAX: usize = 16;

/// The longest text of an address, an IPv4 one mapped into IPv6, with its
/// comma and a space.
const RELAY_TEXT_MAX_BYTES: usize = "0000:0000:0000:0000:0000:ffff:255.255.255.255, ".len();

const _: () = assert!(TRUSTED_RELAYS_MAX * RELAY_TEXT_MAX_BYTES <= SETTING_TEXT_MAX_BYTES);

/// Longest key of a setting (AD-23), in bytes.
pub const SETTING_KEY_MAX_BYTES: usize = 128;

/// Entries of the audit log (AD-18) its verification reads at once: a page
/// is held in memory, and a read connection is given back after each.
pub const AUDIT_VERIFY_PAGE_ENTRIES: u32 = 256;

/// Journal writes (AD-17) one database buffers between two group commits;
/// past it, a new one is refused until the next commit. It counts the
/// caller's closures, each with its captures, not the rows a closure
/// writes nor their bytes; their memory is part of
/// [`IN_FLIGHT_BYTES`]. A capacity, not measured by S4.
pub const JOURNAL_PENDING_ROWS_MAX: usize = 4096;

/// Commit notifications kept per account for IDLE and push sessions: the
/// latest, which is all a session needs to read what changed (AD-11).
pub const ACCOUNT_EVENT_CHANNEL_DEPTH: u64 = 1;

/// One queued submission or notification: a handle, its payload counted
/// in [`IN_FLIGHT_BYTES`]. A capacity, not measured by S4.
pub const CHANNEL_SLOT_BYTES: u64 = 128;

/// One account's writer task and empty channels. S4 measured 0.7 MiB and
/// 1.5 MiB for the reference accounts with their sessions subscribed, in
/// two runs whose spread is the scenario's run-to-run noise (up to 30 KiB
/// per account), rounded up. The budget adds every channel slot full.
pub const WRITER_TASK_BYTES: u64 = 32 * KIB;

/// The process without sessions or accounts: runtime, listeners, TLS
/// configuration, and what the skeleton lacks (logging, metrics registry,
/// settings handles, directory and spam tables). S4 measured the skeleton
/// at 0.4 MiB; the rest is a share for the real binary, less what
/// [`FETCHES_BYTES`], [`SENDING_IDENTITIES_BYTES`], [`SENDING_COUNTS_BYTES`],
/// [`DKIM_OPEN_KEYS_BYTES`], [`MTA_STS_UNWRITTEN_BYTES`],
/// [`TLS_FALLBACKS_UNWRITTEN_BYTES`] and [`TRUST_ANCHORS_BYTES`] took of it.
pub const PROCESS_BASELINE_BYTES: u64 = 8 * MIB
    - FETCHES_BYTES
    - SENDING_IDENTITIES_BYTES
    - SENDING_COUNTS_BYTES
    - DKIM_OPEN_KEYS_BYTES
    - MTA_STS_UNWRITTEN_BYTES as u64
    - TLS_FALLBACKS_UNWRITTEN_BYTES
    - TRUST_ANCHORS_BYTES;

/// All `moka` caches together, but the resolver's
/// ([`DNS_CACHE_BYTES`]). A share, not measured by S4 (none): whoever brings the
/// first one measures it. The stacks of [`SPAM_THREADS_LOST_MAX`] were taken from it.
pub const MOKA_CACHES_BYTES: u64 = MIB / 4 - MTA_STS_FAILURES_BYTES;

/// What the resolver of `dns` keeps of the answers it got: the answers, and
/// the signatures it verified for them (AD-29). A share, taken from
/// [`MOKA_CACHES_BYTES`].
pub const DNS_CACHE_BYTES: u64 = 4 * MIB;

/// What the resolver keeps for one question beside the records of its
/// answer, which are counted apart. Story 2.3 measured the growth of
/// `RssAnon` at 8.6 KiB per question about an absent name of a signed zone,
/// and at 16 KiB per name of a signed zone of its own with keys of the size
/// of RSA ones, the records and the keys included.
pub const DNS_CACHE_BYTES_PER_QUESTION: u64 = 8 * KIB;

/// What the resolver keeps of the answers of blocklists and reputation services,
/// apart from [`DNS_CACHE_BYTES`]: whoever writes a message chooses the domains
/// that are asked about, and must not push out the keys and the answers DANE
/// rests on. A share, taken from [`MOKA_CACHES_BYTES`] with
/// [`DNS_ABSENT_FROM_LISTS_BYTES`].
pub const DNS_LISTS_CACHE_BYTES: u64 = MIB;

/// How many names each list is remembered not to hold. Lists answer so about
/// most of what they are asked, and their operators bound the queries of a day:
/// the same senders and domains come back all the time.
pub const DNS_ABSENT_PER_LIST_MAX: usize = 256;

/// The longest a name is remembered as absent from a list, whatever time the
/// zone gives: a sender may be listed at any moment.
pub const DNS_ABSENT_FROM_LIST_REMEMBERED_MAX: Duration = Duration::from_secs(10 * 60);

/// What one name absent from a list takes, its place in the table included. A
/// name has at most 255 bytes.
const DNS_ABSENT_BYTES: u64 = 512;

/// The most the names absent from every service of the catalog take.
pub const DNS_ABSENT_FROM_LISTS_BYTES: u64 =
    (Service::CATALOG.len() * DNS_ABSENT_PER_LIST_MAX) as u64 * DNS_ABSENT_BYTES;

/// The most questions one resolver may cache the answers of: the flat charge
/// of so many fills [`DNS_CACHE_BYTES`], so a fresh one takes its place by
/// then.
pub const DNS_CACHED_QUESTIONS_MAX: usize =
    (DNS_CACHE_BYTES / DNS_CACHE_BYTES_PER_QUESTION) as usize;

/// What lookups through caches of their own keep of the answers, for as long
/// as they last: the verification of a Hosted domain asks a few questions per
/// host name, and the keys of a few zones. Past it, empty caches take over.
/// No line of [`MEMORY_BUDGET`]: an idle server holds none, and
/// [`ADMIN_CONNECTIONS_MAX`] bounds how many there are at once.
pub const DNS_OWN_CACHES_BYTES: u64 = MIB;

/// How often the DNSSEC validation of the resolver is checked again, and the
/// host's `resolv.conf` read again, while it works (AD-29). An initial value,
/// not measured.
pub const DNS_CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// [`DNS_CHECK_INTERVAL`] while validation is unavailable: a host whose
/// network comes up after the server gets DANE soon after.
pub const DNS_CHECK_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// The same after the first check of all: mail waits for the second one, and the
/// network of a host is often up a moment after the server.
pub const DNS_CHECK_FIRST_RETRY: Duration = Duration::from_secs(10);

/// How long what needs validation waits after a first check that failed. Past it
/// validation counts as unavailable, whether the second one ended or not.
pub const DNS_SECOND_CHECK_PATIENCE: Duration = Duration::from_secs(35);

const _: () = assert!(
    DNS_CHECK_FIRST_RETRY.as_secs() + DNS_LOOKUP_DEADLINE.as_secs()
        < DNS_SECOND_CHECK_PATIENCE.as_secs(),
    "a second check that takes its time is not waited for"
);

/// How long one DNS lookup may take, every query it makes to authenticate
/// its answer included; past it the answer is unavailable. An initial value,
/// not measured.
pub const DNS_LOOKUP_DEADLINE: Duration = Duration::from_secs(20);

/// How many questions the resolver of `dns` asks for one lookup beside those
/// the validation of each makes: the aliases it follows by itself, and, for
/// an answer whose signatures do not hold, the zones it goes through to
/// tell a forgery from a key it could not fetch. Past it the answer is
/// unavailable. An answer about to be refused is asked for once more, within
/// the same number again. An initial value: enough for a reversed IPv6
/// address in a blocklist, of more than 32 labels.
pub const DNS_QUESTIONS_PER_LOOKUP_MAX: usize = 64;

/// The longest answer the resolver of `dns` asks for over UDP: what goes through
/// any network in one piece, as the operators of nameservers agreed on for the
/// DNS flag day of 2020. A longer one comes over TCP. Each question holds a buffer
/// of that size for each time it is sent.
pub const DNS_UDP_ANSWER_MAX_BYTES: u16 = 1232;

/// The longest answer it takes over TCP, where one may have 64 KiB. Whoever owns
/// a domain chooses what is answered about it, and the resolver library makes many
/// times its size of an answer. The texts of a domain that has proved itself to
/// dozens of services take some 8 KiB. A longer answer is none.
pub const DNS_ANSWER_MAX_BYTES: usize = 16 * KIB as usize;

/// The most records of one answer over TCP, for each takes some hundred bytes
/// however short it is. Over UDP there is room for some hundred.
pub const DNS_ANSWER_RECORDS_MAX: usize = 128;

/// How many aliases the resolver of `dns` follows by itself for one name.
pub const DNS_ALIASES_MAX: usize = 8;

/// How long the resolver of `dns` remembers that the signatures of a name do
/// not hold, or that finding out takes too many questions. RFC 4035,
/// section 4.7, asks for a short time: the zone may be repaired.
pub const DNS_BOGUS_REMEMBERED: Duration = Duration::from_secs(60);

/// How long one lookup may take to count the keys its answer rests on, which
/// the caches hold. An initial value: the nameservers were just asked for
/// them.
pub const DNS_KEY_COUNT_DEADLINE: Duration = Duration::from_secs(2);

/// How long the log still hides a secret that was replaced or removed, such as
/// the key of a reputation service. Such a key stands in the names that are
/// asked, and the resolver library writes a name while it asks it and while it
/// reads the answer, both within one lookup; its caches hold names and write
/// none. So nothing can write it much longer than one lookup takes. An hour is
/// far past that, and bounds what the server holds of old secrets.
pub const REPLACED_SECRET_HIDDEN_FOR: Duration = Duration::from_secs(60 * 60);

const _: () = assert!(
    REPLACED_SECRET_HIDDEN_FOR.as_secs()
        > 10 * (DNS_LOOKUP_DEADLINE.as_secs() + DNS_KEY_COUNT_DEADLINE.as_secs())
);

const _: () = assert!(
    DNS_LOOKUP_DEADLINE.as_secs() + DNS_KEY_COUNT_DEADLINE.as_secs()
        < ADMIN_REQUEST_TIMEOUT.as_secs(),
    "a verification of a domain, whose lookups run at once, must end within its request"
);

/// The authoritative nameservers of a zone that are asked one by one whether
/// a record is published. The zone of a name to certify with DNS-01 cannot
/// have more. The root zone has 13.
pub const DNS_AUTHORITATIVE_SERVERS_MAX: usize = 16;

/// How long one authoritative nameserver may take to answer one question,
/// over one of its addresses.
pub const DNS_AUTHORITATIVE_TIMEOUT: Duration = Duration::from_secs(4);

/// How long all of them may take together, with the lookups that find them.
pub const DNS_AUTHORITATIVE_DEADLINE: Duration = Duration::from_secs(60);

/// How long they may take for the record of a DKIM key: an Administrator waits
/// for what they say, and a change follows it in the same request. An initial
/// value.
pub const DKIM_RECORD_DEADLINE: Duration = Duration::from_secs(20);

const _: () = assert!(
    DKIM_RECORD_DEADLINE.as_secs() < ADMIN_REQUEST_TIMEOUT.as_secs(),
    "the nameservers that do not answer must be told within the request"
);

/// The TXT records of one name that are read, and the characters kept of
/// each: the answer of a nameserver is shown to the Operator.
pub const DNS_TXT_RECORDS_MAX: usize = 64;

/// See [`DNS_TXT_RECORDS_MAX`]. The value of a DNS-01 challenge has 43.
pub const DNS_TXT_CHARACTERS_MAX: usize = 64;

/// The bytes of one string of a TXT record (RFC 1035, section 3.3). A longer
/// text is several strings.
pub const DNS_STRING_MAX_BYTES: usize = 255;

/// The mechanisms and modifiers of one SPF evaluation that ask the DNS
/// (RFC 7208, section 4.6.4). One more is a `permerror`.
pub const SPF_LOOKUPS_MAX: u32 = 10;

/// The lookups of one SPF evaluation that may find nothing (RFC 7208, section
/// 4.6.4). One more is a `permerror`.
pub const SPF_VOID_LOOKUPS_MAX: u32 = 2;

/// The mail exchanges one `mx` mechanism of SPF may lead to (RFC 7208,
/// section 4.6.4). One more is a `permerror`.
pub const SPF_MX_NAMES_MAX: usize = 10;

/// The names of an address SPF looks at (RFC 7208, section 4.6.4). The rest
/// is ignored.
pub const SPF_PTR_NAMES_MAX: usize = 10;

/// The DKIM signatures of one message that are verified, each at the cost of
/// a lookup and of the check of a signature. The rest is ignored. The value
/// of the author of `mail-auth`.
pub const DKIM_SIGNATURES_MAX: usize = 16;

/// The size of the RSA key the server makes for DKIM, and the smallest it signs
/// with, which is that of `aws-lc-rs`, in bits.
pub const DKIM_RSA_BITS_MIN: u32 = 2_048;

/// The largest RSA key the server signs with: a verifier need not read a larger
/// one (RFC 8301, section 3.2).
pub const DKIM_RSA_BITS_MAX: u32 = 4_096;

/// Under this, Gmail refuses the signatures of an RSA key, in bits.
pub const DKIM_RSA_BITS_GMAIL_MIN: u32 = 1_024;

/// The longest file a private key for DKIM is read from. That of an RSA key of
/// [`DKIM_RSA_BITS_MAX`] takes a quarter of it.
pub const DKIM_KEY_FILE_MAX_BYTES: usize = 16 * KIB as usize;

/// The longest text of the record of a DKIM key the server makes or imports,
/// that of an RSA key of [`DKIM_RSA_BITS_MAX`] bits: the key with what its
/// encoding adds, in base64, and the tags before it. A test of `crypto` holds
/// the record to that.
pub const DKIM_RECORD_TEXT_MAX_BYTES: usize =
    32 + (DKIM_RSA_BITS_MAX as usize / 8 + 48).div_ceil(3) * 4;

/// How long resolvers keep the record of a DKIM key, in the line given for a
/// zone file. An initial value.
pub const DKIM_RECORD_TTL_SECONDS: u32 = 3_600;

/// What is told of one nameserver that lacks the record of a DKIM key, whatever
/// it answered.
pub const DKIM_RECORD_TOLD_MAX_CHARS: usize = 400;

/// The nameservers told one by one about the record of a DKIM key they lack:
/// all that are asked, when their addresses agree.
pub const DKIM_RECORD_SERVERS_TOLD_MAX: usize = DNS_AUTHORITATIVE_SERVERS_MAX;

/// How long the record of a retired DKIM key stays published: a message the key
/// signed may wait that long in the queue of a relay before its receiver looks
/// the record up.
pub const DKIM_RETIRED_RECORD_KEPT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The retired DKIM keys of one domain. An initial value: a rotation retires
/// one of each type, and nobody rotates every day.
pub const DKIM_RETIRED_KEYS_MAX: usize = 8;

/// The DKIM keys of one domain: each type has one that waits and one that signs
/// at most.
pub const DKIM_KEYS_PER_DOMAIN_MAX: usize =
    DKIM_RETIRED_KEYS_MAX + 2 * crate::dkim::DkimKeyType::ALL.len();

/// The Hosted domains in one page of the list of their DKIM keys. A page fits
/// in [`ADMIN_REPLY_MAX_BYTES`] whatever the keys, which the crate `admin`
/// checks where it writes one.
pub const DKIM_DOMAINS_PER_PAGE_MAX: usize = 16;

/// The domains whose signing keys stay open in memory, those that sent last;
/// the keys of another are read from the store and opened when it sends. An
/// initial value, not measured.
pub const DKIM_OPEN_DOMAINS_MAX: usize = 8;

/// What one open DKIM key takes, one of [`DKIM_RSA_BITS_MAX`] bits that has
/// signed: a test of `crypto` holds it to that.
pub const DKIM_OPEN_KEY_BYTES: u64 = 16 * KIB;

/// The DKIM keys open in memory, those of the domain that is opened next
/// included. Taken from [`PROCESS_BASELINE_BYTES`]. Keys that have to make room
/// while a message is signed with them last until then: whoever signs counts
/// them, those of one domain for each message signed at once.
pub const DKIM_OPEN_KEYS_BYTES: u64 = ((DKIM_OPEN_DOMAINS_MAX + 1)
    * crate::dkim::DkimKeyType::ALL.len()) as u64
    * DKIM_OPEN_KEY_BYTES;

/// The ARC sets of one message (RFC 8617, section 4.2.1). A chain of more
/// does not verify.
pub const ARC_SETS_MAX: usize = 50;

/// How long the SPF check of one transaction may take (RFC 7208, section
/// 4.6.4, asks for this much at least). One that takes longer is a
/// `temperror`.
pub const SPF_TIME_MAX: Duration = Duration::from_secs(20);

/// The memory the records of one SPF check may take together once read, those
/// they include with them. There is room for some 500 networks. A check that needs
/// more is a `permerror`.
pub const SPF_RECORDS_MAX_BYTES: usize = 64 * KIB as usize;

/// The SPF checks made at once; the others wait for their turn. An initial value: a
/// burst of 50 messages a second (NFR-2) has as many under way when each takes
/// 0.6 s.
pub const SENDER_CHECKS_AT_ONCE: usize = 32;

/// How long a check keeps its turn while others wait for one: a stranger may have
/// as many silent nameservers as there are turns. With twice as many checks ahead
/// of it, that of a message still ends within [`AUTHENTICATION_KEYS_TIME_MAX`]. An
/// initial value.
pub const SENDER_CHECK_TURN_TIME: Duration = Duration::from_secs(1);

/// The memory one check may hold: a lookup under way, the longest answer read
/// while the signatures over it are looked for, and [`SPF_RECORDS_MAX_BYTES`].
/// `crates/spam/tests/sender_memory.rs` measures it.
pub const SENDER_CHECK_BYTES: u64 = 256 * KIB;

/// [`SENDER_CHECK_BYTES`] of all the checks made at once. No line of
/// [`MEMORY_BUDGET`]: an idle server makes none.
pub const SENDER_CHECKS_BYTES: u64 = SENDER_CHECKS_AT_ONCE as u64 * SENDER_CHECK_BYTES;

/// The longest answer about a key or a policy that is kept, in memory. The key of
/// an RSA signature of 4096 bits takes less than a quarter of it. A longer answer
/// is a `temperror`.
pub const KEY_ANSWER_MAX_BYTES: usize = 4 * KIB as usize;

/// The memory the lookup of a key or of a policy may hold while it is under way,
/// more than its answer takes. `crates/spam/tests/key_memory.rs` measures it.
pub const KEY_LOOKUP_BYTES: usize = 36 * KIB as usize;

/// The lookups of keys and policies counted for each message. Nearly all need
/// fewer, one a list and two servers signed among them. The memory for the others
/// is borrowed, and they have no answer when there is none.
pub const KEY_LOOKUPS_COUNTED: usize = 8;

/// [`KEY_LOOKUP_BYTES`] of [`KEY_LOOKUPS_COUNTED`], counted in
/// [`DELIVERY_MEMORY_BYTES`] for each message that is judged.
pub const KEY_LOOKUPS_BYTES: usize = KEY_LOOKUPS_COUNTED * KEY_LOOKUP_BYTES;

/// The part of [`SPF_TIME_MAX`] the names of the client's address may take,
/// all together. Whoever holds the address holds its reverse zone. A check that
/// needed more, and did not pass, is a `temperror`. An initial value.
pub const SPF_REVERSE_TIME_MAX: Duration = Duration::from_secs(1);

const _: () = assert!(
    SPF_REVERSE_TIME_MAX.as_millis() < AUTHENTICATION_KEYS_TIME_MAX.as_millis(),
    "a slow reverse zone has SPF end late"
);

/// How long SPF, DKIM, DMARC and ARC may take for one message once it is
/// there, the wait for a thread not included. What has no answer by then is a `temperror`, and what is known
/// counts. An initial value.
pub const AUTHENTICATION_TIME_MAX: Duration = Duration::from_secs(4);

/// The part of [`AUTHENTICATION_TIME_MAX`] the keys of the signatures and the
/// SPF check may take: the rest is for DMARC, which needs their results.
pub const AUTHENTICATION_KEYS_TIME_MAX: Duration = Duration::from_secs(3);

const _: () = assert!(
    AUTHENTICATION_KEYS_TIME_MAX.as_millis() < AUTHENTICATION_TIME_MAX.as_millis()
        && AUTHENTICATION_TIME_MAX.as_millis() < SPAM_LAYER_TIME_MAX.as_millis(),
    "a message is judged without what is known of who sent it"
);

/// The keys of the DKIM signatures of one message asked for at once, and
/// again those of its ARC chain: neither waits for the other.
pub const AUTHENTICATION_KEYS_AT_ONCE: usize = 8;

/// The keys that may prove one author domain asked for at once, beside
/// [`AUTHENTICATION_KEYS_AT_ONCE`]: those of domains whose nameservers do not
/// answer would otherwise take every turn.
pub const AUTHOR_KEYS_AT_ONCE: usize = 4;

/// The longest header whose signatures are checked, in bytes. Those of a
/// message with a longer one are a `permerror`. The header is copied for them.
pub const AUTHENTICATED_HEADER_MAX_BYTES: usize = 256 * 1024;

/// The names of fields compared to check the signatures of one message, at
/// most: the fields it has times the names its signatures cover. Those of a
/// message that needs more are a `permerror`. An ordinary one needs a few
/// thousand. It takes some 3 ms: a flood of such messages must not have the
/// layer end late on the others, which would then have to come again.
pub const AUTHENTICATION_COMPARISONS_MAX: usize = 1_000_000;

/// The bytes of the header the signatures of one message cover, summed, and
/// again those its ARC chain covers. One that needs more is not checked, and is
/// a `temperror`: sixteen of them over one long field would cost as much as a
/// message of the largest size. An initial value.
pub const SIGNED_HEADER_BYTES_MAX: usize = 512 * 1024;

const _: () = assert!(
    SIGNED_HEADER_BYTES_MAX >= AUTHENTICATED_HEADER_MAX_BYTES,
    "the one signature of a message is not checked"
);

/// What one DKIM signature of a message that leaves covers of its header, the
/// signature itself included, so that a verifier with
/// [`SIGNED_HEADER_BYTES_MAX`] checks those of every type. A message that needs
/// more leaves unsigned.
pub const SIGNED_FIELDS_BYTES_MAX: usize =
    SIGNED_HEADER_BYTES_MAX / crate::dkim::DkimKeyType::ALL.len();

/// The longest DKIM signature made, as a header field: one that would name more
/// fields, thousands, is not made, and the message leaves unsigned. Common mail
/// servers cut a header of some hundred KB. It is held until the message left.
pub const DKIM_SIGNATURE_MAX_BYTES: usize = 16 * KIB as usize;

/// The distinct domains `From` may name. A message with more goes to Junk:
/// each costs the lookups of a DMARC policy.
pub const AUTHOR_DOMAINS_MAX: usize = 4;

/// The longest `Authentication-Results` header the server writes, in bytes.
/// The results that tell the least are left out of a longer one.
pub const AUTHENTICATION_HEADER_MAX_BYTES: usize = 2 * 1024;

/// Most trusted forwarders. Each is believed about whom a message is from, so
/// they are few.
pub const TRUSTED_FORWARDERS_MAX: usize = 16;

/// The longest name of the DNS, with its comma and a space.
const FORWARDER_TEXT_MAX_BYTES: usize = 253 + ", ".len();

const _: () = assert!(TRUSTED_FORWARDERS_MAX * FORWARDER_TEXT_MAX_BYTES <= SETTING_TEXT_MAX_BYTES);

/// The results read of one `Authentication-Results` header. One that has more
/// says nothing: a server writes one for each method and signature.
pub const AUTHENTICATION_RESULTS_MAX: usize = 64;

/// The properties read of one of them. See [`AUTHENTICATION_RESULTS_MAX`].
pub const AUTHENTICATION_PROPERTIES_MAX: usize = 16;

/// The bytes read of a message that may be a delivery report. What it says
/// comes first: past it is the message it returns, which nobody reads. An
/// initial value.
pub const DELIVERY_REPORT_SOURCE_MAX_BYTES: usize = 256 * 1024;

/// The bytes read of the part of a report that programs read, decoded: some
/// 600 for each of [`DELIVERY_REPORT_RECIPIENTS_MAX`].
pub const DELIVERY_STATUS_MAX_BYTES: usize = 64 * 1024;

/// The recipients read of one delivery report: as many as one message of this
/// server has ([`SMTP_RECIPIENTS_MAX`]).
pub const DELIVERY_REPORT_RECIPIENTS_MAX: usize = SMTP_RECIPIENTS_MAX;

/// The longest answer of a server kept of a report, in bytes: some lines of a
/// reply, one after the other. A longer one is cut. An initial value.
pub const DELIVERY_REPORT_ANSWER_MAX_BYTES: usize = 1024;

/// The longest name of a server kept of a report, in bytes, what a name of the
/// DNS takes at most. A longer one is left out: cut, it could be another one.
pub const DELIVERY_REPORT_HOST_MAX_BYTES: usize = 255;

const _: () = assert!(
    DELIVERY_STATUS_MAX_BYTES < DELIVERY_REPORT_SOURCE_MAX_BYTES
        && DELIVERY_REPORT_ANSWER_MAX_BYTES < DELIVERY_STATUS_MAX_BYTES
);

/// The client host names of one Hosted domain (FR-6). Each is one more name
/// to certify and to look up when the domain is verified. An initial value:
/// a few per protocol.
pub const CLIENT_HOST_NAMES_MAX: usize = 16;

/// What still uses a Hosted domain, as far as the refusal to remove it lists
/// it; the rest is counted.
pub const DOMAIN_USES_LISTED_MAX: usize = 32;

/// The Hosted domains in one page of their list. A page fits in
/// [`ADMIN_REPLY_MAX_BYTES`] whatever the names, which the crate `admin`
/// checks where it writes one.
pub const DOMAINS_PER_PAGE_MAX: usize = 32;

/// The accounts in one page of their list. A page fits in
/// [`ADMIN_REPLY_MAX_BYTES`] whatever the addresses, which the crate `admin`
/// checks where it writes one.
pub const ACCOUNTS_PER_PAGE_MAX: usize = 256;

/// The addresses one account may send as beside its own. An initial value: a
/// person answers for a few shared addresses, and an account that sends for
/// more is a Sending identity.
pub const SEND_AS_GRANTS_MAX: usize = 64;

/// The accounts one Alias leads to. An initial value: a message to the Alias
/// is delivered to each, and an address for more people is a mailing list.
/// The crate `admin` checks that an Alias with that many fits in
/// [`ADMIN_REPLY_MAX_BYTES`], and the request for one in
/// [`ADMIN_BODY_MAX_BYTES`] with each address in its stored form, which the
/// command line sends. In Unicode the longest ones take more, and their
/// request is refused as too large.
pub const ALIAS_TARGETS_MAX: usize = 128;

/// The Aliases in one page of their list. A page fits in
/// [`ADMIN_REPLY_MAX_BYTES`] whatever the addresses, which the crate `admin`
/// checks where it writes one.
pub const ALIASES_PER_PAGE_MAX: usize = 256;

/// What an answer to a change of the directory lists of one kind, such as the
/// Aliases that no longer lead to a closed account; the rest is counted. The
/// crate `admin` checks that an answer with every list full fits in
/// [`ADMIN_REPLY_MAX_BYTES`].
pub const LEADING_LISTED_MAX: usize = 128;

/// The largest quota of an account, in bytes: 1 PiB, more than any host this
/// server is made for holds. Past it a value is a mistake.
pub const ACCOUNT_QUOTA_MAX_BYTES: u64 = 1 << 50;

/// How long a blocklist must go without an undocumented code before the
/// alert about it clears: some lists answer one for a few lookups only, and
/// each change of an alert is an op.
pub const BLOCKLIST_CODE_QUIET: Duration = Duration::from_secs(60 * 60);

/// Message bytes held in memory across sessions before they spill to the
/// spool (AD-15). A share, not measured by S4 (none in flight).
pub const IN_FLIGHT_BYTES: u64 = 6 * MIB;

/// Sandbox children alive at once (AD-19), one for each message whose pictures
/// are looked at. None is kept for the next message.
pub const SANDBOX_CHILDREN_MAX: usize = 1;

/// Memory one sandbox child may take beyond what its program maps as it starts
/// (AD-19), enforced by the limit it sets itself. A picture of 2 megapixels
/// fits in each format, progressive JPEG and animated WebP, which take the most,
/// included.
pub const SANDBOX_CHILD_ANON_BYTES: u64 = 32 * MIB;

/// What the children have of it as their own. The rest is taken from the
/// memory of the deliveries, [`DELIVERY_SMALL_MEMORY_BYTES`], for as long as a
/// child runs.
pub const SANDBOX_OWN_BYTES: u64 = 8 * MIB;

const _: () = assert!(
    SANDBOX_CHILDREN_MAX as u64 * SANDBOX_CHILD_ANON_BYTES - SANDBOX_OWN_BYTES
        <= DELIVERY_SMALL_MEMORY_BYTES / 2,
    "the pictures leave too little memory to the mail"
);

/// Seconds of processor one sandbox child may use, the least the kernel can
/// count. It ends one that nobody is left to end: the server does so after
/// [`SANDBOX_MESSAGE_TIME_MAX`].
pub const SANDBOX_CHILD_CPU_SECONDS_MAX: u64 = 1;

/// How long the pictures of one message may take, from the time they have a
/// child to themselves.
pub const SANDBOX_MESSAGE_TIME_MAX: Duration = Duration::from_millis(500);

/// How often the check of the sandbox at the start of the server is tried while
/// no child is ready in time, and how long it waits before it tries again.
pub const SANDBOX_CHECK_TRIES: usize = 5;

/// See [`SANDBOX_CHECK_TRIES`].
pub const SANDBOX_CHECK_PAUSE: Duration = Duration::from_secs(1);

/// How long a large message waits for the pictures of others, at most. It keeps
/// its bytes in [`DELIVERY_LARGE_MEMORY_BYTES`] meanwhile, where few fit, and the
/// large ones after it wait for them. See [`is_large_delivery`].
///
/// Story 4.9 measured a text of 11 MB behind 40 messages as long, whose pictures
/// take all their time: 19 seconds when these wait as long as their layer lets
/// them, 12 when they wait for 500 ms, and 6 for this as for no wait at all.
pub const SANDBOX_LARGE_WAIT_MAX: Duration = Duration::from_millis(100);

const _: () = assert!(SANDBOX_LARGE_WAIT_MAX.as_millis() < SANDBOX_MESSAGE_TIME_MAX.as_millis());

/// The pictures of one message that are looked at. One that cannot be decoded
/// does not count: see [`IMAGES_TRIED_PER_MESSAGE_MAX`].
pub const IMAGES_PER_MESSAGE_MAX: usize = 8;

/// The pictures of one message a child is given at most, those that turn out to
/// be none included. An initial value, not measured.
pub const IMAGES_TRIED_PER_MESSAGE_MAX: usize = 32;

const _: () = assert!(IMAGES_PER_MESSAGE_MAX < IMAGES_TRIED_PER_MESSAGE_MAX);

/// The pixels a byte of a file is believed to stand for, at most, when the
/// pictures of a message are ranked by their size: a few bytes that say they are
/// a large picture come after a real one. A photograph has about ten. A screen
/// with much blank may have more, and then ranks lower than it is large. An
/// initial value, not measured.
pub const IMAGE_PIXELS_PER_BYTE_MAX: u64 = 64;

/// The longest file of a picture that is looked at.
pub const IMAGE_FILE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// The files of the pictures of one message that are looked at, together. They
/// are taken from the memory of the deliveries, and wait there for their turn:
/// more would keep other mail waiting. An initial value, not measured.
pub const IMAGE_FILES_MAX_BYTES: usize = 8 * 1024 * 1024;

const _: () = assert!(
    IMAGE_FILE_MAX_BYTES < IMAGE_FILES_MAX_BYTES
        && IMAGE_FILES_MAX_BYTES as u64 + SANDBOX_CHILDREN_MAX as u64 * SANDBOX_CHILD_ANON_BYTES
            - SANDBOX_OWN_BYTES
            < DELIVERY_JUDGED_MEMORY_BYTES,
    "the pictures of one message leave no memory to judge another"
);

/// The most pixels of a picture that is looked at.
pub const IMAGE_PIXELS_MAX: u64 = 4 * 1024 * 1024;

/// How much of the file of a picture is read for its sides, at most. A JPEG has
/// them behind whatever its writer adds: a camera puts a small copy there, and a
/// program a color profile. Past it the child that decodes the picture for the
/// spam filter finds them, and the Content origin does not show the picture. An
/// initial value, not measured.
pub const IMAGE_HEADER_MAX_BYTES: usize = 256 * 1024;

/// The longest side of a picture that is looked at, in pixels.
pub const IMAGE_SIDE_MAX: u32 = 16 * 1024;

/// The shortest side of a picture that is looked at, in pixels: below it are
/// icons, lines and the pictures that only tell a message was opened.
pub const IMAGE_SIDE_MIN: u32 = 32;

/// glibc malloc arenas the server runs under (`MALLOC_ARENA_MAX`). S4 kept
/// the system allocator: with every page cache of the reference accounts
/// full and the server idle, glibc held 162 MiB of anonymous memory with
/// its default arena count (78 MiB of it free in its arenas) and 116 MiB
/// with the arenas capped at this value; jemalloc held 121 MiB and
/// mimalloc 237 MiB. Under load the cap costs up to about 8% of the messages
/// a second flat out, and takes at least 40% off the peak then, and about 12%
/// under the burst of NFR-2 (story 2.14). The owner accepted that cost, and
/// `docs/testing.md` has the figures.
pub const GLIBC_MALLOC_ARENAS: u64 = 2;

/// Free memory one glibc arena holds beyond what is in use (fragmentation
/// and free lists). S4 measured 22.2 MiB free across
/// [`GLIBC_MALLOC_ARENAS`] arenas after every page cache of the reference
/// accounts was filled; the slack line scales with the arena cap.
pub const ALLOCATOR_SLACK_BYTES_PER_ARENA: u64 = 12 * MIB;

/// The bootstrap file read at the start (AD-23): a handful of keys and one
/// table per listener, so a larger file is not one.
pub const BOOTSTRAP_FILE_MAX_BYTES: u64 = 64 * KIB;

/// Connections the admin socket serves at once; the next one waits in the
/// kernel's queue. Its callers are local commands, one request each.
pub const ADMIN_CONNECTIONS_MAX: usize = 8;

/// The request line and headers of one admin request, and the size of each
/// of its connection's two buffers (AD-15).
pub const ADMIN_HEADER_MAX_BYTES: usize = 16 * KIB as usize;

/// The header fields of one admin request (AD-15).
pub const ADMIN_HEADERS_MAX: usize = 32;

/// The body of one admin request (AD-15): JSON a command writes, never a
/// message. The largest one the command line sends creates an Alias with
/// [`ALIAS_TARGETS_MAX`] targets, whose fitting the crate `admin` checks.
pub const ADMIN_BODY_MAX_BYTES: usize = 64 * KIB as usize;

/// The largest reply an admin command reads.
pub const ADMIN_REPLY_MAX_BYTES: usize = MIB as usize;

/// How much JSON a page of the certificates holds before it ends: the group
/// that reaches it is the last one, so a page is longer than this by one
/// group at most.
pub const CERTIFICATES_PAGE_BYTES: usize = 16 * KIB as usize;

/// How long an admin connection may take to send the headers of its next
/// request, and how long it may leave a response unread (AD-15).
pub const ADMIN_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one admin request may take, its body and its handler (AD-15).
pub const ADMIN_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the server drains when it is told to stop, the store's close
/// included (AD-30, FR-87), unless the setting `server.drain_deadline` says
/// otherwise: with the [`STARTUP_DEADLINE`] it bounds the interruption of a
/// restart.
pub const DRAIN_DEADLINE_DEFAULT: Duration = Duration::from_millis(1500);

/// The shortest drain an Operator can set: the reserves below fit in it.
pub const DRAIN_DEADLINE_MIN: Duration = Duration::from_secs(1);

/// The longest drain an Operator can set. A service manager must wait longer
/// than this before it kills the server.
pub const DRAIN_DEADLINE_MAX: Duration = Duration::from_secs(30);

/// The part of the drain kept for the store's close: connections still open
/// when only this much is left are cut, unacknowledged.
pub const DRAIN_STORE_RESERVE: Duration = Duration::from_millis(500);

/// How long a mail client or a peer that was told goodbye at a stop has to
/// close, instead of [`SMTP_LINGER`] or [`IMAP_LINGER`]: a phone that lost its
/// network never does, and the store closes after the last one. What it was
/// told left before, and only one that sends meanwhile and is slower than this
/// may lose it.
pub const DRAIN_LINGER: Duration = Duration::from_millis(250);

/// How long before the connections of port 25 are cut the messages that still
/// wait to be read by a delivery are given up: their sessions have this long
/// to tell the peers so. An initial value, not measured.
pub const DRAIN_ANSWER_RESERVE: Duration = Duration::from_millis(100);

/// The part of the drain kept for the process to exit once the drain was
/// cut.
pub const DRAIN_EXIT_RESERVE: Duration = Duration::from_millis(100);

/// How long the drain waits for the work of a thread nobody waits for any more to
/// let go of the store. It holds the store for one hash at a time, so what holds it
/// longer is a fault.
pub const DRAIN_HOLDER_WAIT: Duration = Duration::from_millis(200);

/// The connections the web listeners, `https` and `http` together, serve at
/// once; the next one is closed unanswered. They hold no memory on the
/// reference load, whose sessions are other ones. An initial value, not
/// measured.
pub const WEB_CONNECTIONS_MAX: usize = 256;

/// The connections of [`WEB_CONNECTIONS_MAX`] one address may have, an IPv6
/// network of 64 bits counting as one address. A certification authority may
/// verify every name of a certificate from one address at once.
pub const WEB_CONNECTIONS_PER_ADDRESS_MAX: usize = 32;

const _: () = assert!(
    WEB_CONNECTIONS_PER_ADDRESS_MAX > CERTIFICATE_NAMES_MAX,
    "a certification authority could not verify a whole certificate at once"
);

/// The connections of [`WEB_CONNECTIONS_MAX`] one IPv6 network of 48 bits may
/// have, the most a subscriber usually gets: its networks of 64 bits are too
/// many to count apart.
pub const WEB_CONNECTIONS_PER_NETWORK_MAX: usize = 64;

/// The connections of the admin listener served at once, all from the host itself;
/// the next one is closed unanswered. They hold no memory on the reference load:
/// one browser is behind them, now and then.
pub const ADMIN_WEB_CONNECTIONS_MAX: usize = 32;

/// How long one web connection may last, whatever it asks. It is then closed
/// after the response under way, which has [`WEB_REQUEST_TIMEOUT`] to end.
pub const WEB_CONNECTION_LIFE: Duration = Duration::from_secs(10 * 60);

/// How long a peer may take from its connection to the end of its TLS
/// handshake.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a kind of fault of the server that makes the TLS handshakes of a
/// protocol impossible is not logged again: any peer can run into it, as
/// often as it connects.
pub const TLS_FAULT_LOG_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The request line and headers of one web request, and the size of each of
/// its connection's two buffers (AD-15).
pub const WEB_HEADER_MAX_BYTES: usize = 16 * KIB as usize;

/// The header fields of one web request (AD-15).
pub const WEB_HEADERS_MAX: usize = 64;

/// The body of one web request (AD-15): the routes that take one have their own
/// limit, below it.
pub const WEB_BODY_MAX_BYTES: usize = 4 * KIB as usize;
const _: () = assert!(UNSUBSCRIBE_BODY_MAX_BYTES <= WEB_BODY_MAX_BYTES);

/// How long a web peer may take to send the headers of its next request, and
/// how long it may leave a response unread (AD-15).
pub const WEB_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one web request may take, its body and its handler (AD-15).
pub const WEB_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a signed URL of the Content origin opens what it names, at most.
/// Whoever has it reads that until then, so it is as short as a page of the
/// webmail that is left open allows.
pub const CONTENT_URL_LIFE: Duration = Duration::from_secs(10 * 60);

/// How long a request to the Content origin may wait for its turn and for
/// memory. It is then told to come back.
pub const CONTENT_WAIT: Duration = Duration::from_secs(5);

/// How long a request to the Content origin may take to its answer, so that the
/// refusal is its own and not that of [`WEB_REQUEST_TIMEOUT`].
pub const CONTENT_ANSWER_TIMEOUT: Duration = Duration::from_secs(9);

const _: () = assert!(
    CONTENT_WAIT.as_secs() < CONTENT_ANSWER_TIMEOUT.as_secs()
        && CONTENT_ANSWER_TIMEOUT.as_secs() < WEB_REQUEST_TIMEOUT.as_secs()
);

/// The pages of messages made at once. Each has a thread of
/// [`STORE_BLOCKING_THREADS`] for as long as it takes. While a large message
/// waits, there is one.
pub const CONTENT_PAGES_AT_ONCE: usize = 2;

/// How long the texts of one page may be cleaned for, all together. Those that are not
/// done by then are shown without their style, and the page says that it is cut.
pub const CONTENT_PAGE_CLEANED_IN: Duration = Duration::from_secs(2);

const _: () = assert!(CONTENT_PAGE_CLEANED_IN.as_secs() < CONTENT_ANSWER_TIMEOUT.as_secs());

/// The page of a message, as it is sent: a longer one is cut, and says so. The
/// text it is made of has [`HTML_SOURCE_MAX_BYTES`].
pub const CONTENT_PAGE_MAX_BYTES: usize = 8 * MIB as usize;

/// The most memory making the page of a message takes: reading and cleaning one
/// text, the page as it is so far, the text itself as it came and in UTF-8,
/// where a byte may take three, and the row of the message. One with little text
/// asks for less. It is of the memory of the large messages that are delivered,
/// [`DELIVERY_LARGE_MEMORY_BYTES`].
pub const CONTENT_PAGE_BYTES: u64 =
    (HTML_MEMORY_MAX_BYTES + CONTENT_PAGE_MAX_BYTES + 4 * HTML_SOURCE_MAX_BYTES) as u64 + MIB;

const _: () = assert!((MESSAGE_DETAILS_GROWTH_MAX * MESSAGE_METADATA_MAX_BYTES) as u64 <= MIB / 2);

const _: () = assert!(
    CONTENT_PAGES_AT_ONCE as u64 * CONTENT_PAGE_BYTES <= DELIVERY_LARGE_MEMORY_BYTES,
    "the pages of messages take more than the memory they share"
);

/// A page that is kept in memory until it is read, which most are. A longer one
/// waits in a file of the spool, whatever its reader takes: the memory of the
/// large messages is given back once it is made.
pub const CONTENT_PAGE_IN_MEMORY_BYTES: usize = 2 * CONTENT_PIECE_BYTES;

/// How long the shortest page has to be read. A longer one has the time its
/// bytes take over the slowest link that is waited for on top, and is cut after
/// it.
pub const CONTENT_PAGE_READ_MIN: Duration = Duration::from_secs(30);

/// How often a page that waits for the memory of the large messages looks for
/// it. It stands in no queue at first, so that no message waits behind it.
pub const CONTENT_MEMORY_POLL: Duration = Duration::from_millis(50);

/// How long it only looks. After that it waits for a turn among the messages:
/// while they keep coming, nothing is ever free. An initial value, not measured.
pub const CONTENT_MEMORY_LOOK: Duration = Duration::from_secs(2);

const _: () = assert!(CONTENT_MEMORY_LOOK.as_secs() < CONTENT_WAIT.as_secs());

/// The pixels of a picture that is shown, which the browser holds in memory
/// with four bytes each. A photo of 48 million pixels fits. A larger one can be
/// downloaded.
pub const CONTENT_IMAGE_PIXELS_MAX: u64 = 64 * 1024 * 1024;

/// What is sent at once of a file of a message.
pub const CONTENT_PIECE_BYTES: usize = 64 * KIB as usize;

/// The memory one answer takes until it is read whole, be it a file, a picture
/// or a page: a chunk of its blob or of its file of the spool, the piece it
/// gives and the ones the connection still holds. It is of the memory of the
/// small messages, in [`CONTENT_KEPT_BYTES`] or in what those that are judged may
/// take, [`DELIVERY_JUDGED_MEMORY_BYTES`], so the messages that wait for nobody
/// keep theirs.
pub const CONTENT_FILE_BYTES: u64 = 4 * CONTENT_PIECE_BYTES as u64;

/// What finding a file takes beside: the row of its message, and the start of a
/// picture.
pub const CONTENT_FILE_START_BYTES: u64 =
    (MESSAGE_DETAILS_GROWTH_MAX * MESSAGE_METADATA_MAX_BYTES + IMAGE_HEADER_MAX_BYTES) as u64;

const _: () = assert!(
    CONTENT_PAGE_IN_MEMORY_BYTES + 2 * CONTENT_PIECE_BYTES <= CONTENT_FILE_BYTES as usize,
    "a page in memory takes more than its answer has"
);

/// The part of [`DELIVERY_SMALL_MEMORY_BYTES`] that is kept for the answers of
/// the Content origin: messages that wait for the answers of the spam filter may
/// take all the rest for as long as they come. Half of the answers there may be
/// fit in it.
pub const CONTENT_KEPT_BYTES: u64 = 4 * MIB;

const _: () = assert!(
    CONTENT_SENT_MAX as u64 / 2 * CONTENT_FILE_BYTES <= CONTENT_KEPT_BYTES
        && CONTENT_FILE_BYTES + CONTENT_FILE_START_BYTES <= CONTENT_KEPT_BYTES / 4,
    "too few answers are read while the messages are judged"
);

/// The answers that are being read at once.
pub const CONTENT_SENT_MAX: usize = 32;

/// Those of them for whoever has one already. The rest is for the first answer
/// of an account that has none, so that a few accounts never take them all.
pub const CONTENT_SENT_MORE_MAX: usize = 12;

/// The answers under way for one account, or whoever else has its content on
/// the Content origin: a browser has six connections to a host.
pub const CONTENT_ANSWERS_PER_PRINCIPAL_MAX: usize = 12;

const _: () = assert!(
    CONTENT_SENT_MORE_MAX < CONTENT_SENT_MAX
        && CONTENT_SENT_MAX as u64 * CONTENT_FILE_BYTES <= DELIVERY_SMALL_MEMORY_BYTES / 10
        && CONTENT_SENT_MAX * CONTENT_PAGE_MAX_BYTES <= SPOOL_FILES_BYTES / 16,
    "what is read slowly keeps the mail from coming in"
);

/// How long a damaged message that is asked for again is not logged again.
pub const CONTENT_FAULT_LOG_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// How long `bytes` take over the slowest link that is waited for.
///
/// ```
/// use std::time::Duration;
/// use tabellarius_types::limits::time_over_the_slowest_link;
///
/// assert_eq!(time_over_the_slowest_link(62_500), Duration::from_secs(1));
/// ```
pub const fn time_over_the_slowest_link(bytes: u64) -> Duration {
    Duration::from_secs(bytes.saturating_mul(8).div_ceil(SMTP_SLOWEST_LINK_BITS))
}

/// How long the web connections left at a stop have to end by themselves,
/// inside the drain.
pub const WEB_DRAIN_PATIENCE: Duration = Duration::from_millis(250);

/// The names of one certificate. The certification authorities that issue
/// the shortest-lived certificates take no more.
pub const CERTIFICATE_NAMES_MAX: usize = 25;

/// A certificate with the chain a certification authority sends for it, in
/// its text form (AD-15).
pub const CERTIFICATE_CHAIN_MAX_BYTES: usize = 64 * KIB as usize;

/// The certificates in such a chain (AD-15).
pub const CERTIFICATE_CHAIN_LENGTH_MAX: usize = 10;

/// The certificates in use, their chains and keys. A share, not measured.
pub const CERTIFICATES_BYTES: u64 = MIB;

/// One answer of a certification authority, headers apart (AD-15): its chain
/// is the largest.
pub const ACME_REPLY_MAX_BYTES: usize = CERTIFICATE_CHAIN_MAX_BYTES;

/// The header of one answer of a certification authority (AD-15).
pub const ACME_REPLY_HEADER_MAX_BYTES: usize = 16 * KIB as usize;

/// How long one request to a certification authority may take, from the
/// lookup of its name to the last byte of the answer.
pub const ACME_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the server waits for a certification authority at one step of an
/// order: for the challenges of a round to be verified, for the order to be
/// ready, then for the certificate. The attempt fails when a step takes
/// longer; [`ACME_ATTEMPT_TIMEOUT`] bounds all of them together.
pub const ACME_ORDER_STEP_TIMEOUT: Duration = Duration::from_secs(120);

/// How long the certificate of an order that was requested, and did not come
/// in time, is asked for again before another one is ordered.
pub const ACME_FINALIZED_ORDER_KEPT: Duration = Duration::from_secs(DAY_SECONDS);

/// How long an attempt at a certificate may make requests, whatever the
/// certification authority answers: no request begins later. The groups that
/// wait for their turn wait no longer than that.
pub const ACME_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// How long a group of names waits after its first failed order; each
/// failure doubles the wait. An attempt fails two validations at most, one
/// per challenge, and Let's Encrypt allows five per name and hour, giving one
/// back every twelve minutes: from this wait on, doubling stays below that.
pub const ACME_RETRY_MIN: Duration = Duration::from_secs(10 * 60);

/// The longest wait of a group of names after a failure, unless the
/// certification authority asks for a longer one.
pub const ACME_RETRY_MAX: Duration = Duration::from_secs(DAY_SECONDS);

/// The orders an attempt makes at most to find the names a certification
/// authority refuses without saying which: each leaves half of the names left
/// out of the next. Enough for one name among [`CERTIFICATE_NAMES_MAX`], and
/// far below the orders Let's Encrypt takes in three hours, which are 300.
pub const ACME_SEARCH_ORDERS_MAX: usize = 8;

/// The longest wait a certification authority can ask for.
pub const ACME_RETRY_AFTER_MAX: Duration = Duration::from_secs(7 * DAY_SECONDS);

/// How long after its first lookup a name left out of its certificate is
/// looked up again; each lookup that leaves one out doubles the wait.
pub const ACME_NAME_RETRY_MIN: Duration = Duration::from_secs(5);

/// The longest wait between two lookups of a name left out.
pub const ACME_NAME_RETRY_MAX: Duration = Duration::from_secs(10 * 60);

/// How long a certificate is kept before another one replaces it that lacks
/// a name it has and the server still answers to: names that come and go in
/// the DNS then reach no rate limit of a certification authority.
pub const ACME_NAME_LOSS_INTERVAL: Duration = Duration::from_secs(DAY_SECONDS);

/// By how much the clock of the server and that of a certification authority
/// may differ: a certificate that begins later than that waits until then
/// before it is used.
pub const CERTIFICATE_CLOCK_TOLERANCE: Duration = Duration::from_secs(5 * 60);

/// How long before its order a certificate may be valid. Certification
/// authorities write a time up to some hours old; one that is older says that
/// the clock of the server is ahead.
pub const CERTIFICATE_BACKDATED_MAX: Duration = Duration::from_secs(DAY_SECONDS);

/// How long before the end of a certificate that was not renewed its alert is
/// raised.
pub const CERTIFICATE_EXPIRY_ALERT: Duration = Duration::from_secs(14 * DAY_SECONDS);

/// How long before the end of a certificate its renewal begins at the latest
/// when it needs a DNS record only a person can publish, but no longer than
/// two thirds of its lifetime.
pub const ACME_DNS_RENEWAL_LEAD: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// How often the nameservers are asked whether the record of a DNS-01
/// challenge is published, at first. An initial value: a person who just
/// published it looks whether it was seen.
pub const ACME_RECORD_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// How often they are asked in the end: a person may take weeks.
pub const ACME_RECORD_CHECK_INTERVAL_MAX: Duration = Duration::from_secs(10 * 60);

/// Between the two, the interval is the age of the order divided by this.
pub const ACME_RECORD_CHECKS_PER_AGE: u32 = 120;

/// The records looked for at once; the others wait for their turn.
pub const ACME_RECORD_CHECKS_MAX: usize = 4;

/// The nameservers told one by one about a DNS record they lack.
pub const ACME_RECORD_SERVERS_TOLD_MAX: usize = 4;

/// What is told of one of them, whatever it answered.
pub const ACME_RECORD_TOLD_MAX_CHARS: usize = 400;

/// How often the certification authority is asked whether the order that
/// waits for a DNS record is still open.
pub const ACME_ORDER_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// How long a sending server may keep an MTA-STS policy, unless the setting
/// `mta_sts.max_age` says otherwise.
pub const MTA_STS_MAX_AGE_DEFAULT: Duration = Duration::from_secs(7 * DAY_SECONDS);

/// The longest a policy may be kept (RFC 8461, section 3.2).
pub const MTA_STS_MAX_AGE_MAX: Duration = Duration::from_secs(31_557_600);

/// The shortest a policy fetched from another server is applied, whatever it
/// says: one kept for no time at all would be fetched for each message.
pub const MTA_STS_KEPT_MIN: Duration = Duration::from_secs(5 * 60);

/// How old a policy may get before a message has it fetched again, though its
/// record names the same one. One that is valid for less than twice as long is
/// fetched again at half of its time, so that one failed fetch does not end it.
pub const MTA_STS_REFRESH_INTERVAL: Duration = Duration::from_secs(DAY_SECONDS);

/// How long a policy that could not be had is not asked for again.
pub const MTA_STS_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// The domains whose policy could not be had that are remembered at once. An
/// initial value: past it the oldest is forgotten, and asked again early.
pub const MTA_STS_FAILURES_MAX: usize = 128;

/// What is told and remembered of one of them, in characters: a certificate
/// is quoted there, which whoever shows it chose.
pub const MTA_STS_FAILURE_MAX_CHARS: usize = 200;

/// What they take, all together: the name of a domain, a reason whose
/// characters have up to four bytes, and the entry itself. A share, taken from
/// [`MOKA_CACHES_BYTES`].
pub const MTA_STS_FAILURES_BYTES: u64 = MTA_STS_FAILURES_MAX as u64
    * (DOMAIN_NAME_MAX_BYTES + 4 * MTA_STS_FAILURE_MAX_CHARS + 256) as u64;

/// The TLSA records of a server that the record of an attempt has, out of those
/// the DNS gave. A server has one or two for each of its keys.
pub const DANE_RECORDS_RECORDED_MAX: usize = 4;

/// The characters of each there: its three numbers, and a SHA-512 digest in
/// hexadecimal. A whole certificate is cut.
pub const DANE_RECORD_TEXT_MAX_CHARS: usize = "3 1 2 ".len() + 2 * 64;

/// The hosts one policy names. A real one has a handful, and each takes more
/// memory than room in the document. An initial value.
pub const MTA_STS_MX_MAX: usize = 256;

/// The policies that were fetched and wait for the journal that keeps them,
/// which is a second at most while the disk takes them: one that finds no room
/// is applied and not kept. An initial value, taken from
/// [`PROCESS_BASELINE_BYTES`].
pub const MTA_STS_UNWRITTEN_BYTES: usize = 192 * KIB as usize;

/// What one of them takes beside its text and its domain.
pub const MTA_STS_UNWRITTEN_ENTRY_BYTES: usize = 256;

/// How long the delivery waits for room there.
pub const MTA_STS_UNWRITTEN_PATIENCE: Duration = Duration::from_secs(5);

const _: () = assert!(
    // As it is kept, each field ends with two bytes and has a space.
    2 * (FETCH_BODY_MAX_BYTES
        + 2 * MTA_STS_MX_MAX
        + DOMAIN_NAME_MAX_BYTES
        + MTA_STS_UNWRITTEN_ENTRY_BYTES)
        <= MTA_STS_UNWRITTEN_BYTES,
    "the largest policy leaves no room to another"
);

/// How long a mail server that TLS as it is offered did not reach is remembered
/// by what reached it (FR-41), counted from the failure.
pub const TLS_FALLBACK_RETENTION: Duration = Duration::from_secs(7 * DAY_SECONDS);

/// The mail servers whose change waits for the journal, a second at most while
/// the disk takes it. One that finds no place is not remembered, which costs the
/// next message its failed connections again. An initial value.
pub const TLS_FALLBACKS_UNWRITTEN_MAX: usize = 64;

/// What they take, in memory and in the journal: a name in each, and the
/// entries themselves. Taken from [`PROCESS_BASELINE_BYTES`].
pub const TLS_FALLBACKS_UNWRITTEN_BYTES: u64 =
    TLS_FALLBACKS_UNWRITTEN_MAX as u64 * 2 * (DOMAIN_NAME_MAX_BYTES + 256) as u64;

/// The policies one round of maintenance deletes once they expired: many are of
/// domains nobody writes to any more.
pub const MTA_STS_POLICIES_PER_PRUNE: u32 = 1_000;

/// How old the certification authorities of the system may get in memory while
/// connections use them.
pub const TRUST_ANCHORS_AGE_MAX: Duration = Duration::from_secs(5 * 60);

/// How long one request to a URL from outside may take, from the first lookup
/// to the last byte, its redirects included (AD-14).
pub const FETCH_TIME_MAX: Duration = Duration::from_secs(60);

/// How long one address of a host may take to answer.
pub const FETCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The body of what a URL from outside answers.
pub const FETCH_BODY_MAX_BYTES: usize = 64 * KIB as usize;

/// The header of it.
pub const FETCH_HEADER_MAX_BYTES: usize = 16 * KIB as usize;

/// What is read of one answer, all in all: also the heads that announce
/// another one, and what frames the chunks of the body.
pub const FETCH_ANSWER_MAX_BYTES: usize =
    FETCH_HEADER_MAX_BYTES + FETCH_BODY_MAX_BYTES + 16 * KIB as usize;

/// The addresses of a host that are dialed, the first ones of both families in
/// turn, once all of them were checked: whoever has the name chooses how many there are, and each
/// may be somebody else's. An initial value.
pub const FETCH_ADDRESSES_MAX: usize = 4;

const _: () = assert!(
    FETCH_ADDRESSES_MAX as u64 * FETCH_CONNECT_TIMEOUT.as_secs() < FETCH_TIME_MAX.as_secs(),
    "a host whose first addresses are silent would never answer in time"
);

/// The requests to URLs from outside under way at once; the others wait, and
/// their time begins with their turn. An initial value.
pub const FETCHES_AT_ONCE: usize = 8;

/// Those of [`FETCHES_AT_ONCE`] that fetch a policy again while the one in force
/// is applied. The others are for the domains that have none yet, whose mail
/// waits.
pub const MTA_STS_REFRESHES_AT_ONCE: usize = FETCHES_AT_ONCE / 2;

/// How long the mail waits for such a fetch. It has the policy the domain has now
/// then, and that before a message is given up (RFC 8461, section 5.1); a host
/// that takes longer has the one in force applied.
pub const MTA_STS_REFRESH_PATIENCE: Duration = Duration::from_secs(1);

/// The certification authorities of the system, with the file they are read
/// from. An estimate: a system has some 150, in 220 KB.
pub const TRUST_ANCHORS_BYTES: u64 = 512 * KIB;

/// What the requests hold together: the authorities they share, and each a TLS
/// session, a header and a body.
pub const FETCHES_BYTES: u64 = TRUST_ANCHORS_BYTES
    + FETCHES_AT_ONCE as u64
        * (TLS_SESSION_IDLE_BYTES
            + 2 * TLS_RECORD_BUFFER_BYTES
            + (FETCH_HEADER_MAX_BYTES + FETCH_BODY_MAX_BYTES) as u64);

/// The redirects followed for one request. An initial value.
pub const FETCH_REDIRECTS_MAX: usize = 5;

/// How long `tabellarius preflight` takes at most, whatever does not answer:
/// a check still open then is one that could not be made. It leaves room for
/// two lookups after one another that both reach [`DNS_LOOKUP_DEADLINE`],
/// and for a probe after them. An initial value, not measured.
pub const PREFLIGHT_DEADLINE: Duration = Duration::from_secs(60);

/// How long one probe of `tabellarius preflight` waits for the greeting of a
/// provider on port 25, the connection included, and then for the end of the
/// session. An initial value, not measured.
pub const PREFLIGHT_PROBE_DEADLINE: Duration = Duration::from_secs(10);

/// The most bytes such a probe reads of a greeting: a few lines of the 512
/// bytes RFC 5321, section 4.5.3.1.5, allows one.
pub const PREFLIGHT_GREETING_MAX_BYTES: usize = 4 * KIB as usize;

/// The PTR names of one address `tabellarius preflight` follows, as many as
/// RFC 7208, section 4.6.4, has a receiver follow.
pub const PREFLIGHT_PTR_NAMES_MAX: usize = 10;

/// The addresses, and the blocklists, one `tabellarius preflight` takes.
pub const PREFLIGHT_OPTIONS_MAX: usize = 16;

/// How often the server looks up the reverse DNS of the IPv6 address it sends
/// mail from (FR-41). Receivers refuse mail over IPv6 without it, so a provider
/// that drops the record costs an hour of such refusals at most. An initial
/// value, not measured.
pub const OUTBOUND_IPV6_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// [`OUTBOUND_IPV6_CHECK_INTERVAL`] after a look that told nothing: the DNS did
/// not answer, or the host has no address yet.
pub const OUTBOUND_IPV6_CHECK_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);

const _: () = assert!(
    PREFLIGHT_DEADLINE.as_secs() < OUTBOUND_IPV6_CHECK_RETRY_INTERVAL.as_secs()
        && OUTBOUND_IPV6_CHECK_RETRY_INTERVAL.as_secs() < OUTBOUND_IPV6_CHECK_INTERVAL.as_secs()
);

/// How long `tabellarius keys init` waits for one run of `systemd-creds`,
/// which may have a slow TPM2 at work. An initial value, not measured.
pub const SYSTEMD_CREDS_DEADLINE: Duration = Duration::from_secs(60);

/// The most bytes read of an encrypted credential, and of what
/// `systemd-creds` complains about: many times what a Master key takes.
pub const SYSTEMD_CREDS_OUTPUT_MAX_BYTES: usize = 64 * KIB as usize;

/// The connections port 25 serves at once (NFR-9). An initial value: a
/// burst of 50 messages a second (NFR-2) has fewer under way.
pub const SMTP_CONNECTIONS_MAX: usize = 256;

/// The connections of [`SMTP_CONNECTIONS_MAX`] up to which a session of port 25
/// waits before it greets its peer ([`SMTP_GREETING_WAIT`]) and before it takes
/// a recipient ([`SMTP_LISTING_WAIT_MAX`]). With more of them open nobody waits,
/// so a wait never takes the place of a peer: what it would have told is looked
/// at once the message is there.
pub const SMTP_WAITING_CONNECTIONS_MAX: usize = SMTP_CONNECTIONS_MAX / 2;

/// How long the greeting of port 25 waits for a peer that talks before its turn,
/// which no server does. Programs that never wait talk at once. An initial
/// value: Postfix waits for 6 seconds, and remembers for a day who passed.
pub const SMTP_GREETING_WAIT: Duration = Duration::from_secs(1);

/// How long the reply to a recipient waits for the lists that refuse a client,
/// once for each transaction. An initial value: an answer takes far less, and a
/// list that is late refuses once the message is there.
pub const SMTP_LISTING_WAIT_MAX: Duration = Duration::from_secs(2);

/// The connections port 25 serves at once from one address (NFR-9).
pub const SMTP_CONNECTIONS_PER_ADDRESS_MAX: usize = 20;

/// How long a peer may take to send its next command, from the reply to the
/// one before (NFR-9; RFC 5321, section 4.5.3.2.7), and to read a reply.
pub const SMTP_COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a peer may send nothing in the middle of a message (RFC 5321,
/// section 4.5.3.2.5).
pub const SMTP_DATA_READ_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// How long a session may go on without a message stored, from its start or
/// from the last one: a peer that sends a command or a byte now and then
/// gives its connection up. The commands and the messages refused in between
/// count too, so a message has what they leave of it.
pub const SMTP_SESSION_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// The slowest link the largest message is sure to come in time over, or to be
/// downloaded over, in bits a second.
const SMTP_SLOWEST_LINK_BITS: u64 = 500_000;

const _: () = assert!(
    SMTP_MESSAGE_SIZE_MAX_BYTES as u64 * 8 / SMTP_SLOWEST_LINK_BITS
        <= SMTP_SESSION_TIMEOUT.as_secs() * 3 / 4,
    "a slow sender has no time for the largest message, with a quarter of it for the rest"
);

/// How long a peer has to read the last replies once the server closes a
/// session or stops, and how long the server then reads what the peer still
/// sends: a socket closed with bytes unread drops the last reply.
pub const SMTP_LINGER: Duration = Duration::from_secs(2);

/// The longest command line, its CRLF included, before what each extension
/// offered adds to it (RFC 5321, section 4.5.3.1.4).
pub const SMTP_COMMAND_LINE_BYTES: usize = 512;

/// The longest line of a message, its CRLF included. RFC 5321 (section
/// 4.5.3.1.6) lets a sender count on 1000, and ordinary mail goes past it:
/// a page of HTML on one line. The server holds no line, so a refusal would
/// save nothing.
pub const SMTP_TEXT_LINE_MAX_BYTES: usize = 64 * KIB as usize;

/// The recipients of one message: what RFC 5321 (section 4.5.3.1.8) has a
/// server take at least.
pub const SMTP_RECIPIENTS_MAX: usize = 100;

/// The recipients one session of port 25 may name that are refused for good,
/// before it is closed: whoever guesses addresses pays a connection for so many. A
/// sender with a stale list has a final answer for as many at each try, so
/// it comes to the end of it. For a Trusted relay the count starts again with
/// each message stored: strangers name the recipients, in as many messages.
pub const SMTP_RECIPIENTS_REFUSED_MAX: usize = 20;

/// The `RCPT` commands of one transaction, those past
/// [`SMTP_RECIPIENTS_MAX`] included, before the session is closed.
pub const SMTP_RECIPIENT_COMMANDS_MAX: usize = 1_000;

/// The commands of a session since its start, or since the last message it
/// brought, that brought nothing. A recipient of a transaction has the limit
/// [`SMTP_RECIPIENT_COMMANDS_MAX`], and a chunk with something in it those of
/// its message, refused or not; every other one counts here, but `QUIT`. Past
/// it the session is closed.
pub const SMTP_IDLE_COMMANDS_MAX: usize = 100;

/// The transactions of a session that submits, since its start or its last
/// message, whose every recipient a Suppression list refused and whose commands do
/// not count in [`SMTP_IDLE_COMMANDS_MAX`]. An initial value.
pub const SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX: usize = 1_000;

/// The `Received` headers of a message. More of them are a loop (RFC 5321,
/// section 6.3, asks for 100 at least).
pub const SMTP_RECEIVED_HEADERS_MAX: usize = 100;

/// The least an Operator may set the largest message to.
pub const SMTP_MESSAGE_SIZE_MIN_BYTES: usize = 1_000_000;

/// The most an Operator may set the largest message to: what the memory of
/// the deliveries allows, by the assertion on [`INBOUND_DELIVERIES_BYTES`].
pub const SMTP_MESSAGE_SIZE_MAX_BYTES: usize = 128_000_000;

/// What is read of a message past the largest one, so that its sender gets
/// the refusal at the end of it. Past this too, the server answers and
/// closes.
pub const SMTP_EXCESS_BYTES_MAX: usize = 64 * MIB as usize;

const _: () = assert!(
    SMTP_MESSAGE_SIZE_MAX_BYTES / 3 < SMTP_EXCESS_BYTES_MAX,
    "a message of lines that are one dot, which the peer doubles, must reach its end"
);

/// The memory one session may hold, the text of its message excluded, which
/// counts in [`SPOOL_MEMORY_BYTES`]: its buffers, the longest command, the
/// envelope of [`SMTP_RECIPIENTS_MAX`] recipients with their DSN parameters
/// and the [`ALIAS_TARGETS_MAX`] accounts each may lead to, the chunk of a
/// spool file, the check of its client, whose lookups are counted in
/// [`CLIENT_CHECKS_BYTES`], and its TLS session. That one holds the most with a
/// handshake message the peer starts after the handshake and does not end, more
/// than with a record of data cut before its end.
/// `crates/smtp/tests/memory.rs` measures all of it.
pub const SMTP_SESSION_BYTES: u64 = 384 * KIB;

/// The messages held in memory while they are received, all sessions
/// together; a message that finds no room goes to a file of the spool
/// (AD-15). The rest of [`IN_FLIGHT_BYTES`] is for what the store has in its
/// queues.
pub const SPOOL_MEMORY_BYTES: usize = 4 * MIB as usize;

/// The part of [`SPOOL_MEMORY_BYTES`] one message may hold; a longer one
/// goes to a file. Three times the average message of the NFR-2 burst.
pub const SPOOL_MEMORY_PER_MESSAGE_BYTES: usize = 256 * KIB as usize;

/// What a message takes of [`SPOOL_MEMORY_BYTES`] at a time.
pub const SPOOL_PIECE_BYTES: usize = 16 * KIB as usize;

const _: () = assert!(
    (SPOOL_MEMORY_BYTES as u64) < IN_FLIGHT_BYTES
        && SPOOL_MEMORY_PER_MESSAGE_BYTES < SPOOL_MEMORY_BYTES
        && DELIVERY_REPORT_SOURCE_MAX_BYTES <= SPOOL_MEMORY_PER_MESSAGE_BYTES
        && SPOOL_MEMORY_PER_MESSAGE_BYTES.is_multiple_of(SPOOL_PIECE_BYTES)
        && SPOOL_PIECE_BYTES > 0,
    "the spool holds more in memory than its share"
);

/// The messages held in files while they are received, all sessions together:
/// a message past it is refused for now, as if the disk were full, which the
/// rest of the server needs too. An initial value, not measured.
pub const SPOOL_FILES_BYTES: usize = 4 * 1024 * MIB as usize;

const _: () = assert!(
    SMTP_CONNECTIONS_PER_ADDRESS_MAX * SMTP_MESSAGE_SIZE_MAX_BYTES < SPOOL_FILES_BYTES,
    "one address fills the spool with the largest messages"
);

/// The memory of every session port 25 serves at once. No line of
/// [`MEMORY_BUDGET`]: an idle server has none.
pub const SMTP_SESSIONS_BYTES: u64 = SMTP_CONNECTIONS_MAX as u64 * SMTP_SESSION_BYTES;

const _: () = assert!(
    SMTP_MESSAGE_SIZE_MIN_BYTES < MESSAGE_SIZE_MAX_DEFAULT_BYTES
        && MESSAGE_SIZE_MAX_DEFAULT_BYTES <= SMTP_MESSAGE_SIZE_MAX_BYTES
        && SMTP_MESSAGE_SIZE_MAX_BYTES + SMTP_EXCESS_BYTES_MAX <= MIME_SOURCE_MAX_BYTES,
    "the bounds of the largest message do not hold together"
);

/// The unknown recipients one address may name within
/// [`SMTP_GUESSES_PERIOD`], all its sessions together. An IPv6 network of 64
/// bits counts as one address. Past it, the refusal of each further one waits
/// for [`SMTP_GUESS_WAIT`] until the period is over: more than the stale list
/// of a sender, and nothing beside the addresses a guesser has to try. An
/// initial value.
pub const SMTP_GUESSES_MAX: usize = 100;

/// Those of one IPv6 network of 48 bits, what a subscriber may have. Several
/// subscribers may share one, so it takes more than one of its networks at
/// the limit above to have the others wait.
pub const SMTP_GUESSES_PER_NETWORK_MAX: usize = 4 * SMTP_GUESSES_MAX;

/// How long the unknown recipients of an address are remembered, from the
/// first one.
pub const SMTP_GUESSES_PERIOD: Duration = Duration::from_secs(60 * 60);

/// The addresses, and IPv6 networks, whose unknown recipients are counted at
/// once. Past it no other one is counted, and none is forgotten: whoever
/// fills the table wins nothing for an address that is in it.
pub const SMTP_GUESSERS_MAX: usize = 4_096;

/// What counting them takes at most; nothing on an idle server.
pub const SMTP_GUESSERS_BYTES: u64 = 512 * KIB;

/// How long the refusal of an unknown recipient waits once its address is
/// past [`SMTP_GUESSES_MAX`]. A peer that leaves keeps its place among
/// [`SMTP_CONNECTIONS_PER_ADDRESS_MAX`] until then: an address learns of that
/// many unknown recipients in each wait. An initial value.
pub const SMTP_GUESS_WAIT: Duration = Duration::from_secs(30);

const _: () = {
    assert!(
        SMTP_RECIPIENTS_REFUSED_MAX < SMTP_GUESSES_MAX,
        "one session of a sender with a stale list slows its address"
    );
    // RFC 5321, section 4.5.3.2.3: a sender waits five minutes for it.
    assert!(
        SMTP_GUESS_WAIT.as_secs() * 2 <= 5 * 60,
        "a sender leaves before the refusal"
    );
    assert!(
        SMTP_GUESS_WAIT.as_secs() * SMTP_RECIPIENTS_REFUSED_MAX as u64
            <= SMTP_SESSION_TIMEOUT.as_secs() / 2,
        "the waits of a session leave no time to its known recipients"
    );
};

/// The connections of [`SMTP_CONNECTIONS_MAX`] one IPv6 network of 48 bits
/// may have, the most a subscriber usually gets, as
/// [`WEB_CONNECTIONS_PER_NETWORK_MAX`] for the web. An initial value, not
/// measured.
pub const SMTP_CONNECTIONS_PER_NETWORK_MAX: usize = 25;

const _: () = assert!(
    SMTP_CONNECTIONS_PER_ADDRESS_MAX <= SMTP_CONNECTIONS_PER_NETWORK_MAX
        && SMTP_CONNECTIONS_PER_NETWORK_MAX <= SMTP_CONNECTIONS_MAX
        && SMTP_CONNECTIONS_PER_NETWORK_MAX * SMTP_MESSAGE_SIZE_MAX_BYTES < SPOOL_FILES_BYTES,
    "one network has more than its share, or fills the spool with the largest messages"
);

/// The connections that submit mail at once, on all their listeners (NFR-9).
/// What a session is not told otherwise here is as on port 25. The limits of
/// submission are initial values: an application opens a few connections.
pub const SUBMISSION_CONNECTIONS_MAX: usize = 64;

/// The connections of [`SUBMISSION_CONNECTIONS_MAX`] one address may have, or
/// one IPv6 network of 48 bits.
pub const SUBMISSION_CONNECTIONS_PER_ADDRESS_MAX: usize = 20;

/// The connections of [`SUBMISSION_CONNECTIONS_MAX`] whose peer has not signed
/// in.
pub const SUBMISSION_STRANGERS_MAX: usize = 32;

/// The connections of [`SUBMISSION_STRANGERS_MAX`] one address may have, or one
/// IPv6 network of 48 bits.
pub const SUBMISSION_STRANGERS_PER_ADDRESS_MAX: usize = 10;

/// The sessions one Sending identity may have at once.
pub const SUBMISSION_SESSIONS_PER_IDENTITY_MAX: usize = 20;

const _: () = assert!(
    SUBMISSION_STRANGERS_PER_ADDRESS_MAX < SUBMISSION_STRANGERS_MAX
        && SUBMISSION_STRANGERS_MAX < SUBMISSION_CONNECTIONS_MAX
        && SUBMISSION_CONNECTIONS_PER_ADDRESS_MAX < SUBMISSION_CONNECTIONS_MAX
        && SUBMISSION_SESSIONS_PER_IDENTITY_MAX < SUBMISSION_CONNECTIONS_MAX,
    "one address, one identity or those who never sign in take every connection"
);

const _: () = assert!(
    SUBMISSION_CONNECTIONS_PER_ADDRESS_MAX * SMTP_MESSAGE_SIZE_MAX_BYTES < SPOOL_FILES_BYTES,
    "one application fills the spool with the largest messages"
);

/// How long a peer may take to sign in, from the start of its connection.
pub const SUBMISSION_SIGN_IN_TIMEOUT: Duration = Duration::from_secs(60);

/// The failed sign-ins of one session before it is closed.
pub const SUBMISSION_SIGN_INS_FAILED_MAX: usize = 5;

/// The longest login of a client that submits: that of an account, which is
/// refused as a wrong password is, is longer than the name of a Sending
/// identity.
pub const SUBMISSION_LOGIN_MAX_BYTES: usize = INBOUND_ADDRESS_MAX_BYTES;

const _: () = assert!(
    SENDING_IDENTITY_NAME_MAX_LEN <= SUBMISSION_LOGIN_MAX_BYTES,
    "a Sending identity has a name it cannot sign in with"
);

/// The longest header of a message that is submitted. It is held in memory and
/// written again, so it is bounded apart from the message.
pub const OUTGOING_HEADER_MAX_BYTES: usize = 128 * KIB as usize;

const _: () = assert!(
    2 * OUTGOING_HEADER_MAX_BYTES <= AUTHENTICATED_HEADER_MAX_BYTES
        && 2 * OUTGOING_HEADER_MAX_BYTES < SIGNED_HEADER_BYTES_MAX,
    "what is added to a header as it leaves has it signed in vain"
);

/// How many times its length a header that is submitted takes while it is read
/// and written again: as it came, as it leaves, and its `From` in two forms.
pub const OUTGOING_HEADER_GROWTH: usize = 4;

/// The headers of submitted messages in memory at once, from when they are read
/// until their messages are queued, each [`OUTGOING_HEADER_GROWTH`] times. One
/// that finds no room waits. Ordinary ones have a few KB.
pub const OUTGOING_HEADERS_BYTES: usize = MIB as usize;

const _: () = assert!(
    OUTGOING_HEADER_GROWTH * OUTGOING_HEADER_MAX_BYTES <= OUTGOING_HEADERS_BYTES,
    "the longest header would wait for ever"
);

/// The memory one session that submits may hold, the text of its message
/// excluded but for the last chunk, which waits to be sealed in its file: as
/// [`SMTP_SESSION_BYTES`], but its recipients lead to no account yet, have no
/// DSN parameters, and no client is checked. Those that the Suppression list
/// refused are kept as well, to be recorded.
/// `crates/smtp/tests/submission_memory.rs` measures it.
pub const SUBMISSION_SESSION_BYTES: u64 = 288 * KIB;

/// The memory of everything that submits at once: the sessions, each with its
/// grant, and the headers. No line of [`MEMORY_BUDGET`]: an idle server has
/// none.
pub const SUBMISSION_SESSIONS_BYTES: u64 = SUBMISSION_CONNECTIONS_MAX as u64
    * (SUBMISSION_SESSION_BYTES + SIGN_IN_GRANT_BYTES)
    + OUTGOING_HEADERS_BYTES as u64;

/// The connections IMAP serves at once on all its listeners (NFR-9): a few
/// for each device of the users of one host.
pub const IMAP_CONNECTIONS_MAX: usize = 512;

/// The connections of [`IMAP_CONNECTIONS_MAX`] one address may have, or one
/// IPv6 network of 48 bits: the devices of a whole office may share one.
pub const IMAP_CONNECTIONS_PER_ADDRESS_MAX: usize = 200;

/// The connections of [`IMAP_CONNECTIONS_MAX`] whose peer has not signed in:
/// whoever has no account leaves the rest to those who have one.
pub const IMAP_STRANGERS_MAX: usize = 128;

/// The connections of [`IMAP_STRANGERS_MAX`] one address may have, or one
/// IPv6 network of 48 bits.
pub const IMAP_STRANGERS_PER_ADDRESS_MAX: usize = 20;

/// The sessions one account may have at once (NFR-9).
pub const IMAP_SESSIONS_PER_ACCOUNT_MAX: usize = 20;

const _: () = assert!(
    IMAP_STRANGERS_PER_ADDRESS_MAX <= IMAP_STRANGERS_MAX
        && IMAP_STRANGERS_MAX < IMAP_CONNECTIONS_MAX
        && IMAP_CONNECTIONS_PER_ADDRESS_MAX < IMAP_CONNECTIONS_MAX
        && IMAP_SESSIONS_PER_ACCOUNT_MAX <= IMAP_CONNECTIONS_PER_ADDRESS_MAX,
    "one address, one account or those who never sign in take every connection of IMAP"
);

// A session has one sign-in at a time, and the hash of one that was given up
// keeps a place of those that run.
const _: () = assert!(
    IMAP_STRANGERS_MAX + SUBMISSION_STRANGERS_MAX <= PASSWORD_HASHES_WAITING_MAX,
    "those who sign in over IMAP at once are refused for being many"
);

/// How long a peer may take to sign in, from its connection on, its TLS
/// handshake included.
pub const IMAP_SIGN_IN_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// How long a peer that signed in may send nothing between two commands
/// (NFR-9): the least RFC 3501 (section 5.4) lets a server wait.
pub const IMAP_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// How long a session in `IDLE` waits from one reading of its Mailbox to the
/// next: what is committed meanwhile is told at once. Short enough for a new
/// message to be told within a second, long enough for a burst of deliveries
/// to cost each session two readings a second. A value chosen here, not
/// measured.
pub const IMAP_IDLE_GROUPING: Duration = Duration::from_millis(500);

/// How often a failure of the store that sessions run into is logged, for each
/// kind of failure: those in `IDLE` meet it at once, and come back.
pub const IMAP_FAULT_LOG_INTERVAL: Duration = TLS_FAULT_LOG_INTERVAL;

/// How long a peer may take to send a command it began, its literals
/// included, and to read an answer.
pub const IMAP_COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a peer has to read the last answer once the server closes a
/// session or stops, as [`SMTP_LINGER`] for SMTP.
pub const IMAP_LINGER: Duration = Duration::from_secs(2);

/// The longest command of a peer that has not signed in, its line ends and
/// its literals included.
pub const IMAP_STRANGER_COMMAND_MAX_BYTES: usize = 8 * KIB as usize;

/// The longest command of a peer that signed in, its line ends and its
/// literals included.
pub const IMAP_COMMAND_MAX_BYTES: usize = 64 * KIB as usize;

/// The commands longer than [`IMAP_STRANGER_COMMAND_MAX_BYTES`] held at once,
/// all sessions together. One more is not read until another ends, for
/// [`IMAP_COMMAND_TIMEOUT`] at most, which its own time to come does not
/// count. An initial value, not measured.
pub const IMAP_LONG_COMMANDS_MAX: usize = 32;

/// The commands of [`IMAP_LONG_COMMANDS_MAX`] one account may have. One more
/// waits for another of the account, and takes no turn from the others.
pub const IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX: usize = 4;

const _: () = assert!(
    IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX * 8 <= IMAP_LONG_COMMANDS_MAX,
    "a few accounts keep the others from sending a long command"
);

/// How long a long command has to come once it has its place, short since
/// others may wait for it: the longest one takes it at 1.1 KB/s, about what
/// a phone gets from one timeslot of GPRS, the slowest link of a phone still
/// in use.
pub const IMAP_LONG_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

const _: () = assert!(
    IMAP_COMMAND_MAX_BYTES as u64 / IMAP_LONG_COMMAND_TIMEOUT.as_secs() <= 1_100
        && IMAP_LONG_COMMAND_TIMEOUT.as_secs() < IMAP_COMMAND_TIMEOUT.as_secs(),
    "a poor link has no time to send the longest command"
);

/// The messages the sessions receive at once by `APPEND` for a file of the
/// spool. Each has a place of [`IMAP_LONG_COMMANDS_MAX`] too, in whose room is
/// the chunk of its file: half of them, so that a few slow uploads leave
/// places to the long commands. A message that stays in the memory of the
/// spool needs none.
pub const IMAP_APPENDS_MAX: usize = IMAP_LONG_COMMANDS_MAX / 2;

/// The messages of [`IMAP_APPENDS_MAX`] one account may send.
pub const IMAP_APPENDS_PER_ACCOUNT_MAX: usize = IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX / 2;

const _: () = assert!(IMAP_APPENDS_MAX > 0 && IMAP_APPENDS_PER_ACCOUNT_MAX > 0);

/// The places of [`IMAP_LONG_COMMANDS_MAX`] the answers to `SORT` and `THREAD`
/// may have together, which they keep while their clients read. An answer of
/// 8 KiB, 4,096 messages sorted, needs none. An initial value, not measured.
pub const IMAP_ORDERS_PLACES_MAX: usize = 12;

const _: () = assert!(
    IMAP_ORDERS_PLACES_MAX >= IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX
        && IMAP_APPENDS_MAX + IMAP_ORDERS_PLACES_MAX + IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX
            <= IMAP_LONG_COMMANDS_MAX,
    "clients that read no answer and send no message leave an account no place"
);

/// The searches made for one `SORT` or `THREAD`. The first says how much room
/// the answer needs, and the next one is made once there is that much. The mail
/// may have changed since, and the answer be larger: that is tried once more.
pub const IMAP_ORDER_SEARCHES_MAX: usize = 3;

/// How long the message of an `APPEND` waits for its place before its client
/// is told to come back. Short: the client shows nothing meanwhile. An initial
/// value, not measured.
pub const IMAP_APPEND_PATIENCE: Duration = Duration::from_secs(60);

const _: () = assert!(IMAP_APPEND_PATIENCE.as_secs() < IMAP_COMMAND_TIMEOUT.as_secs());

/// How long a client that announced the message of an `APPEND` may send nothing
/// of it: its room is one others wait for. An initial value, not measured.
pub const IMAP_APPEND_SILENCE_MAX: Duration = Duration::from_secs(60);

const _: () = assert!(IMAP_APPEND_SILENCE_MAX.as_secs() < IMAP_COMMAND_TIMEOUT.as_secs());

/// The memory of the spool ([`SPOOL_MEMORY_BYTES`]) the messages one account
/// sends by `APPEND` may take, whose room is held from their announcement on.
/// Past it a message goes to a file, with a place of [`IMAP_APPENDS_MAX`]. An
/// initial value, not measured.
pub const IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES: usize = SPOOL_MEMORY_BYTES / 8;

const _: () = assert!(
    IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES >= SPOOL_MEMORY_PER_MESSAGE_BYTES
        && IMAP_APPEND_MEMORY_PER_ACCOUNT_BYTES.is_multiple_of(SPOOL_PIECE_BYTES),
    "the largest message kept in memory is never kept there for a client"
);

/// The slowest link a message of `APPEND` is sure to come over, in bytes a
/// second: what a phone gets from a poor 3G link. Its time is that of a
/// command, and that of its bytes at this rate. A value chosen here, not
/// measured.
pub const IMAP_APPEND_SLOWEST_BYTES_PER_SECOND: u64 = 16 * KIB;

/// What is read past the largest message of one that is refused and whose
/// client did not wait, so that the session goes on after it. Past it the
/// session ends.
pub const IMAP_EXCESS_BYTES_MAX: usize = SMTP_EXCESS_BYTES_MAX;

/// The memory the changes of messages asked for over IMAP hold together, from
/// their ops to what the writers made of them. A part of what
/// [`IN_FLIGHT_BYTES`] has for the queues of the store.
pub const IMAP_CHANGES_BYTES: u64 = MIB;

const _: () = assert!(
    IMAP_CHANGES_BYTES * 2 <= IN_FLIGHT_BYTES - SPOOL_MEMORY_BYTES as u64,
    "the changes asked for over IMAP leave no room to the mail that comes"
);

/// What an op takes of [`IMAP_CHANGES_BYTES`] for each message it is about,
/// its keywords excluded.
pub const IMAP_CHANGE_MESSAGE_BYTES: u64 = 192;

/// The same for each keyword a message gets or loses, its text excluded, which
/// is there twice. An op of story 3.7 took 80 bytes for each;
/// `crates/imap/tests/memory.rs` measures what they take together.
pub const IMAP_CHANGE_KEYWORD_BYTES: u64 = 128;

const _: () = assert!(
    IMAP_CHANGE_MESSAGE_BYTES * MAIL_OP_MESSAGES_MAX as u64 <= IMAP_CHANGES_BYTES
        && IMAP_CHANGE_MESSAGE_BYTES
            + 2 * (IMAP_CHANGE_KEYWORD_BYTES * MESSAGE_KEYWORDS_MAX as u64
                + 2 * MESSAGE_KEYWORDS_MAX_BYTES as u64)
            <= IMAP_CHANGES_BYTES,
    "a slice of messages, or the flags of one, could never be changed"
);

/// The messages one `COPY` takes: it is done whole or not at all, so its ops
/// are in memory together. A `MOVE` has no such limit.
pub const IMAP_COPY_MESSAGES_MAX: usize = (IMAP_CHANGES_BYTES / IMAP_CHANGE_MESSAGE_BYTES) as usize;

/// The commands in a row a session may have refused with `BAD` before it is
/// closed.
pub const IMAP_BAD_COMMANDS_MAX: usize = 10;

/// The failed sign-ins of one session before it is closed.
pub const IMAP_FAILED_SIGN_INS_MAX: usize = 5;

/// The longest tag of a command. Each answer repeats it, and no client comes
/// near.
pub const IMAP_TAG_MAX_BYTES: usize = 128;

/// The fields of one `ID` (RFC 2971, section 3.3).
pub const IMAP_ID_FIELDS_MAX: usize = 30;

/// The capabilities one `ENABLE` may name: more than there are.
pub const IMAP_ENABLE_NAMES_MAX: usize = 100;

/// The messages of every selected Mailbox of every session of IMAP together:
/// what [`MEMORY_BUDGET`] has for them. A Mailbox that does not fit is not
/// selected, and one that grows past it shows its new messages once others
/// leave room.
pub const IMAP_SELECTED_MESSAGES_MAX: usize =
    (REFERENCE_SESSIONS * REFERENCE_LARGEST_MAILBOX_MESSAGES) as usize;

/// The messages of [`IMAP_SELECTED_MESSAGES_MAX`] the sessions of one account
/// may select: a few large accounts leave room for the others.
pub const IMAP_SELECTED_MESSAGES_PER_ACCOUNT_MAX: usize = IMAP_SELECTED_MESSAGES_MAX / 4;

const _: () = assert!(
    IMAP_SELECTED_MESSAGES_PER_ACCOUNT_MAX
        >= IMAP_SESSIONS_PER_ACCOUNT_MAX * REFERENCE_LARGEST_MAILBOX_MESSAGES as usize,
    "an account of the reference load cannot select its largest Mailbox in every session"
);

/// The memory of the search results the sessions of IMAP saved for `$`
/// (RFC 5182), a bit for each message of the Mailbox. Few clients save any, and
/// a session keeps its own as long as it likes: past this a search that saves is
/// refused, with the `NOTSAVED` of the RFC. It is what [`MEMORY_BUDGET`] has left,
/// for some 80 results of 50,000 messages.
pub const IMAP_SAVED_RESULTS_BYTES: usize = 512 * KIB as usize;

/// The part of [`IMAP_SAVED_RESULTS_BYTES`] one account may have. A Mailbox of
/// more messages than it has bits has no result saved.
pub const IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES: usize = IMAP_SAVED_RESULTS_BYTES / 4;

const _: () = assert!(
    IMAP_SAVED_RESULTS_PER_ACCOUNT_BYTES * 8
        >= IMAP_SESSIONS_PER_ACCOUNT_MAX * REFERENCE_LARGEST_MAILBOX_MESSAGES as usize,
    "an account of the reference load cannot save a result in every session"
);

/// The keywords a session tells its client are in use in the selected Mailbox,
/// in bytes. Past them a keyword is still told with its message. An initial
/// value, not measured: a hundred labels fit.
pub const IMAP_KEYWORDS_LISTED_MAX_BYTES: usize = 2 * KIB as usize;

/// The patterns of one `LIST` (RFC 5258): a client asks for its few roots.
pub const IMAP_LIST_PATTERNS_MAX: usize = 16;

/// The longest pattern of a `LIST`, with its reference, in bytes as sent: a
/// name in modified UTF-7 takes up to three times its bytes.
pub const IMAP_LIST_PATTERN_MAX_BYTES: usize = 3 * MAILBOX_NAME_MAX_BYTES;

/// What one `LIST` may cost: for each name compared with a pattern, the
/// characters of one times those of the other. As many Mailboxes as an account
/// may have fit, with names and a pattern of 64 characters.
pub const IMAP_LIST_COST_MAX: u64 = MAILBOXES_PER_ACCOUNT_MAX as u64 * 64 * 64;

/// What a `LIST` pays of [`IMAP_LIST_COST_MAX`] for each Mailbox it looks at
/// below another one, whatever the patterns: the store reads its row and
/// searches two indexes for it. A value chosen here, not measured.
pub const IMAP_LIST_BELOW_COST: u64 = 512;

const _: () = assert!(
    MAILBOXES_PER_ACCOUNT_MAX as u64 * 4 * IMAP_LIST_BELOW_COST <= IMAP_LIST_COST_MAX / 2,
    "a full account whose Mailboxes are four levels deep cannot be listed with their parents"
);

/// The items one `FETCH` may ask for. Clients ask for ten or so.
pub const IMAP_FETCH_ITEMS_MAX: usize = 32;

/// The header fields one `FETCH` may name, over all its items. Clients name
/// about thirty.
pub const IMAP_FETCH_FIELDS_MAX: usize = 128;

/// The ranges of a set of messages, once those that touch are one: 8 bytes
/// each, so that a set takes no more than the longest command.
pub const IMAP_SET_RANGES_MAX: usize = IMAP_COMMAND_MAX_BYTES / 8;

/// The ranges of UIDs one `VANISHED` names, so that its line fits in a write:
/// more take another one. A conditional `STORE` also changes no more messages
/// at once, and stops trying once it has as many ranges to name in `MODIFIED`,
/// whose line has to be whole in memory.
pub const IMAP_ANSWER_RANGES_MAX: usize = 256;

const _: () = assert!(
    IMAP_ANSWER_RANGES_MAX * "4294967295:4294967295,".len() <= SESSION_WRITE_BUFFER_BYTES as usize,
    "a line that names removals does not fit in a write"
);

/// The UIDs of messages that left a Mailbox a session holds at once, to tell
/// them together: what one `EXPUNGE` removes is in one answer.
pub const IMAP_REMOVALS_HELD_MAX: usize = 2 * MAIL_OP_MESSAGES_MAX;

const _: () = assert!(IMAP_REMOVALS_HELD_MAX >= 2 * MAIL_PAGE_MESSAGES_MAX);

/// The conditions of one `SEARCH` that may be one inside the other as it is
/// written: as many as it may have, for a client that puts them together with
/// `OR` nests each in the one before. Past
/// [`QUERY_DEPTH_MAX`] once it is made simpler, it is refused all the same.
pub const IMAP_SEARCH_DEPTH_MAX: usize = QUERY_KEYS_MAX;

/// What a `SEARCH` takes for each range of its sets of messages while it runs:
/// 12 bytes, twice that while a list of them grows, and those it was read from.
/// What it finds is a bit for each message shown, in the same room.
pub const IMAP_SEARCH_RANGE_BYTES: usize = 32;

/// What the sets and the texts of a `SEARCH` may take together: the room of the
/// long commands one account may have at once. A saved result has as many ranges
/// as there are gaps in it.
pub const IMAP_SEARCH_MAX_BYTES: usize =
    IMAP_LONG_COMMANDS_PER_ACCOUNT_MAX * IMAP_COMMAND_MAX_BYTES;

const _: () = assert!(
    IMAP_SEARCH_MAX_BYTES >= IMAP_SET_RANGES_MAX * IMAP_SEARCH_RANGE_BYTES,
    "a set that any other command takes could not be searched"
);

const _: () = assert!(
    IMAP_SELECTED_MESSAGES_PER_ACCOUNT_MAX / 8 <= IMAP_SEARCH_MAX_BYTES,
    "the largest Mailbox a session shows could not be searched"
);

/// The messages whose rows a `FETCH` holds at once: with their keywords they
/// take no more than a slice ([`MAIL_SLICE_BYTES`]).
pub const IMAP_FETCH_ROWS_MAX: usize = 16;

/// What is read of the header of a part to describe it, and of that of a
/// message inside another one. The fields past it are not told.
pub const IMAP_PART_HEADER_MAX_BYTES: usize = 8 * KIB as usize;

/// What is read of one address header of a message inside another one. An
/// address may take a hundred times the two bytes it is written in.
pub const IMAP_NESTED_ADDRESSES_MAX_BYTES: usize = 2 * KIB as usize;

/// What is read at once of an address header of a message whose row lacks some
/// of what it says: a list is told in as many pieces as it has. What
/// opens and does not close within a piece is taken for a character, as what
/// never closes is. Reading one may take some fifteen times its
/// bytes.
pub const IMAP_ADDRESSES_READ_BYTES: usize = 6 * KIB as usize;

/// How long an `ENVELOPE`, a `BODY` or a `BODYSTRUCTURE` may get. The addresses
/// and the parts past it are left out, and what is begun then is ended. As many
/// parts as are read of a message, with 512 bytes for each: a file with its
/// name, given twice, and an identifier takes 200 to 300. An envelope has some
/// 6,000 recipients then.
pub const IMAP_DESCRIPTION_MAX_BYTES: u64 = 512 * MIME_PARTS_MAX as u64;

/// The parameters told of one header field of a part.
pub const IMAP_PART_PARAMETERS_MAX: usize = 32;

/// How many times the bytes of its row what a message says of itself takes in
/// memory: a part of few bytes there is a value of many fields.
/// `crates/store/src/message.rs` holds the worst row to it.
pub const MESSAGE_DETAILS_GROWTH_MAX: usize = 28;

/// The memory the reads of messages for the sessions of IMAP hold together: a
/// session has none of its own for them, takes some for the time of one job,
/// and gives it back before its client is waited for. The outlines of
/// [`IMAP_OUTLINES_MAX`] messages alone are held meanwhile.
pub const IMAP_READS_BYTES: u64 = 768 * KIB;

/// The part of [`IMAP_READS_BYTES`] the jobs have, whatever is held besides.
pub const IMAP_READ_JOBS_BYTES: u64 =
    IMAP_READS_BYTES - (IMAP_OUTLINES_MAX * IMAP_OUTLINE_MAX_BYTES) as u64;

/// The jobs one account may have under way or waiting for their place in
/// [`IMAP_READ_JOBS_BYTES`], in all its sessions: another account waits for so
/// many of each at most. As many as it has connections to its database.
pub const IMAP_READ_JOBS_PER_ACCOUNT_MAX: usize = STORE_READ_POOL_CONNECTIONS;

/// What is read of a blob at once: one of its chunks.
pub const IMAP_READ_CHUNK_BYTES: u64 = 64 * KIB;

/// The chunks one job reads, so that it is short whatever is asked: a client
/// that wants more has several, one after the other. One MiB, which takes thirty
/// milliseconds to decode at the most.
pub const IMAP_READ_CHUNKS_MAX: u32 = 16;

/// What one job takes of [`IMAP_READ_JOBS_BYTES`]: a chunk of a blob
/// (64 KiB), and what it gives.
pub const IMAP_BYTES_READ_BYTES: u64 = 80 * KIB;

/// What describing a message takes past that and past its row: the headers of
/// a part, or a piece of a list of addresses with the longest name it may
/// hold. `crates/imap/tests/memory.rs` holds the worst header to it. The
/// outline of the row takes the place of the parts it is made of.
pub const IMAP_DESCRIPTION_BYTES: u64 = 112 * KIB;

/// The parts of a message as they are kept for its description, when its row
/// has not all of them: as many as are read of a message, with 32 bytes
/// each, and as much for their types, their encodings and their dispositions,
/// each of which is there once. The parts past it are left out: only a message
/// made for it has so many types.
pub const IMAP_OUTLINE_MAX_BYTES: usize = 64 * KIB as usize;

/// The outlines kept at once, of as many accounts: one that has one waits for
/// the next.
pub const IMAP_OUTLINES_MAX: usize = 2;

/// How long an outline is kept while its client reads the description. A
/// slower client has the message read once more, in its turn: it does not keep
/// the others from theirs.
pub const IMAP_OUTLINE_TIMEOUT: Duration = Duration::from_secs(10);

const _: () = assert!(
    IMAP_BYTES_READ_BYTES
        + IMAP_DESCRIPTION_BYTES
        + (MESSAGE_DETAILS_GROWTH_MAX * MESSAGE_METADATA_MAX_BYTES) as u64
        <= IMAP_READ_JOBS_BYTES,
    "a message could never be described"
);

/// The memory one session of IMAP may hold, what a long command takes past
/// [`IMAP_STRANGER_COMMAND_MAX_BYTES`] excluded: its buffers, a command or the
/// rows read to answer it ([`MAIL_SLICE_BYTES`]), and its TLS session, which
/// holds the most as that of [`SMTP_SESSION_BYTES`] does. `crates/tabellarius/tests/imap_memory.rs` measures it.
pub const IMAP_SESSION_BYTES: u64 = 96 * KIB;

/// The memory of every session IMAP serves at once, those of the reference
/// load excluded, which [`MEMORY_BUDGET`] has.
///
/// This holds as long as all [`REFERENCE_SESSIONS`] are sessions of IMAP. A
/// push session of the web would not be one of [`IMAP_CONNECTIONS_MAX`]: the
/// change that brings the first has to subtract here the sessions of IMAP
/// alone, and to find room for the difference.
pub const IMAP_SESSIONS_BYTES: u64 = IMAP_CONNECTIONS_MAX as u64 * IMAP_SESSION_BYTES
    + (IMAP_LONG_COMMANDS_MAX * IMAP_COMMAND_MAX_BYTES) as u64
    - REFERENCE_SESSIONS * TLS_SESSION_BYTES;

/// How long a sender waits for the reply to the end of a message
/// (RFC 5321, section 4.5.3.2.6). Past it, it sends the message again.
pub const SMTP_SENDER_PATIENCE: Duration = Duration::from_secs(10 * 60);

/// How long a message may wait from its end on, received on port 25 or
/// submitted, to be read by what stores it: all its waits together. Past it
/// the peer is told to come back, and nothing is stored. A message
/// that was read whole by then goes to its commit, for which the rest of
/// [`SMTP_SENDER_PATIENCE`] is left. An initial value, not measured.
pub const SMTP_DELIVERY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

const _: () = assert!(
    2 * SMTP_DELIVERY_TIMEOUT.as_secs() <= SMTP_SENDER_PATIENCE.as_secs(),
    "a sender would be gone before a message read at the last moment is stored"
);

/// The most memory the deliveries of the mail received on port 25 hold
/// together, as many as run at once: the share of the small messages, and
/// that of the large ones or the largest message an Operator may allow, which
/// takes more than this share and is then the only large one.
///
/// The pages and the files of the Content origin take theirs of it.
pub const INBOUND_DELIVERIES_BYTES: u64 = {
    let largest =
        SMTP_MESSAGE_SIZE_MAX_BYTES + mime_read_memory_max_bytes(SMTP_MESSAGE_SIZE_MAX_BYTES);
    let large = if largest as u64 > DELIVERY_LARGE_MEMORY_BYTES {
        largest as u64
    } else {
        DELIVERY_LARGE_MEMORY_BYTES
    };
    DELIVERY_SMALL_MEMORY_BYTES + large
};

const _: () = assert!(
    memory_budget_total()
        + SANDBOX_OWN_BYTES
        + SMTP_SESSIONS_BYTES
        + SMTP_GUESSERS_BYTES
        + UNSUBSCRIBE_GUESSERS_BYTES
        + CLIENT_CHECKS_BYTES
        + SENDER_CHECKS_BYTES
        + INBOUND_DELIVERIES_BYTES
        + INBOUND_RECORDINGS_BYTES
        + SUBMISSION_RECORDINGS_BYTES
        + SUBMISSION_SESSIONS_BYTES
        + OUTBOUND_TRANSACTIONS_BYTES
        + IMAP_SESSIONS_BYTES
        + IMAP_READS_BYTES
        <= PEAK_MEMORY_CEILING_BYTES,
    "receiving, delivering and reading mail takes the server over the NFR-2 ceiling"
);

/// NFR-7: from the start of the process to the first connection accepted,
/// on the reference load.
pub const STARTUP_DEADLINE: Duration = Duration::from_secs(3);

/// How often the server runs the store's maintenance call. It commits the
/// journal rows a quiet database still buffers, so it is seconds, and it
/// bounds how late a page key past [`PAGE_KEY_ROTATION_SEALS`] rotates. An
/// initial value, not measured.
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(10);

const DAY_SECONDS: u64 = 24 * 60 * 60;

/// How long the service log keeps a line: the journal deletes it, under the
/// retention the package gives the service's namespace (story 2.14).
pub const SERVICE_LOG_RETENTION: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// How long the server may leave its service manager without a sign of life
/// before it is restarted (AD-30): the `WatchdogSec=` of the unit in `dist/`.
pub const SERVICE_WATCHDOG_PERIOD: Duration = Duration::from_secs(30);

/// NFR-23 default: Delivery history entries.
pub const DELIVERY_HISTORY_RETENTION: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// The least an Operator may set [`DELIVERY_HISTORY_RETENTION`] to: who asks
/// what became of a message asks within days.
pub const DELIVERY_HISTORY_RETENTION_MIN: Duration = Duration::from_secs(7 * DAY_SECONDS);

/// The most, for it says who wrote to whom (FR-51).
pub const DELIVERY_HISTORY_RETENTION_MAX: Duration = Duration::from_secs(90 * DAY_SECONDS);

const _: () = assert!(
    DELIVERY_HISTORY_RETENTION_MIN.as_secs() <= DELIVERY_HISTORY_RETENTION.as_secs()
        && DELIVERY_HISTORY_RETENTION.as_secs() <= DELIVERY_HISTORY_RETENTION_MAX.as_secs()
);

/// NFR-23 default: change log entries and deletion (vanished) records.
pub const CHANGE_LOG_RETENTION: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// How often the records past [`CHANGE_LOG_RETENTION`] are removed from every
/// account, one account for each [`MAINTENANCE_INTERVAL`]: few of those that
/// are closed are opened for it at once. A choice of story 3.8, and with more
/// accounts than a day has intervals, it takes longer.
pub const CHANGE_PRUNE_INTERVAL: Duration = Duration::from_secs(DAY_SECONDS);

/// The records of a kind one op removes: the change log and the UIDs that
/// vanished are pruned in slices, so that a delivery never waits for long.
/// What one op changed goes at once, so it may be [`MAIL_OP_MESSAGES_MAX`]
/// more for a Mailbox. A capacity chosen by story 3.8.
pub const CHANGE_RECORDS_PER_PRUNE: u32 = 5_000;

/// NFR-23 default: authentication and security events, six months
/// counted as 183 days.
pub const SECURITY_EVENTS_RETENTION: Duration = Duration::from_secs(183 * DAY_SECONDS);

/// NFR-23 default: authentication and security events keep the client IP
/// address this long, then hold it pseudonymized.
pub const SECURITY_EVENTS_IP_PSEUDONYMIZED_AFTER: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// NFR-23 default: rejection log entries.
pub const REJECTION_LOG_RETENTION: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// NFR-23 default: sender reputation.
pub const SENDER_REPUTATION_RETENTION: Duration = Duration::from_secs(180 * DAY_SECONDS);

/// NFR-23 default: Suppression list entries.
pub const SUPPRESSION_LIST_RETENTION: Duration = Duration::from_secs(180 * DAY_SECONDS);

/// The least an Operator may set [`SUPPRESSION_LIST_RETENTION`] to.
pub const SUPPRESSION_LIST_RETENTION_MIN: Duration = Duration::from_secs(DAY_SECONDS);

/// The most: an address may be somebody else's after some years.
pub const SUPPRESSION_LIST_RETENTION_MAX: Duration = Duration::from_secs(730 * DAY_SECONDS);

const _: () = assert!(
    SUPPRESSION_LIST_RETENTION_MIN.as_secs() <= SUPPRESSION_LIST_RETENTION.as_secs()
        && SUPPRESSION_LIST_RETENTION.as_secs() <= SUPPRESSION_LIST_RETENTION_MAX.as_secs()
);

/// How long a recipient that a Suppression list refused to an identity has no
/// second Delivery record that says so, with a message or without. An initial
/// value.
pub const SUPPRESSED_RECORD_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The recipients a Suppression list refuses that one transaction has recorded:
/// as many as it may have that are taken. One more is refused for now, so that
/// its submitter names it again in another transaction.
pub const SUPPRESSED_RECIPIENTS_PER_TRANSACTION_MAX: usize = SMTP_RECIPIENTS_MAX;

/// The transactions without a message whose refused recipients wait to be
/// recorded at most: past it those of one more are counted in the metrics alone.
/// An initial value.
pub const SUPPRESSED_RECORDS_WAITING_MAX: usize = 256;

/// The time a failure for a policy of a receiver holds the alert of its identity
/// open.
pub const POLICY_FAILURE_ALERT_SPAN: Duration = Duration::from_secs(DAY_SECONDS);

/// How often the alerts about such failures are checked.
pub const POLICY_FAILURE_CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How often an open one is worded again, whatever changed: each wording is a
/// commit. One more in that time is for another code.
pub const POLICY_FAILURE_TOLD_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The domains such an alert names at most.
pub const POLICY_FAILURE_DOMAINS_TOLD: usize = 3;

/// The entries of the Suppression lists one prune op deletes at most, so that
/// what else is written to `queue.db` waits for a moment only. An initial
/// value.
pub const SUPPRESSIONS_PER_PRUNE: u32 = 1_000;

/// The entries of a Suppression list one page shows at most: they fit in
/// [`ADMIN_REPLY_MAX_BYTES`] whatever they hold, which the crate `admin`
/// checks.
pub const SUPPRESSIONS_PER_PAGE: usize = 100;

/// The entries of a Suppression list one page of a search looks at.
pub const SUPPRESSIONS_READ_PER_PAGE: usize = 5_000;

const _: () = assert!(SUPPRESSIONS_PER_PAGE < SUPPRESSIONS_READ_PER_PAGE);

/// How long an alert stays listed after its condition ended (AD-32).
pub const ALERT_RETENTION: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// The alerts open at once, and the changes to alerts waiting to be stored;
/// past either, a new alert goes to the log only, and is recorded when it is
/// raised again with room for it. A capacity chosen here, not measured.
pub const ALERTS_OPEN_MAX: usize = 448;

/// The alerts one listing shows: every open one, then the latest that
/// cleared.
pub const ALERTS_LISTED_MAX: usize = 512;

const _: () = assert!(
    ALERTS_LISTED_MAX >= ALERTS_OPEN_MAX,
    "a listing must show every open alert"
);

/// The text of a stored alert, in UTF-8 bytes; a longer one is cut.
pub const ALERT_TEXT_MAX_BYTES: usize = 512;

/// NFR-23 default: daily backup copies kept.
pub const BACKUP_DAILY_COPIES: u32 = 14;

/// AD-5 Retention: the op log entries a database may hold above its latest
/// verified backup snapshot (all of its entries when none was verified)
/// before a retention pass raises
/// [`Alert::OpLogGrowthWithoutSnapshot`](crate::alert::Alert::OpLogGrowthWithoutSnapshot).
/// An initial value chosen by story 1.14, not measured: a daily backup
/// leaves about a day of ops above the snapshot, and the busiest reference
/// account is expected to stay far below this in a day, so passing it
/// means backups stopped being verified. The backup story revisits it.
pub const OPLOG_ENTRIES_WITHOUT_SNAPSHOT_ALERT: u64 = 1_000_000;

/// AD-11: the op log entries a durable consumer may be behind a source
/// database, in one database it writes to, before a retention pass raises
/// [`Alert::ConsumerLagging`](crate::alert::Alert::ConsumerLagging); a
/// lagging consumer also holds the log back from truncation. An initial
/// value chosen by story 1.14, not measured: a consumer that keeps up stays
/// within the entries of a few seconds, and this many means it stalled.
pub const CONSUMER_LAG_ALERT_ENTRIES: u64 = 100_000;

/// Op log entries a replay applies and logs in one transaction before it
/// commits and starts the next, so the seal reservation of the database
/// (`store`) covers each transaction. A capacity chosen by story 1.14,
/// not measured.
pub const REPLAY_ENTRIES_PER_TRANSACTION: usize = 1024;

/// Op log entries a retention pass deletes in one transaction before it
/// commits and starts the next, so a pass over a large backlog neither
/// holds the writer for long nor outgrows the seal reservation of one
/// transaction. A capacity chosen by story 1.14, not measured.
pub const RETENTION_ENTRIES_PER_TRANSACTION: usize = 1024;

/// How long a blob file stays after the collection that first finds it
/// unreferenced, and how long a temporary file of a blob write stays
/// (AD-8, story 1.15). It covers a write whose blob is on disk while its
/// op is still on its way to the writer: such a write either commits
/// within the grace and clears the mark, or it never will.
pub const BLOB_COLLECTION_GRACE: Duration = Duration::from_secs(DAY_SECONDS);

/// How long, by the monotonic clock, a blob file must have been seen
/// unreferenced by an earlier collection pass of the running process
/// before one may delete it, on top of [`BLOB_COLLECTION_GRACE`] by the
/// wall clock: a wall clock set forward cannot then collect a blob
/// written moments ago (AD-8, story 1.15). An initial value chosen here,
/// not measured.
pub const BLOB_COLLECTION_MIN_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The files one writer transaction of a blob collection pass re-checks
/// and marks or deletes, so a pass over a large blob directory never holds
/// a writer for long (AD-8, story 1.15). A capacity chosen here, not
/// measured.
pub const BLOB_COLLECTION_FILES_PER_TRANSACTION: usize = 256;

/// The longest intent id a caller may derive for a cross-store flow, in
/// bytes (AD-27, story 1.16): ids are bookkeeping keys in every store a
/// flow reaches, so a digest or a few ids joined fit with room to spare.
pub const INTENT_ID_MAX_BYTES: usize = 256;

/// How long after its creation an open intent is still run, at startup or
/// on request (AD-27, story 1.16). Past it the intent stays open, is no
/// longer run and is reported, for an operator to settle, unless its kind
/// declares that it does not expire: a follow-up applied in a target store
/// is recorded there for [`INTENT_APPLIED_RETENTION`] only, so running it
/// later could apply it twice. An initial value chosen by story 1.16, not
/// measured: a flow completes within seconds unless a handler keeps failing.
pub const INTENT_RUN_WINDOW: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// How long a target store keeps the record of an intent applied there
/// (AD-27, story 1.16), from the later of its application and the intent's
/// creation, both by the store's clock. Longer than [`INTENT_RUN_WINDOW`],
/// so no intent that may still run loses the record that makes its follow-up
/// idempotent, but those of a kind that does without it.
pub const INTENT_APPLIED_RETENTION: Duration = Duration::from_secs(60 * DAY_SECONDS);

const _: () = assert!(
    INTENT_APPLIED_RETENTION.as_secs() > INTENT_RUN_WINDOW.as_secs(),
    "an applied record must outlive every run of its intent"
);

/// How long a completed intent stays in `global.db` or `queue.db` after
/// it completed (AD-27, story 1.16): a flow started again with the same
/// id within it is a no-op returning the completed intent. At least
/// [`INTENT_APPLIED_RETENTION`], so a start repeated while the follow-ups
/// of the earlier flow are still recorded is still recognised as that
/// flow. An initial value chosen by story 1.16.
pub const INTENT_RETENTION: Duration = INTENT_APPLIED_RETENTION;

const _: () = assert!(
    INTENT_RETENTION.as_secs() >= INTENT_APPLIED_RETENTION.as_secs(),
    "a completed intent must outlive the records of its follow-ups"
);

/// The recipients of the envelope of one inbound record (AD-8), as many as
/// RFC 5321 (section 4.5.3.1.8) has a server take at least.
pub const INBOUND_RECIPIENTS_MAX: usize = 100;

/// The accounts one inbound record leads to: every recipient may be an Alias
/// with as many targets as it can have, so no message whose recipients were
/// taken is refused for the accounts they lead to.
pub const INBOUND_TARGETS_MAX: usize = INBOUND_RECIPIENTS_MAX * ALIAS_TARGETS_MAX;

const _: () = assert!(
    SMTP_RECIPIENTS_MAX <= INBOUND_RECIPIENTS_MAX,
    "a session takes recipients no record can hold"
);

/// An address of the envelope of an inbound record, as the peer wrote it, or
/// the tag that was part of one: the longest path of RFC 5321 (section
/// 4.5.3.1.3).
pub const INBOUND_ADDRESS_MAX_BYTES: usize = 256;

/// The name the peer of an inbound message gave itself: the longest domain
/// name, which an address literal is shorter than.
pub const INBOUND_HELLO_MAX_BYTES: usize = 255;

/// The `ENVID` of an inbound message, decoded (RFC 3461, section 4.4).
pub const INBOUND_ENVELOPE_ID_MAX_BYTES: usize = 100;

/// The `ORCPT` of one recipient, its type included (RFC 3461, section 4.2):
/// RFC 3461 bounds the address to 500 bytes and nothing the type, but a
/// command line, which `smtp` checks to be no longer than this.
pub const INBOUND_ORIGINAL_RECIPIENT_MAX_BYTES: usize = 1_100;

/// The id the server gave an inbound message in its `Received` header.
pub const INBOUND_RECEIVED_ID_MAX_BYTES: usize = 64;

/// The lines of that header: more than the server writes, so that one more
/// thing to say in it changes no limit.
pub const INBOUND_RECEIVED_LINES_MAX: usize = 8;

/// How many times the acceptance of an inbound message writes its body: the
/// key one was sealed under may retire before it is stored. Each time needs
/// a retirement to pass at that very moment, so a second one is rare already.
pub const INBOUND_BODY_WRITES_MAX: usize = 3;

/// The open inbound records in one page of their list.
pub const INBOUND_RECORDS_PER_PAGE: usize = 256;

/// The most closed inbound records one commit prunes, so that a backlog never
/// holds the writer of `queue.db` for long.
pub const INBOUND_RECORDS_PER_PRUNE: usize = 256;

/// The most targets of inbound records one commit gives an outcome or prunes,
/// for the same reason. What cannot be split goes over it: the acceptance of
/// a record, and the pruning of one, each with up to [`INBOUND_TARGETS_MAX`].
pub const INBOUND_TARGETS_PER_COMMIT: usize = 1_000;

/// How long the outcomes of an inbound record stay after its last one, so
/// that a flow which still runs finds the record it names, and what it asks
/// for already done.
pub const INBOUND_RECORD_RETENTION: Duration = INTENT_RUN_WINDOW;

/// The recipients of one message that leaves, local ones included. Its local
/// ones are those of an inbound record.
pub const OUTBOUND_RECIPIENTS_MAX: usize = INBOUND_RECIPIENTS_MAX;

/// How long after the end of an attempt that failed for now the next one is
/// due (FR-41): the first pause after the first attempt, the last one again
/// and again.
pub const OUTBOUND_RETRY_PAUSES: [Duration; 5] = [
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(30 * 60),
    Duration::from_secs(60 * 60),
    Duration::from_secs(2 * 60 * 60),
];

/// The pause of [`OUTBOUND_RETRY_PAUSES`] after attempt `tried`, counted from 1.
///
/// ```
/// use tabellarius_types::limits::{OUTBOUND_RETRY_PAUSES, outbound_retry_pause};
///
/// assert_eq!(outbound_retry_pause(1), OUTBOUND_RETRY_PAUSES[0]);
/// assert_eq!(Some(&outbound_retry_pause(u32::MAX)), OUTBOUND_RETRY_PAUSES.last());
/// ```
pub const fn outbound_retry_pause(tried: u32) -> Duration {
    let last = OUTBOUND_RETRY_PAUSES.len() - 1;
    let step = tried.saturating_sub(1) as usize;
    OUTBOUND_RETRY_PAUSES[if step < last { step } else { last }]
}

/// How long the recipients of a claim that ended without results wait before
/// they are claimed again: what failed is not tried in a loop. An initial
/// value.
pub const OUTBOUND_CLAIM_LOST_PAUSE: Duration = Duration::from_secs(60);

/// The name of the host that answered an attempt.
pub const OUTBOUND_HOST_MAX_BYTES: usize = DOMAIN_NAME_MAX_BYTES;

/// What is kept of the text of an answer: a reply line of RFC 5321 (section
/// 4.5.3.1.5). The rest is cut.
pub const OUTBOUND_ANSWER_TEXT_MAX_BYTES: usize = 512;

/// What is kept of the id a receiver gave a message in its queue.
pub const OUTBOUND_REMOTE_ID_MAX_BYTES: usize = 128;

/// The recipients one commit ends because their time is over, so that a
/// backlog never holds the writer of `queue.db` for long.
pub const OUTBOUND_EXPIRED_PER_COMMIT: usize = 256;

/// The most closed messages one commit prunes from the Delivery history.
pub const OUTBOUND_MESSAGES_PER_PRUNE: usize = 256;

/// The most events one commit prunes from the Delivery history. One message
/// that has more goes over it.
pub const OUTBOUND_EVENTS_PER_PRUNE: usize = 5_000;

/// The Delivery records whose attempts are looked at in one round, for those
/// whose record is gone: a page of an index, read with each maintenance.
pub const OUTBOUND_ATTEMPTS_PER_PRUNE: u32 = 5_000;

/// The Delivery records one page of a search shows.
pub const DELIVERIES_PER_PAGE: usize = 50;

/// The Delivery records one page of a search looks at: one that finds few goes
/// on page by page, and holds no reader of `queue.db` for long.
pub const DELIVERIES_READ_PER_PAGE: u32 = 5_000;

/// The events and attempts one page of a Delivery record shows.
pub const DELIVERY_STEPS_PER_PAGE: usize = 100;

/// What the stored details of those of one page take together. One step that has
/// more is shown alone.
pub const DELIVERY_STEPS_PAGE_MAX_BYTES: usize = 48 * 1024;

/// The attempts to deliver to other servers under way at once, each with the
/// recipients of one message in one domain. An initial value of story 5.4b, as
/// the limits after it.
pub const OUTBOUND_TRANSACTIONS_MAX: usize = 32;

/// How long an attempt waits for the policy of its domain before it takes one
/// of [`OUTBOUND_POLICY_WAITS_MAX`].
pub const OUTBOUND_POLICY_PATIENCE: Duration = Duration::from_secs(2);

const _: () = assert!(MTA_STS_REFRESH_PATIENCE.as_millis() < OUTBOUND_POLICY_PATIENCE.as_millis());

/// The attempts that may wait for longer. The mail of the others goes back to
/// the queue without a try: domains whose policy takes its time leave room to
/// those that have none.
pub const OUTBOUND_POLICY_WAITS_MAX: usize = OUTBOUND_TRANSACTIONS_MAX / 4;

/// Those of one domain, so that a slow one leaves room to the others.
pub const OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX: usize = 4;

/// The connections open to one server, idle ones included, whatever the domains
/// it takes mail for. Large receivers refuse many more.
pub const OUTBOUND_CONNECTIONS_PER_HOST_MAX: usize = 8;

const _: () = assert!(
    OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX <= OUTBOUND_CONNECTIONS_PER_HOST_MAX
        && OUTBOUND_CONNECTIONS_PER_HOST_MAX < OUTBOUND_TRANSACTIONS_MAX,
    "one domain or one server takes every place"
);

/// How long a domain is left alone once none of its servers took a connection:
/// its other messages would only wait for the same time-out.
pub const OUTBOUND_DOMAIN_PAUSE: Duration = Duration::from_secs(5 * 60);

/// The domains left alone at once. Past it the one whose pause ends first is
/// tried again early.
pub const OUTBOUND_DOMAINS_PAUSED_MAX: usize = 1_024;

/// What the pauses take: the name of each domain with what a map keeps beside
/// it. An upper estimate that `smtp` holds its entries to.
pub const OUTBOUND_PAUSES_BYTES: u64 = OUTBOUND_DOMAINS_PAUSED_MAX as u64 * 512;

/// The addresses one attempt connects to.
pub const OUTBOUND_ADDRESSES_PER_TRY_MAX: usize = 10;

/// The servers of a domain one attempt looks for the addresses of: who has the
/// domain chooses how many it names.
pub const OUTBOUND_SERVERS_PER_TRY_MAX: usize = 16;

/// The servers of a domain that its policy leaves without a connection and that
/// one attempt records. The next ones are passed over: each has a row for each
/// recipient.
pub const OUTBOUND_SERVERS_LEFT_PER_TRY_MAX: usize = 4;

/// The servers that took a session in one attempt (RFC 5321, section 5.1, asks
/// for two at least).
pub const OUTBOUND_SESSIONS_PER_TRY_MAX: usize = 2;

/// The messages one connection is used for.
pub const OUTBOUND_MESSAGES_PER_CONNECTION_MAX: usize = 100;

/// How long a connection waits for another message.
pub const OUTBOUND_IDLE_CONNECTION_TIME: Duration = Duration::from_secs(10);

/// The connections that wait so. One more ends the one that waited the longest.
pub const OUTBOUND_IDLE_CONNECTIONS_MAX: usize = 8;

/// How long a server may take to accept a connection.
pub const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long it may take to greet, and to reply to a command (RFC 5321, sections
/// 4.5.3.2.1 to 4.5.3.2.3).
pub const OUTBOUND_REPLY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long the handshake with a mail server may take. Much longer than any
/// needs: past it another connection is made with less, maybe without TLS. Two
/// that come to nothing still leave the attempt most of its time.
pub const OUTBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long it may take to reply to `DATA` (RFC 5321, section 4.5.3.2.4).
pub const OUTBOUND_DATA_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// How long it may take to read a piece of a message (RFC 5321, section
/// 4.5.3.2.5).
pub const OUTBOUND_BLOCK_TIMEOUT: Duration = Duration::from_secs(3 * 60);

/// How long one attempt may take in all, so that a server that answers now and
/// then gives its place up. The reply to the end of a message is waited for
/// [`SMTP_SENDER_PATIENCE`], within it.
pub const OUTBOUND_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(60 * 60);

const _: () = assert!(
    SMTP_MESSAGE_SIZE_MAX_BYTES as u64 * 8 / SMTP_SLOWEST_LINK_BITS
        <= OUTBOUND_TRANSACTION_TIMEOUT.as_secs() * 3 / 4,
    "the largest message does not leave in time over a slow link"
);

/// How long the goodbye of a connection may take.
pub const OUTBOUND_QUIT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the delivery sleeps at most before it looks for due mail and at the
/// switch of outbound mail again: nothing tells it that the clock was set.
pub const OUTBOUND_LOOK_INTERVAL: Duration = Duration::from_secs(10);

/// How long a commit of results that failed waits before the next try, and the
/// longest it does, twice as long each time.
pub const OUTBOUND_COMMIT_RETRY_FIRST: Duration = Duration::from_secs(1);
/// See [`OUTBOUND_COMMIT_RETRY_FIRST`].
pub const OUTBOUND_COMMIT_RETRY_MAX: Duration = Duration::from_secs(60);

/// What one message on its way out may hold in memory; a longer one goes to a
/// file.
pub const OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES: usize = 32 * KIB as usize;

/// What all of them hold: each has its part.
pub const OUTBOUND_SPOOL_MEMORY_BYTES: usize =
    OUTBOUND_TRANSACTIONS_MAX * OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES;

/// The files of those on their way out, apart from [`SPOOL_FILES_BYTES`]. A
/// message that finds no room there waits for its turn.
pub const OUTBOUND_SPOOL_FILES_BYTES: usize = 1024 * MIB as usize;

const _: () = assert!(
    OUTBOUND_SPOOL_MEMORY_PER_MESSAGE_BYTES.is_multiple_of(SPOOL_PIECE_BYTES)
        && OUTBOUND_TRANSACTIONS_PER_DOMAIN_MAX * SMTP_MESSAGE_SIZE_MAX_BYTES
            < OUTBOUND_SPOOL_FILES_BYTES,
    "the largest messages for one domain leave no room to the others"
);

/// What is read of a message at a time to send it.
pub const OUTBOUND_PIECE_BYTES: usize = 16 * KIB as usize;

/// The memory of one attempt, its part of [`OUTBOUND_SPOOL_MEMORY_BYTES`]
/// excluded: the envelope with its results, the command lines, the pieces of the
/// message and of the spool file, the TLS session with the TLSA records it is
/// checked by, the addresses that failed before, and the commit of the results.
/// `crates/smtp/tests` measures it, which gives a tenth more in one run than in
/// another: an eighth is reserved above the highest of them.
pub const OUTBOUND_TRANSACTION_BYTES: u64 = 448 * KIB;

/// The rows that say where the attempts went, while they wait for their turn of
/// the journal. An attempt whose rows find no room keeps its place.
pub const OUTBOUND_ATTEMPT_ROWS_BYTES: usize = 512 * KIB as usize;

/// How long it does before its rows are given up: no row decides anything.
pub const OUTBOUND_ATTEMPT_ROWS_PATIENCE: Duration = Duration::from_secs(60);

/// The messages read at once to be signed, and the copies of List mail signed at
/// once, together; the others wait for their turn. It takes the disk and a
/// processor, no server elsewhere. An initial value.
pub const OUTBOUND_SIGNINGS_MAX: usize = 4;

/// The memory of one of them, the pieces of the message excluded: the fields a
/// signature covers, in a buffer that grows, and the keys of a domain, which are
/// held until it is signed even when they left the open ones
/// ([`DKIM_OPEN_KEYS_BYTES`]). `crates/smtp/tests/signing_memory.rs` measures it
/// as the system counts, and `fuzz/tests/signing_memory.rs` each allocation; the
/// keys of the copies are measured beside the signer.
pub const OUTBOUND_SIGNING_BYTES: u64 = 2 * SIGNED_FIELDS_BYTES_MAX as u64
    + crate::dkim::DkimKeyType::ALL.len() as u64 * DKIM_OPEN_KEY_BYTES;

/// The memory of all the attempts under way at once, with the signatures each
/// sends. No line of [`MEMORY_BUDGET`]: an idle server sends nothing.
pub const OUTBOUND_TRANSACTIONS_BYTES: u64 = OUTBOUND_TRANSACTIONS_MAX as u64
    * (OUTBOUND_TRANSACTION_BYTES
        + (crate::dkim::DkimKeyType::ALL.len() * DKIM_SIGNATURE_MAX_BYTES) as u64)
    + OUTBOUND_SPOOL_MEMORY_BYTES as u64
    + OUTBOUND_ATTEMPT_ROWS_BYTES as u64
    + OUTBOUND_SIGNINGS_MAX as u64 * OUTBOUND_SIGNING_BYTES
    // Those that are read while the last ones are in use.
    + TRUST_ANCHORS_BYTES;

/// The domains of which is remembered what the Administrator was last told of
/// their DKIM keys, so that the alerts are not asked about at each message. Past
/// it they are asked again. An initial value.
pub const DKIM_TOLD_DOMAINS_MAX: usize = 1_024;

/// How long what was told is not told again while mail of the domain leaves: an
/// alert that found no room is offered again after it. An initial value.
pub const DKIM_TOLD_AGAIN: Duration = Duration::from_secs(60);

/// The domains without all their signatures that have an alert each; the others
/// are counted in one more.
pub const DKIM_ALERTS_MAX: usize = 64;

/// The TLSA records of one server, as many and as long as an answer has them,
/// with what each takes beside its data. `tls` holds the largest set to it.
pub const OUTBOUND_TLSA_RECORDS_BYTES: u64 =
    DNS_ANSWER_MAX_BYTES as u64 + DNS_ANSWER_RECORDS_MAX as u64 * 64;

/// What the connections that wait for a message hold, each with the records its
/// certificate was checked by.
pub const OUTBOUND_IDLE_CONNECTIONS_BYTES: u64 = OUTBOUND_IDLE_CONNECTIONS_MAX as u64
    * (TLS_SESSION_IDLE_BYTES + 2 * TLS_RECORD_BUFFER_BYTES + OUTBOUND_TLSA_RECORDS_BYTES);

/// The intent rows one transaction prunes, and the open intents one read
/// of the startup sweep loads, so neither holds a writer or memory for
/// long after a backlog (AD-27, story 1.16). A capacity chosen here, not
/// measured.
pub const INTENT_ROWS_PER_TRANSACTION: usize = 256;

/// The intents a startup sweep reports one by one as left open (AD-27,
/// story 1.16); past it the sweep only counts them, so a backlog of
/// failing flows cannot grow the report without bound. A capacity chosen
/// here, not measured.
pub const INTENT_SWEEP_FAILURES_REPORTED: usize = 64;

/// AD-9: the seals of a database's newest page key at which the store's
/// maintenance call rotates its DEK (story 1.19), the account DEK for an
/// account database, the server DEK for `global.db` and `queue.db`.
///
/// It sits 2^30 seals below the default seal ceiling (2^32 - 2^24, the
/// `crypto` `SealCeiling::DEFAULT`, which `store` asserts it stays under
/// with a seal reservation to spare). A rotation only takes effect for
/// WAL frames once SQLite starts a new WAL, and the maintenance call that
/// sees the threshold may run a tick late, so the room must last that
/// long under the heaviest write load. The NFR write rates are a burst of
/// 50 inbound messages per second (NFR-2) and 20 per second sustained at
/// Phase 4 scale (NFR-10); even at a pessimistic 50,000 seals per second
/// for one database (each message rewriting a hundred pages three times
/// over, three commits each), 2^30 seals last about six hours, against a
/// tick of seconds to minutes. A key reaching the threshold has sealed
/// about four billion pages, so the rotations it causes stay rare. An
/// initial value chosen by story 1.19, not measured.
pub const PAGE_KEY_ROTATION_SEALS: u64 = (1 << 32) - (1 << 24) - (1 << 30);

/// AD-5, AD-9: how far a database's op log head moves between two records
/// of it in another database of the data directory (story 1.20), and so
/// the detection granularity of a stale copy. Positions are op log
/// positions, not commits: a commit that logs several ops moves the head
/// by as many, and one that logs none does not move it. A database is
/// recorded once its head is this many positions past its latest record,
/// after the commit that got it there; a copy put back in its place is
/// refused at open when its head is below that record. A rollback
/// spanning at least this many positions is seen as long as the records
/// are written: a record the recorder refuses, or that a busy recorder
/// leaves to a later commit, widens the window until the next one lands
/// (the refusals are counted in `Store::maintain`'s report). A shorter
/// rollback is seen only when it crosses a record, and otherwise goes
/// unnoticed: that window is the residual risk.
///
/// The cost is at most one extra transaction of `global.db` (or of
/// `queue.db`, for `global.db`'s own records) per this many positions of a
/// database, and one row per database. A lower value narrows the window at
/// a proportional cost; mail delivery logs a few ops per message, so the
/// window is a handful of messages of one account. An initial value chosen
/// by story 1.20, not measured.
pub const FRESHNESS_RECORD_POSITIONS: u64 = 16;

/// The pages one step of the re-seal sweep reads and at most rewrites, in
/// one short write transaction of a database's writer (AD-9, story 1.19).
/// A capacity chosen here, not measured: a megabyte read, and a write
/// transaction of the same order as an ordinary delivery.
pub const SWEEP_PAGES_PER_STEP: u32 = 256;

/// The re-seal sweep steps one maintenance call runs per database (AD-9,
/// story 1.19), so a call never reads more than
/// `SWEEP_STEPS_PER_MAINTENANCE * SWEEP_PAGES_PER_STEP` pages of one
/// database for the sweep. A capacity chosen here, not measured.
pub const SWEEP_STEPS_PER_MAINTENANCE: usize = 16;

/// The account blob files one maintenance call examines per account to
/// re-seal those still under an older DEK generation than the newest
/// (AD-8, AD-9, story 1.19). A capacity chosen here, not measured.
pub const BLOB_RESEALS_PER_MAINTENANCE: usize = 256;

/// The write transactions one maintenance call spends per database on op
/// log retention, and on intent pruning (AD-5, AD-27, story 1.19); the
/// rest of a backlog waits for the next call. A capacity chosen here, not
/// measured.
pub const MAINTENANCE_TRANSACTIONS_PER_DATABASE: usize = 16;

/// The open intents one maintenance call runs again per home, oldest
/// first from where the previous call stopped (AD-27, story 1.19). A
/// capacity chosen here, not measured.
pub const MAINTENANCE_INTENT_RUNS: usize = 64;

/// How far the store's wall clock may run ahead of the high-water mark
/// recorded in `global.db` before an intent run records it again (story
/// 1.19). A run prunes applied records and completed intents up to the
/// recorded mark only, so this bounds how late they are pruned, and it
/// bounds the extra `global.db` commits of busy flows to one per interval
/// instead of one per run. The maintenance call records it at the same
/// interval: lateness only delays deletions, which use the recorded mark.
pub const WALL_CLOCK_RECORD_INTERVAL: Duration = Duration::from_secs(1);

/// How far past the time the monotonic clock allows the wall clock may
/// read when the store records it as its high-water mark (story 1.19):
/// a raise is bounded by the wall time of the last raise this process
/// recorded plus the monotonic time elapsed since, plus this. It absorbs
/// the steps of a time synchronisation and a host suspended for a while;
/// a clock that jumps further ahead is not recorded but reported as an
/// anomaly, and every time-based deletion keeps using the unraised mark
/// until the clock comes back, has kept its time for
/// [`WALL_CLOCK_JUMP_HELD`], or the process restarts. A value chosen here, not
/// measured.
pub const WALL_CLOCK_STEP_TOLERANCE: Duration = Duration::from_secs(60 * 60);

/// How long a clock that jumped ahead has to keep its new time, by the
/// monotonic clock, before the mark follows it by [`WALL_CLOCK_JUMP_FOLLOWED`],
/// and again before it follows by more. Longer than a time service leaves a
/// clock wrong between two looks, 34 minutes at most, and less than a host that
/// is suspended every night is awake.
pub const WALL_CLOCK_JUMP_HELD: Duration = Duration::from_secs(60 * 60);

/// How far the mark follows such a clock each time. When the clock was wrong
/// after all, the time of the store stands still for no longer than this for
/// each hour it was; when it was right, deletions are late by some hours.
pub const WALL_CLOCK_JUMP_FOLLOWED: Duration = Duration::from_secs(DAY_SECONDS);

/// How far ahead of the recorded high-water mark the wall clock may read
/// at the first raise of a process (story 1.19), which has no earlier
/// raise to measure the elapsed monotonic time from: the mark of a server
/// stopped for longer follows step by step ([`WALL_CLOCK_JUMP_HELD`]).
/// Generous on purpose, since a stop of days is an ordinary event, and
/// well under [`INTENT_APPLIED_RETENTION`], so a first raise alone never
/// takes the mark past the retention of a record written just before the
/// stop. A value chosen here, not measured.
pub const WALL_CLOCK_FIRST_RAISE_MAX_JUMP: Duration = Duration::from_secs(30 * DAY_SECONDS);

const _: () = assert!(
    WALL_CLOCK_FIRST_RAISE_MAX_JUMP.as_secs() < INTENT_APPLIED_RETENTION.as_secs(),
    "a first raise must stay within the retention of an applied record"
);

/// How long the maintenance call waits before it tries again a DEK
/// retirement that was refused or failed (AD-9, story 1.19), by the
/// monotonic clock: each try checkpoints the database and reads every
/// page header and every blob header, so a retirement that waits for a
/// keyed-hash row to expire or a queue blob to be collected costs that
/// once per interval, not once per call. A value chosen here, not
/// measured.
pub const RETIREMENT_RETRY_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// FR-24: the largest message taken unless an Operator says otherwise.
pub const MESSAGE_SIZE_MAX_DEFAULT_BYTES: usize = 50_000_000;

/// AD-15: how many parts deep a message is read, the part at the top
/// included. Measured by spike S6 (story 1.8,
/// `spikes/s6-mailauth/VERDICT.md`, Hostile MIME) on messages that hold
/// themselves.
pub const MIME_DEPTH_MAX: usize = 32;

/// AD-15: the parts read of one message, those of the messages it holds
/// included. Measured by spike S6 (story 1.8): the cost of a message with
/// many more parts stays the cost of its size.
pub const MIME_PARTS_MAX: usize = 1_000;

/// AD-15: how many messages in base64 or quoted-printable are opened one
/// inside the other. Such a message is decoded to be read, so each level
/// holds the ones under it once more. Measured by spike S6 (story 1.8).
pub const MIME_ENCODED_NESTING_MAX: usize = 3;

/// AD-15: what reading a message may decode, in multiples of its size.
/// Decided from spike S6 (story 1.8): in base64, the
/// [`MIME_ENCODED_NESTING_MAX`] levels together decode to less than this.
pub const MIME_DECODED_SIZE_FACTOR: usize = 2;

/// AD-15: the files read of the directory of an archive in a message. What
/// comes after them is said not to have been read. Chosen by story 4.8: as many
/// as a zip counts without its larger form.
pub const ARCHIVE_ENTRIES_MAX: usize = 65_535;

/// AD-15: the bytes read of the directory of an archive in a message, the names
/// in it included. Chosen by story 4.8: [`ARCHIVE_ENTRIES_MAX`] files with a
/// path of ordinary length, named twice as in a zip.
pub const ARCHIVE_DIRECTORY_MAX_BYTES: usize = 24 * 1024 * 1024;

/// The bytes of a message that are read. `mail-parser` keeps offsets of 32
/// bits and refuses a longer input, so what lies past this is not read.
/// Far above any message size a server accepts.
pub const MIME_SOURCE_MAX_BYTES: usize = u32::MAX as usize;

/// AD-15: the header fields read of one source, a source being a message or
/// an encoded message it holds. The fields after them are skipped. Chosen
/// by story 2.9: each of [`MIME_PARTS_MAX`] parts may have as many fields as
/// a message that went through several servers, and the index of them all
/// stays within a few megabytes. A field may be three bytes long, a small
/// part of what is kept of it.
pub const MIME_HEADER_FIELDS_MAX: usize = 65_536;

/// AD-15: the bytes read of one header block, the header of one part. A
/// field that ends after them is skipped, with those that follow it. Chosen
/// by story 2.9: several lists of recipients as long as
/// [`MIME_HEADER_VALUE_MAX_BYTES`] fit beside the rest.
///
/// It also bounds what one block adds to [`MIME_HEADER_ITEMS_MAX`].
pub const MIME_HEADER_BLOCK_MAX_BYTES: usize = 1024 * 1024;

// Without this a value would be skipped whole rather than kept cut.
const _: () = assert!(MIME_HEADER_BLOCK_MAX_BYTES >= 4 * MIME_HEADER_VALUE_MAX_BYTES);

/// AD-15: the memory reading a message of the default size limit (50 MB,
/// FR-24) may take, the message excluded: one message must not take a small
/// host down. `crates/mime/tests/cost.rs` holds the worst messages known to
/// it.
///
/// Most of that is encoded messages, held decoded while they are read. It
/// grows with the size: at most twice the message. The rest does not:
/// [`MIME_HEADER_TEXT_MAX_BYTES`] and the texts kept of
/// [`MIME_PARTS_MAX`] parts. A server that accepts longer messages needs
/// more than this.
pub const MIME_READ_MEMORY_MAX_BYTES: usize = 120 * 1024 * 1024;

/// The most memory reading a message of `size` bytes may take, the message
/// excluded: [`MIME_READ_MEMORY_MAX_BYTES`], less for a message that is too
/// short to cost that much, and more for one longer than the default size
/// limit. The fuzz target of `mime` holds every message to it, and
/// `crates/mime/tests/cost.rs` the largest ones.
///
/// ```
/// use tabellarius_types::limits::{MIME_READ_MEMORY_MAX_BYTES, mime_read_memory_max_bytes};
///
/// assert!(mime_read_memory_max_bytes(75_000) < MIME_READ_MEMORY_MAX_BYTES / 10);
/// assert_eq!(mime_read_memory_max_bytes(50_000_000), MIME_READ_MEMORY_MAX_BYTES);
/// ```
pub const fn mime_read_memory_max_bytes(size: usize) -> usize {
    // What as many parts as are read take, whatever their size.
    const AT_LEAST: usize = 1024 * 1024;
    let by_size = AT_LEAST.saturating_add(size.saturating_mul(MIME_HEADER_FIELD_GROWTH_MAX));
    let most = MIME_READ_MEMORY_MAX_BYTES.saturating_add(
        size.saturating_sub(MESSAGE_SIZE_MAX_DEFAULT_BYTES)
            .saturating_mul(MIME_DECODED_SIZE_FACTOR),
    );
    if by_size < most { by_size } else { most }
}

/// AD-15: the memory for the header text `mail-parser` copies out of one
/// source rather than borrow it. A parameter that does not decode takes many
/// times its length, in as many parts as there are. The fields that cost the
/// most are not read when all of them could take more. Chosen by story 2.9:
/// a file name in each of [`MIME_PARTS_MAX`] parts fits, encoded as RFC 2231
/// has it and as long as a file system allows (255 bytes).
pub const MIME_HEADER_TEXT_MAX_BYTES: usize = 24 * 1024 * 1024;

/// AD-15: how many times its length one header field may take once parsed.
/// One that could take more is not read, in a message of any size. Chosen by
/// story 2.9: text that does not decode, in sections and with a charset,
/// takes a third of it. Only a field that repeats a long name passes it.
pub const MIME_HEADER_FIELD_GROWTH_MAX: usize = 64;

/// AD-15: the items `mail-parser` keeps of the header fields of one source:
/// the parameters of `Content-Type` and `Content-Disposition`, and the names
/// it does not know. Chosen by story 2.9: several for each of
/// [`MIME_HEADER_FIELDS_MAX`] fields.
///
/// The parser counts before each block, not within one, so the last block
/// read may pass it. That block is bounded by its size: a parameter takes at
/// least four bytes (`;a=b`) of [`MIME_HEADER_BLOCK_MAX_BYTES`], and the
/// parser reads a fixed number of them per field.
pub const MIME_HEADER_ITEMS_MAX: usize = 262_144;

// A name the parser does not know is an item: with fewer items than fields,
// the limit on fields would never be the one that is reached.
const _: () = assert!(MIME_HEADER_ITEMS_MAX >= MIME_HEADER_FIELDS_MAX);

/// AD-15: the bytes read of one header value that is kept (a subject, a
/// list of addresses). A capacity chosen by story 2.9: the longest list of
/// [`MIME_ADDRESSES_MAX`] ordinary recipients fits several times over.
/// Lists of message identifiers are read to their end, since the last ones
/// count.
pub const MIME_HEADER_VALUE_MAX_BYTES: usize = 256 * 1024;

/// AD-15: the mailboxes kept of one address header. A capacity chosen by
/// story 2.9.
pub const MIME_ADDRESSES_MAX: usize = 1_000;

/// AD-15: the message identifiers kept of one header, the first and the
/// latest ones: the first names the thread, the latest ones its nearest
/// messages. A capacity chosen by story 2.9.
pub const MIME_IDENTIFIERS_MAX: usize = 100;

/// AD-15: the longest message identifier, content identifier or address
/// that is kept, in bytes: a line of RFC 5322 (section 2.1.1), which none
/// of them may exceed. A longer one is left out, never cut: a cut one could
/// be somebody else's.
pub const MIME_IDENTIFIER_MAX_BYTES: usize = 998;

/// AD-15: the longest text kept of a message (a subject, the name of a
/// person or of a file), in bytes. A longer one is cut. A capacity chosen
/// by story 2.9.
pub const MIME_TEXT_MAX_BYTES: usize = 4 * 1024;

/// The longest preview of the text of a message, in characters: the bound
/// RFC 8621 (section 4.1.4) sets for JMAP.
pub const MIME_PREVIEW_MAX_CHARS: usize = 256;

/// AD-15: the bytes read of the body of a part to find the start of its
/// text. Chosen by story 2.9: the style sheets of a newsletter come before
/// its text and take less. A text that starts further has no preview.
pub const MIME_PREVIEW_SOURCE_MAX_BYTES: usize = 256 * 1024;

/// AD-15: the bytes of UTF-8 of one HTML text that are read, to clean it or
/// to find the style of its texts. Chosen by story 4.6: a newsletter takes
/// some hundred kilobytes, and Gmail cuts one at 102. What needs more is an
/// image written in the page itself. What follows is left out, and the result
/// says so.
pub const HTML_SOURCE_MAX_BYTES: usize = 2 * 1024 * 1024;

/// AD-15: the attributes of one tag. `html5ever` compares each with all those
/// before it. A text with a tag that may have more is cut there.
pub const HTML_TAG_ATTRIBUTES_MAX: usize = 512;

/// AD-15: the bytes of the attributes of all the elements of one page. A
/// browser opens again an element that was closed under others, with its
/// attributes: a long one could be there a hundred thousand times. Past this
/// the elements have none. Twice what a page brings itself.
pub const HTML_ATTRIBUTES_MAX_BYTES: usize = 2 * HTML_SOURCE_MAX_BYTES;

/// AD-15: the elements and texts of one page. What follows is left out.
pub const HTML_NODES_MAX: usize = 100_000;

/// AD-15: the elements that are open at once, those that wait to be opened
/// again included: `html5ever` goes through all of them for a tag. Past this
/// the start tags are left out and the text stays. The replies to replies of a
/// long discussion fit.
pub const HTML_OPEN_MAX: usize = 400;

/// AD-15: how deep the elements of a cleaned page are. Browsers flatten a page
/// at about 512, each in its own way. Deeper elements are left out, their
/// content stays.
pub const HTML_DEPTH_MAX: usize = 480;

const _: () = assert!(HTML_OPEN_MAX < HTML_DEPTH_MAX && HTML_DEPTH_MAX < 512);

/// AD-15: the steps `html5ever` may take for one page, by an estimate that
/// counts the open elements for each token. The rest of the page is left out.
/// Chosen by story 4.6: no page known takes a tenth of a second for them.
pub const HTML_PARSE_STEPS_MAX: usize = 100_000_000;

/// How many times a cleaned page is read again until it gives the tree it was
/// written from. One that still does not is shown as its text alone.
pub const HTML_PASSES_MAX: usize = 3;

/// AD-15: the addresses of one page the caller of the cleaning is asked for:
/// each answer may be much longer than what it is for. The rest are left out.
/// Chosen by story 4.6: a long digest has some hundred.
pub const HTML_ADDRESSES_MAX: usize = 10_000;

/// AD-15: the bytes of those answers. An image written in the page itself is
/// one of them.
pub const HTML_ADDRESSES_MAX_BYTES: usize = 2 * HTML_SOURCE_MAX_BYTES;

/// AD-15: past this many bytes written for one page, no other pass starts: a
/// text of `&` grows five times, and each pass costs the size of what it
/// writes.
pub const HTML_PASSES_MAX_BYTES: usize = 4 * 1024 * 1024;

/// AD-15: the bytes of the style sheets of one page, together. What follows is
/// left out.
pub const CSS_SHEETS_MAX_BYTES: usize = 512 * 1024;

/// AD-15: the rules of the style sheets of one page.
pub const CSS_RULES_MAX: usize = 10_000;

/// AD-15: the selectors of those rules. A rule that others in it cut in pieces counts
/// once for each: each has all its selectors.
pub const CSS_SELECTORS_MAX: usize = 20_000;

/// AD-15: the tokens of one value, of one list of selectors or of one list of
/// media queries. Each is held as a whole to be read, in some ten times its
/// bytes. One with more is left out. It is over what [`CSS_SELECTORS_MAX`]
/// selectors of one word take.
pub const CSS_TOKENS_MAX: usize = 50_000;

const _: () = assert!(CSS_TOKENS_MAX > 2 * CSS_SELECTORS_MAX);

/// AD-15: the bytes of the clean style sheet of one page, the addresses the caller gives
/// not counted. What follows is left out. A rule in pieces is written once for each, so
/// a sheet can be longer than it came.
pub const CSS_WRITTEN_MAX_BYTES: usize = 4 * CSS_SHEETS_MAX_BYTES;

/// AD-15: the values one animation may set, those that are the same counted once. The
/// style of an element with one that sets more is not known. Each element may have as
/// many animations as there are, so each costs what this allows.
pub const CSS_ANIMATION_VALUES_MAX: usize = 64;

/// AD-15: the animations one rule or one element may name, likewise.
pub const CSS_ANIMATIONS_MAX: usize = 8;

/// AD-15: the values one property of one element may have by the rules that depend on
/// something else, likewise.
pub const CSS_MAYBES_MAX: usize = 32;

/// AD-15: the parts of one selector: names, classes and the like. The rule of
/// a longer one is left out.
pub const CSS_SELECTOR_PARTS_MAX: usize = 16;

/// AD-15: the comparisons of selectors with elements to find the styles of one
/// page. Past this the style of the rest is said to be uncertain.
pub const CSS_MATCH_STEPS_MAX: usize = 20_000_000;

/// AD-15: the most memory taken to read one HTML text, clean it and find the
/// style of its texts, the text itself excluded. `sh scripts/check.sh cost`
/// holds the code to it.
pub const HTML_MEMORY_MAX_BYTES: usize = 64 * 1024 * 1024;

/// AD-15: the same for a text of `size` bytes: [`HTML_MEMORY_MAX_BYTES`], less
/// for a short one. A few kilobytes are enough for [`HTML_NODES_MAX`] elements
/// and [`HTML_ATTRIBUTES_MAX_BYTES`]: each paragraph opens again what was open.
/// `sh scripts/check.sh cost` holds texts of each length to it.
///
/// ```
/// use tabellarius_types::limits::{
///     HTML_MEMORY_MAX_BYTES, HTML_SOURCE_MAX_BYTES, html_memory_max_bytes,
/// };
///
/// assert!(html_memory_max_bytes(100) < HTML_MEMORY_MAX_BYTES / 30);
/// assert_eq!(html_memory_max_bytes(HTML_SOURCE_MAX_BYTES), HTML_MEMORY_MAX_BYTES);
/// ```
pub const fn html_memory_max_bytes(size: usize) -> usize {
    const AT_LEAST: usize = 1024 * 1024;
    /// What the elements and their attributes take, however short the text.
    const ELEMENTS: usize = 16 * 1024 * 1024;
    let short = AT_LEAST.saturating_add(size.saturating_mul(8 * 1024));
    let long = ELEMENTS.saturating_add(size.saturating_mul(96));
    let most = if short < long { short } else { long };
    if most < HTML_MEMORY_MAX_BYTES {
        most
    } else {
        HTML_MEMORY_MAX_BYTES
    }
}

/// FR-62: the text of the parts of one message that is indexed, in bytes of
/// UTF-8, without the characters that show nothing. What follows is not found
/// by a search of the text, nor what [`SEARCH_SOURCE_MAX_BYTES`] leaves out:
/// an operator has to be told of both.
pub const SEARCH_BODY_MAX_BYTES: usize = 1_000_000;

/// AD-15: the bytes read of the body of one part to find its text for the
/// index, as transferred. Chosen by story 3.9: [`SEARCH_BODY_MAX_BYTES`] of a
/// text that is not ASCII fit in quoted-printable, which takes three bytes
/// for one, and so does an HTML text with several times its length of markup.
/// A text that starts further, after a picture written in the HTML itself for
/// instance, is not indexed.
pub const SEARCH_SOURCE_MAX_BYTES: usize = 8 * 1024 * 1024;

const _: () = assert!(SEARCH_SOURCE_MAX_BYTES >= 3 * SEARCH_BODY_MAX_BYTES);

// The encoded messages that wait to be searched are no longer than the
// message they come from. Beside them there are either those that one of them
// holds, once decoded, or the body of one part, its text and what is left of
// that text without the markup. A byte that does not decode takes three, for
// which the buffer of the text doubles twice. Then come the text found and
// that of the part, whose buffers double too and are copied when they do.
const _: () = {
    const PART: usize = (1 + 4 + 3) * SEARCH_SOURCE_MAX_BYTES + 2 * 3 * SEARCH_BODY_MAX_BYTES;
    const BESIDE: usize = if PART > MESSAGE_SIZE_MAX_DEFAULT_BYTES {
        PART
    } else {
        MESSAGE_SIZE_MAX_DEFAULT_BYTES
    };
    assert!(
        MESSAGE_SIZE_MAX_DEFAULT_BYTES + BESIDE <= MIME_READ_MEMORY_MAX_BYTES,
        "the text of a message takes more memory than its reading, which is what is counted"
    );
};

/// FR-62: the bytes of UTF-8 of one header, or of the names of the files of
/// a message together, that are indexed. What follows is not found. Chosen by
/// story 3.9: as many recipients as [`MIME_ADDRESSES_MAX`] fit, or as many
/// files, with names of an ordinary length.
pub const SEARCH_FIELD_MAX_BYTES: usize = 64 * KIB as usize;

/// What the full-text index gathers in memory for one of its tables before it
/// writes a segment, in bytes. The connection that writes holds it during a
/// commit, for each of the two tables. Chosen by story 3.9: the words of an
/// ordinary message fit many times, and those of the longest text make some
/// segments more.
pub const SEARCH_INDEX_GATHERED_BYTES: usize = 256 * KIB as usize;

/// The time a search has, the wait for its turn included (AD-21): then it is
/// stopped, wherever it is. A client that waits longer shows an error of its
/// own. Decided by the specification of story 3.9.
pub const SEARCH_DEADLINE: Duration = Duration::from_secs(2);

/// The searches that run at once, those of all the accounts together; one
/// account has one at a time. So one of the
/// [`STORE_READ_POOL_CONNECTIONS`] of an account is left to its other
/// sessions, and most of [`STORE_BLOCKING_THREADS`] to the rest of the
/// server. Decided by the specification of story 3.9.
pub const SEARCHES_AT_ONCE: usize = 4;

const _: () = assert!(STORE_READ_POOL_CONNECTIONS > 1 && SEARCHES_AT_ONCE < STORE_BLOCKING_THREADS);

/// The memory of one search of a Mailbox of
/// [`SEARCH_MESSAGES_PER_PLACE`] messages: their numbers, those of the
/// messages each condition finds and the block it reads the database by, or the
/// header of one message. What the index takes beside it is
/// [`SEARCH_INDEX_BYTES_PER_MESSAGE`] and
/// [`SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT`], and what the order of its
/// messages takes [`SEARCH_SORT_TEXT_MAX_BYTES`] and
/// [`SEARCH_THREADED_BYTES_PER_MESSAGE`].
pub const SEARCH_MEMORY_BYTES: u64 = MIB;

/// The messages of a Mailbox for which a search takes one of the
/// [`SEARCHES_AT_ONCE`] places. In a larger one it takes several, all of them
/// at most. Those of the largest Mailbox of the reference load of NFR-6.
pub const SEARCH_MESSAGES_PER_PLACE: usize = 50_000;

/// What a search holds for each message of the Mailbox: its key and its UID, the
/// UID once more among those that changed or were found, and a bit for each
/// condition that waits for another one.
const SEARCH_BYTES_PER_MESSAGE: usize = 8 + 4 + 4 + 2 * QUERY_DEPTH_MAX / 8;

const _: () = assert!(
    (SEARCH_MESSAGES_PER_PLACE * SEARCH_BYTES_PER_MESSAGE + SNAPSHOT_READ_BLOCK_BYTES) as u64
        <= SEARCH_MEMORY_BYTES,
    "a search takes more memory than is counted for it"
);

// They are statements of SQLite, and what they gather is of that line of the
// budget.
const _: () = assert!(
    SEARCHES_AT_ONCE as u64 * SEARCH_MEMORY_BYTES <= SQLITE_TEMP_STORE_BYTES,
    "the searches take more memory than the statements of SQLite have"
);

/// The memory the index takes to find the start of a word, for each message of
/// the account: FTS5 gathers every place of every word that starts so before
/// it gives the first message, twice at its peak. A search of a text takes that
/// much of the memory of the deliveries, [`DELIVERY_SMALL_MEMORY_BYTES`], for
/// as long as it runs.
///
/// Story 3.9 measured 88 bytes, in 50,000 messages of 600 words, for the
/// commonest word, which is one in sixteen of all the words, as `the` is in
/// English. The rest is for the longer words that start so.
/// `crates/search/tests/latency.rs` holds that search to it.
pub const SEARCH_INDEX_BYTES_PER_MESSAGE: u64 = 128;

/// The most memory of the deliveries one search takes, whatever the account
/// has: half of what the small messages have, so that mail goes on arriving.
pub const SEARCH_INDEX_MEMORY_MAX_BYTES: u64 = DELIVERY_SMALL_MEMORY_BYTES / 2;

/// The words of one text that is searched, each run of three characters
/// counting for one where a text is found within words: 130 characters of a
/// subject. A search with a longer text is refused, and not shortened. FTS5
/// opens each segment of the index for each word
/// ([`SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT`]): 64 KB of short words took more
/// than 1 GB. Decided in the review of story 3.9: more than a sentence. A query
/// has [`QUERY_TEXT_KEYS_MAX`] texts, searched one after the other, so as many
/// times that at most.
pub const SEARCH_TEXT_WORDS_MAX: usize = 128;

/// The bytes of UTF-8 of one text that is searched, whatever its words are.
/// Decided in the review of story 3.9: a line of a header fits, which has 998
/// (RFC 5322, section 2.1.1), as a client searches for a `Message-ID`.
pub const SEARCH_TEXT_MAX_BYTES: usize = 1_024;

/// The memory FTS5 takes for each word of a text in each segment of the index:
/// a leaf or two and its place in them. Story 3.9 measured up to 6 KB, in the
/// index of 50,000 messages in one segment and in one of 15 segments. The rest
/// is for words that go over two leaves. `crates/search/tests/latency.rs` holds
/// the longest text to it.
pub const SEARCH_INDEX_BYTES_PER_WORD_AND_SEGMENT: u64 = 10 * KIB;

/// The messages whose header is read from their bytes for one search, for a
/// condition on a header that is not in the index. A search that would read
/// more is refused. Decided by the specification of story 3.9.
pub const SEARCH_HEADERS_READ_MAX: usize = 1_000;

// The headers are read once the numbers of the messages were let go of.
const _: () = assert!(MIME_HEADER_BLOCK_MAX_BYTES as u64 <= SEARCH_MEMORY_BYTES);

/// The bytes of UTF-8 of a text that a sort compares: two that are the same up
/// to there are equal. Chosen by story 3.10 for what it takes. The keys are
/// counted before they are read, as if each were that long, in the memory of
/// the deliveries that a search of a text takes too. By every key at once, the
/// [`REFERENCE_LARGEST_MAILBOX_MESSAGES`] take 29 MB, of the 42 MB of
/// [`SEARCH_INDEX_MEMORY_MAX_BYTES`]. Subjects are seldom longer, and the local
/// part of an address has 64 bytes at most (RFC 5321, section 4.5.3.1.1).
pub const SEARCH_SORT_TEXT_MAX_BYTES: usize = 128;

/// The memory of one message of the Conversations a search gives, found or not:
/// what is known of it, its place in the lists that put it below another one,
/// and in the answer. Counted by story 3.10; `crates/search/src/thread.rs` does
/// not compile when it takes more. The
/// [`REFERENCE_LARGEST_MAILBOX_MESSAGES`] take 5 MB.
pub const SEARCH_THREADED_BYTES_PER_MESSAGE: u64 = 88;

const _: () = assert!(
    REFERENCE_LARGEST_MAILBOX_MESSAGES * SEARCH_THREADED_BYTES_PER_MESSAGE
        <= SEARCH_INDEX_MEMORY_MAX_BYTES
);

/// How often the index of each account is looked after: what is left to index
/// and what is to be merged. Chosen by story 3.9: an account that is not in
/// use is opened for it, so not more often.
pub const SEARCH_UPKEEP_INTERVAL: Duration = Duration::from_secs(DAY_SECONDS);

/// How long an account whose index could not be built waits before the next
/// try. Decided in the review of story 3.9: a search of a text has no answer
/// meanwhile, and what fails usually passes, as a full disk that an operator
/// makes room on. A failure is an error of the journal each time.
pub const SEARCH_BUILD_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How long the bytes of a message may fail to be read for a reason that may
/// pass before the build of the index does without its text. Until then the
/// account has no search of a text; a sector that is never read again would
/// leave it without any for good. Decided by story 3.9.
pub const SEARCH_UNREAD_GIVEN_UP_AFTER: Duration = Duration::from_secs(DAY_SECONDS);

/// The tries that have to fail besides: an hour of them. A server that was off
/// for a day, or whose clock leaps, does not do without a message it hardly
/// tried.
pub const SEARCH_UNREAD_TRIES_MIN: u32 = 12;

/// The messages of one account that may fail to be read again at each try, and
/// those noted for the first time: a disk that fails takes seconds for each.
/// With [`SEARCH_BUILD_RETRY_INTERVAL`], 6,000 messages are tried
/// [`SEARCH_UNREAD_TRIES_MIN`] times in [`SEARCH_UNREAD_GIVEN_UP_AFTER`]; more
/// take longer. Decided in the review of story 3.9.
pub const SEARCH_UNREAD_MESSAGES_MAX: usize = 250;

/// The messages read to know whether the disk works, when the first one of a
/// try cannot be. Decided in the review of story 3.9: a failure that is that of
/// the whole disk says nothing of a message.
pub const SEARCH_DISK_TRIES: usize = 8;

/// How long the oldest deletion of an account waits before its index is
/// merged, which is when the words of the message leave it. Decided in the
/// review of story 3.9: a merge writes the whole index again, so not each day
/// for an account that deletes a message each day. With
/// [`SEARCH_UPKEEP_INTERVAL`], the words stay eight days at most, and the time
/// of the merge.
pub const SEARCH_MERGE_AFTER: Duration = Duration::from_secs(7 * DAY_SECONDS);

/// The part of the messages of an account, one in so many, whose deletions
/// have its index merged before [`SEARCH_MERGE_AFTER`]: the index then holds
/// so much that nothing finds. Decided with it.
pub const SEARCH_MERGE_FRACTION: u64 = 10;

/// The pages one step of a merge writes, during which no other batch of the
/// account commits. Measured by story 3.9 on an index of 40,000 messages:
/// 176 steps, the longest of 26 ms. What a step reads of destroyed messages is
/// not counted, since it writes nothing of them: where all were destroyed, one
/// step reads the whole index, a second for 300,000 short messages (audit of
/// the epic).
pub const SEARCH_MERGE_STEP_PAGES: i64 = 64;

/// The most messages one step of a rebuild of the index writes. A capacity
/// chosen by story 3.9.
pub const SEARCH_REBUILD_STEP_MESSAGES: usize = 32;

/// The messages whose authors are written in one step, from their rows alone. An
/// initial value.
pub const SEARCH_AUTHORS_STEP_MESSAGES: usize = 200;

/// The messages of an author that are looked at to tell whether one is outside of Junk,
/// and those of a domain. Whoever writes in the name of somebody needs as many in Junk at
/// once to hide what that one wrote. An initial value.
pub const SEARCH_AUTHOR_MESSAGES_READ_MAX: usize = 5_000;

/// The text past which a step of a rebuild takes no other message, so that
/// the batches of the account wait for a short time only. A capacity chosen by
/// story 3.9.
pub const SEARCH_REBUILD_STEP_BYTES: usize = 256 * KIB as usize;

/// AD-21: the conditions one search may have. Each is a term of an SQL
/// statement. A capacity chosen by story 3.9, not measured: far more than the
/// form of a mail client offers.
pub const QUERY_KEYS_MAX: usize = 64;

/// AD-21: the conditions of one search on a text (an address, a header, the
/// body), a part of [`QUERY_KEYS_MAX`]. Each may be a search of its own in the
/// index, or read the headers of messages, which is what a search costs. A
/// capacity chosen by story 3.9, not measured.
pub const QUERY_TEXT_KEYS_MAX: usize = 16;

const _: () = assert!(QUERY_TEXT_KEYS_MAX < QUERY_KEYS_MAX);

/// AD-21: how deep the conditions of one search are, one that stands alone
/// being at one. Whoever walks a query does so by recursion, and SQLite
/// nests its expressions the same way. Alternatives of alternatives count
/// once, so a long list of them is not deep. A capacity chosen by story 3.9.
pub const QUERY_DEPTH_MAX: usize = 8;

/// AD-15: the encoded metadata of one message, which its row and its op both
/// hold: what the message says about itself is what somebody else chose. A
/// capacity chosen by story 2.9: an ordinary message takes a small part of
/// it, and one with many recipients and files still fits whole.
pub const MESSAGE_METADATA_MAX_BYTES: usize = 16 * 1024;

/// The part of [`MESSAGE_METADATA_MAX_BYTES`] the addresses and the
/// identifiers of `In-Reply-To` may fill, so that a long list of recipients
/// leaves room for the parts. A capacity chosen by story 2.9.
pub const MESSAGE_ENVELOPE_MAX_BYTES: usize = 6 * 1024;

/// The longest text in the metadata of a message (a subject, the name of a
/// person or of a file), in bytes. Two subjects that are the same up to there
/// are the same for the choice of a thread. A capacity chosen by story 2.9: a
/// line of RFC 5322 fits.
pub const MESSAGE_METADATA_TEXT_MAX_BYTES: usize = 1024;

const _: () = assert!(
    // The subject and what is left of it without its prefixes, the
    // identifier, the preview, in characters of four bytes, and then as much
    // for the parts as for the envelope.
    2 * MESSAGE_METADATA_TEXT_MAX_BYTES
        + MIME_IDENTIFIER_MAX_BYTES
        + 4 * MIME_PREVIEW_MAX_CHARS
        + 2 * MESSAGE_ENVELOPE_MAX_BYTES
        <= MESSAGE_METADATA_MAX_BYTES,
    "the texts and the addresses of a message leave no room for its parts"
);

/// The messages one op of the Mailboxes copies, moves, removes or changes the
/// flags of. What is asked of more is several ops: in one batch when it must
/// be whole, as a COPY, whose writer then does nothing else meanwhile. A
/// capacity chosen by story 3.7, for what an op holds in memory and in the
/// log.
pub const MAIL_OP_MESSAGES_MAX: usize = 1_000;

/// The messages, or the UIDs that vanished, of a Mailbox that are read at
/// once. A page of UIDs takes no more than the command a session of IMAP reads
/// it for, whose room it has: 16 bytes each, their MODSEQs included.
pub const MAIL_PAGE_MESSAGES_MAX: usize = 500;

const _: () = assert!(MAIL_PAGE_MESSAGES_MAX * 16 <= IMAP_STRANGER_COMMAND_MAX_BYTES);

/// The rows of a slice: what a session holds of the messages or the Mailboxes
/// it tells its client about, where a page has [`MAIL_PAGE_MESSAGES_MAX`].
pub const MAIL_SLICE_ROWS_MAX: usize = 64;

/// The text the rows of a slice hold together, in bytes: no row follows the
/// one that reaches it. So few that the answers they make fit about one write.
pub const MAIL_SLICE_TEXT_BYTES: usize = 2 * KIB as usize;

/// The memory a slice may take: 64 bytes for each row beside its text, what
/// the allocator adds included, and the text of the longest one past
/// [`MAIL_SLICE_TEXT_BYTES`].
pub const MAIL_SLICE_BYTES: usize =
    MAIL_SLICE_ROWS_MAX * 64 + MAIL_SLICE_TEXT_BYTES + MESSAGE_KEYWORDS_MAX_BYTES;

const _: () = assert!(
    MAIL_SLICE_BYTES <= IMAP_STRANGER_COMMAND_MAX_BYTES
        && MAILBOX_NAME_MAX_BYTES <= MESSAGE_KEYWORDS_MAX_BYTES,
    "a slice takes more than the command it answers, whose room it has"
);

/// The messages looked at, from the first one of a Mailbox, for one that is
/// not read: past them a client is not told which is the first. Each costs a
/// search in an index.
pub const FIRST_UNSEEN_LOOKED_AT_MAX: usize = REFERENCE_LARGEST_MAILBOX_MESSAGES as usize;

/// The longest keyword, in bytes: the bound RFC 8621 (section 4.1.1) sets for
/// JMAP.
pub const KEYWORD_MAX_BYTES: usize = 255;

/// The keywords of one message together, in bytes. A client chooses them, and
/// an op holds those it changes for each of [`MAIL_OP_MESSAGES_MAX`] messages.
/// A capacity chosen by story 3.7: a hundred labels fit.
pub const MESSAGE_KEYWORDS_MAX_BYTES: usize = 2 * 1024;

/// The keywords of one message: each costs memory and a row whatever its
/// length, which the bound on their bytes leaves free. A capacity chosen by
/// story 3.7.
pub const MESSAGE_KEYWORDS_MAX: usize = 128;

const _: () = assert!(KEYWORD_MAX_BYTES <= MESSAGE_KEYWORDS_MAX_BYTES);

/// The longest name of a Mailbox with those of the ones above it, in bytes. A
/// capacity chosen by story 3.7.
pub const MAILBOX_NAME_MAX_BYTES: usize = 512;

/// The levels of the name of a Mailbox: creating one creates those above it.
/// A capacity chosen by story 3.7.
pub const MAILBOX_LEVELS_MAX: usize = 32;

/// The Mailboxes of one account: renaming one may rename nearly all of them
/// in one op. A capacity chosen by story 3.7.
pub const MAILBOXES_PER_ACCOUNT_MAX: usize = 2_000;

/// How long after a draft was added to Drafts the removal of another one there
/// takes it for the version before, which is destroyed and not moved to Trash
/// (AD-7). The owner confirmed it on 2026-12-23.
pub const SUPERSEDED_DRAFT_WINDOW: Duration = Duration::from_secs(60);

/// The longest line of a header the server adds to a message, in bytes: a
/// line of RFC 5322 (section 2.1.1).
pub const TRACE_LINE_MAX_BYTES: usize = 998;

/// The messages being delivered whose bytes are read, sealed and synced at
/// once. An initial value, not measured: it leaves most of the
/// [`STORE_BLOCKING_THREADS`] to the commits and to the readers.
pub const DELIVERIES_READ_AT_ONCE: usize = 4;

const _: () = assert!(2 * DELIVERIES_READ_AT_ONCE <= STORE_BLOCKING_THREADS);

/// The memory every message being delivered holds together: its bytes and
/// the metadata of its row until it is committed, and what reading it may
/// take ([`mime_read_memory_max_bytes`]) while it is read. A delivery
/// that does not fit waits; one that would not fit alone, of a message longer
/// than the default limit, runs without another large one. No line of
/// [`MEMORY_BUDGET`]: an idle server delivers nothing. A capacity chosen by
/// story 2.9, in two shares.
pub const DELIVERY_MEMORY_BYTES: u64 = 256 * MIB;

/// The share of [`DELIVERY_MEMORY_BYTES`] of the messages that need at most
/// [`DELIVERY_SMALL_NEED_MAX_BYTES`], as nearly all do. Large ones that wait
/// for one another never keep these waiting.
pub const DELIVERY_SMALL_MEMORY_BYTES: u64 = 80 * MIB;

/// The share of [`DELIVERY_MEMORY_BYTES`] of the other messages.
pub const DELIVERY_LARGE_MEMORY_BYTES: u64 = 176 * MIB;

/// Whether a message of `size` bytes takes its memory of
/// [`DELIVERY_LARGE_MEMORY_BYTES`].
pub const fn is_large_delivery(size: usize) -> bool {
    size.saturating_add(mime_read_memory_max_bytes(size)) as u64 > DELIVERY_SMALL_NEED_MAX_BYTES
}

/// The most memory a message may need, its bytes included, to be a small
/// one: so little that such messages can take every place at once.
pub const DELIVERY_SMALL_NEED_MAX_BYTES: u64 =
    DELIVERY_SMALL_MEMORY_BYTES / DELIVERIES_READ_AT_ONCE as u64;

/// The most memory a small message holds once it was read, for as long as it is
/// judged and stored: its bytes, what is known of it and room for what the spam
/// layers find. A test of the deliveries holds the messages that keep the most for
/// their size to it.
pub const DELIVERY_SMALL_KEPT_MAX_BYTES: u64 = 4 * MIB;

/// The part of [`DELIVERY_SMALL_MEMORY_BYTES`] the small messages the spam filter
/// judges may hold together, with what its layers borrow. They hold it for as
/// long as an answer takes to come, so the rest is left to what waits for
/// nobody: the messages a client appends and the searches. What the Content
/// origin needs to answer is kept too.
pub const DELIVERY_JUDGED_MEMORY_BYTES: u64 =
    DELIVERY_SMALL_MEMORY_BYTES - DELIVERY_SMALL_NEED_MAX_BYTES - CONTENT_KEPT_BYTES;

/// How many of the [`DELIVERIES_READ_AT_ONCE`] may be of large messages,
/// whose reading and writing last longest: the other places are left to the
/// small ones.
pub const DELIVERIES_LARGE_READ_AT_ONCE: usize = DELIVERIES_READ_AT_ONCE / 2;

const _: () = assert!(
    0 < DELIVERIES_LARGE_READ_AT_ONCE && DELIVERIES_LARGE_READ_AT_ONCE < DELIVERIES_READ_AT_ONCE
);

const _: () = assert!(
    DELIVERY_SMALL_MEMORY_BYTES + DELIVERY_LARGE_MEMORY_BYTES == DELIVERY_MEMORY_BYTES,
    "the shares are not the whole of the memory of the deliveries"
);

const _: () = assert!(
    (MESSAGE_SIZE_MAX_DEFAULT_BYTES + mime_read_memory_max_bytes(MESSAGE_SIZE_MAX_DEFAULT_BYTES))
        as u64
        <= DELIVERY_LARGE_MEMORY_BYTES,
    "the largest message does not fit in the share of the large ones"
);

const _: () = assert!(
    IDLE_ANON_MEMORY_CEILING_BYTES + DELIVERY_MEMORY_BYTES <= PEAK_MEMORY_CEILING_BYTES,
    "the deliveries take the server over the NFR-2 ceiling"
);

/// How many times one delivery writes its blob: a blob found stored already
/// may be collected before the op that names it commits, and the key a new
/// one was sealed under may retire. Each needs a collection or a retirement
/// to pass at that very moment, so a second time is rare already.
pub const DELIVERY_BLOB_WRITES_MAX: usize = 3;

/// The messages for several accounts whose body and record are written at
/// once; the others wait, without a thread. A capacity chosen by story 2.12,
/// not measured.
pub const INBOUND_ACCEPTED_AT_ONCE: usize = 4;

const _: () = assert!(
    2 * (DELIVERIES_READ_AT_ONCE + INBOUND_ACCEPTED_AT_ONCE + SUBMISSIONS_ACCEPTED_AT_ONCE)
        <= STORE_BLOCKING_THREADS,
    "the mail that is taken leaves too few threads to the commits and the readers"
);

/// How many of [`INBOUND_ACCEPTED_AT_ONCE`] may be of large messages, the
/// same ones as for [`DELIVERIES_LARGE_READ_AT_ONCE`]: the other turns are left
/// to the small ones.
pub const INBOUND_LARGE_ACCEPTED_AT_ONCE: usize = INBOUND_ACCEPTED_AT_ONCE / 2;

const _: () = assert!(
    0 < INBOUND_LARGE_ACCEPTED_AT_ONCE && INBOUND_LARGE_ACCEPTED_AT_ONCE < INBOUND_ACCEPTED_AT_ONCE
);

/// The memory reserved for each of the [`INBOUND_ACCEPTED_AT_ONCE`]: its
/// accounts, the op of its record and the encoding of that op, which has the
/// tag of a recipient for each account it leads to, and what SQLite holds of
/// it. It is a share of what they take together, for the store commits one at
/// a time and that one takes most of it. The largest there can be take some
/// 20 MB together, as the test of `delivery` that is alone in its process
/// measures. A message that waits for its turn has nothing of it yet.
pub const INBOUND_RECORDING_BYTES: u64 = 13 * MIB / 2;

/// [`INBOUND_RECORDING_BYTES`] of all the messages recorded at once. No line
/// of [`MEMORY_BUDGET`]: an idle server records nothing.
pub const INBOUND_RECORDINGS_BYTES: u64 = INBOUND_ACCEPTED_AT_ONCE as u64 * INBOUND_RECORDING_BYTES;

/// The submissions whose body and rows are written at once, in turns of their
/// own: a burst of mail that comes in holds none of them up. The others wait,
/// without a thread. A capacity chosen by story 5.2, not measured.
pub const SUBMISSIONS_ACCEPTED_AT_ONCE: usize = 2;

/// How many of them may be of large messages, as for
/// [`INBOUND_LARGE_ACCEPTED_AT_ONCE`].
pub const SUBMISSIONS_LARGE_ACCEPTED_AT_ONCE: usize = SUBMISSIONS_ACCEPTED_AT_ONCE / 2;

const _: () = assert!(
    0 < SUBMISSIONS_LARGE_ACCEPTED_AT_ONCE
        && SUBMISSIONS_LARGE_ACCEPTED_AT_ONCE < SUBMISSIONS_ACCEPTED_AT_ONCE
);

/// The memory reserved for each of the [`SUBMISSIONS_ACCEPTED_AT_ONCE`]: what
/// an inbound record takes ([`INBOUND_RECORDING_BYTES`]), for the local
/// recipients may lead to as many accounts, and the op of the message with
/// those accounts again. The test of `delivery` that is alone in its process
/// measures some 17 MB for the largest there can be, two at once, with the
/// directory of their accounts, which it cannot tell from them.
pub const SUBMISSION_RECORDING_BYTES: u64 = 9 * MIB;

/// [`SUBMISSION_RECORDING_BYTES`] of all the submissions recorded at once. No
/// line of [`MEMORY_BUDGET`]: an idle server records nothing.
pub const SUBMISSION_RECORDINGS_BYTES: u64 =
    SUBMISSIONS_ACCEPTED_AT_ONCE as u64 * SUBMISSION_RECORDING_BYTES;

/// The inbound records that may wait for an account before the server takes no
/// other message for several accounts, and tells whoever sends one to come
/// back later. A few more may be open: those accepted at the same moment, and
/// those a server that starts did not count yet.
///
/// A capacity chosen by story 2.12. The whole burst of NFR-2 fits, 3,000
/// messages, even if each of them is for several accounts. For four accounts
/// each, the fan-out has made the copies of all of them after 18 minutes at
/// the slowest that the test of that burst showed, 15 copies a second beside
/// the direct mail: about [`INBOUND_WAIT_ALERT`], so what is accepted last is
/// not late for the number of those before it.
pub const INBOUND_OPEN_RECORDS_MAX: u64 = 4 * 1024;

/// The inbound records whose copies are made at once, one copy at a time for
/// each: so many deliveries of the fan-out have or await a turn, however many
/// records there are, and a delivery that comes after them is next. A capacity
/// chosen by story 2.12, not measured.
pub const FAN_OUTS_AT_ONCE: usize = 2;

const _: () = assert!(
    FAN_OUTS_AT_ONCE > 1,
    "the records just accepted and those tried again need one each that prefers them"
);

/// The copies of inbound records made at once, those included that ran out of
/// [`FAN_OUT_COPY_TIME_MAX`] and are not over: they keep their place until
/// they end, and one place is left to direct mail. No two of them are for one
/// account, nor read one body. So an account or a body that hangs takes one
/// place, and three distinct ones at once stop the fan-out: that is a disk
/// that does not answer. The records are then left open at each try, and have
/// their alert after [`INBOUND_WAIT_ALERT`].
pub const FAN_OUT_COPIES_HELD_MAX: usize = DELIVERIES_READ_AT_ONCE - 1;

const _: () = assert!(
    FAN_OUTS_AT_ONCE <= FAN_OUT_COPIES_HELD_MAX,
    "the fan-outs wait for each other"
);

/// How many of [`FAN_OUT_COPIES_HELD_MAX`] may be of large messages: a place
/// is left to those that come directly.
pub const FAN_OUT_LARGE_COPIES_HELD_MAX: usize = DELIVERIES_LARGE_READ_AT_ONCE - 1;

const _: () = assert!(
    FAN_OUT_LARGE_COPIES_HELD_MAX > 0,
    "no large message for several accounts is ever delivered"
);

/// How long the fan-out waits for the copy of one account, once it has its
/// turn, before it goes on to the next one and comes back to this one later:
/// far more than the largest message takes on a slow disk. A value chosen by
/// story 2.12, not measured.
pub const FAN_OUT_COPY_TIME_MAX: Duration = Duration::from_secs(60);

/// The points from which a message is filed in Junk, on a server nobody
/// configured (FR-27).
pub const SPAM_JUNK_THRESHOLD_DEFAULT: i32 = 6;

/// The points from which a message is refused, on a server nobody configured
/// (FR-27).
pub const SPAM_REFUSAL_THRESHOLD_DEFAULT: i32 = 15;

/// The highest either threshold may be set to. The lowest is 1: a message of
/// which nothing is known scores zero.
pub const SPAM_THRESHOLD_MAX: i32 = 100;

const _: () = assert!(
    0 < SPAM_JUNK_THRESHOLD_DEFAULT
        && SPAM_JUNK_THRESHOLD_DEFAULT < SPAM_REFUSAL_THRESHOLD_DEFAULT
        && SPAM_REFUSAL_THRESHOLD_DEFAULT <= SPAM_THRESHOLD_MAX
);

/// The layers a spam filter may have, those of the server and of the accounts
/// together: a verdict names them all.
pub const SPAM_LAYERS_MAX: usize = 32;

/// The longest name of a spam layer, in bytes.
pub const SPAM_LAYER_NAME_MAX_BYTES: usize = 32;

/// How long one spam layer may take for one message, the wait for a thread not
/// included. Past it the message is judged without the layer. A value chosen by
/// story 4.1, not measured.
pub const SPAM_LAYER_TIME_MAX: Duration = Duration::from_secs(5);

/// How long all the layers may take for one message, and again for the copy of
/// one account.
pub const SPAM_EVALUATION_TIME_MAX: Duration = Duration::from_secs(10);

const _: () = assert!(SPAM_LAYER_TIME_MAX.as_secs() <= SPAM_EVALUATION_TIME_MAX.as_secs());

/// How long a copy waits to hear whether its account knows the author, when
/// only what the layers read depends on it: an account that is busy is no
/// reason to hold the mail of strangers. A value chosen by story 4.3, not
/// measured.
pub const SPAM_STANDING_TIME: Duration = Duration::from_millis(500);

const _: () = assert!(SPAM_STANDING_TIME.as_millis() < SPAM_LAYER_TIME_MAX.as_millis());

/// How long the copy of a recorded message is made again and again, from the
/// first time its account cannot say whether it knows an author who is proved:
/// then it goes to Junk, as its score has it. A value chosen by story 4.3, not measured.
pub const SPAM_STANDING_RECORD_WAIT_MAX: Duration = Duration::from_secs(5 * 60);

const _: () = assert!(
    SPAM_STANDING_RECORD_WAIT_MAX.as_secs() + FAN_OUT_RETRY_MAX.as_secs()
        <= INBOUND_WAIT_ALERT.as_secs(),
    "an alert comes for a record that waits for no more than that"
);

/// The same for a message that is delivered at once: since when the account
/// cannot say it. The server of the sender keeps the message meanwhile, and
/// most try again within the hour. A value chosen by story 4.3, not measured.
pub const SPAM_STANDING_SENDER_WAIT_MAX: Duration = Duration::from_secs(2 * 60 * 60);

/// After how long an account that could not say it, and was not found so again
/// since, has all of its time again. It is longer than a sender waits between
/// two tries, or each would count as the first one: one that waits longer has
/// its message filed when the account answers, or gives it up. A value chosen
/// by story 4.3, not measured.
pub const SPAM_STANDING_FORGOTTEN_AFTER: Duration = Duration::from_secs(150 * 60);

const _: () = assert!(
    SPAM_STANDING_SENDER_WAIT_MAX.as_secs() < SPAM_STANDING_FORGOTTEN_AFTER.as_secs(),
    "a message is never filed"
);

const _: () = assert!(
    4 * SPAM_EVALUATION_TIME_MAX.as_secs() <= SMTP_DELIVERY_TIMEOUT.as_secs(),
    "judging a message leaves too little of the time it has to be delivered"
);

const _: () = assert!(
    2 * SPAM_EVALUATION_TIME_MAX.as_secs() < FAN_OUT_COPY_TIME_MAX.as_secs(),
    "judging a copy leaves too little time to make it"
);

/// The threads of the store on which the spam layers read messages at once,
/// one for each layer. An initial value, not measured.
pub const SPAM_COMPUTE_AT_ONCE: usize = 2;

/// The threads beside them for the work that takes longer than
/// [`SPAM_SHORT_WORK_TIME`].
pub const SPAM_LONG_COMPUTE_AT_ONCE: usize = 1;

/// How long work of a spam layer that nobody waits for goes on before it counts as
/// work that never ends: the messages that wait for its thread are late until then, and
/// another thread takes its place from then on ([`SPAM_THREADS_LOST_MAX`]). A message
/// costs its layer some milliseconds once nobody waits for it, on a machine that has
/// nothing else to do.
pub const SPAM_HELD_AFTER: Duration = Duration::from_secs(30);

const _: () = assert!(
    SPAM_EVALUATION_TIME_MAX.as_secs() < SPAM_HELD_AFTER.as_secs(),
    "a message could be judged without a layer for one that came just before it"
);

/// The threads of the store that work of the spam layers which never ends may keep while
/// others take their place. It keeps a processor busy as well, and the memory it
/// borrowed. The next ones keep their place, and mail is late until the server starts
/// again ([`SPAM_RESTART_INTERVAL`]). Each takes [`THREAD_STACK_TOUCHED_BYTES`] of
/// [`PEAK_MEMORY_CEILING_BYTES`], which has no room for more.
pub const SPAM_THREADS_LOST_MAX: usize = 1;

/// How long the server lets pass between two times it stops for its service manager to
/// start it again, once no thread is left for a layer that mail may not go without. Who
/// sends what never ends has the server away for some seconds each time. An initial value.
pub const SPAM_RESTART_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// How long the alert of such a stop stays open after it.
pub const SPAM_RESTART_TOLD_FOR: Duration = Duration::from_secs(DAY_SECONDS);

const _: () = assert!(SPAM_RESTART_TOLD_FOR.as_secs() > SPAM_RESTART_INTERVAL.as_secs());

/// How often the code of a spam layer fails before the operator has an alert: a message
/// put off for it comes again, so one that always fails is told of at its second try.
pub const SPAM_PANICS_TOLD: u64 = 2;

/// How long that alert stays open after the last time. Failures further apart are not
/// counted together.
pub const SPAM_PANICS_TOLD_FOR: Duration = Duration::from_secs(DAY_SECONDS);

/// How often it is looked for work of a spam layer that never ends, or that failed.
pub const SPAM_HELD_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// The clients a lane of the spam filter knows the last turn of, and their networks.
/// Who is forgotten counts as one that had none.
pub const SPAM_TURNS_KEPT_MAX: usize = 4096;

/// How long the work of a spam layer on one message may keep that of the next
/// one waiting. Work that needs more stops then, and starts again where only its
/// like waits for it. An initial value, not measured.
pub const SPAM_SHORT_WORK_TIME: Duration = Duration::from_millis(100);

const _: () = assert!(10 * SPAM_SHORT_WORK_TIME.as_millis() < SPAM_LAYER_TIME_MAX.as_millis());

// The learner has no threads of its own here: it reads a message in one of the places of
// the deliveries, and work of it that never ends keeps that place with its thread.
const _: () = assert!(
    DELIVERIES_READ_AT_ONCE
        + INBOUND_ACCEPTED_AT_ONCE
        + SUBMISSIONS_ACCEPTED_AT_ONCE
        + SEARCHES_AT_ONCE
        + SPAM_COMPUTE_AT_ONCE
        + SPAM_LONG_COMPUTE_AT_ONCE
        + SPAM_THREADS_LOST_MAX
        < STORE_BLOCKING_THREADS,
    "the spam layers leave no thread to the commits"
);

/// How often each reputation service in use is asked again whether it answers
/// this host (FR-16). A test is a few queries, and a service that began to
/// refuse the host is not believed for longer than this.
pub const REPUTATION_TEST_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// [`REPUTATION_TEST_INTERVAL`] while a service gives no answer at all: a host
/// whose network comes up after the server, or is cut for a moment, has its
/// services back soon after.
pub const REPUTATION_TEST_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);

const _: () = assert!(
    DNS_CHECK_RETRY_INTERVAL.as_secs() < REPUTATION_TEST_RETRY_INTERVAL.as_secs()
        && REPUTATION_TEST_RETRY_INTERVAL.as_secs() < REPUTATION_TEST_INTERVAL.as_secs()
);

/// How long it is remembered that a service does not list what no list holds. It is
/// asked about that before an address is refused for it: a service that begins to
/// list everything refuses nobody after this time, and is out of use until a test
/// passes. An initial value.
pub const REPUTATION_CLEAN_REMEMBERED: Duration = Duration::from_secs(10);

/// The same when it gave no answer: long enough for all who waited for that one
/// question, and no longer, for one lost packet has a listed client taken.
pub const REPUTATION_CLEAN_SILENCE_REMEMBERED: Duration = Duration::from_secs(1);

const _: () =
    assert!(REPUTATION_CLEAN_REMEMBERED.as_secs() * 10 < REPUTATION_TEST_RETRY_INTERVAL.as_secs());

/// The clients asked about at once, of IPv4 and IPv6 together, in each reputation
/// service and in the DNS for their names: a slow list takes no turn of another. A session has one, and one
/// that finds no turn waits for it as long as the session lasts. An initial value:
/// the sessions of [`SMTP_CONNECTIONS_MAX`] that come at once have their answers in
/// eight times what the service takes for one.
pub const CLIENT_CHECKS_AT_ONCE: usize = 32;

const _: () = assert!(CLIENT_CHECKS_AT_ONCE * 8 == SMTP_CONNECTIONS_MAX);

/// How many of [`CLIENT_CHECKS_AT_ONCE`] the clients of one network may have for
/// their names, an IPv4 one of 24 bits or an IPv6 one of 48: whoever has the
/// network has its reverse zone, and can have it stay silent. An initial value.
pub const CLIENT_NAMES_PER_NETWORK: usize = 4;

const _: () = assert!(CLIENT_NAMES_PER_NETWORK * 8 <= CLIENT_CHECKS_AT_ONCE);

/// The memory the lookups about one client may hold while all of them are under
/// way: one in each service about its address, and those of its names.
/// `crates/smtp/tests/memory.rs` measures it: up to 224 KiB, by how the allocator
/// lays it out.
pub const CLIENT_CHECK_BYTES: u64 = 232 * KIB;

/// [`CLIENT_CHECK_BYTES`] of all the clients asked about at once, taken from
/// [`INBOUND_RECORDINGS_BYTES`] and [`MOKA_CACHES_BYTES`]. No line of
/// [`MEMORY_BUDGET`]: an idle server has none.
pub const CLIENT_CHECKS_BYTES: u64 = CLIENT_CHECKS_AT_ONCE as u64 * CLIENT_CHECK_BYTES;

/// The lookups made at once in one reputation service about one kind of thing of
/// messages.
/// Each service and each kind has turns of its own, so neither a service that is
/// slow nor what a message is made of takes those of another. An initial value,
/// not measured.
pub const REPUTATION_LOOKUPS_AT_ONCE: usize = 16;

/// How many of [`REPUTATION_LOOKUPS_AT_ONCE`] one question about a message may have: whoever
/// writes one chooses how many domains and files it has.
pub const REPUTATION_LOOKUPS_PER_MESSAGE: usize = 4;

const _: () = assert!(REPUTATION_LOOKUPS_PER_MESSAGE < REPUTATION_LOOKUPS_AT_ONCE);

/// The domains, or the files, of one message a reputation service is asked
/// about. The others are said not to have been. An initial value, not measured.
pub const REPUTATION_ASKED_PER_MESSAGE_MAX: usize = 16;

/// How long a lookup about a message waits for its turn in a reputation service.
/// Past it the service is not asked.
pub const REPUTATION_TURN_WAIT_MAX: Duration = Duration::from_millis(1500);

/// How long one lookup in a reputation service may take once it has its turn. A
/// value chosen by story 4.4, not measured: far more than an answer takes, and
/// far less than [`DNS_LOOKUP_DEADLINE`].
pub const REPUTATION_LOOKUP_TIME_MAX: Duration = Duration::from_secs(3);

const _: () = assert!(
    REPUTATION_TURN_WAIT_MAX.as_millis() + REPUTATION_LOOKUP_TIME_MAX.as_millis()
        < SPAM_LAYER_TIME_MAX.as_millis(),
    "one slow service would cost a spam layer the answers of all the others"
);

/// The answers in a row a list that refuses clients may owe when a recipient had
/// waited [`SMTP_LISTING_WAIT_MAX`] for each. Past it no recipient waits for the
/// list, until it gives one within that time: it is asked about every client all
/// the same. An initial value.
pub const REPUTATION_LATE_ANSWERS_MAX: u32 = 3;

const _: () = assert!(
    SMTP_LISTING_WAIT_MAX.as_millis() < REPUTATION_LOOKUP_TIME_MAX.as_millis(),
    "an answer that comes too late for a recipient is lost for the message too"
);

/// The reverse names of a client that are looked at, in their order: a host has
/// one, and whoever holds the address could give any number.
pub const CLIENT_NAMES_MAX: usize = 4;

/// How long the reverse names of a client and their addresses may take together.
/// Whoever holds the address holds its reverse zone.
pub const CLIENT_NAMES_TIME_MAX: Duration = Duration::from_secs(3);

/// How long the names that come before one that leads back may still take: the
/// first of them stands for the client, the same at each of its tries. A silent one
/// holds nobody for longer.
pub const CLIENT_NAMES_BEFORE_WAIT: Duration = Duration::from_millis(500);

/// How long the layer that judges the client and the envelope waits for the
/// answers about them. What has none by then is not known, and the rest counts.
pub const CONNECTION_TIME_MAX: Duration = Duration::from_secs(4);

const _: () = assert!(
    CLIENT_NAMES_TIME_MAX.as_millis() < CONNECTION_TIME_MAX.as_millis()
        && CONNECTION_TIME_MAX.as_millis() < SPAM_LAYER_TIME_MAX.as_millis(),
    "a slow nameserver has the client judged without what is known of it"
);

/// How long a sender the greylist has wait must have waited: less than the five
/// minutes after which Postfix first tries again, or a second of difference
/// would cost a whole round.
pub const GREYLIST_WAIT: Duration = Duration::from_secs(4 * 60);

/// How long an attempt that had to wait is remembered from the first time. The
/// servers that try again do so for a day at least.
pub const GREYLIST_ATTEMPT_RETENTION: Duration = Duration::from_secs(2 * DAY_SECONDS);

/// How long a client that came back is not asked to wait again, from its last
/// message.
pub const GREYLIST_CLIENT_RETENTION: Duration = Duration::from_secs(30 * DAY_SECONDS);

/// The least time between two notes that such a client sent a message.
pub const GREYLIST_SEEN_INTERVAL: Duration = Duration::from_secs(DAY_SECONDS);

const _: () = assert!(
    GREYLIST_WAIT.as_secs() < GREYLIST_ATTEMPT_RETENTION.as_secs()
        && GREYLIST_ATTEMPT_RETENTION.as_secs() < GREYLIST_CLIENT_RETENTION.as_secs()
        && GREYLIST_SEEN_INTERVAL.as_secs() < GREYLIST_CLIENT_RETENTION.as_secs()
);

/// The attempts that are remembered at once, in equal parts. When a part is full,
/// a sender that would be put in it does not have to wait. An initial value, some megabytes on the disk.
pub const GREYLIST_ATTEMPTS_MAX: u32 = 50_000;

/// The attempts written past [`GREYLIST_ATTEMPTS_MAX`], at most: those of the
/// senders told to come back in the second before the others were in the table.
pub const GREYLIST_ATTEMPTS_SPARE: u32 = 5_000;

/// The attempts of [`GREYLIST_ATTEMPTS_MAX`] the clients of one network may
/// have, an IPv4 one of 24 bits or an IPv6 one of 48. Past it a sender of the
/// network does not have to wait, once the oldest of them is [`GREYLIST_WAIT`] old:
/// those that wait are never forgotten for it. As many again are written of the
/// messages that come before.
pub const GREYLIST_ATTEMPTS_PER_NETWORK_MAX: u32 = 100;

/// The clients that came back that are remembered at once, in equal parts. Past
/// its share a part forgets the one seen longest ago.
pub const GREYLIST_CLIENTS_MAX: u32 = 50_000;

/// The recipients of one message that are attempts of their own. The first one
/// that waited has the message taken for all.
pub const GREYLIST_RECIPIENTS_MAX: usize = 8;

/// How long the answer to a sender waits until what the greylist remembers of its
/// message is with the rows to write. The sender may have to wait once more after
/// it.
pub const GREYLIST_NOTE_TIME_MAX: Duration = Duration::from_secs(5);

/// The rows of the greylist one prune deletes at most.
pub const GREYLIST_ROWS_PER_PRUNE: u32 = 10_000;

const _: () = assert!(
    GREYLIST_RECIPIENTS_MAX < GREYLIST_ATTEMPTS_PER_NETWORK_MAX as usize
        && 10 * GREYLIST_ATTEMPTS_PER_NETWORK_MAX < GREYLIST_ATTEMPTS_MAX,
    "one message fills the share of its network, or a few networks the table"
);

/// The bytes of the texts of one message, as transferred, that are read for the
/// spam layers, all parts together: those a reader sees first. Gmail cuts a page
/// at 102 kilobytes. What follows is told as not read. A value chosen by story
/// 4.7: ten times what Gmail shows, and half of what a page may have.
pub const SPAM_TEXT_SOURCE_MAX_BYTES: usize = 1024 * 1024;

/// The bytes of the pages of one message, once decoded, in which those that are
/// read are looked for: comments, scripts and long style sheets are passed over.
/// A value chosen by story 4.7: a few milliseconds of work.
pub const SPAM_TEXT_PASSED_MAX_BYTES: usize = 8 * SPAM_TEXT_SOURCE_MAX_BYTES;

/// How little of those texts is still read while there is not the memory for
/// more.
pub const SPAM_TEXT_SOURCE_MIN_BYTES: usize = 16 * 1024;

/// The most memory it takes to read `source` bytes of those texts, what is kept
/// of them included. `sh scripts/check.sh cost` holds the code to it.
pub const fn spam_text_memory_bytes(source: usize) -> usize {
    let first = if source < SPAM_TEXT_FIRST_BYTES {
        source
    } else {
        SPAM_TEXT_FIRST_BYTES
    };
    let by_size =
        SPAM_TEXT_MEMORY_PER_FIRST_BYTE * first + SPAM_TEXT_MEMORY_PER_BYTE * (source - first);
    SPAM_CONTENT_MAX_BYTES
        + if by_size < SPAM_TEXT_MEMORY_MAX_BYTES {
            by_size
        } else {
            SPAM_TEXT_MEMORY_MAX_BYTES
        }
}

/// See [`spam_text_memory_bytes`]. These four are chosen by story 4.7 from what
/// it measured: a few kilobytes are enough for [`HTML_NODES_MAX`] elements, since
/// each paragraph opens again what was open. Style sheets take the most beyond
/// that, until the limits on their rules end it.
const SPAM_TEXT_FIRST_BYTES: usize = 4 * 1024;

/// See [`spam_text_memory_bytes`].
const SPAM_TEXT_MEMORY_PER_FIRST_BYTE: usize = 1792;

/// See [`spam_text_memory_bytes`].
const SPAM_TEXT_MEMORY_PER_BYTE: usize = 160;

/// See [`spam_text_memory_bytes`].
const SPAM_TEXT_MEMORY_MAX_BYTES: usize = 28 * 1024 * 1024;

// Beside a small message whose page takes the most, all it holds itself counted,
// any other small message has the memory to be read. A large one holds its own in
// DELIVERY_LARGE_MEMORY_BYTES, so its page leaves more. A second such page at the
// same time is read as far as there is memory, and the third message waits until
// one of them is read, which the time of a layer bounds.
const _: () = assert!(
    DELIVERY_SMALL_KEPT_MAX_BYTES
        + spam_text_memory_bytes(SPAM_TEXT_SOURCE_MAX_BYTES) as u64
        + DELIVERY_SMALL_NEED_MAX_BYTES
        <= DELIVERY_JUDGED_MEMORY_BYTES,
    "the largest page leaves no memory to judge another small message"
);

/// The shown text kept of one message for its spam layers, in bytes.
pub const SPAM_SHOWN_TEXT_MAX_BYTES: usize = 64 * 1024;

/// The links kept of one message for its spam layers, those most seen first,
/// and as many pictures, the largest first. The others are counted.
pub const SPAM_LINKS_MAX: usize = 256;

/// The start kept of the address of one link, in bytes. Its host is kept apart.
pub const SPAM_LINK_ADDRESS_MAX_BYTES: usize = 2 * 1024;

/// The redirectors that are followed one in the other, by reading the address of
/// a link: nothing is fetched. A value chosen by story 4.7: a filter that rewrites
/// links and a click counter make two, and nobody needs more than four.
pub const SPAM_LINK_UNWRAPPING_MAX: usize = 5;

/// The start kept of the text of one link, in bytes.
pub const SPAM_LINK_TEXT_MAX_BYTES: usize = 256;

/// The addresses, hosts and texts of those links and pictures, together.
pub const SPAM_LINKS_MAX_BYTES: usize = 256 * 1024;

/// The most memory taken by what is kept of the texts of one message for as long
/// as it is judged.
pub const SPAM_CONTENT_MAX_BYTES: usize =
    2 * SPAM_SHOWN_TEXT_MAX_BYTES + SPAM_LINKS_MAX_BYTES + SPAM_LINKS_MAX * 512;

/// The tokens the statistics of the spam filter take of one message. A value
/// chosen by story 4.11: a message of three hundred words has fewer.
pub const SPAM_TOKENS_PER_MESSAGE_MAX: usize = 1_000;

/// Those of its words that come from its start when it has more than there is
/// room for. The others are drawn from the rest of it.
pub const SPAM_TOKENS_FROM_THE_START: usize = 500;

/// The domains of its links that are tokens, those the reader sees most first.
pub const SPAM_TOKENS_OF_LINKS_MAX: usize = 200;

/// The tokens of how it is made.
pub const SPAM_TOKENS_OF_STRUCTURE_MAX: usize = 100;

/// The tokens of its header, those of its author included.
pub const SPAM_TOKENS_OF_HEADER_MAX: usize = 16;

const _: () = assert!(
    SPAM_TOKENS_FROM_THE_START
        + SPAM_TOKENS_OF_LINKS_MAX
        + SPAM_TOKENS_OF_STRUCTURE_MAX
        + SPAM_TOKENS_OF_HEADER_MAX
        < SPAM_TOKENS_PER_MESSAGE_MAX,
    "whoever writes a message leaves no room for its words"
);

/// The words that are taken together: each one with those that follow it, up to
/// this many in all.
pub const SPAM_TOKEN_WINDOW: usize = 3;

/// The words read of a message. As many as its shown text can have between spaces, so
/// this cuts only one whose characters stand for several each.
pub const SPAM_WORDS_READ_MAX: usize = SPAM_SHOWN_TEXT_MAX_BYTES / 3;

/// The longest word that is a token as it is, in characters.
pub const SPAM_WORD_MAX_CHARACTERS: usize = 32;

/// The start kept of a name or a field of the header that is a token, in bytes.
pub const SPAM_TOKEN_TEXT_MAX_BYTES: usize = 256;

/// The tokens the statistics decide by: those that say the most.
pub const SPAM_TOKENS_COUNTED_MAX: usize = 150;

/// How few tokens that say something are too few to decide.
pub const SPAM_TOKENS_COUNTED_MIN: usize = 5;

/// The examples of spam an account keeps, and as many of wanted mail: the latest
/// ones. A value chosen by story 4.11, with [`SPAM_TOKENS_PER_MESSAGE_MAX`]: they
/// bound what the statistics of an account take, however long it learns.
pub const SPAM_EXAMPLES_PER_LABEL_MAX: usize = 1_000;

/// What one example takes in the log of its database: five bytes for each token,
/// and the hashes of its pictures.
pub const SPAM_EXAMPLE_MAX_BYTES: usize = 7 * KIB as usize;

const _: () = assert!(
    5 * SPAM_TOKENS_PER_MESSAGE_MAX + SPAM_PICTURE_HASHES_MAX * SPAM_PICTURE_HASH_MAX_BYTES
        < SPAM_EXAMPLE_MAX_BYTES
);

/// The examples learned or forgotten in one batch: a few megabytes of the log of
/// the database, for which the other changes of the account wait.
pub const SPAM_EXAMPLES_PER_BATCH: usize = 50;

/// The words of a message a verdict names, those that weighed most.
pub const SPAM_WORDS_NAMED_MAX: usize = 5;

/// The examples of each kind from which an account needs no statistics but its
/// own (FR-31).
pub const SPAM_EXAMPLES_ENOUGH: u32 = 200;

/// The examples of each kind from which what an account learned has all its
/// weight against a message.
pub const SPAM_EXAMPLES_SURE: u32 = 400;

const _: () = assert!(
    SPAM_EXAMPLES_ENOUGH < SPAM_EXAMPLES_SURE
        && (SPAM_EXAMPLES_SURE as usize) < SPAM_EXAMPLES_PER_LABEL_MAX
);

/// The examples of spam that must have the words a message is told by before what
/// they say has all its weight: one or two may be a mistake, or the forged copy of a
/// letter the account wants.
pub const SPAM_EXAMPLES_SEVERAL: u32 = 6;

/// The examples of a label that are kept because they are the latest, whatever told
/// their label: as many as an account needs to stand on what is recent alone. They
/// are a fifth, so what the User said long ago is still most of it.
pub const SPAM_EXAMPLES_RECENT: usize = SPAM_EXAMPLES_ENOUGH as usize;

/// How long an example is worth more than a later one of a weaker source. It is a year
/// and a month, so that mail that comes once a year finds that of the last time.
pub const SPAM_EXAMPLES_OLD_AFTER: Duration = Duration::from_secs(395 * DAY_SECONDS);

const _: () = assert!(
    SPAM_EXAMPLES_RECENT < SPAM_EXAMPLES_PER_LABEL_MAX / 2
        && SPAM_EXAMPLES_SEVERAL < SPAM_EXAMPLES_ENOUGH
);

/// The messages whose tokens are kept in memory, for the copies of the other
/// accounts they are for.
pub const SPAM_TOKENS_KEPT_MESSAGES: usize = 4;

/// The accounts that must have a token, and examples of a label, before the
/// server tells the others: fewer could tell whose they are. Whoever has all of them
/// but one can ask about that one, and one person often has two or three.
pub const SPAM_SERVER_ACCOUNTS_MIN: usize = 5;

/// The accounts the statistics of the server are made of, drawn anew each day.
pub const SPAM_SERVER_ACCOUNTS_MAX: usize = 100;

/// The examples of a label an account has to have to count for that label.
pub const SPAM_SERVER_EXAMPLES_MIN: u32 = 20;

/// The examples of an account a token has to be in.
pub const SPAM_SERVER_TOKEN_EXAMPLES_MIN: u32 = 3;

/// The tokens the statistics of the server have, those that tell the most.
pub const SPAM_SERVER_TOKENS_MAX: usize = 500_000;

/// The parts of the tokens the statistics of the server are made in, one after the
/// other: the memory it takes and the time `global.db` waits are those of one.
pub const SPAM_SERVER_PARTS: usize = 256;

/// How often the statistics of the server are made again.
pub const SPAM_SERVER_REFRESH_INTERVAL: Duration = Duration::from_secs(DAY_SECONDS);

/// How long after a start they are first made again: a server that starts again and
/// again has other things to do.
pub const SPAM_SERVER_REFRESH_DELAY: Duration = Duration::from_secs(10 * 60);

/// What the learner of the spam filter reads of the log of an account at once: so
/// many bytes, and [`SPAM_LEARNER_PAGE_ENTRIES`] ops. The other accounts have their
/// turn in between.
pub const SPAM_LEARNER_PAGE_BYTES: usize = MIB as usize;

/// See [`SPAM_LEARNER_PAGE_BYTES`].
pub const SPAM_LEARNER_PAGE_ENTRIES: usize = 1_000;

/// So many messages end a page too, with the op that brings them: an op may move many.
pub const SPAM_LEARNER_PAGE_MESSAGES: usize = 1_000;

/// How long nobody moves a message in an account before the learner reads what was
/// moved: whoever moves one by mistake has the time to take it back.
pub const SPAM_LEARNER_QUIET: Duration = Duration::from_secs(5);

/// How long it waits at most, when messages are moved without a pause.
pub const SPAM_LEARNER_WAIT_MAX: Duration = Duration::from_secs(60);

/// How long after a start the learner first goes through every account, and how long
/// it leaves one it could not read.
pub const SPAM_LEARNER_DELAY: Duration = Duration::from_secs(5 * 60);

/// How long the learner waits for memory the deliveries need, before it asks again,
/// and how often it asks before it leaves the account for later.
pub const SPAM_LEARNER_MEMORY_WAIT: Duration = Duration::from_millis(500);

/// See [`SPAM_LEARNER_MEMORY_WAIT`].
pub const SPAM_LEARNER_MEMORY_TRIES: usize = 120;

/// How long the learner reads one message, the wait for a thread not included. Past it
/// the message teaches nothing. No sender waits for this, and a message costs some
/// milliseconds. An initial value, not measured.
pub const SPAM_LEARNER_READ_TIME: Duration = Duration::from_secs(20);

/// The messages the learner remembers that it could not read. Each is 16 bytes and some,
/// and one that is forgotten costs a thread more at worst.
pub const SPAM_UNREADABLE_KEPT_MAX: usize = 1_024;

/// How old something may be that the learner did not read of an account it cannot read,
/// before that is an alert. It reads every account once a day.
pub const SPAM_LEARNER_BEHIND_ALERT: Duration = Duration::from_secs(DAY_SECONDS);

/// The examples written for an account in one day by its moves: one that is taken back
/// and moved again is written again, with all its tokens in the log. An initial value,
/// not measured: it is for whoever moves the same messages all day.
pub const SPAM_LEARNED_ANEW_PER_DAY_MAX: usize = 4 * SPAM_MOVED_EXAMPLES_PER_DAY;

/// The messages of one label moved in one day that an account learns from, the
/// latest ones: half of what it keeps, so that one mistake never replaces all of it.
pub const SPAM_MOVED_EXAMPLES_PER_DAY: usize = 500;

const _: () = assert!(2 * SPAM_MOVED_EXAMPLES_PER_DAY <= SPAM_EXAMPLES_PER_LABEL_MAX);

/// The days after which a message that was answered, flagged or filed is wanted.
pub const SPAM_KEPT_AFTER_DAYS: i64 = 7;

/// The days after which one that was read and kept is, and after which spam the
/// filter was sure of and nobody took out of Junk is.
pub const SPAM_LEFT_AFTER_DAYS: i64 = 30;

/// How many days more the first pass over an account goes back.
pub const SPAM_FIRST_PASS_DAYS: i64 = 30;

/// How many days a later one goes back at most: a server may have been off for months,
/// or its clock years behind.
pub const SPAM_PASS_DAYS_MAX: i64 = 400;

/// The messages the User kept that an account learns from each day, and as many of
/// the spam the filter was sure of.
pub const SPAM_ALONE_EXAMPLES_PER_DAY: usize = 20;

const _: () = assert!(2 * SPAM_ALONE_EXAMPLES_PER_DAY <= SPAM_EXAMPLES_PER_BATCH);

/// The examples of each of these two kinds that an account keeps.
pub const SPAM_ALONE_EXAMPLES_MAX: usize = SPAM_EXAMPLES_SURE as usize;

/// Those among them of mail that was read and nothing else.
pub const SPAM_READ_EXAMPLES_MAX: usize = SPAM_ALONE_EXAMPLES_MAX / 2;

/// The examples of a label with one author past which no other comes from what
/// nobody said: one that writes often would be all an account learns.
pub const SPAM_SAME_AUTHOR_EXAMPLES_MAX: u32 = 10;

/// The same for the domain of the author of mail the User kept.
pub const SPAM_SAME_DOMAIN_EXAMPLES_MAX: u32 = 40;

/// How long after they last moved a message to Junk or out of it what a User reads
/// and leaves where it is is wanted. Whoever never sorts says nothing by reading.
pub const SPAM_SORTED_WITHIN: Duration = Duration::from_secs(180 * DAY_SECONDS);

/// The points of the other layers from which spam is learned though nobody said it
/// is.
pub const SPAM_OBVIOUS_POINTS_MIN: i32 = 10;

const _: () = assert!(SPAM_JUNK_THRESHOLD_DEFAULT < SPAM_OBVIOUS_POINTS_MIN);

/// The messages of an account that say what it thinks of their senders.
pub const SPAM_VOTES_PER_ACCOUNT_MAX: usize = 2_000;

/// Those among them, the latest, that say something of their text: so an account that
/// moves texts to Junk alone has a quarter of the places at most.
pub const SPAM_TEXT_VOTES_PER_ACCOUNT_MAX: usize = SPAM_VOTED_TEXTS_MAX / 4;

const _: () = assert!(SPAM_TEXT_VOTES_PER_ACCOUNT_MAX < SPAM_VOTES_PER_ACCOUNT_MAX);

/// Those of one address among them.
pub const SPAM_VOTES_PER_SENDER_MAX: usize = 20;

/// How long they do.
pub const SPAM_VOTES_RETENTION: Duration = Duration::from_secs(180 * DAY_SECONDS);

/// The votes one op records or takes back.
pub const SPAM_VOTES_PER_OP: usize = 500;

/// How long an account has the mistakes of the filter, from the end of the week the
/// message came in: a year and a month, so that a season is seen beside the same one
/// before (NFR-23).
pub const SPAM_METRIC_RETENTION: Duration = Duration::from_secs(400 * DAY_SECONDS);

/// The mistakes one op records or takes back.
pub const SPAM_MISTAKES_PER_OP: usize = 500;

/// The weeks one question about the mistakes is for: as many as there can be.
pub const SPAM_METRIC_WEEKS_MAX: u32 =
    (SPAM_METRIC_RETENTION.as_secs() / (7 * DAY_SECONDS)) as u32 + 2;

/// Those the answer has when nobody says which, the one under way among them.
pub const SPAM_METRIC_WEEKS: u32 = 8;

/// The accounts in one page of the answer. A page fits in [`ADMIN_REPLY_MAX_BYTES`]
/// whatever the addresses and the figures, which the crate `admin` checks.
pub const SPAM_METRIC_ACCOUNTS_PER_PAGE: usize = 50;

/// The messages the filter was wrong about that are shown at once, the latest first.
pub const SPAM_MISTAKES_SHOWN_MAX: usize = 100;

/// Who moves a message to Junk within this of its reception may be the filter of a mail
/// client: a person reads it first.
pub const SPAM_MOVED_SOON: Duration = Duration::from_secs(30);

/// How many messages have to be moved so soon, and half of all that were missed at
/// least, before that is said.
pub const SPAM_MOVED_SOON_MIN: u64 = 5;

/// The other accounts that must be against a sender before the copy of one is told,
/// on a server of a person and on that of an organization: one of those has others
/// that nobody there chose.
pub const SPAM_VOTERS_MIN_PERSONAL: usize = 1;

/// See [`SPAM_VOTERS_MIN_PERSONAL`].
pub const SPAM_VOTERS_MIN_ORGANIZATION: usize = 2;

/// The signals kept of one spam layer for one message. The points of the
/// others count all the same.
pub const SPAM_SIGNALS_PER_LAYER_MAX: usize = 32;

/// The longest name of a signal, in bytes.
pub const SPAM_SIGNAL_NAME_MAX_BYTES: usize = 64;

/// The longest text that explains a signal, in bytes.
pub const SPAM_SIGNAL_DETAIL_MAX_BYTES: usize = 256;

/// The most memory what the layers found in one message takes. It is counted in
/// [`DELIVERY_MEMORY_BYTES`] before they are asked.
pub const SPAM_FINDINGS_BYTES: usize = SPAM_LAYERS_MAX
    * SPAM_SIGNALS_PER_LAYER_MAX
    * (SPAM_LAYER_NAME_MAX_BYTES + SPAM_SIGNAL_NAME_MAX_BYTES + SPAM_SIGNAL_DETAIL_MAX_BYTES + 128)
    + (SPAM_LINK_DOMAINS_MAX_BYTES + SPAM_TOKENS_MAX_BYTES) * SPAM_FACT_GROWTH
    + SPAM_PICTURE_HASHES_MAX * 2 * SPAM_PICTURE_HASH_MAX_BYTES
    + SPAM_PICTURE_KINDS_MAX * 2 * 8
    + SPAM_NOT_LOOKED_AT_MAX * 2
    // The header of the results, and the results: each takes more memory than
    // text, but not that much.
    + 16 * AUTHENTICATION_HEADER_MAX_BYTES;

/// The hashes of pictures the spam layers tell each other of one message. Each
/// has [`SPAM_PICTURE_HASH_MAX_BYTES`] at most.
pub const SPAM_PICTURE_HASHES_MAX: usize = 32;

/// See [`SPAM_PICTURE_HASHES_MAX`].
pub const SPAM_PICTURE_HASH_MAX_BYTES: usize = 65;

/// The kinds of pictures without a hash the spam layers tell each other of, each
/// with how many of them one message has.
pub const SPAM_PICTURE_KINDS_MAX: usize = 16;

/// The causes for which not all of a message was looked at the spam layers tell
/// each other of.
pub const SPAM_NOT_LOOKED_AT_MAX: usize = 8;

/// The warnings the spam layers have for the reader of a message.
pub const SPAM_WARNINGS_MAX: usize = 16;

/// The registered domains of the links of a message that are compared with those the
/// account and the server trust.
pub const SPAM_LINK_DOMAINS_COMPARED_MAX: usize = 32;

/// The names that stand whole in these domains and are compared as well, for all of them
/// together.
pub const SPAM_LINK_NAMES_COMPARED_MAX: usize = 4 * SPAM_LINK_DOMAINS_COMPARED_MAX;

/// The authors of a message with several that are compared with those the account knows.
pub const SPAM_AUTHORS_COMPARED_MAX: usize = 8;

/// How long somebody is known before a name and a domain that look like theirs are an
/// imitation. Before that nobody can tell who imitates whom: the User may have answered the
/// wrong one. An initial value.
pub const SPAM_CORRESPONDENT_ESTABLISHED_AFTER: Duration = Duration::from_secs(90 * DAY_SECONDS);

/// The domains of links the spam layers tell each other of one message,
/// together, in bytes of a record.
pub const SPAM_LINK_DOMAINS_MAX_BYTES: usize = 2 * 1024;

/// The tokens the spam layers tell each other of one message, together, in bytes
/// of a record.
pub const SPAM_TOKENS_MAX_BYTES: usize = 1024;

/// The fuzzy hash of the text of a message, in bytes.
pub const SPAM_TEXT_HASH_BYTES: usize = 35;

/// The shortest text that has a fuzzy hash, in bytes and once it is brought to
/// its plain form: two short ones look alike whatever they say.
pub const SPAM_TEXT_HASHED_MIN_BYTES: usize = 512;

/// How far two texts may be from each other, by their fuzzy hashes, to be taken
/// for the same one. Set by the newsletters `spam` has in its tests.
pub const SPAM_TEXT_DISTANCE_MAX: u32 = 30;

/// The texts the Operator has on the local list at most. One more takes the place of
/// the oldest.
pub const SPAM_TEXTS_MAX: u32 = 4096;

/// Those the accounts have on it by their votes, beside them: the latest. Whether as
/// many of the latest texts they called spam are to be on it is asked each time.
pub const SPAM_VOTED_TEXTS_MAX: usize = 1024;

/// The messages near a text the accounts must have called spam before it is on the
/// list.
pub const SPAM_VOTED_TEXT_MESSAGES_MIN: usize = 2;

/// The domains their authors must be of: the newsletter of one sender is no text that
/// comes from everywhere.
pub const SPAM_VOTED_TEXT_DOMAINS_MIN: usize = 2;

/// How long a text is on the list after it was last added.
pub const SPAM_TEXT_RETENTION: Duration = Duration::from_secs(90 * DAY_SECONDS);

/// The most a record has of the facts of one message. They are never cut there,
/// for a later layer decides on them: what goes past it is left out before
/// anybody reads it.
pub const SPAM_FACTS_MAX_BYTES: usize = SPAM_PICTURE_HASHES_MAX * (SPAM_PICTURE_HASH_MAX_BYTES + 1)
    + SPAM_LINK_DOMAINS_MAX_BYTES
    + SPAM_TOKENS_MAX_BYTES
    // Each kind, and how many.
    + SPAM_PICTURE_KINDS_MAX * (1 + 5)
    + SPAM_NOT_LOOKED_AT_MAX
    // Whether there is one, and its length.
    + 1 + 1 + SPAM_TEXT_HASH_BYTES
    + SPAM_WARNINGS_MAX
    // Whether two domains look alike, and each with its length.
    + 1 + 2 * (2 + DOMAIN_NAME_MAX_BYTES)
    // The lengths of the lists, and how many were left out.
    + 6 * 2
    + 5;

/// How many times its bytes in a record a text among the facts takes in memory:
/// a token of one character has its own allocation.
const SPAM_FACT_GROWTH: usize = 20;

/// The most points one signal has, for or against a message.
pub const SPAM_SIGNAL_POINTS_MAX: i32 = 1_000;

/// The longest verdict beside a message, in bytes. The texts that explain the
/// signals are cut first, then the signals that tell the least are left out. The
/// facts are whole.
pub const SPAM_RECORD_MAX_BYTES: usize = 8 * 1024 + SPAM_FACTS_MAX_BYTES;

/// The longest findings beside the envelope of a message that waits for its
/// accounts, in bytes: as much as in a verdict.
pub const SPAM_FINDINGS_RECORD_MAX_BYTES: usize = SPAM_RECORD_MAX_BYTES;

const _: () = assert!(
    // The name of the cause a layer was not evaluated for is a short word.
    SPAM_LAYERS_MAX * (SPAM_LAYER_NAME_MAX_BYTES + 16)
        <= (SPAM_RECORD_MAX_BYTES - SPAM_FACTS_MAX_BYTES) / 4,
    "the names of the layers leave too little room for what they found"
);

const _: () = assert!(
    2 * AUTHENTICATION_HEADER_MAX_BYTES <= (SPAM_RECORD_MAX_BYTES - SPAM_FACTS_MAX_BYTES) / 2,
    "who sent a message leaves too little room for what the layers found"
);

/// The messages with one Message-ID whose verdicts are shown at once, the
/// latest first: an identifier is chosen by whoever writes the message.
pub const VERDICTS_SHOWN_MAX: usize = 5;

/// The Mailboxes such a message is said to be in. The others are counted.
pub const VERDICT_PLACES_SHOWN_MAX: usize = 20;

/// The refusals of the spam filter an hour has rows for, with their details
/// (FR-27). Past them a row for each reason counts the others.
pub const REJECTIONS_PER_HOUR: u32 = 500;

/// The part of [`REJECTIONS_PER_HOUR`] the clients of one network may take, so
/// that a flood does not hide the refusal another sender suffers. The rows of
/// the log are what is counted, so [`REJECTIONS_PER_HOUR`] also bounds the
/// networks that are told apart.
pub const REJECTIONS_PER_NETWORK_PER_HOUR: u32 = 20;

const _: () = assert!(10 * REJECTIONS_PER_NETWORK_PER_HOUR <= REJECTIONS_PER_HOUR);

/// The longest details of one refusal, in bytes. A server under attack for the
/// whole of [`REJECTION_LOG_RETENTION`] keeps less than 768 MiB of them.
pub const REJECTION_DETAILS_MAX_BYTES: usize = 2 * 1024;

const _: () = assert!(
    REJECTIONS_PER_HOUR as u64
        * (REJECTION_LOG_RETENTION.as_secs() / (60 * 60))
        * REJECTION_DETAILS_MAX_BYTES as u64
        <= 768 * MIB
);

/// How long the answer to a sender waits for the row of its refusal. The
/// message is refused all the same after it.
pub const REJECTION_LOG_TIME_MAX: Duration = Duration::from_secs(5);

/// The rows of the rejection log one prune deletes at most: more than an hour
/// brings.
pub const REJECTIONS_PER_PRUNE: u32 = 1_000;

const _: () = assert!(REJECTIONS_PER_HOUR < REJECTIONS_PER_PRUNE);

/// The rows of the rejection log one page of a search shows at most: they fit
/// in [`ADMIN_REPLY_MAX_BYTES`] whatever they hold, which the crate `admin`
/// checks.
pub const REJECTIONS_PER_PAGE: usize = 50;

/// The rows of the rejection log one page of a search looks at.
pub const REJECTIONS_READ_PER_PAGE: u32 = 5_000;

/// The messages the sample of Shadow mode has at most.
pub const SHADOW_SAMPLE_MESSAGES: u64 = 5_000;

/// Those of [`SHADOW_SAMPLE_MESSAGES`] for the messages that would go to Junk or
/// be refused, when there are more of either kind than there is room for.
pub const SHADOW_SAMPLE_CAUGHT_MESSAGES: u64 = 1_500;

/// The bytes the sample of Shadow mode has at most, what is written beside the
/// messages included. The two kinds share them as they do the messages.
pub const SHADOW_SAMPLE_BYTES: u64 = 2 * 1024 * MIB;

/// The longest message the sample of Shadow mode takes, in bytes.
pub const SHADOW_SAMPLE_MESSAGE_MAX_BYTES: u64 = 10 * MIB;

const _: () = assert!(
    2 * SHADOW_SAMPLE_CAUGHT_MESSAGES <= SHADOW_SAMPLE_MESSAGES
        && 10 * SHADOW_SAMPLE_MESSAGE_MAX_BYTES
            <= SHADOW_SAMPLE_BYTES / SHADOW_SAMPLE_MESSAGES * SHADOW_SAMPLE_CAUGHT_MESSAGES,
    "one message may take most of the room of its kind"
);

/// The messages of the sample of Shadow mode one page shows at most.
pub const SHADOW_SAMPLE_PER_PAGE: usize = 100;

/// One in how many of the messages the filter would leave in every Inbox are
/// proposed one by one to be labeled, beside every one it catches.
pub const SHADOW_QUEUE_REST_PART: i64 = 10;

/// How many days of copies show whether the filter may be depended on (SM-3).
pub const SHADOW_PROOF_DAYS: i64 = 14;

/// How many labels do.
pub const SHADOW_PROOF_LABELS: u64 = 300;

/// How many of them have to be spam.
pub const SHADOW_PROOF_SPAM: u64 = 50;

const _: () = assert!(SHADOW_PROOF_SPAM < SHADOW_PROOF_LABELS);

/// The spam that may reach an Inbox in one week.
pub const SHADOW_PROOF_MISSED_PER_WEEK: u64 = 1;

/// How long after the end of a week its copies may still be judged: as long as the
/// session lasts at most that each came in.
pub const SHADOW_WEEK_SETTLES: Duration = SMTP_SESSION_TIMEOUT;

/// The messages of the sample one entry of the audit log covers. One entry for
/// each would hide the rest of the log, and labeling alone needs
/// [`SHADOW_PROOF_LABELS`].
pub const SHADOW_READS_PER_ENTRY: usize = 50;

/// How long the link works that opens the labeling of the sample.
pub const LABELING_LINK_LIFE: Duration = Duration::from_secs(10 * 60);

/// How long the session lasts it opens, once nothing is done.
pub const LABELING_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// How long that session lasts, whatever is done.
pub const LABELING_SESSION_LIFE: Duration = Duration::from_secs(8 * 60 * 60);

const _: () = assert!(LABELING_IDLE_TIMEOUT.as_secs() < LABELING_SESSION_LIFE.as_secs());

/// The copies of Shadow mode that are judged at once. The others wait: mail that
/// is delivered comes first.
pub const SHADOW_JUDGED_AT_ONCE: usize = 2;

/// The copies in a row that cannot be written to the sample of Shadow mode before
/// the next ones are not tried.
pub const SHADOW_WRITE_FAILURES_MAX: u32 = 3;

/// How long none is tried then.
pub const SHADOW_WRITE_RETRY: Duration = Duration::from_secs(10 * 60);

/// How long Shadow mode lasts from its first copy on. It ends by itself then,
/// unless [`SHADOW_END_ALERT`] was raised for less than its time: its sample is the
/// mail of people who did not ask for it.
pub const SHADOW_LIFE: Duration = Duration::from_secs(90 * DAY_SECONDS);

/// How long before that an alert says so.
pub const SHADOW_END_ALERT: Duration = Duration::from_secs(14 * DAY_SECONDS);

const _: () = assert!(SHADOW_END_ALERT.as_secs() < SHADOW_LIFE.as_secs());

/// How long no copy may come while Shadow mode is on, before an alert says so.
pub const SHADOW_SILENCE_ALERT: Duration = Duration::from_secs(DAY_SECONDS);

/// How often the state of Shadow mode is looked at.
pub const SHADOW_WATCH_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// The recipients of a message one op adds to an address book at most. A
/// message with more takes several.
pub const PIM_RECIPIENTS_PER_OP: usize = SMTP_RECIPIENTS_MAX;

/// The contacts of the book of Collected recipients at most. Past it, those the
/// User has not written to for the longest time leave. An initial value, not
/// measured.
pub const PIM_COLLECTED_MAX: usize = 10_000;

const _: () = assert!(
    PIM_RECIPIENTS_PER_OP <= PIM_COLLECTED_MAX,
    "those a message is for would leave at once"
);

/// The longest address an address book has, in bytes: that of an envelope.
pub const PIM_ADDRESS_MAX_BYTES: usize = INBOUND_ADDRESS_MAX_BYTES;

/// The longest name of a contact, in bytes. A longer one is cut.
pub const PIM_NAME_MAX_BYTES: usize = 256;

/// The contacts of one name looked at to tell whether a message that bears it comes
/// from a domain that looks like theirs.
pub const PIM_NAMESAKES_READ_MAX: usize = 20;

/// The longest name of the DNS, in bytes and without its final dot (RFC 1035).
pub const DOMAIN_NAME_MAX_BYTES: usize = 253;

/// The characters a label of a domain has at least before one more or one less makes
/// another look like it: short names have honest neighbors. An initial value.
pub const LOOKALIKE_LABEL_MIN_CHARACTERS: usize = 7;

/// The labels of a domain, from its start, in which the whole name of another one is
/// looked for.
pub const LOOKALIKE_LABELS_READ_MAX: usize = 8;

/// The addresses read in the name beside another one.
pub const LOOKALIKE_ADDRESSES_READ_MAX: usize = 4;

/// How long an inbound record left open waits before it is tried again; each
/// time after that it waits twice as long, up to [`FAN_OUT_RETRY_MAX`].
pub const FAN_OUT_RETRY_FIRST: Duration = Duration::from_secs(10);

/// The longest an inbound record waits between two tries, so also how late a
/// copy may come once its account takes mail again.
pub const FAN_OUT_RETRY_MAX: Duration = Duration::from_secs(10 * 60);

const _: () = assert!(
    FAN_OUT_RETRY_FIRST.as_secs() <= FAN_OUT_RETRY_MAX.as_secs()
        && FAN_OUT_RETRY_MAX.as_secs() < INBOUND_WAIT_ALERT.as_secs(),
    "an alert comes before a record was tried again"
);

/// The open inbound records whose tries are remembered, some hundred bytes
/// each. The others are all tried every [`FAN_OUT_RETRY_MAX`], and their wait
/// is measured by the wall clock alone.
pub const FAN_OUTS_REMEMBERED_MAX: usize = 16 * 1024;

const _: () = assert!(
    4 * INBOUND_OPEN_RECORDS_MAX <= FAN_OUTS_REMEMBERED_MAX as u64,
    "the server takes more records than it remembers the tries of"
);

/// The copies of one inbound record made before those of the next one: a
/// message for the most accounts keeps one for two waiting that long, not
/// until it is done. Their outcomes are one commit of `queue.db`.
pub const FAN_OUT_COPIES_PER_TURN: usize = 16;

/// The inbound records in memory that wait for their turn to be fanned out,
/// some bytes each: so many that were just accepted, and so many others. Past
/// it they are found again in `queue.db`, once these had their turn.
pub const FAN_OUTS_QUEUED_MAX: usize = 1024;

/// How long an inbound record may wait for its last account before an alert
/// says so: long enough for the most accounts there can be on a busy server.
/// A value chosen by story 2.12, not measured.
pub const INBOUND_WAIT_ALERT: Duration = Duration::from_secs(15 * 60);

/// How long the open inbound records may not be readable in `queue.db` before
/// an alert says so.
pub const INBOUND_UNREAD_ALERT: Duration = Duration::from_secs(60);

/// The inbound records an alert names one by one; the others are counted in
/// one more.
pub const INBOUND_ALERTS_MAX: usize = 64;

const _: () = assert!(
    INBOUND_ALERTS_MAX + INTENT_SWEEP_FAILURES_REPORTED + DKIM_ALERTS_MAX + SENDING_IDENTITIES_MAX
        <= ALERTS_OPEN_MAX - ALERTS_OPEN_MAX / 4,
    "the flows left open, the domains without signatures and the identities leave no room for the other alerts"
);

/// One line of the memory budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetLine {
    /// What the line covers.
    pub component: &'static str,
    /// Its share of the NFR-1 ceiling on the reference load, bytes.
    pub bytes: u64,
    /// Why the line costs no anonymous memory, for a zero line only.
    pub zero_because: Option<&'static str>,
}

const fn line(component: &'static str, bytes: u64) -> BudgetLine {
    BudgetLine {
        component,
        bytes,
        zero_because: None,
    }
}

/// Databases open on the reference load.
pub const REFERENCE_DATABASES: u64 = REFERENCE_ACCOUNTS + SERVER_DATABASES;

/// Connections open on the reference load: each database's write
/// connection and read pool.
pub const REFERENCE_CONNECTIONS: u64 =
    REFERENCE_DATABASES * (STORE_WRITE_CONNECTIONS + STORE_READ_POOL_CONNECTIONS) as u64;

/// Runtime threads at most: the workers and the blocking pool.
pub const RUNTIME_THREADS_MAX: u64 = (RUNTIME_WORKER_THREADS_MAX + STORE_BLOCKING_THREADS) as u64;

/// One TLS session at full capacity: its measured idle cost plus both
/// session buffers and one full TLS record in each direction.
pub const TLS_SESSION_BYTES: u64 = TLS_SESSION_IDLE_BYTES
    + SESSION_READ_BUFFER_BYTES
    + SESSION_WRITE_BUFFER_BYTES
    + 2 * TLS_RECORD_BUFFER_BYTES;

/// One account's writer task with every channel slot full.
pub const CHANNELS_BYTES_PER_ACCOUNT: u64 = WRITER_TASK_BYTES
    + (STORE_SUBMISSION_CHANNEL_DEPTH + ACCOUNT_EVENT_CHANNEL_DEPTH) * CHANNEL_SLOT_BYTES;

/// One admin connection at full capacity: both buffers and a request body.
pub const ADMIN_CONNECTION_BYTES: u64 = (2 * ADMIN_HEADER_MAX_BYTES + ADMIN_BODY_MAX_BYTES) as u64;

/// The per-component memory budget of the NFR-1 reference load, each line
/// derived from the constants above.
pub const MEMORY_BUDGET: &[BudgetLine] = &[
    line(
        "process baseline (runtime, listeners)",
        PROCESS_BASELINE_BYTES,
    ),
    line(
        "runtime thread stacks",
        RUNTIME_THREADS_MAX * THREAD_STACK_TOUCHED_BYTES,
    ),
    line(
        "admin socket connections",
        ADMIN_CONNECTIONS_MAX as u64 * ADMIN_CONNECTION_BYTES,
    ),
    line("TLS sessions", REFERENCE_SESSIONS * TLS_SESSION_BYTES),
    line(
        "grants of the open sessions",
        REFERENCE_SESSIONS * SIGN_IN_GRANT_BYTES,
    ),
    line("limiter of the sign-ins", SIGN_IN_LIMITER_BYTES as u64),
    line("Sending identities", SENDING_IDENTITIES_BYTES),
    line("recipients of the Sending identities", SENDING_COUNTS_BYTES),
    line("open DKIM keys", DKIM_OPEN_KEYS_BYTES),
    line("certificates in use", CERTIFICATES_BYTES),
    line(
        "selected mailboxes",
        IMAP_SELECTED_MESSAGES_MAX as u64 * SELECTED_MAILBOX_BYTES_PER_MESSAGE,
    ),
    line("saved search results", IMAP_SAVED_RESULTS_BYTES as u64),
    line(
        "SQLite page caches",
        REFERENCE_CONNECTIONS * SQLITE_PAGE_CACHE_BYTES_PER_CONNECTION,
    ),
    line(
        "SQLite connections",
        REFERENCE_CONNECTIONS * SQLITE_CONNECTION_OVERHEAD_BYTES,
    ),
    line(
        "WAL indexes",
        REFERENCE_DATABASES * WAL_INDEX_BYTES_PER_DATABASE,
    ),
    line("SQLite temporary storage", SQLITE_TEMP_STORE_BYTES),
    line(
        "writer tasks and channels",
        REFERENCE_ACCOUNTS * CHANNELS_BYTES_PER_ACCOUNT,
    ),
    line(
        "password hashes",
        CONCURRENT_PASSWORD_HASHES as u64 * PASSWORD_HASH_MEMORY_BYTES,
    ),
    line("moka caches", MOKA_CACHES_BYTES),
    line("dns", DNS_CACHE_BYTES),
    line(
        "answers of reputation services",
        DNS_LISTS_CACHE_BYTES + DNS_ABSENT_FROM_LISTS_BYTES,
    ),
    line("MTA-STS policies not had", MTA_STS_FAILURES_BYTES),
    line(
        "MTA-STS policies not written yet",
        MTA_STS_UNWRITTEN_BYTES as u64,
    ),
    line(
        "mail servers that TLS did not reach, not written yet",
        TLS_FALLBACKS_UNWRITTEN_BYTES,
    ),
    line("requests to URLs from outside", FETCHES_BYTES),
    line(
        "idle connections to mail servers with their authorities, and the pauses of domains",
        OUTBOUND_IDLE_CONNECTIONS_BYTES + TRUST_ANCHORS_BYTES + OUTBOUND_PAUSES_BYTES,
    ),
    line("in-flight message bytes", IN_FLIGHT_BYTES),
    BudgetLine {
        component: "sandbox children",
        bytes: 0,
        zero_because: Some(
            "none runs but while the pictures of a message are looked at: NFR-2 counts them",
        ),
    },
    BudgetLine {
        component: "embedded breached password list (FR-17)",
        bytes: 0,
        zero_because: Some(
            "read in place from the binary's read-only data: file-backed pages count in RssFile, not RssAnon",
        ),
    },
    line(
        "allocator slack",
        GLIBC_MALLOC_ARENAS * ALLOCATOR_SLACK_BYTES_PER_ARENA,
    ),
];

/// The sum of [`MEMORY_BUDGET`].
///
/// ```
/// use tabellarius_types::limits::{IDLE_ANON_MEMORY_CEILING_BYTES, memory_budget_total};
///
/// assert!(memory_budget_total() <= IDLE_ANON_MEMORY_CEILING_BYTES);
/// ```
pub const fn memory_budget_total() -> u64 {
    let mut total = 0;
    let mut index = 0;
    while index < MEMORY_BUDGET.len() {
        total += MEMORY_BUDGET[index].bytes;
        index += 1;
    }
    total
}

const _: () = assert!(
    DRAIN_STORE_RESERVE.as_millis() < DRAIN_DEADLINE_MIN.as_millis()
        && DRAIN_EXIT_RESERVE.as_millis() + DRAIN_HOLDER_WAIT.as_millis()
            < DRAIN_STORE_RESERVE.as_millis()
        && WEB_DRAIN_PATIENCE.as_millis() + DRAIN_STORE_RESERVE.as_millis()
            < DRAIN_DEADLINE_MIN.as_millis()
        && !DRAIN_ANSWER_RESERVE.is_zero()
        && DRAIN_ANSWER_RESERVE.as_millis() + DRAIN_STORE_RESERVE.as_millis()
            < DRAIN_DEADLINE_MIN.as_millis(),
    "the drain leaves no time for the connections or for the store"
);

const _: () = assert!(
    memory_budget_total() <= IDLE_ANON_MEMORY_CEILING_BYTES,
    "the memory budget is over the NFR-1 ceiling"
);

#[cfg(test)]
mod tests {
    use super::*;

    /// Let's Encrypt, 2026-12: failed validations per account, name and hour.
    const FAILED_VALIDATIONS_PER_HOUR: f64 = 5.0;

    #[test]
    fn the_retries_of_an_order_stay_below_the_limit_on_failed_validations() {
        const FAILED_PER_ATTEMPT: f64 = 2.0;
        let mut left = FAILED_VALIDATIONS_PER_HOUR;
        let mut wait = ACME_RETRY_MIN;
        while wait < ACME_RETRY_MAX {
            left -= FAILED_PER_ATTEMPT;
            assert!(left >= 0.0, "refused before a wait of {wait:?}");
            left += wait.as_secs_f64() / 3600.0 * FAILED_VALIDATIONS_PER_HOUR;
            left = left.min(FAILED_VALIDATIONS_PER_HOUR);
            wait *= 2;
        }
    }

    #[test]
    fn the_components_sum_under_the_nfr1_ceiling() {
        let total: u64 = MEMORY_BUDGET.iter().map(|line| line.bytes).sum();
        assert_eq!(total, memory_budget_total());
        assert!(
            total <= IDLE_ANON_MEMORY_CEILING_BYTES,
            "budget {total} bytes over the NFR-1 ceiling of {IDLE_ANON_MEMORY_CEILING_BYTES}"
        );
    }

    #[test]
    fn a_line_is_zero_only_with_a_stated_reason() {
        for line in MEMORY_BUDGET {
            assert_eq!(
                line.bytes == 0,
                line.zero_because.is_some(),
                "{}: a zero line needs a reason, a non-zero line must not carry one",
                line.component
            );
        }
    }

    #[test]
    fn every_component_appears_once() {
        for (index, line) in MEMORY_BUDGET.iter().enumerate() {
            assert!(
                MEMORY_BUDGET[..index]
                    .iter()
                    .all(|earlier| earlier.component != line.component),
                "{} appears twice",
                line.component
            );
        }
    }
}
