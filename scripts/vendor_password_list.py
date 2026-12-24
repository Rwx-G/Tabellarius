"""Makes the list of breached passwords that the server embeds (story 3.11,
FR-17), from the Pwned Passwords corpus of Have I Been Pwned.

Run by a maintainer to refresh the list, never by a build, a test or CI:

    python3 scripts/vendor_password_list.py

It asks the range API for every range of the SHA-1 corpus, keeps the
hashes seen most often, cuts each to its first 64 bits and writes them
sorted, as big-endian integers without a header, to `--output`. It then
prints the row for the `Embedded data` table of THIRD_PARTY.md, the only
place where the version and the digest of the list are recorded; the file
and the row are committed together. Python 3.11 and its standard library
are enough.

Known limit: the list mostly holds short passwords, which the rule of 15
characters refuses already, so it covers few of the long passwords people
choose. That holds for any source derived from breaches.

Cost of one run: 1,048,576 requests, none of which failed, in 32 minutes on
2026-12-23. The download is about 48 GB, extrapolated from three ranges. The
corpus itself is never written to disk: the ranges are folded in order into
the best entries so far, which are saved with the next range at intervals.
SIGTERM or Ctrl-C saves and ends the run. A run that was
stopped or killed goes on from its last save when it is started again, and
writes the bytes an unbroken run would have. A network that is down for
less than about 18 minutes is waited out; a longer outage stops the run.
Run one at a time: two would share the save and double the connections.
"""

import argparse
import base64
import collections
import concurrent.futures
import datetime
import hashlib
import heapq
import http.client
import itertools
import json
import os
import pathlib
import re
import signal
import ssl
import sys
import threading
import time
import typing
import urllib.parse
import zlib
from array import array

ROOT = pathlib.Path(__file__).resolve().parent.parent
VENDORED_FILE = "crates/auth/data/breached-passwords.bin"
STATE_FILE = "target/breached-passwords.state"

# The bounds of the list. `crates/types/src/limits.rs` holds them for the
# server; scripts/tests/test_vendor_password_list.py compares the two.
ENTRIES = 1_000_000
ENTRY_BYTES = 8
FILE_MAX_BYTES = 8_000_000

# A range is named by the first digits of its hashes.
RANGE_DIGITS = 5
HASH_DIGITS = 40
ENTRY_DIGITS = 2 * ENTRY_BYTES
SUFFIX_DIGITS = HASH_DIGITS - RANGE_DIGITS
ENTRY_MAX = (1 << (8 * ENTRY_BYTES)) - 1

USER_AGENT = "password-list-builder/1"
CONNECTIONS = 16
# Ranges asked for ahead of the one being folded.
WINDOW = 4 * CONNECTIONS
TIMEOUT_SECONDS = 30
# Seconds between two lines of progress, and between two looks at whether
# the run was asked to stop.
REPORT_SECONDS = 60
POLL_SECONDS = 0.5
ATTEMPTS = 12
# A range is about 45 KB compressed and 85 KB decompressed.
COMPRESSED_MAX_BYTES = 512 * 1024
BODY_MAX_BYTES = 1024 * 1024

# A kept entry is one integer, the count above the complement of the
# prefix: a higher integer is a higher count or, at equal counts, a lower
# hash. A count therefore has the width the save gives it.
COUNT_BYTES = 4
COUNT_MAX = (1 << (8 * COUNT_BYTES)) - 1
KEY_BYTES = COUNT_BYTES + ENTRY_BYTES

LINE = rb"[0-9A-F]{%d}:[1-9][0-9]{0,9}" % SUFFIX_DIGITS
RANGE_BODY = re.compile(rb"%b(?:\r?\n%b)*(?:\r?\n)?" % (LINE, LINE))
RETRY_AFTER = re.compile(r"[0-9]{1,9}")

STATE_MAGIC = b"breached password list, saved run 1\n"
DIGEST_BYTES = hashlib.sha256().digest_size


class Stopped(Exception):
    """The run cannot go on. What it folded so far is saved."""


class Damaged(Exception):
    """A reply did not arrive whole; the range is asked for again."""


class Busy(Exception):
    """The service asks for fewer requests."""

    def __init__(self, status, retry_after):
        super().__init__(f"status {status}")
        self.retry_after = retry_after


class Plan(typing.NamedTuple):
    """What a run downloads and keeps. The tests make smaller ones."""

    origin: str
    ranges: typing.Sequence[int]
    entries: int
    # Ranges folded between two saves.
    save_every: int
    first_delay: float
    longest_delay: float

    def identity(self):
        """Tells the saves of one plan from those of another."""
        text = f"{self.ranges!r} {self.entries}"
        return hashlib.sha256(text.encode()).hexdigest()


CORPUS = Plan(
    origin="https://api.pwnedpasswords.com",
    ranges=range(16**RANGE_DIGITS),
    entries=ENTRIES,
    save_every=8192,
    first_delay=1.0,
    longest_delay=300.0,
)


def range_name(number):
    return f"{number:0{RANGE_DIGITS}X}"


# ---------------------------------------------------------------------------
# Download


def decompress(data):
    """The content of the gzip member `data`, whole and within bounds."""
    decoder = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        body = decoder.decompress(data, BODY_MAX_BYTES + 1)
    except zlib.error as error:
        raise Damaged(f"invalid gzip data ({error})") from error
    if len(body) > BODY_MAX_BYTES:
        raise Stopped(f"the body is over {BODY_MAX_BYTES} bytes decompressed")
    if not decoder.eof or decoder.unused_data:
        raise Damaged("the gzip data is cut short or followed by more")
    return body


def read_body(response):
    """The body of a reply of status 200, checked against its digest."""
    data = response.read(COMPRESSED_MAX_BYTES + 1)
    if len(data) > COMPRESSED_MAX_BYTES:
        raise Stopped(f"the reply is over {COMPRESSED_MAX_BYTES} bytes")
    encoding = response.headers.get("Content-Encoding", "identity")
    if encoding == "gzip":
        data = decompress(data)
    elif encoding != "identity":
        raise Stopped(f"the reply has the encoding {encoding!r}, never asked for")
    digest = hashlib.md5(data, usedforsecurity=False).digest()
    if response.headers.get_all("Content-MD5") != [base64.b64encode(digest).decode()]:
        raise Damaged("the body does not match a Content-MD5")
    return data


class Client:
    """Asks for ranges over at most one connection per calling thread, and
    asks again when that can help."""

    def __init__(self, plan):
        self._plan = plan
        self._origin = urllib.parse.urlsplit(plan.origin)
        self._idle = []
        self._lock = threading.Lock()
        self._resume_at = 0.0
        self._closing = threading.Event()
        # Requests that failed and were made again, for the progress lines.
        self.retried = 0

    def close(self):
        """Ends the waits. Called again once the threads are done, it closes
        their connections."""
        self._closing.set()
        with self._lock:
            idle, self._idle = self._idle, []
        for connection in idle:
            connection.close()

    def fetch(self, number):
        """The body of the range `number`."""
        delay = self._plan.first_delay
        for attempt in range(1, ATTEMPTS + 1):
            self._wait_for_the_service()
            try:
                return self._ask(number)
            except Stopped as error:
                raise Stopped(f"range {range_name(number)}: {error}") from error
            except ssl.SSLCertVerificationError as error:
                raise Stopped(f"range {range_name(number)}: {error}") from error
            except Busy as error:
                problem = error
                pause = max(delay, error.retry_after)
                if pause > self._plan.longest_delay:
                    raise Stopped(
                        f"the service asks to come back in {pause} seconds"
                    ) from error
                with self._lock:
                    self._resume_at = max(self._resume_at, time.monotonic() + pause)
            except (Damaged, OSError, http.client.HTTPException) as error:
                problem = error
                if attempt < ATTEMPTS:
                    self._wait(delay)
            delay = min(2 * delay, self._plan.longest_delay)
            with self._lock:
                self.retried += 1
        raise Stopped(
            f"range {range_name(number)}: {type(problem).__name__}: {problem}, "
            f"after {ATTEMPTS} attempts"
        )

    def _wait(self, seconds):
        if self._closing.wait(seconds):
            raise Stopped("the run is ending")

    def _wait_for_the_service(self):
        """A refusal of one request holds back those of every thread."""
        while True:
            with self._lock:
                left = self._resume_at - time.monotonic()
            self._wait(max(left, 0))
            if left <= 0:
                return

    def _connection(self):
        with self._lock:
            if self._idle:
                return self._idle.pop()
        host, port = self._origin.hostname, self._origin.port
        if self._origin.scheme == "https":
            return http.client.HTTPSConnection(
                host, port, timeout=TIMEOUT_SECONDS, context=ssl.create_default_context()
            )
        return http.client.HTTPConnection(host, port, timeout=TIMEOUT_SECONDS)

    def _ask(self, number):
        connection = self._connection()
        try:
            connection.request(
                "GET",
                f"/range/{range_name(number)}",
                headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"},
            )
            response = connection.getresponse()
            if response.status == 429 or 500 <= response.status <= 599:
                asked = response.headers.get("Retry-After", "")
                # The header may hold a date instead: the usual delay is
                # then waited.
                seconds = int(asked) if RETRY_AFTER.fullmatch(asked) else 0
                raise Busy(response.status, seconds)
            if response.status != 200:
                raise Stopped(f"the service answered with status {response.status}")
            body = read_body(response)
        except BaseException:
            connection.close()
            raise
        with self._lock:
            self._idle.append(connection)
        return body


def requests(client, numbers):
    """The ranges `numbers` in order, each with the future of its body."""
    numbers = iter(numbers)
    executor = concurrent.futures.ThreadPoolExecutor(CONNECTIONS)
    try:
        pending = collections.deque(
            (number, executor.submit(client.fetch, number))
            for number in itertools.islice(numbers, WINDOW)
        )
        while pending:
            yield pending.popleft()
            for number in itertools.islice(numbers, 1):
                pending.append((number, executor.submit(client.fetch, number)))
    finally:
        client.close()
        executor.shutdown(cancel_futures=True)
        client.close()


# ---------------------------------------------------------------------------
# Selection


def fold(heap, entries, number, body):
    """Adds the hashes of the range `number` to `heap`, which keeps the
    `entries` best. Refuses the whole body, `heap` untouched, unless every
    line parses."""
    if not RANGE_BODY.fullmatch(body):
        raise Stopped(f"range {range_name(number)}: the body is not a list of hashes")
    lines = body.split()
    if len({line[:SUFFIX_DIGITS] for line in lines}) != len(lines):
        raise Stopped(f"range {range_name(number)}: a hash is listed twice")
    counts_at = SUFFIX_DIGITS + 1
    lowest = heap[0] >> (8 * ENTRY_BYTES) if len(heap) == entries else 0
    # A shorter line has a count of fewer digits, below every entry kept.
    shortest = counts_at + len(str(lowest))
    best = {}
    for line in lines:
        if len(line) < shortest:
            continue
        count = int(line[counts_at:])
        if count > COUNT_MAX:
            raise Stopped(f"range {range_name(number)}: a count is over {COUNT_MAX}")
        # Hashes that share an entry share a range: one entry stands for
        # them, with the highest count.
        prefix = line[: ENTRY_DIGITS - RANGE_DIGITS]
        if count > best.get(prefix, 0):
            best[prefix] = count
    for prefix, count in best.items():
        entry = int(range_name(number) + prefix.decode(), 16)
        key = count << (8 * ENTRY_BYTES) | (ENTRY_MAX - entry)
        if len(heap) < entries:
            heapq.heappush(heap, key)
        elif key > heap[0]:
            heapq.heapreplace(heap, key)


def list_bytes(heap):
    """The file made of the entries of `heap`."""
    ordered = array("Q", sorted(ENTRY_MAX - (key & ENTRY_MAX) for key in heap))
    if sys.byteorder == "little":
        ordered.byteswap()
    return ordered.tobytes()


def check_list(data, entries):
    """Refuses a list that is incomplete, out of bounds or out of order."""
    if len(data) > FILE_MAX_BYTES:
        raise Stopped(f"the list has {len(data)} bytes, over {FILE_MAX_BYTES}")
    if len(data) != entries * ENTRY_BYTES:
        raise Stopped(
            f"the list has {len(data)} bytes, not {entries} entries of {ENTRY_BYTES}"
        )
    ordered = array("Q", data)
    if sys.byteorder == "little":
        ordered.byteswap()
    if any(first >= second for first, second in itertools.pairwise(ordered)):
        raise Stopped("the entries of the list are not strictly ascending")


# ---------------------------------------------------------------------------
# Files


def write_atomically(path, data):
    """Replaces the file at `path` with `data`: a process killed at any point
    leaves the old file or the new one."""
    partial = f"{path}.partial"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    file = os.open(partial, flags, 0o644)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(file, view) :]
        os.fsync(file)
    finally:
        os.close(file)
    os.replace(partial, path)
    # Windows cannot sync a directory.
    if os.name == "posix":
        directory = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


class Progress:
    """The entries kept so far, and the ranges they come from."""

    def __init__(self):
        self.first_day = ""
        self.last_day = ""
        # Ranges of the plan folded so far.
        self.folded = 0
        self.heap = []

    def save(self, path, plan):
        header = {
            "plan": plan.identity(),
            "folded": self.folded,
            "first_day": self.first_day,
            "last_day": self.last_day,
        }
        data = bytearray(STATE_MAGIC + json.dumps(header).encode() + b"\n")
        for key in self.heap:
            data += key.to_bytes(KEY_BYTES, "big")
        data += hashlib.sha256(data).digest()
        write_atomically(path, data)

    @classmethod
    def load(cls, path, plan):
        """The progress saved at `path`, or None without a save."""
        try:
            data = pathlib.Path(path).read_bytes()
        except FileNotFoundError:
            return None
        content = data[:-DIGEST_BYTES]
        if (
            not content.startswith(STATE_MAGIC)
            or hashlib.sha256(content).digest() != data[-DIGEST_BYTES:]
        ):
            raise Stopped(f"{path} is damaged; remove it to start over")
        end = content.index(b"\n", len(STATE_MAGIC))
        header = json.loads(content[len(STATE_MAGIC) : end])
        if header["plan"] != plan.identity():
            raise Stopped(f"{path} is of another run; remove it to start over")
        progress = cls()
        progress.first_day = header["first_day"]
        progress.last_day = header["last_day"]
        progress.folded = header["folded"]
        # A heap saved in its own order is a heap when read back.
        progress.heap = [
            int.from_bytes(content[at : at + KEY_BYTES], "big")
            for at in range(end + 1, len(content), KEY_BYTES)
        ]
        return progress


# ---------------------------------------------------------------------------
# The run


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def today():
    return now().date().isoformat()


class StopSignals:
    """While entered, SIGTERM and SIGINT are noted instead of ending the
    process, so that the run ends between two ranges."""

    def __init__(self):
        self.received = None
        self._previous = {}

    def __enter__(self):
        for number in (signal.SIGTERM, signal.SIGINT):
            self._previous[number] = signal.signal(number, self._note)
        return self

    def __exit__(self, *_):
        for number, handler in self._previous.items():
            signal.signal(number, handler)

    def _note(self, number, _frame):
        self.received = signal.Signals(number).name


class Reporter:
    """Prints a line of progress at each interval."""

    def __init__(self, progress, client, total):
        self._progress = progress
        self._client = client
        self._total = total
        self._next = time.monotonic() + REPORT_SECONDS

    def tick(self):
        if time.monotonic() >= self._next:
            self._next = time.monotonic() + REPORT_SECONDS
            self.report()

    def report(self):
        folded = self._progress.folded
        print(
            f"{now():%Y-%m-%dT%H:%M:%SZ} {folded} of {self._total} ranges "
            f"({100 * folded / self._total:.1f} %), "
            f"{self._client.retried} failed requests",
            file=sys.stderr,
            flush=True,
        )


def wait_for(future, signals, reporter):
    """The body `future` gives, unless a signal asks to stop first."""
    while True:
        reporter.tick()
        if signals.received:
            raise Stopped(f"{signals.received} received")
        if concurrent.futures.wait([future], POLL_SECONDS).done:
            return future.result()


def download(plan, state, signals):
    """Folds every range that the save at `state` does not hold yet."""
    progress = Progress.load(state, plan) or Progress()
    total = len(plan.ranges)
    client = Client(plan)
    reporter = Reporter(progress, client, total)
    reporter.report()
    remaining = plan.ranges[progress.folded :]
    pending = requests(client, remaining)
    try:
        for number, future in pending:
            fold(progress.heap, plan.entries, number, wait_for(future, signals, reporter))
            progress.last_day = today()
            progress.first_day = progress.first_day or progress.last_day
            progress.folded += 1
            if progress.folded % plan.save_every == 0 and progress.folded < total:
                # Another program may hold the file for a moment. The save
                # before this one is whole, so only its age is at stake.
                try:
                    progress.save(state, plan)
                except OSError as error:
                    print(
                        f"the progress could not be saved ({error}); "
                        f"tried again in {plan.save_every} ranges",
                        file=sys.stderr,
                        flush=True,
                    )
    except Stopped as reason:
        # Before the requests under way are waited for: whoever sent the
        # signal may not wait that long.
        try:
            progress.save(state, plan)
        except OSError as error:
            raise Stopped(
                f"{reason}; the progress could not be saved ({error}), "
                "the next run goes on from the save before"
            ) from reason
        raise
    finally:
        pending.close()
    try:
        if remaining:
            progress.save(state, plan)
    except OSError as error:
        raise Stopped(
            f"every range is folded, but the progress could not be saved ({error}); "
            "the next run goes on from the save before"
        ) from error
    reporter.report()
    return progress


def third_party_row(progress, data):
    """The row of the `Embedded data` table of THIRD_PARTY.md."""
    cells = [
        "Breached password list",
        f"`{VENDORED_FILE}`",
        f"Have I Been Pwned, Pwned Passwords, SHA-1 range API ({CORPUS.origin}/range/)",
        f"downloaded from {progress.first_day} to {progress.last_day}",
        f"`{hashlib.sha256(data).hexdigest()}`",
        "none",
        "The source sets no licensing or attribution terms; it is credited anyway",
    ]
    return f"| {' | '.join(cells)} |"


def main(arguments=None, plan=CORPUS):
    parser = argparse.ArgumentParser(
        description="Makes the embedded list of breached passwords.",
        epilog="The header of this file says what a run costs.",
    )
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / VENDORED_FILE)
    parser.add_argument("--state", type=pathlib.Path, default=ROOT / STATE_FILE)
    options = parser.parse_args(arguments)
    try:
        # Known before hours of download, and not created: a directory of
        # crates/ without a manifest breaks the workspace.
        if not options.output.parent.is_dir():
            raise Stopped(f"{options.output.parent} is not a directory; see --output")
        options.state.parent.mkdir(parents=True, exist_ok=True)
        with StopSignals() as signals:
            progress = download(plan, options.state, signals)
        data = list_bytes(progress.heap)
        check_list(data, plan.entries)
        try:
            write_atomically(options.output, data)
        except OSError as error:
            raise Stopped(
                f"the list could not be written ({error}); "
                "the next run writes it without a download"
            ) from error
    except (Stopped, OSError) as error:
        print(f"stopped: {error}", file=sys.stderr, flush=True)
        return 1
    print(third_party_row(progress, data), flush=True)
    try:
        os.unlink(options.state)
    except OSError as error:
        print(
            f"the list is complete, but remove its save by hand ({error}): "
            "the next refresh would only write this list again",
            file=sys.stderr,
            flush=True,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
