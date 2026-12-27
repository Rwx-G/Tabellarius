"""Tests of scripts/vendor_password_list.py against a stub of the range API
on 127.0.0.1, with small made-up corpora. Any connection to another address
fails.

Run: `python3 -B scripts/tests/test_vendor_password_list.py`, on Linux."""

import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import vendor_password_list as script  # noqa: E402

FIXTURE = ROOT / "tests/fixtures/password-list"
LOOPBACK = "127.0.0.1"


def refuse_other_hosts():
    connect = socket.create_connection

    def guarded(address, *arguments, **options):
        if address[0] != LOOPBACK:
            raise AssertionError(f"a test connects to {address[0]}")
        return connect(address, *arguments, **options)

    socket.create_connection = guarded


# The name unittest calls before the tests of a module, however it is run.
setUpModule = refuse_other_hosts


# ---------------------------------------------------------------------------
# The stub


class Reply:
    def __init__(self, body):
        self.status = 200
        self.body = gzip.compress(body, mtime=0)
        self.headers = {
            "Content-Encoding": "gzip",
            "Content-MD5": base64.b64encode(hashlib.md5(body).digest()).decode(),
        }
        # Closes the connection instead of this reply, or right after it
        # without a word of it in the headers.
        self.lost = False
        self.last = False


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def setup(self):
        super().setup()
        self.server.stub.connected(1)

    def finish(self):
        self.server.stub.connected(-1)
        super().finish()

    def do_GET(self):
        reply = self.server.stub.reply(self.path, self.headers)
        self.close_connection = reply.lost or reply.last
        if reply.lost:
            return
        self.send_response_only(reply.status)
        for name, value in reply.headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(reply.body)))
        self.end_headers()
        self.wfile.write(reply.body)

    def log_message(self, *_):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self):
        connection, address = super().get_request()
        self.stub.opened += 1
        if self.stub.tls:
            connection = self.stub.tls.wrap_socket(connection, server_side=True)
        return connection, address

    def handle_error(self, *_):
        """A client killed in the middle of a reply is part of the tests."""


class Stub:
    """Serves `corpus`, a dictionary from range to body. `faults` gives per
    range the changes to make to its next replies, one per request."""

    def __init__(self, corpus, tls=None):
        self.corpus = corpus
        self.tls = tls
        self.faults = {}
        self.asked = []
        self.times = []
        self.request_headers = []
        self.opened = 0
        self.open = 0
        self.most_open = 0
        self.on_request = lambda count: None
        self._lock = threading.Lock()
        self._server = Server((LOOPBACK, 0), Handler)
        self._server.stub = self
        self.origin = f"{'https' if tls else 'http'}://{LOOPBACK}:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, args=(0.01,))
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def connected(self, change):
        with self._lock:
            self.open += change
            self.most_open = max(self.most_open, self.open)

    def reply(self, path, headers):
        name = re.fullmatch(r"/range/([0-9A-F]{5})", path)
        number = int(name[1], 16) if name else None
        with self._lock:
            self.asked.append(number)
            self.times.append(time.monotonic())
            self.request_headers.append(headers)
            count = len(self.asked)
            faults = self.faults.get(number)
            fault = faults.pop(0) if faults else None
        self.on_request(count)
        reply = Reply(self.corpus.get(number, b""))
        if number not in self.corpus:
            reply.status = 404
        if fault:
            fault(reply)
        return reply


def damaged_digest(reply):
    reply.headers["Content-MD5"] = base64.b64encode(bytes(16)).decode()


def no_digest(reply):
    del reply.headers["Content-MD5"]


def cut_short(reply):
    reply.body = reply.body[:-9]


def followed_by_more(reply):
    reply.body += b"more"


def not_gzip(reply):
    reply.body = b"plain"


def lost(reply):
    reply.lost = True


def last(reply):
    reply.last = True


def status(code, **headers):
    def change(reply):
        reply.status = code
        reply.headers.update({name.replace("_", "-"): value for name, value in headers.items()})

    return change


def body(content):
    def change(reply):
        reply.__init__(content)

    return change


# ---------------------------------------------------------------------------
# Corpora


def digits(text):
    return hashlib.sha1(text.encode()).hexdigest().upper()


def range_body(lines):
    """`lines` are pairs of a suffix and a count."""
    return "\r\n".join(f"{suffix}:{count}" for suffix, count in sorted(lines)).encode()


def made_up_corpus(ranges, lines=12):
    """Few distinct counts, so that many entries tie."""
    corpus = {}
    for number in range(ranges):
        suffixes = [digits(f"{number} {line}")[5:] for line in range(lines)]
        corpus[number] = range_body(
            (suffix, 1 + int(suffix[-2:], 16) % 7) for suffix in suffixes
        )
    return corpus


def expected_list(corpus, entries):
    """The list worked out from the whole corpus at once, with the words of
    the rule: highest count first, ties by lowest hash, no entry twice."""
    hashes = []
    for number, content in corpus.items():
        for line in content.decode().split():
            suffix, count = line.split(":")
            hashes.append((-int(count), f"{number:05X}{suffix}"))
    kept = []
    for _, value in sorted(hashes):
        if value[:16] not in kept:
            kept.append(value[:16])
    return b"".join(bytes.fromhex(entry) for entry in sorted(kept[:entries]))


def plan(origin, ranges, entries, save_every=4):
    return script.Plan(
        origin=origin,
        ranges=ranges,
        entries=entries,
        save_every=save_every,
        first_delay=0.001,
        longest_delay=2.0,
    )


# ---------------------------------------------------------------------------
# The process the tests kill


def child(arguments):
    """Runs the script and kills this process at call `at` of the functions
    of `os` named in `names`: halfway through a write, before any other."""
    options = json.loads(arguments)
    calls = 0

    def wrapped(name, function):
        def call(*values):
            nonlocal calls
            calls += 1
            if calls == options["at"]:
                if name == "write":
                    function(values[0], values[1][: len(values[1]) // 2])
                os.kill(os.getpid(), signal.SIGKILL)
            return function(*values)

        return call

    for name in options["names"]:
        setattr(os, name, wrapped(name, getattr(os, name)))
    return script.main(
        ["--output", options["output"], "--state", options["state"]],
        plan(options["origin"], range(options["ranges"]), options["entries"], options["save_every"]),
    )


class TestCase(unittest.TestCase):
    RANGES = 24
    ENTRIES = 50

    def setUp(self):
        self.directory = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.directory / "list.bin"
        self.state = self.directory / "state" / "run.state"
        self.errors = ""

    def serve(self, corpus, tls=None):
        stub = Stub(corpus, tls)
        self.addCleanup(stub.close)
        return stub

    def run_script(self, stub, entries=ENTRIES, ranges=None, save_every=4):
        """The exit code and what was printed; the errors are kept."""
        printed, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(errors):
            code = script.main(
                ["--output", str(self.output), "--state", str(self.state)],
                plan(stub.origin, ranges or range(len(stub.corpus)), entries, save_every),
            )
        self.errors = errors.getvalue()
        return code, printed.getvalue()

    def assert_complete(self, stub, result, entries=ENTRIES):
        self.assertEqual(result[0], 0, self.errors)
        self.assertEqual(self.output.read_bytes(), expected_list(stub.corpus, entries))
        self.assertEqual(os.listdir(self.state.parent), [])
        self.assertLessEqual(set(os.listdir(self.directory)), {"list.bin", "state"})

    def assert_stopped(self, result, reason):
        self.assertEqual(result, (1, ""))
        self.assertIn(reason, self.errors)
        self.assertFalse(self.output.exists())

    def saved(self, stub, entries=ENTRIES):
        return script.Progress.load(
            self.state, plan(stub.origin, range(len(stub.corpus)), entries)
        )

    def start(self, stub, names=(), at=0, save_every=4):
        options = {
            "origin": stub.origin,
            "ranges": len(stub.corpus),
            "entries": self.ENTRIES,
            "output": str(self.output),
            "state": str(self.state),
            "names": names,
            "at": at,
            "save_every": save_every,
        }
        return subprocess.Popen(
            [sys.executable, "-B", __file__, "--child", json.dumps(options)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def finish(self, process):
        """The exit code of a child, which may only end by itself or by the
        kill the test asked for."""
        _, errors = process.communicate(timeout=60)
        self.assertIn(process.returncode, (0, -signal.SIGKILL), errors)
        return process.returncode


# ---------------------------------------------------------------------------


class Constants(TestCase):
    def test_the_bounds_are_those_of_the_server(self):
        limits = (ROOT / "crates/types/src/limits.rs").read_text(encoding="utf-8")
        for name, value in [
            ("BREACHED_PASSWORDS_MAX", script.ENTRIES),
            ("BREACHED_PASSWORD_ENTRY_BYTES", script.ENTRY_BYTES),
            ("BREACHED_PASSWORD_LIST_MAX_BYTES", script.FILE_MAX_BYTES),
        ]:
            found = re.findall(rf"^pub const {name}: usize = ([0-9_]+);$", limits, re.M)
            self.assertEqual([int(number) for number in found], [value], name)

    def test_the_real_run_asks_for_the_whole_corpus_over_https(self):
        self.assertTrue(script.CORPUS.origin.startswith("https://"))
        names = [script.range_name(script.CORPUS.ranges[at]) for at in (0, -1)]
        self.assertEqual(names, ["00000", "FFFFF"])
        self.assertEqual(len(script.CORPUS.ranges), 1_048_576)
        self.assertEqual(script.CORPUS.entries, script.ENTRIES)

    def test_a_test_cannot_reach_another_host(self):
        with self.assertRaises(AssertionError):
            socket.create_connection(("192.0.2.1", 443), 1)


class Selection(TestCase):
    def test_the_highest_counts_are_kept_and_ties_go_to_the_lowest_hash(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        counts = sorted(
            int(line.split(b":")[1]) for content in stub.corpus.values() for line in content.split()
        )
        self.assertEqual(
            counts[-self.ENTRIES], counts[-self.ENTRIES - 1], "the corpus ties at the cut"
        )
        self.assert_complete(stub, self.run_script(stub))

    def test_counts_are_compared_as_numbers(self):
        counts = [9, 10, 99, 100, 1000, 8, script.COUNT_MAX, 11]
        corpus = {
            number: range_body([(digits(str(number))[5:], count)])
            for number, count in enumerate(counts)
        }
        stub = self.serve(corpus)
        self.assert_complete(stub, self.run_script(stub, 4), 4)

    def test_hashes_sharing_an_entry_take_one_place_with_the_highest_count(self):
        shared = "A" * 11
        for counts in [(5, 9), (9, 5)]:
            with self.subTest(counts=counts):
                twins = [(shared + end * 24, count) for end, count in zip("01", counts)]
                stub = self.serve(
                    {
                        0: range_body([*twins, ("B" * 35, 7)]),
                        1: range_body([("C" * 35, 6), ("D" * 35, 4)]),
                    }
                )
                self.assert_complete(stub, self.run_script(stub, 2), 2)
                self.assertIn(bytes.fromhex("00000" + shared), self.output.read_bytes())
                self.assert_complete(stub, self.run_script(stub, 3), 3)

    def test_a_corpus_too_small_writes_nothing(self):
        stub = self.serve({0: range_body([("A" * 35, 5)])})
        self.assert_stopped(self.run_script(stub, 2), "not 2 entries")
        self.output.write_bytes(b"the list before")
        self.assertEqual(self.run_script(stub, 2)[0], 1)
        self.assertEqual(self.output.read_bytes(), b"the list before")

    def test_a_list_out_of_bounds_or_of_order_is_refused(self):
        def entries(*values):
            return b"".join(value.to_bytes(8, "big") for value in values)

        script.check_list(entries(1, 256, 2**64 - 1), 3)
        over = script.FILE_MAX_BYTES // script.ENTRY_BYTES + 1
        for data, count in [
            (entries(2, 1), 2),
            (entries(1, 1), 2),
            (entries(1, 2), 3),
            (entries(1, 2), 1),
            (entries(1, 2)[:-1], 2),
            (entries(*range(over)), over),
        ]:
            with self.assertRaises(script.Stopped):
                script.check_list(data, count)


class Resume(TestCase):
    def test_a_run_killed_at_any_step_of_a_save_or_of_the_output_resumes(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        names = ("open", "write", "fsync", "close", "replace", "unlink")
        at, save_every = 0, 12
        while True:
            at += 1
            # No subTest: a save left damaged would fail every later kill, and
            # the loop would never see a run end.
            if self.finish(self.start(stub, names, at, save_every)) == 0:
                break
            if self.output.exists():
                self.assertEqual(
                    self.output.read_bytes(), expected_list(stub.corpus, self.ENTRIES)
                )
            self.assert_complete(stub, self.run_script(stub))
            self.output.unlink()
        saves = self.RANGES // save_every
        self.assertGreater(at, saves * len(names), "the kills cover every save")

    def test_a_run_killed_again_and_again_ends_with_the_same_bytes(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        kills = 0
        # One save goes through, the next is cut halfway.
        while self.finish(self.start(stub, ("write",), 2)) != 0:
            kills += 1
            self.assertLess(kills, self.RANGES)
        self.assertGreater(kills, 3)
        self.assertEqual(
            self.output.read_bytes(), expected_list(stub.corpus, self.ENTRIES)
        )
        self.assertEqual(os.listdir(self.state.parent), [])

    def test_a_run_killed_during_the_download_resumes(self):
        for count in (1, 9, self.RANGES):
            with self.subTest(count=count):
                stub = self.serve(made_up_corpus(self.RANGES))
                started = threading.Event()
                process = None

                def kill(asked):
                    if asked == count:
                        started.wait()
                        process.kill()

                stub.on_request = kill
                process = self.start(stub)
                started.set()
                self.assertEqual(self.finish(process), -signal.SIGKILL)
                self.assert_complete(stub, self.run_script(stub))
                self.output.unlink()

    def test_sigterm_saves_what_was_folded_and_ends_the_run(self):
        # Without an answer to this one, nothing after it is folded.
        held = 10
        # Nothing outside tells when the ranges before it are folded, and a
        # loaded machine takes longer: a stop that came before is tried again.
        for folding in (0.5, 2, 8):
            stub, process, release = self.stopped_while_held(held, folding)
            folded = self.saved(stub).folded
            if folded == held:
                break
            release.set()
            process.communicate(timeout=30)
            self.state.unlink()
        # Saved while the request is still under way.
        self.assertEqual(folded, held)
        release.set()
        _, errors = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 1, errors)
        self.assertIn("stopped: SIGTERM received", errors)
        self.assertFalse(self.output.exists())
        stub.asked.clear()
        self.assert_complete(stub, self.run_script(stub))
        self.assertEqual(sorted(stub.asked), list(range(held, self.RANGES)))

    def stopped_while_held(self, held, folding):
        """A run told to stop while the range `held` has no answer, `folding`
        seconds after all were asked for, once it had the time to save."""
        stub = self.serve(made_up_corpus(self.RANGES))
        release = threading.Event()
        self.addCleanup(release.set)
        stub.faults[held] = [lambda reply: release.wait()]
        process = self.start(stub)
        deadline = time.monotonic() + 30
        while len(stub.asked) < self.RANGES and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(folding)
        process.terminate()
        # A save made on the way may be there before that of the stop.
        deadline = time.monotonic() + 10
        while (not self.state.exists() or self.saved(stub).folded < held) and (
            time.monotonic() < deadline
        ):
            time.sleep(0.01)
        return stub, process, release

    def test_the_days_of_the_download_survive_a_stop(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[12] = [status(403)]
        with mock.patch.object(script, "today", return_value="2026-01-30"):
            self.assertEqual(self.run_script(stub)[0], 1)
        with mock.patch.object(script, "today", return_value="2026-02-02"):
            result = self.run_script(stub)
        self.assert_complete(stub, result)
        self.assertIn("| downloaded from 2026-01-30 to 2026-02-02 |", result[1])

    def test_a_save_that_is_damaged_or_of_another_run_is_refused(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[12] = [status(403)]
        self.run_script(stub)
        saved = self.state.read_bytes()
        stub.asked.clear()
        self.assert_stopped(self.run_script(stub, self.ENTRIES + 1), "of another run")
        for at in (0, len(saved) // 2, len(saved) - 1):
            damaged = bytearray(saved)
            damaged[at] ^= 1
            self.state.write_bytes(damaged)
            self.assert_stopped(self.run_script(stub), "is damaged")
        self.state.write_bytes(b"")
        self.assert_stopped(self.run_script(stub), "is damaged")
        self.assertEqual(stub.asked, [])


class FailedWrites(TestCase):
    def fail_replaces(self, fails):
        """Makes `os.replace` fail, as when another program holds the file,
        for each call whose number and target `fails` accepts."""
        replace = os.replace
        calls = 0

        def guarded(source, target):
            nonlocal calls
            calls += 1
            if fails(calls, pathlib.Path(target)):
                self.folded_when_failing = self.folded()
                raise PermissionError(13, "held by another program", str(target))
            replace(source, target)

        return mock.patch.object(os, "replace", guarded)

    def folded(self):
        saved = script.Progress.load(
            self.state, plan("", range(self.RANGES), self.ENTRIES)
        )
        return saved.folded if saved else None

    def test_a_periodic_save_that_fails_is_tried_again_at_the_next(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[13] = [status(403)]
        with self.fail_replaces(lambda call, _: call == 2):
            self.assert_stopped(self.run_script(stub), "status 403")
        self.assertEqual(self.folded_when_failing, 4, "the save before is whole")
        self.assertEqual(self.errors.count("the progress could not be saved"), 1)
        self.assertIn("held by another program", self.errors)
        with self.fail_replaces(lambda call, _: call == 1):
            result = self.run_script(stub)
        self.assertEqual(self.errors.count("the progress could not be saved"), 1)
        self.assert_complete(stub, result)

    def test_a_last_save_that_fails_is_told(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        with self.fail_replaces(lambda call, _: call == self.RANGES // 4):
            self.assert_stopped(
                self.run_script(stub), "stopped: every range is folded, but the progress"
            )
        self.assertEqual(self.folded(), self.RANGES - 4)
        self.assert_complete(stub, self.run_script(stub))

    def test_a_save_that_fails_on_a_stop_is_told_with_the_reason_of_the_stop(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[10] = [status(403)]
        with self.fail_replaces(lambda call, _: call == 3):
            self.assert_stopped(
                self.run_script(stub),
                "stopped: range 0000A: the service answered with status 403; "
                "the progress could not be saved",
            )
        self.assertEqual(self.folded(), 8)
        self.assert_complete(stub, self.run_script(stub))

    def test_a_list_that_cannot_be_written_is_told_and_needs_no_new_download(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        with self.fail_replaces(lambda _, target: target == self.output):
            self.assert_stopped(self.run_script(stub), "stopped: the list could not be written")
        stub.asked.clear()
        self.assert_complete(stub, self.run_script(stub))
        self.assertEqual(stub.asked, [])

    def test_a_save_that_cannot_be_removed_is_told(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        with mock.patch.object(os, "unlink", side_effect=PermissionError("held")):
            code, row = self.run_script(stub)
        self.assertEqual(code, 1)
        self.assertIn("remove its save by hand", self.errors)
        self.assertTrue(row.startswith("|"))
        self.assertEqual(self.output.read_bytes(), expected_list(stub.corpus, self.ENTRIES))


class Download(TestCase):
    def test_a_connection_closed_without_a_reply_is_opened_again(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults = {3: [lost, lost], 20: [lost]}
        self.assert_complete(stub, self.run_script(stub))
        self.assertEqual(len(stub.asked), self.RANGES + 3)

    def test_a_connection_closed_after_a_reply_is_opened_again(self):
        stub = self.serve(made_up_corpus(3))
        stub.faults[0] = [last]
        client = script.Client(plan(stub.origin, range(3), 5))
        self.addCleanup(client.close)
        self.assertEqual(client.fetch(0), stub.corpus[0])
        # The connection is kept, and found closed at its next use.
        while stub.open:
            time.sleep(0.001)
        self.assertEqual(client.fetch(1), stub.corpus[1])
        self.assertEqual(client.fetch(2), stub.corpus[2])
        self.assertEqual((client.retried, stub.opened), (1, 2))

    def test_an_outage_of_a_quarter_of_an_hour_is_waited_out(self):
        with socket.socket() as unused:
            unused.bind((LOOPBACK, 0))
            origin = f"http://{LOOPBACK}:{unused.getsockname()[1]}"
            client = script.Client(script.CORPUS._replace(origin=origin))
            with (
                mock.patch.object(client, "_wait") as wait,
                self.assertRaisesRegex(script.Stopped, "ConnectionRefusedError"),
            ):
                client.fetch(0)
        waits = [call.args[0] for call in wait.call_args_list]
        self.assertGreater(sum(waits), 15 * 60)
        self.assertLessEqual(max(waits), script.CORPUS.longest_delay)

    def test_a_certificate_that_is_not_trusted_stops_the_run_at_once(self):
        made = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        key, certificate = made / "key.pem", made / "certificate.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt"]
            + ["ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
            + ["-subj", "/CN=stub", "-addext", f"subjectAltName=IP:{LOOPBACK}"]
            + ["-keyout", str(key), "-out", str(certificate)],
            check=True,
            capture_output=True,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        stub = self.serve(made_up_corpus(1), tls)
        self.assert_stopped(self.run_script(stub, 5), "CERTIFICATE_VERIFY_FAILED")
        self.assertEqual((stub.opened, stub.asked), (1, []))
        # The certificate has no other flaw.
        trusting = ssl.create_default_context(cafile=str(certificate))
        with mock.patch.object(ssl, "create_default_context", return_value=trusting):
            self.assert_complete(stub, self.run_script(stub, 5), 5)

    def test_a_damaged_range_is_asked_again(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        faults = [damaged_digest, no_digest, cut_short, followed_by_more, not_gzip]
        stub.faults = {number: [fault, fault] for number, fault in enumerate(faults)}
        self.assert_complete(stub, self.run_script(stub))
        self.assertEqual(len(stub.asked), self.RANGES + 2 * len(faults))

    def test_a_range_that_stays_damaged_stops_the_run_and_keeps_the_state(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[10] = [damaged_digest] * script.ATTEMPTS
        self.assert_stopped(
            self.run_script(stub),
            f"range 0000A: Damaged: the body does not match a Content-MD5, "
            f"after {script.ATTEMPTS} attempts",
        )
        self.assertEqual(stub.asked.count(10), script.ATTEMPTS)
        self.assertEqual(self.saved(stub).folded, 10)
        stub.asked.clear()
        self.assert_complete(stub, self.run_script(stub))
        self.assertEqual(min(stub.asked), 10)

    def test_a_refusal_holds_back_every_request(self):
        for code in (429, 503):
            with self.subTest(code=code):
                stub = self.serve(made_up_corpus(80))
                stub.faults[0] = [status(code, Retry_After="1")]
                self.assert_complete(stub, self.run_script(stub))
                # The requests already under way end, one of them maybe well into
                # the second; the others wait.
                gaps = [after - before for before, after in zip(stub.times, stub.times[1:])]
                self.assertGreater(max(gaps), 0.5)
                self.assertEqual(len(stub.asked), 81)

    def test_the_delay_doubles_between_refusals(self):
        stub = self.serve({0: made_up_corpus(1)[0]})
        # The third has a date, which stands for no number of seconds.
        stub.faults[0] = [
            status(500),
            status(502),
            status(429, Retry_After="Wed, 23 Dec 2026 10:00:00 GMT"),
        ]
        slow = plan(stub.origin, range(1), 3)._replace(first_delay=0.1)
        client = script.Client(slow)
        self.addCleanup(client.close)
        self.assertEqual(client.fetch(0), stub.corpus[0])
        gaps = [after - before for before, after in zip(stub.times, stub.times[1:])]
        for gap, least in zip(gaps, (0.1, 0.2, 0.4), strict=True):
            self.assertGreaterEqual(gap, least - 0.01)

    def test_a_service_that_asks_for_a_long_pause_stops_the_run(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[3] = [status(429, Retry_After="3600")]
        self.assert_stopped(self.run_script(stub), "come back in 3600 seconds")
        self.assertEqual(self.saved(stub).folded, 3)

    def test_an_answer_that_will_not_change_stops_the_run_at_once(self):
        def encoded(reply):
            reply.headers["Content-Encoding"] = "br"

        def large(reply):
            reply.body = bytes(script.COMPRESSED_MAX_BYTES + 1)

        for fault, reason in [
            (status(301, Location="http://192.0.2.1/"), "status 301"),
            (status(403), "status 403"),
            (encoded, "the encoding 'br'"),
            (large, f"over {script.COMPRESSED_MAX_BYTES} bytes"),
            (body(bytes(script.BODY_MAX_BYTES + 1)), "decompressed"),
        ]:
            with self.subTest(reason=reason):
                stub = self.serve(made_up_corpus(2))
                stub.faults[1] = [fault]
                self.assert_stopped(self.run_script(stub, 5), reason)
                self.assertEqual(stub.asked.count(1), 1)
                self.state.unlink()

    def test_a_body_that_does_not_parse_is_refused(self):
        good = "A" * 35
        for content in [
            b"",
            b"\r\n",
            b"<html></html>",
            f"{good.lower()}:5".encode(),
            f"{good}:0".encode(),
            f"{good}:05".encode(),
            f"{good}:-5".encode(),
            f"{good}:+5".encode(),
            f"{good}:5_0".encode(),
            f"{good}: 5".encode(),
            f"{good}:".encode(),
            f"{good}".encode(),
            f"{good}:5:5".encode(),
            f"{good}:{script.COUNT_MAX + 1}".encode(),
            f"{good}:12345678901".encode(),
            f"{good[1:]}:5".encode(),
            f"{good}A:5".encode(),
            f"{good}:5\r\n{good}:6".encode(),
            f"{good}:5\r\n\r\n{'B' * 35}:5".encode(),
            f"{good}:5\r\n{'B' * 35}".encode(),
            f"{good}:٥".encode(),
        ]:
            with self.subTest(content=content):
                heap = []
                with self.assertRaises(script.Stopped):
                    script.fold(heap, 5, 0, content)
                self.assertEqual(heap, [])
        for end in ("", "\n", "\r\n"):
            heap = []
            script.fold(heap, 5, 0, f"{good}:5{end}".encode())
            self.assertEqual(len(heap), 1)

    def test_the_run_stops_at_a_body_that_does_not_parse(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[7] = [body(b"no hash")]
        self.assert_stopped(self.run_script(stub), "range 00007: the body is not a list")
        self.assertEqual(self.saved(stub).folded, 7)

    def test_the_connections_stay_within_their_bound(self):
        stub = self.serve(made_up_corpus(100))
        stub.on_request = lambda count: time.sleep(0.01)
        self.assert_complete(stub, self.run_script(stub))
        self.assertGreater(stub.most_open, 1)
        self.assertLessEqual(stub.most_open, 16)
        self.assertLessEqual(stub.opened, 16, "a connection serves many ranges")
        agents = {headers["User-Agent"] for headers in stub.request_headers}
        self.assertEqual(agents, {script.USER_AGENT})
        self.assertNotIn("tabellarius", script.USER_AGENT.lower())


class Command(TestCase):
    def test_a_missing_output_directory_is_told_before_any_request(self):
        stub = self.serve(made_up_corpus(1))
        self.output = self.directory / "absent" / "list.bin"
        self.assert_stopped(self.run_script(stub), "is not a directory")
        self.assertEqual(stub.asked, [])

    def test_the_progress_is_printed_at_each_interval(self):
        stub = self.serve(made_up_corpus(self.RANGES))
        stub.faults[20] = [lambda reply: time.sleep(1)]
        with (
            mock.patch.object(script, "REPORT_SECONDS", 0.2),
            mock.patch.object(script, "POLL_SECONDS", 0.05),
        ):
            self.assert_complete(stub, self.run_script(stub))
        lines = self.errors.splitlines()
        self.assertGreaterEqual(len(lines), 4, "a stalled download is seen")
        self.assertRegex(lines[-1], r"Z 24 of 24 ranges \(100\.0 %\), 0 failed requests$")

    def test_the_row_fits_the_table_of_third_party_md(self):
        text = (ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8")
        table = text.split("\n## Embedded data\n")[1].split("\n## ")[0]
        header = next(line for line in table.splitlines() if line.startswith("|"))
        stub = self.serve(made_up_corpus(self.RANGES))
        code, printed = self.run_script(stub)
        self.assertEqual(code, 0)
        [row] = printed.splitlines()
        columns, cells = (
            [cell.strip() for cell in line.strip("|").split("|")] for line in (header, row)
        )
        row = dict(zip(columns, cells, strict=True))
        self.assertEqual(row["File"], f"`{script.VENDORED_FILE}`")
        digest = hashlib.sha256(self.output.read_bytes()).hexdigest()
        self.assertEqual(row["SHA-256"], f"`{digest}`")
        self.assertEqual(row["License"], "none")
        self.assertTrue(all(row.values()))


class Fixture(TestCase):
    def test_the_fixture_is_the_list_of_its_corpus(self):
        corpus, listed = {}, []
        for line in (FIXTURE / "corpus.txt").read_text(encoding="utf-8").splitlines():
            if line.startswith("#"):
                continue
            verdict, count, password = line.split("\t")
            self.assertEqual(password, unicodedata.normalize("NFKC", password))
            value = digits(password)
            if verdict == "listed":
                listed.append(bytes.fromhex(value[:16]))
            if count != "-":
                corpus.setdefault(int(value[:5], 16), []).append((value[5:], int(count)))
        stub = self.serve({number: range_body(lines) for number, lines in corpus.items()})
        result = self.run_script(stub, len(listed), sorted(corpus))
        self.assert_complete(stub, result, len(listed))
        made = self.output.read_bytes()
        self.assertEqual(made, b"".join(sorted(listed)), "the verdicts of corpus.txt")
        fixture = FIXTURE / "list.bin"
        found = fixture.read_bytes() if fixture.exists() else b""
        self.assertEqual(made.hex(), found.hex(), f"{fixture} is not the list of its corpus")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        refuse_other_hosts()
        sys.exit(child(sys.argv[2]))
    unittest.main()
