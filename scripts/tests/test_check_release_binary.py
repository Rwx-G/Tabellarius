"""Tests of scripts/check_release_binary.py, on small ELF files made here."""

import hashlib
import pathlib
import struct
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))

import check_release_binary as checked  # noqa: E402

LOADED = checked.SECTION_LOADED
WRITABLE = checked.SECTION_WRITABLE
DATA = b"embedded" * 4
PAGES = [("index.html", b"<!doctype html>"), ("index-1.js.br", b"\x1b\x07script")]
DIGEST = hashlib.sha256(DATA).hexdigest()
TEST_PATH = checked.test_resolv_conf(checked.TEST_HARNESS.read_text(encoding="utf-8"))


def elf(*sections):
    """An ELF file with `sections`: the flags and the bytes of each."""
    body = b""
    headers = []
    for flags, content in sections:
        headers.append(
            struct.pack("<IIQQQQ24x", 0, 1, flags, 0, 64 + len(body), len(content))
        )
        body += content
    start = b"\x7fELF\x02\x01".ljust(0x28, b"\0") + struct.pack("<Q", 64 + len(body))
    start = start.ljust(0x3A, b"\0")
    start += struct.pack("<HHH", 64, len(headers), 0)
    return start + body + b"".join(headers)


def problems(binary, digest=DIGEST):
    """Those of `binary` once pages are added to it."""
    binary += b"".join(data for _, data in PAGES)
    return list(checked.problems(binary, [("list", DATA, digest)], TEST_PATH, PAGES))


class ReleaseBinary(unittest.TestCase):
    def test_data_in_a_read_only_section_passes(self):
        binary = elf((LOADED, b"code"), (LOADED, b"a" + DATA + b"b"))
        self.assertEqual(problems(binary), [])

    def test_data_the_server_could_write_to_or_does_not_load_is_refused(self):
        for flags in (LOADED | WRITABLE, 0):
            found = problems(elf((flags, DATA)))
            self.assertEqual(len(found), 1)
            self.assertIn("read-only section", found[0])

    def test_data_over_two_sections_is_refused(self):
        found = problems(elf((LOADED, DATA[:9]), (LOADED, DATA[9:])))
        self.assertIn("read-only section", found[0])

    def test_data_that_is_absent_or_there_twice_is_refused(self):
        self.assertIn("0 times", problems(elf((LOADED, DATA[1:])))[0])
        twice = elf((LOADED, DATA + b"-" + DATA))
        self.assertIn("2 times", problems(twice)[0])

    def test_a_binary_built_for_the_tests_is_refused(self):
        self.assertTrue(TEST_PATH.startswith("/"))
        found = problems(elf((LOADED, DATA + TEST_PATH.encode())))
        self.assertEqual(len(found), 1)
        self.assertIn("built for the tests", found[0])

    def test_a_binary_with_other_pages_or_none_is_refused(self):
        data_sets = [("list", DATA, DIGEST)]
        binary = elf((LOADED, DATA))
        for altered, missing in ((b"", PAGES), (PAGES[0][1] + b"\x1b\x07other", PAGES[1:])):
            found = list(checked.problems(binary + altered, data_sets, TEST_PATH, PAGES))
            self.assertEqual(len(found), len(missing))
            for problem, (name, _) in zip(found, missing):
                self.assertIn(f"`{name}`", problem)

    def test_the_pages_of_a_build_are_the_shell_and_all_it_loads(self):
        with tempfile.TemporaryDirectory() as made:
            directory = pathlib.Path(made)
            (directory / "assets").mkdir()
            for name in ("index.html", "licenses.md", "assets/a.js", "assets/a.js.br"):
                (directory / name).write_text(name)
            names = [name for name, _ in checked.built_pages(directory)]
            self.assertEqual(names, ["index.html", "a.js", "a.js.br"])

    def test_another_digest_than_that_of_the_row_is_refused(self):
        found = problems(elf((LOADED, DATA)), "0" * 64)
        self.assertIn("digest", found[0])

    def test_a_file_the_build_makes_a_table_of_is_looked_for_as_that_table(self):
        [name] = checked.TABLES
        data = "\ufeff0042 ;\t0043 ;\tMA\n# 0044 ;\n1D400 ;\t0041 ;\tMA\n0030 ;\t004F ;\tMA\n"
        data = data.encode()
        rows = [(name, data, hashlib.sha256(data).hexdigest())]
        table = struct.pack("<3I", 0x30, 0x42, 0x1D400)
        self.assertEqual(
            list(checked.problems(elf((LOADED, table)), rows, TEST_PATH, [])), []
        )
        for held, wrong in ((data, "0 times"), (table * 2, "2 times")):
            [found] = checked.problems(elf((LOADED, held)), rows, TEST_PATH, [])
            self.assertIn(wrong, found)
        [found] = checked.problems(elf((LOADED | WRITABLE, table)), rows, TEST_PATH, [])
        self.assertIn("read-only section", found)

    def test_each_file_made_into_a_table_has_a_row_and_characters(self):
        text = (SCRIPTS.parent / "THIRD_PARTY.md").read_text(encoding="utf-8")
        files = [file for file, _ in checked.embedded_data(text)]
        for file, table in checked.TABLES.items():
            self.assertIn(file, files)
            self.assertTrue(table((SCRIPTS.parent / file).read_bytes()))

    def test_a_binary_of_80_megabytes_is_refused(self):
        empty = len(elf((LOADED, DATA), (0, b"")))
        room = 80_000_000 - empty - sum(len(data) for _, data in PAGES)
        largest = elf((LOADED, DATA), (0, bytes(room - 1)))
        self.assertEqual(problems(largest), [])
        over = elf((LOADED, DATA), (0, bytes(room)))
        self.assertIn("80000000 bytes", problems(over)[0])

    def test_the_table_of_the_repository_has_the_password_list(self):
        text = (SCRIPTS.parent / "THIRD_PARTY.md").read_text(encoding="utf-8")
        files = [file for file, _ in checked.embedded_data(text)]
        self.assertIn("crates/auth/data/breached-passwords.bin", files)


if __name__ == "__main__":
    unittest.main()
