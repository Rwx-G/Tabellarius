"""Checks the release binary, for the release tier of scripts/check.sh:

    python3 scripts/check_release_binary.py <binary>

The binary is under 80 MB (NFR-8), and each file of the `Embedded data` table
of THIRD_PARTY.md is in it once, with the digest of its row, in a section the
running server cannot write to. It reads the resolv.conf of its host, and not
the one the binaries of the tests are built with.
"""

import hashlib
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINARY_LIMIT_BYTES = 80_000_000

# Where the path of the resolv.conf of the tests is said.
TEST_HARNESS = ROOT / "crates/tabellarius/src/process_tests/harness.rs"
TEST_RESOLV_CONF = re.compile(r'const NO_RESOLV_CONF: &str = "([^"]+)";')

SECTION_TYPE_NO_BITS = 8
SECTION_WRITABLE = 1
SECTION_LOADED = 2


def read_only_sections(binary):
    """The start and end in the file of each section that is loaded and not
    writable, for an ELF file of a 64-bit little-endian machine."""
    if binary[:6] != b"\x7fELF\x02\x01":
        raise ValueError("not an ELF file for a 64-bit little-endian machine")
    (table,) = struct.unpack_from("<Q", binary, 0x28)
    size, count = struct.unpack_from("<HH", binary, 0x3A)
    for index in range(count):
        _, kind, flags, _, start, length = struct.unpack_from(
            "<IIQQQQ", binary, table + index * size
        )
        loaded = flags & SECTION_LOADED and kind != SECTION_TYPE_NO_BITS
        if loaded and not flags & SECTION_WRITABLE:
            yield start, start + length


def embedded_data(third_party):
    """The file and the digest of each row of the `Embedded data` table."""
    table = third_party.split("\n## Embedded data\n")[1].split("\n## ")[0]
    lines = [line for line in table.splitlines() if line.startswith("|")]
    header, _, *rows = [
        [cell.strip() for cell in line.strip("|").split("|")] for line in lines
    ]
    file, digest = header.index("File"), header.index("SHA-256")
    return [(row[file].strip("`"), row[digest].strip("`")) for row in rows]


def test_resolv_conf(harness):
    """The path of the resolv.conf of the tests, from the source `harness`."""
    (path,) = TEST_RESOLV_CONF.findall(harness)
    return path


def problems(binary, data_sets, test_path):
    """What is wrong with `binary`, which must hold `data_sets`: the name,
    the bytes and the recorded digest of each. `test_path` is what only a
    binary of the tests holds."""
    if test_path.encode() in binary:
        yield f"the binary was built for the tests: it reads {test_path}"
    if len(binary) >= BINARY_LIMIT_BYTES:
        yield f"the binary has {len(binary)} bytes, not under {BINARY_LIMIT_BYTES}"
    sections = list(read_only_sections(binary))
    for name, data, digest in data_sets:
        found = [match.start() for match in re.finditer(re.escape(data), binary)]
        if len(found) != 1:
            yield f"`{name}` is in the binary {len(found)} times, not once"
            continue
        start, end = found[0], found[0] + len(data)
        if hashlib.sha256(binary[start:end]).hexdigest() != digest:
            yield f"`{name}` is not in the binary with the digest of its row"
        if not any(first <= start and end <= last for first, last in sections):
            yield f"`{name}` is not in a read-only section of the binary"


def main(path):
    binary = pathlib.Path(path).read_bytes()
    print(f"{path} has {len(binary)} bytes")
    rows = embedded_data((ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8"))
    data_sets = [(file, (ROOT / file).read_bytes(), digest) for file, digest in rows]
    test_path = test_resolv_conf(TEST_HARNESS.read_text(encoding="utf-8"))
    found = list(problems(binary, data_sets, test_path))
    for problem in found:
        print(f"FAIL: {problem}", file=sys.stderr)
    if not found:
        for file, digest in rows:
            print(f"it holds `{file}` once, read-only, with SHA-256 {digest}")
    return 1 if found else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 scripts/check_release_binary.py <binary>")
    sys.exit(main(sys.argv[1]))
