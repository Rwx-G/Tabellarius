"""Independent known answers for the audit log of tabellarius-audit (story
2.2): the encoding of an entry, its MAC, and the MAC of the row recording it
as the last.

Needs Python 3 alone. Written from the format description in
`crates/audit/src/chain.rs`, not from the Rust code.

Run: `python3 crates/audit/tests/kat/kat.py`. It prints every answer; the
expected values in `crates/audit/src/family.rs` must match what it prints.
It writes nothing."""
import hashlib
import hmac

# The lookup key of the wrapped-key fixture of tabellarius-crypto.
KEY = bytes(range(0x80, 0xA0))
AT_UNIX_MS = 1_796_515_200_000
PSEUDONYM = "00112233445566778899aabbccddeeff"


def integer(value):
    return value.to_bytes(8, "big", signed=True)


def text(value):
    if value is None:
        return b"\0"
    value = value if isinstance(value, bytes) else value.encode()
    return b"\1" + len(value).to_bytes(4, "big") + value


def mac(data):
    return hmac.new(KEY, data, hashlib.sha256).digest()


def answers(name, previous, position, generation, texts, weakens_security):
    entry = b"tabellarius audit entry v1\0" + text(previous)
    entry += integer(position) + integer(generation) + integer(AT_UNIX_MS)
    entry += b"".join(text(value) for value in texts) + integer(weakens_security)
    entry_mac = mac(entry)
    end = b"tabellarius audit end v1\0" + integer(position) + integer(generation) + text(entry_mac)
    print(name, "encoding", entry.hex())
    print(name, "mac", entry_mac.hex())
    print(name, "end mac", mac(end).hex())


# The texts: actor kind, actor, reason, client, action, target kind, target,
# old value, new value.
answers(
    "every field",
    b"\x11" * 32,
    2,
    1,
    ["account", PSEUDONYM, "golden fixture", "tabellarius tests", "setting.change", "account", PSEUDONYM, "1500ms", "3s"],
    1,
)
answers(
    "few fields",
    bytes(32),
    1,
    1,
    ["system", None, None, None, "setting.change", "account", PSEUDONYM, None, None],
    0,
)
