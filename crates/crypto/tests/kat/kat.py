"""Independent known answers for the key hierarchy of tabellarius-crypto
(story 1.7): HKDF per working-key label, one seal per AEAD algorithm, one
HMAC, and the wrapped-key fixture `../fixtures/wrapped-account-dek-v1.hex`;
and (story 1.10) the wrapped server lookup key fixture
`../fixtures/wrapped-lookup-key-v1.hex` with the HMAC its key computes; and
(story 5.9a) a token of a return path.

Needs Python 3 and pyca/cryptography (`pip install cryptography`); HKDF and
HMAC come from the standard library, AEAD from cryptography on OpenSSL.
Written from the format description, not from the Rust code.

Run: `python3 crates/crypto/tests/kat/kat.py`. It prints every answer; the
expected values in `crates/crypto/src/tests.rs` and the fixture's hex must
match what it prints. It writes nothing."""
import base64
import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV


def hkdf(salt, ikm, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


LABELS = [
    "tabellarius page v1",
    "tabellarius blob sealing v1",
    "tabellarius wal frame mask v1",
    "tabellarius audit mac v1",
    "tabellarius server token v1",
    "tabellarius server url v1",
    "tabellarius daily log pseudonym v1",
    "tabellarius audit pseudonym v1",
    "tabellarius activation link v1",
    "tabellarius app password v1",
    "tabellarius sending credential v1",
    "tabellarius greylist v1",
    "tabellarius bounce token v1",
]
DEK = bytes(range(0x20, 0x40))
SCOPE = b"kat scope"
for label in LABELS:
    out = hkdf(b"tabellarius dek", DEK, label.encode() + b"\0" + SCOPE)
    print(f"hkdf {label!r} {out.hex()}")

# The token of the delivery 42 under version 1 of its key (story 5.9a).
VERSION = (1).to_bytes(2, "big")
signed = b"\1" + VERSION + (42).to_bytes(8, "big")
token_key = hkdf(b"tabellarius dek", DEK, b"tabellarius bounce token v1\0" + VERSION)
token = signed + hmac.new(token_key, signed, hashlib.sha256).digest()[:16]
print("bounce token", "b+" + base64.b32encode(token).decode().rstrip("=").lower())

KEY = bytes(range(0x40, 0x60))
NONCE = bytes(range(0x60, 0x6C))
AAD = b"tabellarius known answer"
PLAINTEXT = b"known answer plaintext"
print("gcm-siv", AESGCMSIV(KEY).encrypt(NONCE, PLAINTEXT, AAD).hex())
print("gcm", AESGCM(KEY).encrypt(NONCE, PLAINTEXT, AAD).hex())
print("hmac", hmac.new(KEY, PLAINTEXT, hashlib.sha256).hexdigest())

KEK = bytes(range(0x00, 0x20))
wrapping = hkdf(b"tabellarius kek", KEK, b"tabellarius key wrapping v1")
header = bytes([1, 1, 4, 0, 0, 0, 7, 0, 0, 3])
context = b"wrapped key fixture v1"
wrap_nonce = bytes(range(0x70, 0x7C))
sealed = AESGCMSIV(wrapping).encrypt(wrap_nonce, DEK, header + context)
fixture = header + wrap_nonce + sealed
print("kek", KEK.hex())
print("fixture", len(fixture), fixture.hex())

LOOKUP_KEY = bytes(range(0x80, 0xA0))
lookup_header = bytes([1, 1, 2, 0, 0, 0, 7, 0, 0, 0])
lookup_context = b"wrapped lookup key fixture v1"
lookup_nonce = bytes(range(0xA0, 0xAC))
lookup_sealed = AESGCMSIV(wrapping).encrypt(lookup_nonce, LOOKUP_KEY, lookup_header + lookup_context)
lookup_fixture = lookup_header + lookup_nonce + lookup_sealed
print("lookup fixture", len(lookup_fixture), lookup_fixture.hex())
print("lookup hmac", hmac.new(LOOKUP_KEY, PLAINTEXT, hashlib.sha256).hexdigest())
