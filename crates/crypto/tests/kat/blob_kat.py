"""Independent known answers for the blob format version 1 of
tabellarius-crypto (story 1.8): sealed blobs and items, a blob id, and the
fixture `../fixtures/sealed-blob-v1.hex`; and a queue blob (story 1.15),
bound to the queue blob id its writer chose, under a server DEK.

Needs Python 3 and pyca/cryptography (`pip install cryptography`); HKDF,
HMAC and base32 come from the standard library, AES-256-GCM from
cryptography on OpenSSL. Written from the format description on the crate
root, not from the Rust code.

Run: `python3 crates/crypto/tests/kat/blob_kat.py [fixture path]`. It
prints every answer, which must match the expected values in
`crates/crypto/src/blob_tests.rs`, and rewrites the fixture (by default
`crates/crypto/tests/fixtures/sealed-blob-v1.hex`). A format version, once
released, keeps its fixture: regenerate it only while nothing is stored."""
import base64
import hashlib
import hmac
import pathlib
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def hkdf(salt, ikm, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


CHUNK = 64 * 1024
ALGORITHM_AES_256_GCM = 2
KIND_SERVER_DEK = 1
KIND_ACCOUNT_DEK = 4
BINDING_BLOB_ID = 1
BINDING_ITEM_CONTEXT = 2
BINDING_QUEUE_BLOB_ID = 3
DEK = bytes(range(0x20, 0x40))
BLOB_ID_KEY = bytes(range(0x40, 0x60))


def blob_id(plaintext):
    return hmac.new(BLOB_ID_KEY, plaintext, hashlib.sha256).digest()


def render(mac):
    return base64.b32encode(mac).decode().lower().rstrip("=")


def seal(generation, salt, plaintext, binding, kind=KIND_ACCOUNT_DEK):
    header = bytes([1, ALGORITHM_AES_256_GCM, kind]) + generation.to_bytes(3, "big") + salt
    key = hkdf(b"tabellarius dek", DEK, b"tabellarius blob sealing v1\0" + salt)
    chunks = [plaintext[i:i + CHUNK] for i in range(0, len(plaintext), CHUNK)] or [b""]
    out = header
    for index, chunk in enumerate(chunks):
        final = index == len(chunks) - 1
        nonce = index.to_bytes(12, "big")
        aad = header + index.to_bytes(8, "big") + bytes([1 if final else 0])
        if final:
            aad += binding
        out += AESGCM(key).encrypt(nonce, chunk, aad)
    return out


def seal_blob(generation, salt, plaintext):
    return seal(generation, salt, plaintext, bytes([BINDING_BLOB_ID]) + blob_id(plaintext))


def seal_item(generation, salt, plaintext, context):
    return seal(generation, salt, plaintext, bytes([BINDING_ITEM_CONTEXT]) + context)


def seal_queue_blob(generation, salt, plaintext, queue_blob_id):
    binding = bytes([BINDING_QUEUE_BLOB_ID]) + queue_blob_id
    return seal(generation, salt, plaintext, binding, KIND_SERVER_DEK)


def pattern(length):
    return bytes(i % 251 for i in range(length))


SALT = bytes(range(0x80, 0xA0))
print("blob short", seal_blob(3, SALT, b"known answer plaintext").hex())
print("blob empty", seal_blob(3, SALT, b"").hex())
print("item short", seal_item(3, SALT, b"known answer plaintext", b"kat item context").hex())
two = seal_blob(3, SALT, pattern(CHUNK + 3))
print("blob two-chunk", len(two), hashlib.sha256(two).hexdigest())
print("blob two-chunk tail", two[-(3 + 16):].hex())
print("blob id", render(blob_id(b"known answer plaintext")))
QUEUE_BLOB_ID = bytes(range(0x60, 0x80))
print("queue blob id", render(QUEUE_BLOB_ID))
print("queue blob short", seal_queue_blob(3, SALT, b"known answer plaintext", QUEUE_BLOB_ID).hex())

fixture_salt = bytes(range(0xA0, 0xC0))
fixture_plaintext = pattern(CHUNK + 100)
fixture = seal_blob(3, fixture_salt, fixture_plaintext)
default_path = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "sealed-blob-v1.hex"
path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else default_path
with open(path, "w", newline="\n") as handle:
    handle.write(fixture.hex() + "\n")
print("fixture", len(fixture), "blob id", render(blob_id(fixture_plaintext)))
