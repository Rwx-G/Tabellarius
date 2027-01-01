"""Independent known answers for the DKIM keys of tabellarius-crypto (story
5.5a): the public key and the signature of the Ed25519 and of the 2048-bit RSA
key of `../fixtures/dkim-keys.txt`, computed by OpenSSL.

What is signed is the digest of the header of the message of RFC 8463, appendix
A.3, in its canonical form, rebuilt here. The Ed25519 signature of it is in the
RFC, which this script checks.

Needs Python 3 and pyca/cryptography (`pip install cryptography`).

Run: `python3 crates/crypto/tests/kat/dkim_kat.py`. It prints every answer; the
expected values in `crates/crypto/src/dkim_tests.rs` must match what it prints. It
writes nothing."""
import base64
import hashlib
import pathlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, utils

OF_THE_RFC = (
    "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw=="
)


def key(name):
    fixtures = pathlib.Path(__file__).parent.parent / "fixtures" / "dkim-keys.txt"
    text = fixtures.read_text(encoding="ascii").split(f"== {name}\n")[1].split("== ")[0]
    return serialization.load_pem_private_key(text.encode(), None)


def shown(data):
    return base64.b64encode(data).decode()


body = b"Hi.\r\n\r\nWe lost the game. Are you hungry yet?\r\n\r\nJoe.\r\n"
header = (
    "from:Joe SixPack <joe@football.example.com>\r\n"
    "to:Suzie Q <suzie@shopping.example.net>\r\n"
    "subject:Is dinner ready?\r\n"
    "date:Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n"
    "message-id:<20030712040037.46341.5F8J@football.example.com>\r\n"
    "dkim-signature:v=1; a=ed25519-sha256; c=relaxed/relaxed; d=football.example.com;"
    " i=@football.example.com; q=dns/txt; s=brisbane; t=1528637909; h=from : to :"
    " subject : date : message-id : from : subject : date;"
    f" bh={shown(hashlib.sha256(body).digest())}; b="
)
digest = hashlib.sha256(header.encode()).digest()
print("digest", digest.hex())

ed25519 = key("ed25519-pkcs8")
raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
print("ed25519 public", shown(ed25519.public_key().public_bytes(*raw)))
signature = shown(ed25519.sign(digest))
assert signature == OF_THE_RFC
print("ed25519 signature", signature)

rsa = key("rsa-2048-pkcs1")
spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
print("rsa public", shown(rsa.public_key().public_bytes(*spki)))
prehashed = utils.Prehashed(hashes.SHA256())
print("rsa signature", shown(rsa.sign(digest, padding.PKCS1v15(), prehashed)))
