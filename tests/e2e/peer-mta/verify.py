#!/usr/bin/python3
"""usage: verify.py <log>

Adds a line to <log> for each DKIM signature of the message on standard input,
from the top, as dkimpy finds it: the id of the message, the domain of the
signature, its algorithm, and `pass` or `fail`.
"""

import sys

import dkim

# Postfix gives a message to a command with the line ends of Unix.
message = sys.stdin.buffer.read().replace(b"\n", b"\r\n")
headers = [(name.lower(), value.strip()) for name, value in dkim.DKIM(message).headers]
message_id = next(value for name, value in headers if name == b"message-id")
lines = []
for index in range(sum(name == b"dkim-signature" for name, _ in headers)):
    verifier = dkim.DKIM(message)
    try:
        result = "pass" if verifier.verify(index) else "fail"
    except dkim.DKIMException as error:
        print(error, file=sys.stderr)
        result = "fail"
    fields = verifier.signature_fields
    words = [message_id, fields.get(b"d", b"-"), fields.get(b"a", b"-")]
    lines.append(f"{b' '.join(words).decode()} {result}\n")
with open(sys.argv[1], "a", encoding="ascii") as log:
    log.write("".join(lines) or f"{message_id.decode()} unsigned\n")
