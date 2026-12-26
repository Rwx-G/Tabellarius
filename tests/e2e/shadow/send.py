"""Sends a message to the live server of the harness, as a client elsewhere, as many
times as the environment variable TIMES says. With HOLD it stops in the middle of the
message until the file of that name is there.

    python3 send.py <port> <sender> <recipient>... < message

Postfix takes the address of the client from it by XCLIENT, on port 25. The status
is 1 when the message is refused, and the reply is on the standard error.
"""

import os
import smtplib
import sys
import time

port, sender, *recipients = sys.argv[1:]
with smtplib.SMTP("127.0.0.1", int(port), "client.example.net", timeout=30) as peer:
    if port == "25":
        peer.ehlo()
        code, reply = peer.docmd(
            "XCLIENT", "ADDR=198.51.100.7 NAME=client.example.net HELO=client.example.net"
        )
        if code != 220:
            sys.exit(f"XCLIENT: {code} {reply!r}")
        peer.ehlo_resp = peer.helo_resp = None
    try:
        message = sys.stdin.buffer.read()
        if hold := os.environ.get("HOLD"):
            peer.mail(sender)
            for recipient in recipients:
                peer.rcpt(recipient)
            assert peer.docmd("DATA")[0] == 354
            peer.send(message[:20])
            while not os.path.exists(hold):
                time.sleep(0.1)
            peer.send(message[20:] + b"\r\n.\r\n")
            assert peer.getreply()[0] == 250
            sys.exit()
        for _ in range(int(os.environ.get("TIMES", "1"))):
            peer.sendmail(sender, recipients, message)
    except smtplib.SMTPResponseException as refused:
        sys.exit(f"{refused.smtp_code} {refused.smtp_error!r}")
