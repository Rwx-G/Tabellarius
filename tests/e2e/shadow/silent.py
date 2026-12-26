"""A server that takes connections at the address and port given and hangs for ever
once it reached a stage: `connection`, or the command it does not answer, or
`handshake`, `body` and `end` of the message. At the stage `drip` it answers a byte
at a time, and at `trickle` it reads the message a little at a time, for ever.

    python3 silent.py <address> <port> <stage> <certificate> <key>
"""

import contextlib
import socket
import ssl
import sys
import threading
import time

address, port, stage, certificate, key = sys.argv[1:]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certificate, key)


def hang(at):
    if stage == at:
        time.sleep(3600)


def serve(peer):
    # The client goes away when it gives the copy up.
    with contextlib.suppress(OSError):
        converse(peer)


def converse(peer):
    hang("connection")
    peer.sendall(b"220 mx.test ESMTP\r\n")
    is_secure = False
    while True:
        line = b""
        while not line.endswith(b"\n"):
            byte = peer.recv(1)
            if not byte:
                return
            line += byte
        command = line.split()[0].decode().lower()
        # The client says it again once the connection is secure.
        hang(command + "-again" if command == "ehlo" and is_secure else command)
        if stage == "drip":
            for byte in b"250-" + b"x" * 400:
                peer.sendall(bytes([byte]))
                time.sleep(2)
        if command == "ehlo":
            offered = b"250-XFORWARD NAME ADDR PROTO HELO\r\n" if is_secure else b"250-STARTTLS\r\n"
            peer.sendall(b"250-mx.test\r\n" + offered + b"250 8BITMIME\r\n")
        elif command == "starttls":
            peer.sendall(b"220 go\r\n")
            hang("handshake")
            peer = context.wrap_socket(peer, server_side=True)
            is_secure = True
        elif command == "data":
            peer.sendall(b"354 go\r\n")
            hang("body")
            text = b""
            while not text.endswith(b"\r\n.\r\n"):
                if stage == "trickle":
                    time.sleep(1)
                    peer.recv(4096)
                    continue
                text = text[-4:] + peer.recv(65536)
            hang("end")
        else:
            peer.sendall(b"250 ok\r\n")


with socket.socket() as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # A long message does not fit, for one that nobody reads.
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    listener.bind((address, int(port)))
    listener.listen(100)
    while True:
        threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
