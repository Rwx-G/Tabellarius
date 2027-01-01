#!/usr/bin/python3
"""A middlebox before a mail server: `middlebox.py <address of the server>`.

It passes on what each side says, on port 25, until the first record of TLS of
the client. One of more than 1,000 bytes, as a hybrid key exchange makes it, is
dropped with all that follows, and nobody is told: the connection stays open. So
do firewalls that take the first message of TLS for one packet.
"""

import socket
import sys
import threading

LIMIT = 1_000
HANDSHAKE = 22
HEADER = 5


def forward(source, sink):
    """Passes on what comes, to the end."""
    while data := source.recv(65_536):
        sink.sendall(data)
    sink.shutdown(socket.SHUT_WR)


def forward_client(client, server):
    """Passes on the lines of the client, then its TLS unless it begins too long."""
    while True:
        data = client.recv(65_536)
        if not data:
            server.shutdown(socket.SHUT_WR)
            return
        # No line of SMTP begins with this byte.
        if data[0] == HANDSHAKE:
            break
        server.sendall(data)
    while len(data) < HEADER:
        more = client.recv(65_536)
        if not more:
            return
        data += more
    length = int.from_bytes(data[3:HEADER], "big")
    if length > LIMIT:
        print(f"dropped a first record of {length} bytes", flush=True)
        while client.recv(65_536):
            pass
        server.shutdown(socket.SHUT_RDWR)
        return
    print(f"passed a first record of {length} bytes", flush=True)
    server.sendall(data)
    forward(client, server)


def quietly(work, *ends):
    """Either side may go at any time."""
    try:
        work(*ends)
    except OSError:
        pass


def serve(client, address):
    with client, socket.create_connection((address, 25)) as server:
        back = threading.Thread(target=quietly, args=(forward, server, client))
        back.start()
        quietly(forward_client, client, server)
        back.join()


def main():
    address = sys.argv[1]
    with socket.create_server(("", 25)) as listener:
        while True:
            client, _ = listener.accept()
            threading.Thread(target=quietly, args=(serve, client, address)).start()


main()
