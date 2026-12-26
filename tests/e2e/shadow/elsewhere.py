"""The host the live server sends all mail to that is for elsewhere. It takes everything
and writes the recipients to the file given: a copy that lost its way comes here, and
so does a bounce to the sender of a message.

    python3 elsewhere.py <address> <file>
"""

import socketserver
import sys

address, seen = sys.argv[1:]


class Session(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 elsewhere\r\n")
        while line := self.rfile.readline():
            command = line.strip().upper()
            if command.startswith(b"RCPT"):
                with open(seen, "ab") as file:
                    file.write(line)
            if command == b"DATA":
                self.wfile.write(b"354 go\r\n")
                while self.rfile.readline() not in (b".\r\n", b""):
                    pass
            self.wfile.write(b"250 ok\r\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


with Server((address, 25), Session) as server:
    server.serve_forever()
