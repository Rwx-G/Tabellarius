"""A milter that rejects a message with the line GTUBE and lets others through, in
the place of rspamd. It listens on port 11332 of the loopback.
"""

import socketserver
import struct

MARK = b"XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"


class Session(socketserver.StreamRequestHandler):
    def say(self, code, data=b""):
        self.wfile.write(struct.pack("!I", len(data) + 1) + code + data)

    def handle(self):
        body = b""
        while head := self.rfile.read(4):
            packet = self.rfile.read(struct.unpack("!I", head)[0])
            command, data = packet[:1], packet[1:]
            if command == b"O":
                # Its version, no change to messages, every step.
                self.say(b"O", struct.pack("!III", 6, 0, 0))
            elif command == b"Q":
                return
            elif command in b"DK":
                # Macros and the end of a connection have no answer.
                pass
            elif command == b"A":
                body = b""
            elif command == b"E":
                if MARK in body + data:
                    self.say(b"y", b"550 5.7.1 spam\0")
                else:
                    self.say(b"c")
                body = b""
            else:
                if command == b"B":
                    body += data
                self.say(b"c")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


with Server(("127.0.0.1", 11332), Session) as server:
    server.serve_forever()
