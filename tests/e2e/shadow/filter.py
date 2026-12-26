"""A content filter that changes nothing and knows no extension of SMTP, so that what
Postfix asks about delivery notices is lost in it. It takes mail on port 10026 of the
loopback and gives it back on port 10025.
"""

import smtplib
import socketserver


class Session(socketserver.StreamRequestHandler):
    def say(self, text):
        self.wfile.write(text + b"\r\n")

    def handle(self):
        self.say(b"220 filter")
        sender, recipients = "", []
        while line := self.rfile.readline():
            command = line.split(b":")[0].strip().upper()
            address = line.partition(b"<")[2].partition(b">")[0].decode()
            if command == b"MAIL FROM":
                sender, recipients = address, []
            elif command == b"RCPT TO":
                recipients.append(address)
            elif command == b"DATA":
                self.say(b"354 go")
                text = b""
                while (line := self.rfile.readline()) != b".\r\n":
                    text += line[1:] if line.startswith(b".") else line
                with smtplib.SMTP("127.0.0.1", 10025, "filter") as back:
                    back.helo("filter")
                    back.sendmail(sender, recipients, text)
            elif command.startswith(b"EHLO"):
                self.say(b"502 not here")
                continue
            elif command == b"QUIT":
                self.say(b"221 bye")
                return
            self.say(b"250 ok")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


with Server(("127.0.0.1", 10026), Session) as server:
    server.serve_forever()
