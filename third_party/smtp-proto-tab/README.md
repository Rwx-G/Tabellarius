<!--
Copied from: crates.io, `smtp-proto` 0.2.5
SHA-256: 142a5a642c6bd7ffd7e1b525ad6a6e9921ccef992dba4663974f8519209a00c1
Commit: f9c4edfbda406615ed70bfb073f7eb1e5a157197
Copyright (C) 2020, Stalwart Labs LLC
License: Apache-2.0 OR MIT
Changed for Tabellarius: strict framing and the fixes of an audit, listed below.
-->

# smtp-proto-tab

The parser of SMTP commands and of message data of Tabellarius, and of the replies a server gives. No I/O and no `unsafe`.

It is a fork of [`smtp-proto`](https://crates.io/crates/smtp-proto) 0.2.5 by Stalwart Labs, the last release under a permissive license. Later versions are under the AGPL: nothing is taken from them, and nobody who works on this fork reads them.

## Provenance

The header of this file gives the SHA-256 of the archive on crates.io, which is the one of the registry's index, and the commit of <https://github.com/stalwartlabs/smtp-proto> the archive names. `LICENSES/` is the directory of that archive. `src/tokens.rs` is as released; every other source file says at its top what was changed, but `src/request/address.rs` and `src/request/forwarded.rs`, written for the fork.

## What the caller must know

### Reading commands and messages

- `RequestReceiver` reads command lines, `DataReceiver` the message after `DATA`, `BdatReceiver` the chunks after `BDAT`. Each gives the same results whatever the way the stream was cut into reads, and holds at most one command line.
- Only CRLF ends a line. A line with a bare CR, a bare LF or a NUL is an error of its own, `Error::InvalidFraming`, and never a command.
- `RequestReceiver::refusal` tells that a line is refused before its end, which may never come: a peer that ends its lines with a bare LF sends none.
- **Close the connection after `Error::InvalidFraming` and `Error::InvalidChunk` of `RequestReceiver`, and go on after any other error.** After these two nobody can say what the next byte is. `InvalidChunk` is every line that starts with `BDAT` and is refused, for its size, its length or its characters: its chunk follows all the same. A long or badly encoded `RCPT` costs its sender that recipient alone.
- The longest command line is 512 bytes, plus what each extension the server offers adds. RFC 3461 (`DSN`) asks for at least 1036, and the RFC of every other extension says what it adds to `MAIL` or `RCPT`.
- A server that takes credentials has `RequestReceiver::with_credentials`, with a length of its own for the lines that hold them: `AUTH`, and the answer to a 334, which `ingest_response` reads and which is no command. Past it the error is `CredentialsTooLong`. RFC 4954 counts 12288 as enough; whoever knows the longest login and secret it takes needs less.
- `RequestReceiver` wipes each line once the next one starts, when it grows, and when it is dropped. A `ClientResponse` is wiped too, and its `Debug` shows nothing. What the caller read the line into is the caller's.
- What is read after `STARTTLS` in the same read was not protected: close the connection if there is anything. After the handshake a new `RequestReceiver` starts, so that nothing of the plain text is left in it.

### Message data

- A message with a bare CR or LF is read to its end, then refused by `InvalidFraming`, and the next command can be read. Its beginning was given out by then: drop it.
- `refusal()` of both receivers tells that a message is refused before its end. The end may never come: a CRLF that follows another CR does not start one, so after `\r\r\n` a lone dot is data, and a client whose last line ends so waits. A session that has read enough answers and closes; it cannot go on, since what comes next is still the message.
- A chunk is read even when the server refuses it, for its order, its size or anything else: the client sends it right after the command.
- A `BdatReceiver` is for one message. A client may give a message up before its last chunk, so after `RSET`, `EHLO`, `HELO` or a new `MAIL` there is a new one.
- `BINARYMIME` is neither offered nor accepted: every chunk is checked as text, and binary data has bare CR and LF. The parser reads `BODY=BINARYMIME` so that the server can refuse it.
- A NUL in message data is neither removed nor reported.

### What a command says

- An address is given as the peer wrote it, quotes included: `"user"@example.com` and `user@example.com` name one mailbox (RFC 5321, section 4.1.2), which whoever compares addresses has to see to.
- Whether an address may hold UTF-8 depends on the `SMTPUTF8` parameter, which `RCPT TO` does not carry, so the parser takes one without it. A label that is not ASCII is not converted, so whether its `xn--` form exists and fits in 63 bytes is for whoever converts it.
- The name of `EHLO`, `HELO` and `LHLO` is the rest of the line, unchecked, since some devices send names with spaces. `request::is_domain_or_literal` says whether it is what RFC 5321 asks for.
- `ORCPT` keeps its type as it was sent, whatever it is.

### The client a relay speaks for

- `XCLIENT` and `XFORWARD` are two extensions of Postfix, read as its [`XCLIENT_README`](https://www.postfix.org/XCLIENT_README.html) and [`XFORWARD_README`](https://www.postfix.org/XFORWARD_README.html) describe them. What refuses a whole command: a value that is not xtext, an address that is none, an attribute that is unknown, given twice or without a value, a value longer than 255 bytes, but for a `HELO` name, and no attribute at all. A `=` in a value is taken as it is, since Postfix does not encode it, though RFC 3461 asks for it.
- Anybody can send them, and they say who the client is: **believe them from a relay the server was told to trust, and answer anybody else as for a command nobody knows.** That is why what is wrong with one is inside its `Request`, and not an `Error` of the receiver: a peer nobody trusts learns nothing from it.
- Of what they say, the address and the `HELO` name are given out. The other attributes `EhloResponse` offers are left out, whatever they say. The ones that would name a login, or the address the client connected to, are refused like unknown ones.
- `Forwarded::Unavailable` is what the relay does not know, or a `HELO` name that is well encoded and cannot be used: one that is too long, that is not ASCII, or that holds a control character, a space or a character that Postfix would mask. Whoever talks to the relay chooses that name, and a refusal would lose the address beside it.
- `Forwarded::NotGiven` is what is not in this command, no more. How long what is given holds is for the caller, and differs. **`XCLIENT` replaces all that was known of the client: what it does not give is not known.** It holds until the next one. **`XFORWARD` commands add up until the transaction that follows them ends, then all they said is forgotten**: Postfix sends the address and the `HELO` name of one client in two commands, before each message.
- `Debug` shows which values are there, never what they are.
- An address is given as it was sent: one that is IPv4 mapped into IPv6 is not converted.

### Replies

- `Response::write` and `EhloResponse::write` give an error of kind `InvalidInput`, and write nothing, for a reply no client can read. No value adds a line to a reply but the line ends of its message.
- `esc` is all 0 in a reply without an enhanced code: a greeting, a reply to `EHLO` or `HELO`, 334 and 354.
- An LF ends a line of a reply with or without its CR: a reply is never run as a command. After an error of `ResponseReceiver` close the connection.

```rust
use smtp_proto_tab::request::receiver::{DataReceiver, RequestReceiver};
use smtp_proto_tab::{Error, Request};

let mut commands = RequestReceiver::new(512);
let mut bytes = b"DATA\r\nHello\r\n.\r\nRCPT TO:<a>\r\nNOOP\nQUIT\r\n".iter();
assert_eq!(commands.ingest(&mut bytes), Ok(Request::Data));

let mut message = Vec::new();
let mut data = DataReceiver::new(1000);
assert_eq!(data.ingest(&mut bytes, &mut message), Ok(()));
assert_eq!(message, b"Hello\r\n");

// The session goes on after this one, and ends after the next.
assert_eq!(commands.ingest(&mut bytes), Err(Error::InvalidRecipientAddress));
assert_eq!(commands.ingest(&mut bytes), Err(Error::InvalidFraming));
```
