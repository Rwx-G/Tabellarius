# The host of the content of messages

Author: Romain G.

A mail is written by a stranger. The server cleans its HTML, and serves it on another host than the webmail, the Content origin: should something hostile pass the cleaning, it finds no session there, no cookie and no page to act on.

## The default name

The server serves that content under `content.` followed by its mail host, `content.mail.example.com` for `mail.example.com`. Publish the same A and AAAA records for it as for the mail host. The server asks for its certificate with its own names.

This is another origin than the webmail for a browser: its pages cannot read those of the webmail, and the cookie of a session, whose name starts with `__Host-`, is not sent there. Two things are shared all the same, since both names are of one site:

- A browser may run both in one process. A fault of the browser itself that a picture sets off would then be closer to the webmail.
- A cookie that something else sets for the parent domain, `mail.example.com` or `example.com`, is sent to both. The server sets none, and reads none on this host.

## A domain of its own

A name in another registrable domain, one that serves nothing else, removes both. Register the domain, publish the addresses of the server for the name, then:

```sh
tabellarius admin config set content.host_name usercontent.example.net --reason "a domain of its own"
```

Restart the server. It asks for a certificate for the new name, serves the content there, and serves nothing under the old one. The change is in the audit log. An empty value goes back to the default, unless a Hosted domain has taken that name since.

- The server cannot check that two names are of different registrable domains. `content.example.com` beside `mail.example.com` is a name like the default one.
- A name that the server already has for something else is refused: the mail host, or a name of a Hosted domain, whose MTA-STS policy or client host would be gone. Should a Hosted domain take the name before the restart, the server starts with the default one and says so in its log.
- `Strict-Transport-Security` covers this name alone, not what is below it.

## Port 80

The server redirects the plain HTTP of its other names to HTTPS. This host refuses it, with `403` and without a word: a redirection would repeat the path in the clear. Port 80 only has to stay open for the challenges of the certificate.

## A proxy in front

A URL of this host opens what it names for whoever has it, for ten minutes at the most. It holds no address, no subject and no file name, but it is a key as long as it lives. The server never logs one.

- **Do not log the path** of the requests to this host in a proxy, a load balancer or a monitoring tool. In nginx, `access_log off;` in the `server` block of the name. Mind the error log too, which repeats the request.
- **Do not cache** the answers. They say `Cache-Control: no-store`.
- **Leave the headers as they are.** `Content-Security-Policy`, `Referrer-Policy`, `X-Content-Type-Options`, `Cross-Origin-Resource-Policy` and `Strict-Transport-Security` protect the reader. The first one names the web host as the only page that may frame a message, and for a message of the sample of the [Shadow mode](shadow-mode.md) the origins of the listener `admin` alone.
- **Pass the name of the handshake** (SNI) and the `Host` header as they came. The server answers a request for the name of its handshake alone.
- **Let a download take its time.** The server allows for a slow link, and a proxy with a shorter limit cuts large files. It ends an answer that is read more slowly than 500 kbit/s when its time is over: at least 30 seconds for a page, and 10 minutes for a file.

A URL also stays in the history of a browser when a file is opened in a tab. After ten minutes it opens nothing. A User who signs out leaves the ones that were given out until then, and an account that is suspended or closed ends them at once.

## Old browsers

A message opens in a frame of the webmail, or of the page that labels the sample, and nowhere else. The browser says so itself, in the header `Sec-Fetch-Dest`. One that does not send it, before Chrome 80, Firefox 90 and Safari 16.4, gets an empty frame: the server cannot tell the frame from a link that somebody sent. The pictures and the downloads work there. A browser that sends it gets a picture for a page alone, not in a window or a frame.

## What the server answers

| Status | Reason |
| --- | --- |
| 403 | The URL is not one of this server, its time is over, its account is suspended or closed, a message was opened outside of a frame or a picture outside of a page, or the request came to port 80 |
| 404 | The message or the part is gone |
| 415 | The part is not a PNG, JPEG, GIF or WebP picture, or it is too large to be shown. It can still be downloaded |
| 500 | The bytes on the disk are damaged. The log has the id of the message |
| 503 | Too much is asked for at once, or the disk has no room for a long page, which the log says. The browser may ask again after the seconds of `Retry-After` |

An answer that stops before its end was cut on purpose:

- The rest of the file did not authenticate, or could not be read. The log says it.
- The account was suspended or closed meanwhile.
- It was read too slowly.
- A later frame of a GIF is too large to be shown. The download has all of it.
