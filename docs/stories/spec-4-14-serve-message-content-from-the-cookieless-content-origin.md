---
title: 'Story 4.14: Serve message content from the cookieless Content origin'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/docs/stories/spec-4-6-sanitize-message-html-and-css.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Story 4.6 cleans a page, but nothing serves it. A message shown on the origin of a session could act in its name.

**Approach:** A new crate, `content`, signs short-lived URLs and serves what they name, on the Content origin alone. A browser test opens the corpus of story 4.6 there. Every criterion of story 4.14 in `docs/prd/epics.md` applies, but for the departures below.

**Departures from the epic:**
- `frame-ancestors` has the web host alone. The admin listener and its origin come with story 4.16, which adds it.
- The Shadow sample is a principal of the URL format, tested as such. Nothing issues or opens one before 4.15 and 4.16.

## Boundaries & Constraints

**Always:**
- **URL.** `https://<content host>/<token>`. The token is base64url of a fixed length: format, server DEK generation, purpose, principal, message, part, expiry, then an HMAC-SHA-256 of all of it. The purposes are page, image and download. The key is `MacLabel::ServerUrlKey` with a scope of its own, so no other signed URL of the server fits.
- **Check.** Length, then the MAC in constant time, then the format, the purpose and the expiry. Nothing is read from the store before. An expiry more than 10 minutes ahead is refused too, for a clock set back. The binary then says whether the account may be read: one that is suspended or closed is refused.
- **Lifetime.** 10 minutes, or less when the caller asks. It is checked when a request starts. The URL works as often as it is asked until then: whoever has it can read the object.
- **Rotation.** The generation in the token chooses the key. A new generation changes nothing for live URLs. Retiring the old one ends them early.
- **Page.** UTF-8, `<!DOCTYPE html>`, a sheet of ours, then the parts of the body in the order of `htmlBody` (RFC 8621, section 4.1.4): HTML cleaned, text escaped, inline images. The sources together have `HTML_SOURCE_MAX_BYTES`; what is cut ends with `[...]`.
- **Images of the page.** The rewriter keeps links and signs a `cid:` that names a part of the same message, with the expiry of the page, for `Image` and `StyleImage`. It blocks the rest, `data:` included.
- **Headers of the page.** `default-src 'none'; img-src <content origin>; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors <web host>; sandbox allow-popups allow-popups-to-escape-sandbox`. The origin is written in full, since `'self'` is not sure to match in a sandboxed frame. `X-DNS-Prefetch-Control: off`.
- **Page in a frame only.** A request for a page whose `Sec-Fetch-Dest` is there and is not `iframe` is refused. Otherwise any User could send a link that shows a page of their own under the name of the server.
- **Image.** PNG, JPEG, GIF and WebP, by their first bytes, never by what the message says. Its size in pixels is read from its header and bounded. Anything else is refused.
- **Download.** A part, or the whole message as `.eml`. The type is always `application/octet-stream`. The name goes in `filename`, in ASCII, and in `filename*` (RFC 8187), both written from an allow list of bytes. It has no path separator, no control character and no leading dot, and keeps its extension when cut.
- **Every answer of this host**, refusals too: `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security` without subdomains. Images and downloads have `default-src 'none'; sandbox`. `Cross-Origin-Resource-Policy` is `same-origin`, but `cross-origin` on images: a sandboxed frame has no origin, so its own images would be blocked.
- **No cookie** is set or read.
- **Reading.** Images and downloads are decoded as they are sent, one blob chunk at a time. The first chunk is authentic before the status is sent. A failure after that cuts the connection, never ends the body as if it were whole.
- **Limits**, in `types::limits`: 2 pages cleaned at once, 1 for each principal; memory of the reads in all and for each principal; answers under way for each principal. A request waits within `WEB_REQUEST_TIMEOUT`, then gets 503 with `Retry-After`.
- **Slow links.** A download may outlive `WEB_CONNECTION_LIFE`, up to the time its size takes at `SMTP_SLOWEST_LINK_BITS`.
- **Host.** The routes exist when the name of the handshake has the role `Content`, and nowhere else. A request for another host stays 421.
- **Setting `content.host_name`,** empty by default for `content.<mail host>`. It weakens security, so it is audited, and needs a restart. The host set takes it, so certificates, routing and DNS checks follow. The name of the mail host is not taken: the default stays, with an error in the log.
- No token, file name or address of a message in a log or a `Debug` form.

**Never:**
- A remote fetch, the image proxy, a session, an admin listener, a command that prints a URL, Range requests, HTTP/2, SVG or PDF shown, a new Rust dependency.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Altered | any byte of the token, account included | 403, empty body, no read of the store | N/A |
| Expired | 10 minutes and 1 ms | 403, empty | N/A |
| Destroyed since | message or part gone | 404, empty | N/A |
| Damaged blob | first chunk / a later one | 500 / connection cut | logged with the message id |
| Hostile name | `a"\r\nX: y`, `../é.exe`, none | one header; `é.exe`; `attachment` | N/A |
| Disguised image | HTML or SVG named `image/png` | 415, empty | N/A |
| Large image | 60,000 x 60,000 pixels in 1 KB | 415, still a download | N/A |
| `HEAD`, `POST` | valid URL | headers alone; 405 | N/A |
| Wrong host | the path on the mail host, or `Host` other than the handshake | 404; 421 | N/A |

</frozen-after-approval>

## Code Map

- `crates/http/src/web.rs:59` `SecureWeb::after_handshake`: one name for each connection, HTTP/1.1 alone
- `crates/tabellarius/src/listeners.rs` `for_a_life`: cuts a connection after 10 minutes
- `crates/crypto/src/working.rs` `MacLabel::ServerUrlKey`, first used here
- `crates/store/src/keyed.rs:106` `log_pseudonym_key`: the pattern for a key out of the store
- `crates/store/src/message_reads.rs` `look_at_bytes`, `look_at_message`: they start from a Mailbox and a UID; `Store::message` reads a row by its id, and its bytes need a reader of their own
- `crates/store/src/message.rs:187` `MessagePart`: ranges, encoding, `content_id` and `file_name` of each part, so nothing is parsed again
- `crates/mime/src/transfer.rs` `Decoding`: decodes in pieces; `charset.rs:120` `body` is private
- `crates/imap/src/connection/fetch.rs`: jobs of one chunk
- `tests/e2e/sut/Dockerfile` target `mail`: a test executable that runs in the harness

## Tasks & Acceptance

**Execution:**
- [x] `crates/types` -- limits; `HostSet` with a content name
- [x] `crates/store` -- URL keys by generation; a message by its id
- [x] `crates/mime` -- text of decoded bytes; header check of the four image types (type, size in pixels, animated or not), which story 4.7 needs too, with a fuzz target
- [x] `crates/content` -- tokens, rewriter, order of the body parts, page, images, downloads, router; fuzz target for the token and the file name
- [x] `crates/http`, `crates/tabellarius` -- mount, setting, whether an account may be read, longer life of a download
- [x] `tests/e2e/browser/`, `run.sh browser`, nightly job -- below
- [x] `docs/operations/content-origin.md`, `docs/testing.md`, `docs/security/threat-model.md`, `CHANGELOG.md`

**Acceptance Criteria:**
- Given a token, when any one of its bits is changed, then it is refused. A key the store does not give, as that of a retired generation, has the same answer
- Given a signed URL, when the server is killed and started again within its time, then it serves the same bytes
- Given a server DEK generation, when another replaces it, then live URLs work, and once it is retired they are refused
- Given random file names, when they are written, then the header parses as one `attachment` with two parameters, and `filename*` gives the cleaned name
- Given the largest message, when it is downloaded, then memory stays within its limit, and the bytes are those that were sent
- Given a trace-level log of the browser run, then no token is in it
- Given `content.host_name` in another domain, when the server restarts, then pebble certifies the name, it serves the content, and the old name does not

**Browser test.** For each file of `crates/mime/tests/markup`, in Firefox, Chromium and WebKit, four forms of the page:
1. As served.
2. The message as it came, under our headers: what the policy holds alone.
3. The cleaned page without our headers nor sandbox: what the filter holds alone.
4. The message as it came, without either: the control.

In 1 and 3, no dialog, no error of a script, no window, and no connection or DNS query but to the two hosts. In 2, no script runs, and a query the policy lets out, as a hint to connect may be, is listed. In 4, a script and a request have to be seen in each browser, or the test fails; it lists the payloads that did nothing in any. The page is resized, printed, set to dark, hovered and gone through by the keyboard, so that conditional styles apply. In 1, a `cid:` image is seen to load, and no request to the Content origin has a cookie though the web host set one.

## Design Notes

**The URL is a bearer capability.** The origin has no cookie, so it cannot know who asks. "Refused for another principal" means that a token opens an object of its own principal alone, and that naming another breaks the MAC. Frames are loaded again, so it is not for a single use. A session that ends leaves its URLs up to 10 minutes; the threat model says so.

**For 4.16: the audit of a read by an Administrator** is written when the URL is issued, before it is given out. An entry for each request would count reloads, and one at the first use needs a state. Here, `issue` takes an account alone; 4.16 adds the form that takes an actor and records, and it is the only one for the sample.

**For whoever embeds the page:** `<iframe sandbox="allow-popups allow-popups-to-escape-sandbox" referrerpolicy="no-referrer">`. Without the second flag, the sites that links open are sandboxed too.

**Images of a style, for the proxy of epic 17.** They tell the sender nothing here: only our host is asked, for parts of the message. A remote one would tell the size of the window, the colours, printing and the place of the mouse, so the proxy has to refuse `StyleImage`, or load all of them whatever applies.

**Not sent.** `Permissions-Policy` and `Cross-Origin-Opener-Policy`: the page has no script and no opener to limit. `Accept-Ranges`: the URL would expire before most resumes.

**What a picture can still do.** It reaches the decoder of the browser, as in any webmail. The bound in pixels stops the cheap ones. With the default name, the Content origin is the same site as the web host, so a browser may put both in one process, and cookies set for the parent domain would reach it. Ours are not (`__Host-`). A separate registrable domain removes both; the server cannot check that a name is one, having no list of public suffixes.

**Browsers.** `mcr.microsoft.com/playwright:v1.66.0-noble`, pinned to `sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe`, and the npm package `playwright` 1.66.0 with a lock file. Both are under Apache-2.0; the browsers inside are under MPL-2.0 (Firefox), BSD (Chromium) and LGPL or BSD (WebKit). Nothing of it is shipped. It takes about 3.6 GB on disk. Debian packages no driver for Firefox. The site under test is a test executable of ours. The image is a download of about 1 GB. On 4 processors, the browsers take about 10 minutes, 3 to 4 each, after the build of the server. The nightly job has a limit of 60 minutes, since it builds from nothing and pulls the image.

## Spec Change Log

- **A page without `Sec-Fetch-Dest` is refused too.** The approved text let it through, and the approval asked for safe rather than handy: an old browser shows an empty frame. `docs/operations/content-origin.md` says so.
- **The header check of the pictures** also tells an animated one, for story 4.7.
- **The memory of the reads** is taken from that of the deliveries: the peak of NFR-2 had no room for a reserve of its own. Making a page takes from the share of the large messages, sending any answer from that of the small ones.
- **The order of the body parts** is in `content`, its one user, not in `mime`.
- **A closed store** cannot be reached through the API: `Store::close` takes the store, which `Content` shares. The criterion now names the case that can be, by the same path.
- **The browser test has an authority of its own**, not pebble: what it tests does not depend on who signed. `run.sh acme` has the certificate of `content.host_name`.
- **Form 3 is without the headers alone**: the frame of form 1 has no attribute, so that the headers are what is tested. The attributes advised above have a case of their own.
- **What the headers let out alone**, for a message that was not cleaned: with a hint of the message, Firefox looks its name up and WebKit connects to it. Chromium does neither. The cleaning drops the hints, so nothing leaves the page that is served.
- **`THIRD_PARTY.md` has no row for the browsers**: nothing of them is copied into the repository or shipped, and that file is for what is.

After the review:

- **A page is read from the spool.** A page that waited for its reader in the memory of the large messages kept a message of 50 MB out for as long as it was read. Now that memory is only held while the page is made. A page of up to `CONTENT_PAGE_IN_MEMORY_BYTES` stays in memory, a longer one is sealed in a file of the spool, and both are sent from the few pieces every answer has. The two other ways were refused: a small budget of its own would let one page of 8 MiB take it whole, and giving a page up when a message waits would cut readers who do nothing wrong, on any busy server.
- **The making of a page stands in no queue.** The memory of the large messages is given in order, so a page that waited there would hold up what comes after it. It looks for free memory every `CONTENT_MEMORY_POLL` instead, and finds none while a message waits.
- **What is sent slowly** is counted with the messages that are judged, so those that wait for nobody keep their part.
- **An answer has an end**, not only a longer life: `SentWithin` is when the connection is cut, whatever the peer reads meanwhile.
- **Places are kept for whoever has none**: `CONTENT_SENT_MAX` answers in all, of which `CONTENT_SENT_MORE_MAX` for those who have one already.
- **`content.host_name`** is checked against every name, those of the Hosted domains included, when it is changed (422) and at the start.
- **A picture** is refused with a `Sec-Fetch-Dest` other than `image`. Every frame of a GIF counts for the bound in pixels. The ones after the first bytes are read as they are sent, and the answer is cut before a frame that is too large.
- **The header of a picture** gives the screen of a GIF as its size, whatever number of bytes is read, so that the layer that hashes pictures (4.9) can use the same reader: `PictureType::of` for the format, `PictureHeader::read` for the sides. `GifFrames` has what the frames take.
- **An account that is suspended** reads no further than the piece under way.
- **Port 80** refuses the content host and redirects nothing of it, but for the challenges of the certificate.
- **400 and 431 without our headers.** `hyper` writes the answers to a request it cannot read by itself, before any service is called, and has no setting for their headers. They have no body and nothing of the request, so there is nothing to keep, to frame or to refer from. The 503 of a request that takes too long is never given here: the content has a shorter limit of its own, which an assertion in `types::limits` holds.

After the second review:

- **A page has its turn.** What stands above, that it only looks for free memory, let mail that keeps coming shut every page out. It looks for `CONTENT_MEMORY_LOOK`, then waits in a queue of its own beside that of the large messages (`crates/delivery/src/large.rs`). One page at a time goes before the next message, and that message before the next page. While what the next message needs is held by messages that are judged, the pages use the rest.
- **A page asks for the memory of its text**, by the lengths in the row of the message, not for the most a page may take. `html_memory_max_bytes` says what cleaning a text of a length may take, and the cost tier holds texts of each length to it. The message is looked up again once the page has its turn, since it may be gone by then.
- **`CONTENT_KEPT_BYTES`** are kept for the answers, which messages that are judged cannot take.
- **A full disk** is 503 with `Retry-After`, and a line of the log about the disk, apart from the one about damage.
- **An empty `content.host_name`** is judged as the default name it stands for.
- **A short page** is sent in pieces too, and the right to read is asked for before each one.
- **One reader of picture headers.** The reader of 4.9 is folded into `PictureHeader`. The size of a GIF is what its screen and its first frame take together, which replaces what stands above. One fuzz target is left, `picture_header`, with the seeds of both.

## Verification

**Commands:**
- `sh scripts/check.sh pr` -- expected: exit 0
- `sh scripts/check.sh fuzz` -- expected: exit 0
- `sh scripts/check.sh cost`, `memory`, `burst` -- expected: exit 0
- `sh tests/e2e/run.sh browser`, `acme` -- expected: exit 0
