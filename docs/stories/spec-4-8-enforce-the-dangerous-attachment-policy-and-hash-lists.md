---
title: 'Story 4.8: Enforce the dangerous-attachment policy and hash lists'
type: 'feature'
created: '2026-12-25'
status: 'done'
route: 'dispatch'
review_loop_iteration: 0
context:
  - '{project-root}/docs/stories/epic-4-context.md'
  - '{project-root}/.claude/rules/rust.md'
---

<frozen-after-approval reason="human-owned intent - do not modify unless human renegotiates">

## Intent

**Problem:** Nothing looks at the files of a message. A program, a document with macros or a file known to be malicious reaches the Inbox.

**Approach:** `mime` says what a file is, from its bytes, its names and its declared type, and lists what an archive holds. A server layer `files` applies the policy and asks the hash services. A server layer `texts` compares a fuzzy hash of the body with a local list. Every criterion of story 4.8 applies, as read under Design Notes.

## Policy

| Class | What is in it | Attached | Named in an archive |
|---|---|---|---|
| Program | PE, ELF, Mach-O, MSI; `scr` `pif` `cpl` `dll` `xll`; `lnk` `hta` `chm` `jse` `vbe` `wsf` `wsh` `sct` `msc` `jar` `apk` `msix` `appinstaller` `jnlp`; disk images (`iso` `img` `vhd` `vhdx` `dmg`), `cab` | refused | refused |
| Script | `js` `mjs` `vbs` `ps1` `bat` `cmd` `reg` | refused | 6 |
| Macros | `docm` `dotm` `xlsm` `xltm` `xlam` `pptm` `potm` `ppam` `ppsm` `sldm`, `mdb` `accdb` and kin; `vbaProject.bin` or a macro sheet in an Office zip; a VBA storage in an OLE file | refused | 6 |
| Active page | HTML, XHTML, SVG with a script | 4 | 4 |
| Risky | `one`, `url`, `rdp`, RTF with an embedded object | 4 | 4 |
| Locked | an archive with an encrypted entry or directory | 4, and 2 more when the body gives a password | N/A |
| Unread | 7z and other formats that are not read, damaged, past a limit, an archive in an archive | 2 | 2 |
| Odd name | bytes and name disagree, or a character that turns the text | 1 | 1 |

- A class counts once for a message. 6 is the default Junk threshold.
- SVG without a script, PDF, old Office files without macros, `sh`, `py` and `winmail.dat` itself score nothing.

## Boundaries & Constraints

**Always:**
- **What a file is.** Its bytes, every name and the declared type are each classed, and the most dangerous counts. The declared type counts alone only when the file has no name; otherwise a disagreement is an odd name. PE needs its second signature, not `MZ` alone. `com` is judged by its bytes when attached, and is a program in an archive.
- **Every leaf is looked at,** inline or without a name too.
- **Names.** The last extension decides, without case, after the dots, spaces and characters that show nothing at its end are dropped. `mime` gives every name the headers hold, not the first alone. When readers may cut a name otherwise (`file_names_differ`), it is judged at each place they may cut it.
- **Archives.** `mime` reads the directory of zip (zip64, data before the archive), RAR 4 and 5, tar, the name in a gzip header, and the attachments of `winmail.dat`. It decompresses nothing. In a zip it reads the central directory and the local headers, and judges the names of both; several end records, or two lists that differ, make it unread as well.
- **OLE.** Directory entries stand every 128 bytes from the header on, so one pass over the file finds the VBA storage. No chain of sectors is followed.
- **Not read is said.** A file, an entry or a part past a limit is "unread" with its points, never clean. A message that is not whole (`Message::is_whole`) has a signal of 4.
- **Refusal** is `HardSignal::ForbiddenAttachment`, with the reply that exists. It passes over the protection of correspondents. For `postmaster` and `abuse` it is withheld, and files to Junk (4.1).
- **Two settings,** `spam.programs` and `spam.macros`: `refuse` (default) or `score`, live, audited, marked as weakening security. `score` gives 8: Junk for a stranger, the Inbox for a protected correspondent. `spam.programs` covers scripts.
- **What is written down.** The detail of a signal has the class, the extension from our own table, and "attached" or "in an archive". Never the name of the file. A listing has the service and the digest.
- **Hash services.** One call of `Reputation::ask`, after the policy and only when it does not refuse. Asked about: programs, scripts, macros, Office, PDF, archives, active pages, risky files, unknown bytes, in that order. Never: pictures, sound, video, plain text, calendars, contacts, signatures. `High` refuses with `MaliciousHash`; `Low` adds 5, once. `left_out` above zero is "unread". Nothing is hashed when no hash service is in use.
- **The policy does not wait for the network.** Late lookups lose their own answers alone.
- **Memory.** A file is never held whole. `mime` reads it by pieces, with a copy of its `Decoding` kept every 64 KiB to go back to. Only a message attached in base64 is decoded whole, and that memory is borrowed.
- **Fuzzy hash.** Over the text that is shown: lower case, digits as `0`, links and addresses left out, one space between words, the first 64 KiB. Under 512 bytes there is none. It is a fact of the verdict, and `explain` shows it.
- **Local list of texts:** op-logged table of `spam` in `global.db`, 4,096 entries, 90 days from the last time each was added. Within the distance it adds 3 points, once. It never refuses, and files nothing to Junk alone.

**Never:**
- Decompression, a password tried, a file opened by its format beyond the above; a fuzzy hash that leaves the host; a file name in a log or a metric; a dependency beside `tlsh2`.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Two names | `filename=a.pdf`, `name=a.exe` | refused | N/A |
| Turned name | `invoice[U+202E]fdp.exe` | refused | N/A |
| Project of a developer | zip with `.js` files among others | 4: the Inbox | N/A |
| Accountant, known correspondent, `.xlsm` | default / `score` | refused / Inbox | sender told at once |
| Zip with a second directory | names differ | names of both judged, unread | N/A |
| 1,001 parts, a program last | not whole | 4 | N/A |

</frozen-after-approval>

## The crate `tlsh2` 1.1.0

Fit to use. Whole source read on 2026-12-25: 660 lines in 5 files, SHA-256 of the archive `7184dfff...1882f1`.

- **Unsafe:** none, denied. `no_std`, no build script, no I/O. **Dependencies:** none; `glob` for its own tests.
- **Features:** none by default. The distance is behind `diff`, which adds a table of 64 KiB. **We need `features = ["diff"]`**; `fast` is not needed.
- **Short or plain input:** `build` gives `None` under 50 bytes, when the third quartile is zero, or when half of the buckets are empty. No panic. Its one `expect` cannot fail.
- **Long input:** counters of 32 bits. From about 700 MB they can overflow, and past 4.2 GB the search of the length class leaves its table. We give it 64 KiB.
- **License:** Apache-2.0 OR BSD-3-Clause, both allowed. Its `NOTICE.txt` names Trend Micro, so our `NOTICE` has to.
- **Upkeep:** one author and publisher, `vthib`, since 2022. Seven releases, the last in October 2025. No open issue. Its tests compare it with the reference files of Trend Micro.

## Code Map

- `crates/mime/src/message.rs` `Part::file_name`, `file_names_differ`; `file_name.rs` finds all names and keeps one; `transfer.rs` `Decoding`, `Copy`, reads by pieces; `searchable.rs` the text that is shown
- `crates/spam/src/reputation.rs` `Subjects::files`, `About::left_out`; `facts.rs`, `record.rs`
- `crates/tabellarius/src/spam.rs` `server_layers`, `settings.rs`; `docs/operations/reputation-services.md`

## Tasks & Acceptance

**Execution:**
- [x] `Cargo.toml`, `deny.toml`, `NOTICE`, spine Stack row -- `tlsh2 = "=1.1.0"`, for `spam` alone
- [x] `crates/types` -- limits: entries (65,535), bytes of a directory (24 MiB), bytes decoded again for it, texts
- [x] `crates/crypto` -- a digest made piece by piece, still none for empty content
- [x] `crates/mime` -- all the names of a part; reader by pieces; `file_kind` (bytes, name, type), pure, for the Webmail too; archive directories; OLE and RTF scans
- [x] `fuzz` -- `file_kind`, `archive`, with seeds
- [x] `crates/spam` -- layers `files` and `texts`; the fact of the text hash in the record; the list, its ops, prune and lifecycle row
- [x] `crates/admin`, `crates/tabellarius` -- the two settings; `admin spam texts add HASH`, `remove`, `list`, audited; the layers in the server
- [x] `docs/operations/attachments.md` -- the policy, its tables checked against the constants by a test; what is missed; that the policy and the hash lists are the whole of malware handling; whose digests are sent, to whom, how to stop it
- [x] threat model, spine AD-4, `docs/testing.md`, `CHANGELOG.md`, `tests/e2e`

**Acceptance Criteria:**
- Given each extension and signature of the constants, when a message carries it, then the class of the table is what port 25 answers
- Given the same file in base64, quoted-printable and 8bit, cut anywhere, then the reader by pieces gives what `Bodies::decoded` gives
- Given a message of 50 MB, or 1,000 parts, or an archive of as many entries as are read, or directories that point at each other, then the layer ends within its time, and borrows nothing unless a message is attached in base64
- Given a message refused for the kind of a file, then the reply has the class and the end of its name out of our table, never the name; given one refused for a listed digest, then the reply names no service
- Given a listed digest from a `High` and from a `Low` fixture service, then the first refuses, the second scores, and the row names the service
- Given a picture, a text or an empty file, then no digest of it reaches the fixture nameserver
- Given a text on the list, sent again with another name, amount and link, then it scores; given the synthetic newsletters of one template, then the share that matches is reported, and sets the distance
- Given a verdict and an account written by this build, then both are read, and a fixture holds their bytes

## Design Notes

**The reply.** The approved text kept the fixed reply. The coordinator then asked that the sender learn which file is refused and why, so the reply has the class and the end of the name.

**The record.** The text hash is added to the first formats of the record in place, as 4.3 and 4.9 did: no released server wrote any.

**The list of texts** is read from `global.db` for each message that has a hash, and nothing of it is in memory: it adds nothing to the idle budget, empty or full. A test measures a full list.

**The distance** is 30. Of synthetic letters of one template, 65 % of the short ones (8 sentences), 93 % of the middle ones (20) and all of the long ones (60) are known by the first. The nearest of another template is at 57, of 2,000 templates at each length. At 40 the share grows by 1, 4 and 0 points, and each text is compared with up to 4,096 others.

**Who loses mail.** The sender of a refused message learns of it at once, and can send a link. A developer loses a script attached alone; a script that is all an archive has goes to Junk. The hard case is the accountant with `.xlsm` files or an old `.xls` with macros. The criterion asks for a refusal, so that is the default, and `spam.macros = score` is the way out for the whole server, with the protection of 4.3.

**7z** is unread: its directory is itself compressed in nearly every archive.

**Privacy.** A digest tells a service that this host received a file it already knows, or that somebody can guess. On a Personal server `cymru-mhr` is on by default (4.4), so digests of PDF and Office files leave the host. The guide says it, with the switch.

**TLSH.** In the reference results shipped with the crate, 80 unrelated texts make 3,160 pairs: none is within 70, one is within 80. Templates are not measured there. The distance starts at 30 and is set by the corpus. A paragraph of random words defeats it: it is a weak sign.

**Who fills the list.** No story does: 4.11 and 4.12 never mention it. This story gives the Operator the command, so the list works from now on. 4.12 needs a criterion: add the hash when a User moves a message to Junk, under its rule of two accounts on an Organization, and take it back with the move out.

**Decoding is not shared between layers,** only its code: a shared copy would hold up to 37 MB during every lookup, and pictures (4.9) need the start of each file alone.

**What it misses,** and the guide says: what is inside compressed or encrypted content (PDF scripts, 7z, nested archives, S/MIME and PGP), a macro project under another name in a file with an old extension, a file behind a link, uuencoded text.

**Neighbours.** 4.9 also adds a fact: both go in one new format of the record. The signal of a message that is not whole is given here only. 4.14 cleans names for downloads: what a file is called once it is saved is one function of `mime`, `saved_name`, for the filter and for the downloads. 17.3 reads the class from `mime`.

**The review of 2026-12-25** changed the policy in these points. The table above stays as it was approved.
- The declared type also counts when no name has a known end. The types and names of every copy of a repeated header are judged, and the copy adds the point of an odd name.
- A part that holds others is judged by its name.
- An end that is found by cutting a name never refuses: 4 points, as `unclear-file-name`. Two well written names that differ are each judged whole, and neither is cut.
- In an archive, a name with a dot or an `@` before `.com` is an address, and any other `.com` may be one: 4 points, where the table has a refusal.
- What is named, declared or recognised as SVG is searched for scripts, whatever it starts with. `.svgz` is unread.
- A sheet with macros in an Office document gets 4 points, so it goes to the Inbox when nothing else is said.
- A document with a password is `locked-file`, as an archive is.
- `;` and `,` at the end of a name are taken off it, as dots and quotes are. `_` is not: nothing opens `setup.exe_`, and people rename a program so to have it so. Such a name gets the 4 points of `unclear-file-name`.
- A file that is called or declared a text is asked about when its bytes are none.
- The rule that decides a doubt, as in 4.7: the files of an ordinary message and a missing proof of its author, 1 point, do not put it in Junk together. So what only raises a doubt gets 4 points at most, and of all that the files of a message show the heaviest counts alone. A script and a document with macros in an archive keep their 6 points only when they are what the archive is sent for. The exception that is kept is a file with a password beside its password. A table of 29 ordinary messages and 6 with what malware sends, each from five domains, holds it over real sockets.
- A script in an archive gets 4 points, as `risky-file`, when a mark of a project (`package.json`, `Makefile`, `index.html` and the like) is beside it or above it with one more ordinary file, or when it is in a folder and there are five ordinary files. A document with macros does with five ordinary files, wherever it is, for it is a document like the others there. The folder that has everything is not counted, names given twice count once, and an archive that is locked or not read whole never gets it. Whoever imitates a project gains 2 points; the guide says so.
- `pyc`, `pyo` and `desktop` get 4 points in an archive, and compiled Python beside its sources none. `prg` gets 4 points, attached or not: machine tools have it.
- A declared type says all of a file whose name has no end. Beside an end that is not in the table it gets 4 points. Beside `.com` it says nothing: Debian declares every `.com` a program.
- `invoice.pdf.com` in an archive gets the 4 points of `format.com`.
- A named text of a `multipart/alternative` is the text of the message, unless it is attached.
- The tags and attributes of a drawing are read, not its words. One with entities of its own is unread, unless they stand for addresses, which is what Illustrator writes. A flat document of OpenDocument with a module has macros.
- LibreOffice 7.4 was seen to write `Basic/VBAProject/Sheet1.xml` and one file for each other sheet and for `ThisWorkbook` in an `.ods` it makes of an `.xls` with macros, whether they are empty or not. Their names do not tell, so the file is refused, and the guide says it.
- **With the client and the content (stories 4.5 and 4.7).** `MOST` in `ordinary.rs` is the one bound of 4 points for what honest mail has as well: how its client is set up, its files but for scripts and macros they are sent for, and the signs of the content that are no deceit. Files and client are judged in one round and do not see each other, so the layer `ordinary` takes away what they have beyond it in the next one, and the content takes what is left. That one waits for nothing, so the bound holds when the content is late. Assertions at compile time hold that the bound and the most points of a missing proof stay below Junk, that neither the client nor one file passes it alone, and that a deceit beside it still reaches Junk. The points of a list, of a listed file and of a password given beside what it opens are apart.
- **What the bound costs,** in `joined_tests.rs`, on 70 honest messages and 28 of spam from five kinds of client, with a project, a locked archive, a page or all of them attached, and an author nothing proves: no honest message is in Junk, with 5.5 points at most. Of the spam 5 are, where 27 or 28 were without the bound: a file that is only a doubt no longer brings spam to Junk. A list, a deceit or what is learned has to.
- The ends follow the list Outlook blocks, a dated copy of which is in `crates/mime/tests/files.rs`, with the reason for each one that is taken.

## Verification

`sh scripts/check.sh pr`, then `fuzz`, `memory`, `burst`, `throughput`, and `sh tests/e2e/run.sh`: exit 0.
