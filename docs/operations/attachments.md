# Files attached to messages

What the server does with the files of a message that comes in. This page is the whole of it: the kinds of files below, and the services that know files by their digest. There is no antivirus in the server, and no file is opened, decompressed or run to see what it does. Protect the machines that open the mail as you would without it.

## What is refused, and what counts

Each file is judged by all the names the message gives it, by its bytes, and by the types the message declares when its name has no end. The most dangerous of these counts, so a program called `photo.jpg` is a program. A message or a group of parts that has a name is judged by that name too. What an archive holds is judged by the names alone.

| End of the name | Attached | In an archive |
|---|---|---|
| `exe` `scr` `pif` `cpl` `dll` `ocx` `sys` `drv` `xll` `wll` `lnk` `hta` `chm` `jse` `vbe` `wsf` `wsh` `wsc` `sct` `shb` `msc` `msi` `msp` `mst` `msix` `msixbundle` `appx` `appxbundle` `appinstaller` `application` `appref-ms` `gadget` `jar` `jnlp` `apk` `xapk` `aab` `ipa` `scf` `settingcontent-ms` `library-ms` `search-ms` `diagcab` `cab` `iso` `img` `vhd` `vhdx` `dmg` `pkg` `udf` `app` `appcontent-ms` `msu` `wsb` `searchconnector-ms` `diagcfg` `xbap` `hlp` `shs` `deb` `rpm` `webpnp` `printerexport` `osd` `its` `bgi` | refused | refused |
| `com` | by its bytes | 4 points |
| `js` `mjs` `cjs` `vb` `vbs` `ps1` `ps1xml` `psm1` `psd1` `psc1` `bat` `cmd` `reg` `ws` `inf` `msh1` `msh2` `mshxml` `msh1xml` `msh2xml` `ps2` `ps2xml` `psc2` `psdm1` `pssc` `pyw` `pyz` `pyzw` `command` `scpt` `fxp` | refused | 6 points |
| `pyc` `pyo` `desktop` | refused | 4 points |
| `docm` `dotm` `xlsm` `xltm` `xlam` `xlm` `xla` `pptm` `potm` `ppam` `ppsm` `sldm` `ppa` `mdb` `mde` `accdb` `accde` `accdr` `accda` `ade` `adp` `mam` `mda` `mdt` `mdw` `mdz` `vsmacros` | refused | 6 points |
| `html` `htm` `xhtml` `xht` `shtml` `mht` `mhtml` `htc` | 4 points | 4 points |
| `svg` `svgz` | taken | taken |
| `url` `website` `webloc` `rdp` `one` `onepkg` `iqy` `dqy` `oqy` `rqy` `slk` `udl` `asx` `theme` `grp` `prf` `ops` `vsw` `xnk` `mad` `maf` `mag` `maq` `mas` `mau` `mav` `maw` `isp` `prg` | 4 points | 4 points |
| `rtf` | taken | taken |
| `doc` `dot` `docx` `dotx` `xls` `xlt` `xlsx` `xltx` `xlsb` `ppt` `pot` `pps` `pptx` `potx` `ppsx` `odt` `ott` `ods` `ots` `odp` `otp` `odg` `vsd` `vsdx` `pub` `pages` `numbers` `key` `epub` `wps` `msg` `wbk` `wiz` `fodt` `fods` `fodp` `fodg` | taken | taken |
| `pdf` | taken | taken |
| `zip` `zipx` `rar` `r00` `7z` `tar` `tgz` `taz` `tbz` `tbz2` `txz` `tzst` `gz` `bz2` `xz` `lz` `lzma` `zst` `z` `ace` `arj` `lzh` `lha` `alz` `egg` `uue` `xxe` `cpio` `wim` | by what it holds | 2 points |
| `tnef` | taken | taken |
| `png` `jpg` `jpeg` `jpe` `jfif` `gif` `webp` `bmp` `tif` `tiff` `ico` `heic` `heif` `avif` `psd` | taken | taken |
| `mp3` `m4a` `aac` `wav` `ogg` `oga` `opus` `flac` `amr` `mp4` `m4v` `mov` `avi` `mkv` `webm` `mpg` `mpeg` `3gp` `wmv` `wma` | taken | taken |
| `txt` `log` `md` `csv` `tsv` `json` `xml` `yaml` `yml` `toml` `ini` `conf` `css` `c` `h` `cpp` `hpp` `rs` `go` `py` `rb` `pl` `php` `java` `kt` `cs` `ts` `tsx` `sh` `sql` `tex` `diff` `patch` `srt` | taken | taken |
| `ics` `vcs` | taken | taken |
| `vcf` | taken | taken |
| `p7s` `p7m` `p7c` `sig` `asc` `gpg` `pgp` `cer` `crt` `pem` `der` | taken | taken |
| `eml` | 2 points | taken |

- **Refused** means that nothing is stored. The server of the sender is told at once, with a reply such as `550 5.7.1 An attachment is of a kind not taken here: a program (.exe), in an archive`, and its user reads it in the notice of failure. The reply has the end of the name and never the name.
- **Points** add to the score of the message once, however many files there are: those of the signal that weighs the most. The others are shown with no points. With the settings as they come, 6 points send a message to Junk.
- Files that only raise a doubt get 4 points at most, together with the other signs that honest mail has too: a server without a reverse name, many recipients, an odd link. What is beyond is taken away again, by `ordinary-capped` or `without-deceit-capped`. So an ordinary message does not go to Junk for its files, its server and want of a proof of its author. There is one exception: a document or an archive with a password, when the text of the message gives the password. It goes to Junk, for malware is sent so. Send the password another way.
- A name with an end that is not in the table, such as `plan.dwg`, whose declared type is that of a program, a script, a page or a document with macros, gets 4 points for `unclear-file-name`. Without any end, it is judged as a file of that type.
- An address book, an appointment, a signature, a picture, a sound and a film cost nothing. Nor do a PDF, a drawing without a script, or an Office document without macros.
- `www.example.com` ends as an old program does. Such a file is judged by its bytes when it is attached. In an archive, a name with a dot or an `@` before `.com` is an address and counts for nothing, unless what is before `.com` ends as a file does: `invoice.pdf.com` gets 4 points. One without a dot, such as `example.com` or `format.com`, may be either: it gets 4 points for `unclear-file-name` and is not refused.
- **A script or a document with macros in an archive** gets the 6 points of the table when it is what the archive is sent for: alone, only with others of its kind, or with a few files beside it. Malware comes so. It gets 4 points, for `risky-file`, when it is plainly one file among others, so that an honest project or web site is not in Junk for it:
  - a script, when a file that only a project has is in the same folder or above it, such as `package.json`, `pyproject.toml`, `pom.xml`, `Makefile`, a `.sln` or `index.html`, with at least one more file that is no script. A page, its style and its script are enough;
  - a script in a folder, when the archive has five other files or more that are nothing to run. A folder around the whole archive does not count as one. A script that lies among the files one sees first keeps its 6 points;
  - a document with macros, wherever it is, when the archive has five other files or more that are nothing to run.

  An archive with a password, or one that cannot be read whole, never gets the lower points. A program is refused in any archive.
- A sheet with macros inside a presentation or a document gets 4 points for `risky-file`.
- Mail to `postmaster` and `abuse` is never refused: it goes to Junk.

The signals `tabellarius admin spam explain` shows on the layer `files`:

| Signal | What it is | Attached | In an archive |
|---|---|---|---|
| `program` | a program | refused | refused |
| `script` | a script | refused | 6 points |
| `macros` | a document with macros | refused | 6 points |
| `active-page` | a web page | 4 points | 4 points |
| `risky-file` | a file that holds, opens or runs others | 4 points | 4 points |
| `locked-file` | a file with a password | 4 points | 4 points |
| `unclear-file-name` | a file some programs take for another kind | 4 points | 4 points |
| `unread-file` | a file that cannot be read | 2 points | 2 points |
| `odd-file-name` | a file that is not what its name says | 1 point | 1 point |

- `message-not-whole`, 4 points: the message has more parts than are read, so nobody knows what files the rest has.
- `password-given`, 2 points: there is an archive or a document with a password, and the text gives the password.
- `listed-file`, 5 points: a service lists a file and is not sure of it.

- `unclear-file-name` is for a `.com` in an archive, for a type that a name does not confirm, and for a name whose quotes are not where they belong, such as `filename=run.js of may.pdf`: some programs stop at the first space, and see a script. It never refuses, for broken programs write such names too.
- `odd-file-name` also counts a header that says what a file is and comes twice with two values, for programs do not take the same one.
- `.pyc` and `.pyo` count for nothing in an archive that has a `.py`: Python writes them beside its sources.

A file that cannot be read is no clean file: a 7z, an archive in another one, a damaged archive, one that is two archives at once, one with too many files, a compressed drawing (`.svgz`), a drawing that builds its text from entities of its own, one part of a message sent in pieces, a file in uuencode or in an encoding nobody knows.

## If you need such files

Ask the sender for a link, or for the file in a shared folder. Two settings change the rule for the whole server, for the messages received after the change. Each change is in the audit log.

- `tabellarius admin config set spam.macros score` takes documents with macros that are attached. They get 8 points: Junk for a stranger, and the Inbox for somebody the account wrote to, once SPF or DKIM proves who sent it. It is for those who exchange `.xlsm` files with their accountant. What it gives up: whoever takes over the mailbox of that accountant puts a document with macros in the Inbox, and macros in documents are a common way in.
- `tabellarius admin config set spam.programs score` does the same with programs, in an archive too, and with scripts. What it gives up is larger: one click runs what the message holds. Few servers need it.

Two honest files are refused by the rule for programs. The sources of a LaTeX package may hold a `.drv`, which is a driver on Windows. A Python package (`.whl`), which is a zip, may hold a small `.exe` for each of its commands. Ask for a link to them, or set `spam.programs` to `score`.

An `.ods` that LibreOffice saved from an `.xls` with macros is refused by the rule for macros, even when no macro has a line in it: LibreOffice writes a module for each sheet, and the names of the files in the `.ods` do not say which are empty. Ask for an `.xlsx`, or for the sheet copied to a new document.

`refuse` in the place of `score` puts the rule back.

## Files the services know

After the rules above, and only when they do not refuse the message, the server asks the reputation services in use about its files. The question holds the SHA-256 digest of a file: never the file, its name, the address of the sender or that of the recipient.

- **Asked about:** programs, scripts, documents, PDF, archives (`winmail.dat` is one), pages, drawings, shortcuts, and files of no known kind, such as a raw photo with an end that is not in the table. **Never asked about:** pictures, sounds, films, texts, appointments, cards, signatures, messages in S/MIME or PGP, and other messages. The name, the type the message declares and the bytes say which it is. A file that is called a text and whose bytes are none is a file of no known kind.
- **What a service learns:** that this host received a file with that digest. When it has the same file, or can guess it, it knows which. The question goes through the nameservers of the host, which see it too.
- **`cymru-mhr` is on by default on a Personal server**, and off on an Organization, whose use its terms do not allow. `spamhaus-hbl` needs a paid key. [Reputation services](reputation-services.md) has their terms.
- **To send no digest at all:** `tabellarius admin config set reputation.cymru_mhr off`, and the same with `reputation.spamhaus_hbl`. Nothing is computed then either.
- **What an answer does.** A file that a service of high confidence calls malware has the message refused. One of low confidence gives 5 points, once. A file nobody knows counts for nothing against its sender, and so does a service that does not answer.

## Texts that come again

Spam often says the same to thousands of people, with another name, amount or link in each message. The server gives each text of 512 bytes or more a fuzzy hash (TLSH), which changes little when the text does, and never sends it anywhere. `tabellarius admin spam explain` shows it on the line `text`.

- `tabellarius admin spam texts add HASH --reason "..."` puts a text on the list of the server. A message that says nearly the same gets 3 points for `listed-text`. It is a weak sign: it never refuses a message, nor sends one to Junk alone.
- `tabellarius admin spam texts list` shows the list, and `tabellarius admin spam texts remove HASH` takes a text off it.
- Of yours, the list keeps the 4096 latest texts, each for 90 days after it was last added. Every change you make is in the audit log.
- What the Users move to Junk puts texts on the list as well, marked `by Users`: at most 1024 beside yours, which they never change. They count less, in the layer `votes`: see [What teaches the spam filter](spam-learning.md). One that you take off stays off.
- The text of a common notice, or of a list many here read, is better left off: every message like it gets the points.

## What it misses

- What is inside compressed or encrypted content: a script in a PDF, a 7z, an archive in another one, a message in S/MIME or PGP. An archive with a password gets points, not more.
- An archive that is made to look like a project: with a `package.json` and another file beside it, a script gets 4 points and not 6. Other signs then have to say what the message is.
- In an archive, a file whose name lies: the names are read, not the files.
- A document whose macros are kept in a way the server does not know, for instance a new document whose project has another name than `vbaProject.bin`.
- An `.xls` that has the folder of a macro project and no project in it is taken for one without macros.
- A file behind a link, or one written into the text with uuencode.
- Malware in a kind of file that is taken, a PDF for instance, that no service knows.
- For the texts, a paragraph of random words is enough to hide a text from the list. A short one often escapes it too: in our tests, a third of the letters of eight sentences did when each had its own name, amounts and links.
