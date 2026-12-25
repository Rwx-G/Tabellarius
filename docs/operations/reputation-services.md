# Reputation services

Author: Romain G.

The services the server can ask what is known of the address of a mail server, of a domain in a message or of a file. Their operators set the terms, and **you answer for the use your server makes of them**: the catalog below is what we read on the date it gives, not legal advice. Read the terms of a service you rely on.

A test compares every table with the catalog in `crates/types/src/egress/reputation/`.

## What is asked

Say first what the server is for:

```sh
tabellarius admin config set server.install_type organization
```

`personal` is the default: a person or a family, without commercial use. Anything else is `organization`: a company, an association, a server whose use is paid for.

Each service then has a setting, `reputation.` and its name with `_` in the place of `-`:

- `auto`, the default, asks it when its terms allow it for that Install type: at once when it is free, with a key when it needs one. A service that always needs a paid key waits for `on`, since the server cannot tell a paid key from a free one.
- `on` asks it whatever the catalog says. The audit log keeps who chose it.
- `off` never asks it.

| Service | Asked about | Personal | Organization | Terms | Read on |
|---|---|---|---|---|---|
| `spamhaus-zen` | IPv4, IPv6 | free | with a key | [Free for the non-commercial use of small and medium organizations, through a resolver of their own. Other use needs a key.](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/) | 2026-12-24 |
| `spamcop` | IPv4 | free | free | [Free, without a limit that was found on the site.](https://www.spamcop.net/fom-serve/cache/291.html) | 2026-12-24 |
| `psbl` | IPv4 | free | free | [Free for anybody.](https://psbl.org/howto/) | 2026-12-24 |
| `sem-black` | IPv4 | free | free | [Free. The operator asks for notice above 100,000 queries a day, and that the data only adds to a score.](https://spameatingmonkey.com/legal/disclaimer) | 2026-12-25 |
| `abusix-combined` | IPv4, IPv6 | with a key | with a key | [Needs a key, free for small businesses and non-profits up to 5,000 queries a day, to filter one's own mail alone.](https://abusix.com/legal/product-terms/) | 2026-12-25 |
| `spamhaus-dbl` | domain | free | with a key | [Free for the non-commercial use of small and medium organizations, through a resolver of their own. Other use needs a key.](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/) | 2026-12-24 |
| `surbl` | domain | free | free | [Free below 1,000 users or 250,000 messages a day, and never as a part of a paid product.](https://www.surbl.org/usage-policy) | 2026-12-24 |
| `uribl` | domain | free | with a key | [Free for non-commercial use in low volume, up to 100,000 queries a day, non-profits and schools included. Other use needs a paid key.](https://uribl.com/about.shtml) | 2026-12-25 |
| `sem-uri` | domain | free | free | [Free. The operator asks for notice above 100,000 queries a day, and that the data only adds to a score.](https://spameatingmonkey.com/legal/disclaimer) | 2026-12-25 |
| `abusix-domain` | domain | with a key | with a key | [Needs a key, free for small businesses and non-profits up to 5,000 queries a day, to filter one's own mail alone.](https://abusix.com/legal/product-terms/) | 2026-12-25 |
| `cymru-mhr` | file digest | free | no | [Free for non-commercial use.](https://www.team-cymru.com/mhr) | 2026-12-24 |
| `spamhaus-hbl` | file digest | with a paid key | with a paid key | [Needs a paid key, which the free one of Spamhaus is not.](https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/030-datasets.html) | 2026-12-24 |

**An association or a school** is an `organization`, and the terms of `uribl` allow it to ask for free. The Install type does not tell it from a company, so `auto` keeps `uribl` off until there is a key: set `reputation.uribl` to `on` if you are one.

The free limit of Abusix is on its page of prices, <https://abusix.com/pricing/>; that the use is for one's own mail is in its terms.

The certificate of `uribl.com` was found expired on 2026-12-25, so a browser warns before it shows the terms of URIBL. The DNS lookups do not depend on it.

No service here compares files or texts that only look alike: none was found whose terms let a server like this one use it. The [spec of story 4.4](../stories/spec-4-4-enable-only-reputation-services-whose-terms-allow-the-deploy.md) says which were read.

## What a service learns

The files of a message are asked about once it has passed the rules of [Files attached to messages](attachments.md), which says of which kinds the digest leaves the host.

The question is a DNS name, which passes through the nameservers of the host. It holds the address of the sending server, or a domain of the message, or the SHA-256 digest of an attached file; never the file, its name or the text of the message. The domains are those the links and the remote pictures of a message lead to, `REPUTATION_ASKED_PER_MESSAGE_MAX` at most of each message (`crates/types/src/limits.rs`), without the rest of the address. Of a name such as `a1b2.news.shop.example` the service is asked about `shop.example` alone, the part that somebody registered: what stands before it may be made for one recipient, and the services list the registered name. Below a name that many share, such as `github.io`, one more label is asked, which says whose page it is. The table of these names is that of `crates/spam/src/content/names.rs`: below a shared name it does not have, the shared name is asked about, which lists nothing. `Egress` in `crates/types` states it for each service.

## Keys

```sh
tabellarius admin reputation key set spamhaus
tabellarius admin reputation key remove spamhaus
```

A key is letters and digits, at least 16 of them: a shorter one was cut short. It is asked for on the terminal, which does not show it, or read from the standard input. It is stored encrypted, and no command, log line, alert or audit entry shows it. The answer says how each service of the provider stands afterwards.

These services take a key as a part of the name they are asked. **Whoever runs the nameservers of your host, or is on the path to them, can read it.** This is one more reason to run a resolver on the host itself.

## What the answers are worth

| Service | Class | Why | To be removed from it |
|---|---|---|---|
| `spamhaus-zen` | high | the operator recommends to refuse mail on each of its parts, with very few mistakes | <https://check.spamhaus.org/> |
| `spamcop` | low | the operator advises against refusing mail on it alone | <https://www.spamcop.net/bl.shtml> |
| `psbl` | low | one message to a spam trap lists an address, so mail servers of others are listed too | <https://psbl.org/remove> |
| `sem-black` | low | the terms ask that the data only adds to a score and refuses nothing by itself | <https://spameatingmonkey.com/lookup> |
| `abusix-combined` | low | it mixes sources of spam with addresses near them and generic names, which are no proof | <https://lookup.abusix.com/> |
| `spamhaus-dbl` | low | an honest message can name a listed domain, in a quote or in a warning about it | <https://check.spamhaus.org/> |
| `surbl` | low | an honest message can name a listed domain, in a quote or in a warning about it | <https://www.surbl.org/surbl-analysis> |
| `uribl` | low | an honest message can name a listed domain, in a quote or in a warning about it | <https://lookup.uribl.com/> |
| `sem-uri` | low | the terms ask that the data only adds to a score and refuses nothing by itself | <https://spameatingmonkey.com/lookup> |
| `abusix-domain` | low | an honest message can name a listed domain, in a quote or in a warning about it | <https://lookup.abusix.com/> |
| `cymru-mhr` | low | it gathers the verdicts of antivirus products, and lists even the empty file | <https://www.team-cymru.com/mhr> |
| `spamhaus-hbl` | high | the operator analyzed the files it calls malware, and tells the suspicious ones apart | <https://check.spamhaus.org/> |

`high` means that the operator recommends to refuse mail on such an answer or, of a file, that it analyzed it as malware. Everything else only counts among other signs. A server whose address has a `high` answer is refused at each recipient, before its message is sent; the domains and the files are looked at once the message is there. An answer the operator does not document counts as none, and opens an alert.

A domain of a link that one service lists adds to the score of a message, but not enough for Junk by itself at the default threshold. One that two or more services list is enough. The worst domain counts, once. A service that did not answer in time gives none, and the record of the message names it: `tabellarius admin spam explain` shows `link-lists-silent`.

## The codes

A bit is one of the last octet of `127.0.0.0/24`: an answer has those of each part of the list at once. A `refusal` says that the service does not answer your host.

| Service | Code | Class | What it means |
|---|---|---|---|
| `spamhaus-zen` | 127.0.0.2 | high | SBL: a source of spam |
| `spamhaus-zen` | 127.0.0.3 | high | CSS: a source of spam in small amounts |
| `spamhaus-zen` | 127.0.0.4 | high | XBL: a hijacked host |
| `spamhaus-zen` | 127.0.0.9 | high | DROP: a hijacked network |
| `spamhaus-zen` | 127.0.0.10 | high | PBL: a network that sends no mail itself, says its provider |
| `spamhaus-zen` | 127.0.0.11 | high | PBL: a network that sends no mail itself, says Spamhaus |
| `spamhaus-zen` | 127.0.0.30 | high | BCL: a controller of a botnet |
| `spamhaus-zen` | 127.255.255.250 | refusal | the key is disabled |
| `spamhaus-zen` | 127.255.255.251 | refusal | the key is used against its terms |
| `spamhaus-zen` | 127.255.255.252 | refusal | the name of the zone is mistyped |
| `spamhaus-zen` | 127.255.255.254 | refusal | the query came through a public or open resolver |
| `spamhaus-zen` | 127.255.255.255 | refusal | too many queries |
| `spamcop` | 127.0.0.2 | low | mail reported as spam comes from it |
| `psbl` | 127.0.0.2 | low | it sent mail to a spam trap |
| `sem-black` | 127.0.0.2 | low | it sent mail to a spam trap, or is listed by policy |
| `abusix-combined` | 127.0.0.2 | low | it sent mail to a spam trap |
| `abusix-combined` | 127.0.0.3 | low | an address of very low reputation, or near one that sent mail to a spam trap |
| `abusix-combined` | 127.0.0.4 | low | a hijacked host, a proxy or a VPN |
| `abusix-combined` | 127.0.0.11 | low | its reverse DNS is a generic name |
| `abusix-combined` | 127.0.0.12 | low | it has no reverse DNS |
| `abusix-combined` | 127.0.0.200 | low | listed by hand |
| `spamhaus-dbl` | 127.0.1.2 | low | a domain of spam |
| `spamhaus-dbl` | 127.0.1.4 | low | a domain of phishing |
| `spamhaus-dbl` | 127.0.1.5 | low | a domain of malware |
| `spamhaus-dbl` | 127.0.1.6 | low | a domain that controls a botnet |
| `spamhaus-dbl` | 127.0.1.102 | low | an honest domain abused for spam |
| `spamhaus-dbl` | 127.0.1.103 | low | a redirector abused for spam |
| `spamhaus-dbl` | 127.0.1.104 | low | an honest domain abused for phishing |
| `spamhaus-dbl` | 127.0.1.105 | low | an honest domain abused for malware |
| `spamhaus-dbl` | 127.0.1.106 | low | an honest domain abused for a botnet |
| `spamhaus-dbl` | 127.0.1.255 | refusal | it was asked about an address |
| `spamhaus-dbl` | 127.255.255.250 | refusal | the key is disabled |
| `spamhaus-dbl` | 127.255.255.251 | refusal | the key is used against its terms |
| `spamhaus-dbl` | 127.255.255.252 | refusal | the name of the zone is mistyped |
| `spamhaus-dbl` | 127.255.255.254 | refusal | the query came through a public or open resolver |
| `spamhaus-dbl` | 127.255.255.255 | refusal | too many queries |
| `surbl` | bit 4 | note | DM: a domain of disposable addresses |
| `surbl` | bit 8 | low | PH: phishing |
| `surbl` | bit 16 | low | MW: malware |
| `surbl` | bit 32 | note | CT: a domain that counts clicks |
| `surbl` | bit 64 | low | ABUSE: spam |
| `surbl` | bit 128 | low | CR: a cracked site |
| `surbl` | 127.0.0.1 | refusal | the resolver of the host is blocked |
| `uribl` | bit 2 | low | black: a domain of spammers |
| `uribl` | bit 4 | low | grey: a domain found in bulk mail |
| `uribl` | bit 8 | note | red: a young or unknown domain, listed by a program |
| `uribl` | bit 16 | low | gold: a domain of spammers not seen in mail yet |
| `uribl` | bit 32 | low | black_a: it leads to an address of spammers |
| `uribl` | bit 64 | low | black_ns: its nameserver is one of spammers |
| `uribl` | bit 128 | low | black_nsip: its nameserver has an address of spammers |
| `uribl` | 127.0.0.1 | refusal | the resolver of the host is refused, for its volume or as a public one |
| `sem-uri` | 127.0.0.2 | low | a domain found in spam |
| `abusix-domain` | 127.0.1.1 | low | a domain found in spam |
| `abusix-domain` | 127.0.1.2 | low | a domain seen for the first time lately |
| `abusix-domain` | 127.0.1.3 | low | a domain a short link in spam leads to |
| `cymru-mhr` | 127.0.0.2 | low | some antivirus products call the file malware |
| `spamhaus-hbl` | 127.0.3.10 | high | a file analyzed as malware |
| `spamhaus-hbl` | 127.0.3.15 | low | a suspicious file |
| `spamhaus-hbl` | 127.0.3.255 | refusal | it was asked about an address |
| `spamhaus-hbl` | 127.255.255.250 | refusal | the key is disabled |
| `spamhaus-hbl` | 127.255.255.251 | refusal | the key is used against its terms |
| `spamhaus-hbl` | 127.255.255.252 | refusal | the name of the zone is mistyped |
| `spamhaus-hbl` | 127.255.255.254 | refusal | the query came through a public or open resolver |
| `spamhaus-hbl` | 127.255.255.255 | refusal | too many queries |

## When a service does not answer your host

Most of them refuse public resolvers, and some do so by staying silent: every sender then looks clean. Each service is therefore asked first about an entry it is known to list, and one it cannot list.

| Service | Asked about | Zone | Zone with a key | Entry it lists | Its answer | Entry it does not list |
|---|---|---|---|---|---|---|
| `spamhaus-zen` | IPv4 | `zen.spamhaus.org` | `<key>.zen.dq.spamhaus.net`, key of `spamhaus` | `2.0.0.127` (the operator) | 127.0.0.2, 127.0.0.4, 127.0.0.10 | `1.0.0.127` (the operator) |
| `spamhaus-zen` | IPv6 | `zen.spamhaus.org` | `<key>.zen.dq.spamhaus.net`, key of `spamhaus` | `2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0` (RFC 5782) | any listing | `1.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0` (RFC 5782) |
| `spamcop` | IPv4 | `bl.spamcop.net` | none | `2.0.0.127` (RFC 5782) | 127.0.0.2 | `1.0.0.127` (RFC 5782) |
| `psbl` | IPv4 | `psbl.surriel.com` | none | `2.0.0.127` (RFC 5782) | 127.0.0.2 | `1.0.0.127` (RFC 5782) |
| `sem-black` | IPv4 | `bl.spameatingmonkey.net` | none | `2.0.0.127` (the operator) | 127.0.0.2 | `1.0.0.127` (the operator) |
| `abusix-combined` | IPv4 | none | `<key>.combined.mail.abusix.zone`, key of `abusix` | `2.0.0.127` (the operator) | any listing | `1.0.0.127` (RFC 5782) |
| `abusix-combined` | IPv6 | none | `<key>.combined.mail.abusix.zone`, key of `abusix` | `2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0` (the operator) | any listing | `1.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0` (RFC 5782) |
| `spamhaus-dbl` | domain | `dbl.spamhaus.org` | `<key>.dbl.dq.spamhaus.net`, key of `spamhaus` | `dbltest.com` (the operator) | 127.0.1.2 | `example.com` (the operator) |
| `surbl` | domain | `multi.surbl.org` | none | `surbl-org-permanent-test-point.com` (the operator) | the bits of 127.0.0.126 at least | `invalid` (RFC 5782) |
| `uribl` | domain | `multi.uribl.com` | `<key>.df.uribl.com`, key of `uribl` | `test.uribl.com` (the operator) | the bits of 127.0.0.14 at least | `invalid` (RFC 5782) |
| `sem-uri` | domain | `uribl.spameatingmonkey.net` | none | `_DNSBL_.test` (the operator) | 127.0.0.2 | `_DNSBLNEG_.test` (the operator) |
| `abusix-domain` | domain | none | `<key>.dblack.mail.abusix.zone`, key of `abusix` | `reputation.test` (the operator) | any listing | `invalid` (RFC 5782) |
| `cymru-mhr` | file digest | `hash.cymru.com` | none | `9b573bc2555d8d35e4a2e927cc14217e.b112f0725cb4ebff4878976a229fde45` (the operator) | 127.0.0.2 | `00000000000000000000000000000000.00000000000000000000000000000000` (ours) |
| `spamhaus-hbl` | file digest | none | `<key>.hbl.dq.spamhaus.net`, key of `spamhaus` | `E5NAEG57WZEJ4VGUOGEZ67NZ2FTD7RUV5QX6FIWEKOFKX5SR7UHQ._file` (the operator) | any listing | `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA._file` (ours) |

The server does so at its start, every hour, and at once after a change of the setting, the key or the Install type. A service whose test fails is out of use and has an alert, until a test passes; its setting stays as it is. IPv4 and IPv6 are tested apart, so a service may be in use for one and not for the other. A service that gives no answer at all is tested again after five minutes, and has its alert at the second time in a row. Between two tests, a service that begins to list everything adds its points for up to an hour. One that refuses servers (`high`) is also asked about its clean entry before it refuses one, at most every ten seconds: when it lists that, it is out of use at once, with its alert, and a test is made.

The server remembers nothing from one test to the next. The nameservers of the host do, for the time the service gives its answers, often some minutes: right after a change on the side of the service, a test may still show what they remember.

```sh
tabellarius admin reputation list
tabellarius admin reputation test
tabellarius admin reputation test spamhaus-zen
```

`list` shows each service that is on, whether it is in use, what it learns and its terms, then the others and why they are off. `test` tests now, one service or all that are on, and shows the same: use it after a change of the resolver of the host, which the server reads again every few minutes.

No service is asked about an address that no host of the Internet has, such as `10.0.0.5`, nor about a domain of this server. What a service does not list is remembered for the time its zone gives, for ten minutes at most, so that the same senders do not use up the queries the terms allow in a day.

The metric `tabellarius_reputation_answers_total` counts what came of the lookups, by service: `no_turn` is a lookup that was not made because too many were under way, for as long as the message, or the session of the server that sends, could wait.

What helps, best first:

1. A recursive resolver on the host, such as Unbound, that asks the nameservers of each zone itself. It must not forward to the resolver of a provider.
2. The key of the provider, where there is a free one.
3. `off` for that service.

## For maintainers: reading the terms again

Terms, zones and codes change. To check an entry again:

1. Read the page of its terms, and the page where the operator documents its codes and its test entries. Correct the entry, and set its date.
   The pages of Spam Eating Monkey are drawn by a script: a tool that does not run it gets an error 418.
2. From a host whose resolver asks the zones itself, run:

   ```sh
   cargo run -p tabellarius-dns --example ask_catalog
   ```

   It asks each service that has a zone for anybody about its test entries, says what came, and fails when one did not pass. Behind a public resolver, a failure says nothing about the entry.
3. Copy the tables that the test of the catalog prints into this page.

This command alone asks the real services. No test and no CI tier does: they ask the nameservers of the tests, and the harness serves stand-ins for some of these zones.
