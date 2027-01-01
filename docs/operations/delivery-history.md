# Delivery history

What became of each message an application sent, for each of its recipients. Every Sending identity has its messages there, with a **Delivery record** for each recipient: who sent it, when, every attempt, what the other server answered, and where it stands. A record is kept for 30 days after the message ended; `outbound.history_retention` sets 7 to 90 days.

## Search

```sh
tabellarius admin delivery search
tabellarius admin delivery search --recipient user@example.net
tabellarius admin delivery search --identity shop --status bounced-sync --since 2027-01-01
```

Every option narrows the search, and a record has to agree with all of them:

- `--identity` takes the name of a Sending identity. One that was deleted keeps its records: they are shown with its id, and `--identity-id` finds them.
- `--recipient` takes one whole address. The case of the letters `a` to `z` does not count, that of others, such as `É`, does. A tag counts: `a+shop@example.net` and `a@example.net` are two.
- `--since` and `--until` are a day, or a day and a time, in UTC: of the submission, the first included, the second not.
- `--status` is where the message stands now. `--help` has the names.

The latest submission comes first. The command goes through the history until it has 50 records, or up to 99 when they lie far apart, or has seen it all. When it stopped before the end, it says how to go on (`--after`); there may be nothing more then.

The subject of a message is not stored, so nothing finds a message by it.

## Read a record

```sh
tabellarius admin delivery show <id>
```

The id is the first word of a line of the search.

It shows the identity, the sender, the recipient, the size, and the id the application got with the `250` that took the message. Then comes what happened, in order:

- the events: `submitted`, `queued`, `deferred` with the time of the next attempt, `delivered`, `bounced-sync` when the server refused it during the attempt, `bounced-async` when it took the message and gave it up later, `expired` when its time in the queue was over, with why the last attempt failed, `dropped` when the local accounts were gone, `suppressed` when the recipient was on the Suppression list of the identity, with the entry as it was then. One refused at `RCPT` has a record of its own, without a message when none was taken for the others. `unsubscribed` says that the recipient asked for no more mail, by the link or by the address of this message ([List mail](list-identities.md)). It is no status to search by: a message that was delivered stays so, and one that waited is `suppressed`;
- before the result of each attempt, every connection it made: the name and the address of the server, the address the connection left from, the version of TLS with the group of its key exchange, or why there was none, why it was made with less than usual (`fallback`, below), the policy that held (DANE, MTA-STS or none), and what was not as the policy asks;
- what the server answered, as it wrote it, and what that means where it is known.

### When TLS fails

Some servers cannot do the TLS that is offered first, with the post-quantum key exchange. The attempt then connects to the same address again, up to twice, so one address can be there three times in an attempt: a connection whose TLS failed, with the reason, then one limited to the classical key exchange, then one without TLS. Each of the last two has a line `fallback` that says what it was made with and why:

- a handshake **failed just before**, which is the connection above it;
- one failed **in an earlier attempt**, for this message or another. The server remembers that for 7 days and begins with what worked then. Plaintext is remembered only for a server that refused every version of TLS this one allows.

A message goes in plaintext only when nothing requires TLS for it: no DANE, no MTA-STS policy in the mode `enforce`, no requirement of its own. Otherwise it waits, and the cause says so. A classical group such as `X25519` without a line `fallback` is what the server chose itself: it was offered the post-quantum one too, unless the settings leave that out. Before a message would go in plaintext the server is offered every default classical group and suite, those that `tls.groups` and `tls.suites` leave out too.

An answer is the text of a stranger: characters that would move the cursor or turn a line are shown as codes. The result for a recipient is written as soon as it is known, the details of the attempt when all of it has ended: when the recipients of the same message at that domain have their results too, from whichever of its servers. That is a matter of seconds, or of many minutes when a server is slow. Until then the record says that the details are not on record, and it goes on saying so when the server stopped in between.

When the recipient is on the Suppression list of the identity now, the record says why, until when or that it has no end, and the command that takes it off ([bounces.md](bounces.md)).

## What an answer means

Large receivers publish what their codes mean. Where the answer is one of this table, the record says it in words. An answer that is not here has its own text and nothing more: the server does not guess.

The name that counts is the one of the server the attempt spoke to. For a message that came back later it is the one the report names, and the cause then begins with "According to the report".

A code a receiver uses for several things counts only with these words, each of them, anywhere in its text and whatever their case. When several rows fit, the first one counts. The cause is found as the record is read, so a later version of this table explains older records too.

| Receiver | Codes | Words | Cause | Source, and when it was read |
|---|---|---|---|---|
| `google.com` `googlemail.com` | `5.1.1` |  | the receiver has no such mailbox. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.2.1` `5.2.1` | `receiving` `rate` | The recipient gets more mail at once than the receiver takes for one mailbox. Nothing is wrong with the address. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.2.1` | `receiving` `quickly` | The recipient gets more mail at once than the receiver takes for one mailbox. Nothing is wrong with the address. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.2.1` | `inactive` | The mailbox of the recipient is not in use any more. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.2.2` `5.2.2` |  | The mailbox of the recipient is full. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.0` | `tls` `required` | the receiver takes this mail only over TLS. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.0` | `ptr` `record` | The address this server sends from has no PTR record, or its name does not lead back to it. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.0` | `reputation` `ip` | the receiver refuses the message for the low reputation of the address this server sends from. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.0` | `reputation` `domain` | the receiver refuses the message for the low reputation of the domain of the sender. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.1` | `reputation` `ip` | the receiver refuses the message for the low reputation of the address this server sends from. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.1` | `reputation` `domain` | the receiver refuses the message for the low reputation of the domain of the sender. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.1` | `unsolicited` | the receiver takes the message for spam. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.1` | `ip` `authorized` `directly` | the receiver blocks the address this server sends from. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.1` | `rate` `limited` | the receiver limits the rate of this mail: it got too much of it in a short time. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.23` |  | The address this server sends from has no PTR record, or its name does not lead back to it. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.25` |  | The address this server sends from has no PTR record, or its name does not lead back to it. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.26` `5.7.26` | `unauthenticated` `senders` | Neither SPF nor DKIM passes for the message, and the receiver wants one of them to. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.26` | `dmarc` `policy` | The message does not pass the DMARC policy of the domain of its author, which the receiver applies. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.26` | `spf` `hard` `fail` | SPF does not pass: the domain of the sender does not name the address this server sends from. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.27` `5.7.27` |  | SPF does not pass: the domain of the sender does not name the address this server sends from. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.28` `5.7.28` |  | the receiver limits the rate of this mail: it got too much of it in a short time. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.29` `5.7.29` |  | the receiver takes this mail only over TLS. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.30` `5.7.30` |  | the receiver wants a valid DKIM signature, and found none. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.32` `5.7.32` |  | The domain of the author is neither the one SPF passed for nor the one that signed with DKIM, and the receiver wants one of them to be. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.7.40` |  | the receiver wants a DMARC record with a policy for the domain of the sender, and found none. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `5.7.40` | `dmarc` `record` | the receiver wants a DMARC record with a policy for the domain of the sender, and found none. | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.1.1` |  | the receiver has no such mailbox. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.1.10` |  | the receiver has no such mailbox. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.2.121` |  | The sender writes more often to this recipient than the receiver allows one sender in an hour. Nothing is wrong with the address. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.2.122` |  | The recipient gets more mail at once than the receiver takes for one mailbox. Nothing is wrong with the address. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `4.3.2` | `recipient` `thread` `limit` | The recipient gets more mail at once than the receiver takes for one mailbox. Nothing is wrong with the address. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.4.1` | `recipient` `address` `rejected` `access` `denied` | the receiver refuses the recipient. The address probably does not exist there, but the receiver gives this answer for other reasons too, so it put nobody on the Suppression list. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `4.7.26` |  | Neither SPF nor DKIM passes for the message, and the receiver wants one of them to. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `4.7.500` to `4.7.699` |  | the receiver holds back mail from this server for a while: what it sends looks suspicious there. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `4.7.850` to `4.7.899` |  | the receiver holds back mail from this server for a while: what it sends looks suspicious there. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.12` |  | The recipient takes mail only from senders its organization allows. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.23` |  | SPF does not pass: the domain of the sender does not name the address this server sends from. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.25` |  | The address this server sends from has no PTR record, or its name does not lead back to it. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.124` |  | The recipient takes mail only from senders its organization allows. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.133` to `5.7.136` |  | The recipient takes mail only from senders its organization allows. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.501` to `5.7.503` |  | the receiver blocks the sender or its domain because of spam. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.507` |  | the receiver blocks the address this server sends from. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.508` |  | the receiver limits the rate of this mail: it got too much of it in a short time. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.509` |  | The message does not pass the DMARC policy of the domain of its author, which the receiver applies. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.511` |  | the receiver blocks the address this server sends from. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.513` |  | the receiver blocks the address this server sends from. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.606` to `5.7.649` |  | the receiver blocks the address this server sends from. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.7.800` |  | the receiver blocks the sender or its domain because of spam. | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |

What this server decides itself has a cause of its own: no server could be reached, the domain takes no mail, TLS failed where a policy asks for it, and so on. The record says it in the same place, without an answer.

## Who reads it is recorded

The audit log has an entry for each search and each record that is opened, before anything is shown: who, when, and the id of the identity or of the record. It never has an address. When the entry cannot be written, nothing is shown.
