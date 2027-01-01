# Bounces and Suppression lists

What the server makes of a message that another server refuses for good, and who an application writes to no more because of it. A failure is what a server answers while the message is given to it, or what the report says that comes back later to the return path of the message.

Each Sending identity has a Suppression list: the recipients it writes to no more, because their server said that the address is none, or because they unsubscribed ([List mail](list-identities.md)). Mail to dead addresses is what ruins the reputation of a server first. The list is that of one identity: another one, and the Users, still write to the address.

## What a failure is about

A failure has one of three classes:

- **Invalid address.** The recipient goes on the Suppression list of the identity.
- **Policy.** The receiver wants no mail of this sender or of this server. The address is good, so it goes on no list, and an alert tells the Administrator.
- **Other.** The message failed, and nothing else follows. Everything the table below does not name is of this class: a full mailbox (`5.2.2`), a domain that does not exist (`5.1.2`), which may be back tomorrow, or a `550` without an enhanced code, which servers give for a missing mailbox and for a policy alike. Some large receivers name no enhanced code, so mail to their dead addresses goes on failing. Exchange Online answers `550 5.4.1` for most addresses that do not exist, and for other reasons too: it puts nobody on a list, and the Delivery history says so ([delivery-history.md](delivery-history.md)).

| Codes | What they say | Class | Source |
|---|---|---|---|
| `5.1.1` | there is no such mailbox | invalid address | <https://www.rfc-editor.org/rfc/rfc3463> |
| `5.1.3` | the address of the recipient is not well formed | invalid address | <https://www.rfc-editor.org/rfc/rfc3463> |
| `5.1.6` | the mailbox moved, and takes no mail here any more | invalid address | <https://www.rfc-editor.org/rfc/rfc3463> |
| `5.1.10` | the domain says that it takes no mail | invalid address | <https://www.rfc-editor.org/rfc/rfc7505> |
| `5.2.1` | the mailbox is disabled | invalid address | <https://www.rfc-editor.org/rfc/rfc3463> |
| `556` without an enhanced code | the domain takes no mail | invalid address | <https://www.rfc-editor.org/rfc/rfc7504> |
| `5.1.7` | the address of the sender is not well formed | policy | <https://www.rfc-editor.org/rfc/rfc3463> |
| `5.1.8` | the domain of the sender is refused | policy | <https://www.rfc-editor.org/rfc/rfc3463> |
| `5.7`, whatever follows | security or policy: reputation, content, authentication | policy | <https://www.iana.org/assignments/smtp-enhanced-status-codes/> |
| `5xx` without an enhanced code, before `RCPT` | the server or the sender is refused before any recipient was named | policy | <https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1> |

How the codes are read:

- The basic code says whether a failure is for good. `450 5.1.1` is not, so the message is tried again. An enhanced code counts when it agrees with the basic one, and then it decides.
- A message whose time in the queue is over puts nobody on a list, whatever the last answer was.
- An address is invalid only when the answer is to the recipient, or to a message that went to this one recipient, never to what comes before. The server gives the message to each recipient apart, so that an answer is about one.
- A domain whose DNS says that it takes no mail (a null MX) is as `5.1.10`, without a question to a server. One that does not exist, or has no server, is as `5.1.2`.
- A report that comes back later counts once, for the recipient whose return path it came to, and only when it says that the message failed: a notice that it is late or went on, and an automatic answer, change nothing. Its `Status` counts, unless it is only `5.0.0` and the report repeats an answer that says more. A `Status` of an invalid address needs the answer to say the same, when the report repeats one of SMTP: some relays make up `5.1.1` from a bare `550`. Otherwise that answer counts, so a policy in it has its alert. The report has to be about the address that was written to: one about the address a forward there leads to does not count. Some servers, such as Exim, name the address they were given even then, and nothing tells the two apart.

## Answers that are known

A few receivers give one code to several things. An answer of this table, from a server at or below one of these names, or in a report that names no server, with this code and all of these words, is of the class **other**. The words of an answer can only keep a recipient off a list. They never put one there.

| Receiver | Code | Words | What it is | Source, and when it was read |
|---|---|---|---|---|
| `google.com` `googlemail.com` | `4.2.1` `5.2.1` | `receiving` `rate` | too much mail at once | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `google.com` `googlemail.com` | `4.2.1` | `receiving` `quickly` | too much mail at once | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `5.2.122` |  | too much mail at once | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |
| `outlook.com` `mx.microsoft` | `4.3.2` | `recipient` `thread` `limit` | too much mail at once | <https://learn.microsoft.com/en-us/troubleshoot/exchange/email-delivery/ndr/non-delivery-reports-in-exchange-online>, 2027-01-01 |

## What becomes of mail to an address on the list

The application is told at `RCPT`, with the reason and the end of the entry. One of a recipient who unsubscribed (`unsubscribed`) has no end, and the answer names none:

```text
550 5.7.1 The Suppression list of this identity has this recipient (invalid-address) until 2027-06-30 08:15:00 UTC
```

- The other recipients of the message are taken, and this one counts in no limit of the identity. A message to each address of an old list closes no session either, short of a number that is there for a client that never ends (`SUBMISSION_SUPPRESSED_TRANSACTIONS_MAX`).
- The Delivery history has the refusal, with the entry that caused it: with the message when one was accepted for the others, else alone. The same recipient has one such record in 60 minutes at most, whatever the messages. The metric `tabellarius_submission_events_total{event="recipient_suppressed"}` counts each.
- One transaction has as many such recipients recorded as a message may have at most. The next one is told `452`, to be named again in another transaction.
- In a domain that this server hosts, an entry for a dead address does not count: whether the address is there is known here. One of a recipient who unsubscribed counts there too.
- While the list cannot be read, a recipient is told `451`, to come again later.

Mail that waits in the queue already is looked at again before each attempt: it ends as `suppressed`, and no server is asked. Here too an entry for a dead address does not count for a domain that this server hosts by then.

## The alert about a policy

An identity has one alert while a receiver refused a message of it for a policy in the last 24 hours. `tabellarius admin alerts list` shows it: how many recipients, the last code, and the last 3 domains. A message whose time in the queue was over counts when its last answer was about a policy, `4.7` included. The alert is checked every 5 minutes from the Delivery history, and goes by itself once it finds no such refusal in that time. The number and the domains are brought up to date once in 60 minutes. Another code is there at the next check, once in that time.

What to look at first: SPF, DKIM and DMARC of the domain the identity sends as, then the reputation of the address the server sends from, then what the application sends.

## The list of an identity

```sh
tabellarius admin sending-identity suppression list shop
tabellarius admin sending-identity suppression list shop --search example.net
tabellarius admin sending-identity suppression remove shop user@example.net --reason "the mailbox is back"
```

`list` shows each recipient with the answer that put it there, since when, until when, and the id of its Delivery record. `remove` takes one off: the next message to it leaves, and a new bounce puts it back. The audit log has both, without an address: a removal is named by the identity and that id.

The case of the letters `a` to `z` does not count in an address, its tag does: `a+shop@example.net` and `a@example.net` are two.

An entry for a dead address counts for 180 days from when it was made, and `outbound.suppression_retention` sets 1 to 730 days:

```sh
tabellarius admin config set outbound.suppression_retention 90d
```

The setting moves the end of every such entry, those that are there included. A second bounce of the same recipient does not. An entry of a recipient who unsubscribed has no end, and a bounce does not change it. The list goes with its identity: one that is created later under the same name starts with none.
