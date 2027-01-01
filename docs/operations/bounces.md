# Bounces and Suppression lists

What the server makes of a message that another server refuses for good, and who an application writes to no more because of it. In this version the lists are there, and nothing adds to them yet: a failure is in the Delivery history alone.

Each Sending identity has a Suppression list: the recipients it writes to no more, because their server said that the address is none. Mail to dead addresses is what ruins the reputation of a server first. The list is that of one identity: another one, and the Users, still write to the address.

## What a failure is about

A failure has one of three classes:

- **Invalid address.** The recipient goes on the Suppression list of the identity.
- **Policy.** The receiver wants no mail of this sender or of this server. The address is good, so it goes on no list.
- **Other.** The message failed, and nothing else follows. Everything the table below does not name is of this class: a full mailbox (`5.2.2`), a domain that does not exist (`5.1.2`), which may be back tomorrow, or a `550` without an enhanced code, which servers give for a missing mailbox and for a policy alike. Some large receivers name no enhanced code, so mail to their dead addresses goes on failing.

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
- An address is invalid only when the answer is to the recipient, or to a message that went to this one recipient, never to what comes before. An answer to a message that went to several does not say which address is none.
- A domain whose DNS says that it takes no mail (a null MX) is as `5.1.10`, without a question to a server. One that does not exist, or has no server, is as `5.1.2`.
- In a report that comes back later, the `Status` counts, unless it is only `5.0.0` and the report repeats an answer that says more. The report has to be about the address that was written to: one about the address a forward there leads to does not count. Some servers, such as Exim, name the address they were given even then, and nothing tells the two apart.

## Answers that are known

A few receivers give one code to several things. An answer of this table, from a server at or below one of these names, or in a report that names no server, with this code and all of these words, is of the class **other**. The words of an answer can only keep a recipient off a list. They never put one there.

| Receiver | Code | Words | What it is | Source, and when it was read |
|---|---|---|---|---|
| `google.com` `googlemail.com` | `5.2.1` | `receiving` `rate` | too much mail at once | <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>, 2027-01-01 |

## The list of an identity

```sh
tabellarius admin sending-identity suppression list shop
tabellarius admin sending-identity suppression list shop --search example.net
tabellarius admin sending-identity suppression remove shop user@example.net --reason "the mailbox is back"
```

`list` shows each recipient with the answer that put it there, since when, until when, and the id of its Delivery record. `remove` takes one off: the next message to it leaves, and a new bounce puts it back. The audit log has both, without an address: a removal is named by the identity and that id.

An address counts whatever its case, and with its tag: `a+shop@example.net` and `a@example.net` are two.

An entry counts for 180 days from when it was made, and `outbound.suppression_retention` sets 1 to 730 days:

```sh
tabellarius admin config set outbound.suppression_retention 90d
```

The setting moves the end of every entry, those that are there included. A second bounce of the same recipient does not. The list goes with its identity: one that is created later under the same name starts with none.
