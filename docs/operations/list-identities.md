# List mail and its links to unsubscribe

What the server adds to the mail of a Sending identity of the type `list`, what an unsubscribe does, and what stays with the application. Newsletters and announcements are List mail; a receipt or a password reset is not, and belongs to an identity of the type `transactional`, which gets none of this.

```sh
tabellarius admin sending-identity create news --type list --sender news@example.org
```

## What each recipient gets

The application submits one message, to as many recipients as it may. Each recipient on another server gets a copy of their own, with two headers the server writes:

```text
List-Unsubscribe: <https://mail.example.org/unsubscribe/...>,
	<mailto:u+...@example.org>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
```

- The link and the address are those of this recipient and of this message. They hold no address, and nobody can make one up.
- Both headers are under the DKIM signatures of the domain, as large receivers ask for.
- The domain of the address is that of `From`, so its `MX` has to be this server. The link is on the host name of this server and needs its port 443.
- **What the application wrote in these two headers is taken out.** Receivers want one link, and it has to stop the mail here. The other `List-` headers, such as `List-Id` and `List-Help`, stay as they are.
- A recipient with an account on this server gets the text as it was submitted, without these headers.
- A link works for 180 days at least, also once the Delivery history of its message is gone.

## What an unsubscribe does

A mail client that shows a button sends one request to the link (RFC 8058), and the recipient is on the Suppression list of the identity before it has its answer. Mail to the address does the same, whoever sends it and whatever it says. Nobody is written to.

Opening the link changes nothing, because filters open links too: it shows a page with one button, which makes the same request.

- **It counts at once.** Mail of the identity that waits in the queue for this recipient ends as `suppressed`, without another attempt, also when the identity is deleted afterwards. A message to many recipients goes to them one after the other, and whoever unsubscribes before their turn gets no copy of it. Only the copy that is on its way to their server in that moment still arrives; the history then says what became of it.
- The next message of the application to this recipient is refused at `RCPT`, and its other recipients proceed:

  ```text
  550 5.7.1 The Suppression list of this identity has this recipient (unsubscribed)
  ```

- The list is that of one identity. Another one still writes to the recipient, so lists that people leave one by one need an identity each.
- **Such an entry has no end.** `outbound.suppression_retention` is for dead addresses, which may come back to life. Whoever asked for no more mail has to say that they want it again, to the application, and then an Administrator takes the entry off:

  ```sh
  tabellarius admin sending-identity suppression list news --search example.net
  tabellarius admin sending-identity suppression remove news user@example.net --reason "subscribed again on the site"
  ```

- After that the links in older messages work again.
- An entry for a dead address becomes one of an unsubscribe when its recipient asks. It never goes the other way: a recipient has one entry, and a later bounce leaves it as it is.
- The Delivery history of the message says that its recipient unsubscribed, and whether by the link or by mail. The state of a message that was delivered stays so; one that waited is `suppressed`. `tabellarius admin delivery show` says it, with the entry and the command that takes it off ([Delivery history](delivery-history.md)).
- It counts for a domain this server hosts too. When the domain of a recipient moves here, the identity writes to them no more than before. Only entries for dead addresses stop counting then ([Bounces](bounces.md)).
- A suspended identity changes nothing here. Deleting an identity deletes its list, and its links then answer that there is no such page.

`tabellarius_unsubscribes_total` counts the outcomes of both ways. No log, metric or audit entry has a link or an address.

## What stays with the application

- **A link in the body.** The server does not change the text. A link the application writes there is its own, and has to stop the mail in the application.
- **Who is on its list.** The server does not tell the application of an unsubscribe when it happens. The application learns of it by the refusal at `RCPT` above, and should then take the recipient off its own list.
- **Consent, and complaints.** Large receivers count how many recipients report a message as spam, and refuse the mail of a domain past a small share. The server does not see these reports. Look at what the receivers show of your domain, such as Google Postmaster Tools.

## When links do not work

- `404`: the link was cut or changed on the way, is too old, its identity is deleted, or `queue.db` is an older copy and does not know the recipient.
- `429`: many links that are none came from one network within a minute. Right ones from there still work.
- `503`: the server could not write the change. Nothing was changed, and mail providers try again.
- Mail to the address needs the `MX` of the domain: on a server that is not yet the one of its domain, only the link works.
