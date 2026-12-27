# What teaches the spam filter

Author: Romain G.

Each account has its own filter. It learns from what the User of the account does with their mail, in any mail client. There is nothing to set up.

## What a User does

- **Move a message to Junk.** It is spam. The account learns its words, its links and its pictures, and who wrote it.
- **Move a message out of Junk**, to the Inbox or to a folder. It is wanted. This undoes what an earlier move said. It is wanted as well when it went by way of Trash.
- **Move it to a folder a client uses for spam**, one with a name such as `Spam` or `Bulk Mail`. From Junk this says nothing. A message the User had called wanted is wanted no longer. The folder that teaches is the one the server has as Junk.
- **Copy, move, or drag from another account**: all are the same to the filter. The last word on a message counts, whenever it comes.
- **Delete a message, or empty Junk.** This says nothing. Spam that was moved to Junk stays learned once it is deleted.

The filter learns a few seconds after the last move, so a move made by mistake can be taken back first. Taken back later, the message is wanted. The undo of some clients does not move the message: it takes back the mark that it is deleted. That takes back what the move said, and no more: the message is neither spam nor wanted. This holds as well when the copy in Junk is gone by then.

What the User says by a move holds for that message for good. What the server finds out by itself later never replaces it.

Whoever moves thousands of messages at once has the newest 500 of a day learned. The others count for nothing but the metrics. So do those past 2,000 a day of an account whose messages are moved back and forth.

Two messages of one proved address in Junk, and none of them taken back, are enough: the next ones of that address go to Junk by themselves, however much their words are like wanted mail. One alone may be a mistake. It has 3 points at most, within the bound that all signs of honest mail share (below), so it sends nothing to Junk beside those alone. One message moved out ends it. The words take longer, some hundreds of messages, since a filter that judges by a few words judges badly.

A sender the User knows, because they wrote to them, is no longer protected once one of their messages is moved to Junk. A forged message costs its victim nothing: it counts only when authentication proves who wrote it.

## What is learned without a move

A good filter leaves few messages to move, so once a day it also looks at the mail nobody moved:

- **Mail that was kept.** After a week, a message of the Inbox that was answered, flagged, or read and filed in a folder is wanted. After a month, one that was only read is, for a User who moved something into or out of Junk in the last six months.
- **Obvious spam.** A message the filter gave 10 points or more, which is in Junk and nowhere else after 30 days, is spam. What the filter learned does not count in these points, or it would teach itself.

Both have bounds for each day, account and author, and a move by the User has the last word. Older mail of an author that was kept does not count once the User moved a message of that author to Junk: only what came after it can.

**Look at Junk now and then.** An honest message that stays there for a month without a look may teach the filter that its like is spam. One move out of Junk undoes it.

## What never teaches

- A message that is only received, opened or previewed.
- What the server does by itself, imports included.
- The keywords `$Junk` and `$NotJunk` that some clients set when they judge a message. They are counted, no more: a filter of a client sets them too. Have the client move the message.

**Turn off the junk filter of the mail clients that move mail on their own.** The server cannot tell such a move from one made by hand, and would learn the errors of that filter. The same goes for the rules of a client that file mail in Junk, unless they are what you want.

## What the others get from it

A User who judges a sender whom authentication proves also casts a vote on the address, and on its domain unless anybody can have an address there. When enough other accounts agree, a message of that sender has 2 points more, or 1 for the domain. Enough is one other account on a `personal` server, two on an `organization` (the setting `server.install_type`).

The text of the message counts too, whoever sent it, when it has 512 bytes or more. Once enough accounts moved messages with nearly the same text to Junk, two at least and from two domains, and nobody moved one out of Junk, the text is on the list of the server: the next message like it has 3 points more. It leaves the list when somebody moves one back, or when nobody junks another for 90 days. `tabellarius admin spam texts list` shows it with `by Users`, and `tabellarius admin spam texts remove HASH` takes it off, with those near it, for as long as it would have been there, whatever the Users move then.

The highest of these counts alone. It is a hint, which never refuses a message:

- People move newsletters to Junk that others like to read. So the votes of others count as one of the signs that honest mail has too, such as a server without a reverse name, a locked file or a missing link to unsubscribe. All of them together, with the words the account itself learned, have 4.49 points at most, and `ordinary-capped` takes away what is beyond. A missing proof of the author adds up to 1.5, which is still below Junk.
- Mail that somebody forwards often fails SPF and DMARC. When the policy of the domain of its author asks for nothing (`p=none`), that has up to 3 points, and all these signs together have what is left below Junk: 5.99 points with the proof. A failure where the policy is `quarantine` or `reject` is no such doubt, and counts apart.
- They do send a message to Junk that has something else against it: a blocklist names its server or a link, a link is made to deceive, you listed its text, or enough pairs of its words are known from the spam of the account itself (`known-learned-spam`).
- Two messages of one address that an account itself moved to Junk have all their points, for that account. One has what the other signs leave of the same bound, and so have three messages from two addresses of its domain.

Votes are kept for 180 days, as keyed hashes of the sender and the fuzzy hash of the text, 20 for one sender and 2,000 for an account, of which the latest 256 say something of a text. Where there are more, those of mail that was only kept leave first, then the oldest moves. The votes of an account that is closed or suspended count for nobody else from that moment on, and what the accounts learned together is made again without it. They count again within a day once it is open. `forget`, below, has them go for good.

No account is told who voted, nor against whom. Where few people have an account, they can tell: on a server with two accounts, a vote of another User is that of the other one. Mail that was only answered, filed or read says nothing of its text. It does speak for its sender, whose address the votes of others then do not count against: two people who act together can find out so whether somebody kept a letter of theirs. Set `server.install_type` to `organization` if that matters: one account alone then says nothing to another. What several accounts learned of words is in `spam.server_statistics`.

## When an account learned something wrong

```sh
tabellarius admin spam explain user01@example.org --mailbox Junk --uid 12
tabellarius admin spam forget user01@example.org
tabellarius admin spam forget user01@example.org --obvious
```

`explain` says which layer gave which points. The layer `statistics` is what the account learned of the words, `votes` what was said of the sender and of the text.

`forget` has the account start again: what it learned and its votes go, and what came or was moved until then is not learned again. It asks first, unless `--yes` is there, and is in the audit log. `--obvious` forgets only the obvious spam that nobody moved. Do it when a mail client moved good mail to Junk for days, or after somebody else had the password of the account.

Once the command says it is done, no message is judged by what was forgotten any more: the texts its votes had listed leave the list, and what the accounts learned together is made again without it. It waits for the message the filter is learning from. When the answer says that it took too long, the server goes on until it is done: ask again to hear that it is. What stays:

- the address books. Whoever is no Known correspondent since one of their messages went to Junk is one again when the User writes to them or moves the message out;
- the counts of the metrics, and how often the filter was wrong (below);
- the changes themselves, in the log of the database: keyed hashes of the words, the links and the senders, and the fuzzy hash of the texts. They stay until the log is cut after the next backup that was verified, and in each backup until it is deleted. This version makes no backup by itself, so nothing cuts the log yet.

## How often the filter is wrong

```sh
tabellarius admin spam metric
tabellarius admin spam metric user01@example.org --from 2026-W45 --to 2026-W52
tabellarius admin spam metric user01@example.org --messages --reason "asked by the user"
```

For each account and week it says how many messages the filter judged and put in Junk, and how many the User corrected:

- **missed spam**: the filter put it in the Inbox, and the User has it in Junk;
- **false positive**: the filter put it in Junk, and the User took it out to keep it. Those whose author was a Known correspondent are counted apart, too.

A message counts once, in the week it was received in (ISO 8601, in UTC), whenever it was moved. So a past week can still change. Whoever takes a move back takes the mistake back. To delete a message corrects nothing, and a mistake stays when its message is deleted, however soon after the move. Refused mail is not here: see `tabellarius admin spam rejections`.

Read the figures with what is said beside them:

- **Nobody has moved a message**: the zero of an account that never sorts proves nothing.
- **Not counted yet**: an account where nobody moves anything is counted once a day.
- **Under way**, **not whole**: the week is not over, or the counting began in it.
- **Moved within seconds**: when half of the missed messages at least were moved as soon as they came, a mail client with a filter of its own did it, more often than not. Its errors are in the figures and in what the account learned: turn that filter off.
- The accounts have a sum and no rate together: one that never sorts would make it look good. The sum says how many accounts are missing from it because they cannot be read.

`--messages` lists the messages, with where they are now for `explain`, and is in the audit log. The figures of Shadow mode count otherwise: a message counts once, however many accounts it is for, and a refusal that was held back is a false positive when it was honest mail.

The figures are kept for 400 days, and go with the account. Moves made before the server was updated to this version are not in them.

## What to watch

| Metric | What it counts |
|---|---|
| `tabellarius_spam_learned_total` | the messages learned, by `label` and by `source`: what said so |
| `tabellarius_spam_not_learned_total` | the messages moved that were not learned, by `cause`: they were gone before (`gone_before`), one day had more than an account learns (`over_the_bound`), or a fault in the server kept it from reading them (`unreadable`) |
| `tabellarius_spam_keywords_total` | the changes of `$Junk` and `$NotJunk`, by `label` |

Four alerts are about it. In each case the log of the server says why:

- `spam-learning`: for a day at least, the filter could read nothing of what is done in some accounts. It tries again every five minutes, and the alert ends once it can.
- `spam-layer` that names the `learner`: work on a message never ends. The message teaches nothing and the others do. When no thread is left the filter learns nothing more until the server starts again: what is moved waits, and is learned then. Only what is read together with two such messages of one account is given up, about 1,000 moves at most (`unreadable`), or they would take every thread again after each start. Restart the server when it suits, and report it: it is a defect.
- `spam-layer-panics` that names the `learner`: the filter fails on some messages, again and again. They teach nothing, and the others do. It is a defect: report it.
- `consumer-lag` that names `spam-learner`: an account has 100,000 changes the filter did not read. It comes long after the first one.

The numbers are in `crates/types/src/limits.rs`, under `SPAM_LEARNER_`, `SPAM_LEARNED_`, `SPAM_VOTES_`, `SPAM_TEXT_`, `SPAM_VOTED_`, `SPAM_KEPT_`, `SPAM_LEFT_`, `SPAM_ALONE_`, `SPAM_OBVIOUS_`, `SPAM_VOTERS_MIN_`, `SPAM_METRIC_` and `SPAM_MOVED_`.
