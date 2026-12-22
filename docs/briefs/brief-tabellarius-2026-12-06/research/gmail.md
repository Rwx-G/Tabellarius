# Gmail context for Tabellarius - research report

Date: 2026-12-06. Author: Romain G. Scope: what Gmail is as of late 2026, what changed for self-hosters, what Gmail/Yahoo/Microsoft demand of senders, how comparable webmails stack up, what each Gmail feature costs in JMAP/IMAP terms, and a recommended phasing for the Tabellarius webmail.

Confidence convention: claims with a source URL were checked in this research pass (web search or fetch of the page). Claims marked **UNVERIFIED** come from general knowledge or a single non-authoritative source and must be checked before they go into the PRD.

---

## 0. Key facts that change the brief

1. **Gmail stopped being a front-end for third-party mailboxes on the web.** "Check mail from other accounts" (POP fetch) closed to new users after Q1 2026 and ends for existing users in January 2027; Gmailify (Gmail spam filtering, categories, search operators, better notifications applied to a third-party account) is being removed too. IMAP accounts in the Gmail mobile apps are explicitly not affected. Source: [Gmail Help 16604719](https://support.google.com/mail/answer/16604719?hl=en). Consequence: a self-hoster can no longer lean on Gmail's web UI or Gmail's spam filter for a custom-domain mailbox. Tabellarius must bring its own spam filtering (already planned) and its own Gmail-class webmail. This is a market opening, and it raises the bar on the webmail.
2. **The Gmail Android app is a plain IMAP client for a self-hosted account in 2026** ("Other" then "Personal (IMAP)", password; app password suggested; no OAuth required). Without Gmailify, nothing Gmail-side filters or categorizes that mail. Source: [Gmail Help 6078445](https://support.google.com/mail/answer/6078445?hl=en&co=GENIE.Platform%3DAndroid).
3. **The Gmail app's Exchange ActiveSync client is fragile.** Regressions broke EAS sync with third-party servers (Zimbra, Horde, Group-Office, Tobit) from Gmail 2025.10 builds until about mid-January 2026, and Exchange Online sign-in/sync again in May 2026 (fixed in Gmail 2026.05.11). Microsoft enforces EAS 16.1 minimum on its own services since 2026-03-01. Sources: [heise 2025-12](https://heise.de/-11111860), [heise fix](https://heise.de/-11307821), [heise May 2026](https://heise.de/-11290000), [Google status](https://www.google.com.br/appsstatus/dashboard/incidents/kWSuRqLdsXGzT7Qxjdmz?hl=en), [Microsoft EAS 16.1](https://support.microsoft.com/topic/71147974-7aca-491b-978a-ab15e360434c). Phase 2's success criterion depends on a client Google maintains unevenly; plan EAS 16.1 and a regression suite against Gmail app releases.
4. **Android still has no native CalDAV/CardDAV.** DAVx5 remains the standard answer (Fastmail's own help says so; DAVx5 shipped releases through mid-2026). The addendum's memory-based statement is confirmed. Sources: [Fastmail Android help](https://www.fastmail.help/hc/en-us/articles/1500000279881), [DAVx5 manual](https://manual.davx5.com/introduction.html).
5. **Sender rules tightened, and DMARC itself changed.** Gmail ramped up enforcement in November 2025 with temporary (4.7.x) and permanent (5.7.x) rejections; Microsoft requires SPF+DKIM+DMARC for 5,000+/day senders since 2025-05-05; DMARCbis was published as RFC 9989/9990/9991 in May 2026 (obsoletes RFC 7489; PSL replaced by DNS tree walk; `pct`, `rf`, `ri` deprecated; new `np` tag). Sources in section 3. The DMARC evaluator and the DNS checker must implement RFC 9989, not RFC 7489.
6. **New IETF registry work directly supports Gmail-like features.** RFC 9979 (May 2026) registers `$muted`, `$followed`, `$canunsubscribe`, `$unsubscribed`, `$hasattachment`, `$memo`, `$notify`, `$new`, `$maskedemail` keywords and the `Snoozed`, `Scheduled`, `Memos` mailbox attributes. Source: [datatracker](https://datatracker.ietf.org/doc/draft-ietf-mailmaint-messageflag-mailboxattribute/). Use these names instead of inventing private ones.
7. **JMAP Calendars is still not an RFC** (draft-35, 2026-11-24, in the RFC Editor queue, blocked on a normative reference). JMAP Contacts (RFC 9610), Sieve (RFC 9661), Quotas (RFC 9425), Blob (RFC 9404), Web Push VAPID (RFC 9749) are published. Sources in section 5.
8. **Gmail's AI wave is mostly cloud and partly paid**, and Gmail's flagship 2026 direction is the "AI Inbox" (to-dos and topics instead of a message list). Proton's Scribe shows the local alternative: an on-device model with a ~4 GB download. Under Tabellarius's "local, optional, off by default" rule, only a narrow subset is reasonable, and none of it belongs before phase 4.
9. **Recommended change to the MVP top 3:** keep threads, operator search and undo send; add scheduled send (marginal cost once undo send uses a server-side hold queue), a core keyboard-shortcut set (client-only), and a one-click unsubscribe button (server-side RFC 8058 POST, ties to the spam story). Decide now that storage is multi-mailbox (labels-capable), even if the labels UI stays in phase 3. Details in section 6.

---

## 1. Gmail feature inventory (web and Android), late 2026

Columns: feature, notes, source. "Help" means a Gmail Help Center page. Items marked UNVERIFIED were not re-checked in this pass.

### 1.1 Reading

| Feature | Notes | Source |
|---|---|---|
| Conversation view (threads) | Toggleable; threads shown as stacked messages | UNVERIFIED (long-standing) |
| Inbox types: Default (category tabs), Important first, Unread first, Starred first, Priority Inbox, Multiple Inboxes | Multiple Inboxes = saved-search panes | UNVERIFIED |
| Category tabs: Primary, Social, Promotions, Updates, Forums | Search operator `category:` also accepts `reservations`, `purchases` | [Help 7190](https://support.google.com/mail/answer/7190) |
| Purchases view (orders, deliveries) and package tracking | Announced 2025-09-11; builds on 2022 package tracking; deliveries due within 24 h pinned | [Google blog](https://blog.google/products/gmail/one-stop-purchase-tracking-in-gmail/) |
| Promotions "Most relevant" sort | Ranks by interaction with sender; "Most recent" stays | same |
| Summary cards (bills, travel, orders) | Undated in sources | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| Reading pane (right/below/none), display density, themes, dark mode | | UNVERIFIED |
| Hover actions on the list (archive, delete, mark read, snooze) | 2018 redesign | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| Attachment chips and in-browser preview (images, PDF, Office via Docs viewer) | | UNVERIFIED |
| Remote images via Google image proxy | Hides recipient IP; defeats some tracking | UNVERIFIED |
| Emoji reactions | Since Oct 2023 on Android; on by default for Workspace from 2026-02-09; not for >20 recipients or group lists | [Help 14080429](https://support.google.com/mail/answer/14080429), [Workspace Updates](https://workspaceupdates.googleblog.com/2026/01/emojis-reactions-in-gmail-will-be-on-by-default.html) |
| Hovercards (contact card on hover) | | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| BIMI logos and verified-sender checkmark | | UNVERIFIED |
| Show original, download .eml, print, translate message | | UNVERIFIED |
| AMP for Email (dynamic email) | Adoption and current status not checked | UNVERIFIED |

### 1.2 Composing

| Feature | Notes | Source |
|---|---|---|
| Undo send | Window 5 to 30 s, set on desktop | [Help 14080429](https://support.google.com/mail/answer/14080429) |
| Scheduled send | | UNVERIFIED (long-standing) |
| Rich text formatting, inline images, pop-out and full-screen compose, multiple drafts | | UNVERIFIED |
| Signatures (several, per identity), "Send mail as" other addresses | | UNVERIFIED |
| Templates (formerly canned responses) | | UNVERIFIED |
| Recipient autocomplete from contacts and history | | UNVERIFIED |
| @-mention / "+" contact tagging in body | | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| Reply-all warning when replying to someone outside To/Cc | 2026-07-30 | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| Large attachments via Drive links | | UNVERIFIED |
| Confidential mode (expiry, no forward/copy/print, SMS passcode) | Viewer-side restriction only, not cryptographic | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| Client-side encryption / E2EE to any recipient | Workspace Enterprise Plus + Assured Controls; GA to any recipient Oct 2025; mobile Apr 2026; external recipients read in a restricted web view | [Workspace Updates 2025-10](https://workspaceupdates.googleblog.com/2025/10/send-gmail-end-to-end-encrypted-emails-in-gmail.html), [2026-04](https://workspaceupdates.googleblog.com/2026/04/gmail-end-to-end-encryption-now-available-on-mobile-devices.html) |
| Spell and grammar check | Proofread (AI) is paid, see 1.6 | [Google blog](https://blog.google/products-and-platforms/products/gmail/gmail-is-entering-the-gemini-era/) |

### 1.3 Organizing

| Feature | Notes | Source |
|---|---|---|
| Labels (nested, coloured), "Move to" and "Label as" | Labels are the storage model; IMAP shows them as folders | [Gmail IMAP extensions](https://developers.google.com/workspace/gmail/imap/imap-extensions) |
| Archive (remove Inbox label) | All Mail = `\All` special-use folder over IMAP | same |
| Stars (several star/icon types), Important markers | `has:yellow-star`, `is:important` | [Help 7190](https://support.google.com/mail/answer/7190) |
| Snooze | `in:snoozed`; shortcut `b` | [Help 7190](https://support.google.com/mail/answer/7190), [Help 6594](https://support.google.com/mail/answer/6594?hl=en) |
| Mute thread | `is:muted`; shortcut `m` | same |
| Nudges (follow-up reminders on unanswered mail) | | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| Manage subscriptions | One page listing senders by volume with an Unsubscribe button; Android from April 2025, announced 2025-07-08 for web/Android/iOS | [Workspace Updates](https://workspaceupdates.googleblog.com/2025/07/manage-email-subscriptions-in-gmail.html), [Google blog](https://blog.google/products/gmail/new-manage-subscriptions-unsubscribe/) |
| Unsubscribe link next to the sender name | Uses List-Unsubscribe | UNVERIFIED (behaviour well known) |
| Block sender, report spam, report phishing | | UNVERIFIED |
| Side panel: Calendar, Keep, Tasks, add-ons | | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |

### 1.4 Search

| Feature | Notes | Source |
|---|---|---|
| Operators | `from: to: cc: bcc: subject: after: before: older_than: newer_than: older: newer: OR {} AND - AROUND label: category: has:attachment/drive/document/... list: filename: "" () in:anywhere in:archive in:snoozed is:muted is:important/starred/unread/read has:<star> deliveredto: size: larger: smaller: + rfc822msgid: has:userlabels has:nouserlabels label:encryptedmail header:` | [Help 7190](https://support.google.com/mail/answer/7190) |
| Search chips (filters under the search box), suggestions as you type | | UNVERIFIED |
| AI Overviews in search (natural-language answer) | Paid (AI Pro/Ultra) | [Google blog 2026-01-08](https://blog.google/products-and-platforms/products/gmail/gmail-is-entering-the-gemini-era/) |
| Gmail Live (voice Q&A over the inbox) | I/O 2026, AI Ultra first | [TechCrunch 2026-05-19](https://techcrunch.com/2026/05/19/you-can-now-talk-to-your-gmail-inbox-as-seen-at-google-io-2026/) |

### 1.5 Automation

| Feature | Notes | Source |
|---|---|---|
| Filters (match on from/to/subject/has words/size/attachment; actions: skip inbox, label, star, forward, delete, never spam, categorize) and "Filter messages like these" | | UNVERIFIED (long-standing) |
| Vacation responder | | UNVERIFIED |
| Auto-forwarding with verification | | UNVERIFIED |
| Keyboard shortcuts (`c r a f e # j k o / x s l v b z m ?`, `g i` jumps) | Must be turned on in Settings, so off by default | [Help 6594](https://support.google.com/mail/answer/6594?hl=en) |
| Help me schedule (propose meeting times) | | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |

### 1.6 AI (Gemini)

| Feature | Availability | Source |
|---|---|---|
| AI Overview thread summaries | Free, US English first, 2026-01-08 | [Google blog](https://blog.google/products-and-platforms/products/gmail/gmail-is-entering-the-gemini-era/) |
| Help Me Write (draft, polish), personalised with context from other Google apps (Feb 2026) | Free | same |
| Suggested Replies (successor to Smart Reply, style-matched) | Free | same |
| Smart Compose (inline completion) | Off by default in EEA, Japan, Switzerland, UK | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |
| Proofread | Paid (AI Pro/Ultra) | [Google blog](https://blog.google/products-and-platforms/products/gmail/gmail-is-entering-the-gemini-era/) |
| Q&A over the inbox (AI Overviews in search, "Ask Gemini") | Paid | same |
| AI Inbox (suggested to-dos, topics to catch up on, VIP detection) | Trusted testers Jan 2026; AI Ultra then Pro/Plus (I/O 2026); paid Workspace from 2026-10-12, US English | [Workspace Updates 2026-10-15](https://workspaceupdates.googleblog.com/2026/10/gmails-ai-inbox-is-rolling-out-to-paid-Workspace-users.html), [TechCrunch](https://techcrunch.com/2026/05/19/you-can-now-talk-to-your-gmail-inbox-as-seen-at-google-io-2026/) |
| Ready-to-send drafts, instant file access, to-do completion | Announced I/O 2026, no dates | [TechCrunch](https://techcrunch.com/2026/05/19/you-can-now-talk-to-your-gmail-inbox-as-seen-at-google-io-2026/) |
| Gemini side panel (Workspace) | Included in Business/Enterprise since 2025-01-15 | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |

Google states mail content is not used to train public models; many features are on by default and disabled under "Smart features" ([Fortune / TechCrunch coverage](https://techcrunch.com/2026/01/08/gmail-debuts-a-personalized-ai-inbox-ai-overviews-in-search-and-more/)).

### 1.7 Security and privacy

| Feature | Notes | Source |
|---|---|---|
| Spam, phishing and malware filtering; warning banners | | UNVERIFIED (behaviour) |
| 2-step verification, passkeys, security checkup | Google account level | UNVERIFIED |
| Client-side encryption (Workspace) | see 1.2 | see 1.2 |
| Confidential mode | see 1.2 | see 1.2 |
| Image proxy | see 1.1 | UNVERIFIED |
| Change your @gmail.com username | US from 2026-03-31; once per 12 months, lifetime cap | [TechRepublic](https://www.techrepublic.com/article/news-gmail-username-change-feature-us/) |

### 1.8 Multi-account, offline, accessibility

| Feature | Notes | Source |
|---|---|---|
| Account switcher (several Google accounts), delegation (Workspace) | | UNVERIFIED |
| Android app: add IMAP accounts ("Other"), Outlook/Yahoo/iCloud via provider list, Exchange | | [Help 6078445](https://support.google.com/mail/answer/6078445?hl=en&co=GENIE.Platform%3DAndroid), [Workspace EAS](https://support.google.com/work/android/answer/7065453?hl=en) |
| Offline Gmail on the web (Chrome) | | UNVERIFIED |
| Screen reader support, high contrast, shortcuts | | UNVERIFIED |
| Android swipe actions, select all, notification per label | | UNVERIFIED |

### 1.9 Removed or ending

| Feature | Date | Source |
|---|---|---|
| POP fetch ("Check mail from other accounts") | New users blocked after Q1 2026; existing users until January 2027 | [Help 16604719](https://support.google.com/mail/answer/16604719?hl=en) |
| Gmailify | Removal announced with the above; same page | same |
| Inbox by Gmail | 2019 | [emailanalytics](https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/) |

---

## 2. Changes that matter to a self-hoster

### 2.1 End of Gmailify and POP fetch

- **Scope.** Gmail "will no longer support checking emails from third-party accounts through POP"; on the web the "Check mail from other accounts" option disappears. Gmailify's benefits (spam protection, better mobile notifications, inbox categories, advanced search operators on a linked third-party account) are removed. Messages already synced stay. [Help 16604719](https://support.google.com/mail/answer/16604719?hl=en)
- **Dates.** "After the first quarter of 2026, this feature no longer supports new users." "Existing users can still use the feature until January 2027." The page does not split dates between Gmailify and POP. Press coverage first said January 2026 ([The Register](https://www.theregister.com/2026/01/05/gmail_dropping_pop3/)); heise reported the extension ([heise](https://heise.de/-11185502)). Google's page is authoritative.
- **Not affected.** IMAP accounts in the Gmail app on Android/iOS; one-time import; forwarding into Gmail (Google's suggested replacement). "Send mail as" is not mentioned on the page (UNVERIFIED whether it changes).
- **What it means for Tabellarius.**
  - Users who used Gmail web as the UI for a custom domain (POP fetch + Send mail as) must move to forwarding (which hands spam filtering and privacy to Google) or to a real webmail. A Gmail-like webmail on the user's own server is exactly the gap.
  - Forwarding aliases from Tabellarius into Gmail becomes more common. Forwarded mail must survive DMARC at Gmail: implement SRS for the envelope and ARC sealing. Gmail's FAQ says DMARC alignment is not required for forwarded or mailing-list mail ([FAQ 14229414](https://support.google.com/a/answer/14229414)); Google's forwarding best-practices page recommending ARC was not fetched (UNVERIFIED).
  - The Gmail app no longer adds Google spam filtering or categories to a self-hosted IMAP account. Server-side spam filtering and, later, server-side categories (stored as keywords or mailboxes visible over IMAP) are the only filtering the phone will show.
  - Fastmail still offers "mail fetch from other accounts" ([Fastmail features](https://www.fastmail.help/hc/en-us/articles/360058753254)). A Tabellarius IMAP/POP fetcher would help users consolidate, but it overlaps the Modoboa importer; see phasing.

### 2.2 How the Gmail Android app adds third-party accounts in 2026

- **IMAP.** Profile, Add another account, Other, address, "Personal (IMAP)", password, IMAP and SMTP settings (example uses port 993 SSL/TLS). The page suggests an app password when extra security applies. No OAuth step for "Other". [Help 6078445](https://support.google.com/mail/answer/6078445?hl=en&co=GENIE.Platform%3DAndroid)
  - Implication: Tabellarius needs app passwords (per-device credentials) on day one, because the main password should be protected by 2FA on the webmail while IMAP/SMTP/DAV clients need a static secret. Fastmail requires app passwords for the same reason ([Fastmail Android](https://www.fastmail.help/hc/en-us/articles/1500000279881)).
  - Autoconfiguration: whether the Gmail app reads Mozilla autoconfig, RFC 6186 SRV records or Microsoft Autodiscover for "Other" accounts was not verified (UNVERIFIED). Publishing all three is cheap.
- **Exchange (EAS).** The app supports "Exchange and Office 365" accounts. Managed configuration has `exchange_authentication_type` = `allow_modern_authentication` (default) or `allow_basic_authentication`; "if modern authentication isn't possible, basic authentication is used". [Workspace EAS](https://support.google.com/work/android/answer/7065453?hl=en). For a non-Microsoft server the consumer flow therefore still accepts an address + password (consistent with the brief's phase 2 criterion; the consumer UI flow itself was not re-verified, UNVERIFIED).
  - Reliability record: Nov 2025 to mid-Jan 2026 regression broke EAS with Zimbra, Horde, Group-Office, Tobit (mail, contacts and calendar sometimes empty; Google's workaround was to uninstall app updates) ([heise](https://heise.de/-11111860), [Group-Office](https://www.group-office.com/blog/2025/11/gmail-android-activesync-bug), [Horde list](https://lists.horde.org/archives/horde/Week-of-Mon-20251117/059968.html)); May 2026 regression with Exchange Online fixed by Gmail 2026.05.11 ([Google status](https://www.google.com.br/appsstatus/dashboard/incidents/kWSuRqLdsXGzT7Qxjdmz?hl=en), [heise fix](https://heise.de/-11307821)).
  - Microsoft requires EAS 16.1 or later for its services since 2026-03-01 ([Microsoft](https://support.microsoft.com/topic/71147974-7aca-491b-978a-ab15e360434c)). Whether the Gmail app speaks 16.1 is disputed (UNVERIFIED). Tabellarius should advertise 14.1 and 16.1 and test both.
  - Alternatives on Android if the Gmail app breaks again: Samsung Mail and Outlook mobile speak EAS; Thunderbird mobile does not (per heise, Dec 2025).
- **OAuth.** Not required for third-party IMAP or EAS in the Gmail app. Google's own services turned off password ("less secure apps") access on 2025-03-14, which concerns clients reaching Google, not Tabellarius ([Google Workspace](https://knowledge.workspace.google.com/admin/sync/transition-from-less-secure-apps-to-oauth?authuser=1)).

### 2.3 Calendar and contacts on Android

- Android's stock calendar and contacts apps do not speak CalDAV/CardDAV; a sync adapter is required. Fastmail's help recommends DAVx5 after testing; Kerio and Oracle docs say the same. [Fastmail](https://www.fastmail.help/hc/en-us/articles/1500000279881), [Kerio](https://support.kerioconnect.gfi.com/en-us/article/112928-configuring-caldav-carddav-accounts-in-android), [Oracle](https://docs.oracle.com/cd/F26413_61/books/ConnMobApps/c-Setting-Up-Cal-DAV-and-Card-DAV-Publishing-on-anAndroid-Device-ad15213803.html).
- DAVx5 is alive in 2026 (4.5.18-ose uploaded 2026-07-21 per APKMirror), free on F-Droid, paid on Play. It writes into Android's calendar/contacts providers, so Google Calendar and Google Contacts display the synced data. [DAVx5 manual](https://manual.davx5.com/introduction.html), [F-Droid](https://f-droid.org/packages/at.bitfire.davdroid/)
- EAS accounts expose calendar and contacts through the same Android providers, which is why phase 2 removes DAVx5 for Gmail-app users. Given 2.2, keep DAVx5 as the documented, supported fallback even after phase 2, and make CalDAV/CardDAV discovery (`/.well-known/caldav`, `/.well-known/carddav`, SRV) flawless for it.

---

## 3. Sender requirements (outbound deliverability)

### 3.1 Comparison table

| Requirement | Gmail (personal accounts) | Yahoo | Microsoft Outlook.com (consumer) |
|---|---|---|---|
| Who is "bulk" | Close to 5,000+ messages/day to personal Gmail; permanent status once reached | No number published ("significant volume") | 5,000+ messages/day, same 5322.From domain |
| Applies to Workspace recipients | No | n/a | n/a (consumer domains only) |
| All senders | SPF **or** DKIM; DKIM key >= 1024 bits; valid forward and reverse DNS (PTR resolving back to the IP); TLS; spam rate < 0.3%; RFC 5322 formatting; no Gmail From impersonation | Authenticate, keep complaints low | Recommended hygiene only |
| Bulk senders | SPF **and** DKIM **and** DMARC (p=none allowed); From aligned with SPF or DKIM domain | SPF, DKIM, DMARC (p=none) | SPF pass, DKIM pass, DMARC at least p=none aligned with SPF or DKIM (preferably both) |
| One-click unsubscribe | Marketing/subscribed mail: `List-Unsubscribe` with HTTPS URL plus `List-Unsubscribe-Post: List-Unsubscribe=One-Click` (RFC 8058) and a visible body link; honour within 48 h | List-Unsubscribe with one-click, RFC 8058 POST "highly recommended", mailto acceptable; body link alone does not count; transactional exempt | Recommended: working, easy unsubscribe link |
| Spam rate | Keep below 0.10% in Postmaster Tools; never reach 0.30% | Below 0.3% | Not specified |
| TLS | Required ("5.7.29 ... requires all bulk email senders to use TLS/SSL") | | |
| Enforcement | Feb 2024 start; Nov 2025 ramp-up: temporary 4.7.x and permanent 5.7.x rejections | Feb 2024; one-click from June 2024 | From 2025-05-05 non-compliant mail goes to Junk; rejection (550 5.7.515) at a date "to be announced" |

Sources: [Gmail sender guidelines](https://support.google.com/a/answer/81126), [Gmail FAQ](https://support.google.com/a/answer/14229414), [Yahoo best practices](https://senders.yahooinc.com/best-practices), [Yahoo FAQ](https://senders.yahooinc.com/faqs), [Microsoft Tech Community](https://techcommunity.microsoft.com/blog/exchange/strengthening-email-ecosystem-outlooks-new-requirements-for-high-volume-senders/4399730), [Microsoft 5.7.515](https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com). Yahoo's 2-day unsubscribe timing is reported by third parties only (UNVERIFIED on Yahoo's own pages). No provider mandates DMARC p=quarantine/reject as of late 2026 (vendor summaries agree; no official page says otherwise).

**DMARCbis.** RFC 9989 (DMARC), 9990 (aggregate reports), 9991 (failure reports), published 2026-05-19/20, Standards Track, obsoleting RFC 7489 and RFC 9091. Changes: DNS tree walk replaces the Public Suffix List for organizational domain discovery; `pct`, `rf`, `ri` deprecated; new `np` (non-existent subdomain policy); SPF alignment uses MAIL FROM only. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html), [dmarc.org](https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/). Check `mail-auth` crate support for RFC 9989 before relying on it (not checked).

### 3.2 What the server must do

Outbound, for every user and every sending identity, by default:

- DKIM-sign every message with the From domain (aligned `d=`), 2048-bit RSA (Gmail minimum 1024) plus optionally Ed25519 dual-signing; key rotation from the admin console. DKIM must cover `List-Unsubscribe` and `List-Unsubscribe-Post` when present (RFC 8058 requirement; UNVERIFIED wording, check RFC 8058 section 4).
- Envelope sender (5321.MailFrom) in the same organizational domain as the From, so SPF aligns. VERP-style bounce addresses for identity bounce attribution must stay inside that domain (for example `bounces+<id>@example.com`), never a foreign domain.
- Publish-and-verify assistant for SPF, DKIM, DMARC (start at p=none with `rua`), MTA-STS, TLS-RPT, PTR. The installer must check that the PTR of the outbound IP resolves to a name that resolves back to the IP (Gmail requirement for all senders).
- Outbound STARTTLS always attempted; MTA-STS and DANE honoured (already in MVP scope).
- RFC 5322 validation of what sending identities submit (exactly one From, Date, Message-ID present and well-formed; add missing Date/Message-ID rather than relay broken mail). Automated tools are the usual offenders.
- SRS and ARC sealing when forwarding (aliases, catch-all to external, Sieve redirect).
- Delivery history decodes provider codes: Gmail 4.7.x rate limits and 5.7.x blocks (5.7.29 TLS verified; 5.7.26 DMARC, 5.7.27 SPF from general knowledge, UNVERIFIED), Microsoft 550 5.7.515. This is what answers "why did that reset email never arrive?".

For the sending identities feature specifically:

- Identity type "marketing/list": the server injects `List-Unsubscribe` (HTTPS endpoint served by Tabellarius plus mailto) and `List-Unsubscribe-Post`, keeps a per-identity suppression list, honours requests immediately (Gmail asks for 48 h), and refuses to send to suppressed recipients. Transactional identities (password reset) are exempt and should not get the header.
- Volume counters per identity and per destination provider, with a warning when a domain approaches 5,000/day to Gmail (bulk status is permanent).
- Complaint signals are mostly outside the server's view: Google Postmaster Tools, Yahoo CFL and Microsoft JMRP/SNDS feedback loops. Link to them and parse ARF reports if the operator subscribes (later).

---

## 4. Comparable webmails (2026)

| Product | Model | Praised for | Gmail-parity notes | Source |
|---|---|---|---|---|
| Fastmail | Hosted, JMAP origin (Cyrus) | Speed, search ("tons of operators, fast, savable"), folders or labels switchable, masked email, snooze, scheduled send, undo send (20 s hold), rules, 7-day restore, mail fetch, CalDAV/CardDAV | Missing per switchers: auto categories; undo send historically missing on web (now present); spam was worse for one switcher | [Fastmail features](https://www.fastmail.help/hc/en-us/articles/360058753254), [5 years blog](https://www.fastmail.com/blog/5-years-of-new-fastmail-features/), [Android Authority](https://www.androidauthority.com/i-ditched-gmail-for-fastmail-3567593) |
| Proton Mail | Hosted, E2EE | Privacy; automatic Categories "while keeping contents private"; newsletter view with one-click unsubscribe; tracking-link protection; Scribe on-device writing assistant (~4 GB download, paid add-on); scheduled send | Snooze status unconfirmed; mobile content search planned autumn 2026 | [Proton roadmap 2026](https://proton.me/blog/2026-autumn-winter-roadmaps), [Yahoo Tech on Scribe](https://tech.yahoo.com/ai/articles/proton-mails-device-ai-writing-153126869.html) |
| Tuta | Hosted, E2EE | Undo send and scheduled send (early 2026), labels (2025), client-side spam filter (Mar 2026), partial-word search on web, inbox-rule reapply | Late to basics, shows how much users expect them | [Tuta undo send](https://tuta.com/blog/tuta-gets-undo-send-and-pending-invitations), [AlternativeTo May 2026](https://alternativeto.net/news/2026/5/tuta-mail-adds-inbox-rules-reapply-button-improved-sync-speed-and-faster-search-results/) |
| HEY | Hosted, opinionated | Screener (approve first-time senders), Imbox, Feed (newsletters pre-opened), Paper Trail (receipts), Reply Later and Focus & Reply | Not Gmail-like; a differentiator source | [hey.com/features](https://hey.com/features/) |
| Superhuman Mail | Client over Gmail/Outlook | Speed and keyboard-first, Split Inbox, Auto Labels, Auto Drafts 2.0 (2026), Ask AI; parent company is the former Grammarly (rebrand 2025-10-29) | Shows the ceiling for keyboard UX | [TechCrunch](https://techcrunch.com/2025/10/29/grammarly-rebrands-to-superhuman-launches-a-new-ai-assistant/), [Superhuman blog](https://blog.superhuman.com/the-next-superhuman-ai/) |
| Bulwark | Self-hosted JMAP webmail for Stalwart, AGPL-3.0, ~1.6k stars | Threads, unified inbox, full-text search, Sieve filters, S/MIME, templates, scheduled send, calendar (iMIP), contacts, files, PWA and web push, shortcuts, 27 languages | Closest functional competitor to the Tabellarius webmail; its README does not list undo send, snooze or labels | [GitHub](https://github.com/bulwarkmail/webmail), [bulwarkmail.org](https://www.bulwarkmail.org/) |
| Roundcube | Self-hosted PHP, GPL-3.0 | Ubiquity, plugins, scale; 1.7.0 stable 2026-05-10 after ~4 years | Folder-centric, plugin-dependent for most Gmail-like features | [Roundcube news](https://roundcube.net/news/), [RC3](https://roundcube.net/news/2026/02/09/roundcube-1.7-rc3-released) |
| SnappyMail | Self-hosted PHP, AGPL-3.0, RainLoop fork | Light (no DB), built-in PGP and Sieve, responsive | Maintenance status contested | [selfhosting.sh](https://selfhosting.sh/compare/roundcube-vs-snappymail/) |
| Thundermail | Hosted by Thunderbird on Stalwart | IMAP/SMTP/JMAP, calendar; invite beta since May 2026 | Validates Stalwart + JMAP as a base; no Gmail-like webmail claims yet | [Thunderbird blog](https://blog.thunderbird.net/2026/04/thunderbird-pro-april-2026-update/) |

### Table stakes vs differentiators (2026)

**Table stakes** (absence is noticed in the first week): threaded view; fast full-text search with operators; undo send; scheduled send; archive/star/read/unread/spam buttons; signatures; vacation responder; multiple identities and aliases with "send as"; recipient autocomplete; drafts autosave; remote images blocked by default; dark mode; responsive layout; keyboard shortcuts; server-side rules/filters; one-click unsubscribe; labels or folders; snooze; desktop notifications; 2FA and app passwords.

**Differentiators** (what reviewers single out): automatic categories / screener (Gmail tabs, Proton Categories, HEY Screener); subscription management; masked aliases (Fastmail, Proton); speed and keyboard-first flow (Superhuman, Fastmail); privacy (tracker blocking, image proxy, Proton link cleaning); restore of deleted mail (Fastmail 7 days); AI writing and summaries (Gmail, Superhuman, Proton Scribe on-device).

Tabellarius already has two differentiators in the brief (masked aliases, learning spam filter) and one more almost free (restore/undelete, phase 4 in the brief).

---

## 5. Feature-to-server/protocol mapping

### 5.1 Relevant standards status (verified)

| Spec | Status | Capability |
|---|---|---|
| RFC 8620 JMAP core (incl. PushSubscription, EventSource) | Published | `core` |
| RFC 8621 JMAP Mail (Email, Thread, Mailbox, SearchSnippet, Identity, EmailSubmission, VacationResponse) | Published | `mail`, `submission`, `vacationresponse` |
| RFC 9007 MDN | Published | `mdn` |
| RFC 9219 S/MIME signature verification | Published | `smimeverify` |
| RFC 9404 Blob management | Published | `blob` |
| RFC 9425 Quotas | Published | `quota` |
| RFC 9661 Sieve scripts | Published Sept 2024 | `sieve` |
| RFC 9610 Contacts (JSContact RFC 9553) | Published | `contacts` |
| RFC 9670 Principals | Published | `principals` |
| RFC 9749 Web Push VAPID | Published March 2025 | `webpush-vapid` |
| RFC 9979 IMAP/JMAP keywords and mailbox attributes | Published May 2026, Informational | registry only |
| JMAP Calendars | draft-ietf-jmap-calendars-35 (2026-11-24), RFC Editor queue, blocked on a reference | `calendars` (registered against draft-22) |
| Email snooze (IMAP, JMAP, Sieve) | draft-ietf-extra-email-snooze-00 (Oct 2023), expired | `mail:snooze` proposed |
| RFC 4865 FUTURERELEASE (SMTP HOLDFOR/HOLDUNTIL) | Published; RFC 8621 lists it among submission extensions and ties `sendAt` to it | via `submission` `submissionExtensions` |
| RFC 8058 one-click unsubscribe, RFC 2369 List-* | Published | n/a |
| RFC 9078 Reaction (emoji reactions) | Published (UNVERIFIED whether Gmail's format follows it exactly) | n/a |

Sources: [IANA JMAP registry](https://www.iana.org/assignments/jmap/jmap.xhtml), [RFC 9661](https://datatracker.ietf.org/doc/html/rfc9661), [RFC 9610](https://www.rfc-editor.org/rfc/rfc9610), [RFC 9749](https://rfc-editor.org/rfc/rfc9749.html), [JMAP Calendars datatracker](https://datatracker.ietf.org/doc/draft-ietf-jmap-calendars), [snooze draft](https://datatracker.ietf.org/doc/draft-ietf-extra-email-snooze/), [RFC 8621 text](https://www.rfc-editor.org/rfc/rfc8621.txt). RFC 8887 (JMAP over WebSocket) did not appear in the IANA capabilities output fetched (UNVERIFIED how it is registered).

Notes from RFC 8621 (read in this pass): `maxMailboxesPerEmail` in the mail capability (null = no limit) is what makes labels native; `sendAt` is server-set and equals the FUTURERELEASE release time when used; `undoStatus` is `pending` (cancellable), `final` or `canceled`, and the client cancels by setting it to `canceled`; Email/query has `text`, `from`, `to`, `cc`, `bcc`, `subject`, `body`, `header`, `hasAttachment`, `before`, `after`, `minSize`, `maxSize`, `inMailbox`, `inMailboxOtherThan`, `hasKeyword`, thread keyword filters.

### 5.2 Mapping table

Legend for "Client-only?": Yes = webmail alone; Partly = webmail plus a standard JMAP call; No = server logic needed.

| Gmail feature | JMAP mechanism | IMAP mapping cost | Client-only? | Server work |
|---|---|---|---|---|
| Threads | `Thread`, `threadId` (RFC 8621) | None (IMAP THREAD optional) | No | Threading algorithm (References/In-Reply-To + subject), stable thread ids |
| Operator search | `Email/query` FilterCondition + `SearchSnippet` | IMAP SEARCH covers most; X-GM-RAW-style is non-standard | Partly: client parses Gmail syntax into FilterCondition trees | FTS index (already MVP), `header`, `filename` (needs attachment-name index, non-standard filter), `list:` via `header` List-Id, `older_than` via `before` |
| Undo send | `EmailSubmission/set` with envelope `HOLDFOR` (RFC 4865), cancel via `undoStatus: canceled` | None | No (a pure client delay loses mail when the tab closes) | Durable hold queue; release; cancel; Fastmail does 20 s hold |
| Scheduled send | Same with `HOLDUNTIL`; drafts kept in a `Scheduled` mailbox (RFC 9979 attribute) | Visible as a folder | No | Same queue as undo send, plus list/edit/cancel of pending submissions, survives restarts |
| Labels | `mailboxIds` multi-membership, `maxMailboxesPerEmail` null | High: one message appears in several folders; EXPUNGE in one folder must remove only that membership; COPY adds a label; All Mail `\All` | Partly | Storage must model message-to-mailbox as a set from day one; IMAP semantics as Gmail's ([Gmail IMAP](https://developers.google.com/workspace/gmail/imap/imap-extensions)) |
| Archive | Remove Inbox membership; Archive mailbox role | Low with folders (move to Archive); natural with labels | Yes | `archive` role |
| Star, read, important | Keywords `$flagged`, `$seen`, `$important` | None | Yes | none |
| Mute | `$muted` (RFC 9979) | Keyword visible | Partly | Delivery rule: new messages in a muted thread skip Inbox (Sieve or internal hook) |
| Snooze | Draft `mail:snooze` (expired) or: move to `Snoozed` mailbox + server timer that moves back and sets `$new` (RFC 9979) | Medium: Snoozed folder; timer must run server-side for IMAP clients to see the return | No | Scheduler, per-message wake time property (private extension until a standard exists) |
| Filters from a message | `SieveScript` (RFC 9661); UI generates Sieve from the message | None: Sieve runs at delivery | Partly | Project's own Sieve interpreter (MVP); ManageSieve; "apply to existing" needs a server-side batch run |
| Vacation responder | `VacationResponse` (RFC 8621) mapped to Sieve vacation | None | Partly | Sieve `vacation`, `$autosent` copy (RFC 9979) |
| Templates | Drafts in a Templates mailbox, or private store | Visible as folder | Yes | none |
| Signatures, send-as | `Identity` (RFC 8621) with `htmlSignature` | None | Partly | Allowed-sender enforcement |
| Category tabs | Server sets keywords or mailboxes at delivery | Low if exposed as keywords; folders if the user wants them on IMAP | No | Classifier sharing antispam features: List-Id, List-Unsubscribe, Precedence, ESP fingerprints, sender history, social network domains; learn from moves |
| One-click unsubscribe | Server verifies RFC 8058 headers (DKIM-covered) and sets `$canunsubscribe`; a server method performs the POST; sets `$unsubscribed` | None | No: a browser POST leaks the user's IP and faces CORS; the server should do it | Outbound HTTPS client with SSRF protections (deny private ranges) |
| Manage subscriptions | Aggregate query by sender over `$canunsubscribe` | None | Partly | Per-sender stats index |
| Nudges / follow-up | Query sent mail without replies in thread after N days | None | Partly | Optional index of "awaiting reply" |
| Notifications | EventSource (RFC 8620) while open; Web Push `PushSubscription` + VAPID (RFC 9749) when closed | IDLE/NOTIFY for IMAP | Partly | Push sender, VAPID keys |
| Contacts autocomplete | `ContactCard/query` (RFC 9610) plus auto-collected recipients | n/a | Partly | Same store as CardDAV |
| Calendar invites in mail (RSVP) | JMAP Calendars (draft) or iTIP via CalDAV | n/a | No | iMIP processing; JMAP Calendars when published |
| Quota display | `Quota` (RFC 9425) | QUOTA extension | Partly | Already MVP (quotas) |
| Attachments, large uploads | `Blob` upload/download, RFC 9404 | n/a | Partly | Blob store |
| Read receipts | MDN (RFC 9007) | n/a | Partly | Respect privacy: never auto-send |
| S/MIME, OpenPGP | `smimeverify` (RFC 9219); PGP client-side | n/a | Mostly | Optional |
| Emoji reactions | Render RFC 9078 reaction parts; send as small message | None | Mostly | Possibly group under the target message |
| Remote image proxy | n/a | n/a | No | HTTPS fetcher with SSRF protection, caching, size limits |
| Purchases / package tracking | Parse schema.org JSON-LD/microdata at delivery | n/a | No | Extractor, carrier status polling (privacy issue: calls third parties) |
| Offline | Client cache (IndexedDB) + JMAP state sync (`/changes`) | n/a | Yes, heavy client work | none beyond `/changes` |
| Keyboard shortcuts | n/a | n/a | Yes | none |
| AI summaries, smart reply, help me write, Q&A | Private JMAP methods calling a local inference process | n/a | No | Optional local model runtime, resource isolation (see 6.5) |
| Confidential mode | n/a (needs a hosted viewer) | n/a | No | Secure-link portal; see "do not build" |

---

## 6. Recommended phasing

### 6.1 Challenge of the current MVP top 3

The brief's top 3 (threads, operator search, undo send) is right but incomplete, and the cheapest high-value items are missing:

- **Scheduled send moves to MVP.** If undo send is server-side (durable hold queue with HOLDFOR and cancel, which it must be to survive a closed tab), scheduled send is a date picker plus a `Scheduled` mailbox listing pending submissions. The addendum already notes they share the mechanism. Cost: days, not weeks. Gives up: a little UI scope in the MVP.
- **Keyboard shortcuts move to MVP (core set only).** Client-only, zero server cost, and the Gmail muscle memory (`c r a f e # j k / x s z g i ?`) is what makes a "designed after Gmail" webmail feel like Gmail. Gmail ships them off by default ([Help 6594](https://support.google.com/mail/answer/6594?hl=en)), so offer the same toggle, on by default for Tabellarius since there is no legacy base. Full shortcut parity (labels `l`, snooze `b`, mute `m`) lands with those features.
- **One-click unsubscribe button moves to MVP.** It serves the core story (the author's spam pain), uses the List-Unsubscribe analysis the antispam layer needs anyway, and Gmail users click it daily. Server-side POST, `$canunsubscribe`/`$unsubscribed` from RFC 9979. The "Manage subscriptions" page stays in phase 3.
- **Labels: data model now, UI later.** A daily Gmail user who relies on labels will miss them on day one, but the author runs folders today. The real risk is architectural: retrofitting multi-mailbox membership into storage and the IMAP layer is far costlier than building it in. Recommendation: the storage stores a set of mailbox ids per message and the IMAP layer implements Gmail's label-as-folder semantics from the MVP; the webmail exposes folders in MVP and the label UI (multi-select "Label as", coloured chips, nested labels) in phase 3. Gives up: nothing visible; costs some IMAP design effort up front.
- **Table stakes the brief leaves implicit** must be explicit MVP items or the author will feel the gap on day one: signatures and send-as identities, vacation responder, recipient autocomplete (JMAP Contacts), drafts autosave, spam/not-spam buttons (they are the training signal), remote images blocked by default, live updates (EventSource), app passwords plus 2FA, HTML sanitisation.

Snooze, category tabs and templates stay in phase 3: useful, but not missed in the first week, and snooze and categories each need server machinery (scheduler, classifier).

### 6.2 Phasing table

| Phase | Features | Why there |
|---|---|---|
| **MVP** | Conversation threads; instant search with Gmail operators (client parser to JMAP filters, server FTS incl. attachment names); undo send (server hold queue, configurable 5 to 30 s); **scheduled send**; **core keyboard shortcuts**; **one-click unsubscribe button**; archive/star/read/spam/not-spam; signatures and send-as identities; vacation responder (Sieve); Sieve filters editor (basic, via RFC 9661); recipient autocomplete (JMAP Contacts); drafts autosave; remote images blocked with per-sender allow; dark mode; live updates (EventSource); quota display; app passwords and 2FA; folders UI on a **labels-capable storage model** | What a daily Gmail user misses on day one, plus anything whose server mechanism is already in MVP scope |
| **Phase 2 (phone)** | EAS 14.1 and 16.1; regression tests against current Gmail app releases; DAVx5 kept as documented fallback; IMAP and DAV autoconfig published | Brief's phase 2; Gmail app EAS fragility is a risk to manage |
| **Phase 3 (Gmail parity)** | Labels UI (multi-label, colours, nesting, `l` and `v` menus); filters created from a message, with "apply to existing"; snooze (Snoozed mailbox + server timer, `$new` on return); templates; automatic category tabs (Primary, Promotions, Social, Updates, Forums) driven by the antispam features and learning from moves; Manage subscriptions page; mute (`$muted`); nudges; multiple inboxes / saved searches; Web Push when the tab is closed (RFC 8620 + 9749) and installable PWA; image proxy; emoji reactions display; calendar invite cards (RSVP) in mail; full shortcut set; responsive mobile web | Gmail parity once the core is stable; each needs a server feature that is easier after MVP |
| **Phase 4 / later, optional** | Webmail calendar and contacts apps (JMAP Calendars once the RFC is out); offline mode (IndexedDB sync); undelete/restore UI (pairs with phase 4 "mail undelete"); delegation and shared mailboxes; S/MIME and OpenPGP; IMAP/POP fetch from other accounts (Fastmail-style, useful for ex-Gmailify users, overlaps the importer); purchases view (schema.org extraction, no carrier polling by default); screener mode (HEY-style approve first-time senders, cheap on top of categories); local AI features (6.5) | Valuable but not part of "Gmail on day one"; some depend on unfinished standards |
| **Do not build** | Confidential mode (not real security, needs a hosted viewer portal and SMS; use S/MIME or OpenPGP instead); AMP for Email (large attack surface in a component that renders hostile content; Google-specific; adoption UNVERIFIED); any cloud AI integration (violates the project rule); read-tracking pixels or automatic read receipts; ads or "most relevant" Promotions ranking tied to commercial signals; voice Q&A (Gmail Live); Chat/Meet side panels (out of scope in the brief); E2EE "secure portal for external recipients" in the Google CSE style (a hosted-viewer product of its own) | Conflicts with principles, security posture or scope |

### 6.3 Sending-identity features (from section 3)

| Phase | Item |
|---|---|
| MVP | Aligned DKIM/SPF per identity; RFC 5322 validation; delivery history with decoded provider codes; per-identity rate limit (brief); PTR/DMARC/MTA-STS/TLS-RPT checks in the installer and admin |
| MVP or early phase 3 | "List" identity type with server-generated List-Unsubscribe + List-Unsubscribe-Post, suppression list, immediate honouring |
| Phase 3/4 | Per-provider volume counters and 5,000/day Gmail warning; ARF feedback-loop parsing; DMARC/TLS-RPT dashboards (brief phase 4) |

### 6.4 Risks surfaced by this research

- Gmail app EAS regressions can break the phase 2 success criterion without any Tabellarius change. Mitigation: automated test against the current Gmail APK, documented fallbacks (DAVx5 + IMAP, Samsung Mail, Outlook mobile).
- The webmail is now the main differentiator against "forward to Gmail", which is Google's own recommended replacement for POP fetch. Forwarding to Gmail must work perfectly (SRS, ARC) because some users will do it anyway.
- DMARC evaluation must follow RFC 9989 (tree walk, `np`), or Tabellarius will misjudge policies on subdomains.

### 6.5 AI features under "local, optional, off by default, no third party"

| Gmail AI feature | Local feasibility | Recommendation |
|---|---|---|
| Thread summary | Small local model (1 to 4 B parameters) can summarise a thread on CPU in seconds; quality acceptable | Later, optional, explicit per-thread button; model in a separate worker process so the 256 MB idle target holds with AI off |
| Suggested replies (short) | Feasible with a small model | Later, optional |
| Help me write / proofread | Proton Scribe shows the shape: on-device, ~4 GB download ([Yahoo Tech](https://tech.yahoo.com/ai/articles/proton-mails-device-ai-writing-153126869.html)); server-side local model also possible | Later, optional; grammar check can be non-AI (LanguageTool-style) |
| Q&A over inbox / semantic search | Needs embeddings index over all mail: storage and CPU cost per mailbox | Last; opt-in per mailbox |
| AI Inbox (to-dos, topics) | Extraction from many threads; heavy | Do not plan; revisit |
| Categories and spam | Classical ML (already planned) beats LLMs on cost | Use the antispam classifier, not an LLM |

Model sizes and CPU timings above are general-knowledge estimates (UNVERIFIED); benchmark before committing a RAM budget.

---

## 7. Could not verify

- Whether the Gmail app speaks EAS 16.1, and the exact current consumer UI flow for adding an Exchange account to a non-Microsoft server (address + password only).
- Whether the Gmail app uses autoconfig, SRV or Autodiscover for "Other" IMAP accounts.
- Whether "Send mail as" through external SMTP in Gmail web is affected by the Gmailify/POP removal.
- Google's forwarding guidance on ARC; Gmail 5.7.26/5.7.27 code meanings; Yahoo's 2-day unsubscribe window on Yahoo's own pages.
- Long-standing Gmail features marked UNVERIFIED in section 1 (scheduled send limits, templates, image proxy, offline, AMP status).
- Snooze availability in Proton; Bulwark undo send, snooze and labels (absent from its README, not confirmed absent).
- `mail-auth` crate support for RFC 9989 DMARCbis.
- Local model resource figures in 6.5.

## 8. Sources (main)

- Gmail removals: https://support.google.com/mail/answer/16604719?hl=en ; https://heise.de/-11185502 ; https://www.theregister.com/2026/01/05/gmail_dropping_pop3/
- Gmail AI: https://blog.google/products-and-platforms/products/gmail/gmail-is-entering-the-gemini-era/ ; https://workspaceupdates.googleblog.com/2026/10/gmails-ai-inbox-is-rolling-out-to-paid-Workspace-users.html ; https://techcrunch.com/2026/05/19/you-can-now-talk-to-your-gmail-inbox-as-seen-at-google-io-2026/ ; https://techcrunch.com/2026/01/08/gmail-debuts-a-personalized-ai-inbox-ai-overviews-in-search-and-more/
- Gmail features: https://support.google.com/mail/answer/7190 ; https://support.google.com/mail/answer/6594?hl=en ; https://support.google.com/mail/answer/14080429 ; https://workspaceupdates.googleblog.com/2025/07/manage-email-subscriptions-in-gmail.html ; https://blog.google/products/gmail/one-stop-purchase-tracking-in-gmail/ ; https://emailanalytics.com/13-new-gmail-features-you-need-to-know-about/ ; https://workspaceupdates.googleblog.com/2025/10/send-gmail-end-to-end-encrypted-emails-in-gmail.html ; https://workspaceupdates.googleblog.com/2026/04/gmail-end-to-end-encryption-now-available-on-mobile-devices.html ; https://www.techrepublic.com/article/news-gmail-username-change-feature-us/ ; https://developers.google.com/workspace/gmail/imap/imap-extensions
- Android accounts and EAS: https://support.google.com/mail/answer/6078445 ; https://support.google.com/work/android/answer/7065453?hl=en ; https://heise.de/-11111860 ; https://heise.de/-11290000 ; https://heise.de/-11307821 ; https://www.google.com.br/appsstatus/dashboard/incidents/kWSuRqLdsXGzT7Qxjdmz?hl=en ; https://support.microsoft.com/topic/71147974-7aca-491b-978a-ab15e360434c ; https://www.group-office.com/blog/2025/11/gmail-android-activesync-bug
- CalDAV/CardDAV on Android: https://www.fastmail.help/hc/en-us/articles/1500000279881 ; https://manual.davx5.com/introduction.html ; https://support.kerioconnect.gfi.com/en-us/article/112928-configuring-caldav-carddav-accounts-in-android
- Sender requirements: https://support.google.com/a/answer/81126 ; https://support.google.com/a/answer/14229414 ; https://senders.yahooinc.com/best-practices ; https://senders.yahooinc.com/faqs ; https://techcommunity.microsoft.com/blog/exchange/strengthening-email-ecosystem-outlooks-new-requirements-for-high-volume-senders/4399730 ; https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com ; https://www.rfc-editor.org/rfc/rfc9989.html ; https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/
- Standards: https://www.iana.org/assignments/jmap/jmap.xhtml ; https://www.rfc-editor.org/rfc/rfc8621.txt ; https://datatracker.ietf.org/doc/html/rfc9661 ; https://www.rfc-editor.org/rfc/rfc9610 ; https://rfc-editor.org/rfc/rfc9749.html ; https://datatracker.ietf.org/doc/draft-ietf-jmap-calendars ; https://datatracker.ietf.org/doc/draft-ietf-extra-email-snooze/ ; https://datatracker.ietf.org/doc/draft-ietf-mailmaint-messageflag-mailboxattribute/
- Comparables: https://www.fastmail.help/hc/en-us/articles/360058753254 ; https://www.fastmail.com/blog/5-years-of-new-fastmail-features/ ; https://www.androidauthority.com/i-ditched-gmail-for-fastmail-3567593 ; https://proton.me/blog/2026-autumn-winter-roadmaps ; https://tech.yahoo.com/ai/articles/proton-mails-device-ai-writing-153126869.html ; https://tuta.com/blog/tuta-gets-undo-send-and-pending-invitations ; https://alternativeto.net/news/2026/5/tuta-mail-adds-inbox-rules-reapply-button-improved-sync-speed-and-faster-search-results/ ; https://hey.com/features/ ; https://techcrunch.com/2025/10/29/grammarly-rebrands-to-superhuman-launches-a-new-ai-assistant/ ; https://github.com/bulwarkmail/webmail ; https://www.bulwarkmail.org/ ; https://roundcube.net/news/ ; https://selfhosting.sh/compare/roundcube-vs-snappymail/ ; https://blog.thunderbird.net/2026/04/thunderbird-pro-april-2026-update/
