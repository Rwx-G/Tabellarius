# Epic 5 Context: Applications send mail through Sending identities

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

The owner's applications send through Sending identities, with credentials, allowed senders and limits of their own. Mail leaves signed, over DANE or MTA-STS where the receiver asks for it; each bounce is attributed to its message and recipient, dead addresses are suppressed, and the Delivery history says what became of every message. It is the first mail the server sends, and epics 8 and 9 reuse the path.

## Order

1. 5.1 (Sending identities, crate `identity`) and 5.2 (`delivery::submit`, outbound queue), in parallel once one commit gives `types` the id of a Sending identity and its op family. The crate `fetch` and the parser of policies, first half of 5.6, need no story.
2. 5.3 (submission, after 5.1 and 5.2), 5.4 (outbound worker, after 5.2) and the DKIM keys of 5.5 (after 5.1), in parallel. The signature of 5.5 waits for the release step of 5.4.
3. Two lanes. Transport: 5.6 (MTA-STS), 5.7 (DANE), 5.8 (post-quantum and fallbacks), one after the other: all change the policy choice of the worker and the TLS client, and 5.8 proves that nothing falls back under the two others. Bounces: 5.9 (attribution, after 5.4 and 5.5), then 5.10 (classification and suppression, after 5.3 too).
4. 5.11 (search and decoded record, after 5.8 and 5.10) and 5.12 (one-click unsubscribe, after 5.5, 5.9 and 5.10), in parallel.

## What is there to extend

- `queue`: inbound records, their op family and `queue/blobs/`. 5.2 adds variants and tables to that family; no journal table of `queue` exists yet. `delivery` has `OutgoingOrigin` and the owned flow of the fan-out, the pattern for local recipients: an `IntentHandler` cannot deliver a body.
- `auth`: the protocol `Submission`, the matrix, the limiter and App passwords. All of it is keyed by an account and its address, which a Sending identity has not.
- `smtp`: the session of port 25, which answers `AUTH` with 502, and no client. The fork parses replies, with a fuzz target.
- `tls`: `ClientTls` checks a certificate against the authorities and nothing else: no unverified mode, no DANE verifier, no list of groups for one attempt. Groups, suites and floor are audited settings already.
- `dns`: typed lookups of any record. `types`: the egress registry, `reach` for the refused ranges, the retention defaults. The clippy gates on HTTP clients exist.
- `http`: the guard and its route classes, without `SignedUrl`. The mail host is the Web host until epic 7. `directory`: the usage hook for the removal of a domain.
- `dnscheck` has the forward-confirmed reverse DNS check, private to the Preflight, and `smtp` may not depend on it. `crypto` signs with ECDSA alone: DKIM needs Ed25519, RSA and the import of a key.

## Requirements & Constraints

- **No lost mail:** body and entry are durable before `250`, and a kill neither loses nor queues a message twice. Retries at 5, 15 and 30 minutes, 1 hour, then every 2 hours, for 5 days unless the identity says otherwise.
- **No open relay:** no `AUTH` before TLS, envelope sender and `From` among the allowed senders, a listener that is badly configured does not open.
- **Limits** count recipients, survive a restart, refuse temporarily and never suspend. A submission is answered within 1 second under the inbound burst.
- **Never below a policy:** under DANE, MTA-STS `enforce` or a TLS requirement, no plaintext and nothing under TLS 1.2. TLS 1.0 and 1.1 are never negotiated. Every downgrade is in the Delivery history.
- **Bounces:** a forged one changes nothing and is counted. Only answers about an invalid address suppress; a policy refusal alerts. Nobody is sent a report for the mail of an identity.
- **Privacy:** no full address in logs or metrics; every contact with the outside, delivery included, has its egress entry. Delivery history 30 days (90 at most), suppressions 180.
- **Untrusted bytes:** replies, reports, policies and tokens have limits in `types::limits`; the report and policy parsers get fuzz targets. Every pool and cache has its row in the memory budget.

## Technical Decisions

- **Ownership:** `identity` owns identities, DKIM keys and token key rings (`global.db`) and the Suppression lists (`queue.db`); `queue` owns entries and Delivery records (op-logged), attempts, fallback memory and counters (journal). `auth` alone writes credentials. What touches both databases is an intent, never one batch.
- **Release:** the worker in `smtp` builds the outgoing form at release: return path, List headers, then both DKIM signatures, last. Return path and unsubscribe token are of one recipient, so identity mail goes out as one transaction and List mail as one signed copy for each recipient.
- **RCPT on port 25:** a structurally valid token is looked at before recipient resolution; the rest resolves as before. It fits the 64 bytes of a local part.
- **Policy choice:** DANE, then MTA-STS `enforce`, then opportunistic. Only `Secure` answers count for DANE. The classical retry is for failures a list of groups can cure; a refusal of the protocol version goes straight to the plaintext retry, where that is allowed (spike S3).
- **Edges:** `queue` never calls `delivery`; `http` has no edge to `queue`, `smtp` none to `dnscheck`: the binary injects both. A new edge changes `layers.toml` and the spine together.
- **Administrator actions** are CLI commands through handlers of `admin`, audited, which the console of epic 11 reuses.

## To settle in the stories

- 5.1: the login of a Sending identity; its queue expiry, missing from its attributes. Removing its Suppression list waits for 5.10, dropping its late bounces for 5.9.
- 5.4: outbound stays off until the Preflight passed or its failure was overridden on record; no story of the epic says so.
- 5.5: which crate signs: the fork `mail-auth-tab` is open to `dns` and `spam` alone.
- 5.7: a TLSA lookup that fails while validation works must defer the mail, or whoever blocks the answer turns DANE off.
- 5.10: the record of a recipient refused at RCPT, before there is a message.
- 5.12: how long unsubscribe tokens and their keys live, since Delivery records are pruned; the shared catalog, which Rust cannot read before 11.1.

## Left to later epics

User submission, server-wide ceiling, warm-up, suspension, queue management and delivery reports (8), SRS and Forwarding (9), import of DKIM keys (6), full DNS records and guided Preflight (7), console (11), TLS-RPT and DMARC reports (15).
