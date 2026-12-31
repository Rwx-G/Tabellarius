# Epic 5 Context: Applications send mail through Sending identities

<!-- Compiled from planning artifacts. Edit freely. Regenerate with compile-epic-context if planning docs change. -->

## Goal

The owner's applications send through Sending identities, with credentials, allowed senders and limits of their own. Mail leaves signed, over DANE or MTA-STS where the receiver asks for it; each bounce is attributed to its message and recipient, dead addresses are suppressed, and the Delivery history says what became of every message. It is the first mail the server sends, and epics 8 and 9 reuse the path.

## Order

Stories 5.4, 5.5, 5.6, 5.7 and 5.9 are built in two parts, a and b; the specs of 5.7b and 5.9b have no letter in their file names.

1. No worker needed, in parallel: 5.1 (Sending identities), 5.2 (queue; after the one commit of 5.1 that gives `types` the id and the op family), 5.4a (outbound gate), 5.6a (`fetch` and policies), 5.7a (TLSA), 5.9a (tokens and reports). 5.6a and 5.7a both change `ClientTls`: the second to land follows the first.
2. In parallel: 5.3 (submission, after 5.1, 5.2 and 5.4a), 5.4b (worker, after 5.2 and 5.4a), 5.5a (DKIM keys, after 5.1).
3. Two lanes, each in its order:
   - Transport: 5.6b, 5.7b, 5.8. All change the transport decision, and 5.8 proves that nothing falls back under the two others.
   - Release and bounces: 5.5b (after 5.5a), 5.9b, 5.10 (after 5.3 too). The first two change the release step.
4. In parallel: 5.11 (after 5.8 and 5.10; its catalog in a first commit that 5.12 uses) and 5.12 (after 5.5b, 5.9b and 5.10).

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
- **No open relay:** no `AUTH` before TLS, envelope sender and `From` among the allowed senders, a listener that is badly configured does not open. While outbound is off, a remote recipient gets a temporary refusal.
- **Limits** count recipients, survive a restart, refuse temporarily and never suspend; a message that can never pass is refused for good. A submission is answered within 1 second under the inbound burst.
- **Never below a policy:** under DANE, MTA-STS `enforce` or a TLS requirement, no plaintext and nothing under TLS 1.2. TLS 1.0 and 1.1 are never negotiated. Every downgrade is in the Delivery history.
- **Bounces:** a forged one changes nothing and is counted. Only answers about an invalid address suppress, and words can prevent that but never cause it; a policy refusal alerts. Nobody is sent a report for the mail of an identity.
- **Privacy:** no full address in logs or metrics; every contact with the outside, delivery included, has its egress entry. The subject is not stored. Delivery history 30 days (90 at most), suppressions by a bounce 180; an unsubscribe does not expire.
- **Untrusted bytes:** replies, reports, policies and tokens have limits in `types::limits`; the report and policy parsers get fuzz targets. Every pool and cache has its row in the memory budget.

## Technical Decisions

- **Ownership:** `identity` owns identities, DKIM keys and token key rings (`global.db`), the Suppression lists and the known recipients of List mail (`queue.db`); `queue` owns entries, Delivery records and their events (op-logged), attempts, kept policies, fallback memory and counters (journal). `auth` alone writes credentials. What touches both databases is an intent, never one batch.
- **Answers:** `queue` holds what is known of remote answers: the table of classes and the table of known answers of a receiver. 5.10 brings both, with the rows about a rate; 5.11 adds the other rows and their sentences. No other crate has a copy.
- **Attempts:** one journal row for each `DeliveryId`, try and number within the try, with a versioned `detail` that 5.6b, 5.7b and 5.8 extend. It lives as long as its record.
- **`store` alters no table,** so each has its columns and indexes from the start, and a versioned `detail` for what comes later.
- **Release:** the worker in `smtp` builds the outgoing form at each attempt: return path, List headers, then both DKIM signatures, last. Return path and unsubscribe token are of one recipient, so identity mail goes out as one transaction and one signed copy for each recipient.
- **RCPT on port 25:** a structurally valid token is looked at before recipient resolution; the rest resolves as before. It fits the 64 bytes of a local part.
- **Policy choice:** DANE, then MTA-STS `enforce`, then opportunistic. Only `Secure` answers count for DANE; a TLSA lookup that fails while validation works defers. Without a policy, neither the certificate nor the signature of the handshake is checked.
- **Fallbacks:** the classical retry is for failures a list of groups can cure; a refusal of the protocol version goes straight to the plaintext retry, where that is allowed (spike S3), and is the only failure after which plaintext is remembered.
- **Edges:** `queue` never calls `delivery`; `http` has no edge to `queue`, `smtp` none to `dnscheck`: the binary injects both. A new edge changes `layers.toml` and the spine together.
- **Administrator actions** are CLI commands through handlers of `admin`, audited, which the console of epic 11 reuses.

## Left to later epics

User submission, server-wide ceiling, warm-up, suspension, queue management and delivery reports (8), SRS and Forwarding (9), import of DKIM keys (6), full DNS records and guided Preflight (7), console (11), TLS-RPT and DMARC reports (15).
