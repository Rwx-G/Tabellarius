# Tabellarius security landscape (research as of 2026-12-06)

Author: Romain G.
Scope: input for the PRD and architecture of Tabellarius (Rust mail server + JMAP webmail, single binary, Apache-2.0, Linux only).
Method: web search on 2026-12-06. Every claim carries a source. Anything taken from a single secondary source is flagged as such; anything not confirmed by a source is marked **UNVERIFIED**.

---

## 0. Summary

- **AI changed the attacker economy, not the defender toolbox.** LLM-written phishing removes the language tells that content filters relied on; what still works is authentication (SPF/DKIM/DMARC), reputation, sender-relationship history, URL and lookalike analysis, and intent signals. AI also finds memory-safety and logic bugs in parsers at scale (Exim "Dead.Letter" RCE, 12 OpenSSL CVEs), so every parser Tabellarius ships will be read by machines looking for bugs from day one.
- **Post-quantum key exchange is already the default** in rustls (0.23.27+, with aws-lc-rs, preferred by default in 0.23.48), Chrome, Firefox, Safari, OpenSSL 3.5 and Postfix 3.11. PQ *signatures* are not deployable on the public web yet. DKIM2 carries ML-DSA-44 in its draft; OpenPGP PQC is RFC 9980; ML-KEM in CMS is RFC 9936. NIST IR 8547 (final, Oct 2026) deprecates RSA/ECC after 2030 and disallows after 2035.
- **Mail-auth standards moved in 2026:** DMARCbis is RFC 9989 (May 2026, with 9990/9991 for reports); ARC is being reclassified as Historic; DKIM2 is an active WG draft; BIMI is still an individual draft; Postfix 3.11 ships REQUIRETLS on by default.
- **The lessons from recent CVEs are consistent:** parser disagreement (SMTP smuggling), STARTTLS buffering, resource exhaustion in MIME/IMAP/CalDAV (Stalwart, Dovecot), memory-safety in C MTAs (Exim), and above all webmail XSS (Roundcube, Zimbra), which nation-state actors exploit repeatedly.
- **Regulation:** CRA manufacturer reporting started 2026-09-11; steward reporting and full application 2027-12-11. Non-monetised FOSS is outside the CRA; monetisation (price, or maintenance conditional on payment) brings the full manufacturer regime.

---

## 1. The AI era

### 1.1 LLM-generated phishing and spam

Findings:
- Hoxhunt: AI-generated content was under 5% of reported phishing for most of 2025, then 56% in December 2025, 40% in January 2026; AI campaigns made up 56% of threats that bypassed filters (vendor telemetry). [Manufacturing.net on Hoxhunt](https://www.manufacturing.net/cybersecurity/article/22962434/aigenerated-phishing-attacks-increase-by-14x), [Hoxhunt report](https://hoxhunt.com/lp/phishing-trends-report-2026)
- KnowBe4 reports 41.3% of phishing bypassing secure email gateways and claims 82.6% to 86% AI involvement; figures differ between its own publications. [KnowBe4](https://www.knowbe4.com/press/knowbe4-research-finds-86-of-phishing-attacks-are-ai-driven)
- Microsoft Digital Defense Report 2025 (via CSA): 54% click-through for AI-generated phishing versus 12% for human-written. [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-weaponized-phishing-systemic-risk-20260/)
- Academic: LLM-rewritten spam made SpamAssassin misclassify up to 73.7% of spam as ham; naive Bayes was the weakest layer. Simple dictionary substitution only reached 0.4%. [Josten & Weis, arXiv 2408.14293](https://arxiv.org/html/2408.14293v1)
- Kaseya: "Defenders now have to evaluate intent and context, not just indicators." [ITPro](https://www.itpro.com/security/phishing/ai-generated-phishing-became-the-baseline-for-hackers-last-year-kaseya-warns-its-going-to-get-worse-in-2026)

How they defeat classic filters: no spelling or grammar tells, per-recipient variation that defeats fuzzy hashes (Pyzor/Razor-style) and Bayesian token statistics, and clean infrastructure that rotates faster than blocklists. [The Hacker News, Oct 2026](https://thehackernews.com/2026/10/generative-ai-is-erasing-behavioral.html), [Abnormal (vendor)](https://abnormal.ai/learning/combat-modern-phishing-threats)

What still works (relevance to Tabellarius' layered filter):
- **Authentication and alignment** (SPF, DKIM, DMARC per RFC 9989): an LLM cannot forge a DKIM signature for a domain it does not control. It pushes attackers to lookalike domains and compromised accounts, which other layers catch.
- **Sender-relationship history**: "first contact from this address/domain", "display name matches a known correspondent but address does not". This is per-mailbox data Tabellarius already has (address book, sent mail, history). Vendors describe baselines on sender-recipient relationships, frequency and request type; independent benchmarks are missing (vendor claims are **UNVERIFIED**).
- **URL analysis**: domain age, redirect-chain resolution (a google.com open redirect read clean in a reported case), character-level lookalike detection. [The Hacker News](https://thehackernews.com/2026/10/generative-ai-is-erasing-behavioral.html)
- **Intent signals**: payment-detail changes, urgency plus off-channel requests, credential prompts. This is where a local model can help later, as a classifier.
- **Image spam** (the author's real problem) is not an LLM problem: image-to-text ratio, missing List-Unsubscribe on bulk-shaped mail, and hash blocklists remain valid (already in the addendum).

Implication: Bayesian learning from Junk moves is still useful for the author's spam, but must not be the only layer for phishing. The sender-relationship layer is cheap, local, and resistant to LLM wording.

### 1.2 BEC and deepfakes

- FBI IC3 2025: total reported losses about USD 20.9 billion; BEC about USD 3.05 billion across 24,768 complaints; first dedicated AI section, USD 893 million in AI-related losses; over USD 30 million in BEC with a confirmed AI element; deepfake losses scattered across categories (about USD 13 million tied to voice and video deepfakes in job interviews). Figures from secondary coverage, not the IC3 PDF. [SecureWorld](https://www.secureworld.io/industry-news/ai-enabled-fraud-topped-893m-fbi), [Tom's Hardware](https://www.tomshardware.com/tech-industry/cyber-security/usd21-billion-stolen-from-more-than-1-million-americans-due-to-cybercrime-in-2025-usd11-billion-come-from-stolen-crypto-usd8-6-billion-taken-from-investment-scams-while-ai-related-attacks-cost-usd893-million)
- KnowBe4 notes the shift to calendar invitations and messaging tools as phishing vectors. Calendar invites are directly relevant: Tabellarius auto-processes iTIP/iCalendar (see Zimbra CVE-2025-27915 in section 3).

### 1.3 Lookalike domains and display-name spoofing

- Chrome's IDN policy is a good, documented reference: per-label decision, UTS #39 identifier-allowed characters, "Highly Restrictive" mixed-script profile, and **skeleton matching** against top and recently engaged domains. [Chromium IDN doc](https://chromium.googlesource.com/chromium/src/+/main/docs/idn.md), [UTS #39 / UTR #36](https://www.unicode.org/reports/tr36/tr36-7.html)
- Applied to mail: compute UTS #39 skeletons of the From domain and compare with (a) the organisation's own domains, (b) domains of the user's known correspondents. Flag display names that equal a known contact or an internal user while the address is external. These are deterministic, cheap, and work regardless of LLM wording.
- No authoritative standard covers display-name spoofing detection; this is product design (**no source found**).

### 1.4 Email as a prompt-injection vector

Real incidents:
- **EchoLeak (CVE-2025-32711, CVSS 9.3)**: zero-click indirect prompt injection in Microsoft 365 Copilot. An attacker email, phrased as instructions to the human to evade XPIA classifiers, made Copilot emit an image reference to an attacker URL carrying sensitive data. Patched server-side, no known in-the-wild use. [arXiv 2509.10540](https://arxiv.org/html/2509.10540v1), [SecurityWeek](https://www.securityweek.com/echoleak-ai-attack-enabled-theft-of-sensitive-data-via-microsoft-365-copilot/)
- **Gemini for Workspace summaries (0DIN, July 2025)**: zero-size white text made the summary display a fake "password compromised, call this number" warning. [BleepingComputer](https://www.bleepingcomputer.com/news/security/google-gemini-flaw-hijacks-email-summaries-for-phishing/)
- PortSwigger (Aug 2026) chained a Gmail CSS flaw with prompt injection against an AI email assistant to exfiltrate Slack tokens. [Cyber Security News](https://cybersecuritynews.com/css-bomb-attack/)

Defensive state of the art:
- "Design Patterns for Securing LLM Agents against Prompt Injections" (June 2025): once an agent has ingested untrusted input, it must be impossible for that input to trigger consequential actions. [arXiv 2506.08837](https://arxiv.org/html/2506.08837v3), [Willison summary](https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/)
- CaMeL (Google DeepMind, March 2025): extract control and data flow from the trusted query so untrusted data cannot change program flow. [arXiv 2503.18813](https://arxiv.org/pdf/2503.18813)

Implications for a later local AI feature:
- Keep the model a **classifier with no tools**: input is a message, output is a bounded score or label from a fixed set. No free text rendered to the user as authoritative, no actions, no access to other mailboxes.
- If summaries are added: render as plain text only (no Markdown links or images, closing the EchoLeak exfil channel), label them as machine-generated, and feed the model the *visible* text after the same sanitiser the webmail uses, with hidden text (zero font, same colour as background, display:none) stripped or flagged. Hidden text is itself a strong spam/phishing signal.
- Treat the model's output as untrusted data in the CSP and in any downstream Sieve or rule.

### 1.5 AI-assisted vulnerability discovery

- GTIG: monthly CVE disclosures doubled in 2026 (5,045 in January to 10,740 in August); half of AI-discovered vulnerabilities are RCE versus 26% for non-AI; VulnCheck: 1.3% confirmed exploited. [Help Net Security](https://www.helpnetsecurity.com/2026/10/01/google-ai-discovered-vulnerabilities-remote-code-execution/), [The Next Web](https://thenextweb.com/news/ai-discovered-vulnerabilities-exploitation-vulncheck-anthropic-ledger)
- OpenSSL's January 2026 release fixed 12 vulnerabilities, all AI-found. [Schneier](https://www.schneier.com/blog/archives/2026/02/ai-found-tw=)
- **Exim CVE-2026-45185 "Dead.Letter"**: unauthenticated RCE, use-after-free in BDAT body parsing with GnuTLS, CVSS 9.8, Exim 4.97 to 4.99.2, found by XBOW, reported 2026-05-01, fixed 2026-05-12. [Exim advisory](https://www.exim.org/static/doc/security/CVE-2026-45185/EXIM-Security-2026-05-01.1.txt), [oss-security](https://openwall.com/lists/oss-security/2026/05/12/25)
- Google Big Sleep found 20 flaws in open-source projects in 2025. [TechCrunch](https://techcrunch.com/2025/08/04/google-says-its-ai-based-bug-hunter-found-20-security-vulnerabilities/)

Implications: Rust removes the use-after-free class but not logic bugs, resource exhaustion, or parser differentials, which are exactly what automated tools also find. Expect a higher report volume: the project needs an intake process (private reporting, triage SLA, advisory publishing) before the first public release, and should run AI-assisted review on its own parsers before others do.

---

## 2. Post-quantum

### 2.1 Hybrid key exchange (X25519MLKEM768)

| Stack | Status (late 2026) | Source |
|---|---|---|
| rustls | X25519MLKEM768 enabled by default since 0.23.27 (aws-lc-rs provider); `prefer-post-quantum` is in the default feature set of 0.23.48, so it is offered first | [Cloudflare PQC support](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/index.md), [docs.rs features](https://docs.rs/crate/rustls/latest/features), [rustls manual](https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs) |
| Pure MLKEM768 in rustls | available, not enabled by default "out of conservatism" | rustls manual |
| Chrome / Firefox / Safari | default since Chrome 131, Firefox 132 desktop, Safari 26 / iOS 26 / macOS 26 | Cloudflare |
| OpenSSL / Go / Java | default in OpenSSL 3.5.0+, Go 1.24+, Java 27+ (JEP 527) | Cloudflare |
| Postfix | 3.11 with OpenSSL 3.5+ defaults to `?X25519MLKEM768:DEFAULT`, negotiated after HelloRetryRequest to avoid oversized ClientHello issues with middleboxes | [postfix-users](https://go.mail-archive.com/postfix-users@postfix.org/msg106667.html), [dane-users](https://mid.mail-archive.com/dane-users@list.sys4.de/msg00082.html) |
| Exim | exim.org's own servers negotiate X25519MLKEM768 | same thread |

SMTP adoption: about 0.26% of top-1M mail servers supported PQC STARTTLS in January 2026 (secondhand figure). [IETF TLS list](https://go.mail-archive.com/tls@ietf.org/msg22042.html) A November 2026 measurement study found fewer than half of domains per panel support PQC, Google accounts for about 87% of hybrid-capable relay domains, only 2 of 8 sending providers negotiate PQC outbound, and 4 of 6 incompatible senders **fall back to plaintext** when the receiver restricts groups to PQC. [arXiv 2610.36145](https://arxiv.org/abs/2610.36145)

Implications: rustls + aws-lc-rs (already Lorica's stack) gives hybrid KEX for free. Do not offer a PQC-only mode for SMTP server-to-server: it causes plaintext fallback at peers. The oversized ClientHello issue matters for Tabellarius as an SMTP *client*: test against middleboxes, consider HRR-style behaviour like Postfix if failures appear (**UNVERIFIED** whether rustls exposes "send classical key share first" control; check `ClientConfig` key share options).

### 2.2 PQ signatures and certificates

- RFC 9881 (Oct 2025) standardises ML-DSA in X.509. [DigiCert / IETF](https://datatracker.ietf.org/doc/draft-ietf-lamps-dilithium-certificates/13/)
- CA/Browser Forum: no ballot allowing ML-DSA in publicly trusted TLS certificates as of mid-October 2026; ballot drafts circulating. [Quantum Zeitgeist (secondary)](https://quantumzeitgeist.com/ca-browser-ml-dsa-certificates-use/), [CABF thread](https://groups.google.com/a/groups.cabforum.org/g/servercert/c/tCCFCVb-im8)
- Chrome does not plan to add PQ X.509 to its root store; it is pursuing **Merkle Tree Certificates**, with public MTC bootstrap targeted Q1 2027 and a quantum-resistant root store Q3 2027. [Google Security Blog, Feb 2026](https://security.googleblog.com/2026/02/cultivating-robust-and-efficient.html), [Cloudflare](https://blog.cloudflare.com/pq-ca-with-mtcs/), [InfoQ](https://infoq.com/news/2026/11/cloudflare-merkle-certificates)
- rustls ML-DSA signatures: "unstable" per Cloudflare's table. aws-lc-rs ML-DSA exposure: **UNVERIFIED**.

Implication: ACME certificates stay classical (ECDSA P-256 or RSA) for the foreseeable future. The certificate and ACME code must not assume a fixed key type; Let's Encrypt-style PQ or MTC issuance will arrive through Lorica's ACME code, not through Tabellarius-specific work.

### 2.3 DKIM

- **DKIM2** (`draft-ietf-dkim-dkim2-spec-09`, 1 Nov 2026, DKIM WG document, IESG state "I-D Exists"): algorithms RSA-SHA256, Ed25519-SHA256 and **ML-DSA-44** (pure, context "DKIM2", ~3,228-character signatures); verifiers MUST implement all; a chain of custody of MAIL FROM/RCPT TO per hop gives replay protection. [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-dkim-dkim2-spec/), [Suped on draft-08](https://www.suped.com/blog/dkim2-draft-08-revises-post-quantum-signing-and-verification-rules)
- DKIM1 PQ: only an individual draft (`draft-buck-dkim-pq-dkim1-00`) proposing a PQ signature alongside a classical one in separate headers. [Datatracker](https://datatracker.ietf.org/doc/draft-buck-dkim-pq-dkim1/)

Implication: DKIM signatures protect authenticity for days, not decades, so DKIM is low HNDL risk. Sign with RSA-2048 and Ed25519 (RFC 8463) in MVP; design the DKIM module so DKIM2 and ML-DSA-44 can be added (multiple selectors and algorithms per domain, large DNS TXT records).

### 2.4 OpenPGP and S/MIME

- **RFC 9980** "Post-Quantum Cryptography in OpenPGP" (Proposed Standard; IESG approval Jan 2026, published around June 2026): composite ML-KEM + X25519/X448 encryption, ML-DSA and SLH-DSA signatures, extends RFC 9580. [Datatracker](https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/17/bibtex/), [IETF announce](https://mailarchive.ietf.org/arch/msg/ietf-announce/Hyyf6NPzW1j_GkrTmrwEgC1BUFM), [postquantum.com](https://postquantum.com/security-pqc/post-quantum-openpgp-rfc-9980/)
- Sequoia: PQC via OpenSSL backend first, release planned after RFC publication. [Sequoia blog](https://sequoia-pgp.org/blog/2025/11/15/202511-post-quantum-cryptography/) Thunderbird: BSI-funded PQC@Thunderbird project, no shipped release found (**UNVERIFIED** as of Dec 2026). GnuPG: PQC plans discussed April 2026; shipping status **UNVERIFIED**. [gnupg-users](https://lists.gnupg.org/pipermail/gnupg-users/2026-April/068249.html) Proton Mail reportedly launched PQ encryption in May 2026 (title-only evidence, **UNVERIFIED**). [Privacy Guides](https://www.privacyguides.org/news/2026/05/07/proton-mail-launches-post-quantum-encryption.md)
- **RFC 9936** (March 2026): ML-KEM in CMS via KEMRecipientInfo (RFC 9629); ML-KEM-768/1024 implementations MUST support AES-Wrap-256. [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html)
- Measurement study: message-layer PQC is held back by limited key generation, key-format incompatibilities and backend failures. [arXiv 2610.36145](https://arxiv.org/abs/2610.36145)

### 2.5 Timelines

- **NIST IR 8547 final (27 Oct 2026)**: all quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, ECDH) deprecated after 2030 at every strength, disallowed after 2035. Final version is stricter than the 2024 draft (RSA-3072, P-256, Ed25519 now also deprecated after 2030). Secondary sources; NIST page not fetched. [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/), [postquantum.com](https://postquantum.com/security-pqc/nist-ir-8547-final/)
- **BSI**: planning and first steps by end of 2026, high-risk applications quantum-safe by end of 2030, medium-risk by end of 2035; hybrid recommended; TR-02102-1 allows three ML-KEM + ECDH hybrid groups for TLS 1.3. [Fraunhofer AISEC comparison](https://www.aisec.fraunhofer.de/en/spotlights/Competence-Center-PQC/developments-in-pqc.html), [postquantum.com on TR-02102](https://postquantum.com/security-pqc/bsi-tr-02102-cryptographic-guideline-update/)
- **ANSSI**: hybrid PQ recommended for products protecting information beyond 2030; ML-KEM expected as main KEM. [ANSSI follow-up position paper](https://cyber.gouv.fr/sites/default/files/document/follow_up_position_paper_on_post_quantum_cryptography.pdf) Claim that ANSSI stops certifying non-PQ products from 2027: single blog, **UNVERIFIED**. [postquantum.com](https://postquantum.com/security-pqc/anssi-pqc-certification-2027/)
- **EU coordinated roadmap**: start by end-2026, high-risk by end-2030, medium-risk by end-2035. UK NCSC: complete by 2035. [GovInfoSecurity](https://govinfosecurity.com/europe-preps-for-post-quantum-computing-a-31471)
- **NSA CNSA 2.0**: new NSS acquisitions compliant from 1 Jan 2027, mandatory by 31 Dec 2031 (secondary). [NetApp](https://community.netapp.com/community/discussion/468384/preparing-federal-data-for-the-post-quantum-era)

### 2.6 Harvest-now-decrypt-later (HNDL)

- Transport: SMTP between servers is the main HNDL exposure (intercepted STARTTLS sessions). Hybrid KEX in rustls fixes Tabellarius' side; the peer decides the rest.
- At rest: symmetric AES-256 is considered quantum-resilient; AES-128 is not considered quantum-safe by ISC2 (stronger claim than NIST's, which treats AES-128 as acceptable; treat as conservative guidance). [Entrust](https://www.entrust.com/ro/blog/2023/11/harvest-now-decrypt-later-fact-or-fiction), [ISC2](https://isc2.org/Insights/2026/05/harvest-now-decrypt-later)
- The weak point of any at-rest scheme is the **key wrapping**: if a data key is wrapped with RSA/ECDH (OpenPGP, S/MIME, or a "public key per user" design), stored mail inherits the classical algorithm's lifetime. Email archives are explicitly named HNDL targets. [AT&T](https://www.business.att.com/learn/articles/preparing-for-harvest-now-decrypt-later-threats)
- Backups and replicas: anything exported (backup files, future replication streams) must be encrypted symmetrically or with hybrid ML-KEM.

### 2.7 Crypto agility requirements for a new server

1. Every persisted cryptographic artefact carries an algorithm identifier and key ID: password hashes in PHC/crypt string format, encrypted blobs with a versioned header (`alg`, `kid`, `nonce`), DKIM keys per selector.
2. TLS through the rustls `CryptoProvider` abstraction, no hard-coded groups or cipher suites outside one config module; groups configurable for interop incidents.
3. Re-encryption/rehash as a background job (key rotation, algorithm migration) designed in, not bolted on.
4. DNS record sizes: ML-DSA-44 public keys (1,312 bytes) and DKIM2 signatures need multi-string TXT handling and large header lines.
5. No custom cryptography; RustCrypto or aws-lc-rs only.

---

## 3. Transport and mail-authentication baseline

### 3.1 Standards status

| Mechanism | Status | Tabellarius stance |
|---|---|---|
| Implicit TLS for submission/IMAP (RFC 8314) | standard | MVP: 465 and 993 first; STARTTLS on 587/143 only with strict buffer clearing |
| MTA-STS (RFC 8461) | deployed by Gmail/Microsoft; under 1% of top-1M domains publish it; 29.6% of 68K MTA-STS domains misconfigured (IMC 2025) | MVP: enforce outbound; publish policy + host `mta-sts.` via ACME automatically |
| DANE for SMTP (RFC 7672) | needs DNSSEC (about 5% of domains); self-managed DANE invalid in over 30% of cases (2021 study) | MVP: validate outbound (needs a DNSSEC-validating resolver); generate TLSA records and warn on rollover |
| TLS-RPT (RFC 8460) | standard | MVP: send reports (cheap); dashboard phase 4 |
| REQUIRETLS (RFC 8689) | Postfix 3.11 supports it, on by default | Phase 2; queue metadata ready in MVP |
| DMARC | **RFC 9989** (May 2026) obsoletes 7489 and 9091; RFC 9990 aggregate, RFC 9991 failure reports | MVP: implement 9989 (DNS tree walk instead of PSL) |
| ARC (RFC 8617) | `draft-ietf-dmarc-arc-to-historic-01` (Oct 2026) recommends ceasing Internet-wide deployment | Verify only as a weak signal; do not sign; do not spend effort |
| DKIM2 | WG draft-09, ML-DSA-44 included | Watch |
| BIMI | individual draft-15 (Oct 2026); Gmail accepts VMC and CMC, Apple requires VMC (vendor guide) | Watch; no server work needed except not breaking it |

Sources: [MTA-STS stats, Suped](https://www.suped.com/learn/dmarc/what-is-the-current-adoption-of-tls-reporting-with-mta-sts-for-domains), [URIports 2025](https://www.uriports.com/blog/mta-sts-survey-update-2025/), [USENIX Sec 2022 DANE](https://usenix.org/system/files/sec22-lee.pdf), [APNIC DNSSEC](https://blog.apnic.net/2024/10/04/smtp-downgrade-attacks-and-mta-sts/), [Postfix REQUIRETLS](https://www.postfix.org/REQUIRETLS_README.html), [RFC 8689](https://www.rfc-editor.org/info/rfc8689/), [DMARCbis datatracker](https://datatracker.ietf.org/doc/draft-ietf-dmarc-dmarcbis/), [Red Sift RFC 9989](https://redsift.com/de/blog/dmarc-rfc-9989), [ARC to historic](https://www.ietf.org/archive/id/draft-ietf-dmarc-arc-to-historic-01.html), [BIMI draft](https://datatracker.ietf.org/doc/html/draft-brand-indicators-for-message-identification-15)

Note on DANE stats: the 2021/2022 USENIX study is old; current DANE adoption numbers were not found (**UNVERIFIED**).

Receiver requirements: Microsoft enforces SPF + DKIM + DMARC (p=none minimum, aligned) for senders over 5,000/day to Outlook.com since 5 May 2025; Gmail and Yahoo have similar rules. [Microsoft Tech Community](https://techcommunity.microsoft.com/blog/exchange/strengthening-email-ecosystem-outlooks-new-requirements-for-high-volume-senders/4399730), [Mailgun comparison](https://www.mailgun.com/blog/deliverability/microsoft-sender-requirements/). Gmail/Yahoo enforcement dates (Feb 2024) are from memory, **UNVERIFIED**. For Tabellarius this is a deliverability concern: the setup wizard must make aligned SPF/DKIM/DMARC the default.

### 3.2 Recent mail-server vulnerabilities and their lessons

| Case | What happened | Lesson for Tabellarius |
|---|---|---|
| **SMTP smuggling** (Dec 2023; Postfix CVE-2023-51764, Exim CVE-2023-51766, Sendmail CVE-2023-51765) | Sender and receiver disagreed on end-of-DATA (`<LF>.<LF>`, `<LF>.<CR><LF>`); smuggled messages could pass SPF of the relaying server | Accept only `<CR><LF>.<CR><LF>`; reject bare LF and bare CR in DATA and BDAT (Postfix `smtpd_forbid_bare_newline` model). As a sender, normalise line endings before sending. Fuzz differential cases. [Postfix](https://postfix.org/smtp-smuggling.html), [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-51766), [CERT/CC](https://kb.cert.org/vuls/id/302671) |
| **NO STARTTLS** (USENIX Sec 2021) | 40+ bugs: plaintext commands pipelined before STARTTLS executed inside TLS (command injection, ~320,000 servers), response injection in clients, IMAP PREAUTH stripping | Discard the input buffer at STARTTLS; reject pipelined data after STARTTLS; prefer implicit TLS for client protocols; never PREAUTH. [USENIX](https://www.usenix.org/conference/usenixsecurity21/presentation/poddebniak), [APNIC](https://blog.apnic.net/2021/11/18/vulnerabilities-show-why-starttls-should-be-avoided-if-possible/) |
| **Exim CVE-2026-45185** | Unauthenticated RCE, use-after-free in BDAT + GnuTLS, AI-found | CHUNKING/BDAT state machines are a hot spot; Rust prevents UAF but fuzz BDAT/TLS-transition interleavings anyway. [Exim](https://www.exim.org/static/doc/security/CVE-2026-45185/EXIM-Security-2026-05-01.1.txt) |
| **Postfix CVE-2026-43964** | Buffer over-read on malformed enhanced status code from access tables/policy servers | Parse internal and admin-supplied inputs (policy responses, maps) with the same rigour as network input. [Debian](https://security-tracker.debian.org/tracker/CVE-2026-43964) |
| **Dovecot 2026 batch** (CVE-2026-27852 header DoS, -33607 LIST backtracking, -40014 O(N²) THREAD REFERENCES, -40016 Sieve CPU limits, -24031 auth bypass via config, -0394 passwd-file traversal, -33606 dsync bare CR injection) | Mostly algorithmic complexity and config-dependent auth issues | Every IMAP command needs a complexity budget (THREAD, SEARCH, LIST patterns); Sieve needs CPU/step limits; auth must fail closed under any config. [Ubuntu USN-8365-1](https://ubuntu.com/security/notices/USN-8365-1), [OX advisory](https://documentation.open-xchange.com/dovecot/security/advisories/txt/2026/oxdc-adv-2026-0003.txt) |
| **Stalwart** CVE-2025-61600 (IMAP parser resource exhaustion), CVE-2025-59045 (CalDAV event expansion memory), CVE-2026-26312 (nested message/rfc822 CPU/memory DoS, 0.13.0 to 0.15.4), CVE-2024-35179/35187 (privilege escalation to root via RUN_AS_USER/config) | Rust stops memory corruption, not resource exhaustion or privilege design errors | Hard limits on MIME nesting depth, part count, recurrence expansion (RRULE count and time window), literal sizes. Never run as root after bind; no config option that executes as root. Note `mail-parser` (a planned dependency) is Stalwart's; check whether the nested rfc822 DoS lived there. [NVD 61600](https://nvd.nist.gov/vuln/detail/CVE-2025-61600), [OSV 59045](https://osv.dev/vulnerability/CVE-2025-59045), [OSV 26312](https://osv.dev/vulnerability/CVE-2026-26312), [NVD 35187](https://nvd.nist.gov/vuln/detail/CVE-2024-35187) |
| **Roundcube** CVE-2025-49113 (post-auth RCE via PHP deserialisation, CVSS 9.9, weaponised within 48h) and CVE-2025-68461 (XSS), both CISA KEV Feb 2026; CVE-2024-37383 (XSS via SVG animate attributes, whitespace handling in the washer); APT28 and Winter Vivern repeatedly use webmail XSS | Webmail XSS is the most exploited mail bug class by state actors | Sanitiser + sandbox + CSP in depth (section 6); no SVG in message bodies; never deserialise client-controlled data. [The Hacker News](https://thehackernews.com/2026/02/cisa-adds-two-actively-exploited.html), [NVD 37383](https://nvd.nist.gov/vuln/detail/CVE-2024-37383) |
| **Zimbra** CVE-2025-27915 | Stored XSS in ICS calendar files, zero-day against Brazilian military, KEV Oct 2025; triggers on viewing | iCalendar/vCard text fields (DESCRIPTION, X-ALT-DESC HTML) are hostile HTML; sanitise or render as text. [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-27915), [The Hacker News](https://thehackernews.com/2025/10/zimbra-zero-day-exploited-to-target.html) |
| **Exchange** CVE-2025-53786 (CISA ED 25-02) | Admin on on-prem Exchange escalates into M365 via shared trust/tokens | Keep trust boundaries narrow: admin API keys, OIDC client secrets and signing keys scoped and rotatable; no shared service principal across components. [CISA ED 25-02](https://www.cisa.gov/news-events/directives/ed-25-02-mitigate-microsoft-exchange-vulnerability) |
| **CSS-only webmail attacks** (PortSwigger, Aug 2026) | CSS keylogging via attribute selectors, `:has()`, `:checked`; click hijacking ("CSS hotwiring") in Fastmail; spoofed login in Outlook; image-proxy bypasses in Gmail and ProtonMail (e.g. `image-set()`) | A JS-focused sanitiser is not enough; CSS must be allowlisted property by property, and every URL-bearing CSS function rewritten or removed. [Cyber Security News](https://cybersecuritynews.com/css-bomb-attack/) |

---

## 4. Authentication

### 4.1 Factors per surface

| Surface | MVP | Later |
|---|---|---|
| Webmail | password + TOTP + passkeys (WebAuthn) | OIDC SSO (phase 4) |
| Admin console | same, 2FA mandatory for admins | SSO (phase 4) |
| IMAP, SMTP submission, CalDAV/CardDAV | password (if 2FA off) or **app password** (scoped, revocable) | OAUTHBEARER (RFC 7628) once Tabellarius is its own OAuth AS |
| EAS (phase 2) | app password over HTTPS Basic | OAuth (Outlook mobile/iOS expectations: **UNVERIFIED**) |
| Sending identities | dedicated credential, no mailbox, rate-limited | per-identity IP allowlist |

Evidence:
- Passkeys: FIDO Alliance estimates about 5 billion passkeys in use; 36% of successful sign-ins in its Passkey Index 2026 use passkeys, up from 26%. [FIDO Passkey Index](https://fidoalliance.org/passkey-index-2026/), [FIDO State of Passkeys](https://fidoalliance.org/the-state-of-passkeys-2026/)
- `webauthn-rs` (Kanidm project, Apache-2.0/MPL? license **UNVERIFIED**, check before adoption): self-reported SUSE security audit (**UNVERIFIED**); GHSA-22w3-693w-x895 (May 2026, low, origin validation with non-default subdomain option, fixed 0.5.5). [lib.rs](https://lib.rs/crates/webauthn-rs), [GitLab advisory](https://advisories.gitlab.com/pkg/cargo/webauthn-rs-core/)
- OAuth for mail with self-hosted servers: Thunderbird has no dynamic client registration (bug 1602166 open); Thunderbird 156+ supports custom OAuth settings via add-on or manual config; IETF `draft-ietf-mailmaint-oauth-public-06` (Sept 2026) defines a profile using RFC 7591 registration and advertising AS metadata in the OAUTHBEARER failure response. [Thunderbird custom OAuth](https://support.mozilla.org/kb/tb-custom-oauth), [Mozilla bug](https://bugzilla.mozilla.org/show_bug.cgi?id=1602166), [draft](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html). XOAUTH2 is Google's pre-standard variant; OAUTHBEARER is the IETF one (from RFC 7628; well established).
- Microsoft Exchange Online disables SMTP AUTH Basic by default from end of December 2026; final removal date to be announced in H2 2027. [Exchange Team blog](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835). Signals that clients and admins increasingly expect OAuth, but for self-hosted servers app passwords remain the practical MVP answer.
- Legacy-protocol password spraying (IMAP used to bypass MFA) is documented at scale in 2019 Proofpoint research; no 2025-2026 volume data found. [Threatpost](https://threatpost.com/imap-attacks-compromise-accounts/142824). The design lesson stands: when 2FA is on, the account password must stop working on IMAP/SMTP/DAV.

### 4.2 Password hashing and Modoboa import

- New hashes: **argon2id**, OWASP baseline m=19 MiB (19456 KiB), t=2, p=1, or the equivalent trade-offs listed in the cheat sheet. [OWASP cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) (values confirmed via secondary sources; live page not rendered). On a 2 GB VPS, cap concurrent hash computations (semaphore) so a login flood cannot exhaust RAM: 50 parallel argon2 at 19 MiB is about 1 GB.
- Imported hashes: Dovecot-style `{SHA512-CRYPT}$6$...` and `{BLF-CRYPT}$2y$...` (bcrypt has a 72-byte input limit). [Dovecot password schemes](https://doc.dovecot.org/main/core/config/auth/schemes.html). Store verbatim with scheme prefix, verify with the matching algorithm, **rehash to argon2id on first successful login**, report the share of accounts still on legacy hashes in the admin console, and offer "force reset after N days".
- Modoboa's default scheme and full list: not found by search (**UNVERIFIED**; from memory it supports sha512crypt, sha256crypt, blfcrypt, md5crypt, plain and others). The importer must check the real values in the author's database. Weak schemes (PLAIN, MD5-CRYPT, unsalted SHA) should be imported but flagged.
- Rust crates for verification (RustCrypto `argon2`, `sha-crypt`, `bcrypt` crate): from memory, licences and maintenance **UNVERIFIED**.

### 4.3 Brute force, credential stuffing, sessions

- One shared rate limiter for all protocols (per account, per IP, per /24 or /64), exponential back-off, temporary block lists, and a uniform failure response. A distributed slow spray across protocols is the realistic attack.
- Constant-time verification path also for unknown users (dummy hash) to avoid user enumeration.
- Optional breached-password check: the HIBP k-anonymity API sends a hash prefix to a third party, which conflicts with the "nothing leaves the server" stance; make it opt-in or ship an offline list. (Design suggestion, no source.)
- Sessions (webmail/admin): `__Host-` cookies, `Secure`, `HttpOnly`, `SameSite=Strict` (or Lax with CSRF tokens), idle and absolute timeouts, session list with remote revoke, re-auth (step-up) for sensitive actions (adding app passwords, forwarding rules, changing 2FA), new-device login notification. Mail-specific attacker persistence is via **forwarding rules, Sieve redirects, app passwords and OAuth grants**; all four must be visible and revocable from one screen and logged (the Hacker News article lists mailbox rule creation and OAuth consents among the detection signals). [The Hacker News](https://thehackernews.com/2026/10/generative-ai-is-erasing-behavioral.html)

---

## 5. Data at rest

### 5.1 Options

| Model | Protects against | Breaks | Examples |
|---|---|---|---|
| Full-disk encryption (LUKS) | stolen disk, decommissioned VPS volume | nothing | operator's choice |
| App-level, server-held keys (envelope encryption: per-mailbox data key wrapped by a master key) | backups and snapshots leaking, cloud volume snapshots, partial file-system exposure; enables **crypto-shredding** | nothing functional; costs some CPU | most hosted providers (**UNVERIFIED** for specific vendors) |
| App-level, user-held keys derived from password | server compromise while user offline | server-side search, spam learning, Sieve on body, push of full content, password reset (data loss) | Aerogramme (per addendum; status unverified) |
| Public-key encryption on delivery (OpenPGP/S/MIME, server holds only public key) | server compromise after delivery | body search (headers only), spam learning on stored mail, webmail reading (unless client-side crypto), Sieve after storage | Stalwart |

Stalwart's documentation is explicit: encrypted messages get only headers indexed, the spam classifier cannot learn from them, webmail or non-PGP clients cannot read them, and it never decrypts. [Stalwart encryption docs](https://stalw.art/docs/encryption/manage/), [Stalwart 0.15](https://stalw.art/docs/0.15/encryption/)

### 5.2 Recommendation

- MVP: server-readable store with **envelope encryption** (AES-256-GCM or XChaCha20-Poly1305 per blob, per-account data keys, master key in a root-only file or `systemd-creds`/TPM), plus documented FDE. This keeps search, spam learning, Sieve and webmail working, which are the product's core promises.
- Crypto-shredding solves two hard problems: GDPR erasure inside backups and future replicas (destroy the account's data key), and HNDL for backups (symmetric AES-256).
- Secrets (DKIM private keys, TOTP seeds, app-password hashes, OAuth signing keys, ACME account keys) always encrypted under the master key, never in plain config.
- Phase 3/4, opt-in: Stalwart-style PGP/S/MIME encryption on delivery for users who accept the trade-offs, using RFC 9980 PQC keys when clients support them. Do not market it as default.
- If any asymmetric wrapping is introduced (e.g. per-user public key), use hybrid ML-KEM + X25519, not RSA/ECDH alone.

---

## 6. Webmail

### 6.1 Hostile HTML rendering

Layered model (each layer assumed to fail):
1. **Server-side sanitisation** with a strict allowlist (no script, no SVG/MathML, no forms, no `<base>`, no `<meta http-equiv>`, attributes allowlisted per tag, URL schemes allowlisted). The Rust `ammonia` crate had mXSS advisories in 2025 and 2026 (RUSTSEC-2025-0071 embedded SVG/MathML; CVE-2026-63430 / RUSTSEC-2026-0193 for math + annotation-xml + raw-text elements, fixed 4.1.3); default configurations not allowing those tags were unaffected. [RustSec ammonia](https://rustsec.org/packages/ammonia.html), [RUSTSEC-2026-0193](https://rustsec.org/advisories/RUSTSEC-2026-0193). Use it with a minimal tag set, or wrap it, and track its advisories.
2. **CSS allowlist**: property-level allowlist; drop `:has()`, `:checked`, attribute selectors on form-like elements, `position: fixed` overlays, `@import`, `@font-face`, and any URL-bearing function (`url()`, `image-set()`, `cross-fade()`) unless rewritten to the image proxy. Scope all selectors to the message container. [Cyber Security News on PortSwigger research](https://cybersecuritynews.com/css-bomb-attack/)
3. **Sandboxed iframe** for the body: `sandbox` without `allow-scripts` and never `allow-scripts` together with `allow-same-origin`; `allow-popups-to-escape-sandbox` only for links with `rel=noopener noreferrer`. Skiff's sandbox had a Safari gap. [Sonar on Skiff](https://www.sonarsource.com/blog/code-vulnerabilities-put-skiff-emails-at-risk/)
4. **Strict CSP** on the app (nonce-based `script-src`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`) and a separate CSP on the message frame (`default-src 'none'; img-src <proxy>; style-src 'unsafe-inline'`). Fastmail combines DOMPurify, a server-side filter and a strict CSP. [AgentMail](https://agentmail.to/blog/rendering-email-safely-preventing-phishing-attacks), [AdGuard](https://adguard.com/en/blog/how-we-created-safe-html-email.html)
5. **Separate origin** for untrusted content (message bodies, attachments, calendar descriptions), e.g. a `usercontent` subdomain with no cookies. This is the one layer that is expensive to retrofit (DNS, ACME SAN, JMAP download URLs).

Also apply to: iCalendar descriptions (Zimbra lesson), vCard notes, Sieve script previews, admin views of quarantined mail (admin XSS is worse than user XSS).

### 6.2 Remote images and tracking

- Block remote content by default; load on user consent per message or per sender.
- When loaded, fetch through a server-side **image proxy**: strips cookies and Referer, hides user IP, enforces size and content-type limits, re-encodes or at least validates images, and refuses private/loopback addresses (SSRF). Gmail's proxy protects against image-based threats but does not stop open tracking once images load. [Google Workspace help](https://support.google.com/a/answer/3299041), [Filippo Valsorda on Gmail's proxy](https://words.filippo.io/how-the-new-gmail-image-proxy-works-and-what-this-means-for-you/)
- Proxies have been bypassed (Gmail, ProtonMail, 2026): every URL-bearing HTML/CSS construct must go through one rewriting function, tested by fuzzing.
- Optional pre-fetch of all images at delivery time (Apple Mail Privacy Protection model) defeats open tracking, at bandwidth cost. Apple MPP details not verified by search (**UNVERIFIED**).

### 6.3 Attachments

- Serve with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, a sandboxing CSP, from the untrusted origin. Never inline-render HTML, SVG or XML attachments in the app origin.
- Previews (PDF, images) are parsers too: in-browser (pdf.js in a sandboxed frame) rather than server-side converters; any server-side thumbnailing in an isolated worker with resource limits.
- Flag dangerous types (executables, macros, HTML attachments used for credential phishing, password-protected archives).

### 6.4 CSRF and JMAP API auth

- JMAP (RFC 8620) leaves the authentication scheme to the server. Use bearer tokens in the `Authorization` header for the API (not cookies), which makes classic CSRF impossible; if cookies are used for the webmail session, combine `SameSite=Strict` with a required custom header or token. JMAP push (EventSource/WebSocket) must authenticate the same way and check `Origin`.
- Download/upload URLs: short-lived signed URLs on the untrusted origin, so attachments can be fetched without a cookie on that origin.
- CORS: deny by default; no wildcard with credentials.

---

## 7. Supply chain and project process

| Practice | Evidence / status | Recommendation |
|---|---|---|
| `cargo-deny` | Lorica already uses it | MVP: advisories, licences (deny AGPL/GPL; `sieve-rs` is AGPL), banned crates, allowed sources (crates.io only), duplicate versions |
| `cargo-audit` / RustSec | crates.io now shows a Security tab with RustSec advisories | MVP in CI, daily scheduled run on `main` |
| `cargo-vet` | not covered by search (**UNVERIFIED** current state) | Phase 2: import audit sets from Mozilla/Google/ISRG, audit the rest of the delta on dependency bumps |
| `cargo-crev` | not checked | Watch only |
| SBOM | `cargo-cyclonedx`, `cargo-sbom` (SPDX + CycloneDX), `cargo-auditable` embeds dependency list in binaries; native Cargo SBOM is a 2026 Rust project goal; BSI TR-03183-2 accepts CycloneDX 1.6+ or SPDX 3.0.1+ (secondary source) | MVP: CycloneDX SBOM per release asset, `cargo-auditable` build. [Rust goals](https://goals.rust-lang.org/2026/stabilize-cargo-sbom.html), [cargo-auditable](https://docs.rs/crate/cargo-auditable/0.7.3/source/README.md), [CRA SBOM explainer](https://medium.com/@cra-decoded/cra-sbom-requirements-whats-mandated-what-s-optional-and-what-s-still-unclear-6de9270666de) |
| Provenance (SLSA) | SLSA v1.2 (Nov 2025) adds the Source track; Build track unchanged, no Build L4 | MVP: GitHub artifact attestations (Sigstore-signed) for binaries and packages, aiming at Build L2/L3 with an isolated reusable workflow. [SLSA v1.2](https://slsa.dev/blog/2025/11/announce-slsa-v1.2) |
| Package signing | Lorica ships signed `.deb`/`.rpm` and APT/DNF repos | MVP (already in brief) |
| crates.io trusted publishing | OIDC short-lived tokens since July 2025, GitLab added 2026, can be enforced per crate | If any crate is published (e.g. a Sieve crate), enforce trusted publishing. [Rust blog](https://blog.rust-lang.org/2026/01/21/crates-io-development-update) |
| Dependency attacks on crates.io | Aug 2026: compromised maintainer account pushed malicious versions of `arrayref`, `internment`, `append-only-vec` with a `proc-macro1` typosquat build script; Sept 2025 key-stealing crates | Commit `Cargo.lock`, `--locked` builds, review `build.rs` and proc-macro deps on every bump, delay adoption of fresh releases (cooldown), minimise dependency count. [The Hacker News](https://thehackernews.com/2026/08/rust-supply-chain-attack-puts-build.html), [JFrog](https://research.jfrog.com/post/arrayref-proc-macro1-crates-io/), [Rust blog 2025](https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln) |
| Reproducible builds | not researched in depth | Phase 2: pinned toolchain (`rust-toolchain.toml`), `--remap-path-prefix`, `SOURCE_DATE_EPOCH`, verify with a second builder |
| OpenSSF Scorecard | not covered by search | MVP: run the Scorecard action; it enforces pinned actions, branch protection, token permissions. [OpenSSF Best Practices baseline](https://www.bestpractices.dev/projects/14067/baseline-3) for reference |
| Fuzzing | OSS-Fuzz requires a significant user base or critical role; Rust via `cargo fuzz`, libFuzzer + ASan only | MVP: cargo-fuzz targets for every parser, run in CI (ClusterFuzzLite) with corpus kept in repo; apply to OSS-Fuzz once adoption justifies it. [OSS-Fuzz acceptance](https://google.github.io/oss-fuzz/getting-started/accepting-new-projects/), [Rust integration](https://google.github.io/oss-fuzz/getting-started/new-project-guide/rust-lang) |
| Memory safety and `unsafe` | Rust removes the C MTA bug class (Exim UAF) but not DoS or logic bugs (Stalwart, Dovecot) | MVP: `#![forbid(unsafe_code)]` in all Tabellarius crates; `unsafe` only in a listed, reviewed crate with `// SAFETY:` comments and Miri tests; `cargo-geiger` report on dependencies; `overflow-checks = true` in release for parsers (design choice, no source) |
| Security policy and disclosure | Stalwart uses GitHub private advisories | MVP: `SECURITY.md`, GitHub private vulnerability reporting, GHSA/CVE via GitHub CNA, documented supported versions and support period (CRA-shaped) |
| External audit | not researched | Phase 2-3: seek funded audit (e.g. NLnet/NGI-linked audit programmes; **UNVERIFIED** availability in 2027) |

Differential testing is worth more than unit tests for mail: run Tabellarius' SMTP/MIME/IMAP parsers against Postfix/Dovecot behaviour on the same corpus to find smuggling-style disagreements.

---

## 8. Regulation

### 8.1 EU Cyber Resilience Act (Regulation (EU) 2024/2847)

Dates:
- **11 Sept 2026**: manufacturers must report actively exploited vulnerabilities and severe incidents through ENISA's Single Reporting Platform (early warning within 24 hours). [Commission CRA reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting), [ENISA SRP factsheet](https://www.enisa.europa.eu/sites/default/files/2026-07/ENISA_CRA_SRP_Factsheet_v1.0_0.pdf), [Travers Smith](https://www.traverssmith.com/knowledge/knowledge-container/the-eu-cyber-resilience-acts-vulnerability-and-incident-reporting-requirements-are-now-live/)
- **11 Dec 2027**: full application, including steward reporting under Art. 24(3) (per Commission FAQ v1.4 and ENISA FAQ as reported by a law firm; one vendor claims Sept 2026 for stewards, outlier). [CMS](https://cms.law/en/esp/legal-updates/ready-respond-report-the-cyber-resilience-act-s-reporting-regime-is-here)
- The 24h / 72h / 14-day (vulnerability) and 1-month (incident) report sequence of Art. 14 is from memory of the text, consistent with the 24h figure above (**partly UNVERIFIED**).
- Commission interpretive guidance published 17 Nov 2026 (C/2026/6013); Orrick dates adoption to 27 July 2026; not reconciled. [CMS on guidance](https://cms.law/en/hun/legal-updates/eu-commission-clarifies-how-cyber-resilience-act-applies-to-software-open-source-and-cloud), [EUR-Lex](https://eur-lex.europa.eu/eli/C/2026/6013), [Orrick](https://www.orrick.com/zh-TW/Insights/2026/09/EU-Cyber-Resilience-Act-New-Guidance-Clarifies-Scope-Reporting)

Who is what, applied to Tabellarius:
- **FOSS not monetised by its publisher is not placed on the market** and is outside the CRA. Monetisation means "charging a price or making access or maintenance conditional on payment"; donations count only if "in practice equivalent to a price". (CMS summary of the Nov 2026 guidance.) Recital 15 reportedly treats donations exceeding costs as commercial (secondary). [Greenbone](https://www.greenbone.net/en/blog/cra-open-source-software/)
- **Individual maintainer publishing Apache-2.0 for free**: outside the CRA. Steward status applies to *legal persons* that sustainably support FOSS intended for commercial use without monetising it; an individual cannot be a steward per this summary. Stewards have light obligations (security policy, cooperation with authorities, reporting of exploited vulnerabilities to the extent involved) and are exempt from fines.
- **If the author (or a company he forms) sells support, hosting, or paid builds** of Tabellarius: whether paid support alone makes the free product "monetised" is the grey zone. The guidance's "maintenance conditional on payment" wording suggests yes if security fixes are tied to payment; a separate support contract with fixes free for everyone is likely not. An earlier Parliament draft listed paid technical support as commercial activity; final wording not confirmed (**UNVERIFIED**). A third party selling support for software it does not publish: **UNVERIFIED**, not addressed by sources found. If anyone becomes a manufacturer: Annex I essential requirements (secure by default, vulnerability handling, SBOM, security updates for the support period), conformity assessment, CE marking, 24h reporting.
- Product class: whether a mail server falls under Annex III "important products" is **UNVERIFIED** (from memory, Annex III lists identity management, password managers, VPNs, network management, PKI software, OS, browsers among others, not mail servers); if not, self-assessment (module A) applies.
- Practical stance: build the project so that a monetising entity could comply without retrofitting (SBOM, signed releases, advisories, documented support period, vulnerability handling policy). It costs little beyond Lorica's existing practice, and NIS2-regulated adopters will ask for it anyway.

### 8.2 NIS2

- 19 of 27 Member States had fully transposed by Feb 2026; Commission referred Ireland, Spain, France, Netherlands to the CJEU on 8 July 2026 (single secondary source); France's status in Dec 2026 **UNVERIFIED**. [Commission tracker](https://digital-strategy.ec.europa.eu/en/policies/nis-transposition), [Wavestone](https://www.wavestone.com/en/insight/nis-2-european-countries-transposing-directive/)
- Relevance: Tabellarius is not itself regulated by NIS2; **adopting organisations** that are essential/important entities must apply Art. 21(2) measures, which include cryptography/encryption policies, MFA, supply-chain security, vulnerability handling, logging/incident handling. [Irish NCSC guidance](https://ncsc.gov.ie/pdfs/NIS2_Draft_Risk_Management_Measures_Guidance.pdf), [ENISA implementation guidance](https://enisa.europa.eu/publications/implementation-guidance-on-nis-2-security-measures/@@download/fullReport). They will need: MFA everywhere, audit logs exportable to a SIEM, documented crypto, SBOM and vulnerability policy from the vendor, timely security updates.
- Whether an organisation running its own mail for third parties is a NIS2 "digital infrastructure" entity depends on national transposition (**UNVERIFIED**).

### 8.3 GDPR

- Logs are personal data. CNIL recommendation 2021-122: retain access logs between 6 months and 1 year; longer (up to 3 years typically) only with documented justification. [CNIL](https://www.cnil.fr/fr/la-cnil-publie-une-recommandation-relative-aux-mesures-de-journalisation)
- Relevant GDPR articles (well-known text, not re-fetched): Art. 5(1)(e) storage limitation, Art. 17 erasure, Art. 20 portability, Art. 25 data protection by design and by default, Art. 32 security of processing (encryption cited), Art. 33 breach notification within 72 hours. [gdpr-info.eu](https://gdpr-info.eu/)
- Product implications:
  - Delivery history (sending identities) contains recipient addresses: default retention short (e.g. 30 to 90 days, configurable), purged automatically. Design suggestion, no regulatory figure for this specific case found.
  - Auth/security logs: default 6 to 12 months per CNIL; option to pseudonymise IPs after N days.
  - Spam-learning tokens and sender-reputation data derived from a user's mail are personal data of that user and of senders: delete with the account.
  - Account export (mbox/Maildir plus calendar/contacts in iCalendar/vCard) for portability; account deletion that removes blobs, index entries, spam model, delivery history and (via crypto-shredding) backups.
  - Admin access to mailbox content must be explicit, logged, and visible to the user where the organisation's policy allows (employee monitoring rules vary by country, **UNVERIFIED** detail).
  - The local-AI-only stance (no cloud LLM) is a GDPR advantage worth stating.

---

## 9. Security baseline

### 9.1 MVP non-negotiables

| Item | Rationale |
|---|---|
| `forbid(unsafe_code)` in all project crates; reviewed exceptions only | Removes the C MTA bug class (Exim CVE-2026-45185) by construction |
| Strict SMTP line handling: only CRLF.CRLF ends DATA; reject bare LF/CR; careful BDAT | SMTP smuggling and BDAT RCE history |
| STARTTLS buffer discard; implicit TLS on 465/993; no PREAUTH; no plaintext auth before TLS | NO STARTTLS class, RFC 8314 |
| Resource budgets everywhere: MIME depth/part count, header size, IMAP literal size, SEARCH/THREAD/LIST complexity, RRULE expansion, Sieve CPU steps, per-connection memory | Stalwart and Dovecot 2025-2026 DoS CVEs; 2 GB VPS target |
| cargo-fuzz targets for every parser (SMTP, IMAP, MIME, Sieve, iCal/vCard, JMAP, DKIM/DMARC records, HTML sanitiser) in CI, plus differential tests | AI fuzzers will find these bugs if the project does not |
| rustls + aws-lc-rs with default hybrid X25519MLKEM768, TLS 1.2+ only, no PQC-only mode for SMTP | Free HNDL protection; avoid plaintext fallback at peers |
| Outbound MTA-STS + DANE enforcement, TLS-RPT sending, auto-published MTA-STS policy | Brief scope; downgrade protection |
| SPF, DKIM (RSA-2048 + Ed25519 signing), DMARC per RFC 9989; ARC verify-only | Current standards; ARC heading to Historic |
| Anti-phishing heuristics: UTS #39 lookalike detection vs own and known domains, display-name impersonation, first-contact banner | Deterministic signals LLM wording cannot defeat |
| argon2id with bounded concurrency; legacy SHA512-CRYPT/BLF-CRYPT verify and rehash on login | Modoboa import without weakening or locking users out |
| TOTP + passkeys for webmail and admin; admin 2FA mandatory | Account takeover is the main BEC precursor |
| Scoped, revocable app passwords; account password refused on IMAP/SMTP/DAV once 2FA is on | Legacy protocols as MFA bypass |
| One cross-protocol rate limiter and lockout; uniform errors; dummy-hash timing | Credential stuffing and spraying |
| Persistence controls: forwarding rules, Sieve redirects, app passwords, sessions visible and revocable in one place, with step-up auth and notifications | How attackers keep access after takeover |
| Webmail: strict sanitiser + CSS allowlist + sandboxed iframe + CSP + separate untrusted origin; remote images blocked by default and proxied | Roundcube/Zimbra exploitation, 2026 CSS attacks |
| Bearer-token JMAP API, SameSite cookies, Origin checks on push | CSRF and cross-origin abuse |
| Envelope encryption of blobs and secrets with per-account keys, master key outside config; FDE documented | Backup leaks, crypto-shredding for GDPR, HNDL-safe symmetric crypto |
| Privilege separation: drop root after bind, systemd hardening, no root-executing config | Stalwart CVE-2024-35179/35187 |
| Retention defaults and per-account export/delete covering index, spam data, history | GDPR, CNIL log guidance |
| cargo-deny + cargo-audit + Cargo.lock + `--locked`; CycloneDX SBOM; cargo-auditable; signed packages; GitHub attestations; pinned actions; Scorecard | Supply-chain incidents on crates.io in 2025-2026; CRA readiness |
| `SECURITY.md`, private reporting, advisory process, stated support period | AI-driven report volume; CRA and NIS2 adopter expectations |

### 9.2 Phase 2 to 4

| Item | Phase | Rationale |
|---|---|---|
| REQUIRETLS (RFC 8689) | 2 | Postfix 3.11 ships it; low adoption, needs queue flag only |
| EAS auth via app passwords, device list, remote wipe semantics, policy enforcement | 2 | EAS Basic auth over HTTPS has no 2FA |
| cargo-vet with imported audits; reproducible build verification | 2 | Stronger dependency trust as the tree grows |
| External security audit; OSS-Fuzz application | 2-3 | Independent eyes before organisations adopt |
| OAuth2 AS + OAUTHBEARER (mailmaint profile), OIDC SSO | 4 (AS earlier if cheap) | Client ecosystem moving to OAuth; SSO is phase 4 in the brief |
| Opt-in PGP/S/MIME encryption on delivery with RFC 9980 PQC keys | 3-4 | For users who accept losing search and spam learning |
| Local AI classifier: tool-less, score-only, hidden-text stripping, plain-text output | 4 | Prompt-injection lessons (EchoLeak, Gemini summaries) |
| DMARC aggregate and TLS-RPT ingestion dashboard | 4 | In brief; also detects spoofing of the org's domains |
| Admin audit log export (syslog/JSON) for SIEM | 4 | NIS2 adopters |
| Multi-tenant isolation tests | 4 | Tenant boundary becomes a security boundary |

### 9.3 Watch

| Item | Why |
|---|---|
| DKIM2 (draft-09, ML-DSA-44, replay protection) | Likely successor of DKIM and ARC; implement when it reaches WGLC |
| ARC reclassification to Historic | Confirms not investing in ARC signing |
| PQ certificates: CABF ML-DSA ballots, Chrome MTC (Q1/Q3 2027) | Drives ACME and certificate key-type changes |
| ML-DSA in rustls/aws-lc-rs | Needed for DKIM2 ML-DSA and any PQ signing |
| OpenPGP PQC in Thunderbird, GnuPG, Sequoia | Gate for opt-in encryption with PQ keys |
| CRA implementing acts (SBOM format), harmonised standards, Commission FAQ updates | Scope of manufacturer obligations if monetised |
| NIS2 national transpositions (France) | Adopter requirements |
| AI-driven CVE volume and AI-found mail bugs | Patch cadence and triage capacity |
| LLM-generated spam research and local small-model classifiers | Phase 4 design |
| CSS and image-proxy bypass research | Sanitiser rules need updating as new techniques appear |
| BIMI standardisation | Only display-side impact |
| Microsoft SMTP AUTH Basic removal (final date H2 2027) | Client expectations for OAuth |

---

## 10. Decisions the architecture must make early (costly to retrofit)

1. **Crypto agility in storage formats**: versioned headers on every encrypted blob, PHC/crypt-format hashes, key IDs, background re-encryption and rehash jobs, TLS groups via a single provider config.
2. **Encryption-at-rest model**: server-readable store with per-account envelope keys (enables search, spam learning, Sieve, webmail, and crypto-shredding). Changing the model later means re-encrypting every stored message and redesigning the index.
3. **Unified authentication service and credential model**: typed credentials (password, legacy hash, app password with protocol scopes, TOTP, passkey, OAuth token, sending-identity credential) used by every protocol, with one rate limiter and one policy ("2FA on means app passwords only for legacy protocols").
4. **Untrusted-content origin for the webmail**: a separate host for message bodies and attachments affects DNS, ACME SANs, JMAP download URLs and cookie scope.
5. **Parser architecture and resource budgets**: bytes-in, bounded, fuzzable parser crates with global limits; decide early which components run in isolated workers (HTML sanitising, previews, future AI model), reusing Lorica's worker isolation.
6. **Privilege separation and secret storage**: master key location (root-only file, systemd-creds, TPM), process user, what the network-facing process can read.
7. **Personal-data lifecycle**: every store (logs, delivery history, index, spam model, backups) with TTL and per-account deletion designed into the schema, not added per feature.
8. **Queue metadata for security properties**: per-message TLS requirements (REQUIRETLS, MTA-STS/DANE outcome), DSN and authentication results stored, so later features are additive.
9. **Release and disclosure pipeline**: signed artefacts, SBOM, attestations, advisory process and support policy in place before the first public release; CRA-shaped even if exempt.
10. **AI boundary**: the AI hook is a pure classifier interface (message in, score out, no tools, no network), so a later model cannot become an agent with mailbox access by accident.

---

## 11. Not verified

- Modoboa's default and supported password schemes (search found none; from memory only).
- Licences and maintenance status of Rust crates `webauthn-rs`, `sha-crypt`, `bcrypt`, `argon2` (from memory).
- Whether rustls exposes a "classical key share first, PQ after HRR" option for SMTP client interop.
- aws-lc-rs ML-DSA API availability.
- Thunderbird and GnuPG shipping status for RFC 9980 PQC; Proton's May 2026 launch (title only).
- ANSSI "no certification without PQC from 2027".
- Current DANE adoption figures (only 2021-2022 data found); Gmail/Yahoo enforcement dates.
- CRA: Art. 14 deadline sequence beyond 24h, the treatment of paid support by the publisher or third parties, Annex III classification of a mail server, whether an individual can be a steward (summary says legal persons only).
- NIS2 status in France and whether self-run mail for third parties is in scope.
- Apple Mail Privacy Protection details; whether Gmail blocks pixels in suspicious mail.
- Vendor-reported phishing statistics (Hoxhunt, KnowBe4, Abnormal) are unaudited; FBI IC3 figures came from secondary coverage.
- NIST IR 8547 final text (secondary sources only).
- OpenSSF Scorecard, cargo-vet, cargo-crev and reproducible-build details were not researched in depth.
