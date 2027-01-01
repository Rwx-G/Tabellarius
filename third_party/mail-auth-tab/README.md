<!--
Copied from: crates.io, `mail-auth` 0.17.3
SHA-256: 621780a109cfadaed11689c9785ba13553e0e85a4d53a0b2e086d872a21d34c0
Commit: 09fdd1eaae884ee2e9e947929333f2cb8d443662
Copyright (C) 2020, Stalwart Labs LLC
License: Apache-2.0 OR MIT
Changed for Tabellarius: two later commits, a resolver of the caller, a few rules of SPF and DKIM, and less code, listed below.
-->

# mail-auth-tab

SPF, DKIM, DMARC and ARC for Tabellarius: the verifiers, and the signers of DKIM and ARC. No I/O and no `unsafe`: every question to the DNS goes to a `Resolver` the caller gives.

It is a fork of [`mail-auth`](https://crates.io/crates/mail-auth) 0.17.3 by Stalwart Labs, which is under a permissive license still.

## Why a fork

- The release has two faults that let forged mail pass: an `ip6` term of SPF with a short prefix matches IPv4 clients, and four cases of RFC 9989 are read otherwise. Both are fixed upstream, in no release.
- Its resolver is its own: it takes neither the one of the server, nor a trust anchor, nor a bound on what it remembers.
- Its features enable rustls inside hickory, which `deny.toml` bans.

## Provenance

The header of this file gives the SHA-256 of the archive on crates.io, which is the one of the registry's index, and the commit of <https://github.com/stalwartlabs/mail-auth> the archive names. `LICENSES/` is the directory of that archive.

Two later commits of the same repository were applied to it whole with `git apply`, but for their changes to `fuzz/`, `benches/`, `CHANGELOG.md` and `Cargo.toml`, which the fork has not:

- `4af31e2`: no IPv4 client matches an `ip6` term.
- `a71e8be`: the records of DMARC that RFC 9989 refuses (issues 81 and 82).

What differs from that is in the two lists below, and nothing else does.

### What was removed

Deletions alone: the lines kept are those of upstream.

- DKIM2 (`src/dkim2`, its resources and every branch for it) with ML-DSA, which no RFC describes yet, and the dependency it needs.
- The backends of the resolver: hickory, DNS over HTTPS, and the ready-made configurations of public resolvers.
- The second cryptographic backend (`rust_crypto`): `aws-lc-rs` is the only one, and no feature is left.
- The generation of keys, which the server does elsewhere.
- The lookup of the text `exp=` names in SPF, and the explanation in its output: it cost time after a failure, at a nameserver of the sender's choice, and nobody reads it. The vectors that read a macro in that text read it in an `exists` instead.
- The benches, the examples and the fuzz targets, and the helpers nothing used any more. The fuzz targets of Tabellarius are in `fuzz/` of the workspace.

### What we changed

- `src/dns/resolver.rs`, written for the fork: the trait `Resolver` takes the place of the backends. An answer says until when it may be kept, or that nobody but the resolver keeps it.
- `MessageAuthenticator::new` takes the resolver, the time and the `Limits`. The verifiers read no clock: a message is judged at the time the caller says.
- SPF: a lookup past the number that may find nothing gives `permerror` (RFC 7208, section 4.6.4). Upstream counts none.
- SPF: a name that cannot exist gives `permerror`. Upstream gives `temperror`, and the local part of a sender can make such a name through a macro: whoever forges a sender would have DMARC put off.
- SPF: two records at one name give `permerror` (RFC 7208, section 4.5). Upstream takes the first one that reads.
- SPF: the time limit of the whole evaluation is left to the caller.
- DMARC: a name of the tree walk that has no answer does not end it. The result is a `temperror`, as upstream has it and RFC 9989 asks, and `DmarcOutput::policy_of_others` says what the records of the other names ask for unless the author domain itself passed. Upstream says nothing of them, so that a subdomain whose nameserver is dead gets past the `sp=reject` of its organization. `record_names` gives the names of the walk.
- `Limits::signed_header_bytes`: past that many bytes of the header, a signature or an ARC chain is not checked, which is a `temperror`.
- `MessageStream::max_dkim_signatures` and `MessageStream::whole_body`. The second has a signature with `l=` checked against the whole body: one that leaves a part out fails. The body is hashed once for each kind of hash, and not once for each length a stranger wrote.
- DKIM: a field with blanks before its colon is one of those a signature names (RFC 6376, section 3.4.2, deletes them). Upstream takes it for absent, so a second `From` written so passes beside one that is signed. `dkim::verify::is_name_of` says which field a name is that of.
- DKIM: a form feed in a header is not whitespace (RFC 6376, section 2.8). Upstream drops it, and refuses what others signed.
- `DomainKey::verify_bytes`: whether the record of a key verifies a signature of any text.
- `DomainKey::allows_sha256` and `DomainKey::allows_email`: what the tags `h=` and `s=` of the record of a key let it be used for. The parser notes a tag that names nothing it knows, which upstream takes for a tag that is not there. The verifiers of messages look at neither, as upstream.
- `src/utf8.rs` without `unsafe`, and the size of an RSA key read without the `unstable` feature of `aws-lc-rs`.
- The name of the crate in the examples of its documentation, and the resolver of its tests.
- `resources/spf/basic.yml` has addresses for the names of the test that counts lookups, which found nothing before. `resources/spf/void.yml` is ours, as are `tests/`: the vectors of RFC 9989 of spike S6, the resolver and the streams.

## What the caller must know

- `Answer::Unavailable` is for an answer that was not had, or that cannot be believed. It gives `temperror`, never `pass`.
- `verify_dmarc` gives an empty result when there is no record, and says nothing of alignment then.
- `verify_dkim` and `verify_arc` ask for one key after the other. A caller that is short of time asks for all of them before.
- What a verifier does with the headers grows with the number of headers times the number of names a signature has in `h=`: bound both before.
- A signature that asks for reports (`r=y`) has the verifier ask for `_report._domainkey` of its domain once it failed.

## Going back to a release

The fork goes when a release of `mail-auth` has the two commits above and a constructor that takes a resolver of the caller, with a limit on the lookups of SPF that find nothing. `dns` then implements the trait of the release, `crates/spam` uses the release by its name, and the tests of `tests/` move to `crates/dns` and `crates/spam`, whose tests tell whether the other changes are still missed.
