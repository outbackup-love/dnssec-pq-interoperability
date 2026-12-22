# Release history

Version, tag and GitHub Release conventions are in `docs/RELEASING.md`.

## Current release

### 0.4.7

- Added algorithm 5 (RSA/SHA-1) test-only signing and verification across Mint, Assay, Chain-ganger and Operator-Report, with independent `alg5` vectors and regression coverage.
- Added `GoJoe`, a draft-jabley-regext-allowable-dnssec-parameters-03 policy helper: IANA XML allowlist generation, algorithm/digest decisions, RFC 4034 Appendix A PRIVATEOID/PRIVATEDNS prefix validation, and allowed DS digests 2/4/5/6. Private algorithms 253/254 are policy/codec support only, not signing implementations.
- Added `Mint --ds-digest` for explicit DS digest types 1/2/4/5/6 (GoJoe allowlist 2/4/5/6), `fixtures/gojoe/` IANA XML snapshots, and `tests/test-gojoe.py` (92 checks).
- Added algorithm 5 vectors (`alg5-vectors.json`, `vector.test.alg5.signed`, `.ds`) and updated CI, README and tool/algorithm documentation.

### 0.4.6

- Public-zone documentation corrections: exact signer provenance (Mint static fixtures and postquantum children; `ldns-signzone` baseline suites; Porkbun-signed parents), current delegation and secondary nameservers, live observation dates for compact-denial resolver behaviour, archived-versus-live postquantum serial mapping, and resolver-matrix snapshot/version/composition caveats.
- `docs/TEST-ZONES.md` scopes ZONEMD, clarifies the `smtp` MX owner, records `9teen-bind.outbackup.love` primary/secondary and `seal` TXT details, and adds evidence links.
- `CLAIMS.md` and four evidence READMEs point to current documentation paths for zone and compact-denial scope.
- No code, tool, patch, fixture or live zone changes.

### 0.4.5

- README rewritten around the independent Python toolkit: Mint, Assay, Chain-ganger, ZonedUp, Zone-Codecs and Operator-Report; algorithms 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23; no Verisign MTL, ldns, NSD or Unbound code in the core Python tools.
- Public zone estate documented with live proof: 25 `sk8scott.love` zones, 12 `postquantum.love` children, `9teen-bind.outbackup.love`, live application and compact-denial checks, resolver matrix and interoperability evidence.
- Draft 07 / algorithm 19 material presented as independent Mint/Assay/Chain-ganger work, with optional lab-stack patches moved to a short section pointing to `docs/PATCHES.md`.
- `tests/test-draft07-server.py` expands from 12 to 18 checks: evicted-condensed, no-ladder substitution, cached-candidate inspection, multi-signer CNAME stage pre-scan, suspended validation and cold DNSKEY validation budget, in addition to the existing framing, malformed-input, reuse and eviction checks.
- Long version-by-version history moved out of `README.md` into this file.

## Previous releases

| Version | Date | Summary |
|---|---|---|
| 0.4.6 | 2026-12-22 | Public-zone documentation corrections, signer provenance and evidence path fixes; no code or fixture changes. |
| 0.4.5 | 2026-12-21 | Independent toolkit scope, public zone estate and live proof in README; version history moved to `docs/RELEASES.md`; optional lab-stack patches reduced to a short pointer; 18-check draft 07 server harness; live matrix fixture updated to `thirteen` in place of retired `rollover19`. |
| 0.4.4 | 2026-12-21 | MTL 1.3.3 and Unbound 1.26.3 (`c2ba247`) base upgrade; in-tree cSHAKE128/256, four lazy atomic prefix states and counters in MTL; query-local ladder pre-authentication, cache-eviction independence, condensed-before-carrier verification, downstream cached-ladder append with full-signature fallback, removal of destructive cache compaction, SID-filtered bounded pre-scan and `mtl.*` counters in the optional Unbound patches; 12-check draft 07 server run and 88-check draft 05 operational suite. |
| 0.4.3 | 2026-12-21 | Patched-stack validator audit: strict MTL parser/proof bounds and relative-offset rung proofs; strict draft 05 and draft 07 Unbound framing, key/signer/tail-bound ladder cache retaining every authenticated tail, all-candidate condensed verification, cached-candidate proof failure bogus, bounded response handling and ladder restarts; 9-check draft 07 server run and 88-check draft 05 operational suite. |
| 0.4.2 | 2026-12-21 | Lossless native/generic name handling for additional name-bearing types, shared Zone-Codecs tokenizer and name encoding in ZonedUp and other tools, escaped-name ZONEMD fix, TLSA/SMIMEA unsupported-parameter error class; Assay parsing caches and fast paths; optional native prefix-cached cSHAKE128 backend with `--hash-backend python\|native\|auto`. |
| 0.4.1 | 2026-12-20 | Generic DNSKEY/CDNSKEY/NSEC/NSEC3/NSEC3PARAM/RRSIG decoding from wire for semantic checks; generic SOA/ZONEMD/RRSIG decoding where required; RFC 4034/6840 canonical name folding for listed generic types; SSHFP/TLSA/SMIMEA length checks; thread-safe prefix-cached C cSHAKE128 diagnostic v2; 111-check generic-record suite. |
| 0.4.0 | 2026-12-20 | Measurement and instrumentation release: optional `mtl_counters.py` counters and timers; `tools/measure-mtl.py` warm-up, repeated shuffled rounds, 512-RRset runs and summary statistics; cSHAKE128 C diagnostic proof; patched BIND `dnssec-verify` timings and live DNS wire observations. |
| 0.3.25 | 2026-12-20 | Type predicates for type names, zone RR types and bitmap members; exclusion of query/pseudo-RR and reserved codes from zone records and bitmaps; native-structure validation of known-type RFC 3597 generic wire; canonical escaped-name DS hashing. |
| 0.3.24 | 2026-12-20 | Condensed proof computed once per signature; concurrent-safe per-call ML-DSA workspaces; shared `dsdigest.py` types 1/2/4/5/6 and exact-key matching; Assay `--ds-file`; Operator-Report exact key identity and `--expect-resolver`; RFC 3597 opaque records across tools; algorithm 18/19 measurements. |
| 0.3.23 | 2026-12-20 | Draft 07 BIND-parity verification: relative-offset rung proofs, strict ascending rungs, per-SID/key exact-tail cache retaining every authenticated ladder, key-bound expansion, order-independent verification, duplicate-RR canonicalization, 1312-byte ML-DSA-44 DNSKEY checks, draft 07 ZONEMD node-set metadata, any-DS-signer binding; `tests/test-mldsa44.py`, optional BIND cross-check and `9teen-bind.outbackup.love` trial. |
| 0.3.22 | 2026-12-18 | Operator-Report v0.3: SMIMEA and RFC 8162 email owner hashing, all-nameserver TLSA/SMIMEA/SSHFP checks, IPv6 resolver endpoints; `tools/dhcid.py` RFC 4701 helper. |
| 0.3.21 | 2026-12-18 | Operator-Report v0.2: full record inventory against every delegated nameserver with served-by/missing-from/unanswered counts, all-nameserver TLSA/SSHFP owner queries and retry on silent queries. |
| 0.3.20 | 2026-12-18 | Release documentation: `docs/RELEASING.md` and alignment of GitHub Release objects for tags `v0.3.3` through `v0.3.19`. |
| 0.3.19 | 2026-12-17 | Assay draft 07 ladder strictness: ordered rung indexes and 2420-octet algorithm-19 inner signature length; nonzero ladder-Flags and reversed rung rejection. |
| 0.3.18 | 2026-12-17 | Draft 07 ldns verification: condensed Flags handling, Flags/SID/rung/single-ladder/inner-length checks, full and dedup fixtures; `tests/test-draft07-ldns.py`. |
| 0.3.17 | 2026-12-17 | Operator-Report v0.1: read-only per-zone JSON and Markdown report reusing Assay, ZonedUp and live DNS checks. |
| 0.3.16 | 2026-12-17 | Draft 07 strict validation: condensed and ladder Flags `0x0000`, SID and rung fields, exact single-ladder length and 2420-byte inner signature; dedup and malformed-signature server controls. |
| 0.3.15 | 2026-12-17 | Assay profile guard: expected DS selects `authenticated`; explicit `crypto`/`complete` with a DS exits 2; wrong DS exits 1. |
| 0.3.14 | 2026-12-17 | `nineteen.postquantum.love` cut over to draft 07 at serial `2026121703` with existing keys and DS; draft 05 snapshot and keys retained for rollback. |
| 0.3.13 | 2026-12-17 | `draft07.postquantum.love` public lab zone, NS-Global delegation, monitor, expiry, serial parity and resolver matrix checks. |
| 0.3.12 | 2026-12-17 | Isolated draft 07 server check: stock NSD serving and draft 07 patched validator returning AD for valid draft 07 and SERVFAIL for the draft 05 control. |
| 0.3.11 | 2026-12-17 | Separate draft 07 copies of the MTL, ldns, NSD, Unbound and OpenDNSSEC patches under `patches/draft07/`. |
| 0.3.10 | 2026-12-17 | Draft 07 condensed signatures and ladder reuse in Assay; `Mint --mtl-dedup`; missing-ladder, trailing-octet and draft 05 rejection tests. |
| 0.3.9 | 2026-12-17 | Separate draft 07 known-answer vectors and signed fixture. |
| 0.3.8 | 2026-12-17 | Chain-ganger `--mtl-draft 05\|07` selector and draft 07 chain round trip. |
| 0.3.7 | 2026-12-17 | Mint and Assay `--mtl-draft 05\|07` selector and draft 07 migration plan. |
| 0.3.6 | 2026-12-17 | Assay verification profiles and DS key binding. |
| 0.3.5 | 2026-12-17 | Multi-label chain traversal and post-quantum intermediates in Chain-ganger. |
| 0.3.4 | 2026-12-17 | Delegation boundaries and glue exclusion in Mint and Assay. |
| 0.3.3 | 2026-12-17 | NSEC3 empty non-terminal handling. |
| 0.3.2 | 2026-12-16 | Algorithm 17 (SM2/SM3, RFC 9563) with `sm2.py` and DS digest type 6. |
| 0.3.1 | 2026-12-16 | Algorithm 23 (GOST R 34.10-2012, RFC 9558) with `gost12.py` and DS digest type 5. |
| 0.3.0 | 2026-12-16 | Flat named tools and refreshed documentation. |
| 0.2.0 | 2026-12-15 | Renamed block utilities to `mint/` and `assay/`. |
| 0.1.0 | 2026-12-15 | Initial public release: BSD-3-Clause licence, upstream notices, CI and timeline. |
