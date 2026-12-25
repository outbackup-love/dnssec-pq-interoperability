# Release history

Version, tag and GitHub Release conventions are in `docs/RELEASING.md`.

## Current release

### 0.4.12

- Operator-Report: structured EDE decoding (`ede_detail`: code, EXTRA-TEXT, IANA name, source; registry checked 2026-12-26; pending draft purposes "Signatures Omitted" and "DNSSEC Bogus (Local Policy)" by EXTRA-TEXT with code null) and a per-resolver stream-transport probe (`transport`: UDP 1,232-octet buffer with `+ignore` versus `+tcp`; `--no-transport-probe` skips). Tests: 42 checks.
- Selective RRSIG omission experiment: `tools/selective-rrsig-proxy.py` (UDP omission keeping one Validation-Mandatory algorithm signature from the Reference Algorithm Set; TCP passes every signature; EDE only with explicit `--ede-code`), `tests/test-selective-rrsig.py` (18 checks), `docs/SELECTIVE-RRSIG.md`, loopback evidence in `evidence/selective-rrsig-20261226/`. Not deployed on public authorities.
- Post-quantum transition position: `docs/PQ-TRANSITION.md`; policy-gate table rows for the four draft-jabley drafts; EDE section in `docs/POLICY-GATES.md`.
- Encrypted stream transport: dnsdist 2.1.4 on the public validator forwards to patched Unbound over TCP; DoT on 853 and DoH on 4443 with the existing `kenzie.outbackup.love` Let's Encrypt certificate answer `ad` for the algorithm 19 roots; DoQ not offered (build without QUIC). Evidence: `evidence/stream-transport-20261226/`.
- No live zone, key or resolver validation change; plain TCP/UDP 5357 unchanged.

## Previous releases

| Version | Date | Summary |
|---|---|---|
| 0.4.11 | 2026-12-25 | Draft 07 cutover default in Mint, Assay, Chain-ganger, Operator-Report and `mldsa44.py`; explicit `--mtl-draft 05` for frozen draft 05 assets; CI and wrapper pin updates. |
| 0.4.10 | 2026-12-25 | Ladder Longing Phase 11–13 research record and publication tables; no toolkit behavior or default change. |
| 0.4.9 | 2026-12-24 | GoJoe `signing`, `validation` and `cds` policy profiles; NSEC3, ZONEMD and DNSKEY gates; Mint RFC 9905/9276 legacy locks; PRIVATEOID parser fixes; algorithm 253/254 findings and 153-check GoJoe regression. |
| 0.4.8 | 2026-12-24 | Ladder Longing draft-07 research overlay, fixtures, regression harness and offline CI checks; A5 r2 MTL research core and operation-owned verifier paths; explicit `--no-rss` fallback; Phase 11 Mint planning and native packed rung construction; Phase 13 reference controls and decimal-escape tokenizer; shared-main Assay callable integration. |
| 0.4.7 | 2026-12-23 | Algorithm 5 test-only RSA/SHA-1 signing and verification; `GoJoe` draft-jabley policy helper; RFC 4034 Appendix A private-algorithm 253/254 framing; `Mint --ds-digest` for digest types 1/2/4/5/6; algorithm 5 vectors and CI/documentation updates. |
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
