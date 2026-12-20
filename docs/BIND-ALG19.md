# BIND algorithm 19 (draft 07) implementation and trial

Status: 2026-12-20. Experimental native BIND 9.21.30-dev implementation of
MTL-ML-DSA-44 (algorithm 19) for
`draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07`, published for upstream review.
BIND source work is frozen; this repository records scope, limits and public
evidence. BIND is an upstream implementation, not a patch to the Verisign
stack in `patches/`.

## Upstream review

- Merge request: `https://gitlab.com/isc-projects/bind9/-/merge_requests/1`
- Fork: `https://gitlab.com/outbackup-love/bind9`, branch `alg19-conformance`
- Base: BIND upstream `main` commit
  `9e83bfb09a11aea51eb66212809548f5c0a7fb0d` (BIND 9.21.30-dev)
- Tested tree: `2e83ffde`; submitted signed commit: `50ded4e4` (identical
  tree content, history rewritten for author/committer
  `Scott Milliken <inhuman@outbackup.love>` with DCO `Signed-off-by`)
- Patch: 71 files changed, 10,035 insertions, 56 deletions; SHA-256
  `c64bfa26e125fe4a394340ec973410abdc222cc2abac2750e0208210e17da086`
- Public package:
  `bind-alg19-draft07-public-20261220.tar.gz`, 671,678 bytes, 114 files,
  SHA-256
  `98e187b2b3883da6510b51cbc51d9271f63acc5260c31510a2cf9dfc84aa7eb1`.
  Download: `https://gitlab.com/-/project/90526288/uploads/9aa56edb289e4bccbf50c23f6ddc67c2/bind-alg19-draft07-public-20261220.tar.gz`
  (also linked from MR comment `4530519404`). The package excludes internal
  records, network maps, mail/registry history, credentials and host paths.
  Selected results are mirrored in `evidence/alg19-bind-upstream-20261220/`.

## Implemented scope

- Algorithm-19 key generation and management for BIND `dnssec-keygen` and
  `dnssec-policy`, with 1,312-octet ML-DSA-44 public keys.
- Draft 07 wire format: condensed signature first (Flags `0x0000`), optional
  exact single signed ladder with matching SID, strictly ascending
  non-overlapping rungs, and a 2,420-octet inner ML-DSA-44 signature.
- Single-leaf and multi-leaf `-W batch` signing, `dnssec-signzone -W single`
  and `-W batch`, ordinary AXFR serving and recursive validation.
- Per-validation-operation ladder context keyed by public-key SHA-256
  fingerprint and SID; every authenticated signed tail is retained. Exact
  authenticated tail reuse skips repeated ML-DSA verification; altered tails
  are re-verified and rejected.
- Pre-scan of full signed ladders before per-RRset proof checks, with each new
  ladder verification charged to `max-validations-per-fetch` and failures to
  `max-validation-failures-per-fetch`. Merkle proofs are checked per RRSIG;
  rung proof offsets are relative to `rung_left`, accepting unaligned
  perfect-binary rungs such as `(1,2)`.
- Key-tag collisions try every eligible algorithm-19 key with the matching
  tag rather than stopping at the first failed candidate.
- Condensed RRSIGs are expanded with the authenticated signed ladder before
  cache or response publication, and drafted tests require a cold downstream
  validator to verify the expanded signature.
- Dynamic ladders are supported without a fixed small cap (tests cover 33
  ladders in one zone, a 4,196-byte ladder body with 130 rungs, and
  concurrent 8-thread/40-ladder contexts).
- `fuzz/dns_mtl.c` exercises parser and proof paths; 9,785 libFuzzer
  ASan+UBSan executions reported no findings.
- Compatibility builds: no `HAVE_OPENSSL_MLDSA44`, OpenSSL 3.4.1 without
  ML-DSA keygen, and a runtime provider-unavailable build report clean
  `unsupported algorithm` with ML-DSA tests skipped.

Not implemented or not established: server-side outgoing response
deduplication (draft MAY), deduplicated AXFR/IXFR transfer processing, and
persistent or process-wide ladder storage across signing/validation
operations. The upstream merge request records these limits.

Residual edge case: `dns_validator_expandmessage()` calls
`dns_mtl_ctx_expand_signature()` with a `NULL` key, so expansion can select a
retained ladder by SID alone and return the first match when a SID is reused.
Verification and Merkle proof checks remain key-bound; deliberate SID reuse
can cause a downstream validation failure without accepting forged data.
This is documented for upstream discussion.

## Local verification

Recorded against base `9e83bfb0` on 2026-12-19; local execution results, not
ISC CI:

| Check | Result |
|---|---|
| GCC 16.2.1 / OpenSSL 3.5.3 Meson suite | 124/124 passed |
| System tests (`mldsa`, `mtlmldsa`, `mtlprovider`) | 53/53 passed: 10 existing `mldsa`, 41 new `mtlmldsa`, 2 new `mtlprovider` |
| Clang 23.1.6 ASan+UBSan Meson suite | 124/124 passed |
| Clang 23.1.6 ASan+UBSan system tests | 53/53 passed |
| No-`HAVE_OPENSSL_MLDSA44` Meson suite | 124/124 passed; ML-DSA tests skip cleanly |
| OpenSSL 3.4.1 and runtime provider-unavailable builds | compile clean; keygen reports `unsupported algorithm`; ML-DSA tests skip cleanly |
| MTL parser/proof fuzz | 9,785 libFuzzer+ASan+UBSan executions, no findings; corpus replay passed |
| Lint, `reuse lint`, docs/man builds | clean |
| External interoperability | BIND single/batch pass the draft 07 verifier; Mint draft 07 multi-leaf dedup zone passes BIND `dnssec-verify`; Mint draft 05 rejected as expected |

The GitLab.com fork pipeline is skipped because the upstream CI include
`isc-projects/bind9-qa` is not present on GitLab.com; the local results above
are the recorded evidence. `gitlab.isc.org` requires a separate ISC account
and ISC permission to fork/MR; that access step remains with the owner.

## Cross-implementation checks in this repository

- Mint single-leaf and multi-leaf draft 07 zones pass Assay draft 07 and fail
  under draft 05 framing; draft 05 zones fail under draft 07 framing.
- Mint draft 07 multi-leaf and `--mtl-dedup` zones pass the patched BIND
  `dnssec-verify`; the Mint draft 05 control is rejected. Optional test:
  `python3 tests/test-bind-crosscheck.py --bind-bin <patched-bind-build> --work-dir ./work/bind-crosscheck`.
- `tests/test-mldsa44.py` covers cSHAKE128 boundary vectors, canonical rung
  decomposition, unaligned rungs, 4,196-byte ladders, duplicate-SID ladder
  retention, exact-tail reuse, cross-key isolation, condensed expansion and
  malformed framing.
- A crafted deduplicated response with the condensed RRSIG before the ladder
  carrier validates with AD on the fixed BIND build; the pre-fix build
  returned SERVFAIL.
- Algorithm 18/19 toolkit measurements (signing, verification, signature
  payload, ZONEMD, peak RSS, measured counters, repeated sweeps and a C
  cSHAKE128 diagnostic) are recorded in `docs/MTL-MEASUREMENTS.md`. Native
  patched BIND `dnssec-verify` timings on the same zone template are recorded
  there and in `evidence/alg18-19-bind-verify-20261220/`: at 256 RRsets the
  medians are 0.2016 s (alg 18), 0.2484 s (algorithm 19 full) and 0.1564 s
  (algorithm 19 dedup), and the dedup zone is accepted as `MTLMLDSA44`.
  Live DNS wire observations from the public algorithm 18 and 19 zones are in
  `evidence/alg18-19-live-wire-20261220/`.

## Live public trial zone

`9teen-bind.outbackup.love` is the public trial zone for the native BIND
algorithm-19 implementation. Current serial `2026122004` is Mint-signed with algorithms 13 and 19
draft 07, multi-leaf node sets, separate ZONEMD node sets, dual SHA-384 and
SHA-512 ZONEMD, SIP NAPTR/SRV discovery and the `seal` proof TXT. Apex and
`www` redirect with HTTP 308 to the public research page.

- DNSKEYs: alg 13 KSK `35700`, ZSK `55357`; alg 19 KSK `53237`, ZSK `62978`.
- Parent DS: algorithm 13 KSK `35700 13 2 CE65C6F7D3A26291A4232351DAF0827E4C044280B36D80C98F8A6B367A1F7D5E` only. The parent API refused DS19 (`Invalid field: Algorithm`), so the public chain validates through algorithm 13 while algorithm 19 signatures travel in the validated zone.
- 35 algorithm-13 and 35 algorithm-19 RRSIGs; Assay authenticated profiles pass with DS13 and DS19; `ZonedUp --require-all` validates both ZONEMD hashes; patched BIND `dnssec-verify` reports `ECDSAP256SHA256` and `MTLMLDSA44` fully signed; `named-checkzone` loads serial `2026122004 (DNSSEC signed)`.
- Public resolvers return AD for serial `2026122004` through the algorithm-13 chain; public captures also cover the earlier BIND-signed serial `2026122002` build.

Evidence: `evidence/alg19-bind-live-20261220/` (public zone snapshot, DS,
Assay, ZonedUp, BIND verify/checkzone and sanitized propagation summary).
Earlier BIND-signed trial history is in the public package and MR description.
