# cSHAKE128 patch review and revision — 2026-12-15

Scope: `patches/alg19-mtl-cshake.patch` against `verisign/MTL` at
`fa19f72c5dc520c9298ab11d584ac9f32d954722` (14 November 2026). The upstream
file `src/mtl_hash.c` notes that SHAKE is used as a placeholder for cSHAKE
because stable OpenSSL did not expose cSHAKE. Draft
`draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` §5.2 specifies cSHAKE128 with the
customization strings `MTLLEAF` and `MTLINT`; this patch implements that
construction.

## Result

- cSHAKE128/256 outputs match independent implementations for the MTL strings,
  the NIST SP 800-185 sample, empty customization (plain SHAKE), long
  customization strings across multiple rate blocks, and inputs at block
  boundaries.
- With the patch applied, the upstream `mtltest` binary built with liboqs
  0.16.0 passes all 91 checks (`MTL Test completed successfully!`). The test
  vectors that had been generated with the SHAKE placeholder were regenerated
  for cSHAKE, and cSHAKE known-answer tests were added.
- The revised patch fixes three issues found in review of the first version:
  1. **Upstream tests failed**: the first patch kept `mtl_hash_shake()` as
     plain SHAKE but redirected `MTL_HASH_SHAKE` tree hashing to cSHAKE, so
     `mtltest_mtl_hash` and `mtltest_mtllib` aborted on hard-coded
     SHAKE-derived vectors. The regenerated vectors are in
     `test/mtltest_test_vectors.h`.
  2. **Unchecked copy of the customization string**: the first version
     `memcpy`'d `custom` into a 200-byte stack buffer before checking its
     length; a 194-byte string overflowed the buffer (ASan), reachable through
     the exported `mtl_hash_cshake()`. The revised version streams the prefix
     into the sponge with no fixed-size prefix buffer.
  3. **SP 800-185 limits**: the first version assumed the `bytepad` prefix fits
     one rate block (rejecting S longer than 161 bytes for cSHAKE128 / 129 for
     cSHAKE256) and did not implement the `N=""`/`S=""` = SHAKE case. The
     revised version pads across as many rate blocks as needed and returns
     SHAKE when `S=""`.

The patch also updates the stale cSHAKE/placeholder comments and adds
documentation for `mtl_hash_cshake()`.

## Verification

Environment: Debian 13, GCC, OpenSSL 3.5.7; `verisign/MTL` `fa19f72`; patch
applies clean with `git apply --check`; liboqs 0.16.0 built for the test suite.

| check | result |
|---|---|
| upstream `mtltest`, unpatched `fa19f72` | passes |
| upstream `mtltest`, patched v2 | 91 checks, all pass |
| primitive differential vs pycryptodome cSHAKE128/256 (`out_len` 16/24/32, `MTLLEAF`/`MTLINT`/`Email Signature`/`X`, lengths 1–1000 incl. 135/136/137, 167/168/169, 271/272/273, 336, 511, 512) | 276 cases, 0 mismatches |
| long customization differential (S lengths 129, 130, 161, 162, 163, 200, 300, 513, 1000; message lengths 1, 16, 136, 168, 200) | 135 cases, 0 mismatches |
| leaf/internal node hashing differential (draft §5.2 layout, `MTLLEAF`/`MTLINT`) | 40 leaf + 20 internal, 0 mismatches |
| NIST SP 800-185 cSHAKE256 sample, X=`00010203`, S=`Email Signature` | `D008828E…EDD1` matches |
| cSHAKE128 NIST sample first 16 bytes | `C1C36925…D82B` matches |
| empty S equals SHAKE128/256 | matches |
| ASan/UBSan on primitive and hash tests, including S length 3000 | clean |

Evidence: `evidence/alg19-cshake-review-20261215/` (`cshake-differential.txt`,
`upstream-mtltest.txt`). The patch SHA-256 is recorded in `SHA256SUMS`.

## Effect on the test zones

The deployed algorithm-19 zones use 16-byte hashes with the fixed 7-byte
customization strings `MTLLEAF`/`MTLINT`. For those inputs the revised patch
produces the same bytes as the first version (and the same as the draft §5.2
construction), so the existing RRSIGs, DNSKEY/DS records and independent
verifier results are unchanged; no re-signing is needed. The review issues
affected the upstream test suite and the generic `mtl_hash_cshake()` API.

## Notes and limits

- `mtl_hash_shake()` remains plain SHAKE128/256, as upstream documented it,
  and its function-level test still checks the SHAKE outputs. Node hashing for
  `MTL_HASH_SHAKE` now calls `mtl_hash_cshake()` with `MTLLEAF`/`MTLINT`.
- Upstream test-vector regeneration used the existing test-only ML-DSA-44 key
  in `test/mtltest_test_vectors.h`; leaf index 13 keeps the `00..0f`
  randomizer the buffer tests assert. Generated signatures are randomised by
  liboqs, so the vector bytes are a fresh valid set rather than a
  deterministic function of a seed.
- No message has been sent to the draft authors about this patch.
