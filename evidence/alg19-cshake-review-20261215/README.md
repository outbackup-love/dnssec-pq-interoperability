# cSHAKE review evidence — 2026-12-15

Public evidence for `docs/ALG19-CSHAKE-REVIEW-2026-12-15.md`.

- `cshake-differential.txt` — direct C harness results for
  `mtl_hash_cshake()` and the leaf/internal node hash wrappers against
  pycryptodome cSHAKE128/256.
- `upstream-mtltest.txt` — upstream `mtltest` result with
  `patches/alg19-mtl-cshake.patch` applied (`fa19f72`, liboqs 0.16.0).
- `patch-sha256.txt` — hash of the revised patch.

No private keys or credentials. The test key in
`test/mtltest_test_vectors.h` is the upstream test-only key.
