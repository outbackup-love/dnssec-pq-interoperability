# `ldns-verify-zone` ladder-cache four-test reproduction — 2026-12-15

Reproduces the patched `mtl-mode-ldns` commit `29d32aa` behavior on R710
with `patches/alg19-ldns-19.patch` and `patches/alg19-mtl-cshake.patch`.

- Base zone: `mint/vectors/vector.test.alg19.signed`.
- Script: `mint/ldns-ladder-cache-tests/run-four-tests.py`.
- Mutation flips a byte in the inner ML-DSA signature of selected RRSIGs.

| Test | Expected | Observed |
|---|---|---|
| `01-valid.zone` | PASS | exit 0, verified |
| `02-corrupt-before-valid.zone` | FAIL | exit 0, verified + `OQS_SIG_verify - Failed!` |
| `03-corrupt-after-valid.zone` | FAIL | exit 0, verified + `OQS_SIG_verify - Failed!` |
| `04-empty-cache.zone` | FAIL | exit 35, bogus signature |

Cause: pre-pass caches ladders from valid RRSIGs before verification; the
corrupted RRSIG reuses the cached ladder for the same SID/leaf rung span.
Assay and patched Unbound reject these mutations. `result.json` and
`zones/` hold raw data.
