# ldns-verify-zone ladder-cache four-test reproduction — 2026-12-15

Reproduces the Verisign `mtl-mode-ldns` ladder-cache behaviour on the R710
patched build.

- Binary: `mtl-mode-ldns` commit `29d32aa` (IETF-127-dev) with
  `alg19-ldns-19.patch` (algorithm ID/renaming and full-only signer
  changes only; ladder-cache code unchanged) and patched MTL library
  (`alg19-mtl-cshake.patch`), OpenSSL 3.5.3, liboqs 0.16.0.
- Base zone: `vector.test.alg19.signed` from
  `valkyrie/alg19-independent/vectors/`.
- Script: `valkyrie/alg19-independent/ldns-ladder-cache-tests/run-four-tests.py`.
- Mutation: decode each target RRSIG signature base64, flip the last byte of
  the inner ML-DSA signature, re-encode. The header, auth path, rungs and
  ladder structure stay unchanged; only the signed ladder's underlying
  signature is corrupted.

## Results

| Test | Strict-audit expected | Observed |
|---|---|---|
| `01-valid.zone` | PASS | exit 0, `Zone is verified and complete` |
| `02-corrupt-before-valid.zone` (apex A RRSIG corrupted) | FAIL | exit 0, `Zone is verified and complete`, plus `OQS_SIG_verify - Failed!` line |
| `03-corrupt-after-valid.zone` (`www` A RRSIG corrupted) | FAIL | exit 0, `Zone is verified and complete`, plus `OQS_SIG_verify - Failed!` line |
| `04-empty-cache.zone` (all ZSK RRSIGs corrupted; no valid ZSK ladder cached) | FAIL | exit 35, `Bogus DNSSEC signature`, `There were errors in the zone` |

Both before and after cases report success because the pre-pass in
`examples/ldns-verify-zone.c` caches ladders from valid RRSIGs in the zone
before the verification pass; the corrupted RRSIG then uses the cached
ladder for its SID/leaf rung in `ldns_verify_rrsig_mtl_raw`. The empty-cache
case has no valid ladder for the ZSK SID and fails with exit 35.

`result.json` holds the raw JSON result; `zones/` holds the generated zones.
