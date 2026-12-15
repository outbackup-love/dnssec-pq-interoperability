# Denial-proof verification — 2026-12-16

`assay/verify-mtl19.py` now validates NSEC and NSEC3 chains instead of
reporting `DENIAL NOT_CHECKED`:

- NSEC: circular canonical owner order, next-name pointers, one NSEC per
  owner, type bitmap equals RRset types plus RRSIG, and valid NSEC RRSIGs.
- NSEC3: NSEC3PARAM consistency, name-to-hash coverage (SHA-1 iterations and
  salt), unique hash labels, circular hash order, next-hash pointers, type
  bitmaps and valid NSEC3 RRSIGs.
- Output: `DENIAL PASS`, `DENIAL FAIL` or `DENIAL NOT_CHECKED`; JSON adds
  `denial_ok`. `verify-chain.py` consumes the child `denial_ok` boolean and
  reports structured chain status.

Evidence:
- `samples.txt` — valid NSEC, NSEC3 and wildcard NSEC fixture results.
- `test-verifier.txt` — `PASS 28 checks`, including tampered NSEC next-name
  and NSEC3 next-hash rejection.
- `chain-live.txt` — live chain verifier output with `DENIAL PASS` and JSON
  `denial_ok: true`.
