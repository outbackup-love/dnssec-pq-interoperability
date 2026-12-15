# Algorithms 7, 10, 14, 15 and 16 — 2026-12-16

Mint and Assay add five algorithms, leaving 17 and 23 on the agreed target
roadmap:

- algorithm 7 — RSA/SHA-1 with NSEC3 (`RSASHA1-NSEC3-SHA1`), test-only
  signing; RFC 9904 Use Sign is MUST NOT;
- algorithm 10 — RSA/SHA-512 (RFC 5702);
- algorithm 14 — ECDSA P-384/SHA-384 (RFC 6605);
- algorithm 15 — Ed25519 (RFC 8080);
- algorithm 16 — Ed448 (RFC 8080).

Current support is 7, 8, 10, 13, 14, 15, 16, 18 and 19.

## Changes

- `mint/sign-mtl19.py`: RSA SHA-1/SHA-256/SHA-512; ECDSA P-256/P-384; Ed25519
  and Ed448 via OpenSSL `pkeyutl -rawin`; fixed test keys in
  `mint/test_ec_keys.py`.
- `assay/verify-mtl19.py`: independent verification dispatch for all nine
  algorithms; `--json` result object; `--require-dnskey-signers` help text
  states the ALL policy (every listed key must sign DNSKEY).
- `assay/verify-chain.py`: algorithm support extended; DS matching requires
  the DNSKEY Zone Key flag and not SEP; consumes the child verifier's JSON
  result instead of text matching; `--json` chain result.
- `assay/verify-zonemd.py`: apex is taken from the SOA owner, so a trailing
  `$ORIGIN` change does not replace the apex.
- `mint/gen-vectors.py` / `mint/verify-vectors.py`: vectors for 7, 10, 14, 15
  and 16, including RFC 5702 §6.2 (alg 10) and RFC 6605 §6.2 (alg 14)
  examples.
- `mint/gen-test-zones.py` / `mint/fixtures/`: 90 symmetric fixture scenarios
  (10 for each of 7/8/10/13/14/15/16/18/19), 0 failed checks with patched
  NSD 4.10.1 and Unbound 1.21.0.
- CI verifies all vector files, deterministic regeneration for 7/10/15/16,
  per-algorithm Assay checks with `--json`, and a mixed nine-algorithm zone.

## Evidence

- `vectors.txt` — vector verification counts (7:34, 8:39, 10:37, 13:35,
  14:35, 15:38, 16:38, 19:87).
- `fixtures.txt` — 90 scenarios, 0 failed checks.
- `test-verifier.txt` — Assay regression checks `PASS 23 checks`.
- `mint/fixtures/validation-report.json` — per-scenario results.
