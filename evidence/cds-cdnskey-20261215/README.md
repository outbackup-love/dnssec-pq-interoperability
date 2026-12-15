# CDS/CDNSKEY support in Mint and Assay — 2026-12-15

Public offline evidence for `CDS` (type 59) and `CDNSKEY` (type 60) record
support in the Mint signer and Assay verifiers. Test-only ML-DSA-44 keys from
the committed public test seeds; no private keys or credentials are included.

## Files

- `test-verifier.txt` — `assay/test-verifier.py` PASS 17 checks, including
  malformed `CDS`/`CDNSKEY` rejection and a signed `CDS`/`CDNSKEY` round trip
  with corrupted-signature rejection.
- `cds.test.zone` — unsigned test zone with apex `CDS` and `CDNSKEY`.
- `cds-sign-verify.txt` — Mint signs the zone for algorithm 19 (including
  ZONEMD); Assay verifies every RRSIG (including `CDS` and `CDNSKEY`) and
  `verify-zonemd.py --require-all` passes.

The live `nineteen.polkadot` CDS/CDNSKEY lab exercise through Namingo and
patched Unbound is recorded internally in NomCertAlles
`records/ALG19-CDS-CDNSKEY-2026-12-15.md`.
