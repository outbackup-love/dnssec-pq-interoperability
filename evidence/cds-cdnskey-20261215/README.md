# CDS/CDNSKEY support in Mint and Assay — 2026-12-15

Public offline evidence for `CDS` (59) and `CDNSKEY` (60) support in the
Mint signer and Assay verifiers. Test-only ML-DSA-44 keys from committed
public seeds; no private keys.

- `test-verifier.txt` — `assay/test-verifier.py` PASS 17 checks, including
  malformed CDS/CDNSKEY rejection, signed round-trip and corrupt-signature
  rejection.
- `cds.test.zone` — unsigned test zone with apex CDS and CDNSKEY.
- `cds-sign-verify.txt` — algorithm-19 signing of the zone (with ZONEMD)
  and Assay verification of every RRSIG and ZONEMD digests.
