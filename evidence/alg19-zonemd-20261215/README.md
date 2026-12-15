# ZONEMD SHA-384 and SHA-512 on public test zones — 2026-12-15

All 25 public `sk8scott.love` zones publish RFC 8976 SIMPLE ZONEMD with
SHA-384 (1) and SHA-512 (2), signed by the zone ZSK(s); DNSSEC algorithms
and DS records unchanged.

- Valid zones re-signed with `-z simple:sha384 -z simple:sha512`,
  `ldns-verify-zone -ZZ`, Assay and `assay/verify-zonemd.py --require-all`.
- `rollover19` final S5 re-signed at serial `2026121505` with K2 `22027`
  and Z1 `33421`; DS2 unchanged; K1 retained.
- Live serials: `quanta-classic` `2026121505`, `quantum-jewels`
  `2026121505`, `nineteen` `2026121507`, `eighteen` `2026121504`,
  `3teen-9teen` `2026121503`.
- All 19 static fixtures regenerated with both ZONEMD records and unchanged
  keys/DS values: `evidence/alg19-public-fixtures-zonemd-20261215/`.
- `assay/verify-zonemd.py` checked against RFC 8976 Appendix A.1–A.3.
- Live checks: every zone has two ZONEMD RRs; patched Unbound returns `ad`
  for ZONEMD on all ten valid zones.

Files: `zonemd-checks.txt`, `zonemd-verify.txt`, `ldns-verify.txt`,
`rfc8976-examples.txt`, signer/rollover/fixture outputs, signed/unsigned
snapshots, `README.md`, `SHA256SUMS`.
