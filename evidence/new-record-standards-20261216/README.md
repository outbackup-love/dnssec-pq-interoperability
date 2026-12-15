# New record standards evidence — 2026-12-16

Checks for the record additions and required standards work:

- RFC 9824 Compact Denial of Existence (`NXNAME` meta-type), NSEC and NSEC3
  compact-response fixtures and Assay compact-denial verification.
- RFC 9859 `DSYNC` and RFC 7477 `CSYNC`.
- Experimental `DELEG` / `DELEGPARAM` (`draft-ietf-deleg-12`, temporary code
  points 61440 and 54).
- RFC 9980 OpenPGP v6/PQC sample public key structure and algorithm-19 signed
  `OPENPGPKEY` fixture.
- Operational records: `LOC`, `APL`, `IPSECKEY`, `HIP`, `DHCID`, `EUI48`,
  `EUI64`, `RESINFO`, `AMTRELAY`.

Commands run from the repository root:

```sh
python3 tests/test-new-records.py --work-dir <work>
python3 tests/test-openpgp-rfc9980.py --work-dir <work>
python3 assay/test-verifier.py --work-dir <work>
python3 tests/test-service-auth.py --work-dir <work>
```

Results:

- `test-new-records.txt`: `PASS 46 checks`
- `test-openpgp-rfc9980.txt`: `PASS 6 checks`
- `test-verifier.txt`: `PASS 35 checks`
- `test-service-auth.txt`: `PASS 28 checks` (base run without BIND/ldns)

`fixture-hashes.txt` records SHA-256 hashes for the committed compact-denial
and RFC 9980 fixtures. `SHA256SUMS` covers the files in this bundle.
