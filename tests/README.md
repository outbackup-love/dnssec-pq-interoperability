# Tests

- `test-service-auth.py` — service-authentication record codec and signed-zone checks. Required: `--work-dir`; optional `--bind-bin` and `--ldns-verify` add independent verifier checks. Base 28 checks; 29 with BIND; 30 with BIND and patched ldns.
- `differential.py` — compares Mint/Assay with Python cryptography, liboqs, BIND 9.21 `dnssec-verify` and patched ldns. Required: `--work-dir`; optional `--bind-bin`, `--liboqs`, `--ldns-verify`, `--report`.
- `test-new-records.py` — 46 checks for LOC, APL, IPSECKEY, HIP, DHCID, CSYNC, DSYNC, DELEG/DELEGPARAM, RESINFO, AMTRELAY, EUI48/EUI64 and RFC 9824 compact denial. Required: `--work-dir`.
- `test-openpgp-rfc9980.py` — 6 checks for the RFC 9980 OpenPGP v6/PQC key packet structure and algorithm-19 signed `OPENPGPKEY` fixture. Required: `--work-dir`.
- `operational-suite.py` — real NSD + validating Unbound suite over the full showme zone: 129 checks with 13+18+19, stock Unbound alg13 path, UDP/TCP and corrupt-RRSIG negative control. Required: `--work-dir`, `--nsd`, `--unbound`; optional `--stock-unbound`.
- `live-application-checks.py` — live public suite-zone application checks (122 checks): DNSSEC-validated records against HTTPS/SMTP/IMAPS services, SSH host keys, S/MIME cert, OpenPGP keys, GnuPG DANE and OpenSSH VerifyHostKeyDNS. Required: `--work-dir`.
- `live-nxname-checks.py` — live RFC 9824 compact-denial checks on `nxname.thirteen.sk8scott.love` through the authoritative responder, patched Unbound and public resolvers. Optional: `--report`.

See `../docs/TESTING.md` for commands and expected results.
