# Tests

- `test-service-auth.py` — service-authentication record codec and signed-zone checks. Required: `--work-dir`; optional `--bind-bin` and `--ldns-verify` add independent verifier checks. Base 28 checks; 29 with BIND; 30 with BIND and patched ldns.
- `differential.py` — compares Mint/Assay with Python cryptography, liboqs, BIND 9.21 `dnssec-verify` and patched ldns. Required: `--work-dir`; optional `--bind-bin`, `--liboqs`, `--ldns-verify`, `--report`.

See `../docs/TESTING.md` for commands and expected results.
