# Algorithm-19 public test-zone snapshot — 2026-12-14

Initial `nineteen.sk8scott.love` snapshot on Kenzie; public data only.
Current zone inventory and state are in `docs/ALG19-TEST-ZONES.md`.

- `zone/` — unsigned and signed `nineteen.sk8scott.love` (13+18+19,
  serial `2026121503`).
- `dns-queries.txt`, `dns-queries-kenzie.txt` — authoritative and public
  resolver queries, including IPv6 from Kenzie.
- `doh/` — Cloudflare and Google DoH responses with headers.
- `verifier-output.txt`, `verifier-output-kenzie.txt` — Assay results on
  OpenSSL 3.5 and 4.0.4.
- `unbound-validation-log.txt` — fresh patched-Unbound validation chain.
- `runtime-state.txt`, `build-and-patches.txt`, `porkbun-records.json`.
- `nsd.conf`, `unbound.conf`, `alg19-*.service`, `alg19-sign.timer`,
  `sign-zone.sh`, `verify-mtl19.py`.
- `MANIFEST.sha256` — SHA-256 of all files except the manifest.

Verify: `sha256sum -c MANIFEST.sha256`.
