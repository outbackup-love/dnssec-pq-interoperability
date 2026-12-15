# Algorithm-19 test zones evidence — 2026-12-14 (UTC)

Zones on Kenzie (`nineteen.sk8scott.love` naming after the owner decision):

| zone | signing | result |
|---|---|---|
| `quanta-classic.sk8scott.love` | 13+18+19 | `ad` at 1.1.1.1, 8.8.8.8, 9.9.9.9, Cloudflare DoH, Kenzie Unbound |
| `nineteen.sk8scott.love` | 19 only | `ad` at Kenzie Unbound; public resolvers insecure with EDE(1) Unsupported DNSKEY Algorithm |
| `quantum-jewels.sk8scott.love` | 18+19 | `ad` at 1.1.1.1, Cloudflare DoH, Kenzie Unbound; 8.8.8.8/9.9.9.9 insecure; Google DoH no AD |
| `cccp.sk8scott.love` | 19 only, corrupted `www` A RRSIG | SERVFAIL at Kenzie Unbound (MTL full-signature FAILED); public resolvers serve the bad A without validation |

Capture window: 2026-12-14T14:52Z–15:02Z, including Kenzie's scheduled
auto-update reboot at 15:00Z. Public evidence only; no private keys.

## Files

- `zone/` — unsigned and signed zones for all four names.
- `dns-public.txt` — 1.1.1.1, 8.8.8.8, 9.9.9.9 query answers (raw).
- `dns-kenzie.txt` — Kenzie validator `:5357` and authoritative v4/v6 TCP.
- `doh/` — Cloudflare and Google DoH JSON + headers for all four zones.
- `verifier-output.txt` and `verifier-output-kenzie.txt` — independent
  verifier on OpenSSL 3.5 and 4.0.4: PASS for the three valid zones, FAIL for
  `cccp` (`www` A `path=True mldsa=False`).
- `unbound-validation-log.txt` — fresh validation chain on Kenzie, logs
  `MTL signature (19) - Full Signature Verification SUCCESS!` for valid zones
  and `FAILED!` for `cccp`.
- `post-reboot.txt` — checks after the 15:00Z auto-update reboot.
- `runtime-state.txt`, `build-and-patches.txt`, `porkbun-records.json`.
- `nsd.conf`, `unbound.conf`, `alg19-*.service`, `alg19-sign.timer`,
  `sign-zone.sh`, `verify-mtl19.py`.
- `MANIFEST.sha256`.

No OpenTimestamps stamp has been created.
