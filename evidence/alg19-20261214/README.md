# Algorithm-19 public evidence — 2026-12-14 (UTC)

Zone: `nineteen.sk8scott.love` on Kenzie (Mumbai, OVH AP-SOUTH-MUM-1).
Capture window: 2026-12-14T14:30Z–14:33Z.

This directory contains public evidence only. It excludes all private DNSSEC
keys and credentials.

## Files

- `zone/nineteen.sk8scott.love.zone` — unsigned zone.
- `zone/nineteen.sk8scott.love.signed` — live signed zone (13+18+19, serial
  `2026121503`, RRSIG expiry `20270111141924`).
- `dns-queries.txt` — public resolver, parent DS/NS and authoritative IPv4
  TCP queries. The R710 has no IPv6 route; its IPv6 attempt is recorded as
  unreachable, and the working IPv6 query is in `dns-queries-kenzie.txt`.
- `dns-queries-kenzie.txt` — authoritative IPv4/IPv6 TCP and Kenzie validator
  `:5357` queries.
- `doh/` — Cloudflare and Google DNS-over-HTTPS responses with HTTP headers.
- `verifier-output.txt` — independent verifier on R710 (OpenSSL 3.5).
- `verifier-output-kenzie.txt` — independent verifier on Kenzie (OpenSSL
  4.0.4).
- `unbound-validation-log.txt` — fresh validation chain on Kenzie with
  `MTL signature (19) - Full Signature Verification SUCCESS!` and `ad`.
- `runtime-state.txt`, `build-and-patches.txt`, `porkbun-records.json`.
- `nsd.conf`, `unbound.conf`, `alg19-*.service`, `alg19-sign.timer`,
  `sign-zone.sh`, `verify-mtl19.py` — deployed configuration copies.
- `MANIFEST.sha256` — SHA-256 of every file except the manifest itself.

## Quick checks

```sh
sha256sum -c MANIFEST.sha256
grep -E "flags:|RRSIG.*A " dns-queries.txt | head
cat verifier-output-kenzie.txt
cat unbound-validation-log.txt
```

No OpenTimestamps stamp has been created yet.
