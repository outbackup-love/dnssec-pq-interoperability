# Algorithm 18/19 baseline zones — 2026-12-15

Added two public valid baselines:

| Zone | Keys | DS at Porkbun |
|---|---|---|
| `eighteen.sk8scott.love` | 18 KSK 8449, ZSK 31530 | `8449 18 2 463b86af9ba968e2ef0a0e2c36013dcf7c4a422257fc68955893c1770344b444` |
| `3teen-9teen.sk8scott.love` | 13 KSK 22257/ZSK 61585; 19 KSK 64905/ZSK 38278 | `22257 13 2 e787cba5a4ef8a8913e4631fe27b97c0eebb3e58494cf556be22291044b00994`; `64905 19 2 4a2ecaaeef62c6bf2623aadc4e16fb4202e7c038bb019ab14a1ddab262c99534` |

- `verify-baseline.txt` — Assay PASS for both zones.
- `dns-public.txt` — `eighteen` `ad` at Cloudflare/lab host Unbound, no `ad`
  at Google/Quad9; `3teen-9teen` `ad` via algorithm 13 and lab host Unbound.
- `SHA256SUMS` covers zone files and evidence.
