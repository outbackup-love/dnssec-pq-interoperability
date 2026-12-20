# Algorithm-19 test-zone snapshot — 2026-12-14

Initial public test-zone snapshot on lab host. Current zone inventory and
state are in `docs/ALG19-TEST-ZONES.md`.

| Zone | Signing | Result |
|---|---|---|
| `quanta-classic.sk8scott.love` | 13+18+19 | `ad` at public resolvers and lab host Unbound |
| `nineteen.sk8scott.love` | 19 | `ad` at lab host Unbound; public resolvers insecure/EDE 1 |
| `quantum-jewels.sk8scott.love` | 18+19 | `ad` at Cloudflare/lab host Unbound; Google/Quad9 insecure |
| `cccp.sk8scott.love` | 19, corrupted `www` A RRSIG | `SERVFAIL` at lab host Unbound; retired 2026-12-15 |

Files: `zone/`, `dns-public.txt`, `dns-lab.txt`, `doh/`,
`verifier-output*.txt`, `unbound-validation-log.txt`, `post-reboot.txt`,
runtime/build records, configs and `MANIFEST.sha256`. Legacy `cccp` was
retired; see `evidence/alg19-cccp-cutover-20261215/`.
