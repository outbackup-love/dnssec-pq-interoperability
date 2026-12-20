# Public resolver behaviour matrix refresh — 2026-12-15

Captured 2026-12-15T10:12:42Z with `mint/resolver-matrix.py`,
`mint/public-matrix-config.json` and `resolvers.json`. Read-only
`dig +dnssec +tcp` against 25 public zones (10 valid, 15 failure/policy).

Resolvers: authoritative lab host (`148.113.58.240`), patched Unbound
`<lab-validator>:5357`, Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9
`9.9.9.9`, stock BIND 9.21.28 and stock Unbound 1.21.0.

## Summary

- Patched Unbound: `ad` on all 10 valid zones and `SERVFAIL` on all 15
  failure/policy zones.
- Stock BIND 9.21.28: supports algorithms 13 and 18; validates valid 13/18
  paths; no `ad` on 19-only zones; `SERVFAIL` on algorithm 18 faults and
  `upgrade19`.
- Stock Unbound 1.21.0: validates algorithm 13 only; `SERVFAIL` where only
  an invalid or unsupported path exists.
- Cloudflare: validates 13/18; returns NOERROR without `ad` (EDE 1) on
  19-only zones; `SERVFAIL` on invalid supported paths, including
  `upgrade19` and `reverse-pq`.
- Google and Quad9: validate only algorithm 13 paths; NOERROR without `ad`
  on 18/19-only zones; `SERVFAIL` when only a broken 13 path exists.
- Wildcards queried at `anything.<zone>`; expired/future rows at apex.

Files: `matrix.md`, `matrix.json`, `public-matrix-config.json`,
`resolvers.json`, `SHA256SUMS`.
