# Public resolver behaviour matrix — snapshot 2026-12-15T01:47Z

Earlier 20-zone, five-resolver snapshot. Current matrix:
`evidence/alg19-resolver-matrix-20261215-refresh/`.

Captured with `mint/resolver-matrix.py` and
`mint/public-matrix-config.json`; read-only `dig +dnssec +tcp` against
authoritative lab host, patched Unbound, Cloudflare, Google and Quad9.

Files: `matrix.md` (table), `matrix.json` (full results), config and
`SHA256SUMS`. This snapshot predates the `cccp` retirement, `cccp19`,
`rollover19`, `nsec3-18/19`, `wildcard18/19` and stock BIND/Unbound rows;
use the refresh directory for current zone state.
