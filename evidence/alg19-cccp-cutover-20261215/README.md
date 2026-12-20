# Legacy `cccp` retirement and `cccp19` cutover — 2026-12-15

Legacy `cccp.sk8scott.love` was retired and the public page and records
switched to `cccp19.sk8scott.love`.

- Removed legacy `cccp` Porkbun NS `611213203` and DS `611213216`; kept
  `cccp19` NS `611350305` and DS `611350313`.
- Removed legacy `cccp` signing/zone entry from lab host; `cccp19` remains
  the 19-only corrupted `www` A RRSIG control.
- Page and records now reference `cccp19`; old URL is absent.
- After TTL propagation legacy `cccp` returns the Porkbun wildcard from
  public resolvers and REFUSED from lab host; `cccp19` gives `SERVFAIL` at
  patched Unbound.

Captured files: before/after Porkbun records, delete responses, page
snapshot, queries, hashes and `report.json`.
