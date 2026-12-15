# Legacy `cccp` retirement / `cccp19` cutover — 2026-12-15

Retired legacy `cccp.sk8scott.love` and switched the public page and current
records to `cccp19.sk8scott.love`.

## Changes

- Love `/algorithm-apostle`: `cccp` table row and narrative reference changed
  to `cccp19`; deployed with backup `/opt/imprint/apostle.py.bak-20261215j`.
  Live page HTTP 200; old `cccp.sk8scott.love` URL absent; live sha256
  `6bb603405275d05bca07e725fbf277cfcf137a34b6cbdfd9759da4aa9349c5b1`.
- Kenzie `/opt/alg19/bin/sign-zone.sh`: removed legacy `cccp` signing block
  and verifier check; weekly script now handles the five valid keys/zones.
- Kenzie `/opt/alg19/etc/nsd.conf`: removed legacy `cccp` zone stanza;
  `cccp19` fixture stanza remains. Old zone/key files archived under
  `/home/kenzie/alg19/backups-20261215-cccp-retire/zone/` and removed from
  `/opt/alg19/zone/`. Backup of prior config/script in the same backup dir.
- Porkbun deleted legacy `cccp` NS id `611213203` and DS id `611213216`
  (`status: SUCCESS` for both; record count 109 -> 107). `cccp19` NS
  `611350305` and DS `611350313` remain.

## Verification

- `cccp19.sk8scott.love`: authoritative NSD serves the broken zone;
  Cloudflare returns NOERROR without `ad` and EDE 1 (unsupported alg 19);
  patched Unbound returns `SERVFAIL` on the corrupted `www` A RRSIG.
- `cccp.sk8scott.love`: no explicit NS/DS records at Porkbun; after TTL
  propagation 1.1.1.1, 8.8.8.8, 9.9.9.9 and Porkbun authoritative return the
  parent wildcard `CNAME pixie.porkbun.com.`; Kenzie authoritative returns
  REFUSED for the removed zone. See `queries-final.txt`.
- Page live response, Porkbun before/after snapshots, delete responses and
  queries are stored in this directory.

Files: `porkbun-records-before.json`, `porkbun-records-after.json`,
`porkbun-delete-ns.txt`, `porkbun-delete-ds.txt`,
`apostle-page-after.html`, `apostle-repo-sha256.txt`,
`apostle-live-sha256.txt`, `queries-after.txt`, `report.json`.
