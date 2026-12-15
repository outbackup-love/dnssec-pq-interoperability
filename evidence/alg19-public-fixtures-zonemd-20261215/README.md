# Public algorithm 18/19 fixtures with ZONEMD — 2026-12-15

Regenerated all 19 public `sk8scott.love` failure/policy and feature fixtures
with the independent Mint signer (`valkyrie/alg19-independent/sign-mtl19.py`)
using the same keys, base time `20261215013315`, expiration `20270114013315`
and DS values as before. Each signed zone now carries RFC 8976 SIMPLE ZONEMD
records for SHA-384 (hash 1) and SHA-512 (hash 2), signed by the zone ZSK(s).

Mutation faults `bad-www-a` and `omit-www-a` moved into the signer so the
ZONEMD digest is calculated after the intended fault is applied. Mutations
`bad-key` and `omit-key` corrupt/omit DNSKEY RRSIG as before; `bad-ds` DS
files carry the wrong digest in the published set and keep the correct DS in
`manifest.json`; `expired-a` / `future-a` remain relative to `base_time`.

Files: `unsigned/`, `signed/`, `ds/`, `manifest.json` (with
`"zonemd": ["sha384", "sha512"]`), `porkbun-records.tsv`.
Live deployment: `/opt/alg19/zone/fixtures/`, NSD restarted; previous signed
fixtures backed up under `/home/kenzie/alg19/backups-20261215-zonemd/fixtures/`.
