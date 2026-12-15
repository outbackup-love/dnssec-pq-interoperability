# Public `rollover19.sk8scott.love` baseline — 2026-12-15

Created the public algorithm-19 rollover test zone baseline (S0) under
`sk8scott.love`. Public rollout stages S1–S5 are not started; the baseline
is ready for fleet actions.

## Live state

- Child: `rollover19.sk8scott.love.` served by patched NSD 4.10.1 on Kenzie
  port 53; zone TTL 300; SOA serial `2026121501`.
- Parent: `sk8scott.love.` hosted and signed by Porkbun (alg 13).
- Porkbun records created at TTL 300:
  - NS `ns-mtl.sk8scott.love.` id `611414895`
  - DS1 `12597 19 2 67903D5479903F0CA0BA5EC4A610638C1EE5C81F8E687457B9196EC810B2E1CE`
    id `611414900`
- Keys via patched `ldns-keygen` on Kenzie, copied to
  `valkyrie/credentials/alg19-public-rollover/`:
  - K1 old KSK tag `12597` (DS1 published)
  - K2 next KSK tag `22027` (published in DNSKEY? no — stored, not yet in
    DNSKEY or DS; staged for S1/S2)
  - Z1 active ZSK tag `33421`
- Backups: `/home/kenzie/alg19/backups-20261215-rollover19/`; Porkbun
  before/after snapshots in this directory.

## Verification

- Child authoritative at `148.113.58.240`: DNSKEY tags 12597/33421, www A
  signed by alg 19 tag 33421; DS absent from child authority as expected.
- Parent authoritative at Porkbun: NS and DS1 returned with valid alg-13
  RRSIG (TTL 300).
- Patched Unbound `100.104.97.15:5357`: `www.rollover19.sk8scott.love A`,
  DNSKEY and DS return `NOERROR` with `ad`.
- Public resolvers: Cloudflare returns NOERROR without `ad` and EDE 1
  (unsupported alg 19); Google and Quad9 return NOERROR without `ad`. Expected
  for an algorithm-19-only child.
- Independent verifier on Kenzie: `PASS`, 8/8 RRSIGs, DS SHA-256 matches K1.
- `www.cccp19.sk8scott.love` remains `SERVFAIL` at patched Unbound as the
  deliberately broken control; legacy `cccp.sk8scott.love` is retired (see
  `evidence/alg19-cccp-cutover-20261215/`).

Evidence files: `queries-authoritative.txt`, `queries-public.txt`,
`rollover19.sk8scott.love.signed`, `rollover19.sk8scott.love.zone`,
`verifier.txt`, `porkbun-records-before.json`, `porkbun-records-after.json`,
`porkbun-create-ns.txt`, `porkbun-create-ds1.txt`, `report.json`.
