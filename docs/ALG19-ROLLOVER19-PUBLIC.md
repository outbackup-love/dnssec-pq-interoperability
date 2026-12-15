# Public `rollover19.sk8scott.love` baseline — 2026-12-15

Created the public algorithm-19 KSK rollover test zone baseline (S0) under
`sk8scott.love`. Stages S1–S5 are not started; baseline is ready for fleet
actions.

## Keys and records

| role | tag | file | state |
|---|---|---|---|
| K1 old KSK | `12597` | `valkyrie/credentials/alg19-public-rollover/Krollover19.sk8scott.love.+019+12597.*` | in DNSKEY; signs DNSKEY; DS1 at Porkbun |
| K2 next KSK | `22027` | `valkyrie/credentials/alg19-public-rollover/Krollover19.sk8scott.love.+019+22027.*` | stored only; pre-publish target S1 |
| Z1 active ZSK | `33421` | `valkyrie/credentials/alg19-public-rollover/Krollover19.sk8scott.love.+019+33421.*` | signs zone data |

- DS1: `12597 19 2 67903D5479903F0CA0BA5EC4A610638C1EE5C81F8E687457B9196EC810B2E1CE`
- DS2 (prepared, not published): `22027 19 2 64EAF2B29B9AA30058DB3F6614AA009E68C8375E89666115D1390D7626D26487`
- Porkbun NS id `611414895`: `ns-mtl.sk8scott.love.` TTL 300
- Porkbun DS1 id `611414900`: TTL 300
- Signed zone SOA serial `2026121501`; signatures valid 2026-12-15 to
  2027-01-12. The zone is held out of weekly `sign-zone.sh` so staged signing
  controls the rollover.
- Backups: `/home/kenzie/alg19/backups-20261215-rollover19/`; Porkbun
  before/after snapshots in `evidence/alg19-rollover19-public-20261215/`.

## Verification

- Authoritative Kenzie NSD (`148.113.58.240`): DNSKEY tags `12597` (KSK) and
  `33421` (ZSK); `www` A signed by alg 19 tag `33421`.
- Patched Unbound `100.104.97.15:5357`: `www`, DNSKEY and DS return `NOERROR`
  with `ad`.
- Independent verifier: `PASS`, 8/8 RRSIGs, DS sha256 matches K1.
- Cloudflare: NOERROR without `ad`, EDE 1 (unsupported alg 19); Google and
  Quad9: NOERROR without `ad`. Expected for a 19-only child.
- `cccp19` remains the corrupted-RRSIG control (`SERVFAIL` at patched
  Unbound). Legacy `cccp` is retired: Porkbun NS `611213203` and DS
  `611213216` deleted, Kenzie zone/sign entries removed; see
  `evidence/alg19-cccp-cutover-20261215/`.

## Fleet staging plan (not started)

1. S1 pre-publish K2: add K2 DNSKEY, sign DNSKEY with K1 only; wait 330 s.
2. S2 add DS2 for tag 22027 at Porkbun; wait 330 s; verify double DS.
3. S3 sign DNSKEY with K1 and K2; verify both DS paths.
4. S4 remove DS1 id 611414900 and wait 330 s; verify DS2 only.
5. S5 remove K1 from DNSKEY, sign with K2; retain K1 keys and DS1 rollback
   material.

Evidence: `evidence/alg19-rollover19-public-20261215/` (`README.md`,
`report.json`, signed/unsigned zone, queries, verifier, Porkbun snapshots).
