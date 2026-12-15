# Public `rollover19.sk8scott.love` KSK rollover — 2026-12-15

Created the public algorithm-19 KSK rollover test zone under
`sk8scott.love`. Baseline S0 was created and fleet cycle S1–S5 completed on
2026-12-15 with 330 s waits and 5/5 stages PASS (`canary_complete_cycle`).

## Keys and records

| role | tag | file | state |
|---|---|---|---|
| K1 old KSK | `12597` | `valkyrie/credentials/alg19-public-rollover/Krollover19.sk8scott.love.+019+12597.*` | retired from DNSKEY at S5; retained for rollback |
| K2 current KSK | `22027` | `valkyrie/credentials/alg19-public-rollover/Krollover19.sk8scott.love.+019+22027.*` | in DNSKEY; signs DNSKEY; DS2 at Porkbun |
| Z1 active ZSK | `33421` | `valkyrie/credentials/alg19-public-rollover/Krollover19.sk8scott.love.+019+33421.*` | signs zone data |

- DS1: `12597 19 2 67903D5479903F0CA0BA5EC4A610638C1EE5C81F8E687457B9196EC810B2E1CE`
  (Porkbun id `611414900`, deleted at S4).
- DS2: `22027 19 2 64EAF2B29B9AA30058DB3F6614AA009E68C8375E89666115D1390D7626D26487`
  (Porkbun id `611418125`, added at S2).
- Porkbun NS id `611414895`: `ns-mtl.sk8scott.love.` TTL 300.
- Signed zone SOA serial `2026121504` at cycle S5; final RRSIG validity
  2026-12-15 to 2027-01-14. Re-signed after the cycle with RFC 8976 ZONEMD
  SHA-384 and SHA-512 at serial `2026121505` using K2 `22027` and Z1 `33421`
  (DS2 unchanged, K1 retained); see `records/ALG19-ZONEMD-20261215.md`. The zone is held out of weekly `sign-zone.sh` while rollover
  keys are active.
- Backups: `/home/kenzie/alg19/backups-20261215-rollover19/` and
  `/home/kenzie/alg19/backups-20261215-rollover19-cycle/` (`s0` baseline,
  `final` signed zone/keys).

## Completed cycle

| Stage | DNSKEY tags | DNSKEY RRSIG | Parent DS | Result |
|---|---|---|---|---|
| `s1-prepublish-k2` | 12597, 22027, 33421 | 12597 | 12597 | PASS |
| `s2-double-ds` | 12597, 22027, 33421 | 12597 | 12597, 22027 | PASS |
| `s3-activate-k2` | 12597, 22027, 33421 | 12597, 22027 | 12597, 22027 | PASS |
| `s4-remove-ds1` | 12597, 22027, 33421 | 12597, 22027 | 22027 | PASS |
| `s5-retire-k1` | 22027, 33421 | 22027 | 22027 | PASS |

At each stage patched Unbound returned `ad` for `www`, DNSKEY and DS; the
independent verifier passed with all alg-19 RRSIGs full `0x01`; public
resolvers without alg 19 returned NOERROR without `ad`. One S5 Quad9 query
timed out; fresh final queries and verifier recheck all PASS.

## Verification (final S5)

- Authoritative Kenzie NSD (`148.113.58.240`): DNSKEY tags `22027` (K2 KSK)
  and `33421` (Z1 ZSK); DNSKEY RRSIG tag `22027`; `www` A RRSIG tag `33421`.
- Patched Unbound `100.104.97.15:5357`: `www`, DNSKEY and DS return `NOERROR`
  with `ad`.
- Independent verifier: `PASS`, 7/7 RRSIGs, DS sha256 matches K2 `22027`.
- Cloudflare: NOERROR without `ad`, EDE 1 (unsupported alg 19); Google and
  Quad9: NOERROR without `ad`.
- `cccp19` remains the corrupted-RRSIG control (`SERVFAIL` at patched
  Unbound). Legacy `cccp` retired; see
  `evidence/alg19-cccp-cutover-20261215/`.

Evidence: `evidence/alg19-rollover19-public-20261215/` (baseline) and
`evidence/alg19-rollover19-cycle-20261215/` (S1–S5).
