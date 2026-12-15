# Public `rollover19.sk8scott.love` KSK rollover

Public algorithm-19 test zone under `sk8scott.love`. Baseline S0 and cycle
S1–S5 completed 2026-12-15 with 330 s waits; 5/5 stages PASS.

## Keys and records

| role | tag | state |
|---|---|---|
| K1 old KSK | `12597` | retired from DNSKEY at S5; retained for rollback |
| K2 current KSK | `22027` | in DNSKEY, signs DNSKEY, DS2 at Porkbun |
| Z1 active ZSK | `33421` | signs zone data |

- DS1: `12597 19 2 67903D5479903F0CA0BA5EC4A610638C1EE5C81F8E687457B9196EC810B2E1CE`
  (Porkbun id `611414900`, deleted at S4).
- DS2: `22027 19 2 64EAF2B29B9AA30058DB3F6614AA009E68C8375E89666115D1390D7626D26487`
  (Porkbun id `611418125`, added at S2).
- NS id `611414895`: `ns-mtl.sk8scott.love.` TTL 300.
- Final signed zone after ZONEMD re-sign: serial `2026121505`, DNSKEY tags
  `22027`/`33421`, ZONEMD SHA-384/SHA-512, DS2 unchanged.

## Cycle

| Stage | DNSKEY tags | DNSKEY RRSIG | Parent DS | Result |
|---|---|---|---|---|
| `s1-prepublish-k2` | 12597, 22027, 33421 | 12597 | 12597 | PASS |
| `s2-double-ds` | 12597, 22027, 33421 | 12597 | 12597, 22027 | PASS |
| `s3-activate-k2` | 12597, 22027, 33421 | 12597, 22027 | 12597, 22027 | PASS |
| `s4-remove-ds1` | 12597, 22027, 33421 | 12597, 22027 | 22027 | PASS |
| `s5-retire-k1` | 22027, 33421 | 22027 | 22027 | PASS |

At every stage patched Unbound returned `ad` for `www`, DNSKEY and DS;
Assay passed with full `0x01` signatures; public resolvers without
algorithm 19 returned NOERROR without `ad`.

## Final verification

- Authoritative Kenzie NSD: DNSKEY tags `22027` and `33421`; DNSKEY RRSIG
  tag `22027`; `www` A RRSIG tag `33421`.
- Patched Unbound `100.104.97.15:5357`: `www`, DNSKEY and DS `NOERROR` with
  `ad`.
- Assay: PASS, 7/7 RRSIGs, DS SHA-256 matches K2 `22027`.
- Cloudflare: NOERROR without `ad`, EDE 1; Google and Quad9: NOERROR
  without `ad`. `cccp19` remains the corrupted control (`SERVFAIL` at
  patched Unbound).

Evidence: `evidence/alg19-rollover19-public-20261215/` (baseline S0) and
`evidence/alg19-rollover19-cycle-20261215/` (S1–S5).
