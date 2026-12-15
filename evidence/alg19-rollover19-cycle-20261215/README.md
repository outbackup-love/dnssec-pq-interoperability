# Public `rollover19.sk8scott.love` KSK rollover S1–S5 — 2026-12-15

Completed the public algorithm-19 KSK rollover cycle from baseline S0 through
S5 with 330 s waits after each stage. No other public zones changed.

## Result

`5/5` stages PASS; `canary_complete_cycle: true`; failures `0`.

| Stage | Child DNSKEY tags | DNSKEY RRSIG tags | Parent DS tags | A RRSIG | Result |
|---|---|---|---|---|---|
| `s1-prepublish-k2` | 12597, 22027, 33421 | 12597 | 12597 | 33421 | PASS |
| `s2-double-ds` | 12597, 22027, 33421 | 12597 | 12597, 22027 | 33421 | PASS |
| `s3-activate-k2` | 12597, 22027, 33421 | 12597, 22027 | 12597, 22027 | 33421 | PASS |
| `s4-remove-ds1` | 12597, 22027, 33421 | 12597, 22027 | 22027 | 33421 | PASS |
| `s5-retire-k1` | 22027, 33421 | 22027 | 22027 | 33421 | PASS |

At every stage: patched Unbound `100.104.97.15:5357` returned `ad` for `www`,
DNSKEY and DS; authoritative parent DS matched the expected DS set;
independent verifier `verify-mtl19.py` returned PASS with all alg-19 RRSIGs
full `0x01`; Cloudflare/Google/Quad9 returned NOERROR without `ad` (alg 19
unsupported). One S5 Quad9 query timed out; fresh final queries and verifier recheck all
PASS (`queries-final.txt`). The first S1 verifier check failed only because
the verifier argument was passed as `tag alg type digest` instead of the
hex digest; rerun with the digest passed. No zone change was needed.

## Final state

- Signed zone serial `2026121504`; DNSKEY tags `22027` (K2 KSK) and `33421`
  (Z1 ZSK); DNSKEY RRSIG by `22027`; `www` A RRSIG by `33421`.
- Porkbun DS2 tag `22027` id `611418125`; DS1 tag `12597` id `611414900`
  deleted; NS id `611414895` kept.
- K1 key (`12597`) retained in `valkyrie/credentials/alg19-public-rollover/`
  and on Kenzie backups for rollback; K2 (`22027`) active KSK.
- Kenzie backups: `/home/kenzie/alg19/backups-20261215-rollover19-cycle/`
  (`s0` baseline plus current signed zone/keys).
- Control `cccp19.sk8scott.love` remains `SERVFAIL` at patched Unbound.

## Files

- `report.json` — per-stage checks, tags, resolver status, Porkbun records.
- `stages/<stage>/` — signed/unsigned zone, queries, verifier output,
  Porkbun snapshots and JSON results.
- `queries-final.txt`, `verifier-final.txt`,
  `rollover19.sk8scott.love.signed`, `rollover19.sk8scott.love.zone`.
- `progress.log` — timestamps and stage waits.
