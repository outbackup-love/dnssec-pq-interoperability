# Public `rollover19.sk8scott.love` KSK rollover S1–S5 — 2026-12-15

Completed the public algorithm-19 KSK rollover cycle from S0 to S5 with
330 s waits; no other public zones changed. **5/5 stages PASS**;
`canary_complete_cycle: true`; failures 0.

| Stage | Child DNSKEY tags | DNSKEY RRSIG tags | Parent DS tags | A RRSIG | Result |
|---|---|---|---|---|---|
| `s1-prepublish-k2` | 12597, 22027, 33421 | 12597 | 12597 | 33421 | PASS |
| `s2-double-ds` | 12597, 22027, 33421 | 12597 | 12597, 22027 | 33421 | PASS |
| `s3-activate-k2` | 12597, 22027, 33421 | 12597, 22027 | 12597, 22027 | 33421 | PASS |
| `s4-remove-ds1` | 12597, 22027, 33421 | 12597, 22027 | 22027 | 33421 | PASS |
| `s5-retire-k1` | 22027, 33421 | 22027 | 22027 | 33421 | PASS |

Every stage: patched Unbound `<lab-validator>:5357` returned `ad` for `www`,
DNSKEY and DS; parent DS matched; Assay passed with full `0x01` signatures;
Cloudflare/Google/Quad9 returned NOERROR without `ad` (alg 19 unsupported).
Final queries and verifier recheck passed.

## Final state

- Serial `2026121504` at cycle completion; re-signed with ZONEMD at serial
  `2026121505` (K2 `22027`, Z1 `33421`); `www` A RRSIG by `33421`.
- Porkbun DS2 tag `22027` id `611418125`; DS1 tag `12597` id `611414900`
  deleted; NS id `611414895` kept.
- K1 (`12597`) retained outside the public repository for rollback.
- `cccp19.sk8scott.love` remains `SERVFAIL` at patched Unbound.

Files: `report.json`, `stages/`, `queries-final.txt`, `verifier-final.txt`,
`progress.log`, signed/unsigned zones, `SHA256SUMS`.
