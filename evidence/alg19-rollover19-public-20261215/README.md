# Public `rollover19.sk8scott.love` baseline snapshot — 2026-12-15

Baseline S0 capture for the public algorithm-19 rollover zone. Later S1–S5
completion and final state are in
`evidence/alg19-rollover19-cycle-20261215/` and
`docs/ALG19-ROLLOVER19-PUBLIC.md`.

## State at S0 capture

- Child `rollover19.sk8scott.love.` on lab host patched NSD port 53, TTL 300,
  serial `2026121501`; parent `sk8scott.love.` hosted/signed by Porkbun.
- Porkbun NS `ns-mtl.sk8scott.love.` id `611414895`; DS1 `12597 19 2
  67903D5479903F0CA0BA5EC4A610638C1EE5C81F8E687457B9196EC810B2E1CE`
  id `611414900`.
- K1 KSK `12597` published in DNSKEY and DS1; K2 KSK `22027` stored for
  S1/S2; Z1 ZSK `33421` active.
- Patched Unbound returned `ad` for `www`, DNSKEY and DS; public resolvers
  returned insecure NOERROR for the 19-only child; Assay passed.

Files: `queries-authoritative.txt`, `queries-public.txt`, signed/unsigned
zones, `verifier.txt`, Porkbun before/after/create records, `report.json`,
`SHA256SUMS`.
