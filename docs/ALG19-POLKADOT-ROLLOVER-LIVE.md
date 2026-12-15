# Algorithm 19 live `.polkadot` rollover

Lab-only drill of `rollover19.polkadot.` through Namingo EPP, parent writer,
curated `.polkadot` parent BIND auth, stock NSD child auth and patched
Unbound on R710. No public Kenzie/Porkbun changes.

## Result

- 8 stages, 0 failed (`canary_complete_cycle: true`): S0 baseline,
  S1 pre-publish K2, S2 double DS, S3 activate K2, S4 remove DS1,
  S5 retire K1, S6 rollback to S4, S7 restore S5.
- TTL 30 s, waits 35 s. Every stage validated `www`, DNSKEY and DS with
  fresh and warm Unbound (`NOERROR` + `ad`), checked tags, parent serial,
  preserved `probe`/`alg18`/`nineteen` records and MTL verification logs.
- Final state: DNSKEY tags `27477` (Z1) and `53130` (K2); parent DS `53130`;
  K1 `59830` retained for rollback and absent from final DNSKEY. Rollback
  and restore passed with key hashes unchanged.

## Cached-Unbound recovery

`mint/rollover/probe_cached_recovery.py`: 9/9 checks. `BOGUS_KEY_TTL` is
hardcoded 60 s; natural recovery after DS correction took 65.437 s,
`flush_zone rollover19.polkadot.` recovered immediately, and `flush_bogus`
needed the cached wrong DS RRset TTL to expire.

Evidence: `evidence/alg19-polkadot-rollover-20261215/` and
`evidence/alg19-cached-unbound-recovery-20261215/`. Tooling:
`mint/rollover/run_live_polkadot.py`, `mint/rollover/validate_stages.py`.
Public `rollover19`: `docs/ALG19-ROLLOVER19-PUBLIC.md`.
