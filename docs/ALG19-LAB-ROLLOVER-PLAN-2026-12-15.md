# Live `.polkadot` KSK rollover drill

Lab-only drill on `rollover19.polkadot.` through Namingo EPP, the Namingo
parent writer, curated `.polkadot` parent BIND auth, R710 stock NSD and
patched Unbound. No public Kenzie/Porkbun changes; `probe`, `alg18` and
`nineteen` parent records were preserved.

## Result

- **8 stages, 0 failed; `canary_complete_cycle: true`.**
- Stages: `s0-baseline`, `s1-prepublish-k2`, `s2-double-ds`,
  `s3-activate-k2`, `s4-remove-ds1`, `s5-retire-k1`, `s6-rollback-s4`,
  `s7-restore-s5`.
- Lab timings: TTL 30 s, waits 35 s. Each stage checked fresh and warm
  Unbound `NOERROR` + `ad` for `www`, DNSKEY and DS, signer/DS tags,
  parent serial, preserved lab records, full MTL verification logs, and
  `alg18`/`probe` regression.
- Final state: child DNSKEY tags `27477` (Z1) and `53130` (K2); parent DS
  `53130`; K1 `59830` omitted from final DNSKEY and retained for rollback.
  Rollback to S4 and restore to S5 both validated `ad`; key hashes match.

Command: `python3 mint/rollover/run_live_polkadot.py --resume-existing`.

## Cached-Unbound recovery probe

`mint/rollover/probe_cached_recovery.py` isolated the bogus-cache behavior:
Unbound keeps a bad key entry for hardcoded `BOGUS_KEY_TTL` 60 s while
`val-bogus-ttl` controls RRset/message TTL. Probe: 9/9 checks; a warm
validator stayed `SERVFAIL` after DS correction, an untouched validator
recovered after 65.437 s, `flush_zone <child>` recovered immediately, and
`flush_bogus` required the cached wrong DS RRset TTL to expire first.

Evidence: `evidence/alg19-polkadot-rollover-20261215/` and
`evidence/alg19-cached-unbound-recovery-20261215/`. Public
`rollover19.sk8scott.love` cycle: `docs/ALG19-ROLLOVER19-PUBLIC.md`.
