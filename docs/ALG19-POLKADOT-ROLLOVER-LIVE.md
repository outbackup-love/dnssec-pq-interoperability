# Algorithm 19 live `.polkadot` rollover drill — 2026-12-15

Lab-only drill of `rollover19.polkadot.` through Namingo EPP, parent writer,
curated `.polkadot` parent BIND auth, R710 stock NSD and patched Unbound.
No public Kenzie/Porkbun changes; existing `probe`, `alg18` and `nineteen`
parent records preserved.

## Result

- Command: `python3 valkyrie/alg19-rollover/run_live_polkadot.py
  --resume-existing`
- **8 stages, 0 failed; `canary_complete_cycle: true`.**
- Stages: `s0-baseline`, `s1-prepublish-k2`, `s2-double-ds`,
  `s3-activate-k2`, `s4-remove-ds1`, `s5-retire-k1`, `s6-rollback-s4`,
  `s7-restore-s5`.
- TTL 30 s, waits 35 s (`ttl + 5`) as time-compressed lab timings; plan
  runbook uses 300 s TTL / 330 s waits.
- Each stage: fresh and warm Unbound `NOERROR` + `ad` for
  `www.rollover19.polkadot A`, DNSKEY and DS; DNSKEY/DS/A signer tags match;
  services active; parent SOA serial matches; existing parent records
  preserved; MTL full-signature success logged with no failures/bogus lines;
  `alg18.polkadot` and `probe.polkadot` still `ad` through Onesies BIND
  validator `:5354`.
- Final kept state: child DNSKEY tags `27477 (Z1), 53130 (K2)`; parent DS
  `53130`; K1 tag `59830` absent from final DNSKEY and retained in
  `valkyrie/credentials/alg19-rollover-lab/k1.pem`.
- Rollback: `s6-rollback-s4` re-signed with retained K1+K2 at parent DS2 and
  validated `ad`; `s7-restore-s5` restored final K2-only state and validated
  `ad`. Key hashes before/after match.
- Backups remain at `/home/onesies/pre-rollover19-20261215/`; pre-rollover
  parent backup has no `rollover19` records. Temporary remote key staging
  directories were removed; original parent keys remain in
  `/home/onesies/polkadot/parent-keys/`.

Evidence: `evidence/alg19-polkadot-rollover-20261215/` (`README.md`,
`report.json`, per-stage zones, monitoring, queries, logs).

## Cached-Unbound recovery

Resolved the earlier bogus-cache observation with
`valkyrie/alg19-rollover/probe_cached_recovery.py`; evidence in
`evidence/alg19-cached-unbound-recovery-20261215/`.

- `val-bogus-ttl` controls bogus RRset/message TTL; Unbound key cache bad
  entries use hardcoded `BOGUS_KEY_TTL` 60 s (`src/validator/validator.h:67`).
- Probe result: 9/9 checks; wrong DS -> warm validators `SERVFAIL`; corrected
  DS -> fresh validator `ad`, warm validators remain `SERVFAIL`; untouched
  warm validator recovers after 65.437 s; immediate `flush_zone
  rollover19.polkadot.` recovers `ad`; `flush_bogus` recovers after the
  cached wrong DS RRset TTL expires (5 s + 2 s), while immediate `flush_bogus`
  can remain bogus from the cached DS.
- Rollover rule: pre-publish DS2 and double-sign to avoid bogus transitions;
  if bogus occurs, allow >60 s natural recovery or use `flush_zone` locally.

## Notes

- First run stopped at S0 after EPP create and parent update because
  `query_all()` queried bare `www`/`dnskey`/`ds` at the root. Fixed query
  path and resumed existing DS1 state via `--resume-existing`; preflight
  validated backups and DB state before continuing.
- Public `rollover19.sk8scott.love` baseline S0 and cycle S1–S5 were completed
  after this lab drill; see `records/ALG19-ROLLOVER19-PUBLIC.md` and
  `evidence/alg19-rollover19-cycle-20261215/`.
