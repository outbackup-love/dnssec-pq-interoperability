# Algorithm 19 ZSK/KSK rollover — R710 loopback lab — 2026-12-15

Isolated loopback trial, no public or existing zone changes. Parent
`polkadot.` signed algorithm 13; child `rollover19.polkadot.` signed
algorithm 19. Stock NSD 4.10.1 on `127.0.0.1:15620`; patched Unbound
1.21.0 on `127.0.0.1:15621` with `harden-algo-downgrade: yes`,
`val-bogus-ttl: 5` and parent KSK trust anchor. TTL/SOA minimum 5 s.

## Result

**16 stages, 0 failures** (`report.json`).

- ZSK: `z0-baseline`, `z1-prepublish-z2`, `z2-activate-z2`,
  `z2-rollback-z1`, `z3-retire-z1` — all `ad`.
- KSK: `k1-prepublish-k2`, `k2-double-ds`, `k3-activate-k2`,
  `k4-remove-ds1`, `k5-retire-k1` — all `ad`.
- Negative controls: `n1-no-ds` (insecure), `n2-restore-ds2` (`ad`),
  `n3-wrong-ds2` (`SERVFAIL`), `n4-restore-ds2` (`ad`),
  `n5-old-ds-with-k2` (`SERVFAIL`), `n6-final-ds2-k2` (`ad`).
- Negative recovery stages use fresh validators. Cached-validator recovery
  is documented in `evidence/alg19-cached-unbound-recovery-20261215/`.

```sh
python3 mint/rollover/run_lab.py \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir <scratch-dir> \
  --evidence-dir evidence/alg19-rollover-lab-20261215
```

Files: `report.json`, `stages/`, `queries/`, `logs/`, `SHA256SUMS`.
Tools: `mint/rollover/run_lab.py`, `mint/rollover/validate_stages.py`.
