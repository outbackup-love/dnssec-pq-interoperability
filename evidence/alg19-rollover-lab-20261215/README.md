# Algorithm 19 ZSK/KSK rollover — R710 loopback lab — 2026-12-15

Isolated lab-first trial on R710. No public, Porkbun, Kenzie, Onesies,
Namingo, or existing test-zone changes.

## Topology and tools

- Parent `polkadot.` signed with algorithm 13 KSK/ZSK.
- Child `rollover19.polkadot.` signed with algorithm 19 KSK/ZSK.
- Stock NSD 4.10.1 on loopback (`127.0.0.1:15620`) serves both zones.
- Patched Unbound 1.21.0 on loopback (`127.0.0.1:15621`) validates the chain
  with `harden-algo-downgrade: yes`, `val-bogus-ttl: 5`, and parent KSK as the
  static trust anchor.
- Independent signer used with `--extra-ksk` and the new `--extra-zsk`
  pre-publish option.
- Zone TTL and SOA minimum 5 s; waits are rolled into `run_lab.py`.
- Test keys: `valkyrie/credentials/alg19-rollover-lab/` (no private keys in
  this evidence directory).

## Result

Command:

```sh
NSD=/home/drives/agents/scratch/alg19/stock-nsd/install/sbin/nsd
UB=/home/drives/agents/scratch/alg19/mtl-mode-unbound/src/unbound
python3 valkyrie/alg19-rollover/run_lab.py \
  --nsd "$NSD" --unbound "$UB" \
  --work-dir /home/drives/agents/scratch/alg19/rollover-live-run \
  --evidence-dir evidence/alg19-rollover-lab-20261215
```

**16 stages, 0 failures.** `report.json` holds the full machine-readable
result.

### ZSK pre-publish and rollback

| Stage | DNSKEY tags | A RRSIG signer | Parent DS | Result |
|---|---|---|---|---|
| `z0-baseline` | 27477 (Z1), 59830 (K1) | 27477 | 59830 | `ad` |
| `z1-prepublish-z2` | 20825 (Z2), 27477, 59830 | 27477 | 59830 | `ad` |
| `z2-activate-z2` | 20825, 27477, 59830 | 20825 | 59830 | `ad` |
| `z2-rollback-z1` | 20825, 27477, 59830 | 27477 | 59830 | `ad` |
| `z3-retire-z1` | 20825, 59830 | 20825 | 59830 | `ad` |

### KSK pre-publish, double-DS and retirement

| Stage | DNSKEY tags | DNSKEY RRSIG tags | Parent DS | Result |
|---|---|---|---|---|
| `k1-prepublish-k2` | 20825, 53130 (K2), 59830 | 59830 | 59830 | `ad` |
| `k2-double-ds` | 20825, 53130, 59830 | 59830 | 53130, 59830 | `ad` |
| `k3-activate-k2` | 20825, 53130, 59830 | 53130, 59830 | 53130, 59830 | `ad` |
| `k4-remove-ds1` | 20825, 53130, 59830 | 53130, 59830 | 53130 | `ad` |
| `k5-retire-k1` | 20825, 53130 | 53130 | 53130 | `ad` |

### Negative controls

Checked with fresh validators per stage (the cached validator stayed on the
positive transition sequence):

| Stage | Condition | Result |
|---|---|---|
| `n1-no-ds` | parent has no DS for child | insecure `NOERROR`, no `ad` |
| `n2-restore-ds2` | DS2 restored | `ad` |
| `n3-wrong-ds2` | wrong DS2 digest | `SERVFAIL` bogus |
| `n4-restore-ds2` | DS2 restored | `ad` |
| `n5-old-ds-with-k2` | child has K2 only, parent has old DS1 | `SERVFAIL` bogus |
| `n6-final-ds2-k2` | child K2/Z2 with DS2 | `ad` |

Observation from a separate probe: the running cached Unbound retained
`SERVFAIL` after the DS was corrected from wrong to right beyond the 7 s
window used here, while a fresh validator returned `ad`; the negative
recovery stages therefore use fresh validators. Resolved 2026-12-15 in
`evidence/alg19-cached-unbound-recovery-20261215/`: `BOGUS_KEY_TTL` is
hardcoded 60 s; natural recovery took 65.437 s, `flush_zone` recovered
immediately, and `flush_bogus` required the cached wrong DS RRset to expire
first.

## Files

- `report.json` — stage results, expected/actual tags, statuses, manifest.
- `stages/<stage>/` — child/parent signed zones, DS files and fresh Unbound
  logs.
- `queries/<stage>.txt` — authoritative/cached/fresh query outputs.
- `logs/cached-unbound.log` — validation log, including MTL signature success
  lines on positive stages.
- Tooling: `valkyrie/alg19-rollover/run_lab.py`,
  `valkyrie/alg19-rollover/validate_stages.py`.
