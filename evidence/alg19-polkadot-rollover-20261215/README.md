# Live `.polkadot` algorithm-19 KSK rollover — 2026-12-15

Live lab rollover of `rollover19.polkadot.` through Namingo EPP, parent
writer, curated `.polkadot` parent BIND auth, stock NSD child auth and
patched Unbound. Private lab only; no public zone changes.

## Result

8 stages, 0 failed (`canary_complete_cycle: true`); `report.json` has the
machine-readable result.

| Stage | DNSKEY tags | DNSKEY RRSIG | Parent DS | Result |
|---|---|---|---|---|
| `s0-baseline` | 27477, 59830 | 59830 | 59830 | PASS |
| `s1-prepublish-k2` | 27477, 53130, 59830 | 59830 | 59830 | PASS |
| `s2-double-ds` | 27477, 53130, 59830 | 59830 | 53130, 59830 | PASS |
| `s3-activate-k2` | 27477, 53130, 59830 | 53130, 59830 | 53130, 59830 | PASS |
| `s4-remove-ds1` | 27477, 53130, 59830 | 53130, 59830 | 53130 | PASS |
| `s5-retire-k1` | 27477, 53130 | 53130 | 53130 | PASS |
| `s6-rollback-s4` | 27477, 53130, 59830 | 53130, 59830 | 53130 | PASS |
| `s7-restore-s5` | 27477, 53130 | 53130 | 53130 | PASS |

Every stage checked fresh and warm Unbound (`NOERROR` + `ad` for `www`,
DNSKEY, DS), tag/signer match, parent serial, preserved `probe`/`alg18`/
`nineteen` records, active services, MTL full-signature success logs and
`alg18`/`probe` regression.

Rollback S6 re-signed with retained K1+K2; S7 restored final K2-only state.
Final child DNSKEY tags `27477` (Z1), `53130` (K2); parent DS `53130`; K1
`59830` retained for rollback and absent from final DNSKEY. Key hashes
matched before/after; parent backups remain outside the repository.

## Files

- `report.json`, `stages/<stage>/`, `queries/<stage>.txt`, `logs/`,
  `SHA256SUMS`.
- Tools: `mint/rollover/run_live_polkadot.py`,
  `mint/rollover/validate_stages.py`.
- Cached validator behavior: `evidence/alg19-cached-unbound-recovery-20261215/`.
