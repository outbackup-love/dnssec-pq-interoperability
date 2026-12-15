# Cached Unbound bogus recovery probe — 2026-12-15

Loopback lab on R710. A warm patched Unbound stayed `SERVFAIL` after a
wrong DS was replaced with the right DS while a fresh validator returned
`ad`.

## Setup

- Parent `polkadot.` signed with test algorithm-13 keys; child
  `rollover19.polkadot.` signed with test algorithm-19 K1/Z1 keys.
- Stock NSD 4.10.1 on `127.0.0.1:15640`.
- Patched Unbound 1.21.0 instances with `harden-algo-downgrade: yes`,
  `val-bogus-ttl: 8`: warm validators on `15641` (natural), `15643`
  (`flush_bogus`), `15644` (`flush_zone`), plus fresh on `15642`.
- Parent starts with a wrong child DS digest (TTL 5 s), then is replaced
  with the correct DS and NSD is restarted.

## Result

All 9 checks PASS (`report.json`):

| Observation | Result |
|---|---|
| Wrong DS | warm validators `SERVFAIL` |
| Correct DS | authoritative DS matches; fresh validator `ad` |
| Warm validators immediately | `SERVFAIL` |
| `flush_bogus` immediately | command OK; still `SERVFAIL` while wrong DS cached |
| `flush_zone rollover19.polkadot.` | recovers `ad` immediately |
| `flush_bogus` after DS TTL | recovers `ad` |
| Untouched warm validator | recovers after 65.437 s |

Cause: `val-bogus-ttl` controls bogus RRset/message TTL; bad key entries
use hardcoded `BOGUS_KEY_TTL` 60 s in Unbound 1.21.0. Recovery rule:
pre-publish DS2 and double-sign to avoid bogus transitions; for local
recovery use `unbound-control flush_zone <child>` or wait past 60 s and DS
TTL before `flush_bogus`.

## Files

- `report.json`, `queries/probe.txt`, `logs/`, `stages/`, `SHA256SUMS`.
- Tool: `mint/rollover/probe_cached_recovery.py`.
