# Cached Unbound bogus recovery probe — 2026-12-15

Resolves the earlier observation from `evidence/alg19-rollover-lab-20261215/`:
a warm patched Unbound validator stayed `SERVFAIL` after a wrong DS was
replaced with the correct DS, while a fresh validator returned `ad`.

Loopback lab on R710 only. No Onesies, Namingo, public, Porkbun or Kenzie
changes.

## Setup

- Parent `polkadot.` signed with test algorithm-13 KSK/ZSK; child
  `rollover19.polkadot.` signed with test algorithm-19 K1/Z1 keys from
  `valkyrie/credentials/alg19-rollover-lab/`.
- Stock NSD 4.10.1 serves both zones on `127.0.0.1:15640`.
- Three warm patched Unbound 1.21.0 instances with
  `harden-algo-downgrade: yes` and `val-bogus-ttl: 8`:
  - `15641` untouched natural-recovery validator;
  - `15643` `flush_bogus` validator;
  - `15644` `flush_zone` validator.
- One fresh patched Unbound instance on `15642`.
- Starting parent publishes a wrong child DS digest; parent is then replaced
  with the correct DS and NSD is restarted. DS TTL is 5 s.

## Result

Command:

```sh
python3 valkyrie/alg19-rollover/probe_cached_recovery.py
```

**All 9 checks PASS.** `report.json` holds the full machine-readable result.

| Observation | Result |
|---|---|
| Wrong DS published | all three warm validators return `SERVFAIL` |
| Correct DS published | authoritative DS matches DS1; fresh validator returns `ad` |
| Warm validators immediately after DS fix | all still `SERVFAIL` |
| `flush_bogus` immediately after DS fix | command OK (`removed 0 rrsets, 1 messages and 1 key entries`) but warm validator still `SERVFAIL` while the wrong DS RRset is cached |
| `flush_zone rollover19.polkadot.` immediately after DS fix | command OK (`removed 5 rrsets, 3 messages and 1 key entries`); warm validator returns `ad` |
| `flush_bogus` after waiting past DS TTL (5 s + 2 s) | command OK (`removed 0 rrsets, 1 messages and 1 key entries`); warm validator returns `ad` |
| Untouched warm validator | recovers without operator action after 65.437 s |

## Root cause

Patched Unbound 1.21.0 carries two independent bogus retention timers:

- `val-bogus-ttl` controls bogus RRset/message TTL (default 60 s; set to 8 s
  for this probe). Documentation: `src/doc/example.conf.in:681`.
- A bad validation key entry uses `BOGUS_KEY_TTL`, hardcoded to 60 s in
  `src/validator/validator.h:67`, and is inserted with that TTL in
  `src/validator/val_utils.c` (`key_entry_create_bad`). This is ordinary
  Unbound behaviour, not an algorithm-19 patch issue.

A warm validator therefore keeps returning `SERVFAIL` from the bad key entry
for roughly a minute after DS correction, even when `val-bogus-ttl` is 8 s.
The cached wrong DS RRset adds a separate TTL delay: `flush_bogus` removes the
bad key entry and bogus message but not the cached DS RRset, so immediate
`flush_bogus` can immediately recreate a bad key entry from the cached wrong
DS. `flush_zone <child>` removes both the cached DS RRset and the bad key
entry.

## Recovery rules recorded for rollover

- Natural recovery after bogus: allow more than 60 s (`BOGUS_KEY_TTL`,
  observed 65.437 s here), not just DS TTL or `val-bogus-ttl`.
- Immediate local recovery on a warm validator: `unbound-control flush_zone
  <child-zone>`; alternatively wait past DS TTL then run `flush_bogus`.
- Rollover design avoids entering bogus state: pre-publish DS2, double-sign
  DNSKEY, then remove DS1; do not rely on remote operator flushing.
- In the live `.polkadot` rollover drill every transition stayed valid; warm
  cached Unbound returned `ad` at all eight stages.

## Files

- `report.json` — checks, timestamps, commands, serial recovery series.
- `queries/probe.txt` — fresh, warm, authoritative, flush and recovery outputs.
- `logs/` — NSD and Unbound logs for wait/flush/zone/fresh instances.
- `stages/` — signed wrong-DS and right-DS parents plus child zone.
- Tooling: `valkyrie/alg19-rollover/probe_cached_recovery.py`.
