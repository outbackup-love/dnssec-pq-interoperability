# Live `.polkadot` algorithm-19 KSK rollover drill — 2026-12-15

Live lab-first rollover of `rollover19.polkadot.` through Namingo EPP, the
Namingo parent writer, curated `.polkadot` parent BIND auth, R710 stock NSD
child auth and patched Unbound validators.

Private lab only. No public, Porkbun, Kenzie or public test-zone changes.
Existing `probe.polkadot`, `alg18.polkadot` and `nineteen.polkadot` parent
records were preserved at every stage.

## Continuation note

The first controller run stopped at S0 after creating `rollover19.polkadot`
with DS1 and updating the parent. Cause: `query_all()` passed the output keys
`www`, `dnskey` and `ds` to `dig` instead of the FQDNs, so the queries went to
the DNS root. The controller was fixed and resumed with `--resume-existing`
after validating the pre-rollover backups and that the registry held exactly
DS1. Partial evidence was overwritten by the complete run.

## Topology and test keys

- Child: `rollover19.polkadot.`; K1 tag `59830`, K2 tag `53130`, Z1 tag
  `27477`, all algorithm 19 ML-DSA-44.
- DS1: `59830 19 2 66DFD06D15AC153E16D5FBCE19CFD58010C840B3310B244BC98F4E956C6CCC58`
- DS2: `53130 19 2 C14BAC0221A58F0D1678BC7461FEB8C72A062C8F1F716F52910412AA6067F314`
- Registry/parent: Namingo EPP `polkadot-reg`; `secdns` rows checked each
  stage; `automation/write-zone.php`; curated parent signed with BIND
  9.21.28 KSK `44276`; served by `alg18-auth.service` at `127.0.0.1:5355`.
- Child auth: stock NSD 4.10.1 on R710 `127.0.0.1:15356`.
- Validators: patched Unbound 1.21.0 warm cache on `15357` and fresh
  per-stage instance on `15358`; parent forwarded through SSH tunnel
  `15355 -> Onesies 127.0.0.1:5355`; child forwarded to local NSD.
- TTL is 30 s in both parent delegation and child zone; waits are 35 s
  (`ttl + 5`) instead of the plan's 300/330 s time compression.

## Result

Command:

```sh
python3 valkyrie/alg19-rollover/run_live_polkadot.py --resume-existing
```

**8 stages, 0 failed; `canary_complete_cycle: true`.** `report.json` holds the
full machine-readable result.

| Stage | DNSKEY tags | DNSKEY RRSIG tags | Parent DS tags | Warm/fresh | Result |
|---|---|---|---|---|---|
| `s0-baseline` | 27477, 59830 | 59830 | 59830 | `ad` | PASS |
| `s1-prepublish-k2` | 27477, 53130, 59830 | 59830 | 59830 | `ad` | PASS |
| `s2-double-ds` | 27477, 53130, 59830 | 59830 | 53130, 59830 | `ad` | PASS |
| `s3-activate-k2` | 27477, 53130, 59830 | 53130, 59830 | 53130, 59830 | `ad` | PASS |
| `s4-remove-ds1` | 27477, 53130, 59830 | 53130, 59830 | 53130 | `ad` | PASS |
| `s5-retire-k1` | 27477, 53130 | 53130 | 53130 | `ad` | PASS |
| `s6-rollback-s4` | 27477, 53130, 59830 | 53130, 59830 | 53130 | `ad` | PASS |
| `s7-restore-s5` | 27477, 53130 | 53130 | 53130 | `ad` | PASS |

Each stage checked, for both fresh and warm Unbound:

- `www.rollover19.polkadot A`, `rollover19.polkadot DNSKEY` and
  `rollover19.polkadot DS` return `NOERROR` with `ad`.
- Child DNSKEY tags, DNSKEY RRSIG signer tags, parent DS tags and A RRSIG
  signer tags match the stage expectation.
- `alg18-auth` and `alg18-validator` services are active; parent SOA serial
  matches the expected serial; existing `probe`, `alg18` and `nineteen`
  parent records are unchanged.
- Warm Unbound log contains `MTL signature (19) - Full Signature Verification
  SUCCESS!` and no full-signature failure or bogus line.
- `alg18.polkadot` and `probe.polkadot` return `NOERROR` with `ad` through
  the Onesies BIND validator `:5354`.

## Monitoring, rollback and old-key retention

- Per-stage monitoring is in `stages/<stage>/monitoring.json`: UTC timestamp,
  service states, parent SOA serial, preserved-parent-record check, cached log
  MTL counts, and fresh/cached query timings.
- `s6-rollback-s4` re-signed the child with retained K1+K2 after K1 was
  retired from DNSKEY at S5, with the parent left at DS2 only. Warm and fresh
  validators returned `ad`.
- `s7-restore-s5` restored the final K2-only child; final DNSKEY tags are
  `27477, 53130`, final DS tag is `53130`, and K1 is absent from the final
  DNSKEY.
- K1/K2/Z1 private key files remain in
  `valkyrie/credentials/alg19-rollover-lab/`; SHA-256 hashes before and after
  the run match, and the rollback stage used retained K1.
- Pre-rollover backups remain in `/home/onesies/pre-rollover19-20261215/`
  (`registry.sql`, `polkadot.zone.active`, `polkadot.signed.active`,
  `polkadot.zone.writer`, `named-test.conf`, `validator.conf`); the parent
  zone backup contains no `rollover19` records.
- Temporary remote parent-key staging directories
  `/home/onesies/alg18/rollover-live/` and `rollover-live-test/` were removed
  after the run; original parent keys remain in
  `/home/onesies/polkadot/parent-keys/`.

## Cached-Unbound recovery

The warm validator stayed valid at every live stage. The separate lab probe
`evidence/alg19-cached-unbound-recovery-20261215/` explains the earlier
bogus-recovery observation: `BOGUS_KEY_TTL` is hardcoded 60 s while
`val-bogus-ttl` only covers RRset/message bogus TTL. Recovery is natural after
about 60 s, or immediate with `unbound-control flush_zone
<child-zone>`; `flush_bogus` alone needs the cached wrong DS RRset to expire
first.

## Final lab state

`rollover19.polkadot` is kept in the lab with Namingo DS2 and parent DS2 in
the curated `.polkadot` zone at SOA serial `1797010039`. Existing `probe`,
`alg18` and `nineteen` rows and parent delegations are unchanged. No public
zone was created or changed.

## Files

- `report.json` — stage results, checks, monitoring summary, old-key hashes,
  backup sizes and complete-cycle flag.
- `stages/<stage>/` — signed child and parent zones, DS/DB output, parent
  signed copy, fresh Unbound log, regression output and monitoring snapshot.
- `queries/<stage>.txt` — fresh and warm `dig` outputs.
- `logs/` — NSD, tunnel and warm Unbound logs.
- Tooling: `valkyrie/alg19-rollover/run_live_polkadot.py`,
  `valkyrie/alg19-rollover/validate_stages.py`.
