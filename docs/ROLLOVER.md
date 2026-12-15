# Rollover

The repository provides rollover fixture generation, a local multi-stage controller, live/lab controllers and a cached-validator recovery probe.

## Tools

| Path | Purpose |
|---|---|
| `mint/rollover-lab/` | Six-stage KSK rollover fixture generator and validator (`s0-baseline` through `s5-retire-k1`) using stock NSD and patched Unbound. |
| `mint/rollover/run_lab.py` | 16-stage ZSK/KSK loopback trial with negative controls and rollback. |
| `mint/rollover/validate_stages.py` | Shared stage validator checking resolver answers, tags, parent serial and logs. |
| `mint/rollover/run_live_polkadot.py` | Namingo/Onesies + R710 live lab drill with rollback and old-key retention. |
| `mint/rollover/run_public_rollover19.py` | Public Kenzie/Porkbun rollover controller. |
| `mint/rollover/probe_cached_recovery.py` | Cached bogus-validator recovery probe. |
| `mint/sign-mtl19.py` | `--extra-ksk ALG:PATH[:sign]`, `--extra-zsk ALG:PATH` and input DS/CDS/CDNSKEY support. |

## Stage model

| Phase | KSK / ZSK state |
|---|---|
| ZSK pre-publish → activate → retire | New ZSK appears in DNSKEY, signs zone data, old ZSK is removed. |
| KSK pre-publish → double-DS → activate → remove old DS → retire old KSK | New KSK appears in DNSKEY, parent publishes both DS records, DNSKEY is signed by both KSKs, old DS is removed, old KSK is removed from DNSKEY while retaining the private key for rollback. |
| Negative controls | Missing DS, wrong DS, old DS with new KSK, rollback and restore. |

Each valid stage checks `www`, DNSKEY and DS answers with fresh and warm validator state, checks DNSKEY/RRSIG tag relationships, parent serial and preserved sibling records.

## Cached validator behavior

Patched Unbound keeps a bad-key entry for hardcoded `BOGUS_KEY_TTL` 60 s while `val-bogus-ttl` controls RRset/message TTL. The recovery probe checks:

- a warm validator remains `SERVFAIL` after DS correction until the bogus key entry expires;
- natural recovery takes past 65 s;
- `unbound-control flush_zone <child>` recovers immediately;
- `flush_bogus` requires the cached wrong DS RRset TTL to expire.

Recovery rule: pre-publish/double-sign avoids bogus transitions; for immediate local recovery use `unbound-control flush_zone <child>`.

## Public rollover zone

`rollover19.sk8scott.love` is a held-out algorithm-19 KSK rollover zone under `sk8scott.love`.

| Role | Tag | State |
|---|---:|---|
| K1 old KSK | `12597` | Retained for rollback; absent from final DNSKEY. |
| K2 active KSK | `22027` | Signs DNSKEY; parent DS2. |
| Z1 active ZSK | `33421` | Signs zone data. |

- Parent DS2: `22027 19 2 64EAF2B29B9AA30058DB3F6614AA009E68C8375E89666115D1390D7626D26487`.
- Final zone: DNSKEY tags `22027`/`33421`, ZONEMD SHA-384 and SHA-512, serial `2026121505`, NS `ns-mtl.sk8scott.love.` TTL 300.
- `run_public_rollover19.py --wait` runs S1 pre-publish K2, S2 double-DS, S3 activate K2, S4 remove DS1, S5 retire K1 with Porkbun DS edits, Kenzie signing, resolver checks and evidence capture.

Evidence bundles: `evidence/alg19-rollover-lab-20261215/`, `evidence/alg19-polkadot-rollover-20261215/`, `evidence/alg19-cached-unbound-recovery-20261215/`, `evidence/alg19-rollover19-public-20261215/`, `evidence/alg19-rollover19-cycle-20261215/`.
