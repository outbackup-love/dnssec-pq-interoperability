# Rollover

The repository provides rollover fixture generation, a local multi-stage controller, live lab controllers and a cached-validator recovery probe.

## Tools

| Path | Purpose |
|---|---|
| `tools/rollover-lab/` | Six-stage KSK rollover fixture generator and validator (`s0-baseline` through `s5-retire-k1`) using stock NSD and patched Unbound. |
| `tools/rollover/run_lab.py` | 16-stage ZSK and KSK loopback trial with negative controls and rollback. |
| `tools/rollover/validate_stages.py` | Shared stage validator checking resolver answers, tags, parent serial and logs. |
| `tools/rollover/run_live_polkadot.py` | Registry EPP and remote lab-host drill with rollback and old-key retention; endpoints and paths come from environment variables. |
| `tools/rollover/run_public_rollover19.py` | Public Porkbun rollover controller with configured remote signer and validator; endpoints and credentials come from environment variables. |
| `tools/rollover/probe_cached_recovery.py` | Cached bogus-validator recovery probe. |
| `Mint` | `--extra-ksk ALG:PATH[:sign]`, `--extra-zsk ALG:PATH` and input DS, CDS and CDNSKEY support. |

## Stage model

| Phase | KSK and ZSK state |
|---|---|
| ZSK pre-publish, activate, retire | New ZSK appears in DNSKEY, signs zone data, then the old ZSK is removed. |
| KSK pre-publish, double-DS, activate, remove old DS, retire old KSK | New KSK appears in DNSKEY, parent publishes both DS records, DNSKEY is signed by both KSKs, old DS is removed, old KSK is removed from DNSKEY while retaining the private key for rollback. |
| Negative controls | Missing DS, wrong DS, old DS with new KSK, rollback and restore. |

Each valid stage checks `www`, DNSKEY and DS answers with fresh and warm validator state, DNSKEY and RRSIG tag relationships, parent serial and preserved sibling records.

## Cached validator behaviour

Patched Unbound keeps a bad-key entry for hardcoded `BOGUS_KEY_TTL` 60 s while `val-bogus-ttl` controls RRset and message TTL. The recovery probe checks:

- a warm validator stays `SERVFAIL` after DS correction until the bogus key entry expires;
- natural recovery passes 65 s;
- `unbound-control flush_zone <child>` recovers immediately;
- `flush_bogus` requires the cached wrong DS RRset TTL to expire.

Recovery rule: pre-publish and double-sign avoid bogus transitions; for immediate local recovery use `unbound-control flush_zone <child>`.

## Public rollover zone

`rollover19.sk8scott.love` was retired on 2026-12-16. Its NS and DS records were removed from the parent and the lab NSD zone was archived. The controllers remain available for lab rehearsals. Retired cycle evidence is under `evidence/alg19-rollover19-public-20261215/` and `evidence/alg19-rollover19-cycle-20261215/`.
