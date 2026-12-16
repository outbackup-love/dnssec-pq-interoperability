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

`rollover19.sk8scott.love` was retired on 2026-12-16; its NS and DS records
were removed from the parent and the Kenzie NSD zone was archived. The
rollover controllers remain available for lab rehearsals, and retired cycle
evidence is under `evidence/alg19-rollover19-public-20261215/` and
`evidence/alg19-rollover19-cycle-20261215/`.
