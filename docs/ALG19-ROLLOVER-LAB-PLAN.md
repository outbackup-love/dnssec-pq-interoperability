# Algorithm 19 rollover — lab-first plan — 2026-12-15

Status: **R710 loopback trial 16/16, live `.polkadot` drill 8/8, and public
`rollover19.sk8scott.love` baseline S0 live 2026-12-15.** Public rollover
stages S1–S5 are ready for fleet actions and not started. See
`records/ALG19-POLKADOT-ROLLOVER-LIVE.md` and
`records/ALG19-ROLLOVER19-PUBLIC.md`.

Trial evidence: `evidence/alg19-rollover-lab-20261215/`; tools:
`valkyrie/alg19-rollover/run_lab.py` and
`valkyrie/alg19-rollover/validate_stages.py`.

## Goal

Rehearse algorithm-19 ZSK and KSK rollover in an isolated loopback lab before
considering a public `rollover19.sk8scott.love` zone.

The trial must prove that a live algorithm-19 delegation stays valid through:

1. a pre-publish ZSK rollover;
2. a double-DS KSK rollover;
3. cache/DS propagation waits at each stage;
4. negative controls for removing a key or DS too early.

Ordinary DNSSEC operational practice applies: RFC 6781 rollover timing and
RFC 7583 key-rollover timing. Algorithm 19 adds the MTL key handling and
large DNSKEY/RRSIG payloads; it does not change parent DS matching rules.

## Isolation boundary

Run on R710 loopback in a new scratch directory, for example
`/home/drives/agents/scratch/alg19/rollover-lab/`:

- Stock NSD 4.10.1: `/home/drives/agents/scratch/alg19/stock-nsd/install/sbin/nsd`
- Patched Unbound 1.21.0: `/home/drives/agents/scratch/alg19/mtl-mode-unbound/src/.libs/unbound`
  with its built libraries
- Independent signer: `valkyrie/alg19-independent/sign-mtl19.py`
- No BIND, no Kenzie public services, no Onesies/Namingo, no Porkbun, no
  existing `sk8scott.love` zones, no existing keys.

Use new loopback ports and a new zone namespace, for example
`rollover-lab.alg19.` and child `rollover19.rollover-lab.alg19.`.
Before any run, check the chosen ports are free and keep the services in the
foreground or under the trial's own PID/config directory. Stop and clean only
trial processes and trial files.

## Topology

```
rollover-lab.alg19.              parent, alg 13 KSK/ZSK, signed locally
  rollover19.rollover-lab.alg19. child, alg 19 KSK/ZSK, signed locally
```

- Stock NSD serves both zones on loopback.
- Patched Unbound trusts the parent KSK as a static trust anchor and has
  forward zones for the parent and child; `harden-algo-downgrade: yes`.
- Parent DS RRset for the child is edited only inside the trial parent zone.
- Unbound validates parent (alg 13) -> child DS -> child DNSKEY/RRSIG (19).
- Use trial TTLs (for example 30 s or 60 s) and short signature lifetimes so
  each stage can wait through cache windows. Record every wait and timestamp.
- Keep an unmodified baseline zone file and key directory before stage 1.

Expected secure query:

```sh
dig @127.0.0.1 -p <unbound-port> www.rollover19.rollover-lab.alg19. A \
  +dnssec +tcp
```

Expected: `NOERROR`, `ad`, RRSIG algorithm 19, and Unbound log
`MTL signature (19) - Full Signature Verification SUCCESS!`.

## Build work needed before starting

The existing signer and verifier lab extensions (completed 2026-12-15):

1. **Signer rollover support** — `sign-mtl19.py` currently accepts one key set
   per algorithm and signs every supplied key; it rejects duplicate algorithms.
   Add or wrap support for:
   - publishing extra ZSKs in DNSKEY while signing with a selected active ZSK;
   - multiple KSKs in DNSKEY and DNSKEY signed by both KSKs;
   - selecting which DS records are emitted for the parent;
   - deterministic key generation/state files for each rollover stage.
2. **Verifier multi-KSK support** — `verify-mtl19.py` stores one KSK per
   algorithm in a dict; double-KSK states need both KSK tags and DS checks.
3. **Stage controller** — writes parent/child zone files, updates parent DS,
   reloads NSD, performs waits, queries Unbound, captures logs and hashes, and
   records stage state in a manifest. It must support rollback to the prior
   stage without touching non-trial files.

No change to the public signer contract or public fixtures is implied; keep
these changes under a rollover-lab path until the trial is approved.

## ZSK rollover stages

| Stage | Child DNSKEY | Ordinary RRSIG signer | Parent DS | Expected child validation |
|---|---|---|---|---|
| Z0 | K1, Z1 | Z1 | K1 | `ad` |
| Z1 pre-publish | K1, Z1, Z2 | Z1 | K1 | `ad` |
| Z2 activate | K1, Z1, Z2 | Z2 | K1 | `ad` |
| Z3 retire old | K1, Z2 | Z2 | K1 | `ad` |
| Z4 rotate back (optional) | K1, Z1 | Z1 | K1 | `ad` |

Waits:

- Z1 -> Z2: at least DNSKEY TTL plus propagation margin.
- Z2 -> Z3: wait through the old Z1 signature/cache window; keep Z1 until
  cached old data can no longer be served.
- Capture DNSKEY tags, signing key tags, query results and Unbound logs at
  every stage. Test both a running cached Unbound and a fresh validator query.

## KSK rollover stages

Use the same child zone after ZSK rollover or a fresh baseline; keep one
active ZSK.

| Stage | Child DNSKEY KSKs | DNSKEY RRSIG KSKs | Parent DS | Expected child validation |
|---|---|---|---|---|
| K0 | K1 | K1 | DS1 | `ad` |
| K1 pre-publish | K1, K2 | K1, K2 | DS1 | `ad` |
| K2 double-DS | K1, K2 | K1, K2 | DS1, DS2 | `ad` |
| K3 retire old DS | K1, K2 | K1, K2 | DS2 | `ad` |
| K4 retire old KSK | K2 | K2 | DS2 | `ad` |

Waits:

- K1 -> K2: DNSKEY TTL plus propagation margin.
- K2 -> K3: parent DS TTL plus resolver cache/propagation margin.
- K3 -> K4: wait so old K1 signatures and cached DNSKEY data cannot be used.
- At K2 verify both DS algorithms/tags/digests match the two KSKs and that
  Unbound accepts the DNSKEY RRset signed by both KSKs.
- At every stage capture parent zone serial, DS RRset, DNSKEY tags, query
  result and Unbound log.

## Negative controls and rollback

Run in separate trial states (not on a working baseline):

1. Remove DS1 before DS2 is valid/published -> child becomes bogus; restore
   DS1 and confirm `ad`.
2. Remove old KSK too early while old DS1 is still published -> expected
   bogus; restore K1/DNSKEY state and confirm `ad`.
3. Wrong DS2 digest in parent while DS1 is removed -> expected bogus; restore
   and confirm.
4. Roll back the ZSK activation stage to Z1 -> confirm the parent remains
   unaffected and child returns to `ad`.

Record the exact recovery action and time for each control.

## Evidence layout

Under the trial directory and copied to a new NomCertAlles evidence directory
after a successful run:

- `manifest.json` — stage names, TTLs, key tags, DS values, serials, timestamps,
  hashes, expected/actual statuses;
- parent and child unsigned/signed zones per stage;
- parent DS files per stage;
- `queries/` — authoritative and patched-Unbound `dig` outputs per stage;
- `logs/` — NSD and Unbound logs, including MTL signature result lines;
- `verifier/` — independent verifier outputs for secure stages and expected
  failures for negative controls;
- `README.md` and `SHA256SUMS`.

Private test keys stay in the trial scratch directory (or a dedicated
credentials path only if we later decide to retain them); do not put private
keys in evidence.

## Public rollout only after lab pass

After the lab trial passes and owner approves public changes:

- Create `rollover19.sk8scott.love` as a direct child (NS + DS at Porkbun);
- use the same staged sequence with Porkbun DS edits and TTL waits;
- monitor patched Unbound, independent verifier and public resolver matrix;
- keep rollback DS/key material until the final stage is stable;
- update `records/ALG19-TEST-ZONES.md`, `records/ALG19-FAILURE-ZONES-20261215.md`,
  public matrix and public evidence repository.

No public rollover is authorized by this plan alone. No current working
results are changed while preparing it.

## Open decisions before a run

- Trial namespace/TLD (`rollover-lab.alg19.` candidate).
- TTL and signature lifetime values for fast pass and realistic pass.
- Whether to implement rollover support in `sign-mtl19.py` directly or in a
  separate lab-only wrapper.
- Whether to include a BIND 9.21 algorithm-18 control later (other agent's
  BIND work) beside the independent alg-19 lab.
