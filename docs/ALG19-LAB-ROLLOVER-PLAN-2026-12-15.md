# Lab-first algorithm 19 KSK rollover — plan — 2026-12-15

Status: **live `.polkadot` lab drill complete 2026-12-15; 8 stages, 0 failed;
canary complete cycle PASS.** Evidence:
`evidence/alg19-polkadot-rollover-20261215/`. Cached-Unbound recovery:
`evidence/alg19-cached-unbound-recovery-20261215/`. Drill record:
`records/ALG19-POLKADOT-ROLLOVER-LIVE.md`. No public Kenzie/Porkbun changes.

## 1. Research summary — current test bed

| Component | Current state (read-only check 2026-12-15) |
|---|---|
| Registry | Namingo 1.0.40 on Onesies, algorithm-19 patch installed; `.polkadot` lab TLD, registrar `polkadot-reg`; domains `probe.polkadot`, `alg18.polkadot`, `nineteen.polkadot`; three `secdns` rows |
| Parent zone | `.polkadot` signed by BIND 9.21.28 KSK 44276 (algorithm 13); served by `alg18-auth.service` at `127.0.0.1:5355` from `/home/onesies/alg18/polkadot.signed` |
| Parent writer | `automation/write-zone.php` reads `secdns`, writes `/var/lib/bind/polkadot.zone`; writer output uses `$TTL 3600` and includes extra glue/out-of-zone/temporary records |
| Active parent copy | `/home/onesies/alg18/polkadot.zone` is curated: existing `nineteen` DS has TTL 300; temporary/glue records removed before signing |
| Existing validators | BIND 9.21 validator `alg18-validator` on Onesies `:5354` (algorithm 13/18 only); patched Unbound 1.21.0 on R710 has handled `.polkadot` private validation in the earlier trial |
| Child serving | Stock NSD 4.10.1 built on R710 (`stock-nsd/install`); BIND 9.21.28 on Onesies also loads independent-signer algorithm-19 signed zones (`named-checkzone` OK) but cannot validate algorithm 19 |
| Independent signer | `valkyrie/alg19-independent/sign-mtl19.py`; now supports extra KSK DNSKEYs, multiple DNSKEY signers (`--extra-ksk ALG:PATH[:sign]`) and DS records in input zones |
| Public Kenzie zones | Out of scope; untouched by this plan |

Two parent-zone details matter for the live drill:

- The active parent zone is a curated copy, not the raw `write-zone.php`
  output. The last raw writer output contained `ns.sk8scott.love` and
  `pqpostie.sk8scott.love` A glue plus a temporary pending-delete domain.
  The live controller must regenerate, diff, strip non-parent/temporary
  records, preserve existing `probe`, `alg18` and `nineteen` records, and
  require an explicit diff review before replacing the active files.
- Parent DS TTL in the active zone is 3600 by default; the existing
  `nineteen` records were given TTL 300. For the rollover drill set explicit
  TTL 300 on both `rollover19` DS records in the curated parent copy; the raw
  writer output does not carry that override.

## 2. Local rehearsal already completed

Path: `valkyrie/alg19-independent/rollover-lab/`.

Generator `gen-rollover-stages.py` builds six stages for
`rollover19.polkadot.` plus a locally signed algorithm-13 `polkadot.` parent
using the independent signer. Validator `validate-rollover-stages.py` starts
stock NSD 4.10.1 and patched Unbound 1.21.0 per stage with trust anchor at
the parent KSK and `harden-algo-downgrade: yes`.

Result 2026-12-15: **6 stages, 0 failed**. Each stage checks `www` `ad`,
DNSKEY `ad`, child DNSKEY tags, DNSKEY RRSIG signer tags and parent DS tags.

| Stage | Child DNSKEY tags | DNSKEY RRSIG by | Parent DS tags |
|---|---|---|---|
| `s0-baseline` | K1, Z | K1 | DS1 |
| `s1-prepublish-k2` | K1, K2, Z | K1 | DS1 |
| `s2-double-ds` | K1, K2, Z | K1 | DS1, DS2 |
| `s3-activate-k2` | K1, K2, Z | K1, K2 | DS1, DS2 |
| `s4-remove-ds1` | K1, K2, Z | K1, K2 | DS2 |
| `s5-retire-k1` | K2, Z | K2 | DS2 |

This rehearses the signing/DS state logic on loopback. It does not exercise
Namingo EPP, parent BIND reloads, SSH tunnel, or cache timers; those are the
live drill steps below.

## 3. Proposed live lab-first topology

Private lab only. No public name, no Porkbun/registry change, no Kenzie
change.

- **Child:** `rollover19.polkadot.`; keys K1 (old KSK), K2 (new KSK), Z (one
  ZSK), all algorithm 19 ML-DSA-44.
- **Registry / parent:** Namingo on Onesies holds `rollover19.polkadot` and
  its DS rows; EPP `secDNS:add` / `secDNS:rem` changes the `secdns` table;
  the Namingo parent writer + curated copy + BIND signing produces the
  signed parent; `alg18-auth.service` serves it on `127.0.0.1:5355`.
- **Child authoritative:** stock NSD on R710 loopback port `15356`, serving
  the stage `rollover19.polkadot.signed` file. No restart of Kenzie public
  services; no change to Onesies BIND child zone list.
- **Validating resolver:** patched Unbound on R710 with trust anchor
  `polkadot.` parent KSK, `forward-zone "polkadot."` to SSH tunnel
  `127.0.0.1:15355` -> Onesies `127.0.0.1:5355`, and `forward-zone
  "rollover19.polkadot."` to local `127.0.0.1:15356`.
- **Offline checks:** `verify-mtl19.py` on each stage child zone (note: its
  summary currently prints one DS per algorithm; extend it to print each
  KSK DS before the live drill); `named-checkzone` on parent/child; Namingo
  DB row checks; parent DS/DNSKEY queries.
- **Existing lab regression:** `alg18.polkadot` and `probe.polkadot` remain
  `ad` through BIND validator `:5354`; existing public Kenzie zones are not
  queried or changed.

## 4. Stage runbook (when approved to start)

Each stage: record timestamp/UTC, commands, resolver output and logs into a
new evidence directory. Backups are taken before S0 and retained through the
drill.

### Preflight (approval still needed before this begins)

1. Owner approval to start live lab changes. No public announcements.
2. Backups: Namingo database dump, `/var/lib/bind/polkadot.zone`,
   `/home/onesies/alg18/polkadot.zone`, `polkadot.signed`,
   `named-test.conf`, service states, R710 existing scratch rollover configs;
   record current `secdns` rows and DS digests.
3. Verify parent key path `/home/onesies/polkadot/parent-keys/` (KSK 44276)
   and current signing command; confirm reload method for `alg18-auth`
   causes no lasting disruption.
4. Generate K1/K2/Z algorithm-19 keys with OpenSSL ML-DSA-44; store private
   keys in Forgejo `valkyrie/credentials/` per owner rule; keep copies on
   R710/Onesies test paths. Record public key tags and DS digests in the
   evidence directory. Test-only, no public use.
5. Prepare the live controller commands (EPP add/rem, parent write/normalize,
   parent sign/install/reload, child NSD reload, validator queries) with a
   dry-run/review output; confirm no changes to `alg18`/`probe`/`nineteen`.
6. Confirm R710 patched Unbound and stock NSD binaries, tunnel to Onesies
   `:5355`, and trust-anchor configuration from the stopped phase-2 trial.
   Do not start public resolver changes.

### S0 — Baseline

- Namingo EPP: create `rollover19.polkadot` as `polkadot-reg` with embedded
  DS1 (or create then `secDNS:add` DS1). Confirm `secdns` row and `domain.info`.
- Run Namingo parent writer; curate active parent zone; add `rollover19` NS
  (and DS1 with explicit TTL 300); sign parent with BIND KSK 44276; compare
  old/new parent diff (only `rollover19` additions and SOA serial change);
  install and reload `alg18-auth`.
- Sign child with K1 + Z (independent signer); install on R710 NSD; start
  patched Unbound R710 tunnel/config; validate `www.rollover19.polkadot A`
  returns `ad` and `MTL signature (19) - Full Signature Verification SUCCESS`.
- Capture parent DS/DNSKEY, child DNSKEY/RRSIG, `verify-mtl19.py`, Namingo
  row, and regression checks for `alg18.polkadot`/`probe.polkadot`.

### S1 — Pre-publish K2

- Re-sign child with K1 signing DNSKEY, DNSKEY includes K1, K2, Z; parent
  and DS unchanged (DS1 only).
- Wait child DNSKEY TTL 300 s plus margin. Validate `ad`; confirm K2 present
  in DNSKEY but no RRSIG by K2. Rollback: re-sign S0.

### S2 — Publish DS2

- Namingo EPP: `secDNS:add` DS2 for K2 (exact key tag/digest); confirm
  `secdns` has DS1 and DS2; regenerate/curate/sign/reload parent (explicit
  TTL 300 on both DS).
- Child unchanged from S1. Wait DS TTL 300 s plus margin; query parent DS
  from authoritative; validate child `ad`, both DS present. Rollback:
  `secDNS:rem` exact DS2, rebuild/reload parent, verify.

### S3 — Activate K2 (double-sign DNSKEY)

- Re-sign child with K1 and K2 both signing DNSKEY (DNSKEY still K1, K2, Z);
  parent DS1 + DS2 unchanged.
- Validate `ad`; DNSKEY has two RRSIGs (tags K1 and K2); check both paths
  independently if possible. Rollback: re-sign S2 (K1 only), keep both DS,
  verify.

### S4 — Remove DS1

- Namingo EPP: `secDNS:rem` exact DS1 tuple; parent now DS2 only; regenerate/
  curate/sign/reload; child remains K1+K2 signed (both DNSKEY signatures).
- Wait DS TTL 300 s plus margin; query parent DS (`DS2 only`); validate child
  `ad`; exercise a warm-cache validator (do not flush) and a fresh validator;
  confirm no regression. Rollback: re-add DS1 through EPP and parent reload,
  child still has K1 signing until later.

### S5 — Retire K1

- Remove K1 from DNSKEY; sign DNSKEY with K2 only; DNSKEY tags K2, Z; DS2
  only; parent unchanged.
- Wait child TTL/cache floor; validate `ad`; confirm K1 tag absent; final
  snapshot. Rollback: restore previous child signed zone with K1+K2 (K1 key
  retained until drill declared complete), restore DS1 only if needed.

### Timings and checks

- Child record TTL 300 s; parent rollover DS TTL set 300 s; RRSIG validity
  30 days, explicit inception/expiration.
- Required waits after DS changes: at least 330 s before the next DS change
  (TTL 300 plus 30 s margin); repeat with warm cache and fresh resolver.
- At every stage check: Namingo `secdns` rows; parent writer diff; parent
  signed `DS` query; child `www`/`DNSKEY` `ad`; child key tags; RRSIG signer
  tags; independent verifier; existing `alg18`/`probe` tests; no public
  Kenzie change.
- Parent recovery: keep backups of parent zone/signed files and old
  `named-test.conf`; restoring files and reloading returns previous state.
- Child recovery: stage directories are explicit files in
  `rollover-lab/stages/`; install previous stage file and reload local NSD.
- Registry cleanup decision after drill: keep final `rollover19.polkadot`
  lab state or delete through EPP; no public cleanup action.

## 5. Decisions needed before start

- Approve live `.polkadot` drill and start window (roughly 20-30 minutes of
  stage waits plus setup/monitoring).
- Parent DS TTL 300 override in curated active parent zone (recommended;
  writer default is 3600).
- Child authoritative host: R710 stock NSD on loopback (recommended) or
  Onesies BIND child entry.
- Whether to keep final `rollover19.polkadot` state after evidence capture.
- Done 2026-12-15: `verify-mtl19.py` multi-KSK summary, `--require-algorithms`,
  `--at-time`, `--require-dnskey-signers`, strict MTL path bounds, strict
  chain DNSKEY signer check and `-O` refusal in `verify-vectors.py`; evidence
  in `evidence/verifier-fixes-20261215/`. Live drill completed; see section 7.

## 6. Evidence from this planning pass

- Local staged fixture and report:
  `valkyrie/alg19-independent/rollover-lab/` (6/6 stages `PASS`).
- Signer support: `--extra-ksk ALG:PATH[:sign]`, DS input zones.
- Existing public evidence repository not updated with rollover-lab yet;
  Forgejo secure store holds the plan and fixtures.

## 7. Live `.polkadot` drill result — 2026-12-15

Completed on Onesies/Namingo with R710 NSD/Unbound. This run used TTL 30 s
and 35 s waits (time compression versus the 300/330 s runbook), added
`--resume-existing` after a controller query-path bug at S0, added per-stage
monitoring, rollback to S4 using retained K1, restore to S5, and old-key
retention checks. 8/8 stages `PASS`; `canary_complete_cycle: true`.

Observed stages: `s0-baseline` through `s5-retire-k1`, `s6-rollback-s4`,
`s7-restore-s5`. Final kept state: `rollover19.polkadot` DS2 tag `53130`,
child DNSKEY tags `27477, 53130`, K1 retained in credentials and omitted from
final DNSKEY. Backups remain at `/home/onesies/pre-rollover19-20261215/`.
The separate cached-bogus probe recorded `BOGUS_KEY_TTL` 60 s (hardcoded) and
`flush_zone` as immediate local recovery. Full details:
`records/ALG19-POLKADOT-ROLLOVER-LIVE.md`.

Public `rollover19.sk8scott.love` baseline S0 and cycle S1–S5 completed on
2026-12-15 (see `records/ALG19-ROLLOVER19-PUBLIC.md` and
`evidence/alg19-rollover19-cycle-20261215/`).
