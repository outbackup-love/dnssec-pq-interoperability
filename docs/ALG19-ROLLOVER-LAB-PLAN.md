# Algorithm 19 rollover — lab-first validation

Lab-first rollover validation for algorithm 19. All runs completed
2026-12-15: loopback trial 16/16, live `.polkadot` drill 8/8, cached
recovery probe 9/9, public `rollover19.sk8scott.love` S0–S5 5/5.

## Tools

- `mint/rollover-lab/` — six-stage fixture generator/validator (`s0` to
  `s5`) using stock NSD 4.10.1 and patched Unbound 1.21.0.
- `mint/rollover/run_lab.py` — 16-stage ZSK/KSK loopback trial including
  negative controls and rollback.
- `mint/rollover/validate_stages.py` — stage validator shared by the lab
  controllers.
- `mint/rollover/run_live_polkadot.py` — Namingo/Onesies + R710 live drill
  with rollback and old-key retention.
- `mint/rollover/run_public_rollover19.py` — public Kenzie/Porkbun cycle.
- `mint/rollover/probe_cached_recovery.py` — cached bogus-validator probe.
- `mint/sign-mtl19.py` — supports `--extra-ksk ALG:PATH[:sign]`,
  `--extra-zsk` and DS records in input zones.

## Coverage

- **ZSK:** pre-publish, activate, rollback, retire.
- **KSK:** pre-publish, double-DS, activate, remove old DS, retire old KSK.
- **Negative controls:** no DS, wrong DS, old DS with new KSK, restore.
- TTL waits and fresh/warm Unbound checks at each stage; every valid stage
  checks `www`, DNSKEY, DS, tag/signer match, parent serial and MTL logs.
- Cached Unbound rule: pre-publish/double-sign to avoid bogus transitions;
  natural recovery takes past `BOGUS_KEY_TTL` 60 s; immediate local recovery
  via `unbound-control flush_zone <child>`.

## Evidence

- `evidence/alg19-rollover-lab-20261215/` — loopback trial, 16 stages.
- `evidence/alg19-polkadot-rollover-20261215/` — live `.polkadot` drill.
- `evidence/alg19-cached-unbound-recovery-20261215/` — recovery probe.
- `evidence/alg19-rollover19-public-20261215/` — public baseline S0.
- `evidence/alg19-rollover19-cycle-20261215/` — public cycle S1–S5.

Details: `docs/ALG19-LAB-ROLLOVER-PLAN-2026-12-15.md` and
`docs/ALG19-ROLLOVER19-PUBLIC.md`.
