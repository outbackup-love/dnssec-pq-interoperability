# Local algorithm-19 KSK rollover rehearsal

No live systems are touched. Generates six stages (`s0-baseline` through
`s5-retire-k1`) for `rollover19.polkadot.` under a locally signed
algorithm-13 `polkadot.` parent using `../sign-mtl19.py`.

- `gen-rollover-stages.py` — writes child/parent signed zones and manifest.
- `validate-rollover-stages.py` — starts stock NSD 4.10.1 and patched
  Unbound 1.21.0 per stage and checks child `ad`, DNSKEY tags, DNSKEY RRSIG
  signer tags and parent DS tags.
- `validation-report.json` — 6 stages, 0 failed.
- `stages/manifest.json` — stage definitions and trust anchors.

```sh
python3 gen-rollover-stages.py --work-dir <scratch-dir>
python3 validate-rollover-stages.py \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir <scratch-dir> --report validation-report.json
```

Live/lab rollover controllers are in `../rollover/`; results are in
`../../docs/ALG19-ROLLOVER-LAB-PLAN.md` and
`../../docs/ALG19-LAB-ROLLOVER-PLAN-2026-12-15.md`.
