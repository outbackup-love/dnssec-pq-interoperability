# Local algorithm-19 KSK rollover rehearsal

No live systems are touched. Generates six child/parent fixture stages for
`rollover19.polkadot.` under a locally signed algorithm-13 `polkadot.`
parent, using `../sign-mtl19.py`.

- `gen-rollover-stages.py` — writes `stages/s0-baseline` through
  `s5-retire-k1`, each with child and parent signed zones plus manifest.
- `validate-rollover-stages.py` — starts stock NSD 4.10.1 and patched
  Unbound 1.21.0 per stage and checks child `ad`, DNSKEY tags, DNSKEY RRSIG
  signer tags and parent DS tags.
- `validation-report.json` — result 2026-12-15: 6 stages, 0 failed.
- `stages/manifest.json` — stage definitions and trust anchors.

Use with:

```sh
python3 gen-rollover-stages.py --work-dir <scratch-dir>
python3 validate-rollover-stages.py \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir <scratch-dir> --report validation-report.json
```

Local rehearsal only. The live `.polkadot` drill plan is in
`records/ALG19-LAB-ROLLOVER-PLAN-2026-12-15.md`; it has not been started.
