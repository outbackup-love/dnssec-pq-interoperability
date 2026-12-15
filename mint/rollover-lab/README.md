# Local KSK rollover rehearsal

Generates six stages (`s0-baseline`, `s1-prepublish-k2`, `s2-double-ds`, `s3-activate-k2`, `s4-remove-ds1`, `s5-retire-k1`) for `rollover19.polkadot.` under a locally signed algorithm-13 `polkadot.` parent using `../sign-mtl19.py`. No live systems are touched.

- `gen-rollover-stages.py` — writes child/parent signed zones and manifest.
- `validate-rollover-stages.py` — starts stock NSD 4.10.1 and patched Unbound 1.21.0 per stage and checks child `ad`, DNSKEY tags, DNSKEY RRSIG signer tags and parent DS tags.
- `validation-report.json` — 6 stages, 0 failed.
- `stages/manifest.json` — stage definitions and trust anchors.

```sh
python3 gen-rollover-stages.py --work-dir <scratch>
python3 validate-rollover-stages.py \
  --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir <scratch> --report validation-report.json
```

Rollover controllers and cache behavior: `../../docs/ROLLOVER.md`.
