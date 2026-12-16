# Local KSK rollover rehearsal

Generates six stages (`s0-baseline`, `s1-prepublish-k2`, `s2-double-ds`, `s3-activate-k2`, `s4-remove-ds1`, `s5-retire-k1`) for `rollover19.polkadot.` under a locally signed algorithm-13 `polkadot.` parent using `Mint`. No live systems are touched.

- `gen-rollover-stages.py`: writes child and parent signed zones and manifest; default output is `fixtures/rollover-lab/stages`.
- `validate-rollover-stages.py`: starts stock NSD 4.10.1 and patched Unbound 1.21.0 per stage and checks child `ad`, DNSKEY tags, DNSKEY RRSIG signer tags and parent DS tags.
- `fixtures/rollover-lab/validation-report.json`: 6 stages, 0 failed.
- `fixtures/rollover-lab/stages/manifest.json`: stage definitions and trust anchors.

```sh
python3 tools/rollover-lab/gen-rollover-stages.py --out-dir <scratch> --work-dir <scratch>
python3 tools/rollover-lab/validate-rollover-stages.py \
  --stages <scratch> --nsd <stock-nsd> --unbound <patched-unbound> \
  --work-dir <scratch> --report <scratch>/validation-report.json
```

Rollover controllers and cache behaviour: `docs/ROLLOVER.md`.
