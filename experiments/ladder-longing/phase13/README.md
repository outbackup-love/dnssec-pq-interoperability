# Phase 13 · Trustworthy reference controls

`controls.py` preserves the benchmark controls that resolved the R710 Phase 12
verification discrepancy. It uses only offline local files and writes to a new
work directory outside any source tree.

Controls:

- Stage clean old and candidate source trees without `__pycache__` files and
  record an explicit per-file inventory (path, byte count and SHA-256).
- Compare byte-identical baseline copies under clean cold and clean
  precompiled-bytecode conditions.
- Build a stale-bytecode control: identical source content, one arm with a
  valid cached `Zone-Codecs` bytecode file and one arm with a stale cache that
  recompiles source each process under `PYTHONDONTWRITEBYTECODE=1`.
- Run paired Assay verification matrices with balanced base-first and
  test-first orders on two separate physical cores, and confirm staged trees
  stay byte-identical after every matrix.
- Record separate interpreter startup, import, zone-parsing and verification
  timers; startup and imports use fresh processes, parsing uses the Assay
  parse timer, and verification uses the Assay/mldsa44 timers.
- Record every matrix's raw pairs, metadata, summary and receipts outside the
  repository, then package a report and results.

Usage from a phase 12-style pack root (with `tree/`, `candidate/Zone-Codecs`
and `review/identities.json`):

```sh
python3 experiments/ladder-longing/phase13/controls.py prepare \
  --pack /path/to/ladder-phase12 --work /new/work
python3 experiments/ladder-longing/phase13/controls.py matrix \
  --work /new/work --condition stale_asymmetric --compare candidate \
  --cpu 0 --waves 2 --pairs 4 --seed 20261223
python3 experiments/ladder-longing/phase13/controls.py matrix \
  --work /new/work --condition clean_precompiled --compare identical \
  --cpu 2 --waves 2 --pairs 4 --seed 20261223
python3 experiments/ladder-longing/phase13/controls.py breakdown \
  --work /new/work --cpu 0 --repeats 5
python3 experiments/ladder-longing/phase13/controls.py summarize \
  --work /new/work --out /new/results
```

Conditions are `clean_cold`, `clean_precompiled`, `stale_asymmetric` and
`stale_identical`; compares are `candidate` and `identical`. Each matrix
requires a new work directory from `prepare`. The stale-identical control uses
identical source hashes in both arms and demonstrates that asymmetric bytecode
cache state alone can produce a false paired improvement or regression.
