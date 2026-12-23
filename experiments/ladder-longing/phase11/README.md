# Phase 11 · Mint signing experiments

Run from the repository root using Linux, Python 3.10+, GCC and OpenSSL with ML-DSA-44 support in both the CLI and libcrypto. Each program compiles a fresh temporary helper. Keep test-only seeds and generated zones offline. The site, public DNS and resolver services are outside these experiments.

## Verification

```sh
lab=experiments/ladder-longing/phase11
python3 "$lab/check.py"
python3 experiments/ladder-longing/run.py --native-rungs --extended
```

The first command compares the legacy, packed and opt-in native-packed builders across boundaries, both drafts and both draft-07 carriage modes. It compares signed zones and DS records, validates dual ZONEMD and split-batch examples with both Assay engines, checks counters and verifies fixed, explicit and optimised plans with and without reports. The second command routes the A6 signing helper, paired substitutions and tie experiments through native-packed. The original A5 suites still exercise the reference implementations. Use the existing runner without --native-rungs for a baseline.

For a normal Mint invocation, add `--hash-backend native --mtl-tree native-packed` to opt in. The loaded helper must export mtl_tree_build_pow2_at_counted. Only internal nodes are built in C with this option. Each non-singleton rung is sent in one call, preserving absolute indices. The default remains legacy. When counters are enabled, mint_native_rungs counts C calls, mint_native_rung_seconds times them, and the existing cshake128_seconds timer measures individual wrapper calls only. Compare total wall and CPU times with counters off. Arithmetic counts remain comparable.

When no plan report or explicit comparison list is requested, signing skips the unused fixed-candidate sweep. Plan selection still runs. For an explicit report use --mtl-plan-out or --mtl-plan-only. An explicit --mtl-plan-candidates-max is respected.

## Repeated runs

```sh
lab=experiments/ladder-longing/phase11
python3 "$lab/speed.py" --host local --out work/phase11-local --waves 3 --pairs 6
python3 "$lab/analyse.py" work/phase11-local
```

Use a fresh output directory. Optionally pin with --cpu N using an allowed logical CPU. Keep the machine quiet and repeat on each architecture. Default sizes are 127, 128, 1024, 4096 and 16384. At 4096 the CLI also includes deduplicated fixed batches of 127 and 128. The last label field is the batch size, with 0 for a single set. Run one family with --only builder, --only cli or --only planning. The planning family needs 4096 in --sizes.

* **builder** measures warmed in-process signing on synthetic variable-length inputs including the inner signature and proof construction. The timed section excludes input generation and hashing the output.
* **cli** measures a fresh Mint invocation on a generated DNS zone, including interpreter startup and file output. CPU sums child user and system time. Each arm uses in-process ML-DSA within Mint and the native cSHAKE backend. The variable is the tree builder.
* **planning** uses the packed tree in both arms. The baseline explicitly requests the former 4096 comparison rows. The candidate omits unused comparisons. The JSON keys packed and native-packed denote the baseline and candidate slots here. The latter does not change tree implementation in this family. This isolates the reporting cost.

Each cell has one excluded warmup pair. CLI warmup includes ordinary and strict DS-pinned verification outside the timer. Every subsequent pair must match the warmup output hashes. Each wave balances the two run orders and randomises cells. Results are medians of paired candidate/baseline ratios. Negative percentage changes mean less time. Inspect wave and order splits, and report machines separately. Do not add the percentage changes from separate experiments. The harness exits on mismatches and leaves partial records for diagnosis. Retain host.json, pairs.jsonl, summary.json and any failures.

## A10 inventory

```sh
python3 tools/check-ladder-lifecycle.py --zones /path/to/fixtures-c10
python3 experiments/ladder-longing/phase11/verify_archive.py \
  --zones /path/to/fixtures-c10 --jobs 2 --output audit-new.jsonl
```

The additional pass reads the original signed files, checks size, SHA-256 and SOA serial, then verifies a temporary copy of those exact bytes. It expects the archived tab-separated Mint format. The fixed lab clock is 2026-12-22 00:00 UTC. Assay complete-profile checks use the keys supplied by the signed zone. They establish internal consistency only. Parent trust and DS authentication require separate pinned data. Expect 33 algorithm 18 ordinary checks and 231 algorithm 19 checks per engine. A complete run yields 264 successful records and 495 Assay executions. Keep the output outside the fixture directory.
