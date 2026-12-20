# Algorithm 18/19 MTL five instrumented sweeps — 2026-12-20

Five independent sweeps of the instrumented `alg19-public-clone` Release
`0.3.25` toolkit copy (base HEAD `2a4c617bee81fc1454a0e6f009ffab2cf1a20e3c`).
Each sweep used a fresh copy of the instrumented toolkit and the same sweep
script. Python 3.13.18; OpenSSL 3.5.3 16 Sep 2025;
platform `Linux-7.3.6-2-default-x86_64-with-glibc2.44`.
Instrumentation details are in `../alg18-19-mtl-instrumentation-20261220/`.

## Method

- Seeds: run1 `20261220`, run2 `2026122002`, run3 `2026122003`,
  run4 `2026122004`, run5 `2026122005`.
- Counts: 1, 16, 64, 256, 512 distinct A RRsets in a generated
  `bench.mtl.test.` zone with dual SHA-384/SHA-512 ZONEMD.
- Variants: `alg18`, `alg19-full`, `alg19-dedup` (algorithm 19 draft 07,
  profile `complete`).
- One unrecorded warm-up per count/variant per sweep (15 per sweep,
  75 total).
- 5 recorded repeats per count/variant per sweep for counts 1–256 and 3 for
  512: 69 recorded runs per sweep, 345 total; combined n = 25 for
  1/16/64/256 and 15 for 512.
- Variant order was shuffled per repeat with seeded `random.Random`; order
  seeds and orders are in `runs/runN-order.json` and in every raw record.
- Every recorded run passed `sign_ok`, `verify_ok` and `zonemd_ok`.
- Counter invariants passed independently across 7,280 checks with 0
  mismatches; counters are identical across repeats within each run and
  across all five sweeps for every count/variant. All five per-run summary
  invariant sets pass.

## Combined 256 and 512 medians and ranges

Columns: n; median (min–max). Wall times in seconds, RSS in KiB.

| Count | Variant | n | Sign median (range) s | Verify median (range) s | ZONEMD median (range) s | Peak RSS median (range) KiB |
|---:|---|---:|---|---|---|---|
| 256 | alg18 | 25 | 4.0003 (3.8394–4.3660) | 6.2938 (6.1263–6.8777) | 2.3885 (2.3418–2.4192) | 30180 (30036–30328) |
| 256 | alg19-full | 25 | 2.4709 (2.4057–2.5249) | 11.3312 (11.0037–11.6857) | 2.7074 (2.6774–2.8251) | 30624 (30516–30932) |
| 256 | alg19-dedup | 25 | 2.4359 (2.3679–2.5737) | 10.6633 (10.4678–11.0838) | 0.4599 (0.4510–0.4960) | 27668 (27388–27772) |
| 512 | alg18 | 15 | 7.8293 (7.5730–7.9901) | 12.3654 (12.2106–13.0853) | 4.6828 (4.6328–4.7714) | 33996 (33816–34196) |
| 512 | alg19-full | 15 | 4.9342 (4.8251–5.0230) | 24.2850 (23.7654–25.0531) | 5.3375 (5.2464–5.6744) | 34884 (34740–35076) |
| 512 | alg19-dedup | 15 | 4.8825 (4.7829–5.0033) | 23.1592 (22.8110–24.0678) | 0.8617 (0.8486–0.8782) | 28780 (28600–28960) |

Full per-count/variant statistics, including counters, timers and cross-run
spreads, are in `summary.md` and `summary.json`; `combined.json` holds the
compact page-facing metrics.

## Files

- `README.md`: this overview.
- `summary.md`, `summary.json`: combined five-sweep statistics, invariants
  and cross-run consistency.
- `combined.json`: compact combined key metrics for counts 1, 16, 64, 256,
  512.
- `raw/records.jsonl`: all 345 raw records tagged with `sweep` and
  `sweep_dir`.
- `raw/sources.json`: source record paths, SHA-256 hashes and merge
  provenance (hashes refer to the pre-normalisation source files).
- `runs/runN-summary.md`, `runs/runN-order.json`, `runs/runN-meta.json`
  (N = 1–5): per-sweep summary, variant order and sweep metadata.
- `scripts/build_all5.py`, `scripts/run_sweeps_345.sh`: combination script
  and sweep runner.
- `SHA256SUMS`: checksums for the files in this directory.

Paths in copied text and records are normalized: work directory `<workdir>`,
repository `<repo>`, scratch root `<scratch>`, home `<home>`.
