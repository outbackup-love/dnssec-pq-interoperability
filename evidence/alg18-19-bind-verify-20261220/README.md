# Native BIND `dnssec-verify` timing — 2026-12-20

Patched BIND 9.21.30-dev whole-zone verification timing for algorithm 18,
algorithm 19 draft 07 full and algorithm 19 draft 07 dedup, with algorithm 13
controls.

## Method

- Host: Love (`outbackup.love`), `Linux 7.3.8-1-default x86_64`, 2 vCPUs,
  Common KVM Processor v5; load average before/after `1.39 0.59 0.35` /
  `1.78 0.73 0.41`.
- Patched BIND: `/opt/bind-9.21/bin/dnssec-verify` version `9.21.30-dev`
  (SHA-256 `3992c84a3e907d265b9979faf6beff6f20bafe830826dcbf858d78fe05ef60ce`);
  `/opt/bind-9.21/bin/named-checkzone` version `9.21.30-dev`
  (SHA-256 `f174007b20656ebf35f3d366a03df7be5b4eccbb978859e7046847dc465e1342`).
- OpenSSL 3.5.3 16 Sep 2025. Source record: branch `alg19-conformance`, base
  commit `9e83bfb09a11aea51eb66212809548f5c0a7fb0d`; binary-to-commit link is
  inferred from `docs/BIND-ALG19.md`.
- Command: `/opt/bind-9.21/bin/dnssec-verify -o bench.mtl.test. <zonefile>`
  on Love. Warm page cache with one untimed run per file; timing uses
  `time.perf_counter_ns()` around `Popen` + `os.wait4()`. `-o bench.mtl.test.`
  is required; without it BIND reports out-of-zone data for
  `ns1.bench.mtl.test`.
- Repeats: 6 for 1, 16, 64 and 256 A RRsets; 3 for 512. Variant order rotates
  cyclically (alg18, alg19-full, alg19-dedup, alg13). Zones are signed
  `bench.mtl.test.` zones with dual SHA-384/SHA-512 ZONEMD.
- All 108 timed runs (96 for 1-256, 12 for 512) returned `rc=0` and
  `Zone fully signed`; 20 warm-up runs did likewise. Algorithm 19 dedup is
  accepted as `MTLMLDSA44`; alg18 reports `MLDSA44`; alg13 reports
  `ECDSAP256SHA256`.

## `dnssec-verify` wall time (seconds, medians)

| RRsets | alg13 | alg18 | alg19-full | alg19-dedup |
|---:|---:|---:|---:|---:|
| 1 | 0.0556 | 0.0558 | 0.0560 | 0.0554 |
| 16 | 0.0531 | 0.0627 | 0.0651 | 0.0564 |
| 64 | 0.0623 | 0.0936 | 0.0976 | 0.0770 |
| 256 | 0.0934 | 0.2016 | 0.2484 | 0.1564 |
| 512 | 0.1464 | 0.3701 | 0.4848 | 0.2846 |

Min/max/mean/stdev, peak RSS (GNU time), zone bytes and ratios are in
`summary.md` and `summary.json`.

## `named-checkzone` wall time (seconds, medians)

| RRsets | alg13 | alg18 | alg19-full | alg19-dedup |
|---:|---:|---:|---:|---:|
| 1 | 0.0394 | 0.0413 | 0.0412 | 0.0406 |
| 16 | 0.0513 | 0.0493 | 0.0494 | 0.0414 |
| 64 | 0.0495 | 0.0674 | 0.0686 | 0.0519 |
| 256 | 0.0590 | 0.1423 | 0.1510 | 0.0554 |
| 512 | 0.0715 | 0.2370 | 0.2480 | 0.0818 |

`named-checkzone` loads all signed zones including dedup (`rc=0`,
`loaded serial 2026122001 (DNSSEC signed)`) without signature verification.

## Stock BIND control

Local stock `/usr/bin/dnssec-verify` 9.20.30 (R710) rejects the algorithm 18
and algorithm 19 zones with `No self-signed KSK DNSKEY found` (`rc=1`); the
algorithm 13 control verifies fully signed (`rc=0`). Stock
`/usr/bin/named-checkzone` is absent on R710. Raw output is in
`raw/stock-local-bind.txt`.

## Limits

- `dnssec-verify` is offline whole-zone presentation-zone verification, not
  live query-path validation, transfer processing or recursive validation.
- Absolute times include process startup and zone parsing; small counts
  consist largely of startup/parse noise and shared-host load.
- Peak RSS is a whole-process high-water mark from GNU time; `os.wait4`
  maxrss was not used as true peak RSS.
- The toolkit reference table in `summary.md` is from recorded Python/Assay
  runs on a same-template zone, not a controlled same-host comparison.

## Files

- `summary.md`, `summary.json`: full report, statistics, ratios and limits.
- `raw/bind-bench-raw.json`, `raw/bind-bench-runs.csv`: every run and timings.
- `raw/zone-stats.json`, `raw/system-info.txt`: zone metrics and host details.
- `raw/stock-local-bind.txt`: stock BIND acceptance/rejection control.
- `raw/gnu-time-rss.txt`, `raw/gnu-time-samples.txt`: GNU time peak RSS.
- `raw/local-zone-sha256.txt`, `raw/remote-zone-sha256.txt`: zone file hashes.
- `scripts/generate-extra-zones.sh`, `scripts/run_bind_bench.py`,
  `scripts/analyze_bind_bench.py`: zone generation, timing harness and summary.
