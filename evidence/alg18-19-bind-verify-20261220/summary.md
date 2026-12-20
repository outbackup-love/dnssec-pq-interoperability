# Native BIND dnssec-verify timing: algorithm 18, algorithm 19 draft 07 full, and algorithm 19 draft 07 dedup

Generated: 2026-12-20T08:01:39Z (raw benchmark 2026-12-20T08:01:18Z to 2026-12-20T08:01:39Z)

## Answer

The toolkit cost pattern does not appear in native BIND `dnssec-verify` wall time on this host. 
At 256 A RRsets, native BIND medians are 0.2016 s (alg18), 0.2484 s (alg19 full) and 0.1564 s (alg19 dedup); ratios are full/alg18 1.23 and dedup/alg18 0.78, dedup/full 0.63. The Python toolkit recorded 6.1951 s, 11.1507 s and 10.5684 s on the same zone template (full/alg18 1.80, dedup/full 0.95). Native BIND median times remain below 0.5 s at 512 RRsets; dedup median is 0.1564 s at 256 RRsets and 0.2846 s at 512 RRsets.

All 108 timed `dnssec-verify` runs returned rc=0 and `Zone fully signed`; the dedup zone is accepted. `-o bench.mtl.test.` is required; without it BIND fails with out-of-zone data for `ns1.bench.mtl.test` and tells the user to specify `-o`.

## Environment and build

- Host: Love (`outbackup.love`), `Linux 7.3.8-1-default x86_64`, 2 vCPUs, Common KVM Processor v5
- Load average before/after: 1.39 0.59 0.35 2/223 3882344 / 1.78 0.73 0.41 4/225 3896214
- Patched BIND: `/opt/bind-9.21/bin/dnssec-verify` version `dnssec-verify 9.21.30-dev`, SHA-256 `3992c84a3e907d265b9979faf6beff6f20bafe830826dcbf858d78fe05ef60ce`
- Patched named-checkzone: `/opt/bind-9.21/bin/named-checkzone` version `9.21.30-dev`, SHA-256 `f174007b20656ebf35f3d366a03df7be5b4eccbb978859e7046847dc465e1342`
- OpenSSL: OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025)
- Source record (from `docs/BIND-ALG19.md`, read-only): base `9e83bfb09a11aea51eb66212809548f5c0a7fb0d`, tested tree `2e83ffde`, submitted commit `50ded4e4`, branch `alg19-conformance`, MR `https://gitlab.com/isc-projects/bind9/-/merge_requests/1`; patch SHA-256 `c64bfa26...`; public package SHA-256 `98e187b2...`. The binary itself reports `9.21.30-dev`; the binary-to-commit link is inferred from that record.
- Stock local BIND `/usr/bin/dnssec-verify` 9.20.30 (R710): rejects alg18 and alg19 with `No self-signed KSK DNSKEY found` (rc=1); alg13 control verifies (rc=0). Raw: `raw/stock-local-bind.txt`.

## Method

- Command: `/opt/bind-9.21/bin/dnssec-verify -o bench.mtl.test. <zonefile>` on Love.
- Timing: `time.perf_counter_ns()` around `Popen` + `os.wait4()` on Love; ssh latency excluded; warm page cache with one untimed run per file.
- Repeats: 6 for 1/16/64/256 RRsets, 3 for 512; variant order rotated cyclically each repeat (alg18, alg19-full, alg19-dedup, alg13).
- Peak RSS: GNU time `/usr/bin/time -f %M`, 3 runs per variant/count. `os.wait4` maxrss was a constant ~22.5 MiB from the Python parent fork floor and is not used as true peak RSS.
- Zones: signed `bench.mtl.test.` zones with dual SHA-384/SHA-512 ZONEMD. alg18/alg19 1-256 were the pre-existing files; 512 variants and alg13 controls were generated with Mint under `bind/zones-extra/` with the same template/parameters/keys. All 21 copied files matched local SHA-256 hashes.

## dnssec-verify wall time (seconds)

| RRsets | Variant | n | median | min | max | mean | stdev | peak RSS median KiB (GNU time) | zone bytes |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | alg13 | 6 | 0.0556 | 0.0509 | 0.0611 | 0.0554 | 0.0035 | 13272 | 2906 |
| 1 | alg18 | 6 | 0.0558 | 0.0536 | 0.0641 | 0.0579 | 0.0046 | 13188 | 37634 |
| 1 | alg19-full | 6 | 0.0560 | 0.0530 | 0.0680 | 0.0590 | 0.0069 | 13140 | 40106 |
| 1 | alg19-dedup | 6 | 0.0554 | 0.0517 | 0.0652 | 0.0572 | 0.0060 | 13124 | 16866 |
| 16 | alg13 | 6 | 0.0531 | 0.0470 | 0.0569 | 0.0528 | 0.0036 | 13228 | 10293 |
| 16 | alg18 | 6 | 0.0627 | 0.0526 | 0.0653 | 0.0602 | 0.0054 | 13228 | 139221 |
| 16 | alg19-full | 6 | 0.0651 | 0.0541 | 0.0665 | 0.0635 | 0.0047 | 13328 | 153933 |
| 16 | alg19-dedup | 6 | 0.0564 | 0.0556 | 0.0584 | 0.0566 | 0.0009 | 13176 | 27837 |
| 64 | alg13 | 6 | 0.0623 | 0.0530 | 0.0664 | 0.0617 | 0.0047 | 13480 | 33957 |
| 64 | alg18 | 6 | 0.0936 | 0.0926 | 0.0978 | 0.0942 | 0.0020 | 13440 | 464325 |
| 64 | alg19-full | 6 | 0.0976 | 0.0929 | 0.1020 | 0.0978 | 0.0030 | 13536 | 521917 |
| 64 | alg19-dedup | 6 | 0.0770 | 0.0754 | 0.0807 | 0.0774 | 0.0022 | 13092 | 68653 |
| 256 | alg13 | 6 | 0.0934 | 0.0925 | 0.0974 | 0.0943 | 0.0020 | 13628 | 128766 |
| 256 | alg18 | 6 | 0.2016 | 0.1977 | 0.2332 | 0.2066 | 0.0133 | 14676 | 1764894 |
| 256 | alg19-full | 6 | 0.2484 | 0.2403 | 0.2567 | 0.2488 | 0.0060 | 14892 | 2010902 |
| 256 | alg19-dedup | 6 | 0.1564 | 0.1548 | 0.1652 | 0.1581 | 0.0041 | 13512 | 248966 |
| 512 | alg13 | 3 | 0.1464 | 0.1442 | 0.1478 | 0.1461 | 0.0018 | 14092 | 255118 |
| 512 | alg18 | 3 | 0.3701 | 0.3428 | 0.3765 | 0.3631 | 0.0179 | 16296 | 3498926 |
| 512 | alg19-full | 3 | 0.4848 | 0.4719 | 0.4863 | 0.4810 | 0.0079 | 16632 | 4009126 |
| 512 | alg19-dedup | 3 | 0.2846 | 0.2838 | 0.2975 | 0.2886 | 0.0077 | 14080 | 502294 |

## named-checkzone wall time (seconds)

| RRsets | Variant | n | median | min | max |
|---:|---|---:|---:|---:|---:|
| 1 | alg13 | 3 | 0.0394 | 0.0394 | 0.0494 |
| 1 | alg18 | 3 | 0.0413 | 0.0399 | 0.0452 |
| 1 | alg19-full | 3 | 0.0412 | 0.0332 | 0.0513 |
| 1 | alg19-dedup | 3 | 0.0406 | 0.0303 | 0.0508 |
| 16 | alg13 | 3 | 0.0513 | 0.0427 | 0.0522 |
| 16 | alg18 | 3 | 0.0493 | 0.0458 | 0.0590 |
| 16 | alg19-full | 3 | 0.0494 | 0.0482 | 0.0624 |
| 16 | alg19-dedup | 3 | 0.0414 | 0.0332 | 0.0519 |
| 64 | alg13 | 3 | 0.0495 | 0.0489 | 0.0510 |
| 64 | alg18 | 3 | 0.0674 | 0.0646 | 0.0722 |
| 64 | alg19-full | 3 | 0.0686 | 0.0643 | 0.0752 |
| 64 | alg19-dedup | 3 | 0.0519 | 0.0413 | 0.0544 |
| 256 | alg13 | 3 | 0.0590 | 0.0585 | 0.0598 |
| 256 | alg18 | 3 | 0.1423 | 0.1399 | 0.1457 |
| 256 | alg19-full | 3 | 0.1510 | 0.1508 | 0.1538 |
| 256 | alg19-dedup | 3 | 0.0554 | 0.0448 | 0.0678 |
| 512 | alg13 | 3 | 0.0715 | 0.0697 | 0.0721 |
| 512 | alg18 | 3 | 0.2370 | 0.2253 | 0.3029 |
| 512 | alg19-full | 3 | 0.2480 | 0.2405 | 0.3914 |
| 512 | alg19-dedup | 3 | 0.0818 | 0.0807 | 0.0836 |

## Ratios and verify-minus-load deltas (medians)

| RRsets | full/alg18 | dedup/alg18 | dedup/full | verify-checkzone alg18 | verify-checkzone full | verify-checkzone dedup | verify-checkzone alg13 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1.0038 | 0.9933 | 0.9895 | 0.0145 | 0.0148 | 0.0148 | 0.0162 |
| 16 | 1.0390 | 0.8989 | 0.8651 | 0.0134 | 0.0158 | 0.0149 | 0.0019 |
| 64 | 1.0431 | 0.8229 | 0.7889 | 0.0262 | 0.0290 | 0.0251 | 0.0128 |
| 256 | 1.2323 | 0.7757 | 0.6295 | 0.0592 | 0.0974 | 0.1010 | 0.0344 |
| 512 | 1.3101 | 0.7691 | 0.5871 | 0.1330 | 0.2368 | 0.2028 | 0.0749 |

Verify-minus-checkzone is an approximate decomposition: `named-checkzone` checks zone load/syntax without verifying signatures, so the delta reflects signature verification plus signed-zone handling in dnssec-verify. It is inferred from separate runs, not nested timing.

## Toolkit reference (same 256-RRset template, recorded Python/Assay results)

| Variant | Toolkit verify s | BIND dnssec-verify median s | Toolkit/BIND ratio |
|---|---:|---:|---:|
| alg18 | 6.1951 | 0.2016 | 30.7x |
| alg19-full | 11.1507 | 0.2484 | 44.9x |
| alg19-dedup | 10.5684 | 0.1564 | 67.6x |

Toolkit numbers: `evidence/alg18-19-mtl-measurements-20261220/results.json` (Python/OpenSSL toolkit, Assay complete profile, includes Python/OpenSSL process startup). Not a controlled same-host comparison.

## Baselines and controls

- Algorithm 13 control: same template, counts 1-512, medians 0.0556 s (1), 0.0531 s (16), 0.0623 s (64), 0.0934 s (256), 0.1464 s (512); all rc=0, `ECDSAP256SHA256` fully signed.
- Unsigned `bench-1.zone`: `dnssec-verify -o bench.mtl.test.` rc=1, stderr `Zone contains no DNSSEC keys`; `named-checkzone` rc=0.
- named-checkzone accepted all signed zones including dedup (rc=0, `loaded serial 2026122001 (DNSSEC signed)`), with no algorithm/crypto work.

## Output summary and limits

- Every patched dnssec-verify run (108 timed + 20 warm-ups) printed `Zone fully signed` with algorithm `MLDSA44` (alg18), `MTLMLDSA44` (alg19 full and dedup), or `ECDSAP256SHA256` (alg13); no warnings or errors.
- dnssec-verify is offline presentation-zone verification, not live query-path validation, transfer processing, or recursive validation.
- Absolute times include process startup and zone parsing; small counts consist largely of startup/parse noise and shared-host load.
- Peak RSS values are whole-process high-water marks from GNU time, range 13012-16644 KiB across the tested runs.
- Raw artifacts: `raw/bind-bench-raw.json`, `raw/bind-bench-runs.csv`, `raw/gnu-time-rss.txt`, `raw/gnu-time-samples.txt`, `raw/system-info.txt`, `raw/stock-local-bind.txt`, `raw/zone-stats.json`, plus SHA-256 lists and generation logs.

## Reproduce

1. `bash scripts/generate-extra-zones.sh` (creates 512 variants and alg13 controls under `zones-extra/`).
2. Copy signed zones to the remote scratch directory on Love (`~/agents/scratch/bind-verify-dedup-20261220/zones/`) and `run_bind_bench.py`.
3. On Love: `python3 run_bind_bench.py --zones zones --scratch bench-tmp --counts 1,16,64,256,512 --repeats-default 6 --repeats-512 3 --checkzone-repeats 3 --out bind-bench.json`.
4. `python3 scripts/analyze_bind_bench.py` (reads `raw/` and writes `summary.json`/`summary.md`).

