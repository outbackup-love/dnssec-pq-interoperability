# Algorithm 18/19 extra host testing — EPYC-Milan (Onesies) — 2026-12-21

Offline regression, cSHAKE128 C diagnostic v2 and MTL measurement evidence
captured on the Onesies host on 2026-12-20 UTC (2026-12-21 love time, UTC+12)
for toolkit 0.4.1, followed by a 0.4.2 check in `v042/` (see below). Local
diagnostic evidence for 0.4.1; the v2 helper source is now the optional
native backend in 0.4.2 (`v042/`). No code outside this evidence directory
was changed.

## Host facts

| Fact | Value |
|---|---|
| hostname | onesies |
| cloud / region | OVHcloud SYD1 (shared cloud KVM guest) |
| CPU | AMD EPYC-Milan Processor, 2 vCPU |
| kernel | Linux 6.8.0-155-generic x86_64 GNU/Linux |
| OS | Ubuntu 24.04.5 LTS |
| Python | Python 3.12.3 (`/usr/bin/python3`) |
| Python `ssl` | OpenSSL 3.0.13 30 Jan 2024 (system library) |
| `openssl` CLI | `/usr/local/bin/openssl` OpenSSL 3.5.10 1 Dec 2026 |
| gcc | gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0 |
| OpenSSL ML-DSA | ML-DSA-44, ML-DSA-65, ML-DSA-87 advertised by the CLI |
| Memory / disk | 3.7 GiB RAM, no swap; 48G disk (40G available at start) |
| Idle load | 0.01–0.04 before work; 1-minute load about 1.1 at completion |

CPU flags are recorded in `host-facts.txt` and `host-facts-raw.txt`.

## Commands and tests run

Toolkit release 0.4.1, run from a copy in host scratch `<remote-scratch>`
(created on the host for this run; remote scratch path is normalized).
Only `<remote-scratch>` was written on Onesies; no packages installed, no
services, zones or system configuration changed, no restarts.

- Regression: `scripts/run-regression.sh` ran the six toolkit test suites with
  `--work-dir <remote-scratch>/work/...` and `tools/verify-vectors.py` over
  every `fixtures/vectors/alg*-vectors.json`, one process at a time.
- cSHAKE v2: `scripts/run-cshake-quick.sh` built the local diagnostic C helper
  (`gcc -O2 -shared -fPIC -Wall -Wextra -Werror`, plus
  `-DMTL_DISABLE_COUNTERS` for the nocount library) and ran
  `diff_cshake_v2.py`, `concurrency_test.py`, `concurrency_wrapper_test.py`
  (counters and nocount) and `bench_c_direct.py`.
- Timed Assay verify: `python3 toolkit/Assay <zone> --profile complete
  --require-algorithms 19 --at-time 20261220000000 --json --mtl-draft 07` for
  `alg19-full/dedup-{256,512}` with `python`, `c_generic` and `c_prefix`
  cSHAKE paths; 1 warm-up and 3 recorded repeats, alternating order.
- measure-mtl.py release 0.4.1: counts 16, 64, 256 RRsets; variants alg18,
  alg19-full, alg19-dedup; 1 warm-up, 3 recorded repeats; OpenSSL 3.5.10.

## Regression totals

**17 suites, 1025 checks, all return codes 0.** Per-suite logs and status
files are in `regression/`.

| Suite | Checks | Wall s | Result |
|---|---:|---:|---|
| test-assay | 126 | 18.611 | PASS |
| test-generic-canonical | 111 | 0.592 | PASS |
| test-mldsa44 | 79 | 3.193 | PASS |
| test-mtl-counters | 23 | 3.768 | PASS |
| test-new-records | 83 | 5.809 | PASS |
| test-service-auth | 28 | 2.224 | PASS |
| vectors-alg7 | 34 | 0.115 | PASS |
| vectors-alg8 | 39 | 0.116 | PASS |
| vectors-alg10 | 37 | 0.115 | PASS |
| vectors-alg13 | 35 | 0.116 | PASS |
| vectors-alg14 | 35 | 0.125 | PASS |
| vectors-alg15 | 38 | 0.116 | PASS |
| vectors-alg16 | 38 | 0.108 | PASS |
| vectors-alg17 | 78 | 0.196 | PASS |
| vectors-alg19 | 87 | 0.194 | PASS |
| vectors-alg19-draft07 | 87 | 0.196 | PASS |
| vectors-alg23 | 67 | 0.128 | PASS |

## cSHAKE v2 differential, concurrency and permutation results

Local diagnostic v2: stack-local sponge, per-call exact counters, optional C11
atomic aggregate counters compiled out with `-DMTL_DISABLE_COUNTERS`, and
precomputed MTL prefix states for `n=""`, `s=MTLLEAF` and `s=MTLINT`.

- Differential: 1,286 primitive cases across Python / C generic / C prefix
  (`long_customization` 162, `random_1000` 1000, `rate_boundaries` 96,
  `standard_vectors` 28), 32,840 cSHAKE calls over 3,104 proof roots from the
  four signed zones, 0 mismatches; 3 fixture vectors; 263 direct prefix API
  cases; prefix-state matrix 140 cases, 0 mismatches.
- Concurrency direct: 137,600 calls across runs, 0 errors, `all_ok: true`;
  prefix setup `keccak_f` enabled = 2, nocount = 2 (two label setups).
- Concurrency wrapper counters: 5,280 calls, 0 output errors, C aggregate
  exact, Python counters exact, wall 0.0862 s.
- Concurrency wrapper nocount: 5,280 calls, 0 output errors, C aggregate
  exact, wall 0.0513 s.
- Permutation accounting: generic MTL call performs the prefix-block
  `keccak_f`; prefix call omits it and clones the precomputed state. Timed
  verify counters match exactly across repeats: 256 RRsets 5,138 cSHAKE
  calls / 10,294 `keccak_f` generic versus 5,156 prefix; 512 RRsets 11,282
  calls / 22,582 `keccak_f` generic versus 11,300 prefix.

Direct ctypes benchmark medians (5 alternating repeats; 1 warm-up) are in
`cshake/raw/bench_c_direct.json` and `summary.md`: 256 RRsets generic 0.0456 s,
prefix 0.0238 s; 512 RRsets generic 0.1002 s, prefix 0.0521 s.

## Timed Assay verify (medians; 1 warm-up, 3 repeats)

All runs returned `ok`; counters were identical across repeats.

| Suite | Variant | Mode | Verify wall s | Proof root s | cSHAKE128 s | keccak_f calls | Peak RSS KiB |
|---|---|---|---:|---:|---:|---:|---:|
| 256 | alg19-dedup-256 | python | 4.1033 | 3.9319 | 3.9259 | 10294 | 24336 |
| 256 | alg19-dedup-256 | c_generic | 0.1951 | 0.0343 | 0.0309 | 10294 | 24464 |
| 256 | alg19-dedup-256 | c_prefix | 0.1856 | 0.0236 | 0.0201 | 5156 | 24460 |
| 256 | alg19-full-256 | python | 4.3585 | 3.9693 | 3.9632 | 10294 | 27600 |
| 256 | alg19-full-256 | c_generic | 0.4112 | 0.0347 | 0.0311 | 10294 | 27552 |
| 256 | alg19-full-256 | c_prefix | 0.3973 | 0.0239 | 0.0204 | 5156 | 27600 |
| 512 | alg19-dedup-512 | python | 8.8777 | 8.6181 | 8.6052 | 22582 | 25924 |
| 512 | alg19-dedup-512 | c_generic | 0.3183 | 0.0752 | 0.0674 | 22582 | 25924 |
| 512 | alg19-dedup-512 | c_prefix | 0.2939 | 0.0515 | 0.0438 | 11300 | 25924 |
| 512 | alg19-full-512 | python | 9.3956 | 8.7016 | 8.6883 | 22582 | 31916 |
| 512 | alg19-full-512 | c_generic | 0.7321 | 0.0751 | 0.0673 | 22582 | 31796 |
| 512 | alg19-full-512 | c_prefix | 0.7220 | 0.0518 | 0.0441 | 11300 | 31920 |

## measure-mtl.py 256 RRsets medians

Warm-up 1, repeats 3; OpenSSL 3.5.10; `all_ok: true`. Full 16/64/256 tables
and component counters are in `measure/measure.md` and `measure/measure.json`.

| Variant | Sign s | Verify s | ZONEMD s | Peak RSS KiB | RRSIGs | Full/condensed | Unique ladders | RRSIG KiB | Zone KiB |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| alg18 | 2.9328 | 4.8874 | 0.9030 | 27036 | 520 | 520/0 | 0 | 1228.91 | 1723.53 |
| alg19-full | 0.9563 | 4.3024 | 1.0091 | 27356 | 520 | 520/0 | 3 | 1408.59 | 1963.77 |
| alg19-dedup | 0.9505 | 4.0870 | 0.1754 | 24168 | 520 | 3/517 | 3 | 118.11 | 243.13 |

## Toolkit 0.4.2 follow-up check

The updated 0.4.2 toolkit was copied to `<remote-scratch>/v042-toolkit` and
all 12 offline suites passed (639 checks including the 0.4.2 ML-DSA/MTL,
counter and generic canonical suites), including building `libmtlcshake.so`
on Onesies and running the native backend benchmark. Medians with one
warm-up and three recorded repeats: 256 dedup 0.1369 s, 256 full 0.1501 s,
512 dedup 0.1965 s, 512 full 0.2237 s; 512 parse 0.0148/0.0357 s and
`proof_root` 0.0502/0.0505 s. Details and logs are in `v042/README.md` and
`v042/regression.txt`.

## Limits and caveats

- Shared cloud 2 vCPU KVM guest; AMD EPYC-Milan Processor is the guest CPUID
  model, not a bare-metal measurement. Co-tenant contention and host steal
  were not measured; load rose during sequential runs.
- Point-in-time guest CPUID and software versions; values belong to this
  capture only.
- Single-process sequential runs, one test or benchmark at a time; toolkit
  wall times include Python/OpenSSL process startup and are not DNS traffic
  measurements.
- No system, service, package or zone changes on Onesies; the host scratch
  `<remote-scratch>` was created for this run and left in place. No cleanup
  outside that directory.
- The cSHAKE C helper is a local diagnostic copy, not production or upstream
  toolkit code. Compiled `.so` binaries are not included.
- cSHAKE timing used 1 warm-up and 3 recorded repeats for 256/512 RRsets; the
  direct benchmark used 5 repeats; no five-sweep repetition.
- Optional external-tool checks (BIND, ldns, gmssl, live DNS) were not run.
- Paths are normalized: `<workdir>`, `<repo>`, `<home>`, `<remote-scratch>`.

## Files and omissions

- `summary.md`, `summary.json` — original run summary, normalized.
- `host-facts.txt`, `host-facts-raw.txt` — captured host facts and lscpu data.
- `regression/` — 17 per-suite `.log` and `.status` files;
  `regression-console.log`.
- `measure/measure.md`, `measure/measure.json` — measure-mtl summary and raw
  records.
- `cshake/raw/` — differential, direct concurrency, wrapper concurrency
  (counters and nocount), wrapper counters run, direct benchmark JSON, timing
  records `records-256.jsonl` / `records-512.jsonl`, and per-run
  `timing-counters/*.json`.
- `logs/` — cSHAKE diagnostic logs and compact `timing-256.log`,
  `timing-512.log`.
- `scripts/` — `run-regression.sh`, `run-cshake-quick.sh`, `build-summary.py`
  as run on the host.
- Omitted: bulky per-run timing `.out` / `.err` logs (about 98 KiB for 256
  RRsets and 194 KiB for 512 RRsets each), per-run `timing-rss/*.rss` files,
  duplicate top-level console logs for the same steps, and compiled `.so`
  binaries. All omitted data is summarized in `summary.md`, `summary.json`,
  `measure/measure.json`, and the timing logs/records included here.
