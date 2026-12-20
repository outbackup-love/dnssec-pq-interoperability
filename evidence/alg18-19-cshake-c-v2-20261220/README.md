# Algorithm 18/19 cSHAKE128 C diagnostic v2 — 2026-12-20

**Local diagnostic only; not an upstream toolkit change and not shipped
production code.** The C helper and patched toolkit copy exist for measurement
and review on the lab host only, unless merged upstream.

## Scope

- Base: read-only instrumented toolkit copy of `alg19-public-clone` Release
  `0.3.25` (HEAD `2a4c617`), Python 3.13.18, gcc (SUSE Linux) 16.2.1 20261106,
  platform `Linux-7.3.6-2-default-x86_64-with-glibc2.44`.
- Variants: `python` (unchanged pure-Python/hashlib path), `c_generic`
  (`MTL_CSHAKE_C=generic`, C helper generic path) and `c_prefix`
  (`MTL_CSHAKE_C=prefix`, C helper precomputed MTL prefix states).
- Build commands:
  - instrumentation enabled:
    `gcc -O2 -shared -fPIC -Wall -Wextra -o toolkit/libmtlcshake.so csrc/mtlcshake.c`
  - counters compiled out:
    `gcc -O2 -shared -fPIC -Wall -Wextra -DMTL_DISABLE_COUNTERS -o toolkit/libmtlcshake_nocount.so csrc/mtlcshake.c`
  Compiled `.so` binaries are not included in this evidence directory.
- Assay command:
  `python3 toolkit/Assay <zone> --profile complete --require-algorithms 19 --at-time 20261220000000 --json --mtl-draft 07`.
- Timing: one warm-up per mode/variant, then 5 recorded repeats; mode order
  alternates per repeat and variant order flips on even repeats. Verify wall is
  an external `perf_counter` around the subprocess; peak RSS is
  `/usr/bin/time -f %M`; Assay timers use `mtl_counters` `time.perf_counter`.

## Review §8 fixes

- **No mutable global sponge state.** Every sponge is a stack object. Each
  public `_counted` call returns exact per-call counts in a caller-owned
  `mtl_counts_t { uint64_t keccak_f; uint64_t cshake128; }`.
- **C11 atomic aggregate counters.** Optional process aggregates use C11
  `_Atomic uint64_t` with relaxed `fetch_add`. `-DMTL_DISABLE_COUNTERS`
  compiles the aggregate counters out: aggregate accessors return 0 while the
  per-call struct counts remain exact.
- **Precomputed MTL prefix sponge states.** For `n=b""`, `s=b"MTLLEAF"` or
  `s=b"MTLINT"`, SP 800-185 `bytepad(encode_string(n) || encode_string(s), 168)`
  is one 168-byte rate block. The state after absorbing that block and applying
  `keccak_f` (`pos=0`) is built once at library load and stored read-only;
  each call clones the 25-word state. Setup cost is 2 `keccak_f` total for
  both labels (`mtl_prefix_setup_keccak_f() == 2`), reported separately from
  per-call counters. The generic path remains for arbitrary `n`/`s` and the
  SP 800-185 `n=s=""` SHAKE128 suffix rule (`0x1f`).
- **Per-call permutation accounting.** Generic MTL call = 1 prefix-block
  `keccak_f` + data blocks + 1 finalize block + squeeze blocks; prefix call
  omits the prefix-block permutation.
- **API:** `mtl_cshake128` / `_counted`, `mtl_cshake128_mtlleaf[_counted]`,
  `mtl_cshake128_mtlint[_counted]`, `mtl_keccak_f_count`,
  `mtl_cshake128_count`, `mtl_counters_reset`, `mtl_prefix_setup_keccak_f`,
  `mtl_instrumentation_enabled`.

## Differential proof

- Primitive cases: **1,286, 0 mismatches** across Python, C generic and C
  prefix, plus 263 direct prefix API cases: `long_customization` 162,
  `random_1000` 1,000, `rate_boundaries` 96, `standard_vectors` 28.
- Prefix-state matrix: **140 cases, 0 mismatches** across empty,
  rate-boundary and multi-block messages with outlen 16/32/168/169/200.
- Real-RRSIG proof roots: **3,104 roots / 32,840 cSHAKE128 calls, 0
  mismatches** across four signed zones:

| Signed zone | Alg19 RRSIGs | Proof roots | Leaf calls | Internal calls | Total cSHAKE calls | Mismatches |
|---|---:|---:|---:|---:|---:|---:|
| `alg19-dedup-256.signed` | 520 | 520 | 520 | 4618 | 5138 | 0 |
| `alg19-dedup-512.signed` | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |
| `alg19-full-256.signed` | 520 | 520 | 520 | 4618 | 5138 | 0 |
| `alg19-full-512.signed` | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |

## Concurrency proof

- Direct ctypes threads, instrumentation enabled: 16 threads x 20 passes x 43
  independent tasks = 13,760 calls per run, 5 runs; per-call `keccak_f` sum
  28,160 equals the C11 atomic aggregate 28,160; calls 13,760 equal aggregate
  13,760; errors: 0. Prefix setup `keccak_f` = 2.
- Direct ctypes threads, `-DMTL_DISABLE_COUNTERS`: 5 runs x 13,760 calls;
  per-call counts exact, aggregate accessors return 0, errors: 0. Prefix setup
  `keccak_f` = 2.
- All direct runs: **137,600 calls, 0 errors**, `all_ok=True`.
- Wrapper `mldsa44.cshake128` concurrent threads: **5,280 calls per run, 0
  output errors**; C aggregate 10,080 `keccak_f` / 5,280 calls exact; Python
  counter deltas exact (`True`). Nocount wrapper run: 5,280 calls, 0 output
  errors.

## Timed Assay results (medians, seconds)

| Suite | Variant | Python verify wall | C generic verify wall | C prefix verify wall | Python cSHAKE | C generic cSHAKE | C prefix cSHAKE |
|---|---|---:|---:|---:|---:|---:|---:|
| 256 | alg19-dedup | 10.8077 | 0.4954 | 0.4726 | 10.3494 | 0.0886 | 0.0639 |
| 256 | alg19-full | 11.3609 | 1.0199 | 1.0117 | 10.4206 | 0.0886 | 0.0654 |
| 512 | alg19-dedup | 23.6381 | 0.8713 | 0.8164 | 22.8777 | 0.1850 | 0.1379 |
| 512 | alg19-full | 24.5311 | 1.9044 | 1.8304 | 22.7772 | 0.1886 | 0.1386 |

Per-call permutations (cSHAKE calls / `keccak_f` sum, median, identical across
the 5 repeats):

| Suite | Mode | cSHAKE calls | `keccak_f` per-call sum | Plus 2 setup |
|---|---|---:|---:|---:|
| 256 | python | 5138 | 10294 | 10294 |
| 256 | c_generic | 5138 | 10294 | 10296 |
| 256 | c_prefix | 5138 | 5156 | 5158 |
| 512 | python | 11282 | 22582 | 22582 |
| 512 | c_generic | 11282 | 22582 | 22584 |
| 512 | c_prefix | 11282 | 11300 | 11302 |

Per-call permutation differences: 10,294 -> 5,156 at 256 RRsets (5,138
difference), and 22,582 -> 11,300 at 512 RRsets (11,282 difference). Net
difference including the 2 setup permutations: 5,136 at 256 and 11,280 at 512.
Suite 256 and 512 invariants pass. Full min/max/stdev, residuals, RSS and
median differences are in `summary.md` and `summary.json`; direct ctypes
benchmark medians are in `summary.md`.

## Caveats

- Local single-host diagnostic on the instrumented copy; not upstream toolkit
  code, production helper, or full benchmark. No DNS wire, server or resolver
  behaviour is measured here.
- 5 recorded repeats per mode/variant; warm-ups excluded from statistics.
  Timers overlap: `proof_root` includes `cSHAKE128`; additive sum = zone parse
  + canonicalise + ladder parse + ML-DSA verify + `proof_root`; other residual
  includes process startup/import, signature parsing and Assay output.
- Host load average was 3.5 on 24 CPUs during timing and an unrelated `drives`
  python3 process used about 100% of one core; alternating repeat order was
  used.
- Python baseline uses `hashlib.shake_128` for `n=s=""` and pure-Python keccak
  for MTL labels; zone workloads use MTL labels.
- Direct ctypes benchmark times real proof call streams from both zones per
  suite (10,276 calls at 256, 22,564 at 512) and reuses preallocated output
  buffers; its timed loop does not compare outputs (the differential covers
  correctness).
- Python `mtl_counters` dict updates were exact in the concurrent wrapper run;
  the C helper per-call `mtl_counts_t` and C11 atomic aggregate counters are
  the thread-safety guarantee (the Python counter helper is unchanged).
- The 2 prefix setup permutations run at library load and are also paid in
  `c_generic` mode.

## Files

- `README.md`: this file.
- `summary.md`, `summary.json`: full diagnostic report and structured data.
- `csrc/mtlcshake.c`: SP 800-185 cSHAKE128 / Keccak-f[1600] C helper v2.
- `patch-mldsa44-cshake-c.diff`: patched `mldsa44.py` against the read-only
  instrumented toolkit.
- `patch-mtlcshake-v2.diff`: C helper diff against the prior instrumented
  source.
- `raw/cshake_differential_v2.json`: primitive, prefix-matrix and zone
  differential results.
- `raw/concurrency_test.json`: direct ctypes concurrency runs (enabled and
  nocount).
- `raw/concurrency_wrapper_test_counters.json`,
  `raw/concurrency_wrapper_test_nc.json`: wrapper concurrency results.
- `raw/wrapper_counters_run.json`: wrapper process counter snapshot.
- `raw/bench_c_direct.json`: direct ctypes benchmark records.
- `raw/records-256.jsonl`, `raw/records-512.jsonl`: every warm-up and recorded
  timing run with counters, timers and paths.
- `scripts/diff_cshake_v2.py`, `scripts/concurrency_test.py`,
  `scripts/concurrency_wrapper_test.py`, `scripts/timing_proof_v2.py`,
  `scripts/bench_c_direct.py`, `scripts/build_summary_v2.py`: differential,
  concurrency, timing, direct benchmark and summary builders.

Omitted from this evidence directory: compiled `libmtlcshake*.so` binaries and
patched `toolkit/mldsa44.py`; per-run `raw/timing-counters/` JSON,
`raw/timing-rss/` files, `raw/smoke/` and `work/` run directories; bulky
`logs/` console and Assay stdout/stderr captures; `csrc/mtlcshake-original.c`;
v1 scripts `scripts/diff_cshake.py`, `scripts/timing_proof.py` and
`scripts/build_summary.py`; source `SHA256SUMS` (regenerated here for the
sanitized bundle). Raw records retain the expected counter metadata for the
included runs.

Paths in copied text files are normalized to `<workdir>`, `<repo>`,
`<scratch>` and `<home>`.
