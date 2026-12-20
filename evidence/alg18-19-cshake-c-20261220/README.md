# Algorithm 18/19 cSHAKE128 C diagnostic — 2026-12-20

**Local diagnostic only; not an upstream toolkit change.** The C helper is not
shippable production code unless merged.

## Scope

- Base: read-only instrumented toolkit copy of `alg19-public-clone` Release
  `0.3.25` (HEAD `2a4c617`), Python 3.13.18, OpenSSL 3.5.3 16 Sep 2025, gcc
  (SUSE Linux) 16.2.1 20261106, platform
  `Linux-7.3.6-2-default-x86_64-with-glibc2.44`.
- Diagnostic toolkit copy moves only the cSHAKE128 primitive to a C shared
  library (`libmtlcshake.so`) called through ctypes. Mode `python` leaves
  `MTL_CSHAKE_C` unset and uses the unchanged pure-Python/hashlib path. Mode
  `c` sets `MTL_CSHAKE_C=1` and adds C Keccak-f calls to `keccak_f_calls`.
- Build command:
  `gcc -O2 -shared -fPIC -Wall -Wextra -o toolkit/libmtlcshake.so csrc/mtlcshake.c`.
  The compiled `.so` binary is not included in this evidence directory.
- Assay command:
  `python3 toolkit/Assay <zone> --profile complete --require-algorithms 19 --at-time 20261220000000 --json --mtl-draft 07`.
- Timing: one warm-up per mode/variant, then 5 recorded repeats; mode order
  alternates per repeat and variant order flips on even repeats. Verify wall is
  an external `perf_counter` around the subprocess; peak RSS is
  `/usr/bin/time -f %M`; Assay timers use `mtl_counters` `time.perf_counter`.

## Differential proof

- Primitive differential: **1,286 cases, 0 mismatches**:
  `long_customization` 162, `random_1000` 1,000, `rate_boundaries` 96,
  `standard_vectors` 28.
- Real-RRSIG proof roots: **3,104 roots / 32,840 cSHAKE128 calls, 0
  mismatches** across four signed zones:

| Signed zone | Alg19 RRSIGs | Proof roots | Leaf calls | Internal calls | Total cSHAKE calls | Mismatches |
|---|---:|---:|---:|---:|---:|---:|
| `alg19-dedup-256.signed` | 520 | 520 | 520 | 4618 | 5138 | 0 |
| `alg19-dedup-512.signed` | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |
| `alg19-full-256.signed` | 520 | 520 | 520 | 4618 | 5138 | 0 |
| `alg19-full-512.signed` | 1032 | 1032 | 1032 | 10250 | 11282 | 0 |

## Assay timings, Python and C (medians, seconds)

| Suite | Variant | Python verify wall | C verify wall | Python cSHAKE | C cSHAKE |
|---|---|---:|---:|---:|---:|
| 256 | alg19-dedup | 10.5593 | 0.4880 | 10.1225 | 0.0840 |
| 256 | alg19-full | 11.3004 | 1.0018 | 10.3495 | 0.0814 |
| 512 | alg19-dedup | 22.9653 | 0.8541 | 22.2316 | 0.1781 |
| 512 | alg19-full | 24.1369 | 1.8921 | 22.3737 | 0.1861 |

Common counters and Assay JSON are identical between modes for each suite;
all suite invariants pass. Full min/max/stdev, residuals and invariant checks
are in `summary.md` and `summary.json`.

## Limits

- Local single-host R710 diagnostic on the instrumented copy, not an upstream
  toolkit change, production helper or full benchmark.
- 5 recorded repeats per mode/variant; timers overlap (`proof_root` contains
  `cSHAKE128`); verify wall and accounting residuals include process
  startup/import, parsing, output and other unmeasured code.
- The compiled shared library is not archived; rebuild with the command above.
- No DNS wire, server or resolver behaviour is measured here.

## Files

- `summary.md`, `summary.json`: full diagnostic report and structured data.
- `mtlcshake.c`: SP 800-185 cSHAKE128 / Keccak-f[1600] C helper with counters.
- `patch-mldsa44-cshake-c.diff`: diff of patched `mldsa44.py` against the
  read-only instrumented toolkit.
- `raw/cshake_differential.json`: primitive and zone differential results.
- `raw/records-256.jsonl`, `raw/records-512.jsonl`: every warm-up and recorded
  run with counters, timers and paths.
- `scripts/diff_cshake.py`, `scripts/timing_proof.py`,
  `scripts/build_summary.py`: differential, timing and summary builders.
