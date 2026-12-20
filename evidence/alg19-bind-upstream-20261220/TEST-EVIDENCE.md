# Test evidence

Recorded 2026-12-19 against BIND base `9e83bfb09a11aea51eb66212809548f5c0a7fb0d`.
The tested and reviewed code tree was commit `2e83ffde`; the submitted signed
commit is `50ded4e4` with identical tree content after the author, committer
and DCO sign-off rewrite. These are local execution results; they have not been
rerun by ISC CI.

Absolute workspace paths in the copied logs under `evidence/` are normalized to
`<workdir>`. Test names, timestamps, counts and outcomes are unchanged.

## Result summary

| Check | Result | Evidence |
| --- | --- | --- |
| GCC 16.2.1 / OpenSSL 3.5.3 full Meson suite | 124/124 passed | `evidence/unit-final.log` |
| GCC targeted unit tests (`dst`, `mtl`, `mtl_batch`) | dst 17 passed + 1 skipped; mtl 9/9; mtl_batch 6/6 | `evidence/unit-dst.log`, `evidence/unit-mtl.log`, `evidence/unit-mtl-batch.log` |
| GCC system tests (`mldsa`, `mtlmldsa`, `mtlprovider`) | 53/53 passed, 22.81s, 4 warnings | `evidence/system-tests.log` |
| Clang 23.1.6 ASan+UBSan full Meson suite | 124/124 passed | `evidence/unit-asan.log` |
| Clang 23.1.6 ASan+UBSan system tests | 53/53 passed | `evidence/asan-system.log` |
| No-`HAVE_OPENSSL_MLDSA44` full Meson suite | 124/124 passed; ML-DSA tests skip cleanly | `evidence/unit-nomldsa.log` |
| No-`HAVE_OPENSSL_MLDSA44` system tests | 2 passed (`mtlprovider`), 51 skipped | `evidence/nomldsa-system.log` |
| OpenSSL 3.4.1 build | compiles without ML-DSA define; keygen clean `unsupported algorithm`; unit/system skip ML-DSA cases cleanly | `evidence/oldssl-3.4.1-*` |
| Runtime provider-unavailable build | keygen clean `unsupported algorithm`; mtl 9/9; mtl_batch 0 + 6 skipped; fuzz replay passed; system 2 passed + 51 skipped | `evidence/providerless-runtime*` |
| MTL parser/proof fuzzing | 9,785 libFuzzer+ASan+UBSan executions, no findings | `evidence/fuzz-run.log` |
| Fuzz corpus replay | normal and ASan replay passed | `evidence/fuzz-replay.log`, `evidence/asan-fuzz-replay.log` |
| Project lint suite | 9/9 passed | `evidence/lint-suite.txt` |
| `reuse lint` | 5705/5705 compliant | `evidence/reuse-lint.txt` |
| Docs: Sphinx 9.2.0 ARM and man | passed without warnings | `evidence/docs-build.log`, `evidence/man-build.log` |
| External interoperability | BIND single/batch pass draft 07 verifier; independent multi-leaf dedup zone passes BIND verification; draft 05 rejected as expected | `evidence/crosscheck.txt` |
| Deduplicated response validation | condensed-before-ladder response validates with `ad` on fixed build; pre-fix build returned SERVFAIL | `evidence/resolver-dedup-check.txt` |

## Regression coverage added for review findings

The `mtlmldsa` system suite includes explicit tests for the issues raised in
external review:

- `test_ladder_preverify_respects_validations_quota`
- `test_zoneverify_33_ladders_and_condensed_reuse`
- `test_keytag_collision_preverify`
- `test_cold_cache_downstream_expanded_signature`
- `test_dedup_resolver_condensed_before_ladder`

Additional unit coverage includes dynamic ladder contexts with 33 ladders, a
4,196-byte ladder, concurrent context use across 8 threads and 40 ladders,
exact signed-tail reuse and altered-tail rejection, and provider-unavailable
error behavior.

## Evidence files included

`evidence/` contains:

- Full Meson logs: `unit-final.log`, `unit-asan.log`, `unit-nomldsa.log`.
- Targeted logs: `unit-dst.log`, `unit-mtl.log`, `unit-mtl-batch.log`,
  ASan and no-ML-DSA variants.
- System-test logs: `system-tests.log`, `asan-system.log`,
  `nomldsa-system.log`, and OpenSSL 3.4.1/runtime-provider variants.
- Compatibility notes and logs: `oldssl-3.4.1-build-info.txt`,
  `oldssl-3.4.1-keygen.log`, `providerless-runtime.md`,
  `providerless-runtime-keygen.log`, `providerless-runtime-fuzz-replay.log`.
- Fuzz logs: `fuzz-run.log`, `fuzz-replay.log`, `asan-fuzz-replay.log`.
- Lint/docs logs: `lint-suite.txt`, `reuse-lint.txt`, `docs-build.log`,
  `man-build.log`.
- Interoperability/validation: `crosscheck.txt`,
  `resolver-dedup-check.txt`.
