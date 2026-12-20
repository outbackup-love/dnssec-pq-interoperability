# BIND algorithm 19 draft 07 public evidence — 2026-12-20

Sanitized evidence subset from the public BIND contribution package
`bind-alg19-draft07-public-20261220.tar.gz`, SHA-256
`98e187b2b3883da6510b51cbc51d9271f63acc5260c31510a2cf9dfc84aa7eb1`.

The package patch, changed source files, build instructions and MR description
are linked from `docs/BIND-ALG19.md`. This directory mirrors the selected test
logs and cross-implementation checks; absolute workspace paths in the package
logs were normalized to `<workdir>`.

Recorded 2026-12-19 against BIND base
`9e83bfb09a11aea51eb66212809548f5c0a7fb0d` (tested tree `2e83ffde`, submitted
signed commit `50ded4e4`):

- `TEST-EVIDENCE.md`: result summary and evidence index.
- `crosscheck.txt`: BIND single/batch signing, Mint/Assay draft 07
  verification and Mint draft 07 multi-leaf dedup vs BIND `dnssec-verify`;
  Mint draft 05 rejected.
- `resolver-dedup-check.txt`: crafted condensed-before-ladder response returns
  AD on the fixed build and SERVFAIL on the pre-fix build.
- `unit-final.log`, `system-tests.log`, `unit-asan.log`, `asan-system.log`,
  `unit-nomldsa.log`, `nomldsa-system.log`: local test results (124/124 Meson
  and 53/53 system tests; sanitizer and no-ML-DSA variants).
- `fuzz-run.log`, `fuzz-replay.log`, `asan-fuzz-replay.log`: parser/proof
  fuzzing and replay.
- `oldssl-3.4.1-*`, `providerless-runtime*`: OpenSSL 3.4.1 and runtime
  provider-unavailable builds.
- `lint-suite.txt`, `reuse-lint.txt`, `docs-build.log`, `man-build.log`:
  style, reuse, documentation and man checks.

These are local execution results, not ISC CI. `gitlab.isc.org` requires a
separate ISC account and ISC permission; the GitLab.com fork pipeline is
skipped because `isc-projects/bind9-qa` is absent there.
