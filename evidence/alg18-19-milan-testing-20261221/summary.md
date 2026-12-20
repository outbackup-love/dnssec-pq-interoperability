# Onesies (AMD EPYC-Milan) offline test and measurement run

Date: 2026-12-20 UTC. Host: `onesies` (Ubuntu 24.04.5, lab Namingo/BIND host).
All files written on the host are under `<remote-scratch>`; no packages installed and no services changed.

## Host facts

| Fact | Value |
|---|---|
| hostname | onesies |
| kernel | Linux 6.8.0-155-generic x86_64 GNU/Linux |
| os | Ubuntu 24.04.5 LTS |
| python | Python 3.12.3 |
| python_ssl | OpenSSL 3.0.13 30 Jan 2024 |
| openssl | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) |
| gcc | gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0 |
| nproc | 2 |
| cpu_vendor | AuthenticAMD |
| cpu_model | AMD EPYC-Milan Processor |
| loadavg_idle_start | 0.01, 0.02, 0.00 (14:47Z, before tests) |
| loadavg | 1.12 0.74 0.35 1/269 1319269 |
| CPU flags | `fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm rep_good nopl cpuid extd_apicid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm svm cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw topoext perfctr_core ssbd ibrs ibpb stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid rdseed adx smap clflushopt clwb sha_ni xsaveopt xsavec xgetbv1 xsaves clzero xsaveerptr wbnoinvd arat npt nrip_save umip pku ospke rdpid fsrm` |
| OpenSSL ML-DSA | { 2.16.840.1.101.3.4.3.17, id-ml-dsa-44, ML-DSA-44, MLDSA44 }, { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 }, { 2.16.840.1.101.3.4.3.19, id-ml-dsa-87, ML-DSA-87, MLDSA87 } |
| Disk / memory | 48G disk (40G available at start), 3.7 GiB RAM, no swap |

Python `ssl.OPENSSL_VERSION` is OpenSSL 3.0.13 (system lib), while the `openssl` CLI resolved from PATH is `/usr/local/bin/openssl` OpenSSL 3.5.10. The toolkit tests call the CLI and reported ML-DSA-44 support.

## Regression results (toolkit 0.4.1)

Total: 1025 checks across 17 suites; all return codes 0: True.

| Suite | Checks | Wall s | Result |
|---|---:|---:|---|
| test-assay | 126 | 18.611 | PASS 126 checks |
| test-generic-canonical | 111 | 0.592 | PASS 111 checks |
| test-mldsa44 | 79 | 3.193 | PASS 79 checks |
| test-mtl-counters | 23 | 3.768 | PASS 23 checks |
| test-new-records | 83 | 5.809 | PASS 83 checks |
| test-service-auth | 28 | 2.224 | PASS 28 checks |
| vectors-alg10-vectors | 37 | 0.115 | PASS 37 checks: fixtures/vectors/alg10-vectors.json |
| vectors-alg13-vectors | 35 | 0.116 | PASS 35 checks: fixtures/vectors/alg13-vectors.json |
| vectors-alg14-vectors | 35 | 0.125 | PASS 35 checks: fixtures/vectors/alg14-vectors.json |
| vectors-alg15-vectors | 38 | 0.116 | PASS 38 checks: fixtures/vectors/alg15-vectors.json |
| vectors-alg16-vectors | 38 | 0.108 | PASS 38 checks: fixtures/vectors/alg16-vectors.json |
| vectors-alg17-vectors | 78 | 0.196 | PASS 78 checks: fixtures/vectors/alg17-vectors.json |
| vectors-alg19-draft07-vectors | 87 | 0.196 | PASS 87 checks: fixtures/vectors/alg19-draft07-vectors.json |
| vectors-alg19-vectors | 87 | 0.194 | PASS 87 checks: fixtures/vectors/alg19-vectors.json |
| vectors-alg23-vectors | 67 | 0.128 | PASS 67 checks: fixtures/vectors/alg23-vectors.json |
| vectors-alg7-vectors | 34 | 0.115 | PASS 34 checks: fixtures/vectors/alg7-vectors.json |
| vectors-alg8-vectors | 39 | 0.116 | PASS 39 checks: fixtures/vectors/alg8-vectors.json |

## cSHAKE v2 diagnostic

- Differential: 1286 primitive cases, 32840 cSHAKE calls across zones, mismatches 0; fixture vectors 3; prefix direct cases 263; prefix matrix 140 cases / 0 mismatches.
- Concurrency direct: 137600 calls across 5+5 runs, errors 0, all_ok True; prefix setup keccak_f enabled=2, nocount=2.
- Concurrency wrapper counters: calls 5280, output errors 0, C aggregate exact True, Python counters exact True, wall 0.0862 s.
- Concurrency wrapper nocount: calls 5280, output errors 0, C aggregate exact True, wall 0.0513 s.

### Direct ctypes proof workload benchmark (medians, 5 repeats)

| Suite | Variant | Median s | Min s | Max s | Stdev s |
|---|---|---:|---:|---:|---:|
| 256 | c_generic_enabled | 0.04573 | 0.04567 | 0.04586 | 0.00008 |
| 256 | c_generic_nocount | 0.04557 | 0.04547 | 0.04569 | 0.00009 |
| 256 | c_prefix_enabled | 0.02377 | 0.02374 | 0.02381 | 0.00002 |
| 256 | c_prefix_nocount | 0.02381 | 0.02368 | 0.02395 | 0.00011 |
| 512 | c_generic_enabled | 0.10016 | 0.10010 | 0.10029 | 0.00009 |
| 512 | c_generic_nocount | 0.09983 | 0.09964 | 0.10000 | 0.00016 |
| 512 | c_prefix_enabled | 0.05214 | 0.05207 | 0.05218 | 0.00005 |
| 512 | c_prefix_nocount | 0.05203 | 0.05193 | 0.05218 | 0.00010 |

### Timed Assay verify comparison (medians; warm-up 1, recorded repeats 3)

| Suite | Variant | Mode | Verify wall s | Peak RSS KiB | proof_root s | cSHAKE128 s | cSHAKE calls | keccak_f calls | C prefix calls | C generic calls |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 256 | alg19-dedup-256 | python | 4.1033 | 24336 | 3.9319 | 3.9259 | 5138 | 10294 | 0 | 0 |
| 256 | alg19-dedup-256 | c_generic | 0.1951 | 24464 | 0.0343 | 0.0309 | 5138 | 10294 | 0 | 5138 |
| 256 | alg19-dedup-256 | c_prefix | 0.1856 | 24460 | 0.0236 | 0.0201 | 5138 | 5156 | 5138 | 0 |
| 256 | alg19-full-256 | python | 4.3585 | 27600 | 3.9693 | 3.9632 | 5138 | 10294 | 0 | 0 |
| 256 | alg19-full-256 | c_generic | 0.4112 | 27552 | 0.0347 | 0.0311 | 5138 | 10294 | 0 | 5138 |
| 256 | alg19-full-256 | c_prefix | 0.3973 | 27600 | 0.0239 | 0.0204 | 5138 | 5156 | 5138 | 0 |
| 512 | alg19-dedup-512 | python | 8.8777 | 25924 | 8.6181 | 8.6052 | 11282 | 22582 | 0 | 0 |
| 512 | alg19-dedup-512 | c_generic | 0.3183 | 25924 | 0.0752 | 0.0674 | 11282 | 22582 | 0 | 11282 |
| 512 | alg19-dedup-512 | c_prefix | 0.2939 | 25924 | 0.0515 | 0.0438 | 11282 | 11300 | 11282 | 0 |
| 512 | alg19-full-512 | python | 9.3956 | 31916 | 8.7016 | 8.6883 | 11282 | 22582 | 0 | 0 |
| 512 | alg19-full-512 | c_generic | 0.7321 | 31796 | 0.0751 | 0.0673 | 11282 | 22582 | 0 | 11282 |
| 512 | alg19-full-512 | c_prefix | 0.7220 | 31920 | 0.0518 | 0.0441 | 11282 | 11300 | 11282 | 0 |

All timed verify runs returned ok; counters were identical across repeats.

## measure-mtl.py release 0.4.1 (counts 16,64,256; warm-up 1; repeats 3)

OpenSSL: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); generated 2026-12-20T14:56:22Z; all_ok True.

| RRsets | Variant | Sign s | Verify s | ZONEMD s | Peak RSS KiB | RRSIGs | Full/condensed | Unique ladders | RRSIG KiB | Zone KiB |
|---:|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| 16 | alg18 | 0.2855 | 0.4362 | 0.1028 | 23296 | 40 | 40/0 | 0 | 94.53 | 135.96 |
| 16 | alg19-full | 0.1512 | 0.2762 | 0.1099 | 23168 | 40 | 40/0 | 3 | 105.34 | 150.33 |
| 16 | alg19-dedup | 0.1497 | 0.2588 | 0.0496 | 22912 | 40 | 3/37 | 3 | 12.99 | 27.18 |
| 64 | alg18 | 0.8154 | 1.3265 | 0.2604 | 23928 | 136 | 136/0 | 0 | 321.41 | 453.44 |
| 64 | alg19-full | 0.3169 | 0.9916 | 0.2894 | 24108 | 136 | 136/0 | 3 | 363.59 | 509.68 |
| 64 | alg19-dedup | 0.3115 | 0.9028 | 0.0739 | 23168 | 136 | 3/133 | 3 | 31.61 | 67.04 |
| 256 | alg18 | 2.9328 | 4.8874 | 0.9030 | 27036 | 520 | 520/0 | 0 | 1228.91 | 1723.53 |
| 256 | alg19-full | 0.9563 | 4.3024 | 1.0091 | 27356 | 520 | 520/0 | 3 | 1408.59 | 1963.77 |
| 256 | alg19-dedup | 0.9505 | 4.0870 | 0.1754 | 24168 | 520 | 3/517 | 3 | 118.11 | 243.13 |

Measured counters/timers are in `measure/measure.md` and `measure/measure.json`.

## Limits and caveats

- Target host is a 2 vCPU KVM guest exposing CPU model "AMD EPYC-Milan Processor" via guest CPUID; not a bare-metal EPYC-Milan measurement.
- Shared cloud host; co-tenant CPU contention and host steal were not measured. Idle load average before work was 0.01-0.04; load rose during sequential single-process runs and the 1-minute load average reached about 1.1 at the end.
- Onesies is a lab Namingo/BIND host running normal services (redis, fail2ban, systemd, sshd); no services, zones, packages, or system configuration were changed.
- Only <remote-scratch> was written; no cleanup outside that directory and no package installs or restarts.
- One test/benchmark process at a time; Python/OpenSSL versions are the host versions (Python 3.12.3, /usr/local/bin/openssl 3.5.10).
- measure-mtl.py and timing_proof_v2.py include Python and OpenSSL process startup in wall times; these are local toolkit measurements, not DNS traffic measurements.
- cSHAKE timing uses 1 warm-up + 3 recorded repeats per variant/mode for 256 and 512 RRsets; no five-sweep repetition.
- Direct ctypes benchmark uses 1 warm-up + 5 alternating repeats per variant; counters/invariants were verified in the same runs.
- cSHAKE v2 diagnostic is a local diagnostic copy; not an upstream toolkit change. Differential and timing records are in cshake/raw and cshake/logs.
- The exact regression suites run are listed in the table above and in regression/; optional external-tool checks such as BIND, ldns, gmssl and live DNS were not run.

## Output files

- `summary.json`, `summary.md` - this summary and machine-readable data.
- `host-facts.txt`, `host-facts-raw.txt` - captured host facts and lscpu output.
- `regression/` - per-suite logs and status files.
- `cshake/raw/`, `cshake/logs/` - cSHAKE v2 differential, concurrency, direct benchmark and timed verify records/logs.
- `measure/measure.json`, `measure/measure.md` - measure-mtl raw summary.
- `regression-console.log`, `cshake-quick-console.log`, `cshake-bench-console.log`, `cshake-timing-256-console.log`, `cshake-timing-512-console.log`, `measure-console.log` - console captures.
