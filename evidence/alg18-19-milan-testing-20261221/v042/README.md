# Toolkit 0.4.2 verification on EPYC-Milan Onesies — 2026-12-21

Second check on the same Onesies host (`<remote-scratch>/v042-toolkit`) after
the 0.4.2 name-codec, ZonedUp, parser and native cSHAKE128 changes. Only the
host scratch directory was written; no packages, services, zones or system
configuration changed.

- Offline suites pass: generic canonical 127, assay 126, ML-DSA-44/MTL 85
  (includes building `csrc/mtlcshake.c` and native/Python differential),
  MTL counters 25, new records 83, service-auth 28, operator-report 38,
  chain-ganger 9, DS digest 13, DHCID 12, OpenPGP RFC 9980 6 and algorithm-19
  vectors 87. See `regression.txt`.
- Native cSHAKE128 benchmark (`--hash-backend native`, `libmtlcshake.so` built
  on Onesies with gcc 13.3.0; one warm-up and 3 recorded repeats; all
  `ok: true`):
  - 256 dedup 0.1369 s wall, 256 full 0.1501 s;
  - 512 dedup 0.1965 s wall, 512 full 0.2237 s;
  - 512 parse 0.0148/0.0357 s, `proof_root` 0.0502/0.0505 s, cSHAKE 0.0423/0.0426 s;
  - counters 11,282 cSHAKE calls and 11,300 `keccak_f` per 512 verification;
    signed-ladder parses 3 with `ladder_decode_skipped_cached` 2,061 on 512 full.
  Raw summary: `bench-native-v042-summary.json`; console: `bench-native-v042.log`.
- These are local observations on a shared 2 vCPU KVM guest; guest CPUID is
  point-in-time and no resolver throughput is claimed.
