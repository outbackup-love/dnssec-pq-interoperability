# Runtime ML-DSA provider-unavailable test (finding 4.4)

Purpose: compile the HAVE_OPENSSL_MLDSA44 code paths against OpenSSL 3.5.3 headers, then run against the OpenSSL 3.4.1 runtime library whose default provider has no ML-DSA-44, so provider fetches fail at runtime even though the code is compiled.

Build directory: <workdir>/build-providerless
Custom pkg-config files: <workdir>/scratch/runtime-unavail/{libcrypto,libssl}.pc (includedir=/usr/include, libdir=<openssl-3.4.1>/lib, version 3.5.3)

## Compile-time define
#define HAVE_OPENSSL_MLDSA44 1

## Linked runtime library
	libcrypto.so.3 => <openssl-3.4.1>/lib/libcrypto.so.3 (0x00007f0a0aa00000)

## Runtime keygen failures
dnssec-keygen -a MTLMLDSA44:
dnssec-keygen: fatal: unsupported algorithm: MTLMLDSA44
dnssec-keygen -a MLDSA44 / -a 19 are checked by mtlprovider (both cleanly unsupported).

## Results
- mtl unit: 9/9 passed; mtl_batch: 0 passed, 6 skipped; fuzz replay: passed.
- mtlprovider system tests: 2 passed (MTLMLDSA44/19/MLDSA44 clean unsupported; ECDSA DNSSEC sign+verify works).
- Logs: providerless-runtime-system.log, providerless-runtime-unit-*.log, providerless-runtime-keygen.log, providerless-runtime-fuzz-replay.log.
