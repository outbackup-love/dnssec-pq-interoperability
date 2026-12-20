# Algorithm 23 (RFC 9558) evidence — 2026-12-16

Scope: algorithm 23 (`ECC-GOST12`, GOST R 34.10-2012 256-bit with TC26 2012
parameter set A and Streebog-256) in Mint, Assay and the optional Unbound
validator patch. No private production keys or credentials are included.

## Implementation

- `gost12.py` implements Streebog-256/512 (RFC 6986), the GOST R 34.10-2012
  256-bit signature scheme with TC26 2012 parameter set A (RFC 7091,
  RFC 7836), RFC 9558 DNSKEY/RRSIG/DS encodings and RFC 9558 private-key
  decoding. Mint and Assay do not require an OpenSSL GOST provider.
- Mint emits DS digest type 5 (GOST R 34.11-2012) for algorithm 23 KSKs;
  Assay verifies SHA-256 and algorithm 23 digest type 5.
- `patches/alg23-unbound-gost.patch` adds algorithm 23 and DS digest type 5 to
  Unbound through the OpenSSL `gostprov` provider. Initialization uses a
  dedicated `OSSL_LIB_CTX`, loads `default` and `gostprov` programmatically,
  is serialized with a mutex, probes the actual Streebog digest, RFC 9215 SPKI
  decode and RFC 9558 signature verification operations, and releases the
  provider, digest and library context from `daemon_delete` on shutdown.
  `OPENSSL_CONF` is not required; the provider module must be installed in
  the OpenSSL module directory (or made findable with `OPENSSL_MODULES`).
  The provider decodes the 64-octet DNSKEY public key through the RFC 9215
  SubjectPublicKeyInfo representation; the patch uses the 32-octet prefix with
  the OCTET STRING wrapper, `md_gost12_256` via `EVP_MD_fetch` in the dedicated
  library context, and RFC 9558 `s||r` signature bytes unchanged.

## Independent checks

- OpenSSL 4.0.4 with `gostprov` (gost-engine master `a7e5b58`, provider module
  built on lab host in `<remote-home>/alg23-lab`) reproduces RFC 6986 Streebog
  digests, derives the RFC 9558 ZSK public key, verifies the RFC 9558 MX
  signature, computes the RFC 9558 KSK DS digest type 5 and verifies all 7
  Mint-signed algorithm 23 RRSIGs in `fixtures/vectors/vector.test.alg23.signed`.
  Log: `openssl-provider.txt`.
- `fixtures/vectors/alg23-vectors.json` passes 67 checks covering RFC 6986
  Examples 1 and 2 (256 and 512 bits), the RFC 7091 section 7 test curve and
  signature example, RFC 9558 key tags 47355 and 29468, the section 3.1 MX
  signature with its fixed nonce, section 4.1 DS digest type 5, DNSKEY/DS
  reconstruction and every RRSIG in the algorithm 23 vector zone.
- Algorithm fixture validation with NSD 4.10.1 and patched Unbound 1.21.0
  built with `patches/alg23-unbound-gost.patch` and the OpenSSL 4.0.4
  `gostprov` provider: 100 scenarios, 0 failed checks against the committed
  `fixtures/algorithms` tree. Algorithm 23 valid, NSEC3 and wildcard scenarios
  validate with AD; expired, future, corrupted RRSIG and wrong DS scenarios
  are bogus. Summary: `fixture-validation.txt`; full report:
  `fixtures/algorithms/validation-report.json`. The full run used an
  `OPENSSL_CONF` containing only Fedora's `rh-allow-sha1-signatures = yes`
  property for the algorithm 7 fixture pair and no `gostprov` entry.
- Programmatic provider loading tests on lab host (`provider-loading.txt`):
  with `OPENSSL_CONF` unset and the provider module path supplied only for the
  lab build, algorithm 23 validates with AD and logs
  `verify result: sec_status_secure`; with no provider available algorithm 23
  is insecure (no AD) while algorithm 8 still validates with AD.

## Files

- `verify-openssl-gostprov.py`: verifies algorithm 23 RRSIGs in a Mint-signed
  zone with OpenSSL `gostprov` and the RFC 9215 SPKI wrapper.
- `openssl-provider.txt`: captured OpenSSL 4.0.4 provider outputs.
- `fixture-validation.txt`: 100-scenario summary from the patched Unbound run.
- `provider-loading.txt`: programmatic provider loading and fallback checks.
