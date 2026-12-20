# Algorithm 17 (RFC 9563) evidence — 2026-12-16

Scope: algorithm 17 (`SM2SM3`, SM2 signatures with SM3, RFC 9563) in Mint,
Assay, Chain-ganger and the optional Unbound validator patch. No private
production keys or credentials are included.

## Implementation

- `sm2.py` implements SM3 (GB/T 32905-2016, GM/T 0004-2012), the SM2
  signature scheme on the RFC 9563 curve (GB/T 32918, GM/T 0003), RFC 9563
  DNSKEY (`x||y`, 64 octets) and RRSIG (`r||s`, 64 octets) encodings, SM2
  private-key decoding (PKCS#8, SEC1 and OpenSSL `SM2 PRIVATE KEY` PEM forms)
  and the GM/T default distinguishing ID `1234567812345678` used by the
  RFC 9563 example and the DNSSEC profile. Mint and Assay do not require the
  OpenSSL SM2 implementation.
- Mint emits DS digest type 6 (SM3) for algorithm 17 KSKs; Assay verifies
  SHA-256 and algorithm 17 digest type 6. Chain-ganger matches DS digest type
  6. Mint enforces the RFC 9563 section 5 NSEC3 restriction for algorithm 17:
  iterations 0 and an empty salt.
- `patches/alg17-unbound-sm2.patch` applies after
  `patches/alg23-unbound-gost.patch`. It adds algorithm 17 (`SM2SM3`) and
  DS digest type 6 (`SM3`) to Unbound using the OpenSSL default provider:
  RFC 9215 SubjectPublicKeyInfo reconstruction from the 64-octet DNSKEY wire
  key, `EVP_sm3`, DER conversion of the 64-octet `r||s` signature and
  `EVP_PKEY_CTX_set1_id` with `1234567812345678`. The SM2/SM3 code paths are
  guarded by `OPENSSL_NO_SM2` and `OPENSSL_NO_SM3`.

## Independent checks

- RFC 9563 example values verified with OpenSSL 3.5.3 and gmssl 3.2.2:
  private key to 64-octet public key, DNSKEY RRSIG over the canonical RRset
  containing the KSK (tag 27215) and ZSK (tag 65042), and DS digest type 6
  `86671f82dd872e4ee73647a95dff7fd0af599ff8a43ffa26c9a2593091653c0e`
  (SM3 of `example.net.` | KSK DNSKEY RDATA; the printed RFC example shows
  owner `example.`). The RFC DNSKEY excerpt omits the KSK DNSKEY line.
- `fixtures/vectors/alg17-vectors.json` passes 78 checks covering SM3
  vectors, RFC 9563 key derivation, key tags, DS digest type 6, signing
  message, ZA, digest, RFC signature and all 7 Mint-signed RRSIGs. Each
  RRSIG is verified by pure-Python `sm2.py` and the OpenSSL CLI with explicit
  `distid:1234567812345678`.
- `tests/test-sm2-external.py` passes 30 checks with gmssl 3.2.2: SM3
  vectors, RFC 9563 signature and DS, all 7 vector RRSIGs, vector DS digests,
  fixed-nonce signing agreement, OpenSSL SM2 key generation/parsing, P-256
  rejection, Mint/Assay interoperability with an OpenSSL-generated SM2 key
  and RFC 9563 NSEC3 parameter rejection. Log: `gmssl-validation.txt`.
- OpenSSL 3.5.3 CLI verification of the RFC 9563 RRSIG, RFC DS digest, all 7
  Mint RRSIGs and both vector KSK DS digests is recorded in
  `openssl-validation.txt` by `verify-openssl-sm2.py`.
- Algorithm fixture validation with NSD 4.10.1 and patched Unbound 1.21.0 on
  lab host: 110 scenarios, 0 failed checks against the committed
  `fixtures/algorithms` tree. Algorithm 23 used the OpenSSL 4.0.4 `gostprov`
  provider; algorithm 17 used a lab-built OpenSSL 4.0.4 with SM2 and SM3
  enabled because the Fedora 45 package is configured with
  `OPENSSL_NO_SM2` and `OPENSSL_NO_SM3`. The same patch also applies and
  compiles against the Fedora OpenSSL 4.0.4 package with the SM2/SM3 code
  compiled out (`system-openssl-build.txt`). Summary:
  `fixture-validation.txt`; full report:
  `fixtures/algorithms/validation-report.json`.
- The 110-scenario fixture run used the preceding `fixtures/algorithms`
  scenarios for algorithms 7, 8, 10, 13, 14, 15, 16, 18, 19 and 23 and the
  new algorithm 17 scenarios. Algorithm 17 valid,
  NSEC3 and wildcard scenarios validate with AD; expired, future, corrupted
  RRSIG and wrong DS scenarios are bogus.

## Files

- `verify-openssl-sm2.py`: OpenSSL CLI checks for RFC 9563 and vector data.
- `openssl-validation.txt`: captured OpenSSL 3.5.3 CLI result.
- `gmssl-validation.txt`: captured gmssl 3.2.2 external test result.
- `unbound-build.txt`: lab OpenSSL 4.0.4 build, Unbound link and validation
  command details.
- `system-openssl-build.txt`: compile check with the Fedora OpenSSL package.
- `fixture-validation.txt`: 110-scenario summary from the patched Unbound run.
