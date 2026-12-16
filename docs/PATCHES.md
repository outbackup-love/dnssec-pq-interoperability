# Patches for the Verisign lab stack

Mint, Assay, Chain-ganger, ZonedUp and Zone-Codecs are independent tools. The files in `patches/` modify the Verisign MTL, ldns, NSD and Unbound forks used to serve and validate the public algorithm-19 lab zones, and add algorithm 17 and algorithm 23 support to Unbound for the algorithm fixture suite.

| Patch | Target | Change |
|---|---|---|
| `alg19-mtl-cshake.patch` | `verisign/MTL` `fa19f72` | Implements SP 800-185 cSHAKE128 and cSHAKE256 in place of the upstream SHAKE placeholder: streaming bytepad, empty-customization SHAKE behaviour, `MTLLEAF` and `MTLINT` dispatch, regenerated tests and known-answer vectors. |
| `alg19-ldns-19.patch` | `mtl-mode-ldns` `29d32aa` | Maps the draft algorithm ID to IANA algorithm 19; full-signature-only signing path. |
| `alg19-nsd-19.patch` | `mtl-mode-nsd` `e8a1293` | Maps algorithm ID to 19; removes condensed and full wire conversion so NSD serves stored RRSIG bytes unchanged. |
| `alg19-unbound-19.patch` | `mtl-mode-unbound` `15e5744` | Adds algorithm 19 to the validator dispatch table. |
| `alg19-unbound-openssl4.patch` | `mtl-mode-unbound` `15e5744` | Replaces direct `ASN1_BIT_STRING` field access in `unbound-anchor.c` with OpenSSL accessors for OpenSSL 4 builds. |
| `alg19-namingo.patch` | Namingo registry | Adds algorithm 19 handling to the DS codec and UI; stores DS rows only, with no RRSIG validation claim. |
| `alg17-unbound-sm2.patch` | `mtl-mode-unbound` `15e5744` after `alg23-unbound-gost.patch` | Adds algorithm 17 (`SM2SM3`) and DS digest type 6 (`SM3`) through the OpenSSL default provider: RFC 9215 SubjectPublicKeyInfo reconstruction from the 64-octet DNSKEY wire key, `EVP_sm3`, DER conversion of the 64-octet `r||s` signature and `EVP_PKEY_CTX_set1_id` with the GM/T default ID `1234567812345678`. SM2/SM3 code is guarded by `OPENSSL_NO_SM2` and `OPENSSL_NO_SM3`. |
| `alg23-unbound-gost.patch` | `mtl-mode-unbound` `15e5744` | Adds algorithm 23 (`ECC-GOST12`) and DS digest type 5 (`GOST R 34.11-2012`) through the OpenSSL `gostprov` provider: dedicated `OSSL_LIB_CTX`, programmatic `default` and `gostprov` loading with mutex-serialized startup and explicit cleanup, capability probe of Streebog digest, RFC 9215 SPKI decode and RFC 9558 signature verification, `md_gost12_256`, RFC 9215 SubjectPublicKeyInfo reconstruction from the 64-octet DNSKEY wire key, and `s||r` signature bytes unchanged. Requires the `gostprov` module; `OPENSSL_CONF` is not required. |
| `opendnssec-alg18.patch` | OpenDNSSEC `2.1.14` (`1f1bea2`) | Adds ML-DSA-44 (algorithm 18) to libhsm/enforcer: PKCS#11 constants, `CKM_ML_DSA_KEY_PAIR_GEN` / `CKP_ML_DSA_44` key generation, `CKA_VALUE` DNSKEY extraction, direct `CKM_ML_DSA` signing with an 8192-byte signature buffer, `ods-hsmutil` ML-DSA generate and DNSKEY checks, and GCC 16 include fixes. Built with SoftHSM `main` `ad79831`; signed `eighteen.queensland.sk8scott.love` passes Assay. |

## Signature path

- **Signing:** patched `ldns-signzone` with MTL and liboqs or OpenSSL signs each algorithm-19 RRSIG as a full `0x01` MTL signature containing the leaf authentication path, signed ladder and inner ML-DSA-44 signature. Every algorithm-19 RRSIG starts with `0x01`.
- **Serving:** patched NSD serves stored RDATA bytes without re-encoding or validity logic.
- **Validation:** patched Unbound verifies the MTL ladder and Merkle path. With `harden-algo-downgrade: yes`, every supported DS algorithm must validate. Its ladder cache compares full ladder bytes.
- **Independent path:** `Assay` and `Chain-ganger` verify signatures, DS digests, chains and denial without Verisign MTL, ldns, NSD or Unbound code.

## Verification notes

- Upstream `mtltest` at `fa19f72` with the cSHAKE patch passes 91 checks with liboqs 0.16.0. Primitive differential checks against pycryptodome cover 276 cases, 135 long-customization cases and 60 hash-node cases with zero mismatches; NIST cSHAKE128 and cSHAKE256 samples match; ASan and UBSan are clean.
- `ldns-verify-zone` can print `OQS_SIG_verify - Failed!` for a corrupted zone and still exit 0 with `Zone is verified and complete`. Its ladder cache keys on SID and leaf rung span and can reuse a valid ladder after a corrupted signed ladder for the same span. Assay and patched Unbound validate full ladder bytes and reject those zones.
- Algorithm 17 patch validation: OpenSSL 3.5.3 CLI and gmssl 3.2.2 verify the RFC 9563 DNSKEY signature, DS digest type 6 and all algorithm 17 vector RRSIGs. Patched Unbound built with OpenSSL 4.0.4 with SM2/SM3 enabled validates the alg17 valid, NSEC3 and wildcard fixtures and returns bogus for each negative fixture; the combined 110-scenario run records 0 failed checks. The patch also applies and compiles against the Fedora 45 OpenSSL 4.0.4 package where `OPENSSL_NO_SM2` and `OPENSSL_NO_SM3` are defined, with the SM2/SM3 code compiled out. Evidence: `evidence/alg17-rfc9563-20261216/`.
- Algorithm 23 patch validation: OpenSSL 4.0.4 `gostprov` verifies the RFC 9558 MX signature, derives the RFC 9558 public keys and computes the DS digest type 5 value. Patched Unbound validates the alg23 valid, NSEC3 and wildcard fixtures and returns bogus for each negative fixture; the combined 110-scenario run records 0 failed checks (the initial algorithm 23 run recorded 100 scenarios). Programmatic loading with `OPENSSL_CONF` unset gives secure algorithm 23 results with the provider available and insecure results with no AD when the provider is absent, while algorithm 8 continues to validate. Evidence: `evidence/alg23-rfc9558-20261216/` and `evidence/alg17-rfc9563-20261216/`.
- Build order and tool versions are in `BUILD.md`. Evidence bundles: `evidence/alg19-audit-20261214/`, `evidence/alg19-cshake-review-20261215/`, `evidence/alg17-rfc9563-20261216/` and `evidence/alg23-rfc9558-20261216/`.
