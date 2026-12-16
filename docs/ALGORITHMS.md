# Algorithms

Mint and Assay support algorithms **7, 8, 10, 13, 14, 15, 16, 18, 19 and 23**. Algorithm **17** (SM2/SM3) is not implemented.

## Supported algorithms

| Alg | Mnemonic | Algorithm | Reference | Public key | Signature | Signing notes |
|---:|---|---|---|---:|---:|---|
| 7 | `RSASHA1-NSEC3-SHA1` | RSA/SHA-1 with NSEC3 | RFC 5155, RFC 3110 | RFC 3110 | RSA modulus | Test-only signing; RFC 9904 Use Sign is MUST NOT. |
| 8 | `RSASHA256` | RSA/SHA-256 | RFC 5702, RFC 3110 | RFC 3110 | RSA modulus | RSASSA-PKCS1-v1_5 with SHA-256. |
| 10 | `RSASHA512` | RSA/SHA-512 | RFC 5702, RFC 3110 | RFC 3110 | RSA modulus | Same RSA key format as algorithm 8; SHA-512. |
| 13 | `ECDSAP256SHA256` | ECDSA P-256/SHA-256 | RFC 6605 | 64 octets | 64 octets | Uncompressed `x||y` key and `r||s` signature. |
| 14 | `ECDSAP384SHA384` | ECDSA P-384/SHA-384 | RFC 6605 | 96 octets | 96 octets | Uncompressed `x||y` key and `r||s` signature. |
| 15 | `ED25519` | Ed25519 | RFC 8080, RFC 8032 | 32 octets | 64 octets | PureEdDSA over canonical signed data. |
| 16 | `ED448` | Ed448 | RFC 8080, RFC 8032 | 57 octets | 114 octets | PureEdDSA over canonical signed data. |
| 18 | `MLDSA44` | ML-DSA-44 | `draft-westerbaan-dnssec-mldsa` | 1,312 octets | 2,420 octets | ML-DSA-44 over RFC 4034 canonical RRset. OpenSSL deterministic test mode supported. |
| 19 | `MTLMLDSA44` | MTL-ML-DSA-44 | `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` | 1,312 octets | full `0x01` MTL | cSHAKE128 `MTLLEAF` and `MTLINT`, 32-byte SID, 16-byte randomizers, signed ladder and inner ML-DSA-44 signature. |
| 23 | `ECC-GOST12` | GOST R 34.10-2012 256-bit / Streebog-256 | RFC 9558, RFC 7091, RFC 6986, RFC 7836 | 64 octets | 64 octets | TC26 2012 parameter set A. Public key `x||y` little-endian; signature `s||r` big-endian. DS digest type 5. Pure-Python `gost12.py`. |

## Key and DS encoding

- RSA algorithms 7, 8 and 10 use RFC 3110 exponent-length, exponent and modulus encoding.
- ECDSA public keys are raw `x||y`; signatures are raw `r||s` converted from DER with fixed-width big-endian coordinates.
- Ed25519 and Ed448 use raw RFC 8032 public keys and signatures.
- Algorithm 18 publishes the raw 1,312-octet ML-DSA-44 public key and 2,420-octet signature.
- Algorithm 19 publishes the same raw ML-DSA-44 key; ZONEMD uses a separate MTL node set with a distinct SID per draft-05.
- Algorithm 23 publishes the RFC 9558 64-octet public key: 32-octet x followed by 32-octet y, both little-endian. RRSIG signatures are 64 octets: 32-octet s followed by 32-octet r, both big-endian. Private key PEM files use the RFC 9558 private-key layout with algorithm OID 1.2.643.7.1.1.1.1 and parameter set OID 1.2.643.7.1.2.1.1.1. Mint deterministic test signing uses a seeded nonce; normal signing uses `secrets`.
- Mint emits DS records with digest type 2 (SHA-256) for algorithms 7 through 19 and digest type 5 (GOST R 34.11-2012) for algorithm 23 KSKs. Assay checks an expected SHA-256 digest and, for algorithm 23, an expected GOST digest type 5. Chain-ganger matches DS digest types 1 (SHA-1), 2 (SHA-256), 4 (SHA-384) and 5 (GOST R 34.11-2012).

## Not implemented

- **17: SM2 with SM3 (RFC 9563).** SM2 distinguishing-ID ambiguity, OpenSSL SM2 key and DER handling and DNS software support keep this algorithm out of the build. Planned for 0.3.2.

## Algorithm 23 profile

- RFC 9558 is an Informational RFC. The IETF has not analysed the suitability of GOST R 34.10-2012 or GOST R 34.11-2012; the IANA registry fields for algorithm 23 are MAY.
- `gost12.py` implements Streebog-256 (RFC 6986), the GOST R 34.10-2012 256-bit signature scheme with TC26 2012 parameter set A (RFC 7091, RFC 7836), RFC 9558 key/signature serialization and RFC 9558 private-key parsing. Mint and Assay do not depend on the OpenSSL GOST provider.
- Streebog vectors cover RFC 6986 Examples 1 and 2 for both 256-bit and 512-bit output. Signature vectors cover the RFC 7091 section 7 test curve and the RFC 9558 sections 2.2 and 3.1 ZSK, nonce, MX RRSIG and sections 4.1 KSK and DS digest type 5.
- The optional `patches/alg23-unbound-gost.patch` adds algorithm 23 and DS digest type 5 to Unbound through the OpenSSL `gostprov` provider. It loads `default` and `gostprov` programmatically in a dedicated `OSSL_LIB_CTX`, probes Streebog digest, RFC 9215 SPKI decode and RFC 9558 signature verification before advertising support, and frees the provider, digest and library context at daemon shutdown. `OPENSSL_CONF` is not required; `gostprov` must be installed in the OpenSSL module directory. The raw DNSKEY is wrapped as an RFC 9215 SubjectPublicKeyInfo. OpenSSL 4 provider verification of the RFC 9558 signature and patched Unbound validation of all 100 fixture scenarios are recorded under `evidence/alg23-rfc9558-20261216/`.

## Vectors

`fixtures/vectors/` holds a deterministic signed zone and JSON known-answer vectors for each algorithm. `tools/verify-vectors.py` recomputes keys, DNSKEY RDATA, key tags, DS digests, cSHAKE and Merkle paths and every signature with OpenSSL for OpenSSL-backed algorithms and with `gost12.py` for algorithm 23.

| File | Checks | Content |
|---|---:|---|
| `alg7-vectors.json` | 34 | RSA/SHA-1 NSEC3 signing, DNSKEY/DS and every RRSIG. |
| `alg8-vectors.json` | 39 | RSA/SHA-256 and RFC 5702 section 6.1 example. |
| `alg10-vectors.json` | 37 | RSA/SHA-512 and RFC 5702 section 6.2 example. |
| `alg13-vectors.json` | 35 | ECDSA P-256 and RFC 6605 section 6.1 example. |
| `alg14-vectors.json` | 35 | ECDSA P-384 and RFC 6605 section 6.2 example. |
| `alg15-vectors.json` | 38 | Ed25519 keys, DNSKEY/DS and every RRSIG. |
| `alg16-vectors.json` | 38 | Ed448 keys, DNSKEY/DS and every RRSIG. |
| `alg19-vectors.json` | 87 | Algorithms 18 and 19: cSHAKE128, hashes, ladders, DNSKEY/DS and every RRSIG. |
| `alg23-vectors.json` | 67 | Algorithm 23: RFC 6986 Streebog, RFC 7091 test curve, RFC 9558 DNSKEY/key tags/DS type 5/MX signature/deterministic nonce, DNSKEY/DS and every RRSIG. |

Algorithm 7, 8, 10, 15, 16, 18, 19 and 23 outputs regenerate byte for byte. Algorithm 23 vector signing uses the documented test-only deterministic nonce. ECDSA 13 and 14 signatures are randomised and verified. Details: `fixtures/vectors/README.md`.

## Fixtures

`fixtures/algorithms/` holds ten scenarios per algorithm for 7, 8, 10, 13, 14, 15, 16, 18, 19 and 23: `valid`, `expired-a`, `future-a`, `expired-dnskey`, `future-dnskey`, `bad-a`, `bad-dnskey`, `badds`, `nsec3` and `wildcard`. The validation report records 100 scenarios, 0 failed checks with NSD 4.10.1 and patched Unbound 1.21.0; the algorithm 23 scenarios use the OpenSSL `gostprov` provider and the algorithm-23 Unbound patch. See `fixtures/algorithms/README.md`.

`fixtures/policy/` covers 11 mixed-algorithm downgrade and upgrade scenarios with `harden-algo-downgrade` on and off. The validation report records 11 of 11 passing. See `fixtures/policy/README.md`.
