# Algorithms

Mint and Assay support algorithms **7, 8, 10, 13, 14, 15, 16, 18 and 19**. Algorithms **17** (SM2/SM3) and **23** (GOST R 34.10-2012) are not implemented.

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

## Key and DS encoding

- RSA algorithms 7, 8 and 10 use RFC 3110 exponent-length, exponent and modulus encoding.
- ECDSA public keys are raw `x||y`; signatures are raw `r||s` converted from DER with fixed-width big-endian coordinates.
- Ed25519 and Ed448 use raw RFC 8032 public keys and signatures.
- Algorithm 18 publishes the raw 1,312-octet ML-DSA-44 public key and 2,420-octet signature.
- Algorithm 19 publishes the same raw ML-DSA-44 key; ZONEMD uses a separate MTL node set with a distinct SID per draft-05.
- Mint emits DS records with digest type 2 (SHA-256). Assay checks an expected SHA-256 digest. Chain-ganger matches DS digest types 1 (SHA-1), 2 (SHA-256) and 4 (SHA-384).

## Not implemented

- **17: SM2 with SM3 (RFC 9563).** SM2 distinguishing-ID ambiguity, OpenSSL SM2 key and DER handling and DNS software support keep this algorithm out of the build.
- **23: GOST R 34.10-2012 / GOST R 34.11-2012 (RFC 9558).** Needs a GOST provider or independent implementation. The OpenSSL 3.5 default provider on the lab host does not provide GOST.

## Vectors

`fixtures/vectors/` holds a deterministic signed zone and JSON known-answer vectors for each algorithm. `tools/verify-vectors.py` recomputes keys, DNSKEY RDATA, key tags, DS digests, cSHAKE and Merkle paths and every signature with OpenSSL.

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

Algorithm 7, 8, 10, 15, 16, 18 and 19 outputs regenerate byte for byte. ECDSA 13 and 14 signatures are randomised and verified. Details: `fixtures/vectors/README.md`.

## Fixtures

`fixtures/algorithms/` holds ten scenarios per algorithm for 7, 8, 10, 13, 14, 15, 16, 18 and 19: `valid`, `expired-a`, `future-a`, `expired-dnskey`, `future-dnskey`, `bad-a`, `bad-dnskey`, `badds`, `nsec3` and `wildcard`. The validation report records 90 scenarios, 0 failed checks with patched NSD 4.10.1 and Unbound 1.21.0. See `fixtures/algorithms/README.md`.

`fixtures/policy/` covers 11 mixed-algorithm downgrade and upgrade scenarios with `harden-algo-downgrade` on and off. The validation report records 11 of 11 passing. See `fixtures/policy/README.md`.
