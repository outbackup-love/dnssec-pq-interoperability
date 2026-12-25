# Algorithms

Mint and Assay support algorithms **5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23**. `GoJoe` covers the full draft-jabley-regext-allowable-dnssec-parameters-03 allowlist, including private algorithms **253** (`PRIVATEDNS`) and **254** (`PRIVATEOID`), and the RFC 9904/9905/9906, RFC 10026, RFC 9276 and RFC 8976 gates in `docs/POLICY-GATES.md`.

## Supported algorithms

| Alg | Mnemonic | Algorithm | Reference | Public key | Signature | Signing notes |
|---:|---|---|---|---:|---:|---|
| 5 | `RSASHA1` | RSA/SHA-1 | RFC 3110, RFC 4034 | RFC 3110 | RSA modulus | Test-only signing; RFC 9905 Use Signing is MUST NOT; Mint requires `--allow-legacy`. |
| 7 | `RSASHA1-NSEC3-SHA1` | RSA/SHA-1 with NSEC3 | RFC 5155, RFC 3110 | RFC 3110 | RSA modulus | Test-only signing; RFC 9905 Use Signing is MUST NOT; Mint requires `--allow-legacy`. |
| 8 | `RSASHA256` | RSA/SHA-256 | RFC 5702, RFC 3110 | RFC 3110 | RSA modulus | RSASSA-PKCS1-v1_5 with SHA-256. |
| 10 | `RSASHA512` | RSA/SHA-512 | RFC 5702, RFC 3110 | RFC 3110 | RSA modulus | Same RSA key format as algorithm 8; SHA-512. |
| 13 | `ECDSAP256SHA256` | ECDSA P-256/SHA-256 | RFC 6605 | 64 octets | 64 octets | Uncompressed `x||y` key and `r||s` signature. |
| 14 | `ECDSAP384SHA384` | ECDSA P-384/SHA-384 | RFC 6605 | 96 octets | 96 octets | Uncompressed `x||y` key and `r||s` signature. |
| 15 | `ED25519` | Ed25519 | RFC 8080, RFC 8032 | 32 octets | 64 octets | PureEdDSA over canonical signed data. |
| 16 | `ED448` | Ed448 | RFC 8080, RFC 8032 | 57 octets | 114 octets | PureEdDSA over canonical signed data. |
| 17 | `SM2SM3` | SM2 with SM3 | RFC 9563, GB/T 32918, GB/T 32905 | 64 octets | 64 octets | SM2 curve, GM/T default distinguishing ID `1234567812345678`; public key `x||y`, signature `r||s` big-endian. DS digest type 6 (SM3). Pure-Python `sm2.py`. |
| 18 | `MLDSA44` | ML-DSA-44 | `draft-westerbaan-dnssec-mldsa` | 1,312 octets | 2,420 octets | ML-DSA-44 over RFC 4034 canonical RRset. OpenSSL deterministic test mode supported. |
| 19 | `MTLMLDSA44` | MTL-ML-DSA-44 | `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07` (default); `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` via `--mtl-draft 05` | 1,312 octets | full MTL: draft 07 no type octet, draft 05 `0x01` prefix | cSHAKE128 `MTLLEAF` and `MTLINT`, 32-byte SID, 16-byte randomizers, signed ladder and inner ML-DSA-44 signature; draft 07 verifier retains per-key ladders by exact tail and accepts relative-offset unaligned rungs. |
| 23 | `ECC-GOST12` | GOST R 34.10-2012 256-bit / Streebog-256 | RFC 9558, RFC 7091, RFC 6986, RFC 7836 | 64 octets | 64 octets | TC26 2012 parameter set A. Public key `x||y` little-endian; signature `s||r` big-endian. DS digest type 5. Pure-Python `gost12.py`. |

## Key and DS encoding

- RSA algorithms 5, 7, 8 and 10 use RFC 3110 exponent-length, exponent and modulus encoding.
- ECDSA public keys are raw `x||y`; signatures are raw `r||s` converted from DER with fixed-width big-endian coordinates.
- Ed25519 and Ed448 use raw RFC 8032 public keys and signatures.
- Algorithm 17 publishes the RFC 9563 64-octet public key `x||y` (32-octet big-endian coordinates). RRSIG signatures are 64 octets `r||s` (each 32 octets big-endian). Private key files use PKCS#8, SEC1 or OpenSSL `SM2 PRIVATE KEY` PEM/DER encoding with the SM2 curve OID `1.2.156.10197.1.301`. Signing and verification use the GM/T default distinguishing ID `1234567812345678`, the value used by the RFC 9563 example. Mint deterministic test signing uses a seeded nonce; normal signing uses `secrets`.
- Algorithm 18 publishes the raw 1,312-octet ML-DSA-44 public key and 2,420-octet signature.
- Algorithm 19 publishes the same raw ML-DSA-44 key; ZONEMD uses a separate MTL node set with a distinct SID per the selected draft. Mint, Assay, Chain-ganger and Operator-Report default to `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07` framing: the type octet is omitted and the signature starts with the condensed Flags field (`0x0000`). `--mtl-draft 05` selects `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` framing with the leading `0x01` MTL-Type octet. Draft 07 full signatures are supported by all four tools; `Mint --mtl-dedup` emits a verifier fixture with one full signature and later condensed signatures for a node set. Assay pre-authenticates all full signed ladders, keys its cache by SID and public key, retains every authenticated exact tail, accepts condensed RRSIGs in any file order, reuses an exact authenticated tail, re-verifies altered tails, and expands condensed signatures with `mldsa44.mtl_expand`. Draft 07 ladder rungs must be strictly ascending, non-overlapping and unique; rung proof offsets are relative to `rung_left`, so unaligned perfect-binary rungs such as `(1,2)` are accepted, and 64 siblings cover the full index space. Mint and Assay exclude duplicate RRs from the canonical RRset. Draft 07 deterministic test seeds bind SID/randomizers to the key; draft 05 deterministic output remains frozen. Draft 07 patch copies are in `patches/draft07/`; the draft 07 Unbound and ldns patches validate Flags `0x0000`, signed-ladder structure and exact signature length. The native BIND draft 07 implementation and its interoperability limits are in `docs/BIND-ALG19.md`; server and zone steps are in `docs/MTL-DRAFT-07.md`.
- Algorithm 23 publishes the RFC 9558 64-octet public key: 32-octet x followed by 32-octet y, both little-endian. RRSIG signatures are 64 octets: 32-octet s followed by 32-octet r, both big-endian. Private key PEM files use the RFC 9558 private-key layout with algorithm OID 1.2.643.7.1.1.1.1 and parameter set OID 1.2.643.7.1.2.1.1.1. Mint deterministic test signing uses a seeded nonce; normal signing uses `secrets`.
- Mint emits DS records with digest type 2 (SHA-256) by default for algorithms 5, 7 through 16, 18 and 19, digest type 6 (SM3) for algorithm 17 KSKs and digest type 5 (GOST R 34.11-2012) for algorithm 23 KSKs. `--ds-digest` selects one or more digest types from 1, 2, 4, 5 and 6; the GoJoe `signing` and `epp` profiles allow 2, 4, 5 and 6, and digest type 1 requires `--allow-legacy` (RFC 9905 delegation MUST NOT). `dsdigest.py` provides DS digest types 1 (SHA-1), 2 (SHA-256), 4 (SHA-384), 5 (GOST R 34.11-2012) and 6 (SM3) and exact DNSKEY matching for Assay, Chain-ganger and Operator-Report; type 1 remains for legacy validation. Assay accepts either a digest-only expected value or complete DS records with `--ds-file`, checking tag, algorithm, digest type, digest and exact matching DNSKEY signer; Chain-ganger and Operator-Report skip non-matching or unsupported DS records when another DS in the RRset matches a child key.

## Algorithm 17 profile

- RFC 9563 defines algorithm 17 as SM2 signing with SM3 hashing and DS digest type 6 as SM3. It does not state the SM2 distinguishing ID; the RFC example verifies with the GM/T default ASCII ID `1234567812345678`, which the tools use explicitly. OpenSSL CLI verification and signing require the matching `-sigopt distid:1234567812345678` (or `-pkeyopt distid:1234567812345678` for `pkeyutl`).
- `sm2.py` implements SM3 (GB/T 32905-2016, GM/T 0004-2012), the SM2 signature scheme on the RFC 9563 curve (GB/T 32918, GM/T 0003), RFC 9563 key and signature serialization, and private-key decoding. Mint and Assay do not depend on OpenSSL SM2/SM3 support.
- Mint enforces RFC 9563 section 5 for algorithm 17 when NSEC3 is used: iterations MUST be 0 and salt MUST be empty.
- The RFC 9563 example prints a DS owner of `example.` whose digest is SM3 of the `example.net.` name and KSK RDATA, and its DNSKEY excerpt omits the KSK DNSKEY needed by the DNSKEY RRSIG. The vector file records both keys (KSK tag 27215, ZSK tag 65042) and the verified canonical signing input.
- The optional `patches/alg17-unbound-sm2.patch` applies after `patches/alg23-unbound-gost.patch` and adds algorithm 17 and DS digest type 6 to Unbound through the OpenSSL default provider. It reconstructs an RFC 9215 SubjectPublicKeyInfo from the 64-octet DNSKEY wire key, uses `EVP_sm3`, converts `r||s` to DER and sets the SM2 ID `1234567812345678` with `EVP_PKEY_CTX_set1_id`. The SM2/SM3 code is guarded by `OPENSSL_NO_SM2` and `OPENSSL_NO_SM3`. OpenSSL 3.5.3 CLI, gmssl 3.2.2 and patched Unbound validation of all 110 fixture scenarios are recorded under `evidence/alg17-rfc9563-20261216/`.

## Algorithm 23 profile

- RFC 9558 is an Informational RFC. The IETF has not analysed the suitability of GOST R 34.10-2012 or GOST R 34.11-2012; the IANA registry fields for algorithm 23 are MAY.
- `gost12.py` implements Streebog-256 (RFC 6986), the GOST R 34.10-2012 256-bit signature scheme with TC26 2012 parameter set A (RFC 7091, RFC 7836), RFC 9558 key/signature serialization and RFC 9558 private-key parsing. Mint and Assay do not depend on the OpenSSL GOST provider.
- Streebog vectors cover RFC 6986 Examples 1 and 2 for both 256-bit and 512-bit output. Signature vectors cover the RFC 7091 section 7 test curve and the RFC 9558 sections 2.2 and 3.1 ZSK, nonce, MX RRSIG and sections 4.1 KSK and DS digest type 5.
- The optional `patches/alg23-unbound-gost.patch` adds algorithm 23 and DS digest type 5 to Unbound through the OpenSSL `gostprov` provider. It loads `default` and `gostprov` programmatically in a dedicated `OSSL_LIB_CTX`, probes Streebog digest, RFC 9215 SPKI decode and RFC 9558 signature verification before advertising support, and frees the provider, digest and library context at daemon shutdown. `OPENSSL_CONF` is not required; `gostprov` must be installed in the OpenSSL module directory. The raw DNSKEY is wrapped as an RFC 9215 SubjectPublicKeyInfo. OpenSSL 4 provider verification of the RFC 9558 signature and patched Unbound validation (initial 100-scenario run) are recorded under `evidence/alg23-rfc9558-20261216/`; the combined algorithm 17 and 23 run records 110 scenarios under `evidence/alg17-rfc9563-20261216/`.

## Private algorithms 253 and 254

RFC 4034 Appendix A.1 defines the private-use algorithm framing:

- **253 (`PRIVATEDNS`)**: the DNSKEY public key area and RRSIG signature area begin with an uncompressed DNS wire name designating the private algorithm; the remainder is the private algorithm data.
- **254 (`PRIVATEOID`)**: the DNSKEY public key area and RRSIG signature area begin with an unsigned length byte followed by a BER-encoded ISO OID of that length; the remainder is the private algorithm data.

`GoJoe` validates those prefixes, computes generic RFC 4034 Appendix B key tags and DS digests for allowlist types 2/4/5/6, and checks the draft's algorithm/digest allowlists. The PRIVATEOID parser accepts multi-byte first subidentifiers and rejects non-minimal length and subidentifier encodings. Mint and Assay do not sign or verify 253/254: there is no private signing algorithm defined in the toolkit. A validator without a private implementation treats such signatures as unsupported, consistent with draft Section 7.1. Historical and future-use findings are in `docs/PRIVATE-ALGORITHMS-253-254.md`.

## Vectors

`fixtures/vectors/` holds a deterministic signed zone and JSON known-answer vectors for each algorithm. Algorithm 19 has separate draft 05 and draft 07 vector sets: `alg19-vectors.json` and `vector.test.alg19.signed` stay frozen for draft 05, and `alg19-draft07-vectors.json` and `vector.test.alg19-draft07.signed` cover draft 07. `tools/verify-vectors.py` recomputes keys, DNSKEY RDATA, key tags, DS digests, cSHAKE and Merkle paths and every signature with OpenSSL for OpenSSL-backed algorithms, with `sm2.py` and the OpenSSL CLI for algorithm 17, and with `gost12.py` for algorithm 23. Patched BIND cross-check results and residual limits are in `docs/BIND-ALG19.md`.

| File | Checks | Content |
|---|---:|---|
| `alg5-vectors.json` | 31 | RSA/SHA-1 signing, DNSKEY/DS and every RRSIG. |
| `alg7-vectors.json` | 34 | RSA/SHA-1 NSEC3 signing, DNSKEY/DS and every RRSIG. |
| `alg8-vectors.json` | 39 | RSA/SHA-256 and RFC 5702 section 6.1 example. |
| `alg10-vectors.json` | 37 | RSA/SHA-512 and RFC 5702 section 6.2 example. |
| `alg13-vectors.json` | 35 | ECDSA P-256 and RFC 6605 section 6.1 example. |
| `alg14-vectors.json` | 35 | ECDSA P-384 and RFC 6605 section 6.2 example. |
| `alg15-vectors.json` | 38 | Ed25519 keys, DNSKEY/DS and every RRSIG. |
| `alg16-vectors.json` | 38 | Ed448 keys, DNSKEY/DS and every RRSIG. |
| `alg17-vectors.json` | 78 | Algorithm 17: SM3 vectors, RFC 9563 key/tag/DS type 6/DNSKEY signature, ZA, digest, deterministic test nonce and every RRSIG (verified with `sm2.py` and OpenSSL CLI). |
| `alg19-vectors.json` | 87 | Algorithms 18 and 19 under draft 05: cSHAKE128, hashes, ladders, DNSKEY/DS and every RRSIG. Frozen. |
| `alg19-draft07-vectors.json` | 87 | Algorithms 18 and 19 under draft 07: algorithm-19 signatures omit the MTL-Type octet and start with Flags `0x0000`; separate from draft 05. |
| `alg23-vectors.json` | 67 | Algorithm 23: RFC 6986 Streebog, RFC 7091 test curve, RFC 9558 DNSKEY/key tags/DS type 5/MX signature/deterministic nonce, DNSKEY/DS and every RRSIG. |

Algorithm 5, 7, 8, 10, 15, 16, 17, 18, 19 and 23 outputs regenerate byte for byte. Algorithm 17 and 23 vector signing uses the documented test-only deterministic nonce. ECDSA 13 and 14 signatures are randomised and verified. Details: `fixtures/vectors/README.md`. Algorithm 18/19 size, timing, counter, BIND verification and live wire measurements are in `docs/MTL-MEASUREMENTS.md`.

## Fixtures

`fixtures/algorithms/` holds ten scenarios per algorithm for 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23: `valid`, `expired-a`, `future-a`, `expired-dnskey`, `future-dnskey`, `bad-a`, `bad-dnskey`, `badds`, `nsec3` and `wildcard`. The validation report records 110 scenarios, 0 failed checks with NSD 4.10.1 and patched Unbound 1.21.0; the algorithm 17 scenarios use the algorithm-17 Unbound patch with an OpenSSL build with SM2/SM3 enabled, and the algorithm 23 scenarios use the OpenSSL `gostprov` provider and the algorithm-23 Unbound patch. See `fixtures/algorithms/README.md`.

`fixtures/policy/` covers 11 mixed-algorithm downgrade and upgrade scenarios with `harden-algo-downgrade` on and off. The validation report records 11 of 11 passing. See `fixtures/policy/README.md`.
