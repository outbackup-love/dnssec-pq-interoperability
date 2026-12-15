# DNSSEC algorithm support and plan — 2026-12-15

IANA's DNSSEC Algorithm Numbers registry was last updated **2026-12-03**.
Since RFC 9904 (November 2025), the IANA registry columns are the canonical
source for signing, validation and implementation recommendations.

## Target set and work order

Owner target set: **7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23**.

Start with **8** (RSA/SHA-256): the root zone uses algorithm 8 for every
root DNSKEY, and most signed zones rely on RSA/SHA-256 or ECDSA P-256.
Algorithm **17** (SM2/SM3) is last because of the SM2 distinguishing-ID
ambiguity and limited DNS software support.

Current Mint and Assay support: **8, 13, 18, 19**.
Symmetric failure fixtures and algorithm vectors now cover 8, 13, 18 and 19
(10 scenarios each, 40/40 with patched NSD/Unbound).

Remaining: **7, 10, 14, 15, 16, 23, then 17**.

Mint and Assay support `CDS` (59) and `CDNSKEY` (60) record types. The
CDS/CDNSKEY lab exercise used the existing lab domain `nineteen.polkadot`
through Namingo, a validated-resolver scanner hook (patched Unbound) and the
independent Assay verifier; no new lab or public child was created. The
public rollover19 cycle S0-S5 is complete. Internal record:
`records/ALG19-CDS-CDNSKEY-2026-12-15.md` in NomCertAlles; public offline
support evidence: `evidence/cds-cdnskey-20261215/`.

## Registry status

All numbers listed are zone-signing algorithms. Columns are from the IANA
registry as of 2026-12-03: Use/Impl are Signing and Validation.

| No. | Mnemonic | Algorithm | Reference | Use Sign / Val | Impl Sign / Val |
|---:|---|---|---|---|---|
| 7 | `RSASHA1-NSEC3-SHA1` | RSA/SHA-1 with NSEC3 | RFC 5155 | MUST NOT / RECOMMENDED | NOT RECOMMENDED / MUST |
| 8 | `RSASHA256` | RSA/SHA-256 | RFC 5702 | RECOMMENDED / RECOMMENDED | MUST / MUST |
| 10 | `RSASHA512` | RSA/SHA-512 | RFC 5702 | NOT RECOMMENDED / RECOMMENDED | NOT RECOMMENDED / MUST |
| 13 | `ECDSAP256SHA256` | ECDSA P-256 with SHA-256 | RFC 6605 | RECOMMENDED / RECOMMENDED | MUST / MUST |
| 14 | `ECDSAP384SHA384` | ECDSA P-384 with SHA-384 | RFC 6605 | MAY / RECOMMENDED | MAY / RECOMMENDED |
| 15 | `ED25519` | Ed25519 | RFC 8080 | RECOMMENDED / RECOMMENDED | RECOMMENDED / RECOMMENDED |
| 16 | `ED448` | Ed448 | RFC 8080 | MAY / RECOMMENDED | MAY / RECOMMENDED |
| 17 | `SM2SM3` | SM2 with SM3 | RFC 9563 (Informational) | MAY / MAY | MAY / MAY |
| 18 | `MLDSA44` | ML-DSA-44 | `draft-westerbaan-dnssec-mldsa-03` / current `-04` | MAY / MAY | MAY / MAY |
| 19 | `MTLMLDSA44` | MTL-ML-DSA-44 | `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` | MAY / MAY | MAY / MAY |
| 20–22 | — | Unassigned | — | — | — |
| 23 | `ECC-GOST12` | GOST R 34.10-2012 | RFC 9558 (Informational) | MAY / MAY | MAY / MAY |

Notes:

- There is **no algorithm 20** as of 2026-12-15; 20–22 are unassigned.
- **23** was assigned 2024-01-24 by RFC 9558, before 18 and 19.
- 18 and 19 are individual-draft code points with `MAY` in every
  recommendation column. No DNSSEC post-quantum algorithm is an RFC.
- 17 and 23 are Independent Submission Informational RFCs.
- 7, 8 and 10 share RFC 3110 RSA DNSKEY encoding; 7 uses SHA-1, 8 SHA-256,
  10 SHA-512. Algorithm 7 is the RFC 5155 NSEC3 alias for RSA/SHA-1; new
  signing is `MUST NOT`, but validators keep SHA-1 support for legacy zones.
- 13–16 are Standards Track; 14 and 16 have signing `MAY`, validation
  `RECOMMENDED`.
- No IANA DNSSEC number is assigned to ML-DSA-65, ML-DSA-87, SLH-DSA,
  Falcon/FN-DSA, composite ML-DSA, MAYO or SNOVA.

## Root and deployment snapshot — 2026-12-15

Root zone file SOA serial **2026121500**: root DNSKEYs are all algorithm 8.
Root-zone DS records by algorithm: 8: 1,180; 13: 336; 10: 29; 7: 7; 15: 3
(`.fj`, `.ml`, `.pg`); 14: 1 (`.md`); 0 for 16, 17, 18, 19 and 23.

A Tranco sample census (Stingrai, 2026-12-09) of 1,082 signed domains found
algorithm 13 on 829, algorithm 8 on 223, algorithm 15 on 2, and the rest on
SHA-1 algorithms.

This is why 8 matters: the root trust anchor and the bulk of existing signed
zones use RSA/SHA-256, while 14–17 are rare in the root-delegated space.

## Algorithm 8 — RSA/SHA-256

Specification: RFC 5702 (RSA/SHA-256 and RSA/SHA-512 for DNSKEY/RRSIG),
RFC 3110 (RSA public key format in DNSKEY), RFC 4034 (RRSIG signed data).

- **DNSKEY key wire format (RFC 3110)** — exponent length (one octet when
  1–255 bytes; `0x00` plus a two-octet length when over 255 bytes), exponent
  as minimal unsigned big-endian bytes, then modulus as minimal unsigned
  big-endian bytes. Leading zero octets are prohibited in both fields.
- **Key limits** — RFC 5702 requires RSA/SHA-256 modulus sizes from 512 to
  4096 bits (RSA/SHA-512: 1024 to 4096). Operational keys use 2048 bits or
  larger; test vectors use 2048-bit keys.
- **Signature** — RSASSA-PKCS1-v1_5 with SHA-256 over the RFC 4034
  canonical RRset/RRSIG prefix data. Signature length equals the modulus
  length in octets (256 octets for a 2048-bit key).
- **DS** — SHA-256 digest type 2 over `canonical owner name | DNSKEY RDATA`
  (flag `257` KSK).
- **Root** — all root DNSKEYs are algorithm 8; `assay/root-anchors.txt`
  holds two root KSKs with algorithm 8.

Mint support (`mint/sign-mtl19.py`): loads an RSA private key through
OpenSSL, extracts modulus and exponent, emits RFC 3110 DNSKEY data, signs
with `openssl dgst -sha256 -sign`, checks signature length against the
modulus, and emits SHA-256 DS records. Assay support
(`assay/verify-mtl19.py`): parses RFC 3110 DNSKEY data, rebuilds an OpenSSL
RSA SPKI, verifies RSASSA-PKCS1-v1_5/SHA-256 with
`openssl dgst -sha256 -verify`, and accepts `--require-algorithms 8`.
`assay/verify-chain.py` already verifies algorithm 8 at the root and parent
levels and now delegates algorithm-8 child zones to the Assay zone verifier.

Tests for algorithm 8:

- `mint/vectors/alg8-vectors.json` — 39 checks: deterministic KSK/ZSK
  vectors, DNSKEY RFC 3110 encoding, key tags, SHA-256 DS digests, all
  RRSIGs in `vector.test.alg8.signed`, and the RFC 5702 §6.1 published
  key/signature example (key tag 9033) verified independently.
- `mint/fixtures/alg8/` — ten symmetric failure scenarios (`valid`,
  `expired-a`, `future-a`, `expired-dnskey`, `future-dnskey`, `bad-a`,
  `bad-dnskey`, `badds`, `nsec3`, `wildcard`) using public test-only RSA
  keys in `mint/test_rsa_keys.py`; validated with patched NSD/Unbound.
- Fixture run 2026-12-15: 40 scenarios (8, 13, 18, 19), 0 failed checks.
- CI covers algorithm 8 vector verification and regeneration, zone
  verification with DS digest, mixed 8+13+18+19 signing and verification,
  and corrupted-signature rejection.

## Other algorithm notes

### 7 — RSA/SHA-1 with NSEC3 (`RSASHA1-NSEC3-SHA1`)

Same RFC 3110 RSA DNSKEY encoding as 8 and 10. Signature uses
RSASSA-PKCS1-v1_5 with SHA-1 (prefix from RFC 3110); NSEC3 usage follows
RFC 5155. IANA marks signing `MUST NOT` and validation `RECOMMENDED`:
support it for legacy verification and fixtures, not for new signing.

### 10 — RSA/SHA-512 (`RSASHA512`)

Same RSA DNSKEY encoding; SHA-512 PKCS#1 v1.5 signature; modulus 1024–4096
bits per RFC 5702. IANA marks signing `NOT RECOMMENDED` and validation
`RECOMMENDED`.

### 13 — ECDSA P-256/SHA-256

Already supported in Mint and Assay. 64-octet uncompressed `x||y` key,
64-octet fixed-width `r||s` signature, SHA-256, OpenSSL DER↔raw
conversion. `mint/vectors/alg13-vectors.json` (35 checks including the RFC
6605 §6.1 published example) and `mint/fixtures/alg13/` (10 symmetric
failure scenarios) close the algorithm 13 fixture/vector gap.

### 14 — ECDSA P-384/SHA-384, 15 — Ed25519, 16 — Ed448

- 14: 96-octet key/signature (`r||s` 48+48), SHA-384, curve
  `secp384r1`. OpenSSL default provider supports it.
- 15: 32-octet raw key, 64-octet raw signature, PureEdDSA with no prehash;
  OpenSSL `pkeyutl -rawin`.
- 16: 57-octet raw key, 114-octet raw signature, PureEdDSA; OpenSSL
  `pkeyutl -rawin`.
- DS digest types: 2 (SHA-256, default), 4 (SHA-384 optional); 15 uses raw
  keys/signatures with no DER conversion.

### 17 — SM2/SM3

RFC 9563, Informational; 64-octet raw `x||y` key, 64-octet raw `r||s`
signature, SM3 hash and SM3 DS digest type 6. OpenSSL uses a separate SM2
key type, DER signatures, and an SM2 distinguishing identifier; RFC 9563
defers to GM/T 0003.2 and does not fix the ID. OpenSSL 4.0 defaults to
`1234567812345678`; mixed implementations can disagree on `ZA`.
No mainstream BIND/Knot/PowerDNS algorithm list includes SM2SM3. Implement
last with an explicit SM2 ID option and RFC 9563 test vectors.

### 18 — ML-DSA-44, 19 — MTL-ML-DSA-44

Already supported. 18: 1,312-octet key, 2,420-octet raw ML-DSA-44
signature, empty context. 19: MTL full `0x01` signature with cSHAKE128,
16-byte Merkle hashes, signed ladder and inner ML-DSA-44 signature.
Recent activity: PowerDNS Recursor 5.5.0-rc1 validation and Authoritative
5.2.0-alpha2 signing (December 2026); Knot DNS 3.6.3 experimental
`mldsa44` signing (2026-12-09); BIND 9.21.28 development support;
Cloudflare 1.1.1.1 production validation since 2026-09-10. Upstream
Unbound/NSD remain without ML-DSA/MTL support.

### 23 — GOST R 34.10-2012 / GOST R 34.11-2012

RFC 9558, Informational; 64-octet little-endian `x||y` key, 64-octet
signature, Streebog-256 hash, DS digest type 5. Not in the default
OpenSSL 3.5 provider; requires a GOST provider/engine or separate
implementation. No root-zone TLD uses it.

## Drafts after 19

No new IANA DNSSEC number after 19. Active related work includes:

- `draft-ietf-dnsop-multi-alg-rules-00` (DNSOP WG): proposes a `Validation
  support status` column, initially `UNIVERSAL` for 8 and 13.
- `draft-hdong-dnsop-ml-dsa-mtl-dnssec-sigtag-ext-01` (MTL SigTag
  extension; no new algorithm number).
- `draft-sheth-pqc-dnssec-strategy-02`, `draft-hoffman-pq-dnssec-considerations-02`,
  `draft-jabley-dnsop-local-signing-algorithm-policy-00`,
  `draft-johani-dnsop-dnssec-alg-split-02` (policy/strategy; no new number).
- `draft-fregly-dnsop-slh-dsa-mtl-dnssec-06` expired 2026-10-01; no number.
- RFC 10073 (2026-11) defines composite ML-DSA for X.509; no DNSSEC
  composite codepoint.

## Sources

- IANA DNSSEC Algorithm Numbers (last updated 2026-12-03):
  <https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml>
- IANA DS Digest Algorithms:
  <https://www.iana.org/assignments/ds-rr-types/ds-rr-types.txt>
- Root zone (SOA 2026121500): <https://www.internic.net/domain/root.zone>
- RFC 3110, RFC 4034, RFC 5702, RFC 6605, RFC 8080, RFC 9558, RFC 9563,
  RFC 9904.
- Drafts: `draft-westerbaan-dnssec-mldsa`, `draft-kaizer-dnsop-ml-dsa-mtl-dnssec`,
  `draft-ietf-dnsop-multi-alg-rules`, `draft-fregly-dnsop-slh-dsa-mtl-dnssec`.
- Deployment snapshot: Stingrai DNSSEC/CAA census 2026-12-09; root zone
  2026-12-15.
