# DNSSEC algorithm support and plan

IANA DNSSEC Algorithm Numbers registry snapshot: 2026-12-03. RFC 9904
(2025-11) makes the IANA Use/Implementation columns authoritative.

## Current support

Mint and Assay support **7, 8, 10, 13, 14, 15, 16, 18, 19**:

- algorithm 7: 34 vector checks, 10 fixtures; test-only signing, RFC 9904
  Use Sign is MUST NOT;
- algorithm 8: 39 vector checks, 10 fixtures;
- algorithm 10: 37 vector checks including RFC 5702 section 6.2, 10 fixtures;
- algorithm 13: 35 vector checks, 10 fixtures;
- algorithm 14: 35 vector checks including RFC 6605 section 6.2, 10 fixtures;
- algorithm 15/16: 38 vector checks each, 10 fixtures each;
- algorithm 18/19: 87 shared vector checks, 10 fixtures each;
- combined fixture validation: 90/90 with patched NSD/Unbound;
- mixed-algorithm policy fixtures: 11/11;
- `CDS` (59) and `CDNSKEY` (60) record support in Mint/Assay
  (`evidence/cds-cdnskey-20261215/`).

Target set: **7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23**. Remaining work:
**17 and 23** (SM2 distinguishing-ID ambiguity and limited DNS software
support for 17; GOST provider requirement for 23).

## Registry status

All listed numbers are zone-signing algorithms. Use/Impl columns are from
the IANA registry as of 2026-12-03.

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
| 18 | `MLDSA44` | ML-DSA-44 | `draft-westerbaan-dnssec-mldsa-03/-04` | MAY / MAY | MAY / MAY |
| 19 | `MTLMLDSA44` | MTL-ML-DSA-44 | `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` | MAY / MAY | MAY / MAY |
| 20–22 | — | Unassigned | — | — | — |
| 23 | `ECC-GOST12` | GOST R 34.10-2012 | RFC 9558 (Informational) | MAY / MAY | MAY / MAY |

- No DNSSEC post-quantum algorithm is an RFC; 18 and 19 are individual-draft
  code points. Algorithms 7, 8 and 10 share RFC 3110 RSA DNSKEY encoding
  (SHA-1, SHA-256, SHA-512). 17 and 23 are Informational RFCs.
- No IANA DNSSEC number is assigned to ML-DSA-65/87, SLH-DSA, Falcon,
  composite ML-DSA, MAYO or SNOVA.

## Implementation notes

- **7 / 10** — same RFC 3110 RSA key format as 8; RSASSA-PKCS1-v1_5 with
  SHA-1/SHA-512; algorithm 7 is the RFC 5155 NSEC3 alias and is validation
  only for new work.
- **13** — 64-octet uncompressed `x||y` key, 64-octet `r||s` signature,
  SHA-256, curve P-256.
- **14** — P-384: 96-octet key/signature, SHA-384; DS digest type 4 optional.
- **15** — Ed25519: 32-octet raw key, 64-octet raw signature, PureEdDSA.
- **16** — Ed448: 57-octet raw key, 114-octet raw signature, PureEdDSA.
- **17** — SM2/SM3: 64-octet key/signature, SM3, DS digest type 6; SM2
  distinguishing ID is not fixed by RFC 9563 (OpenSSL default
  `1234567812345678`).
- **18** — ML-DSA-44: 1,312-octet key, 2,420-octet signature, empty context.
- **19** — MTL-ML-DSA-44: full `0x01` signature with cSHAKE128, 16-byte
  Merkle hashes, signed ladder and inner ML-DSA-44 signature.
- **23** — GOST R 34.10-2012 / Streebog-256: DS digest type 5; no root-zone
  TLD use; requires a GOST provider or separate implementation.

## Sources

- IANA DNSSEC Algorithm Numbers (2026-12-03):
  <https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml>
- IANA DS Digest Algorithms: <https://www.iana.org/assignments/ds-rr-types/ds-rr-types.txt>
- RFC 3110, 4034, 5702, 6605, 8080, 9558, 9563, 9904.
- Drafts: `draft-westerbaan-dnssec-mldsa`,
  `draft-kaizer-dnsop-ml-dsa-mtl-dnssec`,
  `draft-ietf-dnsop-multi-alg-rules`.
