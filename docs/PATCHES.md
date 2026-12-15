# Patches for the Verisign lab stack

The Mint and Assay are independent tools. The files in `patches/` modify the Verisign MTL/ldns/NSD/Unbound forks used to serve and validate the public algorithm-19 lab zones.

| Patch | Target | Change |
|---|---|---|
| `alg19-mtl-cshake.patch` | `verisign/MTL` `fa19f72` | Implements SP 800-185 cSHAKE128/256 in place of the upstream SHAKE placeholder: streaming bytepad, empty-customization SHAKE behavior, `MTLLEAF`/`MTLINT` dispatch, regenerated tests and known-answer vectors. |
| `alg19-ldns-19.patch` | `mtl-mode-ldns` `29d32aa` | Maps the draft algorithm ID to IANA algorithm 19; full-signature-only signing path. |
| `alg19-nsd-19.patch` | `mtl-mode-nsd` `e8a1293` | Maps algorithm ID to 19; removes condensed/full wire conversion so NSD serves stored RRSIG bytes unchanged. |
| `alg19-unbound-19.patch` | `mtl-mode-unbound` `15e5744` | Adds algorithm 19 to the validator dispatch table. |
| `alg19-unbound-openssl4.patch` | `mtl-mode-unbound` `15e5744` | Replaces direct `ASN1_BIT_STRING` field access in `unbound-anchor.c` with OpenSSL accessors for OpenSSL 4 builds. |
| `alg19-namingo.patch` | Namingo registry | Adds algorithm 19 handling to the DS codec/UI; stores DS rows only, with no RRSIG validation claim. |

## Signature path

- **Signing:** patched `ldns-signzone` + MTL + liboqs/OpenSSL signs each alg-19 RRSIG as a full `0x01` MTL signature containing the leaf authentication path, signed ladder and inner ML-DSA-44 signature. Every alg-19 RRSIG starts with `0x01`.
- **Serving:** patched NSD serves stored RDATA bytes without re-encoding or validity logic.
- **Validation:** patched Unbound verifies the MTL ladder and Merkle path; with `harden-algo-downgrade: yes` every supported DS algorithm must validate. Its ladder cache compares full ladder bytes.
- **Independent path:** `assay/verify-mtl19.py` and `assay/verify-chain.py` verify signatures, DS digests, chains and denial without Verisign MTL, ldns, NSD or Unbound code.

## Verification notes

- Upstream `mtltest` at `fa19f72` with the cSHAKE patch passes 91 checks with liboqs 0.16.0. Primitive differential checks against pycryptodome cover 276 cases, 135 long-customization cases and 60 hash-node cases with zero mismatches; NIST cSHAKE128/256 samples match; ASan/UBSan are clean.
- `ldns-verify-zone` can print `OQS_SIG_verify - Failed!` for a corrupted zone and still exit 0 with `Zone is verified and complete`. Its ladder cache keys on SID/leaf rung span and can reuse a valid ladder after a corrupted signed ladder for the same span. The Assay and patched Unbound validate full ladder bytes and reject those zones.
- Build order and tool versions for the patched stack are in `BUILD.md`; evidence bundles are under `evidence/alg19-audit-20261214/` and `evidence/alg19-cshake-review-20261215/`.
