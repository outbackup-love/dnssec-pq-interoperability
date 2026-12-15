# Algorithm 19 patches and verification audit

Audit of the Verisign MTL/ldns/NSD/Unbound fork patches used for the public
lab zones. Evidence: `evidence/alg19-audit-20261214/` and
`evidence/alg19-cshake-review-20261215/`.

## Patches

| Patch | Change | Verification |
|---|---|---|
| `alg19-mtl-cshake.patch` | Implements cSHAKE128/256 (SP 800-185) with streaming bytepad, empty-customization SHAKE, `MTLLEAF`/`MTLINT` dispatch and regenerated test vectors/KATs | Upstream `mtltest` at `fa19f72`: 91/91 checks; independent differential tests 0 mismatches; NIST samples match; ASan/UBSan clean |
| `alg19-ldns-19.patch` | Algorithm ID 118 to 19; full-only signing path | `ldns-verify-zone` clean; Assay PASS; every alg-19 RRSIG starts `0x01` |
| `alg19-nsd-19.patch` | Algorithm ID 118 to 19; removes condensed/full wire conversion; NSD serves stored RRSIG bytes | Wire queries and patched Unbound validation |
| `alg19-unbound-19.patch` | Algorithm 19 in validator table | Patched Unbound validates 18/19 and rejects corrupted RRSIGs |
| `alg19-unbound-openssl4.patch` | OpenSSL 4 accessor fix in `unbound-anchor.c` | Builds and runs on OpenSSL 4.0.4 |
| `alg19-namingo.patch` | Adds algorithm 19 to Namingo DS codec/UI (stores DS; no RRSIG validation claim) | EPP/DS row tests |

## Signature paths

- **Signing:** patched `ldns-signzone` + MTL + liboqs/OpenSSL 4 signs each
  alg-19 RRSIG as a full `0x01` MTL signature (auth path, signed ladder,
  inner ML-DSA-44 signature). All alg-19 RRSIGs are checked for first byte
  `0x01`.
- **Serving:** patched NSD serves stored RDATA bytes without validity logic.
- **Validation:** patched Unbound verifies the MTL ladder and Merkle path;
  `harden-algo-downgrade: yes` requires every supported DS algorithm to
  validate; its ladder cache compares full ladder bytes.
- **Independent verification:** `assay/verify-mtl19.py` verifies every
  RRSIG (8/13/18/19) and DS digest with OpenSSL plus its own cSHAKE128 and
  Merkle path code. `assay/verify-chain.py` verifies the chain from root
  anchors through `.love` and `sk8scott.love` to the child zone and binds
  the DS-matched DNSKEY RDATA. Negative mutations of signatures, paths,
  DS digests and corrupted zones fail as expected.

## `ldns-verify-zone` ladder-cache finding

`ldns-verify-zone` prints `OQS_SIG_verify - Failed!` for some corrupted
zones yet exits 0 with `Zone is verified and complete`: its ladder cache
keys on SID/leaf rung span and can reuse a valid ladder after a corrupted
signed ladder for the same span. `assay/verify-mtl19.py` and patched
Unbound do not share the cache blind spot; `ldns-verify-zone` is not used
as the sole invalid-zone oracle. Evidence:
`evidence/ldns-ladder-cache-20261215/`.

## Limits

- Algorithms 18/19 remain Internet-Draft code points; patched Verisign
  forks are POC code.
- The Mint is an independent signer; patched Unbound is the lab validating
  resolver. No independent recursive resolver or production deployment is
  claimed. See `CLAIMS.md`.
