# cSHAKE patch review

`patches/alg19-mtl-cshake.patch` applies to `verisign/MTL` `fa19f72`.
Upstream `src/mtl_hash.c` used plain SHAKE as a placeholder;
`draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` §5.2 requires cSHAKE128 with
`MTLLEAF` and `MTLINT`. The patch implements SP 800-185 cSHAKE128/256 with
streaming bytepad, empty-customization SHAKE behavior and regenerated test
vectors/KATs.

## Verification

| Check | Result |
|---|---|
| Upstream `mtltest` with patch (liboqs 0.16.0) | 91 checks, all pass |
| Primitive differential vs pycryptodome (276 cases) | 0 mismatches |
| Long customization differential (135 cases) | 0 mismatches |
| Leaf/internal node-hash differential (60 cases) | 0 mismatches |
| NIST cSHAKE256 and cSHAKE128 samples | match |
| Empty S equals SHAKE128/256 | match |
| ASan/UBSan on primitive/hash tests | clean |

Evidence: `evidence/alg19-cshake-review-20261215/`.

## Effect and limits

The deployed zones use 16-byte hashes and the fixed 7-byte strings
`MTLLEAF`/`MTLINT`; patched output equals draft-05 §5.2 construction, so
RRSIGs, DNSKEY/DS records and verifier results are unchanged.
`mtl_hash_shake()` remains plain SHAKE for its function-level test; node
hashing uses `mtl_hash_cshake()`. No external message has been sent.
