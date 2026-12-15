# Algorithm 19 patches and proofs — audit — 2026-12-15

Question: are any of our patches shortcuts that turn a check into "true"
without verifying? Audit of every patch, every signature path and the negative
tests. Evidence: `evidence/alg19-audit-20261214/`.

## Patch audit

| Patch | What it does | Shortcut? | Proof |
|---|---|---|---|
| `alg19-mtl-cshake.patch` | Implements cSHAKE128/256 (SP 800-185) in MTL: `mtl_hash_cshake()` with N="" and caller-supplied S, streaming prefix (multi-block `bytepad`), empty S = SHAKE; leaf/internal dispatch calls `mtl_hash_cshake(..., "MTLLEAF")` / `"MTLINT"`; `mtl_hash_shake()` remains plain SHAKE. Regenerates the placeholder-derived test vectors and adds cSHAKE known-answer tests | No — removes the upstream SHAKE placeholder and hashes with the draft-05 §5.2 construction | Upstream `mtltest` at `fa19f72` with the patch: 91 checks, all pass (liboqs 0.16.0). Differential vs pycryptodome: 276 primitive + 135 long-custom + 60 node-hash cases, 0 mismatches; NIST cSHAKE256 sample `D008828E…EDD1` matches; ASan/UBSan clean. Evidence: `evidence/alg19-cshake-review-20261215/`, `docs/ALG19-CSHAKE-REVIEW-2026-12-15.md` |
| `alg19-ldns-19.patch` | Algorithm ID 118→19; **cleaned**: removed `bool full_signature` and the dead condensed branch; signer now emits only full signatures | The earlier patch set `full_signature = true` and left a dead `if(!full_signature)` branch. Replaced with a full-only path; no runtime flag | New `ldns-signzone` built on Kenzie and tested on a copy of `quanta-classic`; `ldns-verify-zone` clean, independent verifier PASS, all 7 alg-19 RRSIGs start `0x01` |
| `alg19-nsd-19.patch` | Algorithm ID 118→19; **cleaned**: removed the fork's condensed↔full conversion block entirely from `packet_encode_rr` | The earlier patch disabled both conversion branches with `&& 0`. Replaced by deleting the conversion block; NSD now encodes stored RRSIG bytes as-is | New NSD binary deployed; all four zones loaded; direct TCP answers carry full `0x01` alg-19 RRSIGs; Unbound validates the served bytes |
| `alg19-unbound-19.patch` | Algorithm ID 118→19 in validator algorithm table | No | Unbound validates alg 18 and 19; cccp rejected; logs show MTL full-signature success/failure |
| `alg19-unbound-openssl4.patch` | Replaces direct `ASN1_BIT_STRING` field access in `unbound-anchor.c` with OpenSSL accessors | No — compile fix for OpenSSL 4.0.4, no validation code | Builds and runs on OpenSSL 4.0.4; validator independent verifier passes |
| `alg19-namingo.patch` | Adds algorithm 19 to Namingo DS codec, key length 1312, digest helper, UI, tests | No cryptographic validation is claimed for Namingo; it stores and exports DS | Live EPP tests; Namingo `secdns` row matches DS |

## Where the calculations actually happen

1. **Signing** — patched `ldns-signzone` + MTL library + liboqs/OpenSSL 4.0.4.
   Each alg-19 RRSIG carries a full (`0x01`) MTL signature: auth path + signed
   ladder with an ML-DSA-44 signature over the ladder. `sign-zone.sh` checks
   every alg-19 RRSIG first byte is `0x01`.
2. **Serving** — patched NSD serves the stored RDATA bytes. After the cleanup
   it does no condensed/full transformation. NSD does not decide validity.
3. **Validation** — patched Unbound `val_pqalgo.c`:
   - `pqalgo_verify_rrsig_mtl_ladder()` parses the full signature, calls
     `mtllib_verify_signed_ladder()` (which calls `OQS_SIG_verify` over the
     ladder), and rejects on failure.
   - `pqalgo_verify_rrsig_mtl_raw()` calls `mtllib_verify()` to verify the
     Merkle auth path against the signed rung.
   - `harden-algo-downgrade: yes` makes Unbound require every supported
     algorithm in the DS RRset to validate; with DS 13/18/19 it checks all
     three. Its ladder cache compares full ladder bytes
     (`ladder_cache_is_ladder_equal`).
   - `cccp` proves rejection: corrupted `www` A RRSIG produces SERVFAIL and
     `MTL signature (19) - Full Signature Verification FAILED!`; apex A still
     validates.
4. **Independent verification** — `verify-mtl19.py` verifies **every** RRSIG
   in the zone for all three algorithms (all 7 each: SOA, NS, DNSKEY, A apex,
   A `www`, NSEC apex, NSEC `www`):
   - alg 13 — OpenSSL ECDSA P-256 (`dgst -sha256 -verify`) against the DNSKEY;
   - alg 18 — OpenSSL ML-DSA-44 over the canonical RRset;
   - alg 19 — Python cSHAKE128 (NIST vector checked), Merkle path walk to the
     signed rung, OpenSSL ML-DSA-44 over the signed ladder;
   - DS SHA-256 recomputed for every KSK (13, 18, 19).
   Negative tests on `quanta-classic`: mutated `www` A, mutated alg-19 inner
   ML-DSA signature byte, mutated alg-13 ECDSA signature byte, mutated leaf
   randomizer, mutated Merkle sibling, wrong DS digest, and `cccp` all return
   FAIL; original returns PASS.

5. **Parent chain** — `verify-chain.py` starts from `root-anchors.txt` (root KSKs
   20326 and 38696), queries authoritative servers, and verifies:
   - root DNSKEY RRSIG (alg 8 RSA/SHA-256, tag 38696) with OpenSSL;
   - root DS `love.` (tag 8763, alg 8);
   - `.love` DNSKEY RRSIGs (tags 33211/27205, alg 13) and DS match to KSK
     27205;
   - `love.` DS `sk8scott.love.` (tag 33211, alg 13);
   - `sk8scott.love.` DNSKEY RRSIG (tag 2371, alg 13) and DS match to KSK
     2371;
   - `sk8scott.love.` DS for each child zone (tag 34505, alg 13);
   - child DNSKEY DS digest matches for 13/18/19 and the child zone verifier
     `verify-mtl19.py` returns PASS.
   R710 (OpenSSL 3.5) and Kenzie (OpenSSL 4.0.4) both pass the full chain for
   `quanta-classic`, `nineteen` and `quantum-jewels`; `cccp` fails at the
   child signature check as expected.

## Finding: `ldns-verify-zone` ladder cache

`ldns-verify-zone` reported "Zone is verified and complete" for corrupted
`cccp` while printing `OQS_SIG_verify - Failed!`. Cause: the ldns fork's ladder
cache lookup keys on SID/leaf rung span and ignores the signed-ladder bytes in
the RRSIG (see `ldns_dnssec_mtl_ladder_find_ladder()`), so a cached ladder can
mask a corrupted signed ladder in a later RRSIG. Our independent verifier
checks the full ladder for every RRSIG and Unbound compares full ladder bytes,
so neither shares this blind spot. `ldns-verify-zone` is not used as the sole
oracle for invalid-zone tests.

## Remaining honest limits

- Algorithms 18/19 are still Internet-Draft algorithms (IANA MAY sign/MAY
  validate); the Verisign forks are POC code we patched.
- Signing still runs the patched Verisign ldns/MTL forks; recursive validation
  on Kenzie still runs patched Verisign Unbound with OpenSSL/liboqs. The
  independent verifier is an offline verification tool, not a replacement
  signer or resolver.
- NSD has no validation role; its correct serving was proven by wire queries
  and Unbound validating those bytes.
- Current wording: independent operational deployment supporting 13/18/19;
  independent verification of all three signature algorithms and the chain
  from the root trust anchor to the child zone. Not claimed: an independent
  signer or resolver implementation.
