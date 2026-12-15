# Algorithm 19 vectors and symmetric 18/19 fixtures — 2026-12-15

Lab work under `valkyrie/alg19-independent/`. No public deployment and no
external contact.

## Deterministic vectors

Files: `valkyrie/alg19-independent/vectors/` (generator `gen-vectors.py`,
checker `verify-vectors.py`).

- Fixed test-only ML-DSA-44 seeds for KSK, ZSK and tree SID/randomizers;
  OpenSSL deterministic signing (`-pkeyopt deterministic:1`); fixed
  inception `20261215000000`, expiration `20270114000000`.
- `alg19-vectors.json` covers:
  - NIST cSHAKE128 sample and fixed `MTLLEAF`/`MTLINT` vectors;
  - leaf hash input and output; internal node input and output;
  - KSK and ZSK public keys, DNSKEY RDATA, key tags and DS digests for
    algorithms 18 and 19;
  - all 7 algorithm-19 RRSIGs in `vector.test.alg19.signed`: canonical
    signed message, SID, randomizer, leaf index/input/hash, rung and
    siblings, signed ladder, inner ML-DSA signature, full `0x01` signature;
  - all 7 algorithm-18 RRSIGs in `vector.test.alg18.signed`: canonical
    message and 2420-byte signature.
- KSK node set: 1 leaf, 0 siblings. ZSK node set: 6 leaves on rungs
  `(0,3)` and `(4,5)`, with 2-sibling and 1-sibling paths.
- `verify-vectors.py`: `PASS 87 checks`. Re-running `gen-vectors.py` into a
  fresh directory reproduces every vector and zone file byte-for-byte.

## Symmetric algorithm 18/19 failure fixtures

Files: `valkyrie/alg19-independent/fixtures/` (generator
`gen-test-zones.py`, validator `validate-fixtures.py`, report
`validation-report.json`).

Ten scenarios for each of algorithms 18 and 19 (20 zones):

| scenario | setup | result with patched Unbound |
|---|---|---|
| `valid` | NSEC zone | `www` secure; NXDOMAIN secure with NSEC |
| `expired-a` | apex A RRSIG expired | `www` secure; apex A bogus |
| `future-a` | apex A RRSIG inception +7 days | `www` secure; apex A bogus |
| `expired-dnskey` | DNSKEY RRSIG expired | zone bogus |
| `future-dnskey` | DNSKEY RRSIG inception +7 days | zone bogus |
| `bad-a` | apex A RRSIG last byte flipped | `www` secure; apex A bogus |
| `bad-dnskey` | DNSKEY RRSIG last byte flipped | zone bogus |
| `badds` | DS file digest replaced | zone bogus with DS trust anchor |
| `nsec3` | NSEC3 chain, iterations 0, empty salt | `www` secure; NXDOMAIN secure with NSEC3 |
| `wildcard` | signed `*` A record | `www` and `anything.<apex>` secure |

Validation run 2026-12-15 with patched NSD 4.10.1 and patched Unbound
1.21.0: **20 scenarios, 0 failed checks**. Re-running `gen-test-zones.py`
reproduces the fixtures byte-for-byte.

Notes from the run:

- Zone names use `.suite.sk8scott.love.` because Unbound answers names under
  `.test.` from a built-in local zone before the forward-zone.
- A `+1 day` future inception was accepted under Unbound's default
  `val-sig-skew-max` 86400 s; the future fixtures use `+7 days`.
- Fixture validation uses the signer's DS as an Unbound trust anchor; no
  parent zone is deployed.

## Not included yet

- Rollover fixture (needs live key lifecycle state).
- Public delegation of the fixtures; this set is local test material.
- Any message to Paul Hoffman or the tracker; not sent.

Mixed-algorithm downgrade/upgrade pairs are now in
`records/ALG19-MULTI-ALG-2026-12-15.md`.
