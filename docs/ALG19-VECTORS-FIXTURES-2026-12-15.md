# Deterministic vectors and failure fixtures

- **Vectors** (`mint/vectors/`, generator `mint/gen-vectors.py`, checker
  `mint/verify-vectors.py`): deterministic ML-DSA-44 seeds, OpenSSL
  deterministic signing (`-pkeyopt deterministic:1`), fixed inception
  `20261215000000` and expiration `20270114000000`.
  `alg19-vectors.json` covers cSHAKE128 KATs, leaf/internal hashes, KSK/ZSK
  keys, DNSKEY/DS, and every RRSIG in `vector.test.alg19.signed` and
  `vector.test.alg18.signed` (87 checks). Algorithm 8 vectors: 39 checks;
  algorithm 13 vectors: 35 checks. `gen-vectors.py` reproduces the zones
  and algorithm 8/18/19 vectors byte-for-byte.
- **Symmetric fixtures** (`mint/fixtures/`, generator
  `mint/gen-test-zones.py`, validator `mint/validate-fixtures.py`): ten
  scenarios per algorithm for 8/13/18/19 (valid, expired/future apex A,
  expired/future DNSKEY, bad A, bad DNSKEY, bad DS, NSEC3, wildcard).
  Result with patched NSD/Unbound: 40 scenarios, 0 failed.
- **Mixed policy fixtures** (`mint/policy-fixtures/`):
  `mint/gen-policy-zones.py` and `mint/validate-policy-fixtures.py` cover
  11 mixed downgrade/upgrade scenarios with `harden-algo-downgrade` on and
  off: 11/11 pass.
- **Rollover fixtures** (`mint/rollover-lab/`): six KSK stages, 6/6 pass.
- Fixture zone names use `.suite.sk8scott.love.` because Unbound handles
  `.test.` from a built-in zone before forward-zones. A `+1 day` future
  inception is accepted within default skew; fixtures use `+7 days`.

Details: `mint/vectors/README.md`, `mint/fixtures/README.md`,
`mint/policy-fixtures/README.md`, `mint/rollover-lab/README.md`.
