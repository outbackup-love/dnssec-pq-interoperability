# Assay — offline DNSSEC verifier

The Assay verifies signed zones, chains and ZONEMD bundles without Verisign MTL, ldns, NSD or Unbound code. OpenSSL handles RSA, ECDSA, EdDSA and ML-DSA-44; cSHAKE128 and the algorithm-19 Merkle path are implemented in Python.

## Tools

Commands below use paths relative to this directory; from the repository root prefix each tool with `assay/`.

- `verify-mtl19.py` — verifies every RRSIG for algorithms 7, 8, 10, 13, 14, 15, 16, 18 and 19 in a signed zone; checks DS digests, DNSKEY protocol/flags/revocation, RRSIG signer/labels/covered type/validity, strict canonical input and NSEC/NSEC3 denial chains. Usage: `python3 verify-mtl19.py <signed-zone> [expected-ds-sha256] [--require-algorithms 13,19] [--require-dnskey-signers ALG:TAG[:RDATA_SHA256]] [--compact-denial QNAME] [--at-time TIME] [--json]`. `--compact-denial` validates an RFC 9824 NSEC/NSEC3 compact response fixture for the nonexistent `QNAME` and uses `NXNAME` bitmap rules.
- `verify-chain.py` — walks `root-anchors.txt` through parent zones to a child zone; validates parent DS/DNSKEY RRsets, binds DS records to exact child DNSKEY RDATA (Zone Key flag required, SEP not required), passes `--require-algorithms` and `--json` to the child verifier and consumes its JSON result. Usage: `python3 verify-chain.py <child.signed> [root-anchor] [--at-time TIME] [--json]`.
- `verify-zonemd.py` — independent RFC 8976 SIMPLE SHA-384 (hash 1) and SHA-512 (hash 2) digest checker; canonical wire ordering, apex ZONEMD/RRSIG exclusion, SOA serial, scheme/hash/length/duplicates, apex from SOA owner. Usage: `python3 verify-zonemd.py [--require-all] <signed-zone>`.
- `test-verifier.py` — 35 offline regression checks covering key-id binding, strict parser rejection (including malformed CDS/CDNSKEY, `NXNAME`, LOC and DELEG), DNSKEY/RRSIG semantics, coverage, CDS/CDNSKEY round trip and corrupt-signature rejection, all algorithm vectors, ZONEMD apex handling, NSEC/NSEC3 denial chains and RFC 9824 compact-denial fixtures with tamper and wrong-QNAME rejection.
- `../tests/test-service-auth.py` — 28 base checks for service-auth records; 29 with BIND and 30 with BIND plus patched ldns.
- `../tests/differential.py` — 21 differential checks against cryptography, liboqs, BIND and patched ldns.
- `../tests/test-new-records.py` — 46 checks for new/operational records and compact denial.
- `../tests/test-openpgp-rfc9980.py` — 6 checks for RFC 9980 OpenPGP v6/PQC key structure and the algorithm-19 signed `OPENPGPKEY` fixture.

## Outputs

`verify-mtl19.py` prints per-RRSIG results, DS digests and status lines:

```text
CRYPTO PASS
COVERAGE PASS
CHAIN NOT_CHECKED
DENIAL PASS
ZONEMD NOT_CHECKED
PASS
```

`--json` appends an object with `crypto_ok`, `coverage_ok`, `ds_ok`, `dnskey_signers_ok`, `denial_ok` and `ok`. Exit status is 0 on pass and 1 on failure.

`--require-dnskey-signers` uses an ALL policy: every listed `ALG:TAG[:RDATA_SHA256]` key must validly sign the DNSKEY RRset. `--require-algorithms` requires every listed algorithm to cover every RRset.

## Limits

Offline verification only; no recursive resolver. Chain verification checks live DNS for parent zones and compares the local signed child. Application-layer certificate/SSH/OpenPGP payload matching is separate from DNSSEC verification; the RFC 9980 packet checker validates structure, not OpenPGP self-signatures. Algorithms 17 and 23 are not supported. `NXNAME` and compact answers require a signed fixture; online authoritative generation and EDNS Compact Answers OK signalling are outside this verifier.
