# Multi-algorithm signer and policy fixtures — 2026-12-15

Lab work under `valkyrie/alg19-independent/`. No public deployment and no
external contact.

## Signer changes

`sign-mtl19.py` now supports algorithms 13 (ECDSA P-256), 18 (ML-DSA-44)
and 19 (MTL-ML-DSA-44), singly or combined with repeatable
`--alg-key ALG:KSK[:ZSK]`.

- Algorithm 13 uses OpenSSL P-256 keys, raw 64-byte DNSKEY public key,
  SHA-256 ECDSA signing and DER-to-raw signature conversion.
- Mixed zones emit DNSKEY/RRSIG sets for every configured algorithm and one
  DS line per KSK. Each algorithm's DNSKEY RRset signature uses its KSK;
  other RRsets use its ZSK.
- `--fault` is repeatable and accepts an optional `:ALG` suffix. New
  `omit-a` and `omit-dnskey` faults drop one algorithm's RRSIG.
- Tested on `nineteen.polkadot` with `13+18+19`: 8 RRSIGs per algorithm;
  `verify-mtl19.py` verifies all 13/18/19 signatures and DS digests: `PASS`.
- Patched Unbound validates the same multi-alg zone with all three DS trust
  anchors and returns `ad`.

## Mixed policy fixtures

Path: `valkyrie/alg19-independent/policy-fixtures/`
(generator `gen-policy-zones.py`, validator
`validate-policy-fixtures.py`, report `validation-report.json`).

Eleven scenarios under `policy-<name>.suite.sk8scott.love.`:

| scenario | algorithms | fault | Unbound harden=yes | harden=no |
|---|---|---|---|---|
| `valid-13-18` | 13+18 | none | secure | secure |
| `valid-13-19` | 13+19 | none | secure | secure |
| `valid-18-19` | 18+19 | none | secure | secure |
| `valid-13-18-19` | 13+18+19 | none | secure | secure |
| `downgrade-13-18` | 13+18 | bad 18 A | bogus | secure via 13 |
| `upgrade-13-18` | 13+18 | bad 13 A | bogus | secure via 18 |
| `downgrade-13-19` | 13+19 | bad 19 A | bogus | secure via 13 |
| `downgrade-13-19-missing` | 13+19 | omit 19 A | bogus | secure via 13 |
| `upgrade-13-19` | 13+19 | bad 13 A | bogus | secure via 19 |
| `downgrade-pq` | 18+19 | bad 19 A | bogus | secure via 18 |
| `reverse-pq` | 18+19 | bad 18 A | bogus | secure via 19 |

Lab run 2026-12-15 with patched NSD 4.10.1 and patched Unbound 1.21.0:
**11 policy scenarios, 0 failed checks**. The single-algorithm suite remains
20 scenarios, 0 failed checks after regeneration with the multi-alg signer.

ML-DSA test keys use fixed seeds; the ECDSA P-256 test key is generated per
run. Policy fixtures are local test material only.

## Still open

- Rollover lifecycle fixture.
- Public deployment/matrix page work is with another agent.
- Paul Hoffman/tracker message not sent.
