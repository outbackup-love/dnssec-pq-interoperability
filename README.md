# DNSSEC toolkit — algorithms 7, 8, 10, 13–16, 18 and 19

[![CI](https://github.com/outbackup-love/dnssec-pq-interoperability/actions/workflows/ci.yml/badge.svg)](https://github.com/outbackup-love/dnssec-pq-interoperability/actions/workflows/ci.yml)

An independent DNSSEC signer, offline verifier and interoperability test kit for classical and post-quantum algorithms. It is written in Python and checks cryptographic primitives through OpenSSL without Verisign MTL, ldns, NSD or Unbound code in the Mint or Assay. Modern coverage includes RFC 9824 compact denial (`NXNAME`), CSYNC/DSYNC delegation synchronisation, experimental DELEG/DELEGPARAM delegation records and RFC 9980 post-quantum OpenPGP keys published through `OPENPGPKEY`.

No production keys, credentials or customer data are in this repository. Test-only keys and seeds under `mint/` are public test material and must not be used for real zones.

## What the toolkit does

| Routine | Entry point | Capability |
|---|---|---|
| **Mint** | `mint/sign-mtl19.py` | Sign zones for algorithms 7, 8, 10, 13, 14, 15, 16, 18 and 19; KSK/ZSK or CSK; mixed algorithms; NSEC or NSEC3; DS/CDS/CDNSKEY; ZONEMD; rollover key states; injected test faults. |
| **Assay** | `assay/verify-mtl19.py` | Verify every RRSIG, DS digest, DNSKEY/RRSIG semantics, strict canonical input and NSEC/NSEC3 denial chains; RFC 9824 compact-denial mode with `NXNAME`; structured status and `--json` output. |
| **Chain verifier** | `assay/verify-chain.py` | Walk live DNS from root trust anchors through parent zones to a child zone; bind DS matches to exact DNSKEY RDATA and verify the child zone. |
| **ZONEMD verifier** | `assay/verify-zonemd.py` | Recompute RFC 8976 SIMPLE SHA-384 and SHA-512 zone digests and validate apex ZONEMD records. |
| **RDATA codec** | `dns_rdata.py` | Shared canonical wire encoding for 45 record types, including DNSSEC, service-authentication, compact-denial, delegation-synchronisation, experimental DELEG and operational records. |
| **Vectors and fixtures** | `mint/vectors/`, `mint/fixtures/`, `mint/policy-fixtures/`, `mint/rollover-lab/`, `mint/compact-fixtures/`, `mint/openpgp-rfc9980/` | Known-answer vectors, symmetric failure fixtures, mixed-algorithm policy fixtures, rollover stages, RFC 9824 compact-denial fixtures and an algorithm-19 signed RFC 9980 `OPENPGPKEY` fixture. |
| **Differential tests** | `tests/differential.py` | Compare Mint and Assay against Python cryptography, liboqs, BIND `dnssec-verify` and patched ldns. |
| **Service-auth tests** | `tests/test-service-auth.py` | Sign and verify zones carrying TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP, HTTPS and SVCB records; check exact wire bytes and malformed input rejection. |
| **New-record tests** | `tests/test-new-records.py`, `tests/test-openpgp-rfc9980.py` | Exact wire and signing/verification checks for RFC 9824 `NXNAME`, CSYNC, DSYNC, DELEG/DELEGPARAM, LOC, APL, IPSECKEY, HIP, DHCID, EUI48/EUI64, RESINFO and AMTRELAY; RFC 9980 OpenPGP v6 packet and `OPENPGPKEY` fixture checks. |
| **Operational suite** | `tests/operational-suite.py`, `mint/gen-showme-zone.py`, `mint/to-nsd-generic.py` | Sign the full showme record set, serve it through real NSD and validating Unbound over UDP/TCP, query every type with an independent wire client, test truncation/TCP fallback and per-type corrupt-signature rejection. |

## Quick start

### 1. Sign a zone

Minimal unsigned zone:

```dns
$ORIGIN example.test.
$TTL 300
@ IN SOA ns1.example.test. hostmaster.example.test. 2026121501 300 60 86400 300
@ IN NS ns1.example.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
```

Generate test keys and sign with algorithm 19, NSEC or NSEC3, and both ZONEMD hashes:

```sh
openssl genpkey -algorithm ML-DSA-44 -out ksk.pem
openssl genpkey -algorithm ML-DSA-44 -out zsk.pem
python3 mint/sign-mtl19.py example.zone \
  --algorithm 19 --ksk ksk.pem --zsk zsk.pem \
  --out example.signed --ds-out example.ds \
  --zonemd sha384 --zonemd sha512
```

Mixed algorithms use repeatable `--alg-key ALG:KSK[:ZSK]`:

```sh
python3 mint/sign-mtl19.py example.zone \
  --alg-key 13:p256.pem --alg-key 18:ksk18.pem:zsk18.pem \
  --alg-key 19:ksk19.pem:zsk19.pem \
  --nsec3 --zonemd sha384 --zonemd sha512 \
  --out example.signed --ds-out example.ds
```

### 2. Verify the signed zone

```sh
python3 assay/verify-mtl19.py example.signed \
  --require-algorithms 19 --json
python3 assay/verify-zonemd.py --require-all example.signed
```

Assay checks every RRSIG, the DS digest, DNSKEY/RRSIG semantics, the strict canonical input format and the NSEC/NSEC3 denial chain. Its status lines are `CRYPTO`, `COVERAGE`, `DENIAL`, `CHAIN` (or `CHAIN NOT_CHECKED`), `ZONEMD` (or `ZONEMD NOT_CHECKED`) and `PASS`/`FAIL`; `--json` appends explicit boolean fields.

### 3. Verify a live chain

```sh
python3 assay/verify-chain.py path/to/child.signed --json
```

The chain verifier starts from `assay/root-anchors.txt`, validates parent DS and DNSKEY RRsets, matches DS records to exact child DNSKEY RDATA and passes the child zone to the Assay.

### 4. Try fixtures and regression checks

```sh
for alg in 7 8 10 13 14 15 16 19; do
  python3 mint/verify-vectors.py "mint/vectors/alg${alg}-vectors.json" --work-dir ./work
done
python3 assay/test-verifier.py --work-dir ./work/assay-tests
python3 tests/test-service-auth.py --work-dir ./work/service-auth
python3 tests/test-new-records.py --work-dir ./work/new-records
python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980
```

See `docs/TESTING.md` for fixture validation, differential checks and the full test matrix.

## Supported algorithms

| Alg | Name | Reference | Signing/verification notes |
|---:|---|---|---|
| 7 | RSA/SHA-1 NSEC3-SHA1 | RFC 5155 | Test-only signing; RFC 9904 Use Sign is MUST NOT. |
| 8 | RSA/SHA-256 | RFC 5702 | RFC 3110 DNSKEY encoding; SHA-256 DS. |
| 10 | RSA/SHA-512 | RFC 5702 | Same RSA key format as alg 8. |
| 13 | ECDSA P-256/SHA-256 | RFC 6605 | 64-octet key and signature. |
| 14 | ECDSA P-384/SHA-384 | RFC 6605 | 96-octet key and signature. |
| 15 | Ed25519 | RFC 8080 | 32-octet key, 64-octet signature. |
| 16 | Ed448 | RFC 8080 | 57-octet key, 114-octet signature. |
| 18 | ML-DSA-44 | `draft-westerbaan-dnssec-mldsa` | 1,312-octet key, 2,420-octet signature. |
| 19 | MTL-ML-DSA-44 | `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` | Full `0x01` MTL signatures with cSHAKE128 Merkle ladders. |

Algorithms 17 (SM2/SM3) and 23 (GOST R 34.10-2012) are not implemented. Details, vector sizes and test commands: `docs/ALGORITHMS.md`.

## Supported record types

The toolkit understands **45 record types**: 38 accepted as zone input, six DNSSEC records generated and verified by the toolkit, and `NXNAME`, a bitmap-only meta-type for RFC 9824 compact denial.

`A`, `AAAA`, `NS`, `CNAME`, `SOA`, `HINFO`, `PTR`, `MX`, `TXT`, `RP`, `LOC`, `SRV`, `NAPTR`, `CERT`, `DNAME`, `APL`, `DS`, `SSHFP`, `IPSECKEY`, `RRSIG`, `NSEC`, `DNSKEY`, `DHCID`, `NSEC3`, `NSEC3PARAM`, `TLSA`, `SMIMEA`, `DELEGPARAM`, `HIP`, `CDS`, `CDNSKEY`, `OPENPGPKEY`, `CSYNC`, `ZONEMD`, `SVCB`, `HTTPS`, `DSYNC`, `EUI48`, `EUI64`, `NXNAME` (bitmap-only), `URI`, `CAA`, `AMTRELAY`, `RESINFO`, `DELEG`.

See `docs/RECORD-COVERAGE.md` for wire details and validation scope, and `docs/NEW-STANDARDS.md` for RFC 9824, CSYNC/DSYNC, DELEG/DELEGPARAM and RFC 9980 `OPENPGPKEY` support.

## Repository map

| Path | Purpose |
|---|---|
| `mint/sign-mtl19.py` | Independent DNSSEC signer. |
| `mint/vectors/` | Known-answer vectors and signed vector zones. |
| `mint/fixtures/` | Symmetric per-algorithm failure fixtures and reports. |
| `mint/policy-fixtures/` | Mixed-algorithm policy fixtures. |
| `mint/rollover-lab/` | Local KSK rollover stages. |
| `mint/rollover/` | Rollover controllers, stage validator and cached-recovery probe. |
| `mint/gen-*.py`, `mint/validate-*.py`, `mint/verify-vectors.py` | Generators and validators, including `gen-showme-zone.py` for the full record suite and `to-nsd-generic.py` for RFC 3597 serving on NSD 4.10.1. |
| `assay/verify-mtl19.py` | Offline zone/RRSIG/denial verifier. |
| `assay/verify-chain.py` | Live root-to-child chain verifier. |
| `assay/verify-zonemd.py` | RFC 8976 ZONEMD verifier. |
| `dns_rdata.py` | Shared canonical RDATA codec. |
| `tests/` | Service-authentication and differential tests. |
| `patches/` | Verisign MTL/ldns/NSD/Unbound fork patches for the public lab stack. |
| `docs/` | Workflows, tool reference, algorithms, record coverage, new standards, testing, patches, rollover, test zones and ZONEMD. |
| `evidence/` | Archived signed-zone captures, queries, logs, reports and SHA-256 manifests. No private keys. |
| `LICENSE`, `LICENSES/` | BSD 3-Clause for original work plus upstream notices for patches. |

## Documentation

- [`docs/WORKFLOWS.md`](docs/WORKFLOWS.md) — task-oriented recipes for signing, verification, failure fixtures, policy tests, rollover, CDS/CDNSKEY, denial proofs, ZONEMD, service-auth records and compact denial.
- [`docs/NEW-STANDARDS.md`](docs/NEW-STANDARDS.md) — RFC 9824 `NXNAME` compact denial, CSYNC/DSYNC, experimental DELEG/DELEGPARAM, RFC 9980 `OPENPGPKEY` and operational record additions.
- [`docs/TOOLS.md`](docs/TOOLS.md) — command reference for Mint, Assay, chain verifier, ZONEMD verifier and RDATA codec.
- [`docs/ALGORITHMS.md`](docs/ALGORITHMS.md) — algorithm formats, references, vectors and limits.
- [`docs/RECORD-COVERAGE.md`](docs/RECORD-COVERAGE.md) — supported record types and validation scope.
- [`docs/TESTING.md`](docs/TESTING.md) — vectors, fixtures, policy tests, differential checks and evidence guide.
- [`docs/TEST-ZONES.md`](docs/TEST-ZONES.md) — public `sk8scott.love` test-zone roles and failure fixtures.
- [`docs/PATCHES.md`](docs/PATCHES.md) — Verisign fork patch details and verification.
- [`docs/ROLLOVER.md`](docs/ROLLOVER.md) — rollover tools, stage model, cache behavior and public rollover zone.
- [`docs/ZONEMD.md`](docs/ZONEMD.md) — RFC 8976 support and commands.
- [`BUILD.md`](BUILD.md) — build, validation and patched-stack instructions.
- [`CLAIMS.md`](CLAIMS.md) — what the toolkit demonstrates and what it does not claim.

## Limits

- Algorithms 18 and 19 are Internet-Draft code points; algorithm 19 follows `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05`.
- Algorithm 7 signing is for test fixtures only.
- The Mint is a lab signer, not an HSM or production signer. The patched Verisign forks are proof-of-concept code used for public lab zones.
- The Assay verifies record and signature correctness offline; application-layer checks (certificate hash matching, SSH key matching, OpenPGP packet parsing) are separate concerns.
- No third-party audit or priority claim is made.
- Evidence directories keep captured lab paths; portable commands live under `mint/`, `assay/` and `tests/`.
- `DELEG` and `DELEGPARAM` use temporary IANA code points from `draft-ietf-deleg-12` and are marked experimental.
- RFC 9824 support covers signed offline response fixtures; online authoritative generation and the EDNS Compact Answers OK flag are outside the signer/verifier scope.
- The RFC 9980 checker validates OpenPGP key packet structure and DNSSEC; OpenPGP cryptographic self-signature verification remains application-layer.

## License

BSD 3-Clause for original work; upstream licence texts and notices for patches are in `LICENSES/`.
